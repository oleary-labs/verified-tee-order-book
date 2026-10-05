//! Approving a TD's firmware configuration and image from its evidence
//! (`vtob-devnet approve`), instead of trusting whatever registers it
//! reports.
//!
//! The KMS keeps each TD's latest evidence. For each one, approval checks:
//!
//! 1. The quote and the TCB rules, as the KMS would (`attest::appraise`),
//!    and Google's endorsement of the firmware (MRTD).
//! 2. The boot event log replays to exactly the quoted RTMR0–2, and RTMR3
//!    is zero.
//! 3. RTMR1 holds only firmware actions and separators, the boot disk's
//!    GPT as built, and one EFI application: our UKI (its Authenticode
//!    digest). Nothing else ran before it.
//! 4. Every RTMR2 event is explained by the UKI: systemd-stub measures each
//!    section it uses (and would measure anything it picked up from the
//!    unmeasured ESP, which would be unexplained here).
//! 5. RTMR0 holds only firmware configuration events (no applications).
//!    Its value depends on the host's configuration, so it is approved per
//!    value, with a note of what it contained.
//!
//! If everything passes, the RTMR0 value and the image's RTMR1–3 go into
//! `approved.json`, from which the deploy writes the policy.

use std::io;
use std::path::Path;

use attest::eventlog::{self, Event};
use sha2::{Digest, Sha384};

fn err(s: impl Into<String>) -> io::Error {
    io::Error::other(s.into())
}

/// The image's expected measurements, from `vtob-devnet image-measure`.
pub struct ImageFacts {
    pub name: String,
    pub uki_authenticode: [u8; 48],
    pub gpt_event: Option<[u8; 48]>,
    pub sections: Vec<(String, [u8; 48])>,
}

impl ImageFacts {
    pub fn load(path: &Path) -> io::Result<ImageFacts> {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?).map_err(io::Error::other)?;
        let h48 = |s: &serde_json::Value| -> io::Result<[u8; 48]> {
            attest::unhex(s.as_str().ok_or_else(|| err("expected a hex string"))?).map_err(err)
        };
        let mut sections = Vec::new();
        if let Some(m) = v["sections"].as_object() {
            for (k, d) in m {
                sections.push((k.clone(), h48(d)?));
            }
        }
        Ok(ImageFacts {
            name: v["name"].as_str().unwrap_or_default().to_string(),
            uki_authenticode: h48(&v["uki_authenticode"])?,
            gpt_event: v.get("gpt_event").map(h48).transpose()?,
            sections,
        })
    }
}

/// What one TD's evidence established.
pub struct Approval {
    pub rtmr0: [u8; 48],
    pub rtmr: [[u8; 48]; 3],
    pub rtmr0_note: String,
    pub report: Vec<String>,
}

const RTMR0_KINDS: &[u32] = &[
    eventlog::EV_SEPARATOR,
    eventlog::EV_EFI_VARIABLE_DRIVER_CONFIG,
    eventlog::EV_EFI_VARIABLE_BOOT,
    eventlog::EV_EFI_VARIABLE_AUTHORITY,
    eventlog::EV_EFI_ACTION,
    0x8000_000a, // EV_EFI_PLATFORM_FIRMWARE_BLOB2
    0x8000_000b, // EV_EFI_HANDOFF_TABLES2
    0x8000_0010, // EV_EFI_VARIABLE_BOOT2
    0x0000_000a, // EV_PLATFORM_CONFIG_FLAGS
    0x0000_0008, // EV_S_CRTM_VERSION
    0x8000_0009, // EV_EFI_HANDOFF_TABLES
];

pub fn check(
    evidence: &attest::Evidence,
    policy: &attest::Policy,
    image: &ImageFacts,
    now_secs: u64,
) -> io::Result<Approval> {
    let mut report = Vec::new();
    let (a, _) = attest::appraise(evidence, policy, now_secs).map_err(|e| err(format!("appraisal: {e:?}")))?;
    report.push(format!(
        "platform: {} (evaluation {}, advisories {:?}), FMSPC {}",
        a.tcb_status, a.tcb_evaluation, a.advisories, a.fmspc
    ));
    let attest::Evidence::Tdx {
        endorsement, event_log, ..
    } = evidence
    else {
        return Err(err("mock evidence"));
    };
    let m = a.measurement;
    let e = attest::endorsement::verify(endorsement, attest::endorsement::GOOGLE_TCB_ROOT, now_secs)
        .map_err(|e| err(format!("firmware endorsement: {e}")))?;
    if !e.mrtds.contains(&m.mrtd) {
        return Err(err("firmware endorsement doesn't list this MRTD"));
    }
    report.push(format!(
        "firmware: MRTD {}… endorsed by Google, svn {}",
        attest::hex(&m.mrtd[..6]),
        e.svn
    ));

    let events = eventlog::parse(event_log).map_err(|e| err(format!("event log: {e}")))?;
    let replayed = eventlog::replay(&events);
    if let Some(i) = (0..3).find(|&i| replayed[i] != m.rtmr[i]) {
        return Err(err(format!("event log doesn't replay to the quoted RTMR{i}")));
    }
    if m.rtmr[3] != [0; 48] {
        return Err(err("RTMR3 isn't zero"));
    }
    report.push(format!("event log: {} events, replays to RTMR0-2", events.len()));

    let of = |r: usize| events.iter().filter(move |e| e.rtmr == r);
    let unexplained = |e: &Event| {
        format!(
            "RTMR{} {} {}… {}",
            e.rtmr,
            e.kind_name(),
            attest::hex(&e.digest[..6]),
            e.describe()
        )
    };

    // RTMR1: firmware actions, the GPT as built, then our UKI only.
    let mut apps = 0;
    for ev in of(1) {
        match ev.kind {
            eventlog::EV_EFI_ACTION | eventlog::EV_SEPARATOR => {}
            eventlog::EV_EFI_GPT_EVENT => {
                if let Some(g) = image.gpt_event
                    && ev.digest != g
                {
                    return Err(err("the boot disk's GPT isn't the image's"));
                }
            }
            eventlog::EV_EFI_BOOT_SERVICES_APPLICATION if ev.digest == image.uki_authenticode => apps += 1,
            _ => return Err(err(format!("unexpected in RTMR1: {}", unexplained(ev)))),
        }
    }
    if apps != 1 {
        return Err(err(format!("RTMR1 has {apps} loads of the UKI, expected 1")));
    }
    report.push("RTMR1: firmware actions, the image's GPT, and the UKI".into());

    // RTMR2: systemd-stub measures each UKI section it uses as two events:
    // the section's name (SHA-384 of the name and a NUL), then its content.
    // Every pair must name one of our UKI's sections and carry exactly its
    // digest; anything else (a command line from the firmware, credentials
    // or extensions from the ESP) is unexplained.
    let rtmr2: Vec<&Event> = of(2).collect();
    let mut sections = Vec::new();
    for pair in rtmr2.chunks(2) {
        let [name_ev, content] = pair else {
            return Err(err(format!("unpaired in RTMR2: {}", unexplained(pair[0]))));
        };
        // The event's description is UTF-16 (systemd-stub's char16_t).
        let units: Vec<u16> = name_ev
            .data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name = String::from_utf16_lossy(&units).trim_end_matches('\0').to_string();
        let mut named = name.clone().into_bytes();
        named.push(0);
        let expected = image.sections.iter().find(|(n, _)| *n == name).map(|(_, d)| *d);
        let ok = name_ev.kind == eventlog::EV_IPL
            && content.kind == eventlog::EV_IPL
            && name_ev.digest == <[u8; 48]>::from(Sha384::digest(&named))
            && Some(content.digest) == expected;
        if !ok {
            return Err(err(format!(
                "unexplained in RTMR2: {} / {}",
                unexplained(name_ev),
                unexplained(content)
            )));
        }
        sections.push(name);
    }
    if !sections.iter().any(|s| s == ".linux") || !sections.iter().any(|s| s == ".cmdline") {
        return Err(err("RTMR2 doesn't measure the UKI's kernel and command line"));
    }
    report.push(format!("RTMR2: UKI sections {}", sections.join(" ")));

    // RTMR0: firmware configuration only.
    let mut kinds = std::collections::BTreeMap::new();
    for ev in of(0) {
        if !RTMR0_KINDS.contains(&ev.kind) {
            return Err(err(format!("unexpected in RTMR0: {}", unexplained(ev))));
        }
        *kinds.entry(ev.kind_name()).or_insert(0) += 1;
    }
    let note = format!(
        "MRTD {}… (Google svn {}): {}",
        attest::hex(&m.mrtd[..6]),
        e.svn,
        kinds
            .iter()
            .map(|(k, n)| format!("{n}×{k}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    report.push(format!("RTMR0: {note}"));
    Ok(Approval {
        rtmr0: m.rtmr[0],
        rtmr: [m.rtmr[1], m.rtmr[2], m.rtmr[3]],
        rtmr0_note: note,
        report,
    })
}

/// Adds an approval to `approved.json` (idempotently).
pub fn record(path: &Path, image: &ImageFacts, a: &Approval, who: &str, date: &str) -> io::Result<bool> {
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?).map_err(io::Error::other)?;
    let mut changed = false;
    let rtmr0 = attest::hex(&a.rtmr0);
    let fw = v["firmware_rtmr0"]
        .as_array_mut()
        .ok_or_else(|| err("approved.json: firmware_rtmr0"))?;
    if !fw.iter().any(|f| f["rtmr0"] == rtmr0.as_str()) {
        fw.push(serde_json::json!({
            "rtmr0": rtmr0,
            "note": format!("{} (first seen on {who}, {date})", a.rtmr0_note),
        }));
        changed = true;
    }
    let [r1, r2, r3] = a.rtmr.map(|r| attest::hex(&r));
    let images = v["images"].as_array_mut().ok_or_else(|| err("approved.json: images"))?;
    if !images
        .iter()
        .any(|i| i["rtmr1"] == r1.as_str() && i["rtmr2"] == r2.as_str())
    {
        images.push(serde_json::json!({
            "name": image.name,
            "rtmr1": r1,
            "rtmr2": r2,
            "rtmr3": r3,
            "note": format!("UKI {}…, checked against {who}'s event log, {date}", attest::hex(&image.uki_authenticode[..6])),
        }));
        changed = true;
    }
    if changed {
        let text = serde_json::to_string_pretty(&v).map_err(io::Error::other)?;
        std::fs::write(path, text + "\n")?;
    }
    Ok(changed)
}
