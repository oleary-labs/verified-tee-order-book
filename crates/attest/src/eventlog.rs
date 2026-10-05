//! The TD's boot event log, and what it says about RTMR0–2.
//!
//! TDX firmware records every extension of RTMR0–2 in the CC event log
//! (ACPI table CCEL; Linux exposes it at
//! `/sys/firmware/acpi/tables/data/CCEL`). The log isn't trusted on its
//! own: replaying it must reproduce the RTMRs in a verified quote, and then
//! each event explains what went into a register. That is how a verifier
//! checks what the firmware and boot chain measured without pinning raw
//! values it can't predict.
//!
//! Format: TCG PC Client crypto-agile log. The first event is a
//! SHA-1-format `TCG_PCClientPCREvent` carrying the "Spec ID Event03"
//! header (which digest algorithms follow, and their sizes); every later
//! event is a `TCG_PCR_EVENT2`. In a CCEL, the index is the CC
//! measurement-register index: 1 is RTMR0, 2 RTMR1, 3 RTMR2, 4 RTMR3.

use sha2::{Digest, Sha384};

pub const CCEL_PATH: &str = "/sys/firmware/acpi/tables/data/CCEL";

const SHA384_ALG: u16 = 0x000c;

// Event types (TCG PC Client Platform Firmware Profile).
pub const EV_SEPARATOR: u32 = 0x4;
pub const EV_EVENT_TAG: u32 = 0x6;
pub const EV_NO_ACTION: u32 = 0x3;
pub const EV_IPL: u32 = 0xd;
pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
pub const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
pub const EV_EFI_ACTION: u32 = 0x8000_0007;
pub const EV_EFI_GPT_EVENT: u32 = 0x8000_0006;
pub const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00e0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// RTMR number (0–3).
    pub rtmr: usize,
    pub kind: u32,
    pub digest: [u8; 48],
    pub data: Vec<u8>,
}

impl Event {
    pub fn kind_name(&self) -> String {
        match self.kind {
            EV_SEPARATOR => "EV_SEPARATOR".into(),
            EV_EVENT_TAG => "EV_EVENT_TAG".into(),
            EV_IPL => "EV_IPL".into(),
            EV_EFI_VARIABLE_DRIVER_CONFIG => "EV_EFI_VARIABLE_DRIVER_CONFIG".into(),
            EV_EFI_VARIABLE_BOOT => "EV_EFI_VARIABLE_BOOT".into(),
            EV_EFI_BOOT_SERVICES_APPLICATION => "EV_EFI_BOOT_SERVICES_APPLICATION".into(),
            EV_EFI_ACTION => "EV_EFI_ACTION".into(),
            EV_EFI_GPT_EVENT => "EV_EFI_GPT_EVENT".into(),
            EV_EFI_VARIABLE_AUTHORITY => "EV_EFI_VARIABLE_AUTHORITY".into(),
            k => format!("0x{k:08x}"),
        }
    }

    /// Printable event data, for logs and reports.
    pub fn describe(&self) -> String {
        let printable = |b: &[u8]| {
            let s: String = b
                .iter()
                .filter(|&&c| c != 0)
                .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' })
                .collect();
            s
        };
        match self.kind {
            EV_EFI_ACTION | EV_IPL => printable(&self.data),
            _ if self.data.len() <= 64 => crate::hex(&self.data),
            _ => format!("{} bytes", self.data.len()),
        }
    }
}

fn take<'a>(b: &'a [u8], i: &mut usize, n: usize) -> Result<&'a [u8], String> {
    let end = i
        .checked_add(n)
        .filter(|&e| e <= b.len())
        .ok_or("truncated event log")?;
    let s = &b[*i..end];
    *i = end;
    Ok(s)
}

fn u16_at(b: &[u8], i: &mut usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(take(b, i, 2)?.try_into().expect("2 bytes")))
}

fn u32_at(b: &[u8], i: &mut usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(take(b, i, 4)?.try_into().expect("4 bytes")))
}

/// Parses a CCEL log. Stops at the end of the recorded events (the table
/// is padded with 0xff or zeros).
pub fn parse(log: &[u8]) -> Result<Vec<Event>, String> {
    let mut i = 0;
    // Header event: index, type, SHA-1 digest, size, Spec ID event.
    let _ = u32_at(log, &mut i)?;
    let kind = u32_at(log, &mut i)?;
    if kind != EV_NO_ACTION {
        return Err("event log doesn't start with a Spec ID event".into());
    }
    take(log, &mut i, 20)?;
    let size = u32_at(log, &mut i)? as usize;
    let spec = take(log, &mut i, size)?;
    if !spec.starts_with(b"Spec ID Event03\0") {
        return Err("not a crypto-agile event log".into());
    }
    // Digest sizes by algorithm: platformClass(4) versions(3) uintnSize(1) count(4).
    let mut j = 16 + 4 + 3 + 1;
    let count = u32_at(spec, &mut j)?;
    let mut sizes = Vec::new();
    for _ in 0..count {
        let alg = u16_at(spec, &mut j)?;
        let len = u16_at(spec, &mut j)?;
        sizes.push((alg, len as usize));
    }

    let mut events = Vec::new();
    while i + 8 <= log.len() {
        let mut k = i;
        let index = u32_at(log, &mut k)?;
        let kind = u32_at(log, &mut k)?;
        if index == u32::MAX || kind == u32::MAX || (index == 0 && kind == 0) {
            break;
        }
        let n = u32_at(log, &mut k)?;
        let mut digest = None;
        for _ in 0..n {
            let alg = u16_at(log, &mut k)?;
            let len = sizes
                .iter()
                .find(|(a, _)| *a == alg)
                .map(|(_, l)| *l)
                .ok_or_else(|| format!("unknown digest algorithm 0x{alg:04x}"))?;
            let d = take(log, &mut k, len)?;
            if alg == SHA384_ALG {
                digest = Some(<[u8; 48]>::try_from(d).map_err(|_| "bad SHA-384 digest length")?);
            }
        }
        let size = u32_at(log, &mut k)? as usize;
        let data = take(log, &mut k, size)?.to_vec();
        i = k;
        if kind == EV_NO_ACTION {
            continue;
        }
        let rtmr = match index {
            1..=4 => index as usize - 1,
            _ => return Err(format!("event for measurement register {index}")),
        };
        events.push(Event {
            rtmr,
            kind,
            digest: digest.ok_or("event without a SHA-384 digest")?,
            data,
        });
    }
    Ok(events)
}

/// The RTMRs the events produce from zero.
pub fn replay(events: &[Event]) -> [[u8; 48]; 4] {
    let mut r = [[0u8; 48]; 4];
    for e in events {
        r[e.rtmr] = extend(&r[e.rtmr], &e.digest);
    }
    r
}

pub fn extend(reg: &[u8; 48], digest: &[u8; 48]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(reg);
    h.update(digest);
    h.finalize().into()
}

/// The Authenticode digest (SHA-384) of a PE image: what UEFI firmware
/// measures for an EFI application it loads. Hashes the headers without
/// the checksum and the certificate-table entry, then each section's raw
/// data in file order, then any trailing data other than the certificate
/// table.
pub fn authenticode_sha384(pe: &[u8]) -> Result<[u8; 48], String> {
    let rd16 = |o: usize| -> Result<usize, String> {
        pe.get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .ok_or_else(|| "truncated PE".to_string())
    };
    let rd32 = |o: usize| -> Result<usize, String> {
        pe.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .ok_or_else(|| "truncated PE".to_string())
    };
    if pe.get(..2) != Some(b"MZ") {
        return Err("not a PE image".into());
    }
    let pe_off = rd32(0x3c)?;
    if pe.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("missing PE signature".into());
    }
    let coff = pe_off + 4;
    let nsections = rd16(coff + 2)?;
    let opt_size = rd16(coff + 16)?;
    let opt = coff + 20;
    let magic = rd16(opt)?;
    let (dirs, nrva_at) = match magic {
        0x20b => (opt + 112, opt + 108),
        0x10b => (opt + 96, opt + 92),
        _ => return Err("unknown optional-header magic".into()),
    };
    let size_of_headers = rd32(opt + 60)?;
    let checksum = opt + 64;
    let nrva = rd32(nrva_at)?;
    let cert_dir = dirs + 4 * 8;
    let (cert_off, cert_len) = if nrva > 4 {
        (rd32(cert_dir)?, rd32(cert_dir + 4)?)
    } else {
        (0, 0)
    };

    let mut h = Sha384::new();
    let part = |a: usize, b: usize| pe.get(a..b).ok_or_else(|| "truncated PE".to_string());
    h.update(part(0, checksum)?);
    if nrva > 4 {
        h.update(part(checksum + 4, cert_dir)?);
        h.update(part(cert_dir + 8, size_of_headers)?);
    } else {
        h.update(part(checksum + 4, size_of_headers)?);
    }
    let mut sections = Vec::new();
    let table = opt + opt_size;
    for s in 0..nsections {
        let at = table + s * 40;
        let raw_size = rd32(at + 16)?;
        let raw_ptr = rd32(at + 20)?;
        if raw_size > 0 {
            sections.push((raw_ptr, raw_size));
        }
    }
    sections.sort();
    let mut hashed = size_of_headers;
    for (ptr, size) in sections {
        h.update(part(ptr, ptr + size)?);
        hashed = hashed.max(ptr + size);
    }
    let end = if cert_len > 0 { cert_off } else { pe.len() };
    if end > hashed {
        h.update(part(hashed, end)?);
    }
    Ok(h.finalize().into())
}

/// A PE image's sections: name, and the bytes the loader maps (the raw
/// data, zero-padded or cut to the virtual size).
pub fn pe_sections(pe: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let rd16 = |o: usize| pe.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let rd32 = |o: usize| {
        pe.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let pe_off = rd32(0x3c).ok_or("truncated PE")?;
    let coff = pe_off + 4;
    let n = rd16(coff + 2).ok_or("truncated PE")?;
    let table = coff + 20 + rd16(coff + 16).ok_or("truncated PE")?;
    let mut out = Vec::new();
    for s in 0..n {
        let at = table + s * 40;
        let name = pe.get(at..at + 8).ok_or("truncated section table")?;
        let name = String::from_utf8_lossy(name).trim_end_matches('\0').to_string();
        let vsize = rd32(at + 8).ok_or("truncated section table")?;
        let raw_size = rd32(at + 16).ok_or("truncated section table")?;
        let raw_ptr = rd32(at + 20).ok_or("truncated section table")?;
        let raw = pe.get(raw_ptr..raw_ptr + raw_size).ok_or("section outside the file")?;
        let mut data = raw[..raw.len().min(vsize)].to_vec();
        data.resize(vsize, 0);
        out.push((name, data));
    }
    Ok(out)
}

/// The event data UEFI firmware measures for a disk's GPT
/// (`EV_EFI_GPT_EVENT`): the primary header, the number of partitions,
/// then each used partition entry. `disk` holds at least the first
/// sectors of the disk (512-byte sectors).
pub fn gpt_event_data(disk: &[u8]) -> Result<Vec<u8>, String> {
    let hdr = disk.get(512..1024).ok_or("no GPT header")?;
    if &hdr[..8] != b"EFI PART" {
        return Err("no GPT signature".into());
    }
    let u32_at = |o: usize| u32::from_le_bytes(hdr[o..o + 4].try_into().expect("4 bytes")) as usize;
    let header_size = u32_at(12);
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().expect("8 bytes")) as usize;
    let count = u32_at(80);
    let entry_size = u32_at(84);
    let mut used = Vec::new();
    for i in 0..count {
        let at = entries_lba * 512 + i * entry_size;
        let e = disk.get(at..at + entry_size).ok_or("partition entries truncated")?;
        if e[..16].iter().any(|&b| b != 0) {
            used.push(e);
        }
    }
    let mut out = hdr[..header_size].to_vec();
    out.extend((used.len() as u64).to_le_bytes());
    for e in used {
        out.extend_from_slice(e);
    }
    Ok(out)
}
