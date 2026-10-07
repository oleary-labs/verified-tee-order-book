//! RFC 8554 Appendix F, byte for byte. Test Case 2 gives the top tree's
//! SEED and I (H10, W4: the parameters a KMS node would use), its public key,
//! and its signature at leaf 3 over the second tree's public key.

use kms_identity::lms::{self, LmsType, OtsType, PrivateKey};
use kms_identity::unhex;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/rfc8554.json")).unwrap()
}

fn field(v: &serde_json::Value, k: &str) -> Vec<u8> {
    unhex(v[k].as_str().unwrap()).unwrap()
}

/// Splits a two-level HSS signature: (top signature, second public key,
/// second signature).
fn split_hss(sig: &[u8], top: (LmsType, OtsType), second: (LmsType, OtsType)) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    assert_eq!(&sig[..4], &1u32.to_be_bytes(), "Nspk");
    let a = 4 + lms::signature_len(top.0, top.1);
    let b = a + lms::PUBLIC_KEY_LEN;
    assert_eq!(sig.len(), b + lms::signature_len(second.0, second.1));
    (sig[4..a].to_vec(), sig[a..b].to_vec(), sig[b..].to_vec())
}

#[test]
fn test_case_2_keygen_and_signature_match_the_rfc() {
    let tc = &vectors()["tc2"];
    let seed: [u8; 32] = field(tc, "top_seed").try_into().unwrap();
    let id: [u8; 16] = field(tc, "top_i").try_into().unwrap();
    let hss_pk = field(tc, "hss_public_key");
    let (top_sig, second_pk, second_sig) = split_hss(
        &field(tc, "hss_signature"),
        (LmsType::H10, OtsType::W4),
        (LmsType::H5, OtsType::W8),
    );

    let key = PrivateKey::generate(LmsType::H10, OtsType::W4, id, seed, 8);
    assert_eq!(&key.public_key()[..], &hss_pk[4..], "public key from SEED and I");

    // The top tree signs the second tree's public key at leaf 3, with the
    // randomizer the RFC lists.
    let c: [u8; 32] = top_sig[8..40].try_into().unwrap();
    let ours = key.sign_at(3, &second_pk, Some(c)).unwrap();
    assert_eq!(ours, top_sig, "signature at leaf 3");
    // And our own derived randomizer is the one the RFC used.
    assert_eq!(key.sign_at(3, &second_pk, None).unwrap(), top_sig, "derived randomizer");

    // The second level: generated from its own SEED and I, signing the message.
    let seed2: [u8; 32] = field(tc, "second_seed").try_into().unwrap();
    let id2: [u8; 16] = field(tc, "second_i").try_into().unwrap();
    let key2 = PrivateKey::generate(LmsType::H5, OtsType::W8, id2, seed2, 8);
    assert_eq!(&key2.public_key()[..], &second_pk[..]);
    let q2 = u32::from_be_bytes(second_sig[..4].try_into().unwrap()) as u64;
    assert_eq!(key2.sign_at(q2, &field(tc, "message"), None).unwrap(), second_sig);
}

#[test]
fn rfc_signatures_verify_with_our_verifier() {
    let v = vectors();
    for (name, params) in [
        ("tc1", (LmsType::H5, OtsType::W8)),
        ("tc2", (LmsType::H10, OtsType::W4)),
    ] {
        let tc = &v[name];
        let hss_pk = field(tc, "hss_public_key");
        let (top_sig, second_pk, second_sig) =
            split_hss(&field(tc, "hss_signature"), params, (LmsType::H5, OtsType::W8));
        assert!(lms::verify(&hss_pk[4..], &second_pk, &top_sig).is_some(), "{name} top");
        assert!(
            lms::verify(&second_pk, &field(tc, "message"), &second_sig).is_some(),
            "{name} second"
        );
        let mut bad = field(tc, "message");
        bad[0] ^= 1;
        assert!(
            lms::verify(&second_pk, &bad, &second_sig).is_none(),
            "{name} tampered message"
        );
    }
}
