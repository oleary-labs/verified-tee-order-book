//! Our signer, checked by an independent implementation (`hbs-lms`), across
//! parameter sets and leaves. A one-level HSS key is an LMS key with a
//! 4-byte level count in front; a one-level HSS signature, one with a 4-byte
//! zero in front.

use kms_identity::lms::{self, LmsType, OtsType, PrivateKey};

fn hss_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let hpk = [&1u32.to_be_bytes()[..], pk].concat();
    let hsig = [&0u32.to_be_bytes()[..], sig].concat();
    hbs_lms::verify::<hbs_lms::Sha256_256>(msg, &hsig, &hpk).is_ok()
}

#[test]
fn hbs_lms_accepts_our_signatures_and_rejects_corruptions() {
    let mut checked = 0;
    for (lms_t, ots) in [
        (LmsType::H5, OtsType::W1),
        (LmsType::H5, OtsType::W2),
        (LmsType::H5, OtsType::W4),
        (LmsType::H5, OtsType::W8),
        (LmsType::H10, OtsType::W4),
    ] {
        let key = PrivateKey::generate(lms_t, ots, [7; 16], [9; 32], 8);
        let pk = key.public_key();
        for q in [0, 1, lms_t.leaves() / 2, lms_t.leaves() - 1] {
            let msg = format!("epoch post {q} under {lms_t:?}/{ots:?}");
            let sig = key.sign_at(q, msg.as_bytes(), None).unwrap();
            assert_eq!(sig.len(), lms::signature_len(lms_t, ots));
            assert!(
                hss_verify(&pk, msg.as_bytes(), &sig),
                "hbs-lms rejected q={q} {lms_t:?} {ots:?}"
            );
            assert_eq!(lms::verify(&pk, msg.as_bytes(), &sig), Some(q as u32));
            // Corrupt the message, then each region of the signature.
            assert!(!hss_verify(&pk, b"another message", &sig));
            for at in [0, 9, 40, sig.len() - 33, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[at] ^= 1;
                assert!(!hss_verify(&pk, msg.as_bytes(), &bad), "corruption at {at} accepted");
                assert_eq!(lms::verify(&pk, msg.as_bytes(), &bad), None);
            }
            checked += 1;
        }
        // Past the last leaf.
        assert!(key.sign_at(lms_t.leaves(), b"x", None).is_err());
    }
    assert_eq!(checked, 20);
}
