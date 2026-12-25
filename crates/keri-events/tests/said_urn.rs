//! Adversarial & round-trip tests for `Said::from_urn` & `Said::to_urn` (`urn:said:<qb64>`).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test binary — assertions document exact URN invariants"
)]

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use keri_events::{Said, SaidUrnError};

#[test]
fn said_urn_roundtrips_all_digest_codes_and_rejects_malformed_or_non_digest_urns() {
    for (code, raw_len) in [
        (DigestCode::Blake3_256, 32),
        (DigestCode::Blake2b_256, 32),
        (DigestCode::Blake2s_256, 32),
        (DigestCode::SHA3_256, 32),
        (DigestCode::SHA2_256, 32),
        (DigestCode::Blake3_512, 64),
        (DigestCode::Blake2b_512, 64),
        (DigestCode::SHA3_512, 64),
        (DigestCode::SHA2_512, 64),
    ] {
        let matter = MatterBuilder::new()
            .with_code(code)
            .with_raw(vec![0x42; raw_len])
            .unwrap()
            .build()
            .unwrap();
        let said = Said::from_matter(matter);
        let urn = said.to_urn();
        assert!(urn.starts_with(Said::URN_PREFIX));
        assert_eq!(urn, format!("urn:said:{}", said.to_qb64()));

        let parsed = Said::from_urn(&urn).unwrap();
        assert_eq!(parsed, said);

        for (suffix, count) in [
            ("#fragment", 9),
            ("?foo=1", 6),
            (" ", 1),
            ("A", 1),
            ("é", 2),
        ] {
            assert_eq!(
                Said::from_urn(&format!("{urn}{suffix}")),
                Err(SaidUrnError::TrailingCharacters { count })
            );
        }
        let truncated = urn.get(..urn.len() - 1).unwrap();
        assert!(matches!(
            Said::from_urn(truncated),
            Err(SaidUrnError::InvalidCesr(_))
        ));
    }

    // Reject missing/uppercase prefix, empty digest, trailing query/fragment/whitespace,
    // and non-digest CESR primitives (e.g. an Ed25519 VerKey `D...` prefix!).
    let verkey = MatterBuilder::new()
        .with_code(VerKeyCode::Ed25519)
        .with_raw(vec![0x11; 32])
        .unwrap()
        .build()
        .unwrap();
    let verkey_urn = format!("urn:said:{}", verkey.to_qb64());
    assert!(matches!(
        Said::from_urn(&verkey_urn),
        Err(SaidUrnError::NotDigestCode(_))
    ));

    let valid_said = Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![0x99; 32])
            .unwrap()
            .build()
            .unwrap(),
    );
    let qb64 = valid_said.to_qb64();
    assert!(matches!(
        Said::from_urn(&qb64),
        Err(SaidUrnError::MissingPrefix)
    ));
    assert!(matches!(
        Said::from_urn(&format!("URN:SAID:{qb64}")),
        Err(SaidUrnError::MissingPrefix)
    ));
    assert!(matches!(
        Said::from_urn("urn:said:"),
        Err(SaidUrnError::EmptyDigest)
    ));
    for unparsable in ["#", "é", "0", "-AAB"] {
        assert!(matches!(
            Said::from_urn(&format!("urn:said:{unparsable}")),
            Err(SaidUrnError::InvalidCesr(_))
        ));
    }
}

#[test]
fn a_multi_megabyte_payload_is_rejected_by_its_code() {
    // `7AAB` (big `Bytes`) declaring 2^20 quadlets, all of them present.
    let urn = format!("urn:said:7AABEAAA{}", "A".repeat(4 << 20));
    assert!(matches!(
        Said::from_urn(&urn),
        Err(SaidUrnError::NotDigestCode(_))
    ));
}
