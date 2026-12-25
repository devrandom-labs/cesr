//! Adversarial & differential tests for `Pather` (`keripy` `coring.py:3018-3230`),
//! `Seqner` V1 (`Salt_128`) vs V2 (`Number`) wire projection (`keripy` `eventing.py:1530`),
//! external-signer `Secp256r1`/`Secp256k1` DER -> low-S & SEC1 point validation,
//! `SignatureAlgorithm` external `Cigar`/`Siger`/`Verfer` construction, and
//! `#![no_std]` JWK + RFC 7638 (`OKP`, `EC`) + ratified RFC 9964 (`AKP` ML-DSA) thumbprints.
#![cfg(all(feature = "std", feature = "crypto"))]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test binary — assertions document exact protocol invariants"
)]

use cesr::Pather;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{NoncerCode, NumberCode, PatherCode, SeedCode, VerKeyCode};
use cesr::core::primitives::pather::{PathGrammar, PathRoot, PatherError};
use cesr::core::primitives::{Labeler, Seqner, Signer, Verfer};
use cesr::crypto::algo::KeyTransferability;
use cesr::crypto::ecdsa::EcAffineCoords;
use cesr::crypto::jwk::{JwkError, PublicJwk};
use cesr::crypto::{
    Ed25519, KeyPair, MlDsaParameterSet, MlDsaSigningKey, Secp256k1, Secp256r1, SignatureAlgorithm,
    SignatureError, VerificationError, verify,
};
use proptest::prelude::*;

/// Exact NIST P-256 curve order `n` (FIPS 186-5).
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Exact secp256k1 curve order `n` (SEC 2 §2.4.1).
const K256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// Compute `order - scalar` for 256-bit big-endian integers where `0 < scalar < order`.
fn negate_mod_order(order: &[u8; 32], scalar: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for idx in (0..32).rev() {
        let lhs = u16::from(order[idx]);
        let rhs = u16::from(scalar[idx]) + borrow;
        if lhs >= rhs {
            out[idx] = u8::try_from(lhs - rhs).unwrap();
            borrow = 0;
        } else {
            out[idx] = u8::try_from((lhs + 256) - rhs).unwrap();
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0);
    out
}

/// Minimal positive ASN.1 DER `INTEGER` encoding for a non-zero unsigned big-endian integer.
fn encode_der_uint(be: &[u8]) -> Vec<u8> {
    let trimmed = match be.iter().position(|&b| b != 0) {
        Some(pos) => &be[pos..],
        None => &[0u8],
    };
    let needs_zero = (trimmed[0] & 0x80) != 0;
    let content_len = trimmed.len() + usize::from(needs_zero);
    let mut out = Vec::with_capacity(2 + content_len);
    out.push(0x02);
    out.push(u8::try_from(content_len).unwrap());
    if needs_zero {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

/// Minimal ASN.1 DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
fn encode_der_ecdsa_sig(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let r_der = encode_der_uint(r);
    let s_der = encode_der_uint(s);
    let seq_len = r_der.len() + s_der.len();
    let mut out = Vec::with_capacity(2 + seq_len);
    out.push(0x30);
    out.push(u8::try_from(seq_len).unwrap());
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    out
}

fn seed_primitive(code: SeedCode, byte: u8) -> Signer<'static> {
    MatterBuilder::new()
        .with_code(code)
        .with_raw(vec![byte; 32])
        .unwrap()
        .build()
        .unwrap()
        .into_static()
}

// ── 1. Pather (`keripy` `coring.py:3018-3230`) ───────────────────────────────

#[test]
fn pather_matches_keripy_ipex_and_escapive_false_vectors() {
    // Canonical IPEX grant/offer ACDC attachment path: `["e", "acdc"]` -> `"-e-acdc"` -> `"4AACA-e-acdc"`.
    // Must NEVER encode as Labeler Tag7 (`"Y-e-acdc"`) or escapive Bexter (`"4AAC--e-acdc"`).
    let ipex_acdc = Pather::from_parts(&["e", "acdc"]).unwrap();
    assert_eq!(ipex_acdc.to_qb64(), "4AACA-e-acdc");
    assert_eq!(*ipex_acdc.code(), PatherCode::StrB64_L0);
    assert_eq!(ipex_acdc.path().unwrap(), "/e/acdc");
    assert_eq!(ipex_acdc.parts().unwrap(), vec!["", "e", "acdc"]);
    assert_eq!(ipex_acdc.relative_parts().unwrap(), vec!["e", "acdc"]);

    // Labeler uses Tag7 ("Y-e-acdc") for the same 7-char string, and PatherCode MUST reject Tag7.
    let label = Labeler::from_text("-e-acdc").unwrap();
    assert_eq!(label.to_qb64(), "Y-e-acdc");
    let narrowed_tag = MatterBuilder::new()
        .from_qualified_base64(b"Y-e-acdc".to_vec())
        .unwrap()
        .narrow::<PatherCode>();
    assert!(narrowed_tag.is_err(), "PatherCode must reject Tag7");

    // `/e/iss` and `/e/anc` (IPEX grant TEL & KEL anchor attachments)
    let ipex_iss = Pather::from_parts(&["e", "iss"]).unwrap();
    assert_eq!(ipex_iss.to_qb64(), "5AACAA-e-iss");
    assert_eq!(ipex_iss.path().unwrap(), "/e/iss");

    // Bare root path (`parts = []` and `path = "/"`): `parts = ["", ""]` -> `"-"`.
    let root_from_empty = Pather::from_parts::<&str>(&[]).unwrap();
    let root_from_slash = Pather::from_path("/").unwrap();
    assert_eq!(root_from_empty, root_from_slash);
    assert_eq!(root_from_empty.to_qb64(), "6AABAAA-");
    assert_eq!(root_from_empty.path().unwrap(), "/");
    assert_eq!(root_from_empty.parts().unwrap(), vec!["", ""]);
    assert!(root_from_empty.relative_parts().unwrap().is_empty());

    // Absolute path starting with `A` starts with `"-A..."` after leading `""`, so NO `"--"` escape!
    let abs_aaaa = Pather::from_parts(&["AAAA"]).unwrap();
    assert_eq!(abs_aaaa.to_qb64(), "6AACAAA-AAAA");
    assert_eq!(abs_aaaa.path().unwrap(), "/AAAA");

    // Relative paths starting with `'A'` escape with `"--"` ONLY when `ws = (4 - len % 4) % 4` is 0 or 1!
    // Lengths 1, 2 and 5 leave `ws` at 3, 2 and 3, so their lead size already tells the prepad apart.
    for (parts, expected_qb64, expected_path) in [
        (&["A"][..], "6AABAAAA", "A"),
        (&["AA"][..], "5AABAAAA", "AA"),
        (&["AAA"][..], "6AACAAA--AAA", "AAA"),
        (&["AAAA"][..], "5AACAA--AAAA", "AAAA"),
        (&["AAAAA"][..], "6AACAAAAAAAA", "AAAAA"),
    ] {
        let rel = Pather::from_relative_parts(parts).unwrap();
        assert_eq!(rel.to_qb64(), expected_qb64, "relative parts {parts:?}");
        assert_eq!(rel.path().unwrap(), expected_path);
        assert_eq!(rel.relative_parts().unwrap(), parts);
    }

    let rel_compound =
        Pather::from_path_with("AAA/BBB", PathRoot::Relative, PathGrammar::SadPath).unwrap();
    assert_eq!(rel_compound.to_qb64(), "6AADAAA--AAA-BBB");
    assert_eq!(rel_compound.path().unwrap(), "AAA/BBB");
    assert_eq!(rel_compound.parts().unwrap(), vec!["AAA", "BBB"]);

    // `anchored_at` (`keripy` `Pather.root`):
    let prefix = Pather::from_parts(&["e"]).unwrap();
    let leaf = Pather::from_relative_parts(&["acdc", "a"]).unwrap();
    let anchored = leaf.anchored_at(&prefix).unwrap();
    assert_eq!(anchored.path().unwrap(), "/e/acdc/a");
    assert_eq!(anchored, Pather::from_parts(&["e", "acdc", "a"]).unwrap());
}

#[test]
fn pather_enforces_sad_grammar_separators_and_route_fallback() {
    // `SadPath` strictly forbids characters outside `[A-Za-z0-9_]` in parts.
    assert!(matches!(
        Pather::from_path("/@AA/BBB"),
        Err(PatherError::InvalidSadPart { .. })
    ));
    assert!(matches!(
        Pather::from_parts(&["e-acdc"]),
        Err(PatherError::InvalidSadPart { .. })
    ));

    // `Route` falls back to `Bytes_L*` when non-Base64 characters are present.
    let route = Pather::from_path_with("/@AA/BBB", PathRoot::Absolute, PathGrammar::Route).unwrap();
    assert_eq!(*route.code(), PatherCode::Bytes_L1);
    assert_eq!(route.path().unwrap(), "/@AA/BBB");
    assert_eq!(route.parts().unwrap(), vec!["", "@AA", "BBB"]);
    assert_eq!(route.relative_parts().unwrap(), vec!["@AA", "BBB"]);

    // A route part holding the separator would read back as two parts.
    assert!(matches!(
        Pather::from_parts_with(&["@AA/BBB"], PathRoot::Absolute, PathGrammar::Route),
        Err(PatherError::InvalidRoutePart { part }) if part == "@AA/BBB"
    ));

    // Double separators (`"--"` in SAD paths, `"//"` in routes) are strictly rejected.
    assert!(matches!(
        Pather::from_parts(&["e", "", "acdc"]),
        Err(PatherError::NonUnitarySeparator)
    ));
    assert!(matches!(
        Pather::from_path("/e//acdc"),
        Err(PatherError::NonUnitarySeparator)
    ));
    assert!(matches!(
        Pather::from_path_with("/@AA//BBB", PathRoot::Absolute, PathGrammar::Route),
        Err(PatherError::NonUnitarySeparator)
    ));
}

#[test]
fn seqner_projects_v1_salt128_and_v2_compact_number() {
    let sn0 = Seqner::new(0);
    let v1_0 = sn0.to_v1_matter().unwrap();
    assert_eq!(*v1_0.code(), NoncerCode::Salt_128);
    assert_eq!(v1_0.to_qb64(), "0AAAAAAAAAAAAAAAAAAAAAAA");

    let v2_0 = sn0.to_v2_matter().unwrap();
    assert_eq!(*v2_0.code(), NumberCode::Short);
    assert_eq!(v2_0.to_qb64(), "MAAA");

    let sn7 = Seqner::new(7);
    let v1_7 = sn7.to_v1_matter().unwrap();
    assert_eq!(v1_7.to_qb64(), "0AAAAAAAAAAAAAAAAAAAAAAH");
    assert_eq!(Seqner::from_matter(&v1_7.to_wide()).unwrap(), sn7);
    assert_eq!(
        Seqner::from_matter(&sn7.to_v2_matter().unwrap().to_wide()).unwrap(),
        sn7
    );
}

// ── 2. External-signer ECDSA DER/Low-S & SEC1 Point Validation ───────────────

#[test]
fn secp256r1_normalizes_high_s_der_and_p1363_and_rejects_malformed() {
    let seed = seed_primitive(SeedCode::ECDSA256r1Seed, 0x37);
    let kp = KeyPair::<Secp256r1>::from_seed(&seed).unwrap();
    let verfer = kp.verfer(VerKeyCode::ECDSA256r1).unwrap();
    let payload = b"gcp-kms-and-pkcs11-witness-receipt-payload";

    let canonical_cigar = kp.sign(payload).unwrap();
    let low_raw: [u8; 64] = canonical_cigar.raw().try_into().unwrap();
    let r_bytes: [u8; 32] = low_raw[..32].try_into().unwrap();
    let s_low: [u8; 32] = low_raw[32..].try_into().unwrap();
    let s_high = negate_mod_order(&P256_ORDER, &s_low);
    assert_ne!(s_low, s_high);

    let mut high_raw = [0u8; 64];
    high_raw[..32].copy_from_slice(&r_bytes);
    high_raw[32..].copy_from_slice(&s_high);

    // Un-normalized high-S MUST be rejected by `cigar_from_raw` and `siger_from_raw`!
    assert!(matches!(
        SignatureAlgorithm::Secp256r1.cigar_from_raw(&high_raw),
        Err(SignatureError::HighS)
    ));
    assert!(matches!(
        SignatureAlgorithm::Secp256r1.siger_from_raw(&high_raw, 0, IndexMode::Both),
        Err(SignatureError::HighS)
    ));

    // Both `normalize_signature_low_s` (64B P1363) and `signature_from_der_low_s` (ASN.1 DER)
    // MUST normalize `s_high` back to `low_raw`!
    assert_eq!(
        Secp256r1::normalize_signature_low_s(&high_raw).unwrap(),
        low_raw
    );
    let der_high = encode_der_ecdsa_sig(&r_bytes, &s_high);
    let normalized_from_der = Secp256r1::signature_from_der_low_s(&der_high).unwrap();
    assert_eq!(normalized_from_der, low_raw);

    // Wrap into `Cigar` & `Siger` and cryptographically verify!
    let built_cigar = SignatureAlgorithm::Secp256r1
        .cigar_from_raw(&normalized_from_der)
        .unwrap();
    verify(&verfer, payload, &built_cigar).unwrap();

    let built_siger = SignatureAlgorithm::Secp256r1
        .siger_from_raw(&normalized_from_der, 2, IndexMode::CurrentOnly)
        .unwrap();
    assert_eq!(built_siger.index(), 2);
    verify(&verfer, payload, &built_siger).unwrap();

    // Malformed DER: trailing garbage byte MUST fail!
    let mut der_trailing = der_high;
    der_trailing.push(0x00);
    assert!(Secp256r1::signature_from_der_low_s(&der_trailing).is_err());

    // Zero scalar `r = 0` or `s = 0` MUST fail!
    let zero_r_der = encode_der_ecdsa_sig(&[0u8; 32], &s_low);
    assert!(Secp256r1::signature_from_der_low_s(&zero_r_der).is_err());
}

/// DER `INTEGER` of exactly `content`, canonical or not.
fn der_integer(content: &[u8]) -> Vec<u8> {
    [&[0x02, u8::try_from(content.len()).unwrap()], content].concat()
}

fn der_sequence(r: &[u8], s: &[u8]) -> Vec<u8> {
    [&[0x30, u8::try_from(r.len() + s.len()).unwrap()], r, s].concat()
}

#[test]
fn der_signatures_reject_out_of_range_scalars_and_non_canonical_encodings() {
    type FromDer = fn(&[u8]) -> Result<[u8; 64], SignatureError>;
    let curves: [(FromDer, [u8; 32]); 2] = [
        (Secp256r1::signature_from_der_low_s, P256_ORDER),
        (Secp256k1::signature_from_der_low_s, K256_ORDER),
    ];
    for (from_der, order) in curves {
        let one = der_integer(&[0x01]);
        let mut unit_scalars = [0u8; 64];
        unit_scalars[31] = 1;
        unit_scalars[63] = 1;
        assert_eq!(from_der(&der_sequence(&one, &one)).unwrap(), unit_scalars);

        let order_integer = encode_der_uint(&order);
        let long_form_sequence = [&[0x30, 0x81, 0x06], &one[..], &one].concat();
        let long_form_integer = der_sequence(&[0x02, 0x81, 0x01, 0x01], &one);
        for (malformed, why) in [
            (der_sequence(&der_integer(&[0x00]), &one), "r = 0"),
            (der_sequence(&one, &der_integer(&[0x00])), "s = 0"),
            (der_sequence(&order_integer, &one), "r = order"),
            (der_sequence(&one, &order_integer), "s = order"),
            (
                der_sequence(&encode_der_uint(&[0xFF; 32]), &one),
                "r > order",
            ),
            (
                der_sequence(&one, &encode_der_uint(&[0xFF; 32])),
                "s > order",
            ),
            (der_sequence(&der_integer(&[0x81]), &one), "negative r"),
            (der_sequence(&one, &der_integer(&[0x81])), "negative s"),
            (der_sequence(&der_integer(&[0x00, 0x01]), &one), "padded r"),
            (der_sequence(&one, &der_integer(&[0x00, 0x01])), "padded s"),
            (long_form_sequence, "long-form SEQUENCE length"),
            (long_form_integer, "long-form INTEGER length"),
        ] {
            assert!(
                matches!(
                    from_der(&malformed),
                    Err(SignatureError::VerificationFailed(_))
                ),
                "{why}"
            );
        }
    }
}

#[test]
fn verify_rejects_a_compact_tagged_key_parsed_from_the_wire() {
    /// `x` of the NIST P-256 base point `G` (SP 800-186 §3.2.1.3).
    const P256_GX: [u8; 32] = [
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
        0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98,
        0xC2, 0x96,
    ];
    fn retagged(key: &Verfer<'_>, tag: u8) -> Verfer<'static> {
        let mut raw = key.raw().to_vec();
        raw[0] = tag;
        let qb64 = MatterBuilder::new()
            .with_code(*key.code())
            .with_raw(raw)
            .unwrap()
            .build()
            .unwrap()
            .to_qb64b();
        MatterBuilder::new()
            .from_qualified_base64(qb64)
            .unwrap()
            .narrow()
            .unwrap()
    }

    // The compact form fixes the sign of `y`, so it names the signer's own
    // key for only about half of all scalars; eight cover both halves.
    for scalar in 1..=8 {
        let mut seed = [0u8; 32];
        seed[31] = scalar;
        let signer = |code| {
            MatterBuilder::new()
                .with_code(code)
                .with_raw(seed.to_vec())
                .unwrap()
                .build()
                .unwrap()
        };
        let r1 = KeyPair::<Secp256r1>::from_seed(&signer(SeedCode::ECDSA256r1Seed)).unwrap();
        let k1 = KeyPair::<Secp256k1>::from_seed(&signer(SeedCode::ECDSA256k1Seed)).unwrap();
        for (key, cigar) in [
            (
                r1.verfer(VerKeyCode::ECDSA256r1N).unwrap(),
                r1.sign(b"m").unwrap(),
            ),
            (
                r1.verfer(VerKeyCode::ECDSA256r1).unwrap(),
                r1.sign(b"m").unwrap(),
            ),
            (
                k1.verfer(VerKeyCode::ECDSA256k1).unwrap(),
                k1.sign(b"m").unwrap(),
            ),
        ] {
            verify(&retagged(&key, key.raw()[0]), b"m", &cigar).unwrap();
            assert!(matches!(
                verify(&retagged(&key, 0x05), b"m", &cigar),
                Err(VerificationError::Signature(
                    SignatureError::VerificationFailed(_)
                ))
            ));
        }
        if scalar == 1 {
            assert_eq!(
                r1.verfer(VerKeyCode::ECDSA256r1).unwrap().raw()[1..],
                P256_GX
            );
        }
    }
}

#[test]
fn secp256k1_normalizes_high_s_der_and_sec1_points_reject_off_curve() {
    let seed = seed_primitive(SeedCode::ECDSA256k1Seed, 0x52);
    let kp = KeyPair::<Secp256k1>::from_seed(&seed).unwrap();
    let verfer = kp.verfer(VerKeyCode::ECDSA256k1).unwrap();
    let payload = b"secp256k1-external-hsm-payload";

    let canonical_cigar = kp.sign(payload).unwrap();
    let low_raw: [u8; 64] = canonical_cigar.raw().try_into().unwrap();
    let r_bytes: [u8; 32] = low_raw[..32].try_into().unwrap();
    let s_low: [u8; 32] = low_raw[32..].try_into().unwrap();
    let s_high = negate_mod_order(&K256_ORDER, &s_low);

    let der_high = encode_der_ecdsa_sig(&r_bytes, &s_high);
    let normalized = Secp256k1::signature_from_der_low_s(&der_high).unwrap();
    assert_eq!(normalized, low_raw);
    let built_cigar = SignatureAlgorithm::Secp256k1
        .cigar_from_raw(&normalized)
        .unwrap();
    verify(&verfer, payload, &built_cigar).unwrap();

    // SEC1 point conversions for both curves:
    for (compressed, is_p256) in [
        (
            KeyPair::<Secp256r1>::from_seed(&seed_primitive(SeedCode::ECDSA256r1Seed, 0x19))
                .unwrap()
                .verfer(VerKeyCode::ECDSA256r1)
                .unwrap()
                .raw()
                .to_vec(),
            true,
        ),
        (verfer.raw().to_vec(), false),
    ] {
        let coords: EcAffineCoords = if is_p256 {
            Secp256r1::public_key_affine_coords(&compressed).unwrap()
        } else {
            Secp256k1::public_key_affine_coords(&compressed).unwrap()
        };
        let expected_tag = if (coords.y[31] & 1) == 0 { 0x02 } else { 0x03 };
        assert_eq!(compressed[0], expected_tag);
        assert_eq!(&compressed[1..33], &coords.x);

        let mut uncompressed = Vec::with_capacity(65);
        uncompressed.push(0x04);
        uncompressed.extend_from_slice(&coords.x);
        uncompressed.extend_from_slice(&coords.y);

        let recompressed = if is_p256 {
            Secp256r1::compress_sec1_public_key(&uncompressed).unwrap()
        } else {
            Secp256k1::compress_sec1_public_key(&uncompressed).unwrap()
        };
        assert_eq!(&recompressed[..], compressed.as_slice());

        let from_affine = if is_p256 {
            Secp256r1::public_key_from_affine_coords(&coords.x, &coords.y).unwrap()
        } else {
            Secp256k1::public_key_from_affine_coords(&coords.x, &coords.y).unwrap()
        };
        assert_eq!(&from_affine[..], compressed.as_slice());

        // Off-curve point (`y[0] ^= 0x80` shifts `y` by `2^255`, never `y` or `p - y` mod `p`) MUST fail!
        let mut bad_y = coords.y;
        bad_y[0] ^= 0x80;
        let mut bad_uncompressed = Vec::with_capacity(65);
        bad_uncompressed.push(0x04);
        bad_uncompressed.extend_from_slice(&coords.x);
        bad_uncompressed.extend_from_slice(&bad_y);
        if is_p256 {
            assert!(Secp256r1::public_key_from_affine_coords(&coords.x, &bad_y).is_err());
            assert!(Secp256r1::compress_sec1_public_key(&bad_uncompressed).is_err());
            assert!(
                SignatureAlgorithm::Secp256r1
                    .verfer_from_raw(&[0x05; 33], KeyTransferability::Transferable)
                    .is_err()
            );
        } else {
            assert!(Secp256k1::public_key_from_affine_coords(&coords.x, &bad_y).is_err());
            assert!(Secp256k1::compress_sec1_public_key(&bad_uncompressed).is_err());
        }
    }
}

// ── 3. JWK Public-Key Codec & RFC 7638 / RFC 8037 / Ratified RFC 9964 (`AKP`) ─

#[test]
fn jwk_matches_rfc8037_ed25519_kat_and_roundtrips_ec_and_rfc9964_akp() {
    // Exact RFC 8037 Appendix A.3 Ed25519 JWK & thumbprint KAT:
    let rfc8037_json =
        r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
    let parsed_okp = PublicJwk::from_json_str(rfc8037_json).unwrap();
    assert_eq!(parsed_okp.jose_alg(), "EdDSA");
    assert_eq!(
        parsed_okp.to_canonical_json(),
        r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
    );
    assert_eq!(
        parsed_okp.thumbprint_sha256_b64url(),
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    );
    let ed_verfer = parsed_okp
        .to_verfer(KeyTransferability::Transferable)
        .unwrap();
    assert_eq!(*ed_verfer.code(), VerKeyCode::Ed25519);
    assert_eq!(PublicJwk::from_verfer(&ed_verfer).unwrap(), parsed_okp);

    // P-256 (`1AAI` / `1AAJ`) JWK round-trip and RFC 7638 canonical JSON ordering (`crv`, `kty`, `x`, `y`):
    let p256_kp =
        KeyPair::<Secp256r1>::from_seed(&seed_primitive(SeedCode::ECDSA256r1Seed, 0x41)).unwrap();
    let p256_verfer = p256_kp.verfer(VerKeyCode::ECDSA256r1N).unwrap();
    let p256_jwk = PublicJwk::from_verfer(&p256_verfer).unwrap();
    assert_eq!(p256_jwk.jose_alg(), "ES256");
    let p256_json = p256_jwk.to_canonical_json();
    assert!(p256_json.starts_with(r#"{"crv":"P-256","kty":"EC","x":"#));
    assert_eq!(PublicJwk::from_json_str(&p256_json).unwrap(), p256_jwk);
    assert_eq!(
        p256_jwk
            .to_verfer(KeyTransferability::NonTransferable)
            .unwrap(),
        p256_verfer
    );

    // Ratified RFC 9964 `AKP` ML-DSA-65 (`{"alg":"ML-DSA-65","kty":"AKP","pub":"..."}`):
    let mldsa_sk = MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &[0x65; 32]);
    let mldsa_verfer = SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65)
        .verfer_from_raw(
            mldsa_sk.verifying_key().as_bytes(),
            KeyTransferability::Transferable,
        )
        .unwrap();
    let mldsa_jwk = PublicJwk::from_verfer(&mldsa_verfer).unwrap();
    assert_eq!(mldsa_jwk.jose_alg(), "ML-DSA-65");
    let mldsa_json = mldsa_jwk.to_canonical_json();
    assert!(mldsa_json.starts_with(r#"{"alg":"ML-DSA-65","kty":"AKP","pub":"#));
    assert_eq!(PublicJwk::from_json_str(&mldsa_json).unwrap(), mldsa_jwk);
    assert_eq!(
        mldsa_jwk
            .to_verfer(KeyTransferability::Transferable)
            .unwrap(),
        mldsa_verfer
    );
}

/// A JWK of the RFC 9964 Appendix A examples, without its private member.
#[derive(serde::Deserialize)]
struct Rfc9964Jwk {
    /// The RFC 7638 thumbprint, as the RFC sets it.
    kid: String,
    alg: String,
    #[serde(rename = "pub")]
    public: String,
}

/// Thumbprints: RFC 8037 A.3 for Ed25519 and RFC 9964 Appendix A for ML-DSA. The `EC` ones are
/// Python `hashlib.sha256` over the canonical JSON of the RFC 7517 A.1 key and of the secp256k1
/// base point (SEC 2 §2.4.1).
#[test]
fn every_key_type_matches_its_thumbprint_known_answer_and_round_trips() {
    use VerKeyCode as V;

    let akp: Vec<Rfc9964Jwk> =
        serde_json::from_str(include_str!("fixtures/rfc9964_akp_jwks.json")).unwrap();
    let akp_codes = [
        (V::MlDsa44, V::MlDsa44N),
        (V::MlDsa65, V::MlDsa65N),
        (V::MlDsa87, V::MlDsa87N),
    ];
    assert_eq!(
        akp.iter().map(|jwk| jwk.alg.as_str()).collect::<Vec<_>>(),
        ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    );
    let classical = [
        (
            r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
            "EdDSA",
            (V::Ed25519, V::Ed25519N),
        ),
        (
            r#"{"crv":"P-256","kty":"EC","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}"#,
            "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s",
            "ES256",
            (V::ECDSA256r1, V::ECDSA256r1N),
        ),
        (
            r#"{"crv":"secp256k1","kty":"EC","x":"eb5mfvncu6xVoGKVzocLBwKb_NstzijZWfKBWxb4F5g","y":"SDradyajxGVdpPv8DhEIqP0XtEimhVQZnEfQj_sQ1Lg"}"#,
            "2JF8vg9etJzjFwZwmkvhBLLZ0bfMVVOPivYR5lFtcec",
            "ES256K",
            (V::ECDSA256k1, V::ECDSA256k1N),
        ),
    ]
    .map(|(json, thumbprint, alg, codes)| {
        (json.to_owned(), thumbprint.to_owned(), alg.to_owned(), codes)
    });
    let post_quantum = akp.into_iter().zip(akp_codes).map(|(jwk, codes)| {
        let json = format!(
            r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#,
            jwk.alg, jwk.public
        );
        (json, jwk.kid, jwk.alg, codes)
    });

    for (canonical, thumbprint, alg, (transferable, fixed)) in
        classical.into_iter().chain(post_quantum)
    {
        let jwk = PublicJwk::from_json_str(&canonical).unwrap();
        assert_eq!(jwk.jose_alg(), alg);
        assert_eq!(jwk.to_canonical_json(), canonical);
        assert_eq!(jwk.thumbprint_sha256_b64url(), thumbprint, "{alg}");
        for (transferability, code) in [
            (KeyTransferability::Transferable, transferable),
            (KeyTransferability::NonTransferable, fixed),
        ] {
            let verfer = jwk.to_verfer(transferability).unwrap();
            assert_eq!(*verfer.code(), code);
            assert_eq!(PublicJwk::from_verfer(&verfer).unwrap(), jwk);
        }
    }
}

#[test]
fn jwk_rejects_private_material_duplicate_keys_padding_and_off_curve_points() {
    // Private key material (`"d"` or `"priv"`) in a public JWK header MUST be rejected!
    let leaked_d = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
    assert!(matches!(
        PublicJwk::from_json_str(leaked_d),
        Err(JwkError::PrivateKeyMaterialRejected)
    ));
    let leaked_priv = r#"{"kty":"AKP","alg":"ML-DSA-65","pub":"AAAA","priv":"BBBB"}"#;
    assert!(matches!(
        PublicJwk::from_json_str(leaked_priv),
        Err(JwkError::PrivateKeyMaterialRejected)
    ));

    // Duplicate JSON member keys MUST be rejected (prevents JWK parser differential attacks)!
    let dup_key = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
    assert!(matches!(
        PublicJwk::from_json_str(dup_key),
        Err(JwkError::DuplicateField { .. })
    ));

    // Base64 padding `=` MUST be rejected (RFC 7515 / RFC 7517 base64url-no-pad)!
    let padded =
        r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo="}"#;
    assert!(PublicJwk::from_json_str(padded).is_err());

    // Extra public metadata (`"kid"`, `"use"`) is allowed and ignored for thumbprint computation:
    let with_kid = r#"{"kid":"key-1","use":"sig","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kty":"OKP","crv":"Ed25519"}"#;
    assert_eq!(
        PublicJwk::from_json_str(with_kid)
            .unwrap()
            .thumbprint_sha256_b64url(),
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    );

    // Ed25519 key round-trip check
    let ed_kp = KeyPair::<Ed25519>::from_seed_bytes(&[0x09; 32]);
    let ed_v = ed_kp.verfer(VerKeyCode::Ed25519).unwrap();
    let jwk = PublicJwk::from_verfer(&ed_v).unwrap();
    assert_eq!(
        jwk.to_verfer(KeyTransferability::Transferable).unwrap(),
        ed_v
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn sad_pather_roundtrips_qb64_and_qb2(
        segments in prop::collection::vec("[A-Za-z0-9_]{1,12}", 0..6),
        is_relative in any::<bool>(),
    ) {
        let root = if is_relative {
            PathRoot::Relative
        } else {
            PathRoot::Absolute
        };
        let built = Pather::from_parts_with(&segments, root, PathGrammar::SadPath).unwrap();
        let reparsed_b64: Matter<'static, PatherCode> = MatterBuilder::new()
            .from_qualified_base64(built.to_qb64b())
            .unwrap()
            .narrow()
            .unwrap();
        let reparsed_qb2: Matter<'static, PatherCode> = MatterBuilder::new()
            .from_qualified_binary(built.to_qb2().unwrap())
            .unwrap()
            .narrow()
            .unwrap();
        prop_assert_eq!(&reparsed_b64, &built);
        prop_assert_eq!(&reparsed_qb2, &built);
        prop_assert_eq!(reparsed_b64.relative_parts().unwrap(), segments);
    }
}
