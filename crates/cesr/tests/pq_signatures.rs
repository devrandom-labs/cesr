//! Post-quantum signatures (FIPS 204 ML-DSA, FIPS 205 SLH-DSA), strict low-S
//! ECDSA, and the validated key/signature/digest value types.
//!
//! Known-answer vectors: NIST ACVP-Server 3adf0837 (see
//! `scripts/nist_acvp_pq_extract.py`, which regenerates
//! `fixtures/nist_acvp_pq_vectors.json` byte-for-byte).
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test binary — unwrap and panic document the failing invariant"
)]

use bytes::Bytes;
use cesr::core::Diger;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::{IndexMode, IndexedSigCode};
use cesr::core::layout::{
    Ed25519SigSpec, MlDsa65KeySpec, MlDsa65SigSpec, MlDsa87KeySpec, MlDsa87SigSpec,
    PrimitiveCodeSpec, Secp256r1KeySpec, SlhDsaShake128sKeySpec, SlhDsaShake192sSigSpec,
    SlhDsaShake256sKeySpec, SlhDsaShake256sSigSpec,
};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode, SeedCode, SignatureCode, VerKeyCode};
use cesr::core::primitives::{Cigar, Siger, Verfer};
use cesr::crypto::{
    ByteLengthError, CompactVerifyingKey, DigestLengthError, DigestPrimitive, FixedBytes, KeyError,
    KeyPair, MaterialLengthError, MaterialVerifyError, MlDsaParameterSet, MlDsaSigningKey,
    Secp256k1, Secp256r1, SignatureAlgorithm, SignatureError, SignaturePrimitive,
    SigningKeyMaterial, SlhDsaParameterSet, SlhDsaSigningKey, VerificationError,
    VerifyingKeyMaterial, verify,
};
use k256::ecdsa::Signature as K256Signature;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use serde::Deserialize;

const ML_DSA: [MlDsaParameterSet; 2] = [MlDsaParameterSet::MlDsa65, MlDsaParameterSet::MlDsa87];
const SLH_DSA: [SlhDsaParameterSet; 3] = [
    SlhDsaParameterSet::Shake128s,
    SlhDsaParameterSet::Shake192s,
    SlhDsaParameterSet::Shake256s,
];

fn all_algorithms() -> Vec<SignatureAlgorithm> {
    let classical = [
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::Secp256k1,
        SignatureAlgorithm::Secp256r1,
    ];
    classical
        .into_iter()
        .chain(ML_DSA.map(SignatureAlgorithm::MlDsa))
        .chain(SLH_DSA.map(SignatureAlgorithm::SlhDsa))
        .collect()
}

fn hex(text: &str) -> Vec<u8> {
    ::hex::decode(text).unwrap()
}

fn ml_dsa_set(name: &str) -> MlDsaParameterSet {
    match name {
        "ML-DSA-65" => MlDsaParameterSet::MlDsa65,
        "ML-DSA-87" => MlDsaParameterSet::MlDsa87,
        other => panic!("unexpected parameter set {other}"),
    }
}

fn slh_dsa_set(name: &str) -> SlhDsaParameterSet {
    match name {
        "SLH-DSA-SHAKE-128s" => SlhDsaParameterSet::Shake128s,
        "SLH-DSA-SHAKE-192s" => SlhDsaParameterSet::Shake192s,
        "SLH-DSA-SHAKE-256s" => SlhDsaParameterSet::Shake256s,
        other => panic!("unexpected parameter set {other}"),
    }
}

#[derive(Deserialize)]
struct Vectors {
    ml_dsa_keygen: Vec<KeyGenVector>,
    ml_dsa_siggen: Vec<SigGenVector>,
    slh_dsa_keygen: Vec<KeyGenVector>,
    slh_dsa_siggen: Vec<SigGenVector>,
}

#[derive(Deserialize)]
struct KeyGenVector {
    parameter_set: String,
    seed: String,
    pk: String,
}

#[derive(Deserialize)]
struct SigGenVector {
    parameter_set: String,
    seed: Option<String>,
    pk: String,
    message: String,
    signature: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("fixtures/nist_acvp_pq_vectors.json")).unwrap()
}

// ── Known answers ──────────────────────────────────────────────────────

#[test]
fn ml_dsa_keygen_matches_nist_acvp() {
    let cases = vectors().ml_dsa_keygen;
    assert_eq!(cases.len(), 4);
    for case in cases {
        let seed: [u8; 32] = hex(&case.seed).try_into().unwrap();
        let key = MlDsaSigningKey::from_seed(ml_dsa_set(&case.parameter_set), &seed);
        assert_eq!(
            key.verifying_key().as_bytes(),
            &hex(&case.pk)[..],
            "{}",
            case.parameter_set
        );
    }
}

#[test]
fn ml_dsa_signatures_from_nist_acvp_verify_and_reject_tampering() {
    let cases = vectors().ml_dsa_siggen;
    assert_eq!(cases.len(), 2);
    for case in cases {
        let algorithm = SignatureAlgorithm::MlDsa(ml_dsa_set(&case.parameter_set));
        let (pk, message, signature) = (hex(&case.pk), hex(&case.message), hex(&case.signature));
        assert!(algorithm.verify(&pk, &message, &signature).is_ok());
        assert_tamper_rejected(algorithm, &pk, &message, &signature);
    }
}

#[test]
fn slh_dsa_keygen_matches_nist_acvp() {
    let cases = vectors().slh_dsa_keygen;
    assert_eq!(cases.len(), 6);
    for case in cases {
        let key = SlhDsaSigningKey::from_seed(slh_dsa_set(&case.parameter_set), &hex(&case.seed))
            .unwrap();
        assert_eq!(
            key.verifying_key().as_bytes(),
            &hex(&case.pk)[..],
            "{}",
            case.parameter_set
        );
    }
}

/// Deterministic SLH-DSA is a function of (seed, message): our signature is
/// NIST's signature, byte for byte.
#[test]
fn slh_dsa_deterministic_signatures_match_nist_acvp() {
    let cases = vectors().slh_dsa_siggen;
    assert_eq!(cases.len(), 3);
    for case in cases {
        let set = slh_dsa_set(&case.parameter_set);
        let key = SlhDsaSigningKey::from_seed(set, &hex(case.seed.as_deref().unwrap())).unwrap();
        assert_eq!(key.verifying_key().as_bytes(), &hex(&case.pk)[..]);
        let (message, expected) = (hex(&case.message), hex(&case.signature));
        let signature = key.sign_deterministic(&message).unwrap();
        assert_eq!(
            signature.as_bytes(),
            &expected[..],
            "{}",
            case.parameter_set
        );
        assert_tamper_rejected(
            SignatureAlgorithm::SlhDsa(set),
            &hex(&case.pk),
            &message,
            &expected,
        );
    }
}

/// Flipping one bit of the message, the key, or the signature's leading
/// commitment (ML-DSA c̃, SLH-DSA randomizer R) yields `Invalid`.
fn assert_tamper_rejected(
    algorithm: SignatureAlgorithm,
    pk: &[u8],
    signed: &[u8],
    signature: &[u8],
) {
    let flip = |bytes: &[u8], at: usize| {
        let mut tampered = bytes.to_vec();
        tampered[at] ^= 0x01;
        tampered
    };
    let message: &[u8] = if signed.is_empty() { &[0] } else { signed };
    assert!(
        algorithm.verify(pk, message, signature).is_ok(),
        "{algorithm:?} baseline"
    );
    for at in [0, message.len() / 2, message.len() - 1] {
        assert!(
            matches!(
                algorithm.verify(pk, &flip(message, at), signature),
                Err(SignatureError::Invalid)
            ),
            "{algorithm:?} message bit {at}"
        );
    }
    for at in [0, pk.len() - 1] {
        assert!(
            matches!(
                algorithm.verify(&flip(pk, at), message, signature),
                Err(SignatureError::Invalid)
            ),
            "{algorithm:?} key byte {at}"
        );
    }
    assert!(
        matches!(
            algorithm.verify(pk, message, &flip(signature, 0)),
            Err(SignatureError::Invalid)
        ),
        "{algorithm:?} signature byte 0"
    );
}

// ── Sign / verify round trips ──────────────────────────────────────────

#[test]
fn ml_dsa_sign_verify_round_trip_through_material_and_cesr() {
    for set in ML_DSA {
        let key = MlDsaSigningKey::generate(set).unwrap();
        let message = b"post-quantum key event";
        let hedged = key.sign(message).unwrap();
        let deterministic = key.sign_deterministic(message).unwrap();
        assert_eq!(deterministic, key.sign_deterministic(message).unwrap());
        assert_ne!(
            hedged, deterministic,
            "hedged signing must draw fresh randomness"
        );
        for signature in [&hedged, &deterministic] {
            key.verifying_key().verify(message, signature).unwrap();
            assert_tamper_rejected(
                signature.algorithm(),
                key.verifying_key().as_bytes(),
                message,
                signature.as_bytes(),
            );
        }
        assert_cesr_primitives_verify(key.verifying_key(), message, &hedged);
    }
}

#[test]
fn slh_dsa_sign_verify_round_trip_through_material_and_cesr() {
    for set in SLH_DSA {
        let key = SlhDsaSigningKey::generate(set).unwrap();
        let message = b"post-quantum key event";
        let hedged = key.sign(message).unwrap();
        let deterministic = key.sign_deterministic(message).unwrap();
        assert_eq!(deterministic, key.sign_deterministic(message).unwrap());
        assert_ne!(hedged, deterministic, "{set:?}");
        let material = VerifyingKeyMaterial::from(key.verifying_key());
        for signature in [&hedged, &deterministic] {
            material.verify(message, signature).unwrap();
        }
        assert_cesr_primitives_verify(&material, message, &hedged);
    }
}

/// A post-quantum key and signature carried as CESR primitives (`Verfer`,
/// `Cigar`, and an indexed `Siger`) verify through the code-driven entry point.
fn assert_cesr_primitives_verify(
    key: &VerifyingKeyMaterial,
    message: &[u8],
    signature: &SignaturePrimitive,
) {
    let algorithm = key.algorithm();
    let verfer: Verfer<'_> = MatterBuilder::new()
        .with_code(algorithm.verkey_code())
        .with_raw(key.as_bytes())
        .unwrap()
        .build()
        .unwrap();
    let cigar: Cigar<'_> = MatterBuilder::new()
        .with_code(algorithm.signature_code())
        .with_raw(signature.as_bytes())
        .unwrap()
        .build()
        .unwrap();
    verify(&verfer, message, &cigar).unwrap();
    for mode in [IndexMode::Both, IndexMode::CurrentOnly] {
        let siger = Siger::new(
            IndexerBuilder::new()
                .with_code(algorithm.indexed_code(mode))
                .with_index(2)
                .unwrap()
                .with_raw(signature.as_bytes())
                .unwrap(),
        );
        verify(&verfer, message, &siger).unwrap();
    }
    let Err(VerificationError::Signature(SignatureError::Invalid)) =
        verify(&verfer, b"another message", &cigar)
    else {
        panic!("{algorithm:?}: wrong message verified");
    };
}

#[test]
fn verify_rejects_a_signature_from_another_post_quantum_algorithm() {
    let key = MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &[3; 32]);
    let other = MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa87, &[3; 32]);
    let signature = other.sign_deterministic(b"m").unwrap();
    assert!(matches!(
        key.verifying_key().verify(b"m", &signature),
        Err(MaterialVerifyError::AlgorithmMismatch {
            key: SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            signature: SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
        })
    ));
}

// ── Structural rejection (RUSTSEC-2026-0077 class) ─────────────────────

/// ML-DSA signature `c̃ ‖ z ‖ h` (FIPS 204 Algorithm 26): `c̃` is λ/4 bytes,
/// and each of the `ℓ·256` coefficients of `z` is packed little-endian as
/// `u = γ1 − z` in 20 bits (γ1 = 2¹⁹). Verification rejects
/// `‖z‖∞ ≥ γ1 − β` (Algorithm 8), with β = τ·η: 49·4 = 196 for ML-DSA-65 and
/// 60·2 = 120 for ML-DSA-87 (Table 1; libcrux-ml-dsa 0.0.13
/// `constants.rs`, `ml_dsa_generic.rs` verify).
struct ResponseLayout {
    set: MlDsaParameterSet,
    commitment_len: usize,
    coefficients: usize,
    beta: u32,
}

const RESPONSE_LAYOUTS: [ResponseLayout; 2] = [
    ResponseLayout {
        set: MlDsaParameterSet::MlDsa65,
        commitment_len: 48,
        coefficients: 5 * 256,
        beta: 196,
    },
    ResponseLayout {
        set: MlDsaParameterSet::MlDsa87,
        commitment_len: 64,
        coefficients: 7 * 256,
        beta: 120,
    },
];

const GAMMA1: u32 = 1 << 19;

fn pack_response_coefficient(signature: &mut [u8], commitment_len: usize, index: usize, u: u32) {
    for bit in 0..20 {
        let position = 20 * index + bit;
        let byte = &mut signature[commitment_len + position / 8];
        let mask = 1u8 << (position % 8);
        if (u >> bit) & 1 == 1 {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

/// The first and last coefficients of `z`, packed at `|z| = γ1 − β` from
/// either side, are rejected by the norm bound; one step inside the bound
/// passes it and fails only the commitment check. `u = 0` (`z = γ1`) is the
/// RUSTSEC-2026-0077 overflow class.
#[test]
fn ml_dsa_response_norm_bound_is_exact_at_both_signs_and_both_ends() {
    for layout in RESPONSE_LAYOUTS {
        let key = MlDsaSigningKey::from_seed(layout.set, &[9; 32]);
        let signature = key.sign_deterministic(b"gamma").unwrap();
        let beta = layout.beta;
        // (packed u, whether |z| = |γ1 − u| reaches the γ1 − β bound)
        let cases = [
            (0, true),
            (beta, true),
            (2 * GAMMA1 - beta, true),
            (beta + 1, false),
            (2 * GAMMA1 - beta - 1, false),
        ];
        for index in [0, layout.coefficients - 1] {
            for (u, beyond_bound) in cases {
                let mut forged = signature.as_bytes().to_vec();
                pack_response_coefficient(&mut forged, layout.commitment_len, index, u);
                let verdict = SignatureAlgorithm::MlDsa(layout.set).verify(
                    key.verifying_key().as_bytes(),
                    b"gamma",
                    &forged,
                );
                let rejected_as_expected = if beyond_bound {
                    matches!(verdict, Err(SignatureError::ResponseNormExceeded))
                } else {
                    matches!(verdict, Err(SignatureError::Invalid))
                };
                assert!(
                    rejected_as_expected,
                    "{:?} coefficient {index} u={u}: {verdict:?}",
                    layout.set
                );
            }
        }
        assert!(
            SignatureAlgorithm::MlDsa(layout.set)
                .verify(
                    key.verifying_key().as_bytes(),
                    b"gamma",
                    signature.as_bytes()
                )
                .is_ok()
        );
    }
}

/// The hint's last `k` bytes are cumulative positions bounded by ω
/// (FIPS 204 Algorithm 21); a count above ω is malformed.
#[test]
fn ml_dsa_malformed_hint_is_a_typed_rejection() {
    for set in ML_DSA {
        let key = MlDsaSigningKey::from_seed(set, &[5; 32]);
        let mut signature = key.sign_deterministic(b"hint").unwrap().as_bytes().to_vec();
        *signature.last_mut().unwrap() = u8::MAX;
        assert!(
            matches!(
                SignatureAlgorithm::MlDsa(set).verify(
                    key.verifying_key().as_bytes(),
                    b"hint",
                    &signature
                ),
                Err(SignatureError::MalformedHint)
            ),
            "{set:?}"
        );
    }
}

/// A valid public key for `algorithm`, so length checks are the only failure.
fn valid_key(algorithm: SignatureAlgorithm) -> Vec<u8> {
    match algorithm {
        SignatureAlgorithm::Ed25519 => KeyPair::<cesr::crypto::Ed25519>::generate()
            .unwrap()
            .verfer(VerKeyCode::Ed25519)
            .unwrap()
            .raw()
            .to_vec(),
        SignatureAlgorithm::Secp256k1 => KeyPair::<Secp256k1>::generate()
            .unwrap()
            .verfer(VerKeyCode::ECDSA256k1)
            .unwrap()
            .raw()
            .to_vec(),
        SignatureAlgorithm::Secp256r1 => KeyPair::<Secp256r1>::generate()
            .unwrap()
            .verfer(VerKeyCode::ECDSA256r1)
            .unwrap()
            .raw()
            .to_vec(),
        SignatureAlgorithm::MlDsa(set) => MlDsaSigningKey::from_seed(set, &[1; 32])
            .verifying_key()
            .as_bytes()
            .to_vec(),
        SignatureAlgorithm::SlhDsa(set) => {
            SlhDsaSigningKey::from_seed(set, &vec![1; set.seed_len()])
                .unwrap()
                .verifying_key()
                .as_bytes()
                .to_vec()
        }
    }
}

#[test]
fn wrong_length_keys_and_signatures_are_typed_rejections() {
    for algorithm in all_algorithms() {
        let key = valid_key(algorithm);
        let (key_len, sig_len) = (algorithm.public_key_len(), algorithm.signature_len());
        assert_eq!(key.len(), key_len, "{algorithm:?}");
        for wrong in [key_len - 1, key_len + 1] {
            let mut resized = key.clone();
            resized.resize(wrong, 0);
            assert!(
                matches!(
                    algorithm.verify(&resized, b"m", &vec![0; sig_len]),
                    Err(SignatureError::InvalidPublicKeyLength { expected, actual })
                        if expected == key_len && actual == wrong
                ),
                "{algorithm:?} key of {wrong} bytes"
            );
        }
        for wrong in [0, sig_len - 1, sig_len + 1] {
            assert!(
                matches!(
                    algorithm.verify(&key, b"m", &vec![0; wrong]),
                    Err(SignatureError::InvalidSignatureLength { expected, actual })
                        if expected == sig_len && actual == wrong
                ),
                "{algorithm:?} signature of {wrong} bytes"
            );
        }
    }
}

// ── Low-S ECDSA ────────────────────────────────────────────────────────

fn messages() -> impl Iterator<Item = Vec<u8>> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    (0..64).map(move |i| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = usize::try_from(state % 97).unwrap() + i % 2;
        state
            .to_le_bytes()
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    })
}

fn cigar(code: SignatureCode, raw: &[u8]) -> Cigar<'_> {
    MatterBuilder::new()
        .with_code(code)
        .with_raw(raw)
        .unwrap()
        .build()
        .unwrap()
}

#[test]
fn secp256r1_signs_low_s_and_rejects_the_high_s_twin() {
    let key = KeyPair::<Secp256r1>::generate().unwrap();
    let verfer = key.verfer(VerKeyCode::ECDSA256r1).unwrap();
    let raw_key = P256VerifyingKey::from_sec1_bytes(verfer.raw()).unwrap();
    assert_eq!(verfer.raw().len(), Secp256r1KeySpec::RAW_BYTES);
    for message in messages() {
        let signed = key.sign(&message).unwrap();
        let signature = P256Signature::from_slice(signed.raw()).unwrap();
        assert!(signature.normalize_s().is_none(), "signer emitted high-S");
        verify(&verfer, &message, &signed).unwrap();

        let twin = P256Signature::from_scalars(signature.r(), -signature.s()).unwrap();
        raw_key.verify(&message, &twin).unwrap();
        let twin_bytes = twin.to_bytes();
        assert!(matches!(
            verify(
                &verfer,
                &message,
                &cigar(SignatureCode::ECDSA256r1Sig, &twin_bytes)
            ),
            Err(VerificationError::Signature(SignatureError::HighS))
        ));
    }
}

#[test]
fn secp256k1_signs_low_s_and_rejects_the_high_s_twin() {
    let key = KeyPair::<Secp256k1>::generate().unwrap();
    let verfer = key.verfer(VerKeyCode::ECDSA256k1).unwrap();
    for message in messages() {
        let signed = key.sign(&message).unwrap();
        let signature = K256Signature::from_slice(signed.raw()).unwrap();
        assert!(signature.normalize_s().is_none(), "signer emitted high-S");
        verify(&verfer, &message, &signed).unwrap();

        let twin = K256Signature::from_scalars(signature.r(), -signature.s()).unwrap();
        let twin_bytes = twin.to_bytes();
        assert!(matches!(
            verify(
                &verfer,
                &message,
                &cigar(SignatureCode::ECDSA256k1Sig, &twin_bytes)
            ),
            Err(VerificationError::Signature(SignatureError::HighS))
        ));
    }
}

// ── Value types ────────────────────────────────────────────────────────

#[test]
fn value_types_fit_their_stack_budget() {
    const fn copy<T: Copy>() {}
    copy::<CompactVerifyingKey>();
    copy::<DigestPrimitive>();
    assert!(
        size_of::<VerifyingKeyMaterial>() <= 80,
        "{}",
        size_of::<VerifyingKeyMaterial>()
    );
    assert!(
        size_of::<SignaturePrimitive>() <= 80,
        "{}",
        size_of::<SignaturePrimitive>()
    );
    assert_eq!(
        size_of::<FixedBytes<{ SlhDsaShake256sSigSpec::RAW_BYTES }>>(),
        size_of::<Bytes>()
    );
}

#[test]
fn algorithm_codes_and_lengths_round_trip() {
    for algorithm in all_algorithms() {
        assert_eq!(
            SignatureAlgorithm::from_verkey(algorithm.verkey_code()),
            Some(algorithm)
        );
        assert_eq!(
            SignatureAlgorithm::from_signature_code(algorithm.signature_code()),
            Some(algorithm)
        );
        for mode in [IndexMode::Both, IndexMode::CurrentOnly] {
            let code = algorithm.indexed_code(mode);
            assert_eq!(code.mode(), mode);
            assert_eq!(SignatureAlgorithm::from_indexed_code(code), Some(algorithm));
            assert_eq!(code.raw_size(), algorithm.signature_len());
        }
    }
    assert_eq!(SignatureAlgorithm::from_verkey(VerKeyCode::MlDsa44), None);
    assert_eq!(
        SignatureAlgorithm::from_indexed_code(IndexedSigCode::Ed448Big),
        None
    );
    assert_eq!(
        SignatureAlgorithm::Ed25519.signature_len(),
        Ed25519SigSpec::RAW_BYTES
    );
    assert_eq!(
        MlDsaParameterSet::MlDsa65.public_key_len(),
        MlDsa65KeySpec::RAW_BYTES
    );
    assert_eq!(
        MlDsaParameterSet::MlDsa87.public_key_len(),
        MlDsa87KeySpec::RAW_BYTES
    );
    assert_eq!(
        MlDsaParameterSet::MlDsa65.signature_len(),
        MlDsa65SigSpec::RAW_BYTES
    );
    assert_eq!(
        MlDsaParameterSet::MlDsa87.signature_len(),
        MlDsa87SigSpec::RAW_BYTES
    );
    assert_eq!(
        SlhDsaParameterSet::Shake128s.public_key_len(),
        SlhDsaShake128sKeySpec::RAW_BYTES
    );
    assert_eq!(
        SlhDsaParameterSet::Shake256s.public_key_len(),
        SlhDsaShake256sKeySpec::RAW_BYTES
    );
    assert_eq!(
        SlhDsaParameterSet::Shake192s.signature_len(),
        SlhDsaShake192sSigSpec::RAW_BYTES
    );
}

#[test]
fn seed_lengths_and_non_transferable_codes_match_the_code_tables() {
    for (algorithm, seed_code) in [
        (SignatureAlgorithm::Ed25519, SeedCode::Ed25519Seed),
        (SignatureAlgorithm::Secp256k1, SeedCode::ECDSA256k1Seed),
        (SignatureAlgorithm::Secp256r1, SeedCode::ECDSA256r1Seed),
        (
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            SeedCode::MlDsa65Seed,
        ),
        (
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            SeedCode::MlDsa87Seed,
        ),
        (
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
            SeedCode::SlhDsaShake128sSeed,
        ),
        (
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s),
            SeedCode::SlhDsaShake192sSeed,
        ),
        (
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s),
            SeedCode::SlhDsaShake256sSeed,
        ),
    ] {
        assert_eq!(
            algorithm.seed_len(),
            seed_code.raw_size().unwrap(),
            "{algorithm:?}"
        );
        let nontransferable = algorithm.nontransferable_verkey_code();
        assert!(nontransferable.is_non_transferable(), "{algorithm:?}");
        assert!(
            !algorithm.verkey_code().is_non_transferable(),
            "{algorithm:?}"
        );
        assert_eq!(
            SignatureAlgorithm::from_verkey(nontransferable),
            Some(algorithm)
        );
    }
}

#[test]
fn material_construction_validates_length_and_adopts_buffers() {
    for algorithm in all_algorithms() {
        let key_len = algorithm.public_key_len();
        assert_eq!(
            VerifyingKeyMaterial::from_raw(algorithm, &vec![1; key_len - 1]),
            Err(MaterialLengthError {
                algorithm,
                expected: key_len,
                actual: key_len - 1
            })
        );
        let key = VerifyingKeyMaterial::from_raw(algorithm, &vec![1; key_len]).unwrap();
        assert_eq!(
            (key.algorithm(), key.as_bytes()),
            (algorithm, &vec![1; key_len][..])
        );

        let sig_len = algorithm.signature_len();
        assert_eq!(
            SignaturePrimitive::from_bytes(algorithm, Bytes::from(vec![0; sig_len + 1])),
            Err(MaterialLengthError {
                algorithm,
                expected: sig_len,
                actual: sig_len + 1
            })
        );
        let buffer = Bytes::from(vec![7; sig_len]);
        let signature = SignaturePrimitive::from_bytes(algorithm, buffer.clone()).unwrap();
        assert_eq!(signature.algorithm(), algorithm);
        let shares_buffer = signature.as_bytes().as_ptr() == buffer.as_ptr();
        let inline = matches!(
            algorithm,
            SignatureAlgorithm::Ed25519
                | SignatureAlgorithm::Secp256k1
                | SignatureAlgorithm::Secp256r1
        );
        assert_eq!(
            shares_buffer, !inline,
            "{algorithm:?}: post-quantum signatures adopt the buffer"
        );
    }
    assert_eq!(
        FixedBytes::<4>::copy_from_slice(&[0; 3]),
        Err(ByteLengthError {
            expected: 4,
            actual: 3
        })
    );
}

#[test]
fn digest_primitive_matches_diger_for_every_algorithm() {
    let codes = [
        DigestCode::Blake3_256,
        DigestCode::Blake2b_256,
        DigestCode::Blake2s_256,
        DigestCode::SHA3_256,
        DigestCode::SHA2_256,
        DigestCode::Blake3_512,
        DigestCode::Blake2b_512,
        DigestCode::SHA3_512,
        DigestCode::SHA2_512,
    ];
    for code in codes {
        let digest = DigestPrimitive::compute(code, b"cesr");
        assert_eq!(digest.code(), code);
        assert_eq!(digest.as_bytes().len(), DigestPrimitive::output_len(code));
        assert_eq!(
            digest.as_bytes(),
            Diger::digest(code, b"cesr").unwrap().raw()
        );
        assert_eq!(
            DigestPrimitive::from_raw(code, digest.as_bytes()),
            Ok(digest)
        );
        assert_eq!(
            DigestPrimitive::from_raw(code, &digest.as_bytes()[1..]),
            Err(DigestLengthError {
                code,
                expected: DigestPrimitive::output_len(code),
                actual: DigestPrimitive::output_len(code) - 1
            })
        );
    }
    assert_eq!(
        DigestPrimitive::compute(DigestCode::Blake3_256, b"").as_bytes(),
        &hex("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")[..]
    );
}

#[test]
fn slh_dsa_seed_length_is_validated() {
    let Err(cesr::crypto::KeyError::InvalidSeedLength {
        expected: 72,
        actual: 71,
    }) = SlhDsaSigningKey::from_seed(SlhDsaParameterSet::Shake192s, &[0; 71])
    else {
        panic!("short SLH-DSA seed accepted");
    };
}

// ── Runtime-selected signing keys ──────────────────────────────────────

/// Every algorithm's key derives deterministically from its seed, and its
/// indexed signatures verify under both of its verification-key codes.
#[test]
fn signing_key_material_signs_for_every_algorithm_from_its_seed() {
    let message = b"key event";
    for algorithm in all_algorithms() {
        let seed: Vec<u8> = (1..=algorithm.seed_len())
            .map(|i| u8::try_from(i).unwrap())
            .collect();
        let key = SigningKeyMaterial::from_seed(algorithm, &seed).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        let again = SigningKeyMaterial::from_seed(algorithm, &seed).unwrap();
        for code in [
            algorithm.verkey_code(),
            algorithm.nontransferable_verkey_code(),
        ] {
            let verfer = key.verfer(code).unwrap();
            assert_eq!(verfer.to_qb64(), again.verfer(code).unwrap().to_qb64());
            assert_eq!(verfer.raw().len(), algorithm.public_key_len());
            for mode in [IndexMode::Both, IndexMode::CurrentOnly] {
                let siger = key.sign_indexed(message, 3, mode).unwrap();
                assert_eq!(siger.code(), algorithm.indexed_code(mode));
                assert_eq!(siger.index(), 3);
                verify(&verfer, message, &siger).unwrap();
                let Err(VerificationError::Signature(SignatureError::Invalid)) =
                    verify(&verfer, b"another event", &siger)
                else {
                    panic!("{algorithm:?}: a signature verified another message");
                };
            }
        }
    }
}

/// Every algorithm's indexed signature has the shape a wire-decoded `Siger`
/// has (no attached verification key), so a freshly signed `Siger` equals its
/// own decoding; classical signatures stay byte-identical to `KeyPair`'s.
#[test]
fn signing_key_material_sigers_match_their_wire_decoding() {
    let message = b"wire-shaped siger";
    for algorithm in all_algorithms() {
        let seed = vec![9; algorithm.seed_len()];
        let key = SigningKeyMaterial::from_seed(algorithm, &seed).unwrap();
        for mode in [IndexMode::Both, IndexMode::CurrentOnly] {
            for index in [0, 1, 63, 64] {
                let siger = key.sign_indexed(message, index, mode).unwrap();
                assert!(siger.verfer().is_none(), "{algorithm:?} {mode:?} {index}");
                let qb64 = siger.to_qb64();
                let (indexer, consumed) = IndexerBuilder::new().from_qb64(qb64.as_bytes()).unwrap();
                assert_eq!(consumed, qb64.len());
                assert_eq!(siger, Siger::new(indexer), "{algorithm:?} {mode:?} {index}");
            }
        }
        if algorithm == SignatureAlgorithm::Ed25519 {
            let keypair = KeyPair::<cesr::crypto::Ed25519>::from_seed_bytes(
                seed.as_slice().try_into().unwrap(),
            );
            let expected = keypair.sign_indexed(message, 2, IndexMode::Both).unwrap();
            let siger = key.sign_indexed(message, 2, IndexMode::Both).unwrap();
            assert_eq!(siger.code(), expected.code());
            assert_eq!(siger.raw(), expected.raw());
        }
    }
}

#[test]
fn signing_key_material_rejects_bad_seeds_and_foreign_codes() {
    for algorithm in all_algorithms() {
        let expected = algorithm.seed_len();
        for actual in [0, expected - 1, expected + 1] {
            assert!(
                matches!(
                    SigningKeyMaterial::from_seed(algorithm, &vec![7; actual]),
                    Err(KeyError::InvalidSeedLength { expected: e, actual: a })
                        if (e, a) == (expected, actual)
                ),
                "{algorithm:?} seed of {actual} bytes"
            );
        }
        let key = SigningKeyMaterial::from_seed(algorithm, &vec![7; expected]).unwrap();
        let foreign = if algorithm == SignatureAlgorithm::Ed25519 {
            VerKeyCode::ECDSA256k1
        } else {
            VerKeyCode::Ed25519
        };
        assert!(matches!(
            key.verfer(foreign),
            Err(KeyError::VerKeyCodeMismatch { algorithm: a, code }) if a == algorithm && code == foreign
        ));
    }
    for algorithm in [SignatureAlgorithm::Secp256k1, SignatureAlgorithm::Secp256r1] {
        for scalar in [[0u8; 32], [0xff; 32]] {
            assert!(
                matches!(
                    SigningKeyMaterial::from_seed(algorithm, &scalar),
                    Err(KeyError::InvalidSeedBytes(_))
                ),
                "{algorithm:?} {scalar:?}"
            );
        }
    }
}
