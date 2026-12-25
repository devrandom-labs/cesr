#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{format, string::String, string::ToString};

use crate::core::matter::code::{DigestCode, VerKeyCode};
use crate::core::matter::error::{MatterBuildError, ValidationError};
use crate::crypto::algo::SignatureAlgorithm;

/// Errors arising from signing or signature verification operations.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    /// The underlying cryptographic signing operation failed.
    #[error("signing failed: {0}")]
    SigningFailed(String),
    /// The raw signature byte slice has an unexpected length.
    #[error("invalid signature bytes: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The signature is cryptographically invalid: it does not match the key
    /// and data. This is the expected negative outcome of verification (the
    /// former `Ok(false)`), kept out of the success channel so `is_ok()` cannot
    /// mistake a forgery for a valid signature.
    #[error("signature is invalid: does not match key and data")]
    Invalid,
    /// Verification could not be attempted because the verifying key or
    /// signature material is malformed (e.g. not a valid curve point, or an
    /// ECDSA scalar out of range).
    #[error("verification failed: {0}")]
    VerificationFailed(String),
    /// The signature's CESR code does not belong to the verifying key pair's
    /// algorithm (e.g. verifying a secp256k1 signature with an Ed25519 key).
    /// Covers both non-indexed (`Cigar`) and indexed (`Siger`) signatures.
    #[error("signature code {actual} does not match key pair algorithm {expected}")]
    CodeMismatch {
        /// The verifying algorithm's name (e.g. `"Ed25519"`).
        expected: String,
        /// The actual signature code found on the signature primitive.
        actual: String,
    },
    /// The raw public key has an unexpected length for its algorithm.
    #[error("invalid public key bytes: expected {expected} bytes, got {actual}")]
    InvalidPublicKeyLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// An ECDSA signature whose `s` exceeds half the group order. Its twin
    /// `(r, n − s)` verifies the same message, so accepting both makes
    /// signatures malleable; verification is strict and accepts low-S only.
    #[error("ECDSA signature is not in low-S form")]
    HighS,
    /// The hint vector of an ML-DSA signature does not decode (FIPS 204
    /// `HintBitUnpack` rejects it).
    #[error("ML-DSA signature hint is malformed")]
    MalformedHint,
    /// The ML-DSA signer response `z` has an infinity norm of at least
    /// `γ1 − β` (FIPS 204 Algorithm 8 step 13; RUSTSEC-2026-0077).
    #[error("ML-DSA signer response exceeds its norm bound")]
    ResponseNormExceeded,
    /// An ML-DSA context string longer than 255 bytes.
    #[error("ML-DSA context string exceeds 255 bytes")]
    ContextTooLong,
    /// ML-DSA signing exhausted its bounded rejection-sampling attempts.
    #[error("ML-DSA signing exhausted its rejection-sampling attempts")]
    RejectionSamplingExhausted,
    /// SLH-DSA signing failed (its randomness source failed).
    #[error("SLH-DSA signing failed: {0}")]
    SlhDsaSigningFailed(&'static str),
    /// OS randomness was unavailable for a hedged signature.
    /// Display-only payload: `rand_core::Error` implements the `Error` trait
    /// only under `std`, so it cannot be a `#[source]` in `no_std` builds.
    #[error("signing randomness unavailable: {0}")]
    Randomness(rand_core::Error),
}

/// Errors arising from key generation or construction from a seed.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The raw seed byte slice has an unexpected length.
    #[error("invalid seed bytes: expected {expected} bytes, got {actual}")]
    InvalidSeedLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The seed bytes cannot be interpreted as a valid private key.
    #[error("invalid seed bytes: {0}")]
    InvalidSeedBytes(String),
    /// The CESR seed code does not match the expected algorithm.
    #[error("invalid seed code: expected {expected}, got {actual}")]
    InvalidSeedCode {
        /// Expected CESR seed code name.
        expected: String,
        /// Actual CESR seed code name found.
        actual: String,
    },
    /// The public key bytes cannot be parsed as a valid key for this algorithm.
    #[error("invalid public key bytes: {0}")]
    InvalidPublicKey(String),
    /// OS or algorithm key generation failed.
    #[error("key generation failed: {0}")]
    GenerationFailed(String),
    /// Building a CESR primitive from key material failed.
    #[error("key build failed: {0}")]
    BuildFailed(String),
    /// A verification-key code belongs to another algorithm than the key.
    #[error("verification-key code {code:?} does not belong to {algorithm:?}")]
    VerKeyCodeMismatch {
        /// The key's algorithm.
        algorithm: SignatureAlgorithm,
        /// The rejected code.
        code: VerKeyCode,
    },
}

/// Errors arising from digest computation.
#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    /// Building the CESR digest primitive failed.
    #[error("digest build failed: {0}")]
    BuildFailed(String),
}

/// Error produced when a verification key code and signature code are incompatible.
#[derive(Debug, thiserror::Error)]
pub enum CodeMismatchError {
    /// The verkey algorithm does not match the signature algorithm.
    #[error("verkey code {verkey} incompatible with signature code {signature}")]
    IncompatibleCodes {
        /// CESR verkey code name.
        verkey: String,
        /// CESR signature code name.
        signature: String,
    },
}

/// Error returned by signature verification.
///
/// The verifying-key algorithm may be unavailable, the CESR codes may be
/// incompatible ([`CodeMismatchError`]), or the cryptographic check may fail
/// ([`SignatureError`]).
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    /// The cryptographic verification failed or the key/signature bytes were malformed.
    #[error(transparent)]
    Signature(#[from] SignatureError),

    /// The signature's CESR code does not belong to the verifying key's algorithm.
    #[error(transparent)]
    CodeMismatch(#[from] CodeMismatchError),

    /// The key has a recognized CESR code but this crate has no verifier for it.
    #[error("verification algorithm for {verkey:?} is unavailable")]
    UnsupportedAlgorithm {
        /// CESR verifying-key code that cannot be verified here.
        verkey: VerKeyCode,
    },
}

/// Raw bytes whose length does not match the type that must hold them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected exactly {expected} bytes, got {actual}")]
pub struct ByteLengthError {
    /// Length the type requires.
    pub expected: usize,
    /// Length received.
    pub actual: usize,
}

/// Raw digest bytes whose length does not match their digest algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{code:?} digest must be {expected} bytes, got {actual}")]
pub struct DigestLengthError {
    /// Digest algorithm the bytes were offered as.
    pub code: DigestCode,
    /// Length the algorithm produces.
    pub expected: usize,
    /// Length received.
    pub actual: usize,
}

/// Raw key or signature bytes offered for an algorithm with another length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{algorithm:?} material must be {expected} bytes, got {actual}")]
pub struct MaterialLengthError {
    /// Algorithm the bytes were offered as.
    pub algorithm: SignatureAlgorithm,
    /// Length the algorithm requires.
    pub expected: usize,
    /// Length received.
    pub actual: usize,
}

/// Failure verifying a [`SignaturePrimitive`](crate::crypto::SignaturePrimitive)
/// against a [`VerifyingKeyMaterial`](crate::crypto::VerifyingKeyMaterial).
#[derive(Debug, thiserror::Error)]
pub enum MaterialVerifyError {
    /// The key and the signature belong to different algorithms.
    #[error("{signature:?} signature cannot be verified with a {key:?} key")]
    AlgorithmMismatch {
        /// Algorithm of the verifying key.
        key: SignatureAlgorithm,
        /// Algorithm of the signature.
        signature: SignatureAlgorithm,
    },
    /// The cryptographic check failed or the key bytes were malformed.
    #[error(transparent)]
    Signature(#[from] SignatureError),
}

/// Failure verifying an indexed signature against a key list: either the signature's
/// index addressed no key, or the cryptographic check failed.
#[derive(Debug, thiserror::Error)]
pub enum IndexedVerifyError {
    /// The signature's key-index is beyond the end of the key list.
    #[error("signature index {index} out of range for {key_count} keys")]
    IndexOutOfRange {
        /// The out-of-range index carried by the signature.
        index: u32,
        /// The number of keys available to address.
        key_count: usize,
    },

    /// The resolved key did not verify the signature.
    #[error(transparent)]
    Verification(#[from] VerificationError),
}

/// Errors from salt construction and argon2id seed stretching.
#[derive(Debug, thiserror::Error)]
pub enum SaltError {
    /// The raw salt slice is not exactly [`SALT_LEN`](crate::crypto::salt::SALT_LEN) bytes.
    #[error("salt must be 16 bytes, got {actual}")]
    InvalidLength {
        /// Length of the rejected slice.
        actual: usize,
    },
    /// The qb64 primitive parsed, but its code is not `Salt128`.
    #[error("salt primitive code must be Salt128, got {actual}")]
    InvalidCode {
        /// Debug rendering of the rejected code.
        actual: String,
    },
    /// The qb64 text failed to parse as a CESR primitive.
    #[error(transparent)]
    Parse(#[from] MatterBuildError),
    /// The parsed primitive is not in the noncer code family.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// argon2 rejected the stretch parameters or failed to hash.
    /// Display-only payload: `argon2::Error` implements the `Error` trait
    /// only under `std`, so it cannot be a `#[source]` in `no_std` builds.
    #[error("argon2 stretch failed: {0}")]
    Stretch(argon2::Error),
    /// OS randomness was unavailable while generating a salt.
    #[error("salt generation failed: {0}")]
    Rng(String),
    /// The requested stretch output is shorter than
    /// [`SEED_LEN`](crate::crypto::salt::SEED_LEN) or longer than
    /// [`MAX_SEED_LEN`](crate::crypto::salt::MAX_SEED_LEN).
    #[error("stretched seed must be 32..=96 bytes, got {actual}")]
    SeedLength {
        /// The requested seed length.
        actual: usize,
    },
}

/// Errors from [`Salt::signing_key`](crate::crypto::salt::Salt::signing_key):
/// the stretch, then the key built from the stretched seed.
#[derive(Debug, thiserror::Error)]
pub enum SaltKeyError {
    /// The Argon2id stretch failed.
    #[error(transparent)]
    Salt(#[from] SaltError),
    /// The stretched seed is not a valid key for the algorithm.
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// Errors from decoding a 12-word mnemonic back into a
/// [`Salt`](crate::crypto::salt::Salt).
#[derive(Debug, thiserror::Error)]
pub enum MnemonicError {
    /// The phrase does not contain exactly 12 words.
    #[error("mnemonic must be exactly 12 words, got {actual}")]
    WordCount {
        /// Number of whitespace-separated words found.
        actual: usize,
    },
    /// A word is not in the BIP-39 English wordlist. Carries only the
    /// zero-based position — never the word itself, which is secret material.
    #[error("word at position {index} is not a BIP-39 English word")]
    UnknownWord {
        /// Zero-based position of the unrecognized word.
        index: usize,
    },
    /// All words are valid but the embedded 4-bit checksum does not match
    /// SHA-256 of the decoded entropy — a transcription error.
    #[error("mnemonic checksum mismatch")]
    Checksum,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_error_displays_signing_failed() {
        let err = SignatureError::SigningFailed("test".into());
        assert_eq!(err.to_string(), "signing failed: test");
    }

    #[test]
    fn signature_error_displays_invalid_length() {
        let err = SignatureError::InvalidSignatureLength {
            expected: 64,
            actual: 32,
        };
        assert!(err.to_string().contains("64"));
        assert!(err.to_string().contains("32"));
    }

    #[test]
    fn signature_error_displays_invalid() {
        let err = SignatureError::Invalid;
        assert_eq!(
            err.to_string(),
            "signature is invalid: does not match key and data"
        );
    }

    #[test]
    fn signature_error_displays_code_mismatch() {
        let err = SignatureError::CodeMismatch {
            expected: "Ed25519".into(),
            actual: "ECDSA256k1".into(),
        };
        assert_eq!(
            err.to_string(),
            "signature code ECDSA256k1 does not match key pair algorithm Ed25519"
        );
    }

    #[test]
    fn key_error_displays_invalid_seed_length() {
        let err = KeyError::InvalidSeedLength {
            expected: 32,
            actual: 16,
        };
        assert!(err.to_string().contains("32"));
        assert!(err.to_string().contains("16"));
    }

    #[test]
    fn code_mismatch_error_displays_incompatible() {
        let err = CodeMismatchError::IncompatibleCodes {
            verkey: "Ed25519".into(),
            signature: "ECDSA256k1Sig".into(),
        };
        assert!(err.to_string().contains("Ed25519"));
        assert!(err.to_string().contains("ECDSA256k1Sig"));
    }

    // ===== Additional Display coverage =====

    #[test]
    fn key_error_displays_invalid_seed_bytes() {
        let err = KeyError::InvalidSeedBytes("some reason".into());
        assert!(err.to_string().contains("some reason"));
        assert!(err.to_string().contains("invalid seed bytes"));
    }

    #[test]
    fn key_error_displays_invalid_public_key() {
        let err = KeyError::InvalidPublicKey("bad key data".into());
        assert!(err.to_string().contains("bad key data"));
        assert!(err.to_string().contains("invalid public key"));
    }

    #[test]
    fn key_error_displays_generation_failed() {
        let err = KeyError::GenerationFailed("rng error".into());
        assert!(err.to_string().contains("rng error"));
        assert!(err.to_string().contains("generation failed"));
    }

    #[test]
    fn signature_error_displays_verification_failed() {
        let err = SignatureError::VerificationFailed("bad sig".into());
        assert!(err.to_string().contains("bad sig"));
        assert!(err.to_string().contains("verification failed"));
    }

    #[test]
    fn key_error_displays_invalid_seed_code() {
        let err = KeyError::InvalidSeedCode {
            expected: "Ed25519Seed".into(),
            actual: "ECDSA256k1Seed".into(),
        };
        let msg = err.to_string();
        assert!(msg.contains("Ed25519Seed"));
        assert!(msg.contains("ECDSA256k1Seed"));
        assert!(msg.contains("invalid seed code"));
    }

    // ===== Debug trait coverage =====

    #[test]
    fn signature_error_debug_format() {
        let err = SignatureError::SigningFailed("debug test".into());
        let debug = format!("{err:?}");
        assert!(debug.contains("SigningFailed"));
        assert!(debug.contains("debug test"));
    }

    #[test]
    fn key_error_debug_format() {
        let err = KeyError::InvalidSeedLength {
            expected: 32,
            actual: 0,
        };
        let debug = format!("{err:?}");
        assert!(debug.contains("InvalidSeedLength"));
    }

    #[test]
    fn code_mismatch_error_debug_format() {
        let err = CodeMismatchError::IncompatibleCodes {
            verkey: "Ed25519".into(),
            signature: "ECDSA256k1Sig".into(),
        };
        let debug = format!("{err:?}");
        assert!(debug.contains("IncompatibleCodes"));
    }

    #[test]
    fn verification_error_from_signature_error() {
        let e: VerificationError = SignatureError::Invalid.into();
        assert!(matches!(
            e,
            VerificationError::Signature(SignatureError::Invalid)
        ));
    }

    #[test]
    fn verification_error_from_code_mismatch() {
        let cm = CodeMismatchError::IncompatibleCodes {
            verkey: "Ed25519".into(),
            signature: "ECDSA256k1Sig".into(),
        };
        let e: VerificationError = cm.into();
        assert!(matches!(
            e,
            VerificationError::CodeMismatch(CodeMismatchError::IncompatibleCodes { .. })
        ));
    }

    #[test]
    fn verification_error_code_mismatch_display_is_transparent() {
        let cm = CodeMismatchError::IncompatibleCodes {
            verkey: "Ed25519".into(),
            signature: "ECDSA256k1Sig".into(),
        };
        let e: VerificationError = cm.into();
        assert_eq!(
            e.to_string(),
            CodeMismatchError::IncompatibleCodes {
                verkey: "Ed25519".into(),
                signature: "ECDSA256k1Sig".into(),
            }
            .to_string()
        );
    }

    #[test]
    fn verification_error_display_is_transparent() {
        let e: VerificationError = SignatureError::Invalid.into();
        assert_eq!(e.to_string(), SignatureError::Invalid.to_string());
    }

    #[test]
    fn mnemonic_error_displays_word_count() {
        let err = MnemonicError::WordCount { actual: 11 };
        assert_eq!(err.to_string(), "mnemonic must be exactly 12 words, got 11");
    }

    #[test]
    fn mnemonic_error_displays_unknown_word_position_only() {
        let err = MnemonicError::UnknownWord { index: 5 };
        assert_eq!(
            err.to_string(),
            "word at position 5 is not a BIP-39 English word"
        );
    }

    #[test]
    fn mnemonic_error_displays_checksum() {
        let err = MnemonicError::Checksum;
        assert_eq!(err.to_string(), "mnemonic checksum mismatch");
    }
}
