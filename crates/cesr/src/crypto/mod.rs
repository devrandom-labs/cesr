//! CESR-compatible cryptographic signing, verification, and digest primitives.

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{format, string::String, string::ToString, vec, vec::Vec};

/// Algorithm marker types and the `Algorithm` sealed trait.
pub mod algo;
/// Digest computation for all supported CESR hash algorithms.
pub mod digest;
/// External ECDSA signature and public-key encodings.
pub mod ecdsa;
/// Error types for signing, verification, key, and digest operations.
pub mod error;
/// JSON Web Key form of verification keys, with RFC 7638 thumbprints.
pub mod jwk;
/// Generic `KeyPair<A>` for Ed25519, secp256k1, and secp256r1.
pub mod keypair;
/// Validated, algorithm-tagged key and signature values.
pub mod material;
/// FIPS 204 ML-DSA signing keys.
pub mod ml_dsa;
/// Root salt material and argon2id seed stretching (K7 custody substrate).
pub mod salt;
/// The `Signature` trait unifying non-indexed (`Cigar`) and indexed (`Siger`)
/// signatures for a single generic `verify`.
pub mod signature;
/// A signing key of any supported algorithm, built from its raw seed.
pub mod signing_key;
/// FIPS 205 SLH-DSA signing keys.
pub mod slh_dsa;
/// Standalone signature verification dispatching on `VerKeyCode` at runtime.
pub mod verify;

// Re-exports for convenience
pub use algo::{
    Algorithm, Ed25519, KeyTransferability, MlDsaParameterSet, Secp256k1, Secp256r1,
    SignatureAlgorithm, SlhDsaParameterSet,
};
pub use digest::{DigestPrimitive, digest};
pub use ecdsa::EcAffineCoords;
pub use error::{
    ByteLengthError, CodeMismatchError, DigestError, DigestLengthError, IndexedVerifyError,
    KeyError, MaterialLengthError, MaterialVerifyError, MnemonicError, SaltError, SaltKeyError,
    SignatureError, VerificationError,
};
pub use jwk::{JwkError, PublicJwk};
pub use keypair::KeyPair;
pub use material::{CompactVerifyingKey, FixedBytes, SignaturePrimitive, VerifyingKeyMaterial};
pub use ml_dsa::MlDsaSigningKey;
pub use salt::{MAX_SEED_LEN, SALT_LEN, SEED_LEN, Salt, Tier};
pub use signature::Signature;
pub use signing_key::SigningKeyMaterial;
pub use slh_dsa::SlhDsaSigningKey;
pub use verify::{verify, verify_indexed};
