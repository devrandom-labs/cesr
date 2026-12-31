#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{format, string::ToString};

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use signature::Verifier as _;

use crate::core::indexer::IndexerBuilder;
use crate::core::indexer::code::{IndexMode, IndexedSigCode};
use crate::core::layout::{
    Ed25519KeySpec, Ed25519SigSpec, MlDsa65KeySpec, MlDsa65SigSpec, MlDsa87KeySpec, MlDsa87SigSpec,
    PrimitiveCodeSpec, Secp256k1KeySpec, Secp256k1SigSpec, Secp256r1KeySpec, Secp256r1SigSpec,
    SlhDsaShake128sKeySpec, SlhDsaShake128sSeedSpec, SlhDsaShake128sSigSpec,
    SlhDsaShake192sKeySpec, SlhDsaShake192sSeedSpec, SlhDsaShake192sSigSpec,
    SlhDsaShake256sKeySpec, SlhDsaShake256sSeedSpec, SlhDsaShake256sSigSpec,
};
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::{SeedCode, SignatureCode, VerKeyCode};
use crate::core::primitives::{Cigar, Siger, Verfer};
use crate::crypto::error::{KeyError, MaterialLengthError, SignatureError};

mod private {
    pub trait Sealed {}
}

/// Sealed trait implemented by each supported algorithm marker type.
pub trait Algorithm: private::Sealed {
    /// Human-readable algorithm name, used in diagnostics (e.g. `"Ed25519"`).
    const NAME: &'static str;
    /// CESR seed code for this algorithm's private key material.
    const SEED_CODE: SeedCode;
    /// CESR verification key code (transferable prefix).
    const VERKEY_CODE: VerKeyCode;
    /// CESR verification key code (non-transferable prefix).
    const VERKEY_CODE_N: VerKeyCode;
    /// CESR signature code for this algorithm.
    const SIGNATURE_CODE: SignatureCode;
    /// Indexed signature code for both current and prior next key indices.
    const IDX_BOTH: IndexedSigCode;
    /// Indexed signature code for the current key index only.
    const IDX_CRT: IndexedSigCode;
    /// Big-index variant of [`IDX_BOTH`](Algorithm::IDX_BOTH).
    const IDX_BOTH_BIG: IndexedSigCode;
    /// Big-index variant of [`IDX_CRT`](Algorithm::IDX_CRT).
    const IDX_CRT_BIG: IndexedSigCode;
    /// Byte length of the raw seed (private key) material.
    const SEED_SIZE: usize;
    /// Byte length of the raw public key material.
    const PUBLIC_KEY_SIZE: usize;
    /// Byte length of a raw signature produced by this algorithm.
    const SIGNATURE_SIZE: usize;

    /// Returns `true` if `code` is one of this algorithm's indexed-signature
    /// codes (any of the small/big, current/both variants).
    #[must_use]
    fn owns_indexed(code: IndexedSigCode) -> bool {
        code == Self::IDX_BOTH
            || code == Self::IDX_CRT
            || code == Self::IDX_BOTH_BIG
            || code == Self::IDX_CRT_BIG
    }

    /// Verifies raw signature bytes `sig` over `data` against the raw public key
    /// `pubkey` using this algorithm — the compile-time-dispatched core shared by
    /// [`KeyPair::verify`](crate::crypto::keypair::KeyPair) and the free
    /// [`verify`](crate::crypto::verify::verify).
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError::Invalid`] if the signature does not match, or
    /// another [`SignatureError`] if the key or signature bytes are malformed.
    fn verify_bytes(pubkey: &[u8], data: &[u8], sig: &[u8]) -> Result<(), SignatureError>;
}

/// Algorithm marker for Ed25519 (RFC 8032).
pub struct Ed25519;
impl private::Sealed for Ed25519 {}
impl Algorithm for Ed25519 {
    const NAME: &'static str = "Ed25519";
    const SEED_CODE: SeedCode = SeedCode::Ed25519Seed;
    const VERKEY_CODE: VerKeyCode = VerKeyCode::Ed25519;
    const VERKEY_CODE_N: VerKeyCode = VerKeyCode::Ed25519N;
    const SIGNATURE_CODE: SignatureCode = SignatureCode::Ed25519Sig;
    const IDX_BOTH: IndexedSigCode = IndexedSigCode::Ed25519;
    const IDX_CRT: IndexedSigCode = IndexedSigCode::Ed25519Crt;
    const IDX_BOTH_BIG: IndexedSigCode = IndexedSigCode::Ed25519Big;
    const IDX_CRT_BIG: IndexedSigCode = IndexedSigCode::Ed25519BigCrt;
    const SEED_SIZE: usize = 32;
    const PUBLIC_KEY_SIZE: usize = Ed25519KeySpec::RAW_BYTES;
    const SIGNATURE_SIZE: usize = Ed25519SigSpec::RAW_BYTES;

    fn verify_bytes(pubkey: &[u8], data: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        let key = pubkey.public_key_array::<{ Ed25519KeySpec::RAW_BYTES }>()?;
        let signature = sig.signature_array::<{ Ed25519SigSpec::RAW_BYTES }>()?;
        Ed25519VerifyingKey::from_bytes(key)
            .map_err(|e| SignatureError::VerificationFailed(e.to_string()))?
            .verify_strict(data, &Ed25519Signature::from_bytes(signature))
            .map_err(|_err| SignatureError::Invalid)
    }
}

/// Algorithm marker for ECDSA over secp256k1 (used in Bitcoin/Ethereum).
pub struct Secp256k1;
impl private::Sealed for Secp256k1 {}
impl Algorithm for Secp256k1 {
    const NAME: &'static str = "Secp256k1";
    const SEED_CODE: SeedCode = SeedCode::ECDSA256k1Seed;
    const VERKEY_CODE: VerKeyCode = VerKeyCode::ECDSA256k1;
    const VERKEY_CODE_N: VerKeyCode = VerKeyCode::ECDSA256k1N;
    const SIGNATURE_CODE: SignatureCode = SignatureCode::ECDSA256k1Sig;
    const IDX_BOTH: IndexedSigCode = IndexedSigCode::ECDSA256k1;
    const IDX_CRT: IndexedSigCode = IndexedSigCode::ECDSA256k1Crt;
    const IDX_BOTH_BIG: IndexedSigCode = IndexedSigCode::ECDSA256k1Big;
    const IDX_CRT_BIG: IndexedSigCode = IndexedSigCode::ECDSA256k1BigCrt;
    const SEED_SIZE: usize = 32;
    const PUBLIC_KEY_SIZE: usize = Secp256k1KeySpec::RAW_BYTES;
    const SIGNATURE_SIZE: usize = Secp256k1SigSpec::RAW_BYTES;

    fn verify_bytes(pubkey: &[u8], data: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        Self::parse_compressed_key(pubkey)?
            .verify(data, &Self::parse_low_s(sig)?)
            .map_err(|_err| SignatureError::Invalid)
    }
}

/// Algorithm marker for ECDSA over secp256r1 / NIST P-256.
pub struct Secp256r1;
impl private::Sealed for Secp256r1 {}
impl Algorithm for Secp256r1 {
    const NAME: &'static str = "Secp256r1";
    const SEED_CODE: SeedCode = SeedCode::ECDSA256r1Seed;
    const VERKEY_CODE: VerKeyCode = VerKeyCode::ECDSA256r1;
    const VERKEY_CODE_N: VerKeyCode = VerKeyCode::ECDSA256r1N;
    const SIGNATURE_CODE: SignatureCode = SignatureCode::ECDSA256r1Sig;
    const IDX_BOTH: IndexedSigCode = IndexedSigCode::ECDSA256r1;
    const IDX_CRT: IndexedSigCode = IndexedSigCode::ECDSA256r1Crt;
    const IDX_BOTH_BIG: IndexedSigCode = IndexedSigCode::ECDSA256r1Big;
    const IDX_CRT_BIG: IndexedSigCode = IndexedSigCode::ECDSA256r1BigCrt;
    const SEED_SIZE: usize = 32;
    const PUBLIC_KEY_SIZE: usize = Secp256r1KeySpec::RAW_BYTES;
    const SIGNATURE_SIZE: usize = Secp256r1SigSpec::RAW_BYTES;

    fn verify_bytes(pubkey: &[u8], data: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        Self::parse_compressed_key(pubkey)?
            .verify(data, &Self::parse_low_s(sig)?)
            .map_err(|_err| SignatureError::Invalid)
    }
}

/// Borrows raw key or signature bytes as a fixed-size array, mapping a
/// length mismatch onto the matching [`SignatureError`] variant.
pub(crate) trait ExactBytes {
    /// `self` as exactly `N` public-key bytes.
    fn public_key_array<const N: usize>(&self) -> Result<&[u8; N], SignatureError>;
    /// `self` as exactly `N` signature bytes.
    fn signature_array<const N: usize>(&self) -> Result<&[u8; N], SignatureError>;
}

impl ExactBytes for [u8] {
    fn public_key_array<const N: usize>(&self) -> Result<&[u8; N], SignatureError> {
        self.try_into()
            .map_err(|_err| SignatureError::InvalidPublicKeyLength {
                expected: N,
                actual: self.len(),
            })
    }

    fn signature_array<const N: usize>(&self) -> Result<&[u8; N], SignatureError> {
        self.try_into()
            .map_err(|_err| SignatureError::InvalidSignatureLength {
                expected: N,
                actual: self.len(),
            })
    }
}

/// A FIPS 204 ML-DSA parameter set this crate signs and verifies.
///
/// ML-DSA-44 has CESR codes but no verifier here: it is below the NIST
/// category-3 floor the KERI PQ profile targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaParameterSet {
    /// ML-DSA-65 (NIST security category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST security category 5).
    MlDsa87,
}

impl MlDsaParameterSet {
    /// Byte length of the key-generation seed `ξ` (FIPS 204 Algorithm 1).
    pub const SEED_LEN: usize = 32;

    /// Byte length of an encoded public key (FIPS 204 Table 2).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => MlDsa65KeySpec::RAW_BYTES,
            Self::MlDsa87 => MlDsa87KeySpec::RAW_BYTES,
        }
    }

    /// Byte length of an encoded signature (FIPS 204 Table 2).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => MlDsa65SigSpec::RAW_BYTES,
            Self::MlDsa87 => MlDsa87SigSpec::RAW_BYTES,
        }
    }
}

/// A FIPS 205 SLH-DSA parameter set this crate signs and verifies: the
/// SHAKE `s` (small-signature) sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlhDsaParameterSet {
    /// SLH-DSA-SHAKE-128s (n = 16).
    Shake128s,
    /// SLH-DSA-SHAKE-192s (n = 24).
    Shake192s,
    /// SLH-DSA-SHAKE-256s (n = 32).
    Shake256s,
}

impl SlhDsaParameterSet {
    /// Byte length of the CESR seed `SK.seed‖SK.prf‖PK.seed` (3n).
    #[must_use]
    pub const fn seed_len(self) -> usize {
        match self {
            Self::Shake128s => SlhDsaShake128sSeedSpec::RAW_BYTES,
            Self::Shake192s => SlhDsaShake192sSeedSpec::RAW_BYTES,
            Self::Shake256s => SlhDsaShake256sSeedSpec::RAW_BYTES,
        }
    }

    /// Byte length of an encoded public key `PK.seed‖PK.root` (2n).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Shake128s => SlhDsaShake128sKeySpec::RAW_BYTES,
            Self::Shake192s => SlhDsaShake192sKeySpec::RAW_BYTES,
            Self::Shake256s => SlhDsaShake256sKeySpec::RAW_BYTES,
        }
    }

    /// Byte length of an encoded signature (FIPS 205 Table 2).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Shake128s => SlhDsaShake128sSigSpec::RAW_BYTES,
            Self::Shake192s => SlhDsaShake192sSigSpec::RAW_BYTES,
            Self::Shake256s => SlhDsaShake256sSigSpec::RAW_BYTES,
        }
    }
}

/// Whether the identifier a verification key controls can rotate to another
/// key. CESR spells the choice in the key's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyTransferability {
    /// The key can be rotated.
    Transferable,
    /// The key is fixed for the identifier's lifetime.
    NonTransferable,
}

/// Runtime tag naming the signature scheme of a key or signature value.
///
/// The marker types ([`Ed25519`], [`Secp256k1`], [`Secp256r1`]) select a
/// classical algorithm at compile time; this enum carries the choice as data,
/// for key material whose algorithm is only known once it has been parsed.
/// It is the single runtime verification dispatch: [`verify`](crate::crypto::verify())
/// and [`VerifyingKeyMaterial::verify`](crate::crypto::VerifyingKeyMaterial::verify)
/// both reach the primitive crypto through [`SignatureAlgorithm::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032), strict verification.
    Ed25519,
    /// ECDSA over secp256k1, SHA-256, low-S only.
    Secp256k1,
    /// ECDSA over secp256r1 / NIST P-256, SHA-256, low-S only.
    Secp256r1,
    /// Pure ML-DSA (FIPS 204) with an empty context string.
    MlDsa(MlDsaParameterSet),
    /// Pure SLH-DSA (FIPS 205) with an empty context string.
    SlhDsa(SlhDsaParameterSet),
}

impl SignatureAlgorithm {
    /// The algorithm a verification-key code verifies with, or `None` for a
    /// recognized code this crate has no verifier for (Ed448, ML-DSA-44).
    #[must_use]
    pub const fn from_verkey(code: VerKeyCode) -> Option<Self> {
        match code {
            VerKeyCode::Ed25519 | VerKeyCode::Ed25519N => Some(Self::Ed25519),
            VerKeyCode::ECDSA256k1 | VerKeyCode::ECDSA256k1N => Some(Self::Secp256k1),
            VerKeyCode::ECDSA256r1 | VerKeyCode::ECDSA256r1N => Some(Self::Secp256r1),
            VerKeyCode::MlDsa65 | VerKeyCode::MlDsa65N => {
                Some(Self::MlDsa(MlDsaParameterSet::MlDsa65))
            }
            VerKeyCode::MlDsa87 | VerKeyCode::MlDsa87N => {
                Some(Self::MlDsa(MlDsaParameterSet::MlDsa87))
            }
            VerKeyCode::SlhDsaShake128s | VerKeyCode::SlhDsaShake128sN => {
                Some(Self::SlhDsa(SlhDsaParameterSet::Shake128s))
            }
            VerKeyCode::SlhDsaShake192s | VerKeyCode::SlhDsaShake192sN => {
                Some(Self::SlhDsa(SlhDsaParameterSet::Shake192s))
            }
            VerKeyCode::SlhDsaShake256s | VerKeyCode::SlhDsaShake256sN => {
                Some(Self::SlhDsa(SlhDsaParameterSet::Shake256s))
            }
            VerKeyCode::Ed448 | VerKeyCode::Ed448N | VerKeyCode::MlDsa44 | VerKeyCode::MlDsa44N => {
                None
            }
        }
    }

    /// The algorithm that produced a non-indexed signature code, or `None`
    /// for a code this crate cannot verify.
    #[must_use]
    pub const fn from_signature_code(code: SignatureCode) -> Option<Self> {
        match code {
            SignatureCode::Ed25519Sig => Some(Self::Ed25519),
            SignatureCode::ECDSA256k1Sig => Some(Self::Secp256k1),
            SignatureCode::ECDSA256r1Sig => Some(Self::Secp256r1),
            SignatureCode::MlDsa65Sig => Some(Self::MlDsa(MlDsaParameterSet::MlDsa65)),
            SignatureCode::MlDsa87Sig => Some(Self::MlDsa(MlDsaParameterSet::MlDsa87)),
            SignatureCode::SlhDsaShake128sSig => Some(Self::SlhDsa(SlhDsaParameterSet::Shake128s)),
            SignatureCode::SlhDsaShake192sSig => Some(Self::SlhDsa(SlhDsaParameterSet::Shake192s)),
            SignatureCode::SlhDsaShake256sSig => Some(Self::SlhDsa(SlhDsaParameterSet::Shake256s)),
            SignatureCode::Ed448Sig | SignatureCode::MlDsa44Sig => None,
        }
    }

    /// The algorithm that produced an indexed signature code, or `None` for
    /// a code this crate cannot verify.
    #[must_use]
    pub const fn from_indexed_code(code: IndexedSigCode) -> Option<Self> {
        use IndexedSigCode as I;
        match code {
            I::Ed25519 | I::Ed25519Crt | I::Ed25519Big | I::Ed25519BigCrt => Some(Self::Ed25519),
            I::ECDSA256k1 | I::ECDSA256k1Crt | I::ECDSA256k1Big | I::ECDSA256k1BigCrt => {
                Some(Self::Secp256k1)
            }
            I::ECDSA256r1 | I::ECDSA256r1Crt | I::ECDSA256r1Big | I::ECDSA256r1BigCrt => {
                Some(Self::Secp256r1)
            }
            I::MlDsa65 | I::MlDsa65Crt | I::MlDsa65Big | I::MlDsa65BigCrt => {
                Some(Self::MlDsa(MlDsaParameterSet::MlDsa65))
            }
            I::MlDsa87 | I::MlDsa87Crt | I::MlDsa87Big | I::MlDsa87BigCrt => {
                Some(Self::MlDsa(MlDsaParameterSet::MlDsa87))
            }
            I::SlhDsaShake128s
            | I::SlhDsaShake128sCrt
            | I::SlhDsaShake128sBig
            | I::SlhDsaShake128sBigCrt => Some(Self::SlhDsa(SlhDsaParameterSet::Shake128s)),
            I::SlhDsaShake192s
            | I::SlhDsaShake192sCrt
            | I::SlhDsaShake192sBig
            | I::SlhDsaShake192sBigCrt => Some(Self::SlhDsa(SlhDsaParameterSet::Shake192s)),
            I::SlhDsaShake256s
            | I::SlhDsaShake256sCrt
            | I::SlhDsaShake256sBig
            | I::SlhDsaShake256sBigCrt => Some(Self::SlhDsa(SlhDsaParameterSet::Shake256s)),
            I::Ed448
            | I::Ed448Crt
            | I::Ed448Big
            | I::Ed448BigCrt
            | I::MlDsa44
            | I::MlDsa44Crt
            | I::MlDsa44Big
            | I::MlDsa44BigCrt => None,
        }
    }

    /// The transferable verification-key code for this algorithm.
    #[must_use]
    pub const fn verkey_code(self) -> VerKeyCode {
        match self {
            Self::Ed25519 => VerKeyCode::Ed25519,
            Self::Secp256k1 => VerKeyCode::ECDSA256k1,
            Self::Secp256r1 => VerKeyCode::ECDSA256r1,
            Self::MlDsa(MlDsaParameterSet::MlDsa65) => VerKeyCode::MlDsa65,
            Self::MlDsa(MlDsaParameterSet::MlDsa87) => VerKeyCode::MlDsa87,
            Self::SlhDsa(SlhDsaParameterSet::Shake128s) => VerKeyCode::SlhDsaShake128s,
            Self::SlhDsa(SlhDsaParameterSet::Shake192s) => VerKeyCode::SlhDsaShake192s,
            Self::SlhDsa(SlhDsaParameterSet::Shake256s) => VerKeyCode::SlhDsaShake256s,
        }
    }

    /// The non-transferable verification-key code for this algorithm.
    #[must_use]
    pub const fn nontransferable_verkey_code(self) -> VerKeyCode {
        match self {
            Self::Ed25519 => VerKeyCode::Ed25519N,
            Self::Secp256k1 => VerKeyCode::ECDSA256k1N,
            Self::Secp256r1 => VerKeyCode::ECDSA256r1N,
            Self::MlDsa(MlDsaParameterSet::MlDsa65) => VerKeyCode::MlDsa65N,
            Self::MlDsa(MlDsaParameterSet::MlDsa87) => VerKeyCode::MlDsa87N,
            Self::SlhDsa(SlhDsaParameterSet::Shake128s) => VerKeyCode::SlhDsaShake128sN,
            Self::SlhDsa(SlhDsaParameterSet::Shake192s) => VerKeyCode::SlhDsaShake192sN,
            Self::SlhDsa(SlhDsaParameterSet::Shake256s) => VerKeyCode::SlhDsaShake256sN,
        }
    }

    /// Byte length of the key-generation seed: the raw size of the
    /// algorithm's CESR seed code (32 for Ed25519, ECDSA and ML-DSA `ξ`;
    /// `3n` for SLH-DSA).
    #[must_use]
    pub const fn seed_len(self) -> usize {
        match self {
            Self::Ed25519 => Ed25519::SEED_SIZE,
            Self::Secp256k1 => Secp256k1::SEED_SIZE,
            Self::Secp256r1 => Secp256r1::SEED_SIZE,
            Self::MlDsa(_) => MlDsaParameterSet::SEED_LEN,
            Self::SlhDsa(set) => set.seed_len(),
        }
    }

    /// The non-indexed signature code for this algorithm.
    #[must_use]
    pub const fn signature_code(self) -> SignatureCode {
        match self {
            Self::Ed25519 => SignatureCode::Ed25519Sig,
            Self::Secp256k1 => SignatureCode::ECDSA256k1Sig,
            Self::Secp256r1 => SignatureCode::ECDSA256r1Sig,
            Self::MlDsa(MlDsaParameterSet::MlDsa65) => SignatureCode::MlDsa65Sig,
            Self::MlDsa(MlDsaParameterSet::MlDsa87) => SignatureCode::MlDsa87Sig,
            Self::SlhDsa(SlhDsaParameterSet::Shake128s) => SignatureCode::SlhDsaShake128sSig,
            Self::SlhDsa(SlhDsaParameterSet::Shake192s) => SignatureCode::SlhDsaShake192sSig,
            Self::SlhDsa(SlhDsaParameterSet::Shake256s) => SignatureCode::SlhDsaShake256sSig,
        }
    }

    /// The small-index indexed signature code for this algorithm and mode;
    /// [`IndexedSigCode::for_index`] promotes it when an index needs more room.
    #[must_use]
    pub const fn indexed_code(self, mode: IndexMode) -> IndexedSigCode {
        let (both, current) = match self {
            Self::Ed25519 => (IndexedSigCode::Ed25519, IndexedSigCode::Ed25519Crt),
            Self::Secp256k1 => (IndexedSigCode::ECDSA256k1, IndexedSigCode::ECDSA256k1Crt),
            Self::Secp256r1 => (IndexedSigCode::ECDSA256r1, IndexedSigCode::ECDSA256r1Crt),
            Self::MlDsa(MlDsaParameterSet::MlDsa65) => {
                (IndexedSigCode::MlDsa65, IndexedSigCode::MlDsa65Crt)
            }
            Self::MlDsa(MlDsaParameterSet::MlDsa87) => {
                (IndexedSigCode::MlDsa87, IndexedSigCode::MlDsa87Crt)
            }
            Self::SlhDsa(SlhDsaParameterSet::Shake128s) => (
                IndexedSigCode::SlhDsaShake128s,
                IndexedSigCode::SlhDsaShake128sCrt,
            ),
            Self::SlhDsa(SlhDsaParameterSet::Shake192s) => (
                IndexedSigCode::SlhDsaShake192s,
                IndexedSigCode::SlhDsaShake192sCrt,
            ),
            Self::SlhDsa(SlhDsaParameterSet::Shake256s) => (
                IndexedSigCode::SlhDsaShake256s,
                IndexedSigCode::SlhDsaShake256sCrt,
            ),
        };
        match mode {
            IndexMode::Both => both,
            IndexMode::CurrentOnly => current,
        }
    }

    /// Byte length of a raw public key (compressed SEC 1 points for ECDSA).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => Ed25519::PUBLIC_KEY_SIZE,
            Self::Secp256k1 => Secp256k1::PUBLIC_KEY_SIZE,
            Self::Secp256r1 => Secp256r1::PUBLIC_KEY_SIZE,
            Self::MlDsa(set) => set.public_key_len(),
            Self::SlhDsa(set) => set.public_key_len(),
        }
    }

    /// Byte length of a raw signature.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => Ed25519::SIGNATURE_SIZE,
            Self::Secp256k1 => Secp256k1::SIGNATURE_SIZE,
            Self::Secp256r1 => Secp256r1::SIGNATURE_SIZE,
            Self::MlDsa(set) => set.signature_len(),
            Self::SlhDsa(set) => set.signature_len(),
        }
    }

    /// Verifies raw `signature` bytes over `message` against raw `key` bytes.
    /// ECDSA accepts low-S signatures only; ML-DSA and SLH-DSA are the pure
    /// variants with an empty context string, as keripy signs.
    ///
    /// # Errors
    ///
    /// [`SignatureError::Invalid`] for a signature that does not verify;
    /// [`SignatureError::HighS`], [`SignatureError::ResponseNormExceeded`]
    /// and [`SignatureError::MalformedHint`] for structurally rejected
    /// signatures; length and key-format variants for malformed bytes.
    pub fn verify(
        self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureError> {
        match self {
            Self::Ed25519 => Ed25519::verify_bytes(key, message, signature),
            Self::Secp256k1 => Secp256k1::verify_bytes(key, message, signature),
            Self::Secp256r1 => Secp256r1::verify_bytes(key, message, signature),
            Self::MlDsa(set) => set.verify(key, message, signature),
            Self::SlhDsa(set) => set.verify(key, message, signature),
        }
    }

    /// Wraps raw signature bytes from an external signer as a non-indexed
    /// signature.
    ///
    /// # Errors
    ///
    /// [`SignatureError::InvalidSignatureLength`] when `raw_signature` is not
    /// [`signature_len`](Self::signature_len) bytes. For ECDSA also
    /// [`SignatureError::HighS`] for a high-S signature, which
    /// `normalize_signature_low_s` on the curve type corrects, and
    /// [`SignatureError::VerificationFailed`] for a scalar out of range.
    pub fn cigar_from_raw(self, raw_signature: &[u8]) -> Result<Cigar<'static>, SignatureError> {
        self.validate_signature(raw_signature)?;
        MatterBuilder::new()
            .with_code(self.signature_code())
            .with_raw(raw_signature.to_vec())
            .map_err(|e| SignatureError::SigningFailed(e.to_string()))?
            .build()
            .map_err(|e| SignatureError::SigningFailed(e.to_string()))
    }

    /// Wraps raw signature bytes from an external signer as the indexed
    /// signature of the key at `index`.
    ///
    /// # Errors
    ///
    /// See [`cigar_from_raw`](Self::cigar_from_raw); also
    /// [`SignatureError::SigningFailed`] when no indexed code holds `index`.
    pub fn siger_from_raw(
        self,
        raw_signature: &[u8],
        index: u32,
        mode: IndexMode,
    ) -> Result<Siger<'static>, SignatureError> {
        self.validate_signature(raw_signature)?;
        IndexerBuilder::new()
            .with_code(self.indexed_code(mode).for_index(index))
            .with_index(index)
            .map_err(|e| SignatureError::SigningFailed(e.to_string()))?
            .with_raw(raw_signature.to_vec())
            .map(Siger::new)
            .map_err(|e| SignatureError::SigningFailed(e.to_string()))
    }

    /// Wraps raw public key bytes (compressed SEC 1 points for ECDSA) as a
    /// verification key.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidPublicKey`] when `raw_public_key` is not
    /// [`public_key_len`](Self::public_key_len) bytes, or is not a point on
    /// the algorithm's curve.
    pub fn verfer_from_raw(
        self,
        raw_public_key: &[u8],
        transferability: KeyTransferability,
    ) -> Result<Verfer<'static>, KeyError> {
        self.validate_public_key(raw_public_key)?;
        let code = match transferability {
            KeyTransferability::Transferable => self.verkey_code(),
            KeyTransferability::NonTransferable => self.nontransferable_verkey_code(),
        };
        MatterBuilder::new()
            .with_code(code)
            .with_raw(raw_public_key.to_vec())
            .map_err(|e| KeyError::BuildFailed(e.to_string()))?
            .build()
            .map_err(|e| KeyError::BuildFailed(e.to_string()))
    }

    /// Checks the length of `raw` and, for the curve algorithms, that it is
    /// a point on the curve. Every ML-DSA and SLH-DSA key of the right
    /// length decodes.
    pub(crate) fn validate_public_key(self, raw: &[u8]) -> Result<(), KeyError> {
        if raw.len() != self.public_key_len() {
            let error = MaterialLengthError {
                algorithm: self,
                expected: self.public_key_len(),
                actual: raw.len(),
            };
            return Err(KeyError::InvalidPublicKey(error.to_string()));
        }
        match self {
            Self::Ed25519 => Ed25519VerifyingKey::try_from(raw)
                .map(drop)
                .map_err(|e| KeyError::InvalidPublicKey(e.to_string())),
            Self::Secp256k1 => Secp256k1::compress_sec1_public_key(raw).map(drop),
            Self::Secp256r1 => Secp256r1::compress_sec1_public_key(raw).map(drop),
            Self::MlDsa(_) | Self::SlhDsa(_) => Ok(()),
        }
    }

    fn validate_signature(self, raw: &[u8]) -> Result<(), SignatureError> {
        if raw.len() != self.signature_len() {
            return Err(SignatureError::InvalidSignatureLength {
                expected: self.signature_len(),
                actual: raw.len(),
            });
        }
        match self {
            Self::Secp256k1 => Secp256k1::parse_low_s(raw).map(drop),
            Self::Secp256r1 => Secp256r1::parse_low_s(raw).map(drop),
            Self::Ed25519 | Self::MlDsa(_) | Self::SlhDsa(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::indexer::code::IndexedSigCode;
    use crate::core::matter::code::{SeedCode, SignatureCode, VerKeyCode};
    use crate::crypto::keypair::KeyPair;

    #[test]
    fn ed25519_constants() {
        assert_eq!(Ed25519::SEED_CODE, SeedCode::Ed25519Seed);
        assert_eq!(Ed25519::VERKEY_CODE, VerKeyCode::Ed25519);
        assert_eq!(Ed25519::VERKEY_CODE_N, VerKeyCode::Ed25519N);
        assert_eq!(Ed25519::SIGNATURE_CODE, SignatureCode::Ed25519Sig);
        assert_eq!(Ed25519::SEED_SIZE, 32);
        assert_eq!(Ed25519::PUBLIC_KEY_SIZE, 32);
        assert_eq!(Ed25519::SIGNATURE_SIZE, 64);
    }

    #[test]
    fn secp256k1_constants() {
        assert_eq!(Secp256k1::SEED_CODE, SeedCode::ECDSA256k1Seed);
        assert_eq!(Secp256k1::VERKEY_CODE, VerKeyCode::ECDSA256k1);
        assert_eq!(Secp256k1::VERKEY_CODE_N, VerKeyCode::ECDSA256k1N);
        assert_eq!(Secp256k1::SIGNATURE_CODE, SignatureCode::ECDSA256k1Sig);
        assert_eq!(Secp256k1::SEED_SIZE, 32);
        assert_eq!(Secp256k1::PUBLIC_KEY_SIZE, 33);
        assert_eq!(Secp256k1::SIGNATURE_SIZE, 64);
    }

    #[test]
    fn secp256r1_constants() {
        assert_eq!(Secp256r1::SEED_CODE, SeedCode::ECDSA256r1Seed);
        assert_eq!(Secp256r1::VERKEY_CODE, VerKeyCode::ECDSA256r1);
        assert_eq!(Secp256r1::VERKEY_CODE_N, VerKeyCode::ECDSA256r1N);
        assert_eq!(Secp256r1::SIGNATURE_CODE, SignatureCode::ECDSA256r1Sig);
        assert_eq!(Secp256r1::SEED_SIZE, 32);
        assert_eq!(Secp256r1::PUBLIC_KEY_SIZE, 33);
        assert_eq!(Secp256r1::SIGNATURE_SIZE, 64);
    }

    #[test]
    fn ed25519_idx_constants() {
        assert_eq!(Ed25519::IDX_BOTH, IndexedSigCode::Ed25519);
        assert_eq!(Ed25519::IDX_CRT, IndexedSigCode::Ed25519Crt);
        assert_eq!(Ed25519::IDX_BOTH_BIG, IndexedSigCode::Ed25519Big);
        assert_eq!(Ed25519::IDX_CRT_BIG, IndexedSigCode::Ed25519BigCrt);
    }

    #[test]
    fn secp256k1_idx_constants() {
        assert_eq!(Secp256k1::IDX_BOTH, IndexedSigCode::ECDSA256k1);
        assert_eq!(Secp256k1::IDX_CRT, IndexedSigCode::ECDSA256k1Crt);
        assert_eq!(Secp256k1::IDX_BOTH_BIG, IndexedSigCode::ECDSA256k1Big);
        assert_eq!(Secp256k1::IDX_CRT_BIG, IndexedSigCode::ECDSA256k1BigCrt);
    }

    #[test]
    fn secp256r1_idx_constants() {
        assert_eq!(Secp256r1::IDX_BOTH, IndexedSigCode::ECDSA256r1);
        assert_eq!(Secp256r1::IDX_CRT, IndexedSigCode::ECDSA256r1Crt);
        assert_eq!(Secp256r1::IDX_BOTH_BIG, IndexedSigCode::ECDSA256r1Big);
        assert_eq!(Secp256r1::IDX_CRT_BIG, IndexedSigCode::ECDSA256r1BigCrt);
    }

    #[test]
    fn owns_indexed_accepts_all_own_variants() {
        for code in [
            IndexedSigCode::Ed25519,
            IndexedSigCode::Ed25519Crt,
            IndexedSigCode::Ed25519Big,
            IndexedSigCode::Ed25519BigCrt,
        ] {
            assert!(Ed25519::owns_indexed(code), "Ed25519 should own {code:?}");
        }
        for code in [
            IndexedSigCode::ECDSA256k1,
            IndexedSigCode::ECDSA256k1Crt,
            IndexedSigCode::ECDSA256k1Big,
            IndexedSigCode::ECDSA256k1BigCrt,
        ] {
            assert!(
                Secp256k1::owns_indexed(code),
                "Secp256k1 should own {code:?}"
            );
        }
        for code in [
            IndexedSigCode::ECDSA256r1,
            IndexedSigCode::ECDSA256r1Crt,
            IndexedSigCode::ECDSA256r1Big,
            IndexedSigCode::ECDSA256r1BigCrt,
        ] {
            assert!(
                Secp256r1::owns_indexed(code),
                "Secp256r1 should own {code:?}"
            );
        }
    }

    #[test]
    fn owns_indexed_rejects_other_algorithms() {
        assert!(!Ed25519::owns_indexed(IndexedSigCode::ECDSA256k1));
        assert!(!Ed25519::owns_indexed(IndexedSigCode::ECDSA256r1Big));
        assert!(!Secp256k1::owns_indexed(IndexedSigCode::Ed25519));
        assert!(!Secp256k1::owns_indexed(IndexedSigCode::ECDSA256r1));
        assert!(!Secp256r1::owns_indexed(IndexedSigCode::Ed25519Crt));
        assert!(!Secp256r1::owns_indexed(IndexedSigCode::ECDSA256k1Big));
    }

    #[test]
    fn external_material_must_have_the_exact_algorithm_length() {
        for algorithm in [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Secp256k1,
            SignatureAlgorithm::Secp256r1,
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s),
        ] {
            let expected = algorithm.signature_len();
            for actual in [0, expected - 1, expected + 1] {
                let raw = alloc::vec![1; actual];
                assert!(matches!(
                    algorithm.cigar_from_raw(&raw),
                    Err(SignatureError::InvalidSignatureLength { expected: e, actual: a })
                        if (e, a) == (expected, actual)
                ));
                assert!(matches!(
                    algorithm.siger_from_raw(&raw, 0, IndexMode::Both),
                    Err(SignatureError::InvalidSignatureLength { expected: e, actual: a })
                        if (e, a) == (expected, actual)
                ));
            }
            let exact = alloc::vec![1; expected];
            let cigar = algorithm.cigar_from_raw(&exact).unwrap();
            assert_eq!(*cigar.code(), algorithm.signature_code());
            assert_eq!(cigar.raw(), exact);
            let siger = algorithm
                .siger_from_raw(&exact, 64, IndexMode::Both)
                .unwrap();
            assert_eq!(siger.index(), 64);
            assert_eq!(
                siger.code(),
                algorithm.indexed_code(IndexMode::Both).for_index(64)
            );
            for len in [
                0,
                algorithm.public_key_len() - 1,
                algorithm.public_key_len() + 1,
            ] {
                assert!(matches!(
                    algorithm
                        .verfer_from_raw(&alloc::vec![1; len], KeyTransferability::Transferable),
                    Err(KeyError::InvalidPublicKey(_))
                ));
            }
        }
    }

    #[test]
    fn transferability_selects_the_verkey_code() {
        let key = KeyPair::<Ed25519>::from_seed_bytes(&[7; 32]);
        let raw = key.verfer(VerKeyCode::Ed25519).unwrap().raw().to_vec();
        for (transferability, code) in [
            (KeyTransferability::Transferable, VerKeyCode::Ed25519),
            (KeyTransferability::NonTransferable, VerKeyCode::Ed25519N),
        ] {
            let verfer = SignatureAlgorithm::Ed25519
                .verfer_from_raw(&raw, transferability)
                .unwrap();
            assert_eq!((*verfer.code(), verfer.raw()), (code, raw.as_slice()));
        }
    }
}
