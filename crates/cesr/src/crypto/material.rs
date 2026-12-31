//! Validated, algorithm-tagged key and signature values.
//!
//! Two tiers, chosen by size. Values whose raw form fits a cache line —
//! classical keys and signatures, SLH-DSA public keys — are held inline in
//! `Copy` arrays ([`CompactVerifyingKey`], the classical arms of
//! [`SignaturePrimitive`]). ML-DSA public keys (1952/2592 bytes) and every
//! post-quantum signature (3309–29792 bytes) are held in a reference-counted
//! [`Bytes`](bytes::Bytes) buffer whose length is fixed by the type ([`FixedBytes`]), so
//! moving or cloning the value never copies the material and the enums stay
//! small enough to pass by value.

use core::fmt;

use bytes::Bytes;

use crate::core::layout::{
    MlDsa65KeySpec, MlDsa65SigSpec, MlDsa87KeySpec, MlDsa87SigSpec, PrimitiveCodeSpec,
    SlhDsaShake128sSigSpec, SlhDsaShake192sSigSpec, SlhDsaShake256sSigSpec,
};
use crate::crypto::algo::{MlDsaParameterSet, SignatureAlgorithm, SlhDsaParameterSet};
use crate::crypto::error::{ByteLengthError, MaterialLengthError, MaterialVerifyError};

/// Heap bytes whose length is exactly `N`, checked at construction.
///
/// Cloning shares the buffer (a reference-count bump), so a value holding
/// `FixedBytes` is cheap to clone regardless of `N`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FixedBytes<const N: usize>(Bytes);

impl<const N: usize> FixedBytes<N> {
    /// Adopts `bytes` without copying.
    ///
    /// # Errors
    ///
    /// [`ByteLengthError`] when `bytes` is not exactly `N` long.
    pub fn new(bytes: Bytes) -> Result<Self, ByteLengthError> {
        if bytes.len() == N {
            Ok(Self(bytes))
        } else {
            Err(ByteLengthError {
                expected: N,
                actual: bytes.len(),
            })
        }
    }

    /// Copies an array of exactly `N` bytes into a fresh buffer.
    #[must_use]
    pub fn from_array(bytes: &[u8; N]) -> Self {
        Self(Bytes::copy_from_slice(bytes))
    }

    /// Copies `bytes` into a fresh buffer.
    ///
    /// # Errors
    ///
    /// [`ByteLengthError`] when `bytes` is not exactly `N` long.
    pub fn copy_from_slice(bytes: &[u8]) -> Result<Self, ByteLengthError> {
        if bytes.len() == N {
            Ok(Self(Bytes::copy_from_slice(bytes)))
        } else {
            Err(ByteLengthError {
                expected: N,
                actual: bytes.len(),
            })
        }
    }

    /// The `N` bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Releases the underlying buffer.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.0
    }
}

impl<const N: usize> fmt::Debug for FixedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FixedBytes<{N}>")
    }
}

/// A verification key small enough to hold inline and copy freely.
///
/// Each variant's array width is its algorithm's raw key size, so an ill-sized
/// key is unrepresentable. Whether the bytes encode a valid curve point is
/// checked when the key verifies, as for a CESR `Verfer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompactVerifyingKey {
    /// Ed25519 public key (RFC 8032 encoding).
    Ed25519([u8; 32]),
    /// secp256k1 public key, SEC 1 compressed point.
    Secp256k1([u8; 33]),
    /// secp256r1 public key, SEC 1 compressed point.
    Secp256r1([u8; 33]),
    /// SLH-DSA-SHAKE-128s public key `PK.seed‖PK.root`.
    SlhDsaShake128s([u8; 32]),
    /// SLH-DSA-SHAKE-192s public key `PK.seed‖PK.root`.
    SlhDsaShake192s([u8; 48]),
    /// SLH-DSA-SHAKE-256s public key `PK.seed‖PK.root`.
    SlhDsaShake256s([u8; 64]),
}

impl CompactVerifyingKey {
    /// The algorithm this key verifies with.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
            Self::Secp256k1(_) => SignatureAlgorithm::Secp256k1,
            Self::Secp256r1(_) => SignatureAlgorithm::Secp256r1,
            Self::SlhDsaShake128s(_) => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
            Self::SlhDsaShake192s(_) => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s),
            Self::SlhDsaShake256s(_) => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s),
        }
    }

    /// The raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(key) | Self::SlhDsaShake128s(key) => key,
            Self::Secp256k1(key) | Self::Secp256r1(key) => key,
            Self::SlhDsaShake192s(key) => key,
            Self::SlhDsaShake256s(key) => key,
        }
    }
}

/// A verification key of any supported algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VerifyingKeyMaterial {
    /// A key held inline.
    Compact(CompactVerifyingKey),
    /// ML-DSA-65 public key.
    MlDsa65(FixedBytes<{ MlDsa65KeySpec::RAW_BYTES }>),
    /// ML-DSA-87 public key.
    MlDsa87(FixedBytes<{ MlDsa87KeySpec::RAW_BYTES }>),
}

const _: () = assert!(size_of::<VerifyingKeyMaterial>() <= 80);
const _: () = assert!(size_of::<SignaturePrimitive>() <= 80);

impl VerifyingKeyMaterial {
    /// Copies raw key bytes for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`MaterialLengthError`] when `raw` is not `algorithm`'s key size.
    pub fn from_raw(
        algorithm: SignatureAlgorithm,
        raw: &[u8],
    ) -> Result<Self, MaterialLengthError> {
        let error = || MaterialLengthError {
            algorithm,
            expected: algorithm.public_key_len(),
            actual: raw.len(),
        };
        Ok(match algorithm {
            SignatureAlgorithm::Ed25519 => {
                Self::Compact(CompactVerifyingKey::Ed25519(inline(raw).ok_or_else(error)?))
            }
            SignatureAlgorithm::Secp256k1 => Self::Compact(CompactVerifyingKey::Secp256k1(
                inline(raw).ok_or_else(error)?,
            )),
            SignatureAlgorithm::Secp256r1 => Self::Compact(CompactVerifyingKey::Secp256r1(
                inline(raw).ok_or_else(error)?,
            )),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s) => Self::Compact(
                CompactVerifyingKey::SlhDsaShake128s(inline(raw).ok_or_else(error)?),
            ),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s) => Self::Compact(
                CompactVerifyingKey::SlhDsaShake192s(inline(raw).ok_or_else(error)?),
            ),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s) => Self::Compact(
                CompactVerifyingKey::SlhDsaShake256s(inline(raw).ok_or_else(error)?),
            ),
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65) => {
                Self::MlDsa65(FixedBytes::copy_from_slice(raw).map_err(|_err| error())?)
            }
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87) => {
                Self::MlDsa87(FixedBytes::copy_from_slice(raw).map_err(|_err| error())?)
            }
        })
    }

    /// Adopts key bytes for `algorithm`; ML-DSA keys keep `bytes` without
    /// copying, inline keys copy out of it.
    ///
    /// # Errors
    ///
    /// [`MaterialLengthError`] when `bytes` is not `algorithm`'s key size.
    pub fn from_bytes(
        algorithm: SignatureAlgorithm,
        bytes: Bytes,
    ) -> Result<Self, MaterialLengthError> {
        let error = |actual| MaterialLengthError {
            algorithm,
            expected: algorithm.public_key_len(),
            actual,
        };
        match algorithm {
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65) => FixedBytes::new(bytes)
                .map(Self::MlDsa65)
                .map_err(|e| error(e.actual)),
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87) => FixedBytes::new(bytes)
                .map(Self::MlDsa87)
                .map_err(|e| error(e.actual)),
            SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::Secp256k1
            | SignatureAlgorithm::Secp256r1
            | SignatureAlgorithm::SlhDsa(_) => Self::from_raw(algorithm, &bytes),
        }
    }

    /// The algorithm this key verifies with.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Compact(key) => key.algorithm(),
            Self::MlDsa65(_) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            Self::MlDsa87(_) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
        }
    }

    /// The raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Compact(key) => key.as_bytes(),
            Self::MlDsa65(key) => key.as_slice(),
            Self::MlDsa87(key) => key.as_slice(),
        }
    }

    /// Verifies `signature` over `message` with this key.
    ///
    /// # Errors
    ///
    /// [`MaterialVerifyError::AlgorithmMismatch`] when `signature` comes from
    /// another algorithm; [`MaterialVerifyError::Signature`] when the
    /// cryptographic check fails (see [`SignatureAlgorithm::verify`]).
    pub fn verify(
        &self,
        message: &[u8],
        signature: &SignaturePrimitive,
    ) -> Result<(), MaterialVerifyError> {
        let key = self.algorithm();
        let signed_with = signature.algorithm();
        if key != signed_with {
            return Err(MaterialVerifyError::AlgorithmMismatch {
                key,
                signature: signed_with,
            });
        }
        key.verify(self.as_bytes(), message, signature.as_bytes())
            .map_err(MaterialVerifyError::from)
    }
}

impl From<CompactVerifyingKey> for VerifyingKeyMaterial {
    fn from(key: CompactVerifyingKey) -> Self {
        Self::Compact(key)
    }
}

/// A signature of any supported algorithm: classical signatures inline,
/// post-quantum signatures in shared heap buffers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SignaturePrimitive {
    /// Ed25519 signature `R‖S`.
    Ed25519([u8; 64]),
    /// secp256k1 ECDSA signature `r‖s`, low-S.
    Secp256k1([u8; 64]),
    /// secp256r1 ECDSA signature `r‖s`, low-S.
    Secp256r1([u8; 64]),
    /// ML-DSA-65 signature.
    MlDsa65(FixedBytes<{ MlDsa65SigSpec::RAW_BYTES }>),
    /// ML-DSA-87 signature.
    MlDsa87(FixedBytes<{ MlDsa87SigSpec::RAW_BYTES }>),
    /// SLH-DSA-SHAKE-128s signature.
    SlhDsaShake128s(FixedBytes<{ SlhDsaShake128sSigSpec::RAW_BYTES }>),
    /// SLH-DSA-SHAKE-192s signature.
    SlhDsaShake192s(FixedBytes<{ SlhDsaShake192sSigSpec::RAW_BYTES }>),
    /// SLH-DSA-SHAKE-256s signature.
    SlhDsaShake256s(FixedBytes<{ SlhDsaShake256sSigSpec::RAW_BYTES }>),
}

impl SignaturePrimitive {
    /// Copies raw signature bytes for `algorithm`.
    ///
    /// # Errors
    ///
    /// [`MaterialLengthError`] when `raw` is not `algorithm`'s signature size.
    pub fn from_raw(
        algorithm: SignatureAlgorithm,
        raw: &[u8],
    ) -> Result<Self, MaterialLengthError> {
        let inline_as = |variant: fn([u8; 64]) -> Self| {
            inline(raw).map(variant).ok_or_else(|| MaterialLengthError {
                algorithm,
                expected: algorithm.signature_len(),
                actual: raw.len(),
            })
        };
        match algorithm {
            SignatureAlgorithm::Ed25519 => inline_as(Self::Ed25519),
            SignatureAlgorithm::Secp256k1 => inline_as(Self::Secp256k1),
            SignatureAlgorithm::Secp256r1 => inline_as(Self::Secp256r1),
            SignatureAlgorithm::MlDsa(_) | SignatureAlgorithm::SlhDsa(_) => {
                Self::from_bytes(algorithm, Bytes::copy_from_slice(raw))
            }
        }
    }

    /// Adopts signature bytes for `algorithm`; post-quantum signatures keep
    /// `bytes` without copying, classical signatures copy out of it.
    ///
    /// # Errors
    ///
    /// [`MaterialLengthError`] when `bytes` is not `algorithm`'s signature size.
    pub fn from_bytes(
        algorithm: SignatureAlgorithm,
        bytes: Bytes,
    ) -> Result<Self, MaterialLengthError> {
        let error = |e: ByteLengthError| MaterialLengthError {
            algorithm,
            expected: e.expected,
            actual: e.actual,
        };
        match algorithm {
            SignatureAlgorithm::Ed25519
            | SignatureAlgorithm::Secp256k1
            | SignatureAlgorithm::Secp256r1 => Self::from_raw(algorithm, &bytes),
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65) => {
                FixedBytes::new(bytes).map(Self::MlDsa65).map_err(error)
            }
            SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87) => {
                FixedBytes::new(bytes).map(Self::MlDsa87).map_err(error)
            }
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s) => FixedBytes::new(bytes)
                .map(Self::SlhDsaShake128s)
                .map_err(error),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s) => FixedBytes::new(bytes)
                .map(Self::SlhDsaShake192s)
                .map_err(error),
            SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s) => FixedBytes::new(bytes)
                .map(Self::SlhDsaShake256s)
                .map_err(error),
        }
    }

    /// The algorithm that produced this signature.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
            Self::Secp256k1(_) => SignatureAlgorithm::Secp256k1,
            Self::Secp256r1(_) => SignatureAlgorithm::Secp256r1,
            Self::MlDsa65(_) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
            Self::MlDsa87(_) => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87),
            Self::SlhDsaShake128s(_) => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s),
            Self::SlhDsaShake192s(_) => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake192s),
            Self::SlhDsaShake256s(_) => SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s),
        }
    }

    /// The raw signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(sig) | Self::Secp256k1(sig) | Self::Secp256r1(sig) => sig,
            Self::MlDsa65(sig) => sig.as_slice(),
            Self::MlDsa87(sig) => sig.as_slice(),
            Self::SlhDsaShake128s(sig) => sig.as_slice(),
            Self::SlhDsaShake192s(sig) => sig.as_slice(),
            Self::SlhDsaShake256s(sig) => sig.as_slice(),
        }
    }
}

fn inline<const N: usize>(raw: &[u8]) -> Option<[u8; N]> {
    raw.try_into().ok()
}
