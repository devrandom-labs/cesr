//! A signing key of any supported algorithm, built from its raw seed.

use alloc::string::ToString;
use core::fmt;

use crate::core::indexer::IndexerBuilder;
use crate::core::indexer::code::IndexMode;
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::{SeedCode, VerKeyCode};
use crate::core::primitives::{Siger, Signer, Verfer};
use crate::crypto::algo::{Ed25519, Secp256k1, Secp256r1, SignatureAlgorithm};
use crate::crypto::error::{KeyError, SignatureError};
use crate::crypto::keypair::KeyPair;
use crate::crypto::ml_dsa::MlDsaSigningKey;
use crate::crypto::slh_dsa::SlhDsaSigningKey;

/// A signing key of any [`SignatureAlgorithm`], the runtime-selected
/// counterpart of [`VerifyingKeyMaterial`](crate::crypto::VerifyingKeyMaterial).
///
/// Built from the raw seed of the algorithm's CESR seed code
/// ([`SignatureAlgorithm::seed_len`] bytes). Secrets are zeroized on drop by
/// the wrapped keys, and `Debug` prints only the algorithm.
pub enum SigningKeyMaterial {
    /// Ed25519 (RFC 8032).
    Ed25519(KeyPair<Ed25519>),
    /// ECDSA over secp256k1, low-S.
    Secp256k1(KeyPair<Secp256k1>),
    /// ECDSA over secp256r1 / NIST P-256, low-S.
    Secp256r1(KeyPair<Secp256r1>),
    /// Pure ML-DSA (FIPS 204).
    MlDsa(MlDsaSigningKey),
    /// Pure SLH-DSA (FIPS 205).
    SlhDsa(SlhDsaSigningKey),
}

impl fmt::Debug for SigningKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyMaterial")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

impl SigningKeyMaterial {
    /// Derives the key for `algorithm` from `seed`: the 32-byte Ed25519 or
    /// ECDSA private scalar seed, the 32-byte ML-DSA `ξ`, or the 3n-byte
    /// SLH-DSA `SK.seed‖SK.prf‖PK.seed`.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSeedLength`] when `seed` is not
    /// [`SignatureAlgorithm::seed_len`] bytes; [`KeyError::InvalidSeedBytes`]
    /// when an ECDSA seed is not a valid scalar (zero or not below the curve
    /// order).
    pub fn from_seed(algorithm: SignatureAlgorithm, seed: &[u8]) -> Result<Self, KeyError> {
        let expected = algorithm.seed_len();
        if seed.len() != expected {
            return Err(KeyError::InvalidSeedLength {
                expected,
                actual: seed.len(),
            });
        }
        match algorithm {
            SignatureAlgorithm::Ed25519 => seed
                .try_into()
                .map(|bytes| Self::Ed25519(KeyPair::from_seed_bytes(bytes)))
                .map_err(|_err| KeyError::InvalidSeedLength {
                    expected,
                    actual: seed.len(),
                }),
            SignatureAlgorithm::Secp256k1 => {
                KeyPair::<Secp256k1>::from_seed(&Self::signer(SeedCode::ECDSA256k1Seed, seed)?)
                    .map(Self::Secp256k1)
            }
            SignatureAlgorithm::Secp256r1 => {
                KeyPair::<Secp256r1>::from_seed(&Self::signer(SeedCode::ECDSA256r1Seed, seed)?)
                    .map(Self::Secp256r1)
            }
            SignatureAlgorithm::MlDsa(set) => seed
                .try_into()
                .map(|xi| Self::MlDsa(MlDsaSigningKey::from_seed(set, xi)))
                .map_err(|_err| KeyError::InvalidSeedLength {
                    expected,
                    actual: seed.len(),
                }),
            SignatureAlgorithm::SlhDsa(set) => {
                SlhDsaSigningKey::from_seed(set, seed).map(Self::SlhDsa)
            }
        }
    }

    fn signer(code: SeedCode, seed: &[u8]) -> Result<Signer<'_>, KeyError> {
        MatterBuilder::new()
            .with_code(code)
            .with_raw(seed)
            .map_err(|e| KeyError::BuildFailed(e.to_string()))?
            .build()
            .map_err(|e| KeyError::BuildFailed(e.to_string()))
    }

    /// The algorithm this key signs with.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
            Self::Secp256k1(_) => SignatureAlgorithm::Secp256k1,
            Self::Secp256r1(_) => SignatureAlgorithm::Secp256r1,
            Self::MlDsa(key) => SignatureAlgorithm::MlDsa(key.parameter_set()),
            Self::SlhDsa(key) => SignatureAlgorithm::SlhDsa(key.parameter_set()),
        }
    }

    /// The verification key under `code`, which must be this algorithm's
    /// transferable or non-transferable verification-key code.
    ///
    /// # Errors
    ///
    /// [`KeyError::VerKeyCodeMismatch`] when `code` belongs to another
    /// algorithm; [`KeyError::BuildFailed`] when the primitive does not build.
    pub fn verfer(&self, code: VerKeyCode) -> Result<Verfer<'static>, KeyError> {
        let algorithm = self.algorithm();
        if SignatureAlgorithm::from_verkey(code) != Some(algorithm) {
            return Err(KeyError::VerKeyCodeMismatch { algorithm, code });
        }
        match self {
            Self::Ed25519(key) => key.verfer(code).map(Verfer::into_static),
            Self::Secp256k1(key) => key.verfer(code).map(Verfer::into_static),
            Self::Secp256r1(key) => key.verfer(code).map(Verfer::into_static),
            Self::MlDsa(key) => Self::verfer_from_raw(code, key.verifying_key().as_bytes()),
            Self::SlhDsa(key) => Self::verfer_from_raw(code, key.verifying_key().as_bytes()),
        }
    }

    fn verfer_from_raw(code: VerKeyCode, raw: &[u8]) -> Result<Verfer<'static>, KeyError> {
        MatterBuilder::new()
            .with_code(code)
            .with_raw(raw.to_vec())
            .map_err(|e| KeyError::BuildFailed(e.to_string()))?
            .build()
            .map_err(|e| KeyError::BuildFailed(e.to_string()))
    }

    /// An indexed signature over `data` at `index` in `mode`. Ed25519 and
    /// ECDSA are deterministic; ML-DSA and SLH-DSA sign hedged, with fresh
    /// OS randomness as `rnd` (FIPS 204 Algorithm 2) or `opt_rand`
    /// (FIPS 205 Algorithm 22).
    ///
    /// The result carries no [`Verfer`] for any algorithm, matching a `Siger`
    /// decoded from the wire: this key does not know whether its controller
    /// is transferable, so it cannot choose the verification-key code.
    ///
    /// # Errors
    ///
    /// [`SignatureError`] when signing fails or the indexed primitive does not
    /// build.
    pub fn sign_indexed(
        &self,
        data: &[u8],
        index: u32,
        mode: IndexMode,
    ) -> Result<Siger<'static>, SignatureError> {
        match self {
            Self::Ed25519(key) => self.indexed(key.sign(data)?.raw(), index, mode),
            Self::Secp256k1(key) => self.indexed(key.sign(data)?.raw(), index, mode),
            Self::Secp256r1(key) => self.indexed(key.sign(data)?.raw(), index, mode),
            Self::MlDsa(key) => self.indexed(key.sign(data)?.as_bytes(), index, mode),
            Self::SlhDsa(key) => self.indexed(key.sign(data)?.as_bytes(), index, mode),
        }
    }

    fn indexed(
        &self,
        signature: &[u8],
        index: u32,
        mode: IndexMode,
    ) -> Result<Siger<'static>, SignatureError> {
        let indexer = IndexerBuilder::new()
            .with_code(self.algorithm().indexed_code(mode).for_index(index))
            .with_index(index)
            .map_err(|e| SignatureError::SigningFailed(e.to_string()))?
            .with_raw(signature.to_vec())
            .map_err(|e| SignatureError::SigningFailed(e.to_string()))?;
        Ok(Siger::new(indexer))
    }
}
