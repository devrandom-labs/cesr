//! FIPS 204 ML-DSA key generation, signing and verification over
//! `libcrux-ml-dsa`: pure ML-DSA with an empty context string, as keripy
//! signs and verifies.

use alloc::boxed::Box;
use alloc::string::ToString;
use core::fmt;

use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65SigningKey};
use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87SigningKey};
use libcrux_ml_dsa::{
    MLDSASignature, MLDSAVerificationKey, SIGNING_RANDOMNESS_SIZE,
    SigningError as MlDsaSigningError, VerificationError as MlDsaVerificationError,
};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::core::layout::{
    MlDsa65KeySpec, MlDsa65SigSpec, MlDsa87KeySpec, MlDsa87SigSpec, PrimitiveCodeSpec,
};
use crate::crypto::algo::{ExactBytes, MlDsaParameterSet};
use crate::crypto::error::{KeyError, SignatureError};
use crate::crypto::material::{FixedBytes, SignaturePrimitive, VerifyingKeyMaterial};

/// The expanded FIPS 204 signing key, boxed and zeroized on drop.
enum ExpandedKey {
    MlDsa65(Box<MLDSA65SigningKey>),
    MlDsa87(Box<MLDSA87SigningKey>),
}

impl Drop for ExpandedKey {
    fn drop(&mut self) {
        match self {
            Self::MlDsa65(key) => key.as_mut_slice().zeroize(),
            Self::MlDsa87(key) => key.as_mut_slice().zeroize(),
        }
    }
}

/// An ML-DSA signing key with its verification key.
///
/// Built from the 32-byte seed `ξ` of FIPS 204 `ML-DSA.KeyGen` — the raw
/// material of the CESR ML-DSA seed primitives — or from fresh OS randomness.
/// The expanded secret key is zeroized on drop. `libcrux-ml-dsa` takes seeds
/// and randomness by value, so stack copies made inside it are outside this
/// type's reach.
pub struct MlDsaSigningKey {
    expanded: ExpandedKey,
    verifying_key: VerifyingKeyMaterial,
}

impl fmt::Debug for MlDsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigningKey")
            .field("parameter_set", &self.parameter_set())
            .finish_non_exhaustive()
    }
}

impl MlDsaSigningKey {
    /// Derives the key pair for `parameter_set` from the seed `ξ`
    /// (FIPS 204 Algorithm 1, deterministic in `seed`).
    #[must_use]
    pub fn from_seed(
        parameter_set: MlDsaParameterSet,
        seed: &[u8; MlDsaParameterSet::SEED_LEN],
    ) -> Self {
        match parameter_set {
            MlDsaParameterSet::MlDsa65 => {
                let pair = ml_dsa_65::generate_key_pair(*seed);
                Self {
                    verifying_key: VerifyingKeyMaterial::MlDsa65(FixedBytes::from_array(
                        pair.verification_key.as_ref(),
                    )),
                    expanded: ExpandedKey::MlDsa65(Box::new(pair.signing_key)),
                }
            }
            MlDsaParameterSet::MlDsa87 => {
                let pair = ml_dsa_87::generate_key_pair(*seed);
                Self {
                    verifying_key: VerifyingKeyMaterial::MlDsa87(FixedBytes::from_array(
                        pair.verification_key.as_ref(),
                    )),
                    expanded: ExpandedKey::MlDsa87(Box::new(pair.signing_key)),
                }
            }
        }
    }

    /// Generates a key pair for `parameter_set` from an OS-random seed.
    ///
    /// # Errors
    ///
    /// [`KeyError::GenerationFailed`] if OS randomness is unavailable.
    pub fn generate(parameter_set: MlDsaParameterSet) -> Result<Self, KeyError> {
        let mut seed = Zeroizing::new([0u8; MlDsaParameterSet::SEED_LEN]);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|e| KeyError::GenerationFailed(e.to_string()))?;
        Ok(Self::from_seed(parameter_set, &seed))
    }

    /// The parameter set of this key.
    #[must_use]
    pub const fn parameter_set(&self) -> MlDsaParameterSet {
        match self.expanded {
            ExpandedKey::MlDsa65(_) => MlDsaParameterSet::MlDsa65,
            ExpandedKey::MlDsa87(_) => MlDsaParameterSet::MlDsa87,
        }
    }

    /// The verification key matching this signing key.
    #[must_use]
    pub const fn verifying_key(&self) -> &VerifyingKeyMaterial {
        &self.verifying_key
    }

    /// Signs `message` with hedged ML-DSA (FIPS 204 Algorithm 2 with 32
    /// bytes of fresh OS randomness).
    ///
    /// # Errors
    ///
    /// [`SignatureError::Randomness`] if OS randomness is unavailable;
    /// [`SignatureError::RejectionSamplingExhausted`] if signing exhausts its
    /// bounded rejection-sampling attempts.
    pub fn sign(&self, message: &[u8]) -> Result<SignaturePrimitive, SignatureError> {
        let mut randomness = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
        OsRng
            .try_fill_bytes(randomness.as_mut())
            .map_err(SignatureError::Randomness)?;
        self.sign_with(message, *randomness)
    }

    /// Signs `message` with the deterministic ML-DSA variant (FIPS 204
    /// Algorithm 2 with `rnd = {0}³²`): equal inputs give equal signatures.
    ///
    /// # Errors
    ///
    /// [`SignatureError::RejectionSamplingExhausted`] if signing exhausts its
    /// bounded rejection-sampling attempts.
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<SignaturePrimitive, SignatureError> {
        self.sign_with(message, [0u8; SIGNING_RANDOMNESS_SIZE])
    }

    fn sign_with(
        &self,
        message: &[u8],
        randomness: [u8; SIGNING_RANDOMNESS_SIZE],
    ) -> Result<SignaturePrimitive, SignatureError> {
        match &self.expanded {
            ExpandedKey::MlDsa65(key) => ml_dsa_65::sign(key, message, &[], randomness)
                .map(|sig| SignaturePrimitive::MlDsa65(FixedBytes::from_array(sig.as_ref()))),
            ExpandedKey::MlDsa87(key) => ml_dsa_87::sign(key, message, &[], randomness)
                .map(|sig| SignaturePrimitive::MlDsa87(FixedBytes::from_array(sig.as_ref()))),
        }
        .map_err(|error| signing_failure(&error))
    }
}

impl MlDsaParameterSet {
    /// Verifies a pure ML-DSA `signature` with an empty context string
    /// (FIPS 204 Algorithm 3).
    pub(crate) fn verify(
        self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureError> {
        match self {
            Self::MlDsa65 => ml_dsa_65::verify(
                &MLDSAVerificationKey::new(
                    *key.public_key_array::<{ MlDsa65KeySpec::RAW_BYTES }>()?,
                ),
                message,
                &[],
                &MLDSASignature::new(
                    *signature.signature_array::<{ MlDsa65SigSpec::RAW_BYTES }>()?,
                ),
            ),
            Self::MlDsa87 => ml_dsa_87::verify(
                &MLDSAVerificationKey::new(
                    *key.public_key_array::<{ MlDsa87KeySpec::RAW_BYTES }>()?,
                ),
                message,
                &[],
                &MLDSASignature::new(
                    *signature.signature_array::<{ MlDsa87SigSpec::RAW_BYTES }>()?,
                ),
            ),
        }
        .map_err(|error| verification_failure(&error))
    }
}

const fn verification_failure(error: &MlDsaVerificationError) -> SignatureError {
    match error {
        MlDsaVerificationError::MalformedHintError => SignatureError::MalformedHint,
        MlDsaVerificationError::SignerResponseExceedsBoundError => {
            SignatureError::ResponseNormExceeded
        }
        MlDsaVerificationError::CommitmentHashesDontMatchError => SignatureError::Invalid,
        MlDsaVerificationError::VerificationContextTooLongError => SignatureError::ContextTooLong,
    }
}

const fn signing_failure(error: &MlDsaSigningError) -> SignatureError {
    match error {
        MlDsaSigningError::RejectionSamplingError => SignatureError::RejectionSamplingExhausted,
        MlDsaSigningError::ContextTooLongError => SignatureError::ContextTooLong,
    }
}
