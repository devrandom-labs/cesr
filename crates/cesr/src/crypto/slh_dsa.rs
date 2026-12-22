//! FIPS 205 SLH-DSA (SHAKE, small-signature sets) key generation, signing
//! and verification over `fips205`: pure SLH-DSA with an empty context string.

use alloc::borrow::ToOwned;
use core::fmt;

use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use fips205::{slh_dsa_shake_128s, slh_dsa_shake_192s, slh_dsa_shake_256s};
use rand_core::OsRng;

use crate::crypto::algo::{ExactBytes, SlhDsaParameterSet};
use crate::crypto::error::{KeyError, SignatureError};
use crate::crypto::material::{CompactVerifyingKey, FixedBytes, SignaturePrimitive};

/// The FIPS 205 private key `SK.seed‖SK.prf‖PK.seed‖PK.root` of one
/// parameter set; `fips205` zeroizes it on drop.
enum PrivateKey {
    Shake128s(slh_dsa_shake_128s::PrivateKey),
    Shake192s(slh_dsa_shake_192s::PrivateKey),
    Shake256s(slh_dsa_shake_256s::PrivateKey),
}

/// Whether a signature's per-message randomizer is fresh (hedged) or derived
/// from the public seed (deterministic), FIPS 205 Algorithm 22 `opt_rand`.
#[derive(Clone, Copy)]
enum Randomizer {
    Hedged,
    Deterministic,
}

/// An SLH-DSA signing key.
///
/// Built from the CESR SLH-DSA seed — `SK.seed‖SK.prf‖PK.seed`, 3n bytes,
/// the inputs of FIPS 205 `slh_keygen_internal` (Algorithm 18) — or from
/// fresh OS randomness.
pub struct SlhDsaSigningKey {
    private: PrivateKey,
}

impl fmt::Debug for SlhDsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaSigningKey")
            .field("parameter_set", &self.parameter_set())
            .finish_non_exhaustive()
    }
}

impl SlhDsaSigningKey {
    /// Derives the key for `parameter_set` from `seed` = `SK.seed‖SK.prf‖PK.seed`.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSeedLength`] when `seed` is not
    /// [`SlhDsaParameterSet::seed_len`] bytes.
    pub fn from_seed(parameter_set: SlhDsaParameterSet, seed: &[u8]) -> Result<Self, KeyError> {
        let private = match parameter_set {
            SlhDsaParameterSet::Shake128s => {
                let [sk_seed, sk_prf, pk_seed] =
                    split_seed::<{ slh_dsa_shake_128s::N }>(parameter_set, seed)?;
                PrivateKey::Shake128s(
                    slh_dsa_shake_128s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed).1,
                )
            }
            SlhDsaParameterSet::Shake192s => {
                let [sk_seed, sk_prf, pk_seed] =
                    split_seed::<{ slh_dsa_shake_192s::N }>(parameter_set, seed)?;
                PrivateKey::Shake192s(
                    slh_dsa_shake_192s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed).1,
                )
            }
            SlhDsaParameterSet::Shake256s => {
                let [sk_seed, sk_prf, pk_seed] =
                    split_seed::<{ slh_dsa_shake_256s::N }>(parameter_set, seed)?;
                PrivateKey::Shake256s(
                    slh_dsa_shake_256s::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed).1,
                )
            }
        };
        Ok(Self { private })
    }

    /// Generates a key for `parameter_set` from OS randomness.
    ///
    /// # Errors
    ///
    /// [`KeyError::GenerationFailed`] if OS randomness is unavailable.
    pub fn generate(parameter_set: SlhDsaParameterSet) -> Result<Self, KeyError> {
        let private = match parameter_set {
            SlhDsaParameterSet::Shake128s => {
                slh_dsa_shake_128s::KG::try_keygen_with_rng(&mut OsRng)
                    .map(|(_, sk)| PrivateKey::Shake128s(sk))
            }
            SlhDsaParameterSet::Shake192s => {
                slh_dsa_shake_192s::KG::try_keygen_with_rng(&mut OsRng)
                    .map(|(_, sk)| PrivateKey::Shake192s(sk))
            }
            SlhDsaParameterSet::Shake256s => {
                slh_dsa_shake_256s::KG::try_keygen_with_rng(&mut OsRng)
                    .map(|(_, sk)| PrivateKey::Shake256s(sk))
            }
        }
        .map_err(|e| KeyError::GenerationFailed(e.to_owned()))?;
        Ok(Self { private })
    }

    /// The parameter set of this key.
    #[must_use]
    pub const fn parameter_set(&self) -> SlhDsaParameterSet {
        match self.private {
            PrivateKey::Shake128s(_) => SlhDsaParameterSet::Shake128s,
            PrivateKey::Shake192s(_) => SlhDsaParameterSet::Shake192s,
            PrivateKey::Shake256s(_) => SlhDsaParameterSet::Shake256s,
        }
    }

    /// The verification key `PK.seed‖PK.root` matching this signing key.
    #[must_use]
    pub fn verifying_key(&self) -> CompactVerifyingKey {
        match &self.private {
            PrivateKey::Shake128s(sk) => {
                CompactVerifyingKey::SlhDsaShake128s(sk.get_public_key().into_bytes())
            }
            PrivateKey::Shake192s(sk) => {
                CompactVerifyingKey::SlhDsaShake192s(sk.get_public_key().into_bytes())
            }
            PrivateKey::Shake256s(sk) => {
                CompactVerifyingKey::SlhDsaShake256s(sk.get_public_key().into_bytes())
            }
        }
    }

    /// Signs `message` with the hedged variant: a fresh OS-random randomizer.
    ///
    /// # Errors
    ///
    /// [`SignatureError::SlhDsaSigningFailed`] if OS randomness is unavailable.
    pub fn sign(&self, message: &[u8]) -> Result<SignaturePrimitive, SignatureError> {
        self.sign_with(message, Randomizer::Hedged)
    }

    /// Signs `message` with the deterministic variant (`opt_rand = PK.seed`):
    /// equal inputs give equal signatures.
    ///
    /// # Errors
    ///
    /// [`SignatureError::SlhDsaSigningFailed`] if the signer fails.
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<SignaturePrimitive, SignatureError> {
        self.sign_with(message, Randomizer::Deterministic)
    }

    fn sign_with(
        &self,
        message: &[u8],
        randomizer: Randomizer,
    ) -> Result<SignaturePrimitive, SignatureError> {
        let hedged = matches!(randomizer, Randomizer::Hedged);
        match &self.private {
            PrivateKey::Shake128s(sk) => sk
                .try_sign_with_rng(&mut OsRng, message, &[], hedged)
                .map(|sig| SignaturePrimitive::SlhDsaShake128s(FixedBytes::from_array(&sig))),
            PrivateKey::Shake192s(sk) => sk
                .try_sign_with_rng(&mut OsRng, message, &[], hedged)
                .map(|sig| SignaturePrimitive::SlhDsaShake192s(FixedBytes::from_array(&sig))),
            PrivateKey::Shake256s(sk) => sk
                .try_sign_with_rng(&mut OsRng, message, &[], hedged)
                .map(|sig| SignaturePrimitive::SlhDsaShake256s(FixedBytes::from_array(&sig))),
        }
        .map_err(SignatureError::SlhDsaSigningFailed)
    }
}

impl SlhDsaParameterSet {
    /// Verifies a pure SLH-DSA `signature` with an empty context string
    /// (FIPS 205 Algorithm 24).
    pub(crate) fn verify(
        self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureError> {
        let valid = match self {
            Self::Shake128s => {
                let encoded = signature.signature_array()?;
                slh_dsa_shake_128s::PublicKey::try_from_bytes(*key.public_key_array()?)
                    .map(|pk| pk.verify(message, encoded, &[]))
            }
            Self::Shake192s => {
                let encoded = signature.signature_array()?;
                slh_dsa_shake_192s::PublicKey::try_from_bytes(*key.public_key_array()?)
                    .map(|pk| pk.verify(message, encoded, &[]))
            }
            Self::Shake256s => {
                let encoded = signature.signature_array()?;
                slh_dsa_shake_256s::PublicKey::try_from_bytes(*key.public_key_array()?)
                    .map(|pk| pk.verify(message, encoded, &[]))
            }
        }
        .map_err(|e| SignatureError::VerificationFailed(e.to_owned()))?;
        if valid {
            Ok(())
        } else {
            Err(SignatureError::Invalid)
        }
    }
}

fn split_seed<const N: usize>(
    parameter_set: SlhDsaParameterSet,
    seed: &[u8],
) -> Result<[&[u8; N]; 3], KeyError> {
    match seed.as_chunks::<N>() {
        ([sk_seed, sk_prf, pk_seed], []) => Ok([sk_seed, sk_prf, pk_seed]),
        _ => Err(KeyError::InvalidSeedLength {
            expected: parameter_set.seed_len(),
            actual: seed.len(),
        }),
    }
}
