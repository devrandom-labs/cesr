use super::cesr_code::CesrCode;
use super::matter_code::MatterCode;
use super::sealed::Sealed;
use super::verkey::VerKeyCode;
use crate::core::matter::error::ValidationError;
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::string::ToString;

/// CESR codes for supported private key (seed) types.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum SeedCode {
    /// Ed25519 32-byte private key seed.
    Ed25519Seed,
    /// secp256k1 (ECDSA) 32-byte private key seed.
    ECDSA256k1Seed,
    /// Ed448 56-byte private key seed.
    Ed448Seed,
    /// secp256r1 / P-256 (ECDSA) 32-byte private key seed.
    ECDSA256r1Seed,
    /// ML-DSA-44 32-byte key-generation seed `ξ` (FIPS 204 Algorithm 1).
    MlDsa44Seed,
    /// ML-DSA-65 32-byte key-generation seed `ξ` (FIPS 204 Algorithm 1).
    MlDsa65Seed,
    /// ML-DSA-87 32-byte key-generation seed `ξ` (FIPS 204 Algorithm 1).
    MlDsa87Seed,
    /// SLH-DSA-SHAKE-128s 48-byte seed `SK.seed‖SK.prf‖PK.seed` (FIPS 205 key generation inputs).
    SlhDsaShake128sSeed,
    /// SLH-DSA-SHAKE-192s 72-byte seed `SK.seed‖SK.prf‖PK.seed` (FIPS 205 key generation inputs).
    SlhDsaShake192sSeed,
    /// SLH-DSA-SHAKE-256s 96-byte seed `SK.seed‖SK.prf‖PK.seed` (FIPS 205 key generation inputs).
    SlhDsaShake256sSeed,
}

impl SeedCode {
    /// Returns the corresponding [`VerKeyCode`] for the public key derived from this seed.
    #[must_use]
    pub const fn verkey_code(&self) -> VerKeyCode {
        match self {
            Self::Ed25519Seed => VerKeyCode::Ed25519,
            Self::ECDSA256k1Seed => VerKeyCode::ECDSA256k1,
            Self::Ed448Seed => VerKeyCode::Ed448,
            Self::ECDSA256r1Seed => VerKeyCode::ECDSA256r1,
            Self::MlDsa44Seed => VerKeyCode::MlDsa44,
            Self::MlDsa65Seed => VerKeyCode::MlDsa65,
            Self::MlDsa87Seed => VerKeyCode::MlDsa87,
            Self::SlhDsaShake128sSeed => VerKeyCode::SlhDsaShake128s,
            Self::SlhDsaShake192sSeed => VerKeyCode::SlhDsaShake192s,
            Self::SlhDsaShake256sSeed => VerKeyCode::SlhDsaShake256s,
        }
    }
}

impl Sealed for SeedCode {}

impl CesrCode for SeedCode {
    fn to_matter_code(&self) -> MatterCode {
        match self {
            Self::Ed25519Seed => MatterCode::Ed25519Seed,
            Self::ECDSA256k1Seed => MatterCode::ECDSA256k1Seed,
            Self::Ed448Seed => MatterCode::Ed448Seed,
            Self::ECDSA256r1Seed => MatterCode::ECDSA256r1Seed,
            Self::MlDsa44Seed => MatterCode::MlDsa44Seed,
            Self::MlDsa65Seed => MatterCode::MlDsa65Seed,
            Self::MlDsa87Seed => MatterCode::MlDsa87Seed,
            Self::SlhDsaShake128sSeed => MatterCode::SlhDsaShake128sSeed,
            Self::SlhDsaShake192sSeed => MatterCode::SlhDsaShake192sSeed,
            Self::SlhDsaShake256sSeed => MatterCode::SlhDsaShake256sSeed,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Ed25519Seed => "A",
            Self::ECDSA256k1Seed => "J",
            Self::Ed448Seed => "K",
            Self::ECDSA256r1Seed => "Q",
            Self::MlDsa44Seed => "2AAA",
            Self::MlDsa65Seed => "2AAC",
            Self::MlDsa87Seed => "2AAF",
            Self::SlhDsaShake128sSeed => "1AAZ",
            Self::SlhDsaShake192sSeed => "1AAd",
            Self::SlhDsaShake256sSeed => "1AAh",
        }
    }
}

impl TryFrom<MatterCode> for SeedCode {
    type Error = ValidationError;

    fn try_from(code: MatterCode) -> Result<Self, Self::Error> {
        match code {
            MatterCode::Ed25519Seed => Ok(Self::Ed25519Seed),
            MatterCode::ECDSA256k1Seed => Ok(Self::ECDSA256k1Seed),
            MatterCode::Ed448Seed => Ok(Self::Ed448Seed),
            MatterCode::ECDSA256r1Seed => Ok(Self::ECDSA256r1Seed),
            MatterCode::MlDsa44Seed => Ok(Self::MlDsa44Seed),
            MatterCode::MlDsa65Seed => Ok(Self::MlDsa65Seed),
            MatterCode::MlDsa87Seed => Ok(Self::MlDsa87Seed),
            MatterCode::SlhDsaShake128sSeed => Ok(Self::SlhDsaShake128sSeed),
            MatterCode::SlhDsaShake192sSeed => Ok(Self::SlhDsaShake192sSeed),
            MatterCode::SlhDsaShake256sSeed => Ok(Self::SlhDsaShake256sSeed),
            _ => Err(ValidationError::UnknownMatterCode(code.to_string())),
        }
    }
}

impl From<SeedCode> for MatterCode {
    fn from(code: SeedCode) -> Self {
        code.to_matter_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::matter::code::MatterCode;
    use crate::core::matter::code::VerKeyCode;

    #[test]
    fn seed_code_to_matter_code_roundtrip() {
        let codes = [
            (SeedCode::Ed25519Seed, MatterCode::Ed25519Seed),
            (SeedCode::ECDSA256k1Seed, MatterCode::ECDSA256k1Seed),
            (SeedCode::Ed448Seed, MatterCode::Ed448Seed),
            (SeedCode::ECDSA256r1Seed, MatterCode::ECDSA256r1Seed),
            (SeedCode::MlDsa44Seed, MatterCode::MlDsa44Seed),
            (SeedCode::MlDsa65Seed, MatterCode::MlDsa65Seed),
            (SeedCode::MlDsa87Seed, MatterCode::MlDsa87Seed),
            (
                SeedCode::SlhDsaShake128sSeed,
                MatterCode::SlhDsaShake128sSeed,
            ),
            (
                SeedCode::SlhDsaShake192sSeed,
                MatterCode::SlhDsaShake192sSeed,
            ),
            (
                SeedCode::SlhDsaShake256sSeed,
                MatterCode::SlhDsaShake256sSeed,
            ),
        ];
        for (sc, mc) in codes {
            assert_eq!(sc.to_matter_code(), mc);
            assert_eq!(SeedCode::try_from(mc).unwrap(), sc);
            assert_eq!(MatterCode::from(sc), mc);
        }
    }

    #[test]
    fn seed_code_rejects_non_seed() {
        assert!(SeedCode::try_from(MatterCode::Ed25519).is_err());
        assert!(SeedCode::try_from(MatterCode::Blake3_256).is_err());
        assert!(SeedCode::try_from(MatterCode::Short).is_err());
    }

    #[test]
    fn seed_code_as_str() {
        assert_eq!(SeedCode::Ed25519Seed.as_str(), "A");
        assert_eq!(SeedCode::ECDSA256k1Seed.as_str(), "J");
        assert_eq!(SeedCode::Ed448Seed.as_str(), "K");
        assert_eq!(SeedCode::ECDSA256r1Seed.as_str(), "Q");
    }

    #[test]
    fn seed_code_verkey_relationship() {
        assert_eq!(SeedCode::Ed25519Seed.verkey_code(), VerKeyCode::Ed25519);
        assert_eq!(
            SeedCode::ECDSA256k1Seed.verkey_code(),
            VerKeyCode::ECDSA256k1
        );
        assert_eq!(SeedCode::Ed448Seed.verkey_code(), VerKeyCode::Ed448);
        assert_eq!(
            SeedCode::ECDSA256r1Seed.verkey_code(),
            VerKeyCode::ECDSA256r1
        );
        assert_eq!(SeedCode::MlDsa44Seed.verkey_code(), VerKeyCode::MlDsa44);
        assert_eq!(SeedCode::MlDsa65Seed.verkey_code(), VerKeyCode::MlDsa65);
        assert_eq!(SeedCode::MlDsa87Seed.verkey_code(), VerKeyCode::MlDsa87);
        assert_eq!(
            SeedCode::SlhDsaShake128sSeed.verkey_code(),
            VerKeyCode::SlhDsaShake128s
        );
        assert_eq!(
            SeedCode::SlhDsaShake192sSeed.verkey_code(),
            VerKeyCode::SlhDsaShake192s
        );
        assert_eq!(
            SeedCode::SlhDsaShake256sSeed.verkey_code(),
            VerKeyCode::SlhDsaShake256s
        );
    }
}
