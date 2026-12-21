use super::cesr_code::CesrCode;
use super::matter_code::MatterCode;
use super::sealed::Sealed;
use crate::core::matter::error::ValidationError;
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::string::ToString;

/// CESR codes for verification (public) keys, both transferable and non-transferable.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum VerKeyCode {
    /// Ed25519 transferable (rotatable) public key.
    Ed25519,
    /// Ed25519 non-transferable (non-rotatable) public key.
    Ed25519N,
    /// secp256k1 (ECDSA) transferable compressed public key.
    ECDSA256k1,
    /// secp256k1 (ECDSA) non-transferable compressed public key.
    ECDSA256k1N,
    /// Ed448 transferable public key.
    Ed448,
    /// Ed448 non-transferable public key.
    Ed448N,
    /// secp256r1 / P-256 (ECDSA) transferable compressed public key.
    ECDSA256r1,
    /// secp256r1 / P-256 (ECDSA) non-transferable compressed public key.
    ECDSA256r1N,
    /// ML-DSA-44 transferable public key (FIPS 204, 1312 bytes).
    MlDsa44,
    /// ML-DSA-44 non-transferable public key (FIPS 204, 1312 bytes).
    MlDsa44N,
    /// ML-DSA-65 transferable public key (FIPS 204, 1952 bytes).
    MlDsa65,
    /// ML-DSA-65 non-transferable public key (FIPS 204, 1952 bytes).
    MlDsa65N,
    /// ML-DSA-87 transferable public key (FIPS 204, 2592 bytes).
    MlDsa87,
    /// ML-DSA-87 non-transferable public key (FIPS 204, 2592 bytes).
    MlDsa87N,
    /// SLH-DSA-SHAKE-128s transferable public key (FIPS 205, 32 bytes).
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128s non-transferable public key (FIPS 205, 32 bytes).
    SlhDsaShake128sN,
    /// SLH-DSA-SHAKE-192s transferable public key (FIPS 205, 48 bytes).
    SlhDsaShake192s,
    /// SLH-DSA-SHAKE-192s non-transferable public key (FIPS 205, 48 bytes).
    SlhDsaShake192sN,
    /// SLH-DSA-SHAKE-256s transferable public key (FIPS 205, 64 bytes).
    SlhDsaShake256s,
    /// SLH-DSA-SHAKE-256s non-transferable public key (FIPS 205, 64 bytes).
    SlhDsaShake256sN,
}

impl VerKeyCode {
    /// Returns `true` if this key can be rotated (transferable prefix).
    #[must_use]
    pub const fn is_transferable(&self) -> bool {
        matches!(
            self,
            Self::Ed25519
                | Self::ECDSA256k1
                | Self::Ed448
                | Self::ECDSA256r1
                | Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaShake128s
                | Self::SlhDsaShake192s
                | Self::SlhDsaShake256s
        )
    }

    /// Returns `true` if this key cannot be rotated (non-transferable prefix).
    #[must_use]
    pub const fn is_non_transferable(&self) -> bool {
        !self.is_transferable()
    }
}

impl Sealed for VerKeyCode {}

impl CesrCode for VerKeyCode {
    fn to_matter_code(&self) -> MatterCode {
        match self {
            Self::Ed25519 => MatterCode::Ed25519,
            Self::Ed25519N => MatterCode::Ed25519N,
            Self::ECDSA256k1 => MatterCode::ECDSA256k1,
            Self::ECDSA256k1N => MatterCode::ECDSA256k1N,
            Self::Ed448 => MatterCode::Ed448,
            Self::Ed448N => MatterCode::Ed448N,
            Self::ECDSA256r1 => MatterCode::ECDSA256r1,
            Self::ECDSA256r1N => MatterCode::ECDSA256r1N,
            Self::MlDsa44 => MatterCode::MlDsa44,
            Self::MlDsa44N => MatterCode::MlDsa44N,
            Self::MlDsa65 => MatterCode::MlDsa65,
            Self::MlDsa65N => MatterCode::MlDsa65N,
            Self::MlDsa87 => MatterCode::MlDsa87,
            Self::MlDsa87N => MatterCode::MlDsa87N,
            Self::SlhDsaShake128s => MatterCode::SlhDsaShake128s,
            Self::SlhDsaShake128sN => MatterCode::SlhDsaShake128sN,
            Self::SlhDsaShake192s => MatterCode::SlhDsaShake192s,
            Self::SlhDsaShake192sN => MatterCode::SlhDsaShake192sN,
            Self::SlhDsaShake256s => MatterCode::SlhDsaShake256s,
            Self::SlhDsaShake256sN => MatterCode::SlhDsaShake256sN,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Ed25519 => "D",
            Self::Ed25519N => "B",
            Self::ECDSA256k1 => "1AAB",
            Self::ECDSA256k1N => "1AAA",
            Self::Ed448 => "1AAD",
            Self::Ed448N => "1AAC",
            Self::ECDSA256r1 => "1AAJ",
            Self::ECDSA256r1N => "1AAI",
            Self::MlDsa44 => "3AAB",
            Self::MlDsa44N => "3AAA",
            Self::MlDsa65 => "2AAE",
            Self::MlDsa65N => "2AAD",
            Self::MlDsa87 => "1AAX",
            Self::MlDsa87N => "1AAW",
            Self::SlhDsaShake128s => "2AAJ",
            Self::SlhDsaShake128sN => "2AAI",
            Self::SlhDsaShake192s => "1AAn",
            Self::SlhDsaShake192sN => "1AAm",
            Self::SlhDsaShake256s => "3AAG",
            Self::SlhDsaShake256sN => "3AAF",
        }
    }
}

impl TryFrom<MatterCode> for VerKeyCode {
    type Error = ValidationError;

    fn try_from(code: MatterCode) -> Result<Self, Self::Error> {
        match code {
            MatterCode::Ed25519 => Ok(Self::Ed25519),
            MatterCode::Ed25519N => Ok(Self::Ed25519N),
            MatterCode::ECDSA256k1 => Ok(Self::ECDSA256k1),
            MatterCode::ECDSA256k1N => Ok(Self::ECDSA256k1N),
            MatterCode::Ed448 => Ok(Self::Ed448),
            MatterCode::Ed448N => Ok(Self::Ed448N),
            MatterCode::ECDSA256r1 => Ok(Self::ECDSA256r1),
            MatterCode::ECDSA256r1N => Ok(Self::ECDSA256r1N),
            MatterCode::MlDsa44 => Ok(Self::MlDsa44),
            MatterCode::MlDsa44N => Ok(Self::MlDsa44N),
            MatterCode::MlDsa65 => Ok(Self::MlDsa65),
            MatterCode::MlDsa65N => Ok(Self::MlDsa65N),
            MatterCode::MlDsa87 => Ok(Self::MlDsa87),
            MatterCode::MlDsa87N => Ok(Self::MlDsa87N),
            MatterCode::SlhDsaShake128s => Ok(Self::SlhDsaShake128s),
            MatterCode::SlhDsaShake128sN => Ok(Self::SlhDsaShake128sN),
            MatterCode::SlhDsaShake192s => Ok(Self::SlhDsaShake192s),
            MatterCode::SlhDsaShake192sN => Ok(Self::SlhDsaShake192sN),
            MatterCode::SlhDsaShake256s => Ok(Self::SlhDsaShake256s),
            MatterCode::SlhDsaShake256sN => Ok(Self::SlhDsaShake256sN),
            _ => Err(ValidationError::UnknownMatterCode(code.to_string())),
        }
    }
}

impl From<VerKeyCode> for MatterCode {
    fn from(code: VerKeyCode) -> Self {
        code.to_matter_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::matter::code::MatterCode;

    #[test]
    fn verkey_code_to_matter_code_roundtrip() {
        let codes = [
            (VerKeyCode::Ed25519, MatterCode::Ed25519),
            (VerKeyCode::Ed25519N, MatterCode::Ed25519N),
            (VerKeyCode::ECDSA256k1, MatterCode::ECDSA256k1),
            (VerKeyCode::ECDSA256k1N, MatterCode::ECDSA256k1N),
            (VerKeyCode::Ed448, MatterCode::Ed448),
            (VerKeyCode::Ed448N, MatterCode::Ed448N),
            (VerKeyCode::ECDSA256r1, MatterCode::ECDSA256r1),
            (VerKeyCode::ECDSA256r1N, MatterCode::ECDSA256r1N),
            (VerKeyCode::MlDsa44, MatterCode::MlDsa44),
            (VerKeyCode::MlDsa44N, MatterCode::MlDsa44N),
            (VerKeyCode::MlDsa65, MatterCode::MlDsa65),
            (VerKeyCode::MlDsa65N, MatterCode::MlDsa65N),
            (VerKeyCode::MlDsa87, MatterCode::MlDsa87),
            (VerKeyCode::MlDsa87N, MatterCode::MlDsa87N),
            (VerKeyCode::SlhDsaShake128s, MatterCode::SlhDsaShake128s),
            (VerKeyCode::SlhDsaShake128sN, MatterCode::SlhDsaShake128sN),
            (VerKeyCode::SlhDsaShake192s, MatterCode::SlhDsaShake192s),
            (VerKeyCode::SlhDsaShake192sN, MatterCode::SlhDsaShake192sN),
            (VerKeyCode::SlhDsaShake256s, MatterCode::SlhDsaShake256s),
            (VerKeyCode::SlhDsaShake256sN, MatterCode::SlhDsaShake256sN),
        ];
        for (vk, mc) in codes {
            assert_eq!(vk.to_matter_code(), mc);
            assert_eq!(VerKeyCode::try_from(mc).unwrap(), vk);
            assert_eq!(MatterCode::from(vk), mc);
        }
    }

    #[test]
    fn verkey_code_rejects_non_verkey() {
        assert!(VerKeyCode::try_from(MatterCode::Blake3_256).is_err());
        assert!(VerKeyCode::try_from(MatterCode::Ed25519Seed).is_err());
        assert!(VerKeyCode::try_from(MatterCode::Ed25519Sig).is_err());
        assert!(VerKeyCode::try_from(MatterCode::Short).is_err());
    }

    #[test]
    fn verkey_code_transferability() {
        assert!(VerKeyCode::Ed25519.is_transferable());
        assert!(!VerKeyCode::Ed25519.is_non_transferable());
        assert!(!VerKeyCode::Ed25519N.is_transferable());
        assert!(VerKeyCode::Ed25519N.is_non_transferable());
        for (transferable, non_transferable) in [
            (VerKeyCode::MlDsa44, VerKeyCode::MlDsa44N),
            (VerKeyCode::MlDsa65, VerKeyCode::MlDsa65N),
            (VerKeyCode::MlDsa87, VerKeyCode::MlDsa87N),
            (VerKeyCode::SlhDsaShake128s, VerKeyCode::SlhDsaShake128sN),
            (VerKeyCode::SlhDsaShake192s, VerKeyCode::SlhDsaShake192sN),
            (VerKeyCode::SlhDsaShake256s, VerKeyCode::SlhDsaShake256sN),
        ] {
            assert!(transferable.is_transferable());
            assert!(non_transferable.is_non_transferable());
            assert!(!transferable.to_matter_code().is_non_transferable());
            assert!(non_transferable.to_matter_code().is_non_transferable());
        }
    }

    #[test]
    fn verkey_code_as_str() {
        assert_eq!(VerKeyCode::Ed25519.as_str(), "D");
        assert_eq!(VerKeyCode::Ed25519N.as_str(), "B");
        assert_eq!(VerKeyCode::ECDSA256k1N.as_str(), "1AAA");
    }
}
