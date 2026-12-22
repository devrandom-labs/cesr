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

/// CESR codes for supported digital signature algorithms.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum SignatureCode {
    /// Ed25519 64-byte signature.
    Ed25519Sig,
    /// secp256k1 (ECDSA) 64-byte signature (r || s).
    ECDSA256k1Sig,
    /// secp256r1 / P-256 (ECDSA) 64-byte signature (r || s).
    ECDSA256r1Sig,
    /// Ed448 114-byte signature.
    Ed448Sig,
    /// ML-DSA-44 2420-byte signature (FIPS 204).
    MlDsa44Sig,
    /// ML-DSA-65 3309-byte signature (FIPS 204).
    MlDsa65Sig,
    /// ML-DSA-87 4627-byte signature (FIPS 204).
    MlDsa87Sig,
    /// SLH-DSA-SHAKE-128s 7856-byte signature (FIPS 205).
    SlhDsaShake128sSig,
    /// SLH-DSA-SHAKE-192s 16224-byte signature (FIPS 205).
    SlhDsaShake192sSig,
    /// SLH-DSA-SHAKE-256s 29792-byte signature (FIPS 205).
    SlhDsaShake256sSig,
}

impl Sealed for SignatureCode {}

impl CesrCode for SignatureCode {
    fn to_matter_code(&self) -> MatterCode {
        match self {
            Self::Ed25519Sig => MatterCode::Ed25519Sig,
            Self::ECDSA256k1Sig => MatterCode::ECDSA256k1Sig,
            Self::ECDSA256r1Sig => MatterCode::ECDSA256r1Sig,
            Self::Ed448Sig => MatterCode::Ed448Sig,
            Self::MlDsa44Sig => MatterCode::MlDsa44Sig,
            Self::MlDsa65Sig => MatterCode::MlDsa65Sig,
            Self::MlDsa87Sig => MatterCode::MlDsa87Sig,
            Self::SlhDsaShake128sSig => MatterCode::SlhDsaShake128sSig,
            Self::SlhDsaShake192sSig => MatterCode::SlhDsaShake192sSig,
            Self::SlhDsaShake256sSig => MatterCode::SlhDsaShake256sSig,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Ed25519Sig => "0B",
            Self::ECDSA256k1Sig => "0C",
            Self::ECDSA256r1Sig => "0I",
            Self::Ed448Sig => "1AAE",
            Self::MlDsa44Sig => "2AAB",
            Self::MlDsa65Sig => "1AAV",
            Self::MlDsa87Sig => "3AAC",
            Self::SlhDsaShake128sSig => "2AAP",
            Self::SlhDsaShake192sSig => "1AAv",
            Self::SlhDsaShake256sSig => "2AAR",
        }
    }
}

impl TryFrom<MatterCode> for SignatureCode {
    type Error = ValidationError;

    fn try_from(code: MatterCode) -> Result<Self, Self::Error> {
        match code {
            MatterCode::Ed25519Sig => Ok(Self::Ed25519Sig),
            MatterCode::ECDSA256k1Sig => Ok(Self::ECDSA256k1Sig),
            MatterCode::ECDSA256r1Sig => Ok(Self::ECDSA256r1Sig),
            MatterCode::Ed448Sig => Ok(Self::Ed448Sig),
            MatterCode::MlDsa44Sig => Ok(Self::MlDsa44Sig),
            MatterCode::MlDsa65Sig => Ok(Self::MlDsa65Sig),
            MatterCode::MlDsa87Sig => Ok(Self::MlDsa87Sig),
            MatterCode::SlhDsaShake128sSig => Ok(Self::SlhDsaShake128sSig),
            MatterCode::SlhDsaShake192sSig => Ok(Self::SlhDsaShake192sSig),
            MatterCode::SlhDsaShake256sSig => Ok(Self::SlhDsaShake256sSig),
            _ => Err(ValidationError::UnknownMatterCode(code.to_string())),
        }
    }
}

impl From<SignatureCode> for MatterCode {
    fn from(code: SignatureCode) -> Self {
        code.to_matter_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::matter::code::MatterCode;

    #[test]
    fn signature_code_to_matter_code_roundtrip() {
        let codes = [
            (SignatureCode::Ed25519Sig, MatterCode::Ed25519Sig),
            (SignatureCode::ECDSA256k1Sig, MatterCode::ECDSA256k1Sig),
            (SignatureCode::ECDSA256r1Sig, MatterCode::ECDSA256r1Sig),
            (SignatureCode::Ed448Sig, MatterCode::Ed448Sig),
            (SignatureCode::MlDsa44Sig, MatterCode::MlDsa44Sig),
            (SignatureCode::MlDsa65Sig, MatterCode::MlDsa65Sig),
            (SignatureCode::MlDsa87Sig, MatterCode::MlDsa87Sig),
            (
                SignatureCode::SlhDsaShake128sSig,
                MatterCode::SlhDsaShake128sSig,
            ),
            (
                SignatureCode::SlhDsaShake192sSig,
                MatterCode::SlhDsaShake192sSig,
            ),
            (
                SignatureCode::SlhDsaShake256sSig,
                MatterCode::SlhDsaShake256sSig,
            ),
        ];
        for (sc, mc) in codes {
            assert_eq!(sc.to_matter_code(), mc);
            assert_eq!(SignatureCode::try_from(mc).unwrap(), sc);
            assert_eq!(MatterCode::from(sc), mc);
        }
    }

    #[test]
    fn signature_code_rejects_non_signature() {
        assert!(SignatureCode::try_from(MatterCode::Ed25519).is_err());
        assert!(SignatureCode::try_from(MatterCode::Blake3_256).is_err());
        assert!(SignatureCode::try_from(MatterCode::Ed25519Seed).is_err());
        assert!(SignatureCode::try_from(MatterCode::Short).is_err());
    }

    #[test]
    fn signature_code_as_str() {
        assert_eq!(SignatureCode::Ed25519Sig.as_str(), "0B");
        assert_eq!(SignatureCode::ECDSA256k1Sig.as_str(), "0C");
        assert_eq!(SignatureCode::ECDSA256r1Sig.as_str(), "0I");
        assert_eq!(SignatureCode::Ed448Sig.as_str(), "1AAE");
        assert_eq!(SignatureCode::MlDsa44Sig.as_str(), "2AAB");
        assert_eq!(SignatureCode::MlDsa65Sig.as_str(), "1AAV");
        assert_eq!(SignatureCode::MlDsa87Sig.as_str(), "3AAC");
        assert_eq!(SignatureCode::SlhDsaShake128sSig.as_str(), "2AAP");
        assert_eq!(SignatureCode::SlhDsaShake192sSig.as_str(), "1AAv");
        assert_eq!(SignatureCode::SlhDsaShake256sSig.as_str(), "2AAR");
    }
}
