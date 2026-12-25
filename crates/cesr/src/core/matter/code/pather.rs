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

/// CESR codes for paths and routes.
///
/// A path whose parts are all Base64 text without `-` is a `StrB64` value;
/// any other route is its UTF-8 bytes. Tags and labels are not path codes.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[allow(
    non_camel_case_types,
    reason = "variable-size code names use underscores by convention"
)]
pub enum PatherCode {
    /// Variable-length Base64 path (lead 0).
    StrB64_L0,
    /// Variable-length Base64 path (lead 1).
    StrB64_L1,
    /// Variable-length Base64 path (lead 2).
    StrB64_L2,
    /// Variable-length big Base64 path (lead 0).
    StrB64Big_L0,
    /// Variable-length big Base64 path (lead 1).
    StrB64Big_L1,
    /// Variable-length big Base64 path (lead 2).
    StrB64Big_L2,
    /// Variable-length byte path (lead 0).
    Bytes_L0,
    /// Variable-length byte path (lead 1).
    Bytes_L1,
    /// Variable-length byte path (lead 2).
    Bytes_L2,
    /// Variable-length big byte path (lead 0).
    BytesBig_L0,
    /// Variable-length big byte path (lead 1).
    BytesBig_L1,
    /// Variable-length big byte path (lead 2).
    BytesBig_L2,
}

impl Sealed for PatherCode {}

impl CesrCode for PatherCode {
    fn to_matter_code(&self) -> MatterCode {
        match self {
            Self::StrB64_L0 => MatterCode::StrB64_L0,
            Self::StrB64_L1 => MatterCode::StrB64_L1,
            Self::StrB64_L2 => MatterCode::StrB64_L2,
            Self::StrB64Big_L0 => MatterCode::StrB64Big_L0,
            Self::StrB64Big_L1 => MatterCode::StrB64Big_L1,
            Self::StrB64Big_L2 => MatterCode::StrB64Big_L2,
            Self::Bytes_L0 => MatterCode::Bytes_L0,
            Self::Bytes_L1 => MatterCode::Bytes_L1,
            Self::Bytes_L2 => MatterCode::Bytes_L2,
            Self::BytesBig_L0 => MatterCode::BytesBig_L0,
            Self::BytesBig_L1 => MatterCode::BytesBig_L1,
            Self::BytesBig_L2 => MatterCode::BytesBig_L2,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::StrB64_L0 => "4A",
            Self::StrB64_L1 => "5A",
            Self::StrB64_L2 => "6A",
            Self::StrB64Big_L0 => "7AAA",
            Self::StrB64Big_L1 => "8AAA",
            Self::StrB64Big_L2 => "9AAA",
            Self::Bytes_L0 => "4B",
            Self::Bytes_L1 => "5B",
            Self::Bytes_L2 => "6B",
            Self::BytesBig_L0 => "7AAB",
            Self::BytesBig_L1 => "8AAB",
            Self::BytesBig_L2 => "9AAB",
        }
    }
}

impl TryFrom<MatterCode> for PatherCode {
    type Error = ValidationError;

    fn try_from(code: MatterCode) -> Result<Self, Self::Error> {
        match code {
            MatterCode::StrB64_L0 => Ok(Self::StrB64_L0),
            MatterCode::StrB64_L1 => Ok(Self::StrB64_L1),
            MatterCode::StrB64_L2 => Ok(Self::StrB64_L2),
            MatterCode::StrB64Big_L0 => Ok(Self::StrB64Big_L0),
            MatterCode::StrB64Big_L1 => Ok(Self::StrB64Big_L1),
            MatterCode::StrB64Big_L2 => Ok(Self::StrB64Big_L2),
            MatterCode::Bytes_L0 => Ok(Self::Bytes_L0),
            MatterCode::Bytes_L1 => Ok(Self::Bytes_L1),
            MatterCode::Bytes_L2 => Ok(Self::Bytes_L2),
            MatterCode::BytesBig_L0 => Ok(Self::BytesBig_L0),
            MatterCode::BytesBig_L1 => Ok(Self::BytesBig_L1),
            MatterCode::BytesBig_L2 => Ok(Self::BytesBig_L2),
            _ => Err(ValidationError::UnknownMatterCode(code.to_string())),
        }
    }
}

impl From<PatherCode> for MatterCode {
    fn from(code: PatherCode) -> Self {
        code.to_matter_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pather_codes_round_trip_through_matter_codes() {
        for (code, matter, hard) in [
            (PatherCode::StrB64_L0, MatterCode::StrB64_L0, "4A"),
            (PatherCode::StrB64_L1, MatterCode::StrB64_L1, "5A"),
            (PatherCode::StrB64_L2, MatterCode::StrB64_L2, "6A"),
            (PatherCode::StrB64Big_L0, MatterCode::StrB64Big_L0, "7AAA"),
            (PatherCode::StrB64Big_L1, MatterCode::StrB64Big_L1, "8AAA"),
            (PatherCode::StrB64Big_L2, MatterCode::StrB64Big_L2, "9AAA"),
            (PatherCode::Bytes_L0, MatterCode::Bytes_L0, "4B"),
            (PatherCode::Bytes_L1, MatterCode::Bytes_L1, "5B"),
            (PatherCode::Bytes_L2, MatterCode::Bytes_L2, "6B"),
            (PatherCode::BytesBig_L0, MatterCode::BytesBig_L0, "7AAB"),
            (PatherCode::BytesBig_L1, MatterCode::BytesBig_L1, "8AAB"),
            (PatherCode::BytesBig_L2, MatterCode::BytesBig_L2, "9AAB"),
        ] {
            assert_eq!(MatterCode::from(code), matter);
            assert_eq!(PatherCode::try_from(matter).unwrap(), code);
            assert_eq!(code.as_str(), hard);
            assert_eq!(matter.as_str(), hard);
        }
    }

    #[test]
    fn rejects_tag_label_and_key_codes() {
        for code in [
            MatterCode::Empty,
            MatterCode::Tag7,
            MatterCode::Label1,
            MatterCode::Ed25519,
        ] {
            assert_eq!(
                PatherCode::try_from(code),
                Err(ValidationError::UnknownMatterCode(code.to_string()))
            );
        }
    }
}
