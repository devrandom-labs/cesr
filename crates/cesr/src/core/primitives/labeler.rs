use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use core::str::{self, Utf8Error};

use super::variable::{Base64Text, PrepadError, VariableFamily};
use crate::b64::error::Error as Base64Error;
use crate::b64::is_b64_url_safe_charset;
use crate::core::matter::Matter;
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::LabelerCode;
use crate::core::matter::error::{MatterBuildError, ValidationError};

/// The escape character of keripy's `Bexter._rawify`.
const ESCAPE: char = '-';

const TAGS: [LabelerCode; 11] = [
    LabelerCode::Tag1,
    LabelerCode::Tag2,
    LabelerCode::Tag3,
    LabelerCode::Tag4,
    LabelerCode::Tag5,
    LabelerCode::Tag6,
    LabelerCode::Tag7,
    LabelerCode::Tag8,
    LabelerCode::Tag9,
    LabelerCode::Tag10,
    LabelerCode::Tag11,
];

const STR_B64: VariableFamily<LabelerCode> = VariableFamily::new(
    [
        LabelerCode::StrB64_L0,
        LabelerCode::StrB64_L1,
        LabelerCode::StrB64_L2,
    ],
    [
        LabelerCode::StrB64Big_L0,
        LabelerCode::StrB64Big_L1,
        LabelerCode::StrB64Big_L2,
    ],
);
const BYTES: VariableFamily<LabelerCode> = VariableFamily::new(
    [
        LabelerCode::Bytes_L0,
        LabelerCode::Bytes_L1,
        LabelerCode::Bytes_L2,
    ],
    [
        LabelerCode::BytesBig_L0,
        LabelerCode::BytesBig_L1,
        LabelerCode::BytesBig_L2,
    ],
);

/// A text value does not convert to or from its [`Labeler`](super::Labeler)
/// primitive.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LabelerTextError {
    /// The encoded value exceeds the largest variable-size soft field.
    #[error("labeler text of {len} bytes exceeds the largest variable-size code")]
    TooLong {
        /// The text's length in bytes.
        len: usize,
    },
    /// A `StrB64` payload is shorter than its lead size's prepad.
    #[error("StrB64 payload of {len} characters is shorter than its prepad")]
    ShortBase64Text {
        /// The payload's length in Base64 characters.
        len: usize,
    },
    /// The prepad of a `StrB64` payload is not all zero bits, so another
    /// payload encodes the same text.
    #[error("StrB64 prepad is not zero")]
    NonZeroPrepad,
    /// The primitive's raw bytes are not UTF-8 text.
    #[error("labeler raw bytes are not UTF-8")]
    NotUtf8(#[source] Utf8Error),
    /// The primitive did not build.
    #[error(transparent)]
    Build(#[from] MatterBuildError),
    /// The primitive's code is not a labeler code.
    #[error(transparent)]
    Code(#[from] ValidationError),
    /// The value did not transcode between the text and binary domains.
    #[error(transparent)]
    Base64(#[from] Base64Error),
}

impl From<PrepadError> for LabelerTextError {
    fn from(error: PrepadError) -> Self {
        match error {
            PrepadError::Short { len } => Self::ShortBase64Text { len },
            PrepadError::NonZero => Self::NonZeroPrepad,
        }
    }
}

/// How a text value maps onto the labeler codes (keripy `Labeler(text=...)`,
/// `core/coring.py:3409-3447`).
enum Encoding<'t> {
    Empty,
    Tag(LabelerCode, &'t str),
    Fixed(LabelerCode, &'t [u8]),
    Base64Text(&'t str),
    Bytes(&'t [u8]),
}

impl<'t> Encoding<'t> {
    fn of(text: &'t str) -> Self {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return Self::Empty;
        }
        if is_b64_url_safe_charset(bytes) {
            return bytes
                .len()
                .checked_sub(1)
                .and_then(|index| TAGS.get(index))
                .map_or(Self::Base64Text(text), |code| Self::Tag(*code, text));
        }
        match bytes.len() {
            1 => Self::Fixed(LabelerCode::Label1, bytes),
            2 => Self::Fixed(LabelerCode::Label2, bytes),
            _ => Self::Bytes(bytes),
        }
    }
}

impl Matter<'static, LabelerCode> {
    /// Encode a textual value with the most compact labeler code — keripy
    /// `Labeler(text=...)` at pin `de59bc7d` (`core/coring.py:3409-3447`).
    ///
    /// Empty text is the `Empty` code. Base64 text of 1–11 characters is a
    /// tag; longer Base64 text is a `StrB64` value prepadded with `A` and
    /// escaped with a leading `-` exactly as keripy's `Bexter._rawify` does.
    /// Any other text is its UTF-8 bytes: `Label1`/`Label2` for one or two
    /// bytes, a `Bytes` value beyond. Variable-size values promote to the
    /// big codes past 4095 quadlets.
    ///
    /// # Errors
    ///
    /// [`LabelerTextError::TooLong`] beyond the big codes' capacity, or a
    /// build error from the primitive's own validation.
    pub fn from_text(text: &str) -> Result<Self, LabelerTextError> {
        match Encoding::of(text) {
            Encoding::Empty => Self::fixed(LabelerCode::Empty, &[]),
            Encoding::Tag(code, tag) => Ok(MatterBuilder::new()
                .with_code(code)
                .with_soft(tag)
                .map_err(MatterBuildError::from)?
                .build()?
                .into_static()),
            Encoding::Fixed(code, raw) => Self::fixed(code, raw),
            Encoding::Base64Text(bext) => Self::base64_text(bext),
            Encoding::Bytes(raw) => {
                BYTES.encode_bytes(raw, LabelerTextError::TooLong { len: raw.len() })
            }
        }
    }

    fn fixed(code: LabelerCode, raw: &[u8]) -> Result<Self, LabelerTextError> {
        Ok(MatterBuilder::new()
            .with_code(code)
            .with_raw(raw)
            .map_err(MatterBuildError::from)?
            .build()?
            .into_static())
    }

    fn base64_text(bext: &str) -> Result<Self, LabelerTextError> {
        let escaped = if bext.starts_with(ESCAPE) || Base64Text::is_ambiguous(bext) {
            Cow::Owned(format!("{ESCAPE}{bext}"))
        } else {
            Cow::Borrowed(bext)
        };
        STR_B64.encode_base64_text(&escaped, LabelerTextError::TooLong { len: bext.len() })
    }
}

impl Matter<'_, LabelerCode> {
    /// Decode the textual value — keripy `Labeler.text`
    /// (`core/coring.py:2801-2815`), the inverse of
    /// [`from_text`](Matter::from_text).
    ///
    /// # Errors
    ///
    /// [`LabelerTextError::NotUtf8`] when a byte-coded value is not UTF-8,
    /// or a transcode error for a malformed `StrB64` payload.
    pub fn text(&self) -> Result<Cow<'_, str>, LabelerTextError> {
        let code = *self.code();
        if TAGS.contains(&code) {
            return Ok(Cow::Borrowed(self.soft()));
        }
        let Some(lead) = STR_B64.lead_of(code) else {
            return str::from_utf8(self.raw())
                .map(Cow::Borrowed)
                .map_err(LabelerTextError::NotUtf8);
        };
        let padded = Base64Text::padded(self.raw(), lead)?;
        let bext = Base64Text::strip(&padded, lead).map_err(LabelerTextError::from)?;
        Ok(Cow::Owned(String::from(
            bext.strip_prefix(ESCAPE).unwrap_or(bext),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn qb64(text: &str) -> String {
        Matter::from_text(text).unwrap().to_qb64()
    }

    /// Vectors from keripy `Labeler(text=...)` at pin `de59bc7d`
    /// (`scripts/keripy_blindable_tel_gen.py`; the full table lives in
    /// `keri-codec/tests/fixtures/keripy_blindable_tel.json`).
    #[test]
    fn encodes_keripy_vectors() {
        for (text, expected) in [
            ("", "1AAP"),
            ("A", "0J_A"),
            ("issued", "0Missued"),
            ("abcdefghijk", "Zabcdefghijk"),
            ("abcdefghijkl", "4AADabcdefghijkl"),
            ("abcdefghijklm", "6AAEAAAabcdefghijklm"),
            ("abcdefghijklmn", "5AAEAAabcdefghijklmn"),
            ("abcdefghijklmno", "4AAEAabcdefghijklmno"),
            ("Abcdefghijkl", "6AAEAAA-Abcdefghijkl"),
            ("Abcdefghijklm", "6AAEAAAAbcdefghijklm"),
            ("Abcdefghijklmno", "4AAE-Abcdefghijklmno"),
            ("-abcdefghijk", "6AAEAAA--abcdefghijk"),
            (" ", "VAAg"),
            ("é", "WMOp"),
            ("x y", "4BABeCB5"),
            ("éé", "6BACAADDqcOp"),
            ("revoked state", "6BAFAAByZXZva2VkIHN0YXRl"),
        ] {
            assert_eq!(qb64(text), expected, "{text:?}");
        }
    }

    #[test]
    fn promotes_to_big_codes_past_4095_quadlets() {
        let small = "a".repeat(16_380);
        let big = "a".repeat(16_384);
        assert_eq!(qb64(&small).get(..4), Some("4A__"));
        assert_eq!(qb64(&big).get(..8), Some("7AAAABAA"));
        assert_eq!(qb64(&" ".repeat(12_285)).get(..4), Some("4B__"));
        assert_eq!(qb64(&" ".repeat(12_288)).get(..8), Some("7AABABAA"));
    }

    #[test]
    fn rejects_non_utf8_byte_values() {
        let matter = MatterBuilder::new()
            .with_code(LabelerCode::Label1)
            .with_raw(&[0xFF][..])
            .unwrap()
            .build()
            .unwrap();
        assert!(matches!(matter.text(), Err(LabelerTextError::NotUtf8(_))));
    }

    #[test]
    fn rejects_a_non_zero_prepad() {
        for qb64 in [
            &b"5AABABbc"[..],
            b"6AABAADb",
            b"8AAAAAABABbc",
            b"9AAAAAABAADb",
        ] {
            let matter = MatterBuilder::new()
                .from_qualified_base64(qb64)
                .unwrap()
                .narrow::<LabelerCode>()
                .unwrap();
            assert_eq!(matter.text(), Err(LabelerTextError::NonZeroPrepad));
        }
    }

    proptest! {
        #[test]
        fn text_round_trips(text in "(|[A-Za-z0-9_-]{1,40}|.{1,40})") {
            let matter = Matter::from_text(&text).unwrap();
            prop_assert_eq!(matter.text().unwrap(), text.as_str());
            let reparsed = MatterBuilder::new()
                .from_qualified_base64(matter.to_qb64b())
                .unwrap()
                .narrow::<LabelerCode>()
                .unwrap();
            prop_assert_eq!(reparsed, matter);
        }
    }
}
