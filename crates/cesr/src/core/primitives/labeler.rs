use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::iter;
use core::num::NonZeroUsize;
use core::str::{self, Utf8Error};

use crate::b64::error::Error as Base64Error;
use crate::b64::{Qb2, encode_int, is_b64_url_safe_charset};
use crate::core::matter::Matter;
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::{CesrCode, LabelerCode};
use crate::core::matter::error::{MatterBuildError, ValidationError};

/// The prepad and escape characters of keripy's `Bexter._rawify`.
const WAD: char = 'A';
const ESCAPE: char = '-';

/// Quadlet capacity of a two-character (small) and four-character (big)
/// variable-size soft field: `64^2 - 1` and `64^4 - 1`.
const SMALL_MAX_QUADLETS: usize = 4095;
const BIG_MAX_QUADLETS: usize = 16_777_215;

const SMALL_SOFT: usize = 2;
const BIG_SOFT: usize = 4;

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

/// The variable-size code families, each indexed by lead size `0..=2`.
const STR_B64: [LabelerCode; 3] = [
    LabelerCode::StrB64_L0,
    LabelerCode::StrB64_L1,
    LabelerCode::StrB64_L2,
];
const STR_B64_BIG: [LabelerCode; 3] = [
    LabelerCode::StrB64Big_L0,
    LabelerCode::StrB64Big_L1,
    LabelerCode::StrB64Big_L2,
];
const BYTES: [LabelerCode; 3] = [
    LabelerCode::Bytes_L0,
    LabelerCode::Bytes_L1,
    LabelerCode::Bytes_L2,
];
const BYTES_BIG: [LabelerCode; 3] = [
    LabelerCode::BytesBig_L0,
    LabelerCode::BytesBig_L1,
    LabelerCode::BytesBig_L2,
];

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
            Encoding::Bytes(raw) => Self::bytes(raw),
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
        let wad = |len: usize| (4 - len % 4) % 4;
        let escaped =
            bext.starts_with(ESCAPE) || (bext.starts_with(WAD) && matches!(wad(bext.len()), 0 | 1));
        let escape = usize::from(escaped);
        let len = bext
            .len()
            .checked_add(escape)
            .ok_or(LabelerTextError::TooLong { len: bext.len() })?;
        let pad = wad(len);
        let lead = match pad {
            0 | 1 => 0,
            2 => 1,
            _ => 2,
        };
        let payload: String = iter::repeat_n(WAD, pad)
            .chain(iter::repeat_n(ESCAPE, escape))
            .chain(bext.chars())
            .collect();
        Self::variable([STR_B64, STR_B64_BIG], lead, bext.len(), payload.as_bytes())
    }

    fn bytes(raw: &[u8]) -> Result<Self, LabelerTextError> {
        let lead = (3 - raw.len() % 3) % 3;
        let mut padded = Vec::new();
        padded.extend(iter::repeat_n(0, lead));
        padded.extend_from_slice(raw);
        let payload = Qb2(&padded).encode()?;
        Self::variable([BYTES, BYTES_BIG], lead, raw.len(), &payload)
    }

    fn variable(
        [small, big]: [[LabelerCode; 3]; 2],
        lead: usize,
        len: usize,
        payload: &[u8],
    ) -> Result<Self, LabelerTextError> {
        let quadlets = payload.len() / 4;
        let ([l0, l1, l2], width) = if quadlets <= SMALL_MAX_QUADLETS {
            (small, SMALL_SOFT)
        } else if quadlets <= BIG_MAX_QUADLETS {
            (big, BIG_SOFT)
        } else {
            return Err(LabelerTextError::TooLong { len });
        };
        let code = match lead {
            0 => l0,
            1 => l1,
            _ => l2,
        };
        let soft = encode_int(quadlets, NonZeroUsize::MIN);
        let mut qb64 = format!("{}{soft:A>width$}", code.as_str()).into_bytes();
        qb64.extend_from_slice(payload);
        let matter = MatterBuilder::new().from_qualified_base64(qb64)?;
        Ok(matter.narrow()?)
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
        let Some(lead) = STR_B64
            .iter()
            .chain(&STR_B64_BIG)
            .position(|candidate| *candidate == code)
            .map(|index| index % 3)
        else {
            return str::from_utf8(self.raw())
                .map(Cow::Borrowed)
                .map_err(LabelerTextError::NotUtf8);
        };
        let mut padded = Vec::new();
        padded.extend(iter::repeat_n(0, lead));
        padded.extend_from_slice(self.raw());
        let bext = String::from_utf8(Qb2(&padded).encode()?)
            .map_err(|error| LabelerTextError::NotUtf8(error.utf8_error()))?;
        let pad = match lead {
            0 => usize::from(bext.starts_with(WAD)),
            1 => 2,
            _ => 3,
        };
        let unpadded = bext
            .get(pad..)
            .ok_or(LabelerTextError::ShortBase64Text { len: bext.len() })?;
        Ok(Cow::Owned(String::from(
            unpadded.strip_prefix(ESCAPE).unwrap_or(unpadded),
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
