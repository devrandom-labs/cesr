use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::str::{self, Utf8Error};

use super::variable::{Base64Text, PrepadError, VariableFamily};
use crate::b64::error::Error as Base64Error;
use crate::core::matter::Matter;
use crate::core::matter::code::PatherCode;
use crate::core::matter::error::{MatterBuildError, ValidationError};

/// Marks a relative path whose leading `A` would read as prepad.
const ESCAPE: &str = "--";

const TEXT_SEPARATOR: &str = "-";
const BYTE_SEPARATOR: &str = "/";

const STR_B64: VariableFamily<PatherCode> = VariableFamily::new(
    [
        PatherCode::StrB64_L0,
        PatherCode::StrB64_L1,
        PatherCode::StrB64_L2,
    ],
    [
        PatherCode::StrB64Big_L0,
        PatherCode::StrB64Big_L1,
        PatherCode::StrB64Big_L2,
    ],
);
const BYTES: VariableFamily<PatherCode> = VariableFamily::new(
    [
        PatherCode::Bytes_L0,
        PatherCode::Bytes_L1,
        PatherCode::Bytes_L2,
    ],
    [
        PatherCode::BytesBig_L0,
        PatherCode::BytesBig_L1,
        PatherCode::BytesBig_L2,
    ],
);

/// Whether a path is anchored at the root of the document it addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathRoot {
    /// The path starts at the root; a leading separator is added when absent.
    Absolute,
    /// The path is kept as given (keripy `relative=True`).
    Relative,
}

/// Which characters a path's parts may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathGrammar {
    /// A SAD path: every part matches `[A-Za-z0-9_]*` (keripy
    /// `pathive=True`).
    SadPath,
    /// A message route: parts outside the SAD path alphabet are encoded as
    /// UTF-8 bytes (keripy `pathive=False`).
    Route,
}

/// A path does not convert to or from its [`Pather`](super::Pather)
/// primitive.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PatherError {
    /// A SAD path part holds a character outside `[A-Za-z0-9_]`.
    #[error("invalid SAD path part {part:?}")]
    InvalidSadPart {
        /// The rejected part.
        part: String,
    },
    /// A route part holds the `/` that separates parts, so it would not read
    /// back as one part.
    #[error("route part {part:?} holds a separator")]
    InvalidRoutePart {
        /// The rejected part.
        part: String,
    },
    /// Two path separators are adjacent.
    #[error("path has adjacent separators")]
    NonUnitarySeparator,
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
    /// The encoded path exceeds the largest variable-size soft field.
    #[error("path of {len} bytes exceeds the largest variable-size code")]
    TooLong {
        /// The path's length in bytes.
        len: usize,
    },
    /// The primitive's raw bytes are not UTF-8 text.
    #[error("path raw bytes are not UTF-8")]
    NotUtf8(#[source] Utf8Error),
    /// The primitive did not build.
    #[error(transparent)]
    Build(#[from] MatterBuildError),
    /// The primitive's code is not a path code.
    #[error(transparent)]
    Code(#[from] ValidationError),
    /// The value did not transcode between the text and binary domains.
    #[error(transparent)]
    Base64(#[from] Base64Error),
}

impl From<PrepadError> for PatherError {
    fn from(error: PrepadError) -> Self {
        match error {
            PrepadError::Short { len } => Self::ShortBase64Text { len },
            PrepadError::NonZero => Self::NonZeroPrepad,
        }
    }
}

/// A decoded path with the separator its code family joins parts with.
struct DecodedPath {
    text: String,
    separator: &'static str,
}

impl DecodedPath {
    fn parts(&self) -> impl Iterator<Item = &str> {
        self.text.split(self.separator)
    }
}

impl Matter<'static, PatherCode> {
    /// Encode an absolute SAD path from its parts.
    ///
    /// # Errors
    ///
    /// See [`from_parts_with`](Self::from_parts_with).
    pub fn from_parts<P: AsRef<str>>(parts: &[P]) -> Result<Self, PatherError> {
        Self::from_parts_with(parts, PathRoot::Absolute, PathGrammar::SadPath)
    }

    /// Encode a relative SAD path from its parts.
    ///
    /// # Errors
    ///
    /// See [`from_parts_with`](Self::from_parts_with).
    pub fn from_relative_parts<P: AsRef<str>>(parts: &[P]) -> Result<Self, PatherError> {
        Self::from_parts_with(parts, PathRoot::Relative, PathGrammar::SadPath)
    }

    /// Encode an absolute SAD path from its text.
    ///
    /// # Errors
    ///
    /// See [`from_parts_with`](Self::from_parts_with).
    pub fn from_path(path: &str) -> Result<Self, PatherError> {
        Self::from_path_with(path, PathRoot::Absolute, PathGrammar::SadPath)
    }

    /// Encode a path from its text, split at `/`, or at `-` when it holds no
    /// `/`.
    ///
    /// # Errors
    ///
    /// See [`from_parts_with`](Self::from_parts_with).
    pub fn from_path_with(
        path: &str,
        root: PathRoot,
        grammar: PathGrammar,
    ) -> Result<Self, PatherError> {
        let separator = if path.contains(BYTE_SEPARATOR) {
            BYTE_SEPARATOR
        } else {
            TEXT_SEPARATOR
        };
        let parts: Vec<&str> = path.split(separator).collect();
        Self::from_parts_with(&parts, root, grammar)
    }

    /// Encode a path from its parts — keripy `Pather(parts=...)` at pin
    /// `de59bc7d` (`core/coring.py:3059-3136`).
    ///
    /// When every part matches `[A-Za-z0-9_]*` the parts are joined with `-`
    /// into a `StrB64` value, a leading `A` that would read as prepad being
    /// escaped with `--`. Otherwise, for [`PathGrammar::Route`] only, they
    /// are joined with `/` into a `Bytes` value. Without parts an absolute
    /// path is the bare root `/` and a relative one the empty path.
    ///
    /// # Errors
    ///
    /// [`PatherError::InvalidSadPart`] for a part outside the SAD path
    /// grammar, [`PatherError::InvalidRoutePart`] for a route part holding a
    /// `/`, [`PatherError::NonUnitarySeparator`] for adjacent separators, or
    /// [`PatherError::TooLong`] beyond the big codes' capacity.
    pub fn from_parts_with<P: AsRef<str>>(
        parts: &[P],
        root: PathRoot,
        grammar: PathGrammar,
    ) -> Result<Self, PatherError> {
        let outside_sad = parts
            .iter()
            .map(AsRef::as_ref)
            .find(|part| !Self::is_sad_part(part));
        let separator = match (outside_sad, grammar) {
            (None, _) => TEXT_SEPARATOR,
            (Some(_), PathGrammar::Route) => BYTE_SEPARATOR,
            (Some(part), PathGrammar::SadPath) => {
                return Err(PatherError::InvalidSadPart {
                    part: String::from(part),
                });
            }
        };
        if let Some(part) = parts
            .iter()
            .map(AsRef::as_ref)
            .find(|part| part.contains(BYTE_SEPARATOR))
        {
            return Err(PatherError::InvalidRoutePart {
                part: String::from(part),
            });
        }
        let anchor: &[&str] = match (root, parts.first().map(AsRef::as_ref)) {
            (PathRoot::Absolute, None) => &["", ""],
            (PathRoot::Absolute, Some("")) | (PathRoot::Relative, _) => &[],
            (PathRoot::Absolute, Some(_)) => &[""],
        };
        let path = anchor
            .iter()
            .copied()
            .chain(parts.iter().map(AsRef::as_ref))
            .collect::<Vec<&str>>()
            .join(separator);
        if path.contains(&separator.repeat(2)) {
            return Err(PatherError::NonUnitarySeparator);
        }
        let too_long = PatherError::TooLong { len: path.len() };
        if outside_sad.is_some() {
            BYTES.encode_bytes(path.as_bytes(), too_long)
        } else if Base64Text::is_ambiguous(&path) {
            STR_B64.encode_base64_text(&format!("{ESCAPE}{path}"), too_long)
        } else {
            STR_B64.encode_base64_text(&path, too_long)
        }
    }

    fn is_sad_part(part: &str) -> bool {
        part.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }
}

impl Matter<'_, PatherCode> {
    /// The `/`-separated path; an absolute path starts with `/` (keripy
    /// `Pather.path`).
    ///
    /// # Errors
    ///
    /// [`PatherError::NotUtf8`] when a byte-coded path is not UTF-8, or a
    /// transcode error for a malformed `StrB64` payload.
    pub fn path(&self) -> Result<String, PatherError> {
        self.decoded()
            .map(|path| path.text.replace(path.separator, BYTE_SEPARATOR))
    }

    /// The path's parts, an absolute path's first part being empty (keripy
    /// `Pather.parts`).
    ///
    /// # Errors
    ///
    /// See [`path`](Self::path).
    pub fn parts(&self) -> Result<Vec<String>, PatherError> {
        self.decoded()
            .map(|path| path.parts().map(String::from).collect())
    }

    /// The path's parts without its leading empty ones (keripy
    /// `Pather.rparts`).
    ///
    /// # Errors
    ///
    /// See [`path`](Self::path).
    pub fn relative_parts(&self) -> Result<Vec<String>, PatherError> {
        self.decoded().map(|path| {
            path.parts()
                .skip_while(|part| part.is_empty())
                .map(String::from)
                .collect()
        })
    }

    /// This path below `root`, as an absolute SAD path (keripy
    /// `Pather.root`).
    ///
    /// # Errors
    ///
    /// See [`path`](Self::path) for reading either path and
    /// [`from_parts_with`](Matter::from_parts_with) for encoding the result.
    pub fn anchored_at(
        &self,
        root: &Matter<'_, PatherCode>,
    ) -> Result<Matter<'static, PatherCode>, PatherError> {
        let mut parts = root.parts()?;
        if parts.len() >= 2 {
            parts.pop_if(|last| last.is_empty());
        }
        parts.extend(self.relative_parts()?);
        Matter::from_parts(&parts)
    }

    fn decoded(&self) -> Result<DecodedPath, PatherError> {
        let Some(lead) = STR_B64.lead_of(*self.code()) else {
            return str::from_utf8(self.raw())
                .map(|text| DecodedPath {
                    text: String::from(text),
                    separator: BYTE_SEPARATOR,
                })
                .map_err(PatherError::NotUtf8);
        };
        let padded = Base64Text::padded(self.raw(), lead)?;
        let text = Base64Text::strip(&padded, lead).map_err(PatherError::from)?;
        Ok(DecodedPath {
            text: String::from(text.strip_prefix(ESCAPE).unwrap_or(text)),
            separator: TEXT_SEPARATOR,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::matter::builder::MatterBuilder;
    use alloc::vec;
    use proptest::prelude::*;

    /// Vectors from keripy `test_pather` at pin `de59bc7d`
    /// (`tests/core/test_coring.py:4940-5310`).
    #[test]
    fn encodes_keripy_absolute_vectors() {
        for (parts, qb64, path) in [
            (&[][..], "6AABAAA-", "/"),
            (&[""][..], "4AAA", ""),
            (&["", "a", "b"][..], "4AAB-a-b", "/a/b"),
            (&["a", "b", ""][..], "6AACAAA-a-b-", "/a/b/"),
            (&["a", "b", "c"][..], "5AACAA-a-b-c", "/a/b/c"),
            (&["0", "1", "2"][..], "5AACAA-0-1-2", "/0/1/2"),
            (&["field0"][..], "4AACA-field0", "/field0"),
            (
                &["field0", "field1", "field3"][..],
                "6AAGAAA-field0-field1-field3",
                "/field0/field1/field3",
            ),
        ] {
            let pather = Matter::from_parts(parts).unwrap();
            assert_eq!(pather.to_qb64(), qb64);
            assert_eq!(pather.path().unwrap(), path);
            assert_eq!(Matter::from_path(path).unwrap(), pather);
        }
    }

    #[test]
    fn a_relative_path_keeps_a_leading_separator_it_was_given() {
        let pather =
            Matter::from_path_with("/AAA/BBB", PathRoot::Relative, PathGrammar::SadPath).unwrap();
        assert_eq!(pather.to_qb64(), "4AAC-AAA-BBB");
        assert_eq!(pather.parts().unwrap(), vec!["", "AAA", "BBB"]);
    }

    #[test]
    fn a_relative_path_without_parts_is_empty() {
        for empty in [
            Matter::from_relative_parts::<&str>(&[]).unwrap(),
            Matter::from_path_with("", PathRoot::Relative, PathGrammar::SadPath).unwrap(),
            Matter::from_parts_with::<&str>(&[], PathRoot::Relative, PathGrammar::Route).unwrap(),
        ] {
            assert_eq!(empty.to_qb64(), "4AAA");
            assert_eq!(empty.path().unwrap(), "");
            assert_eq!(empty.relative_parts().unwrap(), Vec::<String>::new());
        }
    }

    #[test]
    fn a_route_part_holding_the_separator_is_rejected() {
        for (parts, bad) in [
            (&["a/b"][..], "a/b"),
            (&["@", "/"][..], "/"),
            (&["@", "a/"][..], "a/"),
        ] {
            assert_eq!(
                Matter::from_parts_with(parts, PathRoot::Relative, PathGrammar::Route),
                Err(PatherError::InvalidRoutePart {
                    part: String::from(bad)
                })
            );
        }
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
                .narrow::<PatherCode>()
                .unwrap();
            assert_eq!(matter.path(), Err(PatherError::NonZeroPrepad));
        }
    }

    #[test]
    fn anchoring_drops_the_root_trailing_separator() {
        let leaf = Matter::from_path("/a").unwrap();
        for (root, anchored) in [("/", "/a"), ("/e", "/e/a"), ("/e/", "/e/a")] {
            assert_eq!(
                leaf.anchored_at(&Matter::from_path(root).unwrap())
                    .unwrap()
                    .path()
                    .unwrap(),
                anchored
            );
        }
    }

    #[test]
    fn promotes_to_big_codes_past_4095_quadlets() {
        let encoded_head = |part: &str, grammar| {
            Matter::from_parts_with(&[part], PathRoot::Relative, grammar)
                .unwrap()
                .to_qb64()
                .chars()
                .take(8)
                .collect::<String>()
        };
        let sad = PathGrammar::SadPath;
        let route = PathGrammar::Route;
        assert_eq!(encoded_head(&"a".repeat(16_380), sad), "4A__aaaa");
        assert_eq!(encoded_head(&"a".repeat(16_384), sad), "7AAAABAA");
        assert_eq!(encoded_head(&"@".repeat(12_285), route), "4B__QEBA");
        assert_eq!(encoded_head(&"@".repeat(12_288), route), "7AABABAA");
    }

    #[test]
    fn rejects_non_utf8_byte_paths() {
        let matter = MatterBuilder::new()
            .from_qualified_base64(&b"4BAB____"[..])
            .unwrap()
            .narrow::<PatherCode>()
            .unwrap();
        assert!(matches!(matter.path(), Err(PatherError::NotUtf8(_))));
    }

    proptest! {
        #[test]
        fn relative_and_route_parts_round_trip(
            parts in proptest::collection::vec("[A@é_9 -]{1,6}", 1..5),
        ) {
            let pather =
                Matter::from_parts_with(&parts, PathRoot::Relative, PathGrammar::Route).unwrap();
            prop_assert_eq!(pather.parts().unwrap(), parts);
        }
    }
}
