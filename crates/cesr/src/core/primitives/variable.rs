use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::iter;
use core::num::NonZeroUsize;

use crate::b64::error::Error as Base64Error;
use crate::b64::{Qb2, encode_int};
use crate::core::matter::Matter;
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::{CesrCode, MatterCode};
use crate::core::matter::error::{MatterBuildError, ValidationError};

/// Quadlet capacity of a two-character (small) and four-character (big)
/// variable-size soft field: `64^2 - 1` and `64^4 - 1`.
const SMALL_MAX_QUADLETS: usize = 4095;
const BIG_MAX_QUADLETS: usize = 16_777_215;

const SMALL_SOFT: usize = 2;
const BIG_SOFT: usize = 4;

/// Base64 text aligned to quadlets with keripy's `A` prepad
/// (`Bexter._rawify`/`_derawify` with `escapive=False`,
/// `core/coring.py:2856-2997` at pin `de59bc7d`). Escaping a leading
/// character that reads as prepad is the caller's rule.
pub(super) struct Base64Text;

impl Base64Text {
    /// The prepad character.
    pub(super) const WAD: char = 'A';

    /// Whether prepadding `text` leaves its own leading `A` ambiguous: codes
    /// of lead size 0 cover both a prepad of zero and of one character.
    pub(super) fn is_ambiguous(text: &str) -> bool {
        text.starts_with(Self::WAD) && matches!(Self::wad(text.len()), 0 | 1)
    }

    /// The prepad characters that align `len` characters to quadlets.
    const fn wad(len: usize) -> usize {
        match len % 4 {
            0 => 0,
            1 => 3,
            2 => 2,
            _ => 1,
        }
    }

    /// The lead size that zeroes the whole bytes under `wad` prepad
    /// characters.
    const fn lead(wad: usize) -> usize {
        match wad {
            0 | 1 => 0,
            2 => 1,
            _ => 2,
        }
    }

    /// The characters of a value's raw bytes behind `lead` zero bytes, with
    /// the prepad still attached.
    pub(super) fn padded(raw: &[u8], lead: usize) -> Result<String, Base64Error> {
        let bytes: Vec<u8> = iter::repeat_n(0, lead).chain(raw.iter().copied()).collect();
        Ok(Qb2(&bytes).encode()?.into_iter().map(char::from).collect())
    }

    /// Strips the prepad that `lead` implies. The lead bytes cover it only in
    /// part, so its remaining bits are checked here: ignoring them would give
    /// one text several encodings.
    pub(super) fn strip(padded: &str, lead: usize) -> Result<&str, PrepadError> {
        let wad = match lead {
            0 => usize::from(padded.starts_with(Self::WAD)),
            1 => 2,
            _ => 3,
        };
        let (prepad, text) = padded
            .split_at_checked(wad)
            .ok_or(PrepadError::Short { len: padded.len() })?;
        if prepad.chars().all(|character| character == Self::WAD) {
            Ok(text)
        } else {
            Err(PrepadError::NonZero)
        }
    }
}

/// The prepad of a `StrB64` payload does not match its lead size.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum PrepadError {
    /// The payload of `len` characters is shorter than the prepad.
    Short { len: usize },
    /// The prepad holds other characters than `A`.
    NonZero,
}

/// One variable-size code family: its small and big codes, each indexed by
/// lead size `0..=2`.
pub(super) struct VariableFamily<C> {
    small: [C; 3],
    big: [C; 3],
}

impl<C> VariableFamily<C>
where
    C: CesrCode + Copy + PartialEq + TryFrom<MatterCode, Error = ValidationError>,
{
    pub(super) const fn new(small: [C; 3], big: [C; 3]) -> Self {
        Self { small, big }
    }

    /// The lead size of `code`, or `None` for a code of another family.
    pub(super) fn lead_of(&self, code: C) -> Option<usize> {
        [&self.small, &self.big]
            .into_iter()
            .find_map(|codes| codes.iter().position(|candidate| *candidate == code))
    }

    /// Encode Base64 text prepadded to whole quadlets. A payload beyond the
    /// big codes' capacity is `too_long`.
    pub(super) fn encode_base64_text<E>(
        &self,
        text: &str,
        too_long: E,
    ) -> Result<Matter<'static, C>, E>
    where
        E: From<MatterBuildError> + From<ValidationError>,
    {
        let wad = Base64Text::wad(text.len());
        let payload: String = iter::repeat_n(Base64Text::WAD, wad)
            .chain(text.chars())
            .collect();
        self.encode_quadlets(Base64Text::lead(wad), payload.as_bytes(), too_long)
    }

    /// Encode raw bytes behind the zero lead bytes that align them. A payload
    /// beyond the big codes' capacity is `too_long`.
    pub(super) fn encode_bytes<E>(&self, raw: &[u8], too_long: E) -> Result<Matter<'static, C>, E>
    where
        E: From<MatterBuildError> + From<ValidationError> + From<Base64Error>,
    {
        let lead = match raw.len() % 3 {
            0 => 0,
            1 => 2,
            _ => 1,
        };
        let padded: Vec<u8> = iter::repeat_n(0, lead).chain(raw.iter().copied()).collect();
        self.encode_quadlets(lead, &Qb2(&padded).encode()?, too_long)
    }

    fn encode_quadlets<E>(
        &self,
        lead: usize,
        payload: &[u8],
        too_long: E,
    ) -> Result<Matter<'static, C>, E>
    where
        E: From<MatterBuildError> + From<ValidationError>,
    {
        let quadlets = payload.len() / 4;
        let ([l0, l1, l2], width) = if quadlets <= SMALL_MAX_QUADLETS {
            (&self.small, SMALL_SOFT)
        } else if quadlets <= BIG_MAX_QUADLETS {
            (&self.big, BIG_SOFT)
        } else {
            return Err(too_long);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_only_an_all_zero_prepad() {
        for (padded, lead, stripped) in [
            ("", 0, Ok("")),
            ("bcde", 0, Ok("bcde")),
            ("Abcd", 0, Ok("bcd")),
            ("AAbc", 1, Ok("bc")),
            ("ABbc", 1, Err(PrepadError::NonZero)),
            ("AAAb", 2, Ok("b")),
            ("AADb", 2, Err(PrepadError::NonZero)),
            ("", 1, Err(PrepadError::Short { len: 0 })),
            ("", 2, Err(PrepadError::Short { len: 0 })),
        ] {
            assert_eq!(Base64Text::strip(padded, lead), stripped, "{padded} {lead}");
        }
    }
}
