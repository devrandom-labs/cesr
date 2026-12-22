use alloc::vec::Vec;
use core::{fmt, iter};

use crate::core::matter::Matter;
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::{CesrCode, NumberCode};
use crate::core::matter::error::{MatterBuildError, ValidationError};
use crate::core::primitives::ordinal::Ordinal;

/// A [`Number`] does not convert to or from its CESR primitive.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NumberError {
    /// The value needs more raw bytes than its code carries.
    #[error("value {value} does not fit number code {code:?}")]
    ValueExceedsCode {
        /// The number's code.
        code: NumberCode,
        /// The value that does not fit.
        value: u128,
    },
    /// A primitive's raw bytes hold a value above `u128::MAX`.
    #[error("number primitive exceeds u128")]
    ExceedsU128,
    /// The code's raw size is unknown.
    #[error(transparent)]
    Code(#[from] ValidationError),
    /// The primitive did not build.
    #[error(transparent)]
    Build(#[from] MatterBuildError),
}

/// An unsigned integer with an automatically selected CESR number code.
///
/// Ordering is lexicographic over `(code, value)`; because `NumberCode` is
/// size-ascending and `Number::new` selects the code monotonically from the
/// value, canonical numbers order by magnitude — matching the ordinal use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Number {
    code: NumberCode,
    value: u128,
}

impl Number {
    /// Creates a `Number` choosing the smallest code that fits `value`.
    #[must_use]
    pub const fn new(value: u128) -> Self {
        let code = NumberCode::for_value(value);
        Self { code, value }
    }

    /// Creates a `Number` with an explicitly specified code.
    #[must_use]
    pub const fn with_code(code: NumberCode, value: u128) -> Self {
        Self { code, value }
    }

    /// Returns the CESR number code for this value.
    #[must_use]
    pub const fn code(&self) -> &NumberCode {
        &self.code
    }

    /// Returns the raw integer value.
    #[must_use]
    pub const fn value(&self) -> u128 {
        self.value
    }
}

impl Number {
    /// The CESR primitive (keripy `Number.qb64b`): the value big-endian in
    /// exactly the code's raw size.
    ///
    /// # Errors
    ///
    /// [`NumberError::ValueExceedsCode`] when a [`Number::with_code`] value
    /// needs more bytes than its code carries.
    pub fn to_matter(&self) -> Result<Matter<'static, NumberCode>, NumberError> {
        let size = self.code.raw_size()?;
        let be = self.value.to_be_bytes();
        let significant = be.iter().skip_while(|byte| **byte == 0).count();
        if significant > size {
            return Err(NumberError::ValueExceedsCode {
                code: self.code,
                value: self.value,
            });
        }
        let raw: Vec<u8> = size.checked_sub(be.len()).map_or_else(
            || be.iter().rev().take(size).rev().copied().collect(),
            |pad| iter::repeat_n(0u8, pad).chain(be).collect(),
        );
        Ok(MatterBuilder::new()
            .with_code(self.code)
            .with_raw(raw)
            .map_err(MatterBuildError::from)?
            .build()?)
    }
}

impl TryFrom<&Matter<'_, NumberCode>> for Number {
    type Error = NumberError;

    /// Lift a number primitive, keeping its code.
    fn try_from(matter: &Matter<'_, NumberCode>) -> Result<Self, Self::Error> {
        let value = matter
            .raw()
            .iter()
            .try_fold(0u128, |value, byte| {
                value
                    .checked_mul(256)
                    .map(|shifted| shifted | u128::from(*byte))
            })
            .ok_or(NumberError::ExceedsU128)?;
        Ok(Self::with_code(*matter.code(), value))
    }
}

impl fmt::LowerHex for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.value, f)
    }
}

impl Ordinal for Number {
    fn num(&self) -> u128 {
        self.value
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;

    use super::*;
    use crate::core::matter::code::NumberCode;

    #[test]
    fn number_picks_smallest_code() {
        let n_short = Number::new(255);
        assert_eq!(*n_short.code(), NumberCode::Short);
        assert_eq!(n_short.value(), 255);

        let n_long = Number::new(0xFFFF_FFFF);
        assert_eq!(*n_long.code(), NumberCode::Long);

        let n_big = Number::new(u128::from(u64::MAX));
        assert_eq!(*n_big.code(), NumberCode::Big);
    }

    #[test]
    fn number_zero() {
        let n = Number::new(0);
        assert_eq!(*n.code(), NumberCode::Short);
        assert_eq!(n.value(), 0);
    }

    #[test]
    fn number_renders_minimal_hex_via_ordinal_and_lowerhex() {
        let n = Number::new(255);
        assert_eq!(n.numh().to_string(), "ff");
        assert_eq!(format!("{n:x}"), "ff");
        assert_eq!(Number::new(0).numh().to_string(), "0");
        assert_eq!(Number::new(u128::MAX).num(), u128::MAX);
    }

    #[test]
    fn every_code_round_trips_its_extremes_through_qb64() {
        for code in [
            NumberCode::Short,
            NumberCode::Long,
            NumberCode::Tall,
            NumberCode::Big,
            NumberCode::Large,
            NumberCode::Great,
            NumberCode::Vast,
        ] {
            let max = code.max_value().unwrap();
            for value in [0, 1, max - 1, max] {
                let number = Number::with_code(code, value);
                let matter = number.to_matter().unwrap();
                assert_eq!(Number::try_from(&matter), Ok(number), "{code:?} {value}");
            }
        }
    }

    #[test]
    fn keripy_number_qb64_matches() {
        // keripy `Number(num=0).qb64`, `Number(num=1).qb64`,
        // `Number(num=256).qb64`, `Number(num=2**128-1).qb64`.
        assert_eq!(Number::new(0).to_matter().unwrap().to_qb64(), "MAAA");
        assert_eq!(Number::new(1).to_matter().unwrap().to_qb64(), "MAAB");
        assert_eq!(Number::new(256).to_matter().unwrap().to_qb64(), "MAEA");
        assert_eq!(
            Number::new(u128::MAX).to_matter().unwrap().to_qb64(),
            "UAD_____________________"
        );
    }

    #[test]
    fn a_value_beyond_its_code_is_rejected() {
        assert_eq!(
            Number::with_code(NumberCode::Short, 0x1_0000).to_matter(),
            Err(NumberError::ValueExceedsCode {
                code: NumberCode::Short,
                value: 0x1_0000
            })
        );
    }

    #[test]
    fn a_vast_primitive_above_u128_is_rejected() {
        let matter = MatterBuilder::new()
            .with_code(NumberCode::Vast)
            .with_raw(alloc::vec![1u8; 17])
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(Number::try_from(&matter), Err(NumberError::ExceedsU128));
    }

    #[test]
    fn number_is_copy() {
        fn assert_copy<T: Copy>() {}
        assert_copy::<Number>();
    }
}
