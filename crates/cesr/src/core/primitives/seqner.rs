use alloc::borrow::Cow;
use alloc::string::ToString;

use super::number::{Number, NumberError};
use crate::core::matter::Matter;
use crate::core::matter::builder::MatterBuilder;
use crate::core::matter::code::{MatterCode, NoncerCode, NumberCode};
use crate::core::matter::error::{MatterBuildError, ValidationError};

/// Raw size of the salt code a CESR 1.00 sequence number is written with.
const V1_RAW_SIZE: usize = 16;

/// CESR sequence number, wrapping a [`Number`] for event ordering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seqner {
    inner: Number,
}

impl Seqner {
    /// Creates a `Seqner` from a sequence number value.
    #[must_use]
    pub const fn new(sn: u128) -> Self {
        Self {
            inner: Number::new(sn),
        }
    }

    /// Returns the sequence number value.
    #[must_use]
    pub const fn value(&self) -> u128 {
        self.inner.value()
    }

    /// The CESR 1.00 primitive: the value in 16 big-endian bytes under the
    /// `0A` salt code (keripy `Seqner.qb64`).
    ///
    /// # Errors
    ///
    /// [`MatterBuildError`] if the primitive does not build.
    pub fn to_v1_matter(&self) -> Result<Matter<'static, NoncerCode>, MatterBuildError> {
        MatterBuilder::new()
            .with_code(NoncerCode::Salt_128)
            .with_raw(self.value().to_be_bytes().to_vec())?
            .build()
    }

    /// The CESR 2.00 primitive: the value under the smallest number code
    /// that holds it (keripy `Number.qb64`).
    ///
    /// # Errors
    ///
    /// [`NumberError`] if the primitive does not build.
    pub fn to_v2_matter(&self) -> Result<Matter<'static, NumberCode>, NumberError> {
        self.inner.to_matter()
    }

    /// Reads a sequence number from either wire form: the CESR 1.00 `0A`
    /// salt primitive or a CESR 2.00 number primitive of any code. The value
    /// alone is kept, so both forms of one sequence number compare equal.
    ///
    /// # Errors
    ///
    /// [`NumberError::Code`] for a primitive that is neither form, or
    /// [`NumberError::ExceedsU128`] for a number above `u128::MAX`.
    pub fn from_matter(matter: &Matter<'_, MatterCode>) -> Result<Self, NumberError> {
        if *matter.code() == MatterCode::Salt128 {
            let raw: [u8; V1_RAW_SIZE] =
                matter
                    .raw()
                    .try_into()
                    .map_err(|_err| ValidationError::IncorrectRawSize {
                        code: matter.code().to_string(),
                        expected: V1_RAW_SIZE,
                        found: matter.raw().len(),
                    })?;
            return Ok(Self::new(u128::from_be_bytes(raw)));
        }
        let number = Matter::new(
            NumberCode::try_from(*matter.code())?,
            Cow::Borrowed(matter.raw()),
            Cow::Borrowed(""),
        );
        Ok(Self::new(Number::try_from(&number)?.value()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seqner_wraps_number() {
        let s = Seqner::new(42);
        assert_eq!(s.value(), 42);
    }

    #[test]
    fn both_wire_forms_round_trip_at_the_boundaries() {
        for sn in [
            0,
            1,
            0xFFFF,
            0x1_0000,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            u128::MAX - 1,
            u128::MAX,
        ] {
            let seqner = Seqner::new(sn);
            let v1 = seqner.to_v1_matter().unwrap();
            let v2 = seqner.to_v2_matter().unwrap();
            assert_eq!(v1.to_qb64().len(), 24);
            assert_eq!(Seqner::from_matter(&v1.to_wide()).unwrap(), seqner);
            assert_eq!(Seqner::from_matter(&v2.to_wide()).unwrap(), seqner);
        }
    }

    #[test]
    fn a_wide_number_code_reads_as_the_same_sequence_number() {
        let wide = Number::with_code(NumberCode::Vast, 7).to_matter().unwrap();
        assert_eq!(
            Seqner::from_matter(&wide.to_wide()).unwrap(),
            Seqner::new(7)
        );
    }

    #[test]
    fn rejects_primitives_that_carry_no_sequence_number() {
        let key = MatterBuilder::new()
            .with_code(MatterCode::Ed25519)
            .with_raw(alloc::vec![0; 32])
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            Seqner::from_matter(&key),
            Err(NumberError::Code(ValidationError::UnknownMatterCode(
                MatterCode::Ed25519.to_string()
            )))
        );
        let above = MatterBuilder::new()
            .with_code(MatterCode::Vast)
            .with_raw(alloc::vec![1; 17])
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(Seqner::from_matter(&above), Err(NumberError::ExceedsU128));
    }
}
