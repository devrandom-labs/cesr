//! A fixed-capacity set of signer positions for threshold judgment.

use core::iter::FusedIterator;

use thiserror::Error;

/// The distinct signer positions (key-list or witness-list offsets) that
/// produced a verified signature, held in one `u128`.
///
/// Positions `0..128` are representable; inserting a duplicate is idempotent,
/// so the set counts *distinct* signers no matter how often a position is
/// reported. Construction, insertion, counting, membership, and iteration never
/// allocate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ThresholdBitmask(u128);

/// Why a signer position or a signer list does not fit a [`ThresholdBitmask`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdBitmaskError {
    /// A signer position at or beyond [`ThresholdBitmask::CAPACITY`].
    #[error("signer position {index} is outside the 128-position threshold bitmask")]
    IndexOutOfRange {
        /// The rejected position.
        index: u32,
    },
    /// A signer list longer than [`ThresholdBitmask::CAPACITY`].
    #[error("{count} signer positions exceed the 128-position threshold bitmask")]
    CapacityExceeded {
        /// The rejected list length.
        count: usize,
    },
}

impl ThresholdBitmask {
    /// Number of representable signer positions (`0..128`).
    pub const CAPACITY: u32 = u128::BITS;

    /// The empty signer set.
    pub const EMPTY: Self = Self(0);

    /// An empty signer set.
    #[must_use]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Collects `indices` into a signer set; duplicates count once.
    ///
    /// # Errors
    ///
    /// [`ThresholdBitmaskError::IndexOutOfRange`] for the first index at or
    /// beyond [`Self::CAPACITY`].
    pub fn from_indices(
        indices: impl IntoIterator<Item = u32>,
    ) -> Result<Self, ThresholdBitmaskError> {
        indices
            .into_iter()
            .try_fold(Self::EMPTY, |mut signers, index| {
                signers.insert(index).map(|()| signers)
            })
    }

    /// Confirms a signer list of `count` positions is fully addressable.
    ///
    /// # Errors
    ///
    /// [`ThresholdBitmaskError::CapacityExceeded`] if `count` exceeds
    /// [`Self::CAPACITY`].
    pub fn check_capacity(count: usize) -> Result<(), ThresholdBitmaskError> {
        if u32::try_from(count).is_ok_and(|positions| positions <= Self::CAPACITY) {
            Ok(())
        } else {
            Err(ThresholdBitmaskError::CapacityExceeded { count })
        }
    }

    /// Adds `index`; inserting a present position leaves the set unchanged.
    ///
    /// # Errors
    ///
    /// [`ThresholdBitmaskError::IndexOutOfRange`] if `index` is at or beyond
    /// [`Self::CAPACITY`]; the set is unchanged.
    pub const fn insert(&mut self, index: u32) -> Result<(), ThresholdBitmaskError> {
        let Some(bit) = 1_u128.checked_shl(index) else {
            return Err(ThresholdBitmaskError::IndexOutOfRange { index });
        };
        self.0 |= bit;
        Ok(())
    }

    /// Whether `index` is in the set; positions beyond the capacity never are.
    #[must_use]
    pub const fn contains(self, index: u32) -> bool {
        match 1_u128.checked_shl(index) {
            Some(bit) => self.0 & bit != 0,
            None => false,
        }
    }

    /// Number of distinct signer positions in the set.
    #[must_use]
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// Whether the set holds no signer position.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The signer positions in ascending order.
    #[must_use]
    pub const fn positions(self) -> Positions {
        Positions { remaining: self.0 }
    }
}

impl IntoIterator for ThresholdBitmask {
    type Item = u32;
    type IntoIter = Positions;

    fn into_iter(self) -> Positions {
        self.positions()
    }
}

/// Ascending iterator over the positions of a [`ThresholdBitmask`].
#[derive(Debug, Clone)]
pub struct Positions {
    remaining: u128,
}

impl Iterator for Positions {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let lowest_cleared = self.remaining.checked_sub(1)?;
        let position = self.remaining.trailing_zeros();
        self.remaining &= lowest_cleared;
        Some(position)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        usize::try_from(self.remaining.count_ones())
            .map_or((0, Some(usize::MAX)), |exact| (exact, Some(exact)))
    }
}

impl ExactSizeIterator for Positions {}

impl FusedIterator for Positions {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn empty_set_has_no_positions() {
        let signers = ThresholdBitmask::new();
        assert_eq!(signers, ThresholdBitmask::EMPTY);
        assert!(signers.is_empty());
        assert_eq!(signers.count(), 0);
        assert_eq!(signers.positions().next(), None);
    }

    #[test]
    fn insert_keeps_duplicates_idempotent() {
        let mut signers = ThresholdBitmask::new();
        assert_eq!(signers.insert(5), Ok(()));
        let once = signers;
        assert_eq!(signers.insert(5), Ok(()));
        assert_eq!(signers, once);
        assert_eq!(signers.count(), 1);
        assert_eq!(signers.positions().collect::<Vec<_>>(), [5]);
    }

    #[test]
    fn capacity_boundaries_are_exact() {
        let mut signers = ThresholdBitmask::new();
        assert_eq!(signers.insert(0), Ok(()));
        assert_eq!(signers.insert(1), Ok(()));
        assert_eq!(signers.insert(126), Ok(()));
        assert_eq!(signers.insert(127), Ok(()));
        assert_eq!(
            signers.insert(128),
            Err(ThresholdBitmaskError::IndexOutOfRange { index: 128 })
        );
        assert_eq!(
            signers.insert(u32::MAX),
            Err(ThresholdBitmaskError::IndexOutOfRange { index: u32::MAX })
        );
        assert_eq!(signers.count(), 4);
        assert_eq!(signers.positions().collect::<Vec<_>>(), [0, 1, 126, 127]);
        assert!(signers.contains(127));
        assert!(!signers.contains(128));
        assert!(!signers.contains(u32::MAX));
    }

    #[test]
    fn full_set_counts_one_hundred_twenty_eight() {
        let signers = ThresholdBitmask::from_indices(0..128).unwrap();
        assert_eq!(signers.count(), 128);
        assert_eq!(signers.positions().len(), 128);
        assert_eq!(signers.positions().last(), Some(127));
        assert_eq!(
            signers.positions().collect::<Vec<_>>(),
            (0..128).collect::<Vec<u32>>()
        );
    }

    #[test]
    fn from_indices_stops_at_first_out_of_range_index() {
        assert_eq!(
            ThresholdBitmask::from_indices([3, 200, 129]),
            Err(ThresholdBitmaskError::IndexOutOfRange { index: 200 })
        );
    }

    #[test]
    fn check_capacity_boundaries() {
        assert_eq!(ThresholdBitmask::check_capacity(0), Ok(()));
        assert_eq!(ThresholdBitmask::check_capacity(1), Ok(()));
        assert_eq!(ThresholdBitmask::check_capacity(127), Ok(()));
        assert_eq!(ThresholdBitmask::check_capacity(128), Ok(()));
        assert_eq!(
            ThresholdBitmask::check_capacity(129),
            Err(ThresholdBitmaskError::CapacityExceeded { count: 129 })
        );
        assert_eq!(
            ThresholdBitmask::check_capacity(usize::MAX),
            Err(ThresholdBitmaskError::CapacityExceeded { count: usize::MAX })
        );
    }

    #[test]
    fn positions_iterator_is_fused_and_sized() {
        let mut positions = ThresholdBitmask::from_indices([9, 2]).unwrap().positions();
        assert_eq!(positions.size_hint(), (2, Some(2)));
        assert_eq!(positions.next(), Some(2));
        assert_eq!(positions.size_hint(), (1, Some(1)));
        assert_eq!(positions.next(), Some(9));
        assert_eq!(positions.next(), None);
        assert_eq!(positions.next(), None);
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;
    use proptest::prelude::*;

    fn boundary_index() -> impl Strategy<Value = u32> {
        prop_oneof![
            Just(0_u32),
            Just(1),
            Just(126),
            Just(127),
            Just(128),
            Just(u32::MAX - 1),
            Just(u32::MAX),
            0_u32..160,
            any::<u32>(),
        ]
    }

    proptest! {
        #[test]
        fn insert_is_typed_and_total(index in boundary_index()) {
            let mut signers = ThresholdBitmask::new();
            if index < ThresholdBitmask::CAPACITY {
                prop_assert_eq!(signers.insert(index), Ok(()));
                prop_assert_eq!(signers.insert(index), Ok(()));
                prop_assert!(signers.contains(index));
                prop_assert_eq!(signers.count(), 1);
                prop_assert_eq!(signers.positions().collect::<Vec<_>>(), [index]);
            } else {
                prop_assert_eq!(
                    signers.insert(index),
                    Err(ThresholdBitmaskError::IndexOutOfRange { index })
                );
                prop_assert_eq!(signers, ThresholdBitmask::EMPTY);
                prop_assert!(!signers.contains(index));
            }
        }

        #[test]
        fn set_matches_distinct_in_range_indices(
            indices in proptest::collection::vec(0_u32..128, 0..300),
        ) {
            let signers = ThresholdBitmask::from_indices(indices.iter().copied()).unwrap();
            let model: BTreeSet<u32> = indices.iter().copied().collect();
            prop_assert_eq!(signers.positions().collect::<Vec<_>>(), model.iter().copied().collect::<Vec<_>>());
            prop_assert_eq!(usize::try_from(signers.count()).unwrap(), model.len());
            prop_assert_eq!(signers.is_empty(), model.is_empty());
        }

        #[test]
        fn insertion_order_does_not_matter(
            indices in proptest::collection::vec(0_u32..128, 0..64),
        ) {
            let forward = ThresholdBitmask::from_indices(indices.iter().copied()).unwrap();
            let reverse = ThresholdBitmask::from_indices(indices.iter().rev().copied()).unwrap();
            let doubled = ThresholdBitmask::from_indices(indices.iter().chain(indices.iter()).copied()).unwrap();
            prop_assert_eq!(forward, reverse);
            prop_assert_eq!(forward, doubled);
        }

        #[test]
        fn out_of_range_index_poisons_collection(
            indices in proptest::collection::vec(0_u32..128, 0..16),
            bad in 128_u32..=u32::MAX,
            slot in 0_usize..17,
        ) {
            let mut all = indices;
            all.insert(slot.min(all.len()), bad);
            prop_assert_eq!(
                ThresholdBitmask::from_indices(all),
                Err(ThresholdBitmaskError::IndexOutOfRange { index: bad })
            );
        }
    }
}
