//! Signing threshold — the KERI key-agreement domain type (keripy: Tholder).

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::vec::Vec;
use core::num::NonZeroU64;
use thiserror::Error;

mod bitmask;
mod sum;

pub use bitmask::{Positions, ThresholdBitmask, ThresholdBitmaskError};

use sum::{FixedPointBounds, NarrowSum, WideSum};

/// Signing threshold — either a simple numeric threshold or a weighted
/// fractional threshold structure.
///
/// Wire form (integer vs hex-string) is NOT part of this value; it lives on the
/// event as [`crate::ThresholdForm`], so equality here is purely
/// arithmetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningThreshold {
    /// Simple threshold: at least N signatures required.
    Simple(u64),
    /// Weighted threshold: clauses of [`Weight`] fractions.
    Weighted(WeightedThreshold),
}

/// One weight of a weighted threshold: the exact rational
/// `numerator / denominator` with a non-zero denominator and
/// `0 <= weight <= 1` (keripy `Tholder.weight`).
///
/// The fraction is kept as given, not reduced, so its wire form is
/// preserved; comparisons between weights are on the pair, not the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Weight {
    numerator: u64,
    denominator: NonZeroU64,
}

/// Why a fraction is not a [`Weight`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum WeightError {
    /// A zero denominator.
    #[error("weight {numerator}/0 has a zero denominator")]
    ZeroDenominator {
        /// The numerator given with it.
        numerator: u64,
    },
    /// A fraction above one.
    #[error("weight {numerator}/{denominator} exceeds one")]
    ExceedsOne {
        /// The numerator.
        numerator: u64,
        /// The (smaller) denominator.
        denominator: u64,
    },
}

impl Weight {
    /// The weight `1/1`, which meets a clause alone.
    pub const ONE: Self = Self {
        numerator: 1,
        denominator: NonZeroU64::MIN,
    };

    /// The weight `numerator / denominator`.
    ///
    /// # Errors
    ///
    /// [`WeightError::ZeroDenominator`] for a zero denominator and
    /// [`WeightError::ExceedsOne`] for `numerator > denominator`.
    pub const fn new(numerator: u64, denominator: u64) -> Result<Self, WeightError> {
        let Some(nonzero) = NonZeroU64::new(denominator) else {
            return Err(WeightError::ZeroDenominator { numerator });
        };
        if numerator > denominator {
            return Err(WeightError::ExceedsOne {
                numerator,
                denominator,
            });
        }
        Ok(Self {
            numerator,
            denominator: nonzero,
        })
    }

    /// The numerator as given.
    #[must_use]
    pub const fn numerator(self) -> u64 {
        self.numerator
    }

    /// The denominator as given.
    #[must_use]
    pub const fn denominator(self) -> NonZeroU64 {
        self.denominator
    }
}

/// A weighted signing threshold in flattened form.
///
/// Clauses are stored contiguously in `weights`, with `clause_ends[i]` the
/// cumulative end index of clause `i`. Clause `i` is
/// `weights[clause_ends[i-1]..clause_ends[i]]` (with `clause_ends[-1]` taken as
/// `0`). At most two allocations regardless of clause count. The private fields
/// and validating constructor make a representationally inconsistent pair
/// unbuildable outside this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightedThreshold {
    weights: Vec<Weight>,
    clause_ends: Vec<u32>,
}

/// Why a [`SigningThreshold`] is not well-formed for a given key count, or
/// cannot be represented.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum SigningThresholdError {
    /// A simple threshold that requires zero signatures.
    #[error("simple threshold must require at least one signature")]
    BelowMinimum,
    /// The threshold addresses more key positions than exist.
    #[error("threshold requires {required} keys but only {key_count} available")]
    ExceedsKeyCount {
        /// Number of key positions the threshold requires.
        required: usize,
        /// Number of keys available.
        key_count: usize,
    },
    /// A weighted threshold containing a clause with no weights.
    #[error("weighted threshold has an empty clause")]
    EmptyClause,
    /// A weighted threshold with no clauses at all.
    #[error("weighted threshold has no clauses")]
    EmptyClauseList,
    /// A clause whose weights sum below one, so no signer set satisfies it
    /// (keripy `Tholder._processWeighted`: clause sums must be `>= 1`).
    #[error("weighted clause {clause} sums below one and can never be satisfied")]
    UnsatisfiableClause {
        /// Index of the first such clause.
        clause: usize,
    },
    /// More weights than the flattened representation's `u32` boundary space.
    #[error("weighted threshold has {count} weights, exceeding the u32 range")]
    TooManyWeights {
        /// The oversized weight count.
        count: usize,
    },
}

/// The verdict of judging a signer set against a [`SigningThreshold`].
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThresholdVerdict {
    /// The signers meet the threshold.
    Satisfied,
    /// The signers fall short of the threshold.
    Unsatisfied,
}

impl ThresholdVerdict {
    const fn from_reached(reached: bool) -> Self {
        if reached {
            Self::Satisfied
        } else {
            Self::Unsatisfied
        }
    }
}

impl WeightedThreshold {
    /// Build a flattened weighted threshold from nested clauses, validating the
    /// representational invariant.
    ///
    /// Empty clauses, an empty clause-list and clauses summing below one are
    /// permitted here (they are representable but not well-formed — see
    /// [`SigningThreshold::check_well_formed`]).
    ///
    /// # Errors
    ///
    /// [`SigningThresholdError::TooManyWeights`] if the total weight count
    /// exceeds `u32::MAX`.
    pub fn from_nested(clauses: Vec<Vec<Weight>>) -> Result<Self, SigningThresholdError> {
        let total: usize = clauses.iter().map(Vec::len).sum();
        let mut weights: Vec<Weight> = Vec::with_capacity(total);
        let mut clause_ends: Vec<u32> = Vec::with_capacity(clauses.len());
        for clause in clauses {
            weights.extend_from_slice(&clause);
            let end = u32::try_from(weights.len()).map_err(|_err| {
                SigningThresholdError::TooManyWeights {
                    count: weights.len(),
                }
            })?;
            clause_ends.push(end);
        }
        Ok(Self {
            weights,
            clause_ends,
        })
    }

    /// Iterate the clauses as weight slices, in order.
    ///
    /// Cast-free and fail-closed: a boundary that (impossibly, given the
    /// construction invariant) fails `usize` conversion or slicing is skipped
    /// rather than panicking.
    pub fn clauses(&self) -> impl Iterator<Item = &[Weight]> {
        let mut start: usize = 0;
        self.clause_ends.iter().filter_map(move |&end| {
            let end_us = usize::try_from(end).ok()?;
            let clause = self.weights.get(start..end_us)?;
            start = end_us;
            Some(clause)
        })
    }
}

impl SigningThreshold {
    /// Judges the distinct signers in `signers` against this threshold.
    ///
    /// Simple: the number of distinct signers must reach N. Weighted: every
    /// clause owns a contiguous run of key positions and the exact rational
    /// sum of its signed weights must reach `>= 1`; positions outside every
    /// clause are ignored. Sums are exact at any size — `u128` while every
    /// partial least common denominator fits, unbounded limbs after — so the
    /// verdict is never approximated and adding a signer never turns
    /// [`ThresholdVerdict::Satisfied`] into anything else.
    pub fn judge(&self, signers: ThresholdBitmask) -> ThresholdVerdict {
        match self {
            Self::Simple(required) => {
                ThresholdVerdict::from_reached(u64::from(signers.count()) >= *required)
            }
            Self::Weighted(weighted) => weighted.judge(signers),
        }
    }

    /// Returns `Ok(())` if this threshold is well-formed for `key_count` keys.
    ///
    /// # Errors
    ///
    /// The [`SigningThresholdError`] variant naming the first rule violated.
    pub fn check_well_formed(&self, key_count: usize) -> Result<(), SigningThresholdError> {
        match self {
            Self::Simple(threshold) => {
                let required = usize::try_from(*threshold).map_err(|_err| {
                    SigningThresholdError::ExceedsKeyCount {
                        required: usize::MAX,
                        key_count,
                    }
                })?;
                if required < 1 {
                    return Err(SigningThresholdError::BelowMinimum);
                }
                if required > key_count {
                    return Err(SigningThresholdError::ExceedsKeyCount {
                        required,
                        key_count,
                    });
                }
                Ok(())
            }
            Self::Weighted(w) => {
                if w.clause_ends.is_empty() {
                    return Err(SigningThresholdError::EmptyClauseList);
                }
                if w.clauses().any(<[Weight]>::is_empty) {
                    return Err(SigningThresholdError::EmptyClause);
                }
                let total = w.weights.len();
                if total > key_count {
                    return Err(SigningThresholdError::ExceedsKeyCount {
                        required: total,
                        key_count,
                    });
                }
                w.clauses()
                    .position(|clause| !WeightedThreshold::reaches_one(clause.iter().copied()))
                    .map_or(Ok(()), |clause| {
                        Err(SigningThresholdError::UnsatisfiableClause { clause })
                    })
            }
        }
    }
}

impl WeightedThreshold {
    fn judge(&self, signers: ThresholdBitmask) -> ThresholdVerdict {
        if self.clause_ends.is_empty() {
            return ThresholdVerdict::Unsatisfied;
        }
        let starts = core::iter::once(0).chain(self.clause_ends.iter().copied());
        let met = self.clauses().zip(starts).all(|(clause, first)| {
            Self::reaches_one(
                clause
                    .iter()
                    .zip(first..=u32::MAX)
                    .filter_map(|(&weight, position)| signers.contains(position).then_some(weight)),
            )
        });
        ThresholdVerdict::from_reached(met)
    }

    /// Whether the exact sum of `weights` reaches one. Weights are
    /// non-negative, so the sums stop at the first partial sum that does.
    /// The limb sum is quadratic in the clause length, so it runs only when
    /// neither the `u128` sum nor the linear fixed-point bounds decide.
    fn reaches_one(weights: impl Iterator<Item = Weight> + Clone) -> bool {
        NarrowSum::reaches_one(weights.clone())
            .or_else(|| {
                FixedPointBounds::of(weights.clone()).and_then(FixedPointBounds::reaches_one)
            })
            .unwrap_or_else(|| WideSum::reaches_one(weights))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ThresholdVerdict::{Satisfied, Unsatisfied};
    use alloc::vec;

    fn clause(pairs: &[(u64, u64)]) -> Vec<Weight> {
        pairs
            .iter()
            .map(|&(num, den)| Weight::new(num, den).unwrap())
            .collect()
    }

    fn weighted(clauses: &[&[(u64, u64)]]) -> SigningThreshold {
        SigningThreshold::Weighted(
            WeightedThreshold::from_nested(clauses.iter().map(|pairs| clause(pairs)).collect())
                .unwrap(),
        )
    }

    fn signers(indices: &[u32]) -> ThresholdBitmask {
        ThresholdBitmask::from_indices(indices.iter().copied()).unwrap()
    }

    const MAX: u64 = u64::MAX;

    #[test]
    fn weight_rejects_zero_denominator_and_values_above_one() {
        assert_eq!(
            Weight::new(1, 0),
            Err(WeightError::ZeroDenominator { numerator: 1 })
        );
        assert_eq!(
            Weight::new(3, 2),
            Err(WeightError::ExceedsOne {
                numerator: 3,
                denominator: 2
            })
        );
        assert_eq!(
            Weight::new(MAX, MAX - 1),
            Err(WeightError::ExceedsOne {
                numerator: MAX,
                denominator: MAX - 1
            })
        );
        let exact = Weight::new(MAX, MAX).unwrap();
        assert_eq!((exact.numerator(), exact.denominator().get()), (MAX, MAX));
        let zero = Weight::new(0, 1).unwrap();
        assert_eq!((zero.numerator(), zero.denominator().get()), (0, 1));
        assert_eq!(Weight::new(1, 1), Ok(Weight::ONE));
    }

    #[test]
    fn simple_counts_distinct_indices() {
        let th = SigningThreshold::Simple(2);
        assert_eq!(th.judge(signers(&[])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1])), Satisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2])), Satisfied);
        assert_eq!(th.judge(signers(&[0, 0])), Unsatisfied);
    }

    #[test]
    fn simple_zero_is_always_met() {
        assert_eq!(SigningThreshold::Simple(0).judge(signers(&[])), Satisfied);
    }

    #[test]
    fn weighted_single_clause() {
        let th = weighted(&[&[(1, 2), (1, 2), (1, 2)]]);
        assert_eq!(th.judge(signers(&[0])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1])), Satisfied);
        assert_eq!(th.judge(signers(&[1, 2])), Satisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2])), Satisfied);
    }

    #[test]
    fn weighted_multi_clause_is_and_of_clauses() {
        let th = weighted(&[&[(1, 2), (1, 2)], &[(1, 1), (1, 1)]]);
        assert_eq!(th.judge(signers(&[0, 1])), Unsatisfied);
        assert_eq!(th.judge(signers(&[2])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2])), Satisfied);
    }

    #[test]
    fn weighted_empty_clause_list_is_never_satisfied() {
        let th = weighted(&[]);
        assert_eq!(th.judge(signers(&[])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2])), Unsatisfied);
    }

    #[test]
    fn weighted_index_outside_any_clause_is_ignored() {
        let th = weighted(&[&[(1, 2), (1, 2)]]);
        assert_eq!(th.judge(signers(&[0, 5])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1, 5])), Satisfied);
    }

    #[test]
    fn well_formed_simple() {
        assert_eq!(SigningThreshold::Simple(2).check_well_formed(3), Ok(()));
        assert_eq!(SigningThreshold::Simple(3).check_well_formed(3), Ok(()));
        assert_eq!(
            SigningThreshold::Simple(0).check_well_formed(3),
            Err(SigningThresholdError::BelowMinimum)
        );
        assert_eq!(
            SigningThreshold::Simple(4).check_well_formed(3),
            Err(SigningThresholdError::ExceedsKeyCount {
                required: 4,
                key_count: 3
            })
        );
    }

    #[test]
    fn well_formed_weighted() {
        assert_eq!(weighted(&[&[(1, 2), (1, 2)]]).check_well_formed(2), Ok(()));
        assert_eq!(weighted(&[&[(1, 2), (1, 2)]]).check_well_formed(3), Ok(()));
        assert_eq!(
            weighted(&[]).check_well_formed(2),
            Err(SigningThresholdError::EmptyClauseList)
        );
        assert_eq!(
            weighted(&[&[]]).check_well_formed(2),
            Err(SigningThresholdError::EmptyClause)
        );
        assert_eq!(
            weighted(&[&[(1, 2), (1, 2), (1, 2)]]).check_well_formed(2),
            Err(SigningThresholdError::ExceedsKeyCount {
                required: 3,
                key_count: 2
            })
        );
    }

    /// keripy `Tholder._processWeighted`: every clause must sum to at least
    /// one, at the exact boundary and beyond `u128`.
    #[test]
    fn well_formed_weighted_rejects_unsatisfiable_clauses() {
        assert_eq!(
            weighted(&[&[(0, 1)]]).check_well_formed(1),
            Err(SigningThresholdError::UnsatisfiableClause { clause: 0 })
        );
        assert_eq!(
            weighted(&[&[(1, 2)]]).check_well_formed(1),
            Err(SigningThresholdError::UnsatisfiableClause { clause: 0 })
        );
        assert_eq!(
            weighted(&[&[(1, 1)], &[(1, 3), (1, 3)]]).check_well_formed(3),
            Err(SigningThresholdError::UnsatisfiableClause { clause: 1 })
        );
        assert_eq!(
            weighted(&[&[(1, 3), (1, 3), (1, 3)]]).check_well_formed(3),
            Ok(())
        );
        assert_eq!(
            weighted(&[&[(MAX - 1, MAX), (1, MAX)]]).check_well_formed(2),
            Ok(())
        );
        assert_eq!(
            weighted(&[&[(MAX - 2, MAX), (1, MAX)]]).check_well_formed(2),
            Err(SigningThresholdError::UnsatisfiableClause { clause: 0 })
        );
        assert_eq!(
            weighted(&[&[(1, MAX - 2), (1, MAX - 1), (1, MAX)]]).check_well_formed(3),
            Err(SigningThresholdError::UnsatisfiableClause { clause: 0 })
        );
        assert_eq!(
            weighted(&[&[(1, MAX - 2), (1, MAX - 1), (MAX - 1, MAX)]]).check_well_formed(3),
            Ok(())
        );
    }

    #[test]
    fn simple_threshold_counts_bitmask_population() {
        let th = SigningThreshold::Simple(3);
        assert_eq!(th.judge(signers(&[0, 1])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1, 127])), Satisfied);
        let all: Vec<u32> = (0..128).collect();
        assert_eq!(
            SigningThreshold::Simple(128).judge(signers(&all)),
            Satisfied
        );
        assert_eq!(
            SigningThreshold::Simple(129).judge(signers(&all)),
            Unsatisfied
        );
        assert_eq!(
            SigningThreshold::Simple(MAX).judge(signers(&[0])),
            Unsatisfied
        );
    }

    #[test]
    fn weighted_sum_with_shared_max_denominator_is_exact() {
        // 1/MAX + 1/MAX = 2/MAX < 1.
        let tiny = weighted(&[&[(1, MAX), (1, MAX)]]);
        assert_eq!(tiny.judge(signers(&[0, 1])), Unsatisfied);
        // (MAX-1)/MAX + 1/MAX = 1 exactly.
        let whole = weighted(&[&[(MAX - 1, MAX), (1, MAX)]]);
        assert_eq!(whole.judge(signers(&[0])), Unsatisfied);
        assert_eq!(whole.judge(signers(&[0, 1])), Satisfied);
    }

    #[test]
    fn weighted_sum_with_two_coprime_max_denominators_is_exact() {
        // 1/MAX + (MAX-2)/(MAX-1) = (MAX^2 - MAX - 1) / (MAX^2 - MAX) < 1.
        let below = weighted(&[&[(1, MAX), (MAX - 2, MAX - 1)]]);
        assert_eq!(below.judge(signers(&[0, 1])), Unsatisfied);
        // 2/MAX + (MAX-2)/(MAX-1) = (MAX^2 - 2) / (MAX^2 - MAX) >= 1.
        let above = weighted(&[&[(2, MAX), (MAX - 2, MAX - 1)]]);
        assert_eq!(above.judge(signers(&[0, 1])), Satisfied);
    }

    /// Review counterexample 1: a superset of a satisfying signer set whose
    /// partial sums outgrow `u128` is still satisfied (previously a terminal
    /// overflow error).
    #[test]
    fn adding_signers_with_overflowing_partial_sums_stays_satisfied() {
        let th = weighted(&[&[(1, MAX), (1, MAX - 1), (1, MAX - 2), (1, 1)]]);
        assert_eq!(th.judge(signers(&[3])), Satisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2, 3])), Satisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2])), Unsatisfied);
    }

    /// Review counterexample 2: two reduced weights below one whose least
    /// common denominator fits `u128` but whose scaled sum does not.
    #[test]
    fn two_large_weights_crossing_one_are_satisfied() {
        let th = weighted(&[&[(MAX - 2, MAX - 1), (MAX - 1, MAX)]]);
        assert_eq!(th.judge(signers(&[0, 1])), Satisfied);
        assert_eq!(th.judge(signers(&[0])), Unsatisfied);
        assert_eq!(th.judge(signers(&[1])), Unsatisfied);
    }

    /// Review counterexample 3: an unreduced term (`(2^32 - 1) / MAX` =
    /// `1 / (2^32 + 1)`) onto a sum over `11 * (MAX - 1)`.
    #[test]
    fn unreduced_term_is_summed_exactly() {
        let th = weighted(&[&[(1, MAX - 1), (1, 11), ((1 << 32) - 1, MAX)]]);
        assert_eq!(th.judge(signers(&[0, 1, 2])), Unsatisfied);
        let completed = weighted(&[&[(1, MAX - 1), (1, 11), ((1 << 32) - 1, MAX), (10, 11)]]);
        assert_eq!(completed.judge(signers(&[0, 1, 2, 3])), Satisfied);
    }

    #[test]
    fn three_coprime_max_denominators_are_judged_exactly() {
        let th = weighted(&[&[(1, MAX), (1, MAX - 1), (1, MAX - 2)]]);
        assert_eq!(th.judge(signers(&[0, 1, 2])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 2])), Unsatisfied);
        let over = weighted(&[&[(1, MAX - 2), (1, MAX - 1), (MAX - 1, MAX)]]);
        assert_eq!(over.judge(signers(&[0, 1, 2])), Satisfied);
        assert_eq!(over.judge(signers(&[0, 1])), Unsatisfied);
    }

    #[test]
    fn met_clause_stops_before_an_overflowing_tail() {
        let th = weighted(&[&[(1, 1), (1, MAX), (1, MAX - 1), (1, MAX - 2)]]);
        assert_eq!(th.judge(signers(&[0, 1, 2, 3])), Satisfied);
    }

    #[test]
    fn weighted_position_beyond_capacity_is_never_signed() {
        // 129 weights: position 128 cannot be represented, so only
        // positions 0..128 can contribute.
        let mut pairs = vec![(0, 1); 128];
        pairs.push((1, 1));
        let th = weighted(&[&pairs]);
        let all: Vec<u32> = (0..128).collect();
        assert_eq!(th.judge(signers(&all)), Unsatisfied);
    }

    #[test]
    fn keripy_tholder_satisfy_rows_hand_checked() {
        // keripy `Tholder.satisfy` corpus rows (formulas.jsonl, sith
        // ["1/2","1/2","1/4"] and [["1/2","1/2"],["1"]]).
        let single = weighted(&[&[(1, 2), (1, 2), (1, 4)]]);
        assert_eq!(single.judge(signers(&[0, 1])), Satisfied);
        assert_eq!(single.judge(signers(&[0])), Unsatisfied);
        assert_eq!(single.judge(signers(&[0, 2])), Unsatisfied);
        assert_eq!(single.judge(signers(&[0, 1, 2])), Satisfied);
        let multi = weighted(&[&[(1, 2), (1, 2)], &[(1, 1)]]);
        assert_eq!(multi.judge(signers(&[0, 1])), Unsatisfied);
        assert_eq!(multi.judge(signers(&[0, 1, 2])), Satisfied);
        assert_eq!(multi.judge(signers(&[2])), Unsatisfied);
        assert_eq!(multi.judge(signers(&[0, 2])), Unsatisfied);
    }

    #[test]
    fn halves_and_thirds_clauses_require_both() {
        // [[1/2, 1/2], [1/3, 1/3, 1/3]]: clause 0 owns positions 0..2,
        // clause 1 owns positions 2..5; the verdict is their conjunction.
        let th = weighted(&[&[(1, 2), (1, 2)], &[(1, 3), (1, 3), (1, 3)]]);
        assert_eq!(th.judge(signers(&[0, 1, 2, 3, 4])), Satisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2, 3])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 2, 3, 4])), Unsatisfied);
        assert_eq!(th.judge(signers(&[1, 0, 4, 3, 2, 2])), Satisfied);
        assert_eq!(th.judge(signers(&[2, 3, 4])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1])), Unsatisfied);
        assert_eq!(th.judge(signers(&[0, 1, 2, 3, 4, 5, 127])), Satisfied);
    }

    #[test]
    fn thirds_sum_exactly_to_one() {
        let thirds = weighted(&[&[(1, 3), (1, 3), (1, 3)]]);
        assert_eq!(thirds.judge(signers(&[0, 1])), Unsatisfied);
        assert_eq!(thirds.judge(signers(&[0, 1, 2])), Satisfied);
        let mixed = weighted(&[&[(1, 2), (1, 3), (1, 6)]]);
        assert_eq!(mixed.judge(signers(&[0, 1])), Unsatisfied);
        assert_eq!(mixed.judge(signers(&[0, 1, 2])), Satisfied);
    }

    #[test]
    fn from_nested_flattens_boundaries() {
        let w = WeightedThreshold::from_nested(vec![clause(&[(1, 2), (1, 2)]), clause(&[(1, 1)])])
            .unwrap();
        let clauses: Vec<&[Weight]> = w.clauses().collect();
        assert_eq!(
            clauses,
            vec![&clause(&[(1, 2), (1, 2)])[..], &[Weight::ONE][..]]
        );
    }

    #[test]
    fn from_nested_empty_clause_is_representable() {
        let w = WeightedThreshold::from_nested(vec![vec![Weight::ONE], vec![]]).unwrap();
        assert_eq!(w.clauses().count(), 2);
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use ThresholdVerdict::{Satisfied, Unsatisfied};
    use proptest::prelude::*;

    fn weighted(clauses: Vec<Vec<(u64, u64)>>) -> SigningThreshold {
        SigningThreshold::Weighted(
            WeightedThreshold::from_nested(
                clauses
                    .into_iter()
                    .map(|pairs| {
                        pairs
                            .into_iter()
                            .map(|(num, den)| Weight::new(num, den).unwrap())
                            .collect()
                    })
                    .collect(),
            )
            .unwrap(),
        )
    }

    fn verdict(th: &SigningThreshold, indices: impl IntoIterator<Item = u32>) -> ThresholdVerdict {
        th.judge(ThresholdBitmask::from_indices(indices).unwrap())
    }

    fn extreme_weight() -> impl Strategy<Value = (u64, u64)> {
        prop_oneof![
            Just(u64::MAX),
            Just(u64::MAX - 1),
            Just(u64::MAX - 2),
            Just(1_u64),
            Just(2),
            Just(3),
            Just(11),
        ]
        .prop_flat_map(|den| {
            (
                prop_oneof![
                    Just(0_u64),
                    Just(1),
                    Just(den / 2),
                    Just(den - 1),
                    Just(den)
                ],
                Just(den),
            )
        })
    }

    proptest! {
        #[test]
        fn simple_matches_count(threshold in 0u64..8, idxs in proptest::collection::vec(0u32..8, 0..12)) {
            let th = SigningThreshold::Simple(threshold);
            let mut d = idxs.clone();
            d.sort_unstable();
            d.dedup();
            let expected = u64::try_from(d.len()).unwrap() >= threshold;
            prop_assert_eq!(verdict(&th, idxs.iter().copied()), ThresholdVerdict::from_reached(expected));
        }

        #[test]
        fn adding_signer_is_monotone(threshold in 0u64..6, mut idxs in proptest::collection::vec(0u32..6, 0..8), extra in 0u32..6) {
            let th = SigningThreshold::Simple(threshold);
            let before = verdict(&th, idxs.iter().copied());
            idxs.push(extra);
            let after = verdict(&th, idxs.iter().copied());
            prop_assert!(before == Unsatisfied || after == Satisfied);
        }

        #[test]
        fn weighted_halves_boundary(n in 1usize..6, idxs in proptest::collection::vec(0u32..6, 0..8)) {
            let clause: Vec<(u64, u64)> = core::iter::repeat_n((1u64, 2u64), n).collect();
            let th = weighted(alloc::vec![clause]);
            let d: Vec<u32> = {
                let mut v: Vec<u32> = idxs.iter().copied()
                    .filter(|&i| usize::try_from(i).is_ok_and(|u| u < n)).collect();
                v.sort_unstable();
                v.dedup();
                v
            };
            let expected = d.len() >= 2;
            prop_assert_eq!(verdict(&th, idxs.iter().copied()), ThresholdVerdict::from_reached(expected));
        }

        #[test]
        fn weighted_matches_common_denominator_model(
            clauses in proptest::collection::vec(
                proptest::collection::vec(
                    prop_oneof![Just(1_u64), Just(2), Just(3), Just(4), Just(5), Just(6), Just(8), Just(12), Just(16)]
                        .prop_flat_map(|den| (0..=den, Just(den))),
                    1..5),
                1..4),
            idxs in proptest::collection::vec(0_u32..20, 0..20),
        ) {
            // Independent model: every denominator divides 720720 (lcm 1..=16),
            // so each clause is an integer sum over that fixed denominator.
            const COMMON: u64 = 720_720;
            let signed = ThresholdBitmask::from_indices(idxs.iter().copied()).unwrap();
            let mut position = 0_u32;
            let mut model = true;
            for clause in &clauses {
                let mut scaled = 0_u64;
                for &(num, den) in clause {
                    if signed.contains(position) {
                        scaled += num * (COMMON / den);
                    }
                    position += 1;
                }
                model &= scaled >= COMMON;
            }
            let th = weighted(clauses);
            prop_assert_eq!(th.judge(signed), ThresholdVerdict::from_reached(model));
        }

        #[test]
        fn weighted_signer_order_and_duplicates_are_irrelevant(
            clauses in proptest::collection::vec(
                proptest::collection::vec((1_u64..5).prop_flat_map(|den| (0..=den, Just(den))), 1..5), 1..4),
            idxs in proptest::collection::vec(0_u32..16, 0..16),
        ) {
            let th = weighted(clauses);
            let forward = verdict(&th, idxs.iter().copied());
            prop_assert_eq!(verdict(&th, idxs.iter().rev().copied()), forward);
            prop_assert_eq!(verdict(&th, idxs.iter().chain(idxs.iter()).copied()), forward);
        }

        /// Adding a signer to a satisfying set keeps it satisfied, at the
        /// extreme denominators whose partial sums outgrow `u128`.
        #[test]
        fn extreme_weights_never_unsatisfy_by_adding_a_signer(
            clauses in proptest::collection::vec(proptest::collection::vec(extreme_weight(), 1..5), 1..3),
            idxs in proptest::collection::vec(0_u32..10, 0..10),
            extra in 0_u32..10,
        ) {
            let th = weighted(clauses);
            let before = ThresholdBitmask::from_indices(idxs.iter().copied()).unwrap();
            let mut after = before;
            after.insert(extra).unwrap();
            if th.judge(before) == Satisfied {
                prop_assert_eq!(th.judge(after), Satisfied);
            }
        }

        /// A clause is well-formed exactly when signing all of its positions
        /// satisfies it.
        #[test]
        fn well_formed_clause_sum_matches_full_signing(
            weights in proptest::collection::vec(extreme_weight(), 1..6),
        ) {
            let count = weights.len();
            let th = weighted(alloc::vec![weights]);
            let all = (0..u32::try_from(count).unwrap()).collect::<Vec<_>>();
            let expected = match verdict(&th, all) {
                Satisfied => Ok(()),
                Unsatisfied => Err(SigningThresholdError::UnsatisfiableClause { clause: 0 }),
            };
            prop_assert_eq!(th.check_well_formed(count), expected);
        }

        #[test]
        fn simple_threshold_boundaries(
            threshold in prop_oneof![Just(0_u64), Just(1), Just(127), Just(128), Just(129), Just(u64::MAX - 1), Just(u64::MAX)],
            idxs in proptest::collection::vec(0_u32..128, 0..200),
        ) {
            let signers = ThresholdBitmask::from_indices(idxs.iter().copied()).unwrap();
            let distinct = u64::from(signers.count());
            prop_assert_eq!(
                SigningThreshold::Simple(threshold).judge(signers),
                ThresholdVerdict::from_reached(distinct >= threshold)
            );
        }
    }
}
