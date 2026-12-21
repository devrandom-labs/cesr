//! Signing threshold — the KERI key-agreement domain type (keripy: Tholder).

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::vec::Vec;
use thiserror::Error;

mod bitmask;

pub use bitmask::{Positions, ThresholdBitmask, ThresholdBitmaskError};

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
    /// Weighted threshold: clauses of `(numerator, denominator)` fractions.
    Weighted(WeightedThreshold),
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
    weights: Vec<(u64, u64)>,
    clause_ends: Vec<u32>,
}

/// Why a [`SigningThreshold`] is not well-formed for a given key count, or
/// cannot be represented.
#[derive(Debug, Error, PartialEq, Eq)]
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
    /// More weights than the flattened representation's `u32` boundary space.
    #[error("weighted threshold has {count} weights, exceeding the u32 range")]
    TooManyWeights {
        /// The oversized weight count.
        count: usize,
    },
}

/// Why a [`SigningThreshold`] cannot be judged exactly against a signer set.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdSatisfactionError {
    /// A weight with a zero denominator, at its flattened weight position.
    #[error("weight at position {position} has a zero denominator")]
    ZeroDenominator {
        /// Flattened position of the offending weight.
        position: usize,
    },
    /// A clause whose exact rational weight sum does not fit `u128`.
    #[error("exact weight sum of clause {clause} overflows 128-bit arithmetic")]
    WeightSumOverflow {
        /// Index of the first clause that could not be evaluated exactly.
        clause: usize,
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
    /// Empty clauses and an empty clause-list are permitted here (they are
    /// representable but not well-formed — see [`SigningThreshold::check_well_formed`]).
    ///
    /// # Errors
    ///
    /// [`SigningThresholdError::TooManyWeights`] if the total weight count
    /// exceeds `u32::MAX`.
    pub fn from_nested(clauses: Vec<Vec<(u64, u64)>>) -> Result<Self, SigningThresholdError> {
        let total: usize = clauses.iter().map(Vec::len).sum();
        let mut weights: Vec<(u64, u64)> = Vec::with_capacity(total);
        let mut clause_ends: Vec<u32> = Vec::with_capacity(clauses.len());
        for clause in clauses {
            weights.extend_from_slice(&clause);
            let end = u32::try_from(weights.len()).map_err(|_| {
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

    /// Iterate the clauses as fraction slices, in order.
    ///
    /// Cast-free and fail-closed: a boundary that (impossibly, given the
    /// construction invariant) fails `usize` conversion or slicing is skipped
    /// rather than panicking.
    pub fn clauses(&self) -> impl Iterator<Item = &[(u64, u64)]> {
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
    /// clause are ignored. Weighted sums use exact `u128` rational arithmetic
    /// reduced by the greatest common divisor at every step, so the verdict is
    /// either exact or a typed error — never an approximation.
    ///
    /// # Errors
    ///
    /// [`ThresholdSatisfactionError::ZeroDenominator`] if a weight has a zero
    /// denominator; [`ThresholdSatisfactionError::WeightSumOverflow`] if a
    /// clause's exact sum is not representable in `u128` and no other clause
    /// already decides the verdict as [`ThresholdVerdict::Unsatisfied`].
    pub fn judge(
        &self,
        signers: ThresholdBitmask,
    ) -> Result<ThresholdVerdict, ThresholdSatisfactionError> {
        match self {
            Self::Simple(required) => Ok(ThresholdVerdict::from_reached(
                u64::from(signers.count()) >= *required,
            )),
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
                let required = usize::try_from(*threshold).map_err(|_| {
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
                if w.clauses().any(<[(u64, u64)]>::is_empty) {
                    return Err(SigningThresholdError::EmptyClause);
                }
                let total = w.weights.len();
                if total > key_count {
                    return Err(SigningThresholdError::ExceedsKeyCount {
                        required: total,
                        key_count,
                    });
                }
                Ok(())
            }
        }
    }
}

/// One clause's verdict over a signer set.
enum ClauseVerdict {
    Met,
    Unmet,
    Overflow,
}

impl WeightedThreshold {
    fn judge(
        &self,
        signers: ThresholdBitmask,
    ) -> Result<ThresholdVerdict, ThresholdSatisfactionError> {
        if let Some(position) = self.weights.iter().position(|&(_, den)| den == 0) {
            return Err(ThresholdSatisfactionError::ZeroDenominator { position });
        }
        if self.clause_ends.is_empty() {
            return Ok(ThresholdVerdict::Unsatisfied);
        }
        let mut first_overflow: Option<usize> = None;
        let mut start: usize = 0;
        for (clause_index, clause) in self.clauses().enumerate() {
            match Self::clause_verdict(clause, start, signers) {
                ClauseVerdict::Met => {}
                ClauseVerdict::Unmet => return Ok(ThresholdVerdict::Unsatisfied),
                ClauseVerdict::Overflow => {
                    first_overflow.get_or_insert(clause_index);
                }
            }
            start = start.checked_add(clause.len()).ok_or(
                ThresholdSatisfactionError::WeightSumOverflow {
                    clause: clause_index,
                },
            )?;
        }
        first_overflow.map_or(Ok(ThresholdVerdict::Satisfied), |clause| {
            Err(ThresholdSatisfactionError::WeightSumOverflow { clause })
        })
    }

    /// Sums the signed weights of one clause (whose first weight sits at key
    /// position `start`), stopping as soon as the sum reaches one: weights are
    /// non-negative, so later terms cannot undo a met clause.
    fn clause_verdict(
        clause: &[(u64, u64)],
        start: usize,
        signers: ThresholdBitmask,
    ) -> ClauseVerdict {
        let mut sum = ExactFraction::ZERO;
        for (offset, &(num, den)) in clause.iter().enumerate() {
            let signed = start
                .checked_add(offset)
                .and_then(|position| u32::try_from(position).ok())
                .is_some_and(|position| signers.contains(position));
            if !signed || num == 0 {
                continue;
            }
            let Some(next) = sum.checked_add(num, den) else {
                return ClauseVerdict::Overflow;
            };
            if next.reaches_one() {
                return ClauseVerdict::Met;
            }
            sum = next;
        }
        ClauseVerdict::Unmet
    }
}

/// A non-negative rational in lowest terms with a non-zero denominator.
#[derive(Clone, Copy)]
struct ExactFraction {
    num: u128,
    den: u128,
}

impl ExactFraction {
    const ZERO: Self = Self { num: 0, den: 1 };

    /// `self + term_num/term_den` in lowest terms over the least common denominator, or
    /// `None` if `term_den` is zero or an intermediate exceeds `u128`.
    fn checked_add(self, term_num: u64, term_den: u64) -> Option<Self> {
        let (num, den) = (u128::from(term_num), u128::from(term_den));
        let common = self
            .den
            .checked_div(Self::gcd(self.den, den))?
            .checked_mul(den)?;
        let lhs = self.num.checked_mul(common.checked_div(self.den)?)?;
        let rhs = num.checked_mul(common.checked_div(den)?)?;
        let sum = lhs.checked_add(rhs)?;
        let divisor = Self::gcd(sum, common);
        Some(Self {
            num: sum.checked_div(divisor)?,
            den: common.checked_div(divisor)?,
        })
    }

    const fn reaches_one(self) -> bool {
        self.num >= self.den
    }

    /// Euclid's algorithm; `gcd(0, 0) == 0`, which every caller's subsequent
    /// `checked_div` turns into `None`.
    const fn gcd(mut a: u128, mut b: u128) -> u128 {
        while let Some(remainder) = a.checked_rem(b) {
            a = b;
            b = remainder;
        }
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ThresholdVerdict::{Satisfied, Unsatisfied};
    use alloc::vec;

    fn weighted(clauses: Vec<Vec<(u64, u64)>>) -> SigningThreshold {
        SigningThreshold::Weighted(WeightedThreshold::from_nested(clauses).unwrap())
    }

    fn verdict(th: &SigningThreshold, indices: impl IntoIterator<Item = u32>) -> ThresholdVerdict {
        th.judge(ThresholdBitmask::from_indices(indices).unwrap())
            .unwrap()
    }

    #[test]
    fn simple_counts_distinct_indices() {
        let th = SigningThreshold::Simple(2);
        assert_eq!(verdict(&th, []), Unsatisfied);
        assert_eq!(verdict(&th, [0]), Unsatisfied);
        assert_eq!(verdict(&th, [0, 1]), Satisfied);
        assert_eq!(verdict(&th, [0, 1, 2]), Satisfied);
        assert_eq!(verdict(&th, [0, 0]), Unsatisfied);
    }

    #[test]
    fn simple_zero_is_always_met() {
        assert_eq!(verdict(&SigningThreshold::Simple(0), []), Satisfied);
    }

    #[test]
    fn weighted_single_clause() {
        let th = weighted(vec![vec![(1, 2), (1, 2), (1, 2)]]);
        assert_eq!(verdict(&th, [0]), Unsatisfied);
        assert_eq!(verdict(&th, [0, 1]), Satisfied);
        assert_eq!(verdict(&th, [1, 2]), Satisfied);
        assert_eq!(verdict(&th, [0, 1, 2]), Satisfied);
    }

    #[test]
    fn weighted_multi_clause_is_and_of_clauses() {
        let th = weighted(vec![vec![(1, 2), (1, 2)], vec![(1, 1), (1, 1)]]);
        assert_eq!(verdict(&th, [0, 1]), Unsatisfied);
        assert_eq!(verdict(&th, [2]), Unsatisfied);
        assert_eq!(verdict(&th, [0, 1, 2]), Satisfied);
    }

    #[test]
    fn weighted_empty_clause_list_is_never_satisfied() {
        let th = weighted(vec![]);
        assert_eq!(verdict(&th, []), Unsatisfied);
        assert_eq!(verdict(&th, [0, 1, 2]), Unsatisfied);
    }

    #[test]
    fn weighted_index_outside_any_clause_is_ignored() {
        let th = weighted(vec![vec![(1, 2), (1, 2)]]);
        assert_eq!(verdict(&th, [0, 5]), Unsatisfied);
        assert_eq!(verdict(&th, [0, 1, 5]), Satisfied);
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
        assert_eq!(
            weighted(vec![vec![(1, 2), (1, 2)]]).check_well_formed(2),
            Ok(())
        );
        assert_eq!(
            weighted(vec![vec![(1, 2), (1, 2)]]).check_well_formed(3),
            Ok(())
        );
        assert_eq!(
            weighted(vec![]).check_well_formed(2),
            Err(SigningThresholdError::EmptyClauseList)
        );
        assert_eq!(
            weighted(vec![vec![]]).check_well_formed(2),
            Err(SigningThresholdError::EmptyClause)
        );
        assert_eq!(
            weighted(vec![vec![(1, 2), (1, 2), (1, 2)]]).check_well_formed(2),
            Err(SigningThresholdError::ExceedsKeyCount {
                required: 3,
                key_count: 2
            })
        );
    }

    fn signers(indices: &[u32]) -> ThresholdBitmask {
        ThresholdBitmask::from_indices(indices.iter().copied()).unwrap()
    }

    #[test]
    fn simple_threshold_counts_bitmask_population() {
        let th = SigningThreshold::Simple(3);
        assert_eq!(th.judge(signers(&[0, 1])), Ok(Unsatisfied));
        assert_eq!(th.judge(signers(&[0, 1, 127])), Ok(Satisfied));
        assert_eq!(
            SigningThreshold::Simple(128).judge(signers(&(0..128).collect::<Vec<_>>())),
            Ok(Satisfied)
        );
        assert_eq!(
            SigningThreshold::Simple(129).judge(signers(&(0..128).collect::<Vec<_>>())),
            Ok(Unsatisfied)
        );
        assert_eq!(
            SigningThreshold::Simple(u64::MAX).judge(signers(&[0])),
            Ok(Unsatisfied)
        );
    }

    #[test]
    fn weighted_sum_with_shared_max_denominator_is_exact() {
        // 1/MAX + 1/MAX = 2/MAX < 1: representable, so an exact `false`.
        let tiny = weighted(vec![vec![(1, u64::MAX), (1, u64::MAX)]]);
        assert_eq!(tiny.judge(signers(&[0, 1])), Ok(Unsatisfied));
        // (MAX-1)/MAX + 1/MAX = 1 exactly.
        let whole = weighted(vec![vec![(u64::MAX - 1, u64::MAX), (1, u64::MAX)]]);
        assert_eq!(whole.judge(signers(&[0])), Ok(Unsatisfied));
        assert_eq!(whole.judge(signers(&[0, 1])), Ok(Satisfied));
    }

    #[test]
    fn weighted_sum_with_two_coprime_max_denominators_is_exact() {
        // 1/MAX + (MAX-2)/(MAX-1) = (MAX^2 - MAX - 1) / (MAX^2 - MAX) < 1.
        let below = weighted(vec![vec![(1, u64::MAX), (u64::MAX - 2, u64::MAX - 1)]]);
        assert_eq!(below.judge(signers(&[0, 1])), Ok(Unsatisfied));
        // 2/MAX + (MAX-2)/(MAX-1) = (MAX^2 - 2) / (MAX^2 - MAX) >= 1.
        let above = weighted(vec![vec![(2, u64::MAX), (u64::MAX - 2, u64::MAX - 1)]]);
        assert_eq!(above.judge(signers(&[0, 1])), Ok(Satisfied));
    }

    #[test]
    fn weighted_sum_beyond_u128_is_a_typed_overflow() {
        // MAX, MAX-1, MAX-2 are pairwise coprime: their lcm exceeds u128.
        let th = weighted(vec![vec![
            (1, u64::MAX),
            (1, u64::MAX - 1),
            (1, u64::MAX - 2),
        ]]);
        assert_eq!(
            th.judge(signers(&[0, 1, 2])),
            Err(ThresholdSatisfactionError::WeightSumOverflow { clause: 0 })
        );
        // Two of the three still fit and are exactly below one.
        assert_eq!(th.judge(signers(&[0, 2])), Ok(Unsatisfied));
    }

    #[test]
    fn overflow_is_reported_only_when_no_clause_decides_unsatisfied() {
        let overflowing = vec![(1, u64::MAX), (1, u64::MAX - 1), (1, u64::MAX - 2)];
        let leading = weighted(vec![overflowing.clone(), vec![(1, 1)]]);
        assert_eq!(
            leading.judge(signers(&[0, 1, 2])),
            Ok(Unsatisfied),
            "clause 1 is unsigned, so the conjunction is exactly false"
        );
        assert_eq!(
            leading.judge(signers(&[0, 1, 2, 3])),
            Err(ThresholdSatisfactionError::WeightSumOverflow { clause: 0 })
        );
        let trailing = weighted(vec![vec![(1, 1)], overflowing]);
        assert_eq!(
            trailing.judge(signers(&[0, 1, 2, 3])),
            Err(ThresholdSatisfactionError::WeightSumOverflow { clause: 1 })
        );
    }

    #[test]
    fn met_clause_stops_before_an_overflowing_tail() {
        // 1/1 already meets the clause; the overflowing tail is never summed.
        let th = weighted(vec![vec![
            (1, 1),
            (1, u64::MAX),
            (1, u64::MAX - 1),
            (1, u64::MAX - 2),
        ]]);
        assert_eq!(th.judge(signers(&[0, 1, 2, 3])), Ok(Satisfied));
    }

    #[test]
    fn weighted_zero_denominator_is_a_typed_error() {
        let th = weighted(vec![vec![(1, 2), (1, 2)], vec![(1, 1), (1, 0)]]);
        assert_eq!(
            th.judge(signers(&[0, 1, 2])),
            Err(ThresholdSatisfactionError::ZeroDenominator { position: 3 })
        );
    }

    #[test]
    fn weighted_position_beyond_capacity_is_never_signed() {
        // 129 weights: position 128 cannot be represented, so only
        // positions 0..128 can contribute.
        let mut clause = vec![(0, 1); 128];
        clause.push((1, 1));
        let th = weighted(vec![clause]);
        assert_eq!(
            th.judge(signers(&(0..128).collect::<Vec<_>>())),
            Ok(Unsatisfied)
        );
    }

    #[test]
    fn keripy_tholder_satisfy_rows_hand_checked() {
        // keripy `Tholder.satisfy` corpus rows (formulas.jsonl, sith
        // ["1/2","1/2","1/4"] and [["1/2","1/2"],["1"]]).
        let single = weighted(vec![vec![(1, 2), (1, 2), (1, 4)]]);
        assert_eq!(single.judge(signers(&[0, 1])), Ok(Satisfied));
        assert_eq!(single.judge(signers(&[0])), Ok(Unsatisfied));
        assert_eq!(single.judge(signers(&[0, 2])), Ok(Unsatisfied));
        assert_eq!(single.judge(signers(&[0, 1, 2])), Ok(Satisfied));
        let multi = weighted(vec![vec![(1, 2), (1, 2)], vec![(1, 1)]]);
        assert_eq!(multi.judge(signers(&[0, 1])), Ok(Unsatisfied));
        assert_eq!(multi.judge(signers(&[0, 1, 2])), Ok(Satisfied));
        assert_eq!(multi.judge(signers(&[2])), Ok(Unsatisfied));
        assert_eq!(multi.judge(signers(&[0, 2])), Ok(Unsatisfied));
    }

    #[test]
    fn halves_and_thirds_clauses_require_both() {
        // [[1/2, 1/2], [1/3, 1/3, 1/3]]: clause 0 owns positions 0..2,
        // clause 1 owns positions 2..5; the verdict is their conjunction.
        let th = weighted(vec![vec![(1, 2), (1, 2)], vec![(1, 3), (1, 3), (1, 3)]]);
        assert_eq!(th.judge(signers(&[0, 1, 2, 3, 4])), Ok(Satisfied));
        assert_eq!(th.judge(signers(&[0, 1, 2, 3])), Ok(Unsatisfied));
        assert_eq!(th.judge(signers(&[0, 2, 3, 4])), Ok(Unsatisfied));
        assert_eq!(th.judge(signers(&[1, 0, 4, 3, 2, 2])), Ok(Satisfied));
        assert_eq!(th.judge(signers(&[2, 3, 4])), Ok(Unsatisfied));
        assert_eq!(th.judge(signers(&[0, 1])), Ok(Unsatisfied));
        assert_eq!(th.judge(signers(&[0, 1, 2, 3, 4, 5, 127])), Ok(Satisfied));
    }

    #[test]
    fn thirds_sum_exactly_to_one() {
        // 1/3 + 1/3 + 1/3 = 1 exactly; floating point would not guarantee it.
        let thirds = weighted(vec![vec![(1, 3), (1, 3), (1, 3)]]);
        assert_eq!(thirds.judge(signers(&[0, 1])), Ok(Unsatisfied));
        assert_eq!(thirds.judge(signers(&[0, 1, 2])), Ok(Satisfied));
        // 1/2 + 1/3 + 1/6 = 1 over the lcm 6.
        let mixed = weighted(vec![vec![(1, 2), (1, 3), (1, 6)]]);
        assert_eq!(mixed.judge(signers(&[0, 1])), Ok(Unsatisfied));
        assert_eq!(mixed.judge(signers(&[0, 1, 2])), Ok(Satisfied));
    }

    #[test]
    fn from_nested_flattens_boundaries() {
        let w = WeightedThreshold::from_nested(vec![vec![(1, 2), (1, 2)], vec![(1, 1)]]).unwrap();
        let clauses: Vec<&[(u64, u64)]> = w.clauses().collect();
        assert_eq!(clauses, vec![&[(1, 2), (1, 2)][..], &[(1, 1)][..]]);
    }

    #[test]
    fn from_nested_empty_clause_is_representable() {
        // equal-adjacent boundary; representable, caught by check_well_formed.
        let w = WeightedThreshold::from_nested(vec![vec![(1, 1)], vec![]]).unwrap();
        assert_eq!(w.clauses().count(), 2);
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use ThresholdVerdict::{Satisfied, Unsatisfied};
    use alloc::vec;
    use proptest::prelude::*;

    fn weighted(clauses: Vec<Vec<(u64, u64)>>) -> SigningThreshold {
        SigningThreshold::Weighted(WeightedThreshold::from_nested(clauses).unwrap())
    }

    fn verdict(th: &SigningThreshold, indices: impl IntoIterator<Item = u32>) -> ThresholdVerdict {
        th.judge(ThresholdBitmask::from_indices(indices).unwrap())
            .unwrap()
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
            let th = weighted(vec![clause]);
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
        fn weighted_adding_signer_is_monotone(
            clauses in proptest::collection::vec(
                proptest::collection::vec((1u64..4, 1u64..4), 1..4), 1..3),
            mut idxs in proptest::collection::vec(0u32..8, 0..8),
            extra in 0u32..8,
        ) {
            let th = weighted(clauses);
            let before = verdict(&th, idxs.iter().copied());
            idxs.push(extra);
            let after = verdict(&th, idxs.iter().copied());
            prop_assert!(before == Unsatisfied || after == Satisfied);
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
            prop_assert_eq!(th.judge(signed), Ok(ThresholdVerdict::from_reached(model)));
        }

        #[test]
        fn weighted_signer_order_and_duplicates_are_irrelevant(
            clauses in proptest::collection::vec(
                proptest::collection::vec((0_u64..5, 1_u64..5), 1..5), 1..4),
            idxs in proptest::collection::vec(0_u32..16, 0..16),
        ) {
            let th = weighted(clauses);
            let forward = verdict(&th, idxs.iter().copied());
            prop_assert_eq!(verdict(&th, idxs.iter().rev().copied()), forward);
            prop_assert_eq!(verdict(&th, idxs.iter().chain(idxs.iter()).copied()), forward);
        }

        #[test]
        fn extreme_weights_never_unsatisfy_by_adding_a_signer(
            clauses in proptest::collection::vec(
                proptest::collection::vec(
                    prop_oneof![
                        Just(u64::MAX), Just(u64::MAX - 1), Just(u64::MAX - 2),
                        Just(1_u64), Just(2), Just(3),
                    ].prop_flat_map(|den| (prop_oneof![Just(0_u64), Just(1), Just(den / 2), Just(den - 1), Just(den)], Just(den))),
                    1..5),
                1..3),
            idxs in proptest::collection::vec(0_u32..10, 0..10),
            extra in 0_u32..10,
        ) {
            let th = weighted(clauses);
            let before = ThresholdBitmask::from_indices(idxs.iter().copied()).unwrap();
            let mut after = before;
            after.insert(extra).unwrap();
            let verdict_before = th.judge(before);
            let verdict_after = th.judge(after);
            for outcome in [verdict_before, verdict_after] {
                let typed = matches!(
                    outcome,
                    Ok(_) | Err(ThresholdSatisfactionError::WeightSumOverflow { .. })
                );
                prop_assert!(typed, "unexpected verdict {:?}", outcome);
            }
            if verdict_before == Ok(Satisfied) {
                prop_assert_ne!(verdict_after, Ok(Unsatisfied));
            }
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
                Ok(ThresholdVerdict::from_reached(distinct >= threshold))
            );
        }
    }
}
