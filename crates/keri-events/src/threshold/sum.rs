//! Exact rational sums of threshold weights.
//!
//! A clause is met when the exact sum of its signed weights reaches one.
//! [`NarrowSum`] decides that in `u128` while every partial sum's least common
//! denominator fits; [`FixedPointBounds`] brackets the sum on the `2^-64`
//! grid in one allocation-free pass and decides whenever the bracket excludes
//! one; [`WideSum`] decides the remaining sums over an unbounded limb vector.
//! All three are exact where they decide, so the verdict never depends on
//! which one ran — adding a signer can only add a non-negative term.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::num::{NonZeroU64, NonZeroU128};

use super::Weight;

/// A running sum below one in lowest terms over `u128`.
pub(super) struct NarrowSum {
    num: u128,
    den: u128,
}

impl NarrowSum {
    /// `Some(reached)` when every partial sum's least common denominator fits
    /// `u128`; `None` as soon as one does not.
    pub(super) fn reaches_one(weights: impl Iterator<Item = Weight>) -> Option<bool> {
        let mut sum = Self { num: 0, den: 1 };
        for weight in weights {
            let (numerator, denominator) = (weight.numerator(), weight.denominator().get());
            if numerator == 0 {
                continue;
            }
            if numerator == denominator {
                return Some(true);
            }
            let shared = gcd(u128::from(numerator), u128::from(denominator));
            let term_num = u128::from(numerator).checked_div(shared)?;
            let term_den = u128::from(denominator).checked_div(shared)?;
            let common = sum
                .den
                .checked_div(gcd(sum.den, term_den))?
                .checked_mul(term_den)?;
            // num < den and term_num < term_den, so both scaled terms are
            // below `common` and `common - lhs` cannot underflow.
            let lhs = sum.num.checked_mul(common.checked_div(sum.den)?)?;
            let rhs = term_num.checked_mul(common.checked_div(term_den)?)?;
            if rhs >= common.checked_sub(lhs)? {
                return Some(true);
            }
            let total = lhs.checked_add(rhs)?;
            let divisor = gcd(total, common);
            sum = Self {
                num: total.checked_div(divisor)?,
                den: common.checked_div(divisor)?,
            };
        }
        Some(false)
    }
}

/// Lower and upper bounds on a sum of weights, in units of `2^-64`: the sum
/// of each weight's floor and ceiling on that grid. Each weight is at most
/// one, so every term is at most `2^64` and only a clause of `2^64` weights
/// could overflow the `u128` totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FixedPointBounds {
    floor: u128,
    ceiling: u128,
}

impl FixedPointBounds {
    const ONE: u128 = 1 << 64;

    /// The bounds of `weights`' sum; `None` only if a total overflows `u128`.
    pub(super) fn of(mut weights: impl Iterator<Item = Weight>) -> Option<Self> {
        weights.try_fold(
            Self {
                floor: 0,
                ceiling: 0,
            },
            |bounds, weight| {
                let scaled = u128::from(weight.numerator()) << 64;
                let denominator = NonZeroU128::from(weight.denominator());
                let floor = scaled / denominator;
                let ceiling = floor.checked_add(u128::from(scaled % denominator != 0))?;
                Some(Self {
                    floor: bounds.floor.checked_add(floor)?,
                    ceiling: bounds.ceiling.checked_add(ceiling)?,
                })
            },
        )
    }

    /// `Some(reached)` when the bracket lies wholly on one side of one:
    /// floors reaching `2^64` prove the exact sum reaches one, and ceilings
    /// below `2^64` prove it does not. `None` when one lies inside.
    pub(super) const fn reaches_one(self) -> Option<bool> {
        if self.floor >= Self::ONE {
            Some(true)
        } else if self.ceiling < Self::ONE {
            Some(false)
        } else {
            None
        }
    }
}

/// A running sum below one over unbounded little-endian `u64` limbs, kept
/// over the least common denominator of its terms.
pub(super) struct WideSum {
    num: Limbs,
    den: Limbs,
}

impl WideSum {
    /// Whether the exact sum of `weights` reaches one.
    pub(super) fn reaches_one(weights: impl Iterator<Item = Weight>) -> bool {
        let mut sum = Self {
            num: Limbs::from_u64(0),
            den: Limbs::from_u64(1),
        };
        for weight in weights {
            let (numerator, denominator) = (weight.numerator(), weight.denominator());
            if numerator == 0 {
                continue;
            }
            if numerator == denominator.get() {
                return true;
            }
            // gcd(D, d) = gcd(D mod d, d); lcm(D, d) = D · (d / g).
            let shared = gcd_nonzero(sum.den.rem_small(denominator), denominator);
            let scale = denominator.get() / shared;
            let den = sum.den.mul_small(scale);
            let num = sum
                .num
                .mul_small(scale)
                .add(&sum.den.div_small(shared).mul_small(numerator));
            if num.cmp_value(&den) != Ordering::Less {
                return true;
            }
            sum = Self { num, den };
        }
        false
    }
}

/// An unsigned integer as little-endian `u64` limbs without high zero limbs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Limbs(Vec<u64>);

impl Limbs {
    fn from_u64(value: u64) -> Self {
        let mut limbs = Self(vec![value]);
        limbs.trim();
        limbs
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// Splits a `u128` into its low and high limbs.
    const fn split(wide: u128) -> (u64, u64) {
        let [
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
        ] = wide.to_le_bytes();
        (
            u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
            u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
        )
    }

    fn mul_small(&self, factor: u64) -> Self {
        let mut carry = 0_u64;
        let mut out: Vec<u64> = self
            .0
            .iter()
            .map(|&limb| {
                // (2^64 − 1)² + (2^64 − 1) < 2^128: the product never overflows.
                let (low, high) =
                    Self::split(u128::from(limb) * u128::from(factor) + u128::from(carry));
                carry = high;
                low
            })
            .collect();
        out.push(carry);
        let mut limbs = Self(out);
        limbs.trim();
        limbs
    }

    fn add(&self, other: &Self) -> Self {
        let width = self.0.len().max(other.0.len());
        let mut carry = 0_u64;
        let mut out: Vec<u64> = (0..width)
            .map(|index| {
                let left = self.0.get(index).copied().unwrap_or_default();
                let right = other.0.get(index).copied().unwrap_or_default();
                // Two limbs plus a carry of at most one fit in 65 bits.
                let (low, high) =
                    Self::split(u128::from(left) + u128::from(right) + u128::from(carry));
                carry = high;
                low
            })
            .collect();
        out.push(carry);
        let mut limbs = Self(out);
        limbs.trim();
        limbs
    }

    /// `self mod divisor`.
    fn rem_small(&self, divisor: NonZeroU64) -> u64 {
        let wide_divisor = NonZeroU128::from(divisor);
        self.0.iter().rev().fold(0_u64, |remainder, &limb| {
            // remainder < divisor ≤ 2^64 − 1, so `current` fits u128.
            let current = (u128::from(remainder) << 64) | u128::from(limb);
            Self::split(current % wide_divisor).0
        })
    }

    /// `self / divisor`, quotient only.
    fn div_small(&self, divisor: NonZeroU64) -> Self {
        let wide_divisor = NonZeroU128::from(divisor);
        let mut remainder = 0_u128;
        let mut out: Vec<u64> = self
            .0
            .iter()
            .rev()
            .map(|&limb| {
                // remainder < divisor ≤ 2^64 − 1, so `current` fits u128.
                let current = (remainder << 64) | u128::from(limb);
                remainder = current % wide_divisor;
                Self::split(current / wide_divisor).0
            })
            .collect();
        out.reverse();
        let mut limbs = Self(out);
        limbs.trim();
        limbs
    }

    fn cmp_value(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

/// Euclid's algorithm; `gcd(0, b) == b`.
const fn gcd(mut a: u128, mut b: u128) -> u128 {
    while let Some(remainder) = a.checked_rem(b) {
        a = b;
        b = remainder;
    }
    a
}

/// Euclid's algorithm with a non-zero divisor, so the result is non-zero;
/// `gcd_nonzero(0, b) == b`.
fn gcd_nonzero(a: u64, b: NonZeroU64) -> NonZeroU64 {
    let mut divisor = b;
    let mut remainder = a % b;
    while let Some(next) = NonZeroU64::new(remainder) {
        remainder = divisor.get() % next;
        divisor = next;
    }
    divisor
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test code: unwrap documents the failing invariant"
)]
mod tests {
    use super::{FixedPointBounds, Limbs, NarrowSum, WideSum};
    use crate::threshold::Weight;
    use alloc::vec::Vec;
    use core::cmp::Ordering;
    use proptest::prelude::*;

    fn weights(pairs: &[(u64, u64)]) -> Vec<Weight> {
        pairs
            .iter()
            .map(|&(num, den)| Weight::new(num, den).unwrap())
            .collect()
    }

    #[test]
    fn wide_sum_meets_exactly_at_one() {
        for (pairs, reached) in [
            (&[(1, 3), (1, 3), (1, 3)][..], true),
            (&[(1, 2), (1, 3), (1, 6)][..], true),
            (&[(1, 3), (1, 3)][..], false),
            (&[(0, 1), (0, 7)][..], false),
            (&[(5, 5)][..], true),
            (&[][..], false),
        ] {
            assert_eq!(
                WideSum::reaches_one(weights(pairs).into_iter()),
                reached,
                "{pairs:?}"
            );
        }
    }

    /// Three pairwise-coprime 64-bit denominators outgrow `u128`; the wide
    /// sum still decides exactly in both directions.
    #[test]
    fn wide_sum_decides_where_narrow_overflows() {
        let below = weights(&[(1, u64::MAX - 2), (1, u64::MAX - 1), (1, u64::MAX)]);
        assert_eq!(NarrowSum::reaches_one(below.iter().copied()), None);
        assert!(!WideSum::reaches_one(below.into_iter()));
        let above = weights(&[
            (1, u64::MAX - 2),
            (1, u64::MAX - 1),
            (u64::MAX - 1, u64::MAX),
        ]);
        assert_eq!(NarrowSum::reaches_one(above.iter().copied()), None);
        assert!(WideSum::reaches_one(above.into_iter()));
    }

    /// Thousands of tiny weights over distinct 64-bit denominators overflow
    /// `u128`, yet their ceilings sum far below `2^64`: the bounds reject the
    /// clause in one pass, before any limb arithmetic.
    #[test]
    fn fixed_point_bounds_reject_many_tiny_weights() {
        let tiny: Vec<Weight> = (0..4096_u64)
            .map(|offset| Weight::new(1, u64::MAX - 2 * offset).unwrap())
            .collect();
        assert_eq!(NarrowSum::reaches_one(tiny.iter().copied()), None);
        let bounds = FixedPointBounds::of(tiny.iter().copied()).unwrap();
        assert_eq!(
            bounds,
            FixedPointBounds {
                floor: 4096,
                ceiling: 8192
            }
        );
        assert_eq!(bounds.reaches_one(), Some(false));
        assert!(!WideSum::reaches_one(tiny.into_iter()));
    }

    #[test]
    fn fixed_point_bounds_decide_only_outside_the_bracket() {
        for (pairs, floor, ceiling, verdict) in [
            (&[(1, 2), (1, 2)][..], 1 << 64, 1 << 64, Some(true)),
            (
                &[(1, 3), (1, 3), (1, 3)][..],
                (1 << 64) - 1,
                (1 << 64) + 2,
                None,
            ),
            (
                &[(1, 3), (1, 3)][..],
                0x5555_5555_5555_5555 * 2,
                0x5555_5555_5555_5556 * 2,
                Some(false),
            ),
            (&[(0, 1), (0, u64::MAX)][..], 0, 0, Some(false)),
            (&[][..], 0, 0, Some(false)),
        ] {
            let bounds = FixedPointBounds::of(weights(pairs).into_iter()).unwrap();
            assert_eq!(bounds, FixedPointBounds { floor, ceiling }, "{pairs:?}");
            assert_eq!(bounds.reaches_one(), verdict, "{pairs:?}");
        }
    }

    #[test]
    fn limbs_arithmetic_matches_u128() {
        let value = Limbs::from_u64(u64::MAX).mul_small(u64::MAX);
        assert_eq!(value, Limbs(alloc::vec![1, u64::MAX - 1]));
        let max = core::num::NonZeroU64::MAX;
        assert_eq!(value.rem_small(max), 0);
        assert_eq!(value.div_small(max), Limbs::from_u64(u64::MAX));
        assert_eq!(
            value.add(&Limbs::from_u64(u64::MAX)),
            Limbs(alloc::vec![0, u64::MAX])
        );
        assert_eq!(Limbs::from_u64(0), Limbs(Vec::new()));
        assert_eq!(
            value.cmp_value(&Limbs::from_u64(u64::MAX)),
            Ordering::Greater
        );
    }

    fn weight_strategy() -> impl Strategy<Value = Weight> {
        prop_oneof![
            Just(u64::MAX),
            Just(u64::MAX - 1),
            Just(u64::MAX - 2),
            1_u64..=16,
            any::<u64>().prop_map(|den| den.max(1)),
        ]
        .prop_flat_map(|den| {
            (
                prop_oneof![
                    Just(0),
                    Just(1),
                    Just(den / 2),
                    Just(den - 1),
                    Just(den),
                    0..=den
                ],
                Just(den),
            )
        })
        .prop_map(|(num, den)| Weight::new(num, den).unwrap())
    }

    proptest! {
        /// Wherever the `u128` sum decides, the wide sum decides the same.
        #[test]
        fn wide_agrees_with_narrow(run in proptest::collection::vec(weight_strategy(), 0..6)) {
            if let Some(narrow) = NarrowSum::reaches_one(run.iter().copied()) {
                prop_assert_eq!(WideSum::reaches_one(run.into_iter()), narrow);
            }
        }

        /// Wherever the fixed-point bounds decide, the exact sum agrees.
        #[test]
        fn bounds_agree_with_wide(run in proptest::collection::vec(weight_strategy(), 0..6)) {
            let bounds = FixedPointBounds::of(run.iter().copied()).unwrap();
            prop_assert!(bounds.floor <= bounds.ceiling);
            if let Some(bounded) = bounds.reaches_one() {
                prop_assert_eq!(WideSum::reaches_one(run.into_iter()), bounded);
            }
        }

        #[test]
        fn limbs_match_u128_products(a in any::<u64>(), b in any::<u64>(), c in any::<u64>(), d in 1_u64..) {
            let product = u128::from(a) * u128::from(b);
            let limbs = Limbs::from_u64(a).mul_small(b);
            let divisor = core::num::NonZeroU64::new(d).unwrap();
            prop_assert_eq!(limbs.rem_small(divisor), u64::try_from(product % u128::from(d)).unwrap());
            let quotient = limbs.div_small(divisor);
            let expected = product / u128::from(d);
            let low = u64::try_from(expected & u128::from(u64::MAX)).unwrap();
            let high = u64::try_from(expected >> 64).unwrap();
            prop_assert_eq!(quotient, Limbs::from_u64(high).mul_small(1 << 32).mul_small(1 << 32).add(&Limbs::from_u64(low)));
            let sum = limbs.add(&Limbs::from_u64(c));
            prop_assert_eq!(sum.cmp_value(&limbs), if c == 0 { Ordering::Equal } else { Ordering::Greater });
        }
    }
}
