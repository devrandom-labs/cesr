//! Allocation safeguard for weighted-threshold well-formedness.
//!
//! A clause's length is bounded only by the body limit of the event that
//! carries it, so rejecting an unsatisfiable clause of many tiny weights must
//! stay linear and allocation-free rather than fall into exact limb sums.
#![allow(
    clippy::unwrap_used,
    reason = "integration test binary — unwrap documents the failing invariant"
)]

use core::cell::Cell;
use std::alloc::{GlobalAlloc, Layout, System};

use keri_events::threshold::{SigningThreshold, SigningThresholdError, Weight, WeightedThreshold};

thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

#[allow(
    unsafe_code,
    reason = "test-only global allocator; crate's no-unsafe rule applies to src/, not tests/"
)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = COUNT.with(Cell::get);
    let result = f();
    (result, COUNT.with(Cell::get) - before)
}

/// Twenty thousand weights over distinct odd 64-bit denominators sum far
/// below one; their least common denominator outgrows `u128` after three.
#[test]
fn unsatisfiable_tiny_weight_clause_is_rejected_without_allocating() {
    let count = 20_000_usize;
    let tiny: Vec<Weight> = (0..u64::try_from(count).unwrap())
        .map(|offset| Weight::new(1, u64::MAX - 2 * offset).unwrap())
        .collect();
    let threshold = SigningThreshold::Weighted(
        WeightedThreshold::from_nested(vec![vec![Weight::ONE], tiny]).unwrap(),
    );
    let (verdict, allocated) = allocations(|| threshold.check_well_formed(count + 1));
    assert_eq!(
        verdict,
        Err(SigningThresholdError::UnsatisfiableClause { clause: 1 })
    );
    assert_eq!(allocated, 0);
}
