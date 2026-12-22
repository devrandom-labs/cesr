//! A15.4 / #273: Argon2id runs once per key, never per signature.
//!
//! The allocator counts bytes requested on this test thread. One Argon2id
//! stretch at `Tier::Low` requests its 64 MiB memory matrix, so the count is
//! a deterministic witness of how many stretches an operation ran — no wall
//! clock involved.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    reason = "integration test binary — unwrap documents the failing invariant"
)]

use core::cell::Cell;
use std::alloc::{GlobalAlloc, Layout, System};

use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Siger;
use cesr::crypto::salt::{Salt, Tier};
use cesr::crypto::{MlDsaParameterSet, SignatureAlgorithm};
use keri::{
    Custodian, CustodyPhase, InceptionKeySpec, KeySuite, PathConvention, RotationKeySpec,
    SaltyCustodian, SaltyStretcher, Transferability,
};

thread_local! {
    static REQUESTED_BYTES: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

#[allow(unsafe_code, reason = "test-only allocator instrumentation")]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = REQUESTED_BYTES.try_with(|bytes| bytes.set(bytes.get() + layout.size()));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let _ = REQUESTED_BYTES.try_with(|bytes| bytes.set(bytes.get() + size));
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// libsodium `crypto_pwhash` interactive memlimit, keripy `Tiers.low`.
const LOW_TIER_ARGON2_BYTES: usize = 64 * 1024 * 1024;

const SALT: &[u8; 16] = b"0123456789abcdef";

const SPEC: InceptionKeySpec = InceptionKeySpec::new(3, 3, Transferability::Transferable);

const ROTATE: RotationKeySpec = RotationKeySpec::new(3, 3);

fn requested_by<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let before = REQUESTED_BYTES.with(Cell::get);
    let out = operation();
    (out, REQUESTED_BYTES.with(Cell::get) - before)
}

fn stretcher() -> SaltyStretcher {
    SaltyStretcher::new(
        Salt::from_raw(SALT).unwrap(),
        Tier::Low,
        PathConvention::Keripy,
    )
}

#[test]
fn one_stretch_requests_the_argon2_memory_matrix() {
    let (key, bytes) = requested_by(|| {
        stretcher()
            .stretch(0, 0, SignatureAlgorithm::Ed25519)
            .unwrap()
    });
    drop(key);
    assert!(
        (LOW_TIER_ARGON2_BYTES..2 * LOW_TIER_ARGON2_BYTES).contains(&bytes),
        "one Low-tier stretch requested {bytes} bytes"
    );
}

#[test]
fn signing_many_events_runs_no_argon2id() {
    let mut custodian = SaltyCustodian::new(stretcher());
    let (incepted, incept_bytes) = requested_by(|| custodian.incept(SPEC));
    incepted.unwrap();
    assert!(
        incept_bytes >= 6 * LOW_TIER_ARGON2_BYTES,
        "inception stretches 3 current + 3 next keys: {incept_bytes} bytes"
    );

    let events: Vec<Vec<u8>> = (0..24_u32)
        .map(|n| format!("{{\"v\":\"KERI10JSON\",\"s\":\"{n:x}\"}}").into_bytes())
        .collect();
    let (signed, sign_bytes) = requested_by(|| {
        events
            .iter()
            .map(|event| custodian.sign(event, None))
            .collect::<Result<Vec<_>, _>>()
    });
    let signatures = signed.unwrap();
    assert_eq!(signatures.len(), 24);
    assert!(signatures.iter().all(|sigs| sigs.len() == 3));
    assert!(
        sign_bytes < LOW_TIER_ARGON2_BYTES / 64,
        "72 signatures requested {sign_bytes} bytes; one stretch needs {LOW_TIER_ARGON2_BYTES}"
    );
}

#[test]
fn rotation_stretches_only_the_fresh_next_set() {
    let mut custodian = SaltyCustodian::new(stretcher());
    custodian.incept(SPEC).unwrap();
    let (rotated, rotate_bytes) = requested_by(|| custodian.rotate(ROTATE));
    rotated.unwrap();
    assert!(
        (3 * LOW_TIER_ARGON2_BYTES..4 * LOW_TIER_ARGON2_BYTES).contains(&rotate_bytes),
        "rotation promotes the stretched next set and stretches 3 keys: {rotate_bytes} bytes"
    );
}

#[test]
fn signatures_from_stretched_keys_equal_fresh_stretches() -> Result<(), Box<dyn std::error::Error>>
{
    let mut custodian = SaltyCustodian::new(stretcher());
    custodian.incept(SPEC).unwrap();
    custodian.rotate(ROTATE).unwrap();
    let CustodyPhase::Incepted { coordinates } = custodian.params().phase else {
        return Err("rotated custodian is not incepted".into());
    };
    let message = b"event bytes signed after one rotation";
    let held = custodian.sign(message, None).unwrap();
    let fresh = (0..3_u32)
        .map(|position| {
            let path = stretcher()
                .derivation_path(coordinates.ridx, coordinates.kidx + u64::from(position));
            Salt::from_raw(SALT)
                .unwrap()
                .key_pair(&path, Tier::Low)
                .unwrap()
                .sign_indexed(message, position, IndexMode::Both)
                .unwrap()
                .to_qb64()
        })
        .collect::<Vec<_>>();
    assert!(held.iter().all(|siger| siger.verfer().is_none()));
    let held_wire = held.iter().map(Siger::to_qb64).collect::<Vec<_>>();
    assert_eq!(held_wire, fresh);
    Ok(())
}

/// C15: resuming an incepted custodian stretches its current and committed
/// next sets exactly once each; resuming a fresh one stretches nothing.
#[test]
fn resume_stretches_each_held_key_exactly_once() {
    let mut custodian = SaltyCustodian::new(stretcher());
    custodian.incept(SPEC).unwrap();
    custodian.rotate(ROTATE).unwrap();
    let params = custodian.params();
    let (resume_result, resume_bytes) =
        requested_by(|| SaltyCustodian::resume(Salt::from_raw(SALT).unwrap(), params.clone()));
    let resumed = resume_result.unwrap();
    assert!(
        (6 * LOW_TIER_ARGON2_BYTES..7 * LOW_TIER_ARGON2_BYTES).contains(&resume_bytes),
        "resume stretches 3 current + 3 next keys: {resume_bytes} bytes"
    );
    assert_eq!(resumed.params(), params);

    let fresh = SaltyCustodian::new(stretcher()).params();
    let (resumed_fresh, fresh_bytes) =
        requested_by(|| SaltyCustodian::resume(Salt::from_raw(SALT).unwrap(), fresh));
    resumed_fresh.unwrap();
    assert!(
        fresh_bytes < LOW_TIER_ARGON2_BYTES / 64,
        "a fresh resume stretches nothing: {fresh_bytes} bytes"
    );
}

/// Post-quantum custody also stretches once per key: an ML-DSA-65
/// custodian's signatures request no Argon2id memory.
#[test]
fn post_quantum_signing_runs_no_argon2id() {
    let suite = KeySuite {
        algorithm: SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
        next_digest: DigestCode::Blake3_512,
    };
    let mut custodian = SaltyCustodian::new(stretcher());
    custodian
        .incept(InceptionKeySpec::new(1, 1, Transferability::Transferable).with_suite(suite))
        .unwrap();
    let (signed, sign_bytes) = requested_by(|| {
        (0..8_u8)
            .map(|n| custodian.sign(&[n; 64], None))
            .collect::<Result<Vec<_>, _>>()
    });
    assert_eq!(signed.unwrap().len(), 8);
    assert!(
        sign_bytes < LOW_TIER_ARGON2_BYTES / 64,
        "8 ML-DSA-65 signatures requested {sign_bytes} bytes"
    );
}
