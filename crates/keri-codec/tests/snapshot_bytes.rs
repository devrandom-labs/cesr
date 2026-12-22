//! `KeyStateSnapshot::to_bytes` / `from_bytes`: the versioned, qb64-stream
//! byte form of an owned key state.
//!
//! Every snapshot a fold produces round-trips, keripy's KEL included, and
//! every adversarial encoding — each built by replacing exactly one
//! primitive of a valid one — is rejected as its exact typed variant.
#![cfg(feature = "std")]

mod common;

use std::error::Error;

use bytes::Bytes;
use cesr::core::matter::code::MatterCode;
use cesr::core::primitives::Number;
use cesr_stream::{CesrStreamScanner, FinalStep, FrameWorkLimits};
use common::{Event, Key, WitnessChange};
use keri::{KeyStateSnapshot, SnapshotDecodeError, SnapshotField};
use keri_codec::{CesrFrameLimits, JsonLimits, ParsedCesrFrame};
use keri_events::{
    KeriEvent, SigningThreshold, SigningThresholdError, ToadError, Weight, WeightedThreshold,
};
use proptest::prelude::*;

type Fallible<T> = Result<T, Box<dyn Error>>;

const KERIPY_KEL_SIGNED: &[u8] = include_bytes!("fixtures/keripy_kel_signed.cesr");

const WORK: FrameWorkLimits = FrameWorkLimits {
    max_body_bytes: 1 << 20,
    max_attachment_bytes: 1 << 20,
    max_attachment_groups: 64,
    max_signatures: 256,
    max_nesting_depth: 4,
};

/// The snapshot after folding `events` from genesis.
fn fold<'a, 'e: 'a>(
    events: impl IntoIterator<Item = &'a KeriEvent<'e>>,
) -> Fallible<KeyStateSnapshot> {
    let mut remaining = events.into_iter();
    let Some(KeriEvent::Inception(icp)) = remaining.next() else {
        return Err("a KEL starts with an inception".into());
    };
    Ok(remaining.fold(KeyStateSnapshot::genesis(icp), KeyStateSnapshot::advance))
}

fn round_trips(snapshot: &KeyStateSnapshot) -> Fallible<()> {
    let bytes = snapshot.to_bytes()?;
    assert_eq!(&KeyStateSnapshot::from_bytes(&bytes)?, snapshot);
    assert_eq!(KeyStateSnapshot::from_bytes(&bytes)?.to_bytes()?, bytes);
    Ok(())
}

/// The primitives of a qb64 stream, in order.
fn primitives(bytes: &[u8]) -> Fallible<Vec<Vec<u8>>> {
    let mut rest = bytes;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let size = MatterCode::frame_size(rest)?;
        let (head, tail) = rest.split_at_checked(size).ok_or("truncated")?;
        out.push(head.to_vec());
        rest = tail;
    }
    Ok(out)
}

fn number(value: u128) -> Fallible<Vec<u8>> {
    Ok(Number::new(value).to_matter()?.to_qb64b())
}

/// `bytes` with primitive `index` replaced by `with`.
fn replaced(bytes: &[u8], index: usize, with: &[u8]) -> Fallible<Vec<u8>> {
    let mut parts = primitives(bytes)?;
    *parts.get_mut(index).ok_or("no such primitive")? = with.to_vec();
    Ok(parts.concat())
}

/// A single-key genesis snapshot: format, prefix, sn, said, type, key
/// count (5), key (6), threshold tag and count (7, 8), next count (9), next
/// digest (10), next threshold (11, 12), witness count (13), toad (14),
/// config count (15), delegator presence (16), transferability (17), last
/// establishment sn (18) and SAID (19).
fn single_key() -> Fallible<(Event, Vec<u8>)> {
    let event = common::genesis(&Key::new()?, &Key::new()?)?;
    let bytes = fold([&event.parsed])?.to_bytes()?;
    Ok((event, bytes))
}

fn decode_error(bytes: &[u8]) -> Fallible<SnapshotDecodeError> {
    KeyStateSnapshot::from_bytes(bytes)
        .map_or_else(Ok, |snapshot| Err(format!("accepted {snapshot:?}").into()))
}

#[test]
fn keripy_kel_snapshots_round_trip_at_every_event() -> Fallible<()> {
    let mut scanner = CesrStreamScanner::new(WORK).into_eof();
    let limits = CesrFrameLimits::new(WORK, JsonLimits::new(4096, 64));
    let mut rest = KERIPY_KEL_SIGNED;
    let mut events = Vec::new();
    while let FinalStep::Complete { consumed, .. } = scanner.scan(rest) {
        let (frame, tail) = rest.split_at(consumed.get());
        events.push(ParsedCesrFrame::parse(
            Bytes::copy_from_slice(frame),
            limits,
        )?);
        rest = tail;
    }
    assert!(rest.is_empty());
    assert_eq!(events.len(), 3);
    for upto in 1..=events.len() {
        round_trips(&fold(events[..upto].iter().map(ParsedCesrFrame::event))?)?;
    }
    Ok(())
}

#[test]
fn delegated_witnessed_and_weighted_states_round_trip() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let (w0, w1) = (Key::witness()?, Key::witness()?);
    let weighted = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
        Weight::new(1, 2)?,
        Weight::new(1, 2)?,
    ]])?);
    let icp = common::inception_full(
        &[&k0, &k1],
        &[&k2],
        weighted,
        SigningThreshold::Simple(1),
        &[&w0, &w1],
        2,
        vec![keri_events::ConfigTrait::DoNotDelegate],
    )?;
    round_trips(&fold([&icp.parsed])?)?;
    let KeriEvent::Inception(inception) = &icp.parsed else {
        return Err("expected an inception".into());
    };
    let prior: Vec<_> = inception
        .witnesses()
        .iter()
        .map(|witness| witness.clone().into_static())
        .collect();
    let rot = common::rotation_witnessed(
        &icp,
        1,
        &k2,
        &Key::new()?,
        WitnessChange {
            removals: vec![prior[0].clone()],
            additions: vec![],
            prior,
            toad: 1,
        },
    )?;
    let ixn = common::interaction(&rot, 2)?;
    round_trips(&fold([&icp.parsed, &rot.parsed, &ixn.parsed])?)?;

    let (d0, d1) = (Key::new()?, Key::new()?);
    let dip = common::delegated_inception(&d0, &d1, icp.prefix.clone())?;
    let KeriEvent::DelegatedInception(_) = &dip.parsed else {
        return Err("expected a dip".into());
    };
    let seed = fold([&icp.parsed])?.advance(&dip.parsed);
    round_trips(&seed)?;
    let drt = common::delegated_rotation(&dip, 1, &d1)?;
    round_trips(&seed.advance(&drt.parsed))?;

    let (a0, a1) = (Key::new()?, Key::new()?);
    let plain = common::genesis(&a0, &a1)?;
    let abandoned = common::abandoning_rotation(&plain, 1, &a1)?;
    let snapshot = fold([&plain.parsed, &abandoned.parsed])?;
    assert_eq!(
        snapshot.view().transferability(),
        keri::Transferability::NonTransferable
    );
    round_trips(&snapshot)?;
    Ok(())
}

#[test]
fn the_format_and_framing_are_checked() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    assert!(matches!(
        decode_error(&[])?,
        SnapshotDecodeError::Primitive {
            field: SnapshotField::Format,
            ..
        }
    ));
    assert_eq!(
        decode_error(&replaced(&bytes, 0, &number(2)?)?)?,
        SnapshotDecodeError::UnsupportedFormat { found: 2 }
    );
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(&number(0)?);
    assert_eq!(
        decode_error(&trailing)?,
        SnapshotDecodeError::TrailingBytes { count: 4 }
    );
    let last = primitives(&bytes)?.pop().ok_or("empty")?;
    let cut = &bytes[..bytes.len() - 1];
    assert_eq!(
        decode_error(cut)?,
        SnapshotDecodeError::Truncated {
            field: SnapshotField::LastEstablishmentSaid,
            needed: last.len(),
            remaining: last.len() - 1,
        }
    );
    for len in 0..bytes.len() {
        assert!(
            KeyStateSnapshot::from_bytes(&bytes[..len]).is_err(),
            "accepted {len} of {} bytes",
            bytes.len()
        );
    }
    Ok(())
}

#[test]
fn tags_codes_and_counts_are_checked() -> Fallible<()> {
    let (event, bytes) = single_key()?;
    assert_eq!(
        decode_error(&replaced(&bytes, 4, &number(5)?)?)?,
        SnapshotDecodeError::Tag {
            field: SnapshotField::MessageType,
            found: 5
        }
    );
    assert_eq!(
        decode_error(&replaced(&bytes, 7, &number(2)?)?)?,
        SnapshotDecodeError::Tag {
            field: SnapshotField::Threshold,
            found: 2
        }
    );
    assert_eq!(
        decode_error(&replaced(&bytes, 16, &number(2)?)?)?,
        SnapshotDecodeError::Tag {
            field: SnapshotField::Delegator,
            found: 2
        }
    );
    assert_eq!(
        decode_error(&replaced(&bytes, 5, &number(1_000_000)?)?)?,
        SnapshotDecodeError::CountExceedsInput {
            field: SnapshotField::Keys,
            count: 1_000_000
        }
    );
    let key = primitives(&bytes)?[6].clone();
    assert!(matches!(
        decode_error(&replaced(&bytes, 3, &key)?)?,
        SnapshotDecodeError::Code {
            field: SnapshotField::LatestSaid,
            ..
        }
    ));
    let said = event.said.as_matter().to_qb64b();
    assert!(matches!(
        decode_error(&replaced(&bytes, 6, &said)?)?,
        SnapshotDecodeError::Code {
            field: SnapshotField::Keys,
            ..
        }
    ));
    assert!(matches!(
        decode_error(&replaced(&bytes, 2, &said)?)?,
        SnapshotDecodeError::Code {
            field: SnapshotField::Sn,
            ..
        }
    ));
    Ok(())
}

#[test]
fn accepted_state_invariants_are_checked() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    assert_eq!(
        decode_error(&replaced(&bytes, 8, &number(2)?)?)?,
        SnapshotDecodeError::Threshold {
            field: SnapshotField::Threshold,
            source: SigningThresholdError::ExceedsKeyCount {
                required: 2,
                key_count: 1
            }
        }
    );
    assert_eq!(
        decode_error(&replaced(&bytes, 17, &number(1)?)?)?,
        SnapshotDecodeError::TransferabilityMismatch
    );
    assert_eq!(
        decode_error(&replaced(&bytes, 14, &number(1)?)?)?,
        SnapshotDecodeError::WitnessThreshold(ToadError::OutOfRange {
            toad: 1,
            witnesses: 0
        })
    );
    assert_eq!(
        decode_error(&replaced(&bytes, 18, &number(1)?)?)?,
        SnapshotDecodeError::EstablishmentAfterLatest {
            last_establishment: 1,
            sn: 0
        }
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn folded_snapshots_round_trip(
        key_count in 1usize..=4,
        witness_count in 0usize..=3,
        interactions in 0u128..=3,
    ) {
        let keys: Vec<Key> = (0..key_count).map(|_| Key::new().unwrap()).collect();
        let witnesses: Vec<Key> = (0..witness_count).map(|_| Key::witness().unwrap()).collect();
        let next = Key::new().unwrap();
        let toad = u32::try_from(witness_count).unwrap();
        let icp = common::inception_full(
            &keys.iter().collect::<Vec<_>>(),
            &[&next],
            SigningThreshold::Simple(u64::try_from(key_count).unwrap()),
            SigningThreshold::Simple(1),
            &witnesses.iter().collect::<Vec<_>>(),
            toad,
            vec![],
        ).unwrap();
        let mut events = vec![icp];
        for sn in 1..=interactions {
            let ixn = common::interaction(events.last().unwrap(), sn).unwrap();
            events.push(ixn);
        }
        let snapshot = fold(events.iter().map(|e| &e.parsed)).unwrap();
        let bytes = snapshot.to_bytes().unwrap();
        prop_assert_eq!(KeyStateSnapshot::from_bytes(&bytes).unwrap(), snapshot);
    }

    #[test]
    fn arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..=256)) {
        let _ = KeyStateSnapshot::from_bytes(&raw);
    }

    #[test]
    fn mutated_snapshots_never_panic_and_accepted_ones_reencode(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..=3),
    ) {
        let (_, mut bytes) = single_key().unwrap();
        for (at, byte) in edits {
            let i = at.index(bytes.len());
            bytes[i] = byte;
        }
        if let Ok(snapshot) = KeyStateSnapshot::from_bytes(&bytes) {
            prop_assert_eq!(KeyStateSnapshot::from_bytes(&snapshot.to_bytes().unwrap()).unwrap(), snapshot);
        }
    }
}
