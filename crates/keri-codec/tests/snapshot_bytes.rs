//! `KeyStateSnapshot::to_bytes` / `from_bytes`: the versioned, qb64-stream
//! byte form of an owned key state.
//!
//! Every snapshot a fold produces round-trips — keripy's KEL, post-quantum
//! key material and multi-clause weighted thresholds included — and every
//! adversarial encoding, each built by replacing primitives of a valid one,
//! is rejected as its exact typed variant.
#![cfg(feature = "std")]

mod common;

use std::error::Error;
use std::ops::RangeInclusive;

use bytes::Bytes;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode, MatterCode, NumberCode, VerKeyCode};
use cesr::core::primitives::{Number, NumberError};
use cesr::crypto::{
    MlDsaParameterSet, SignatureAlgorithm, SigningKeyMaterial, SlhDsaParameterSet, digest,
};
use cesr_stream::{CesrStreamScanner, FinalStep, FrameWorkLimits};
use common::{Event, Key, WitnessChange};
use keri::{
    DelegationKind, KeyState, KeyStateSnapshot, Signed, SnapshotConsistencyError,
    SnapshotDecodeError, SnapshotField, Transferability,
};
use keri_codec::{
    CesrFrameLimits, Deserialize, InceptionBuilder, JsonLimits, ParsedCesrFrame, RotationBuilder,
    Serialize,
};
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, Identifier, InceptionEvent, InceptionFields,
    InteractionEvent, KeriEvent, MemberSetError, MessageType, RotationEvent, RotationFields, Said,
    SigningThreshold, SigningThresholdError, ThresholdBitmaskError, ThresholdForm, Toad, ToadError,
    VerifyingKey, Weight, WeightError, WeightedThreshold,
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
    spliced(bytes, index..=index, vec![with.to_vec()])
}

/// `bytes` with the primitives in `range` replaced by `with`.
fn spliced(bytes: &[u8], range: RangeInclusive<usize>, with: Vec<Vec<u8>>) -> Fallible<Vec<u8>> {
    let mut parts = primitives(bytes)?;
    if *range.end() >= parts.len() {
        return Err("no such primitive".into());
    }
    parts.splice(range, with);
    Ok(parts.concat())
}

/// `edits` applied back to front, so each range still names the primitive
/// it did in `bytes`.
fn edited<const N: usize>(
    bytes: &[u8],
    mut edits: [(RangeInclusive<usize>, Vec<Vec<u8>>); N],
) -> Fallible<Vec<u8>> {
    edits.sort_by_key(|(range, _)| core::cmp::Reverse(*range.start()));
    edits
        .into_iter()
        .try_fold(bytes.to_vec(), |out, (range, with)| {
            spliced(&out, range, with)
        })
}

/// A primitive of `code` over `raw`, as qb64.
fn primitive<C: CesrCode>(code: C, raw: Vec<u8>) -> Fallible<Vec<u8>> {
    Ok(MatterBuilder::new()
        .with_code(code)
        .with_raw(raw)?
        .build()?
        .to_qb64b())
}

/// `count` distinct primitives of `code`, each over a 32-byte raw.
fn distinct(code: impl CesrCode, count: u16) -> Fallible<Vec<Vec<u8>>> {
    (0..count)
        .map(|n| {
            let mut raw = vec![0u8; 32];
            raw[..2].copy_from_slice(&n.to_be_bytes());
            primitive(code, raw)
        })
        .collect()
}

fn weighted(clauses: &[&[(u64, u64)]]) -> Fallible<SigningThreshold> {
    let nested = clauses
        .iter()
        .map(|clause| {
            clause
                .iter()
                .map(|&(numerator, denominator)| Weight::new(numerator, denominator))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SigningThreshold::Weighted(WeightedThreshold::from_nested(
        nested,
    )?))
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

/// The field each primitive of [`single_key`] belongs to.
const SINGLE_KEY_FIELDS: [SnapshotField; 20] = [
    SnapshotField::Format,
    SnapshotField::Prefix,
    SnapshotField::Sn,
    SnapshotField::LatestSaid,
    SnapshotField::MessageType,
    SnapshotField::Keys,
    SnapshotField::Keys,
    SnapshotField::Threshold,
    SnapshotField::Threshold,
    SnapshotField::NextKeys,
    SnapshotField::NextKeys,
    SnapshotField::NextThreshold,
    SnapshotField::NextThreshold,
    SnapshotField::Witnesses,
    SnapshotField::WitnessThreshold,
    SnapshotField::Config,
    SnapshotField::Delegator,
    SnapshotField::Transferability,
    SnapshotField::LastEstablishmentSn,
    SnapshotField::LastEstablishmentSaid,
];

/// A two-key genesis snapshot whose thresholds are both the one-clause
/// weighted `[1/2, 1/2]`: format (0), prefix, sn, said, type, key count (5),
/// keys (6, 7), threshold tag (8), clause count (9), weight count (10), the
/// two weights as numerator and denominator (11..=14), next count (15),
/// next digests (16, 17), next threshold likewise (18..=24), witness count
/// (25), toad (26), config count (27), delegator presence (28),
/// transferability (29), last establishment sn (30) and SAID (31).
fn weighted_pair() -> Fallible<Vec<u8>> {
    let (k0, k1, n0, n1) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let halves = weighted(&[&[(1, 2), (1, 2)]])?;
    let event = common::inception_full(
        &[&k0, &k1],
        &[&n0, &n1],
        halves.clone(),
        halves,
        &[],
        0,
        vec![],
    )?;
    let bytes = fold([&event.parsed])?.to_bytes()?;
    assert_eq!(primitives(&bytes)?.len(), 32);
    Ok(bytes)
}

fn decode_error(bytes: &[u8]) -> Fallible<SnapshotDecodeError> {
    KeyStateSnapshot::from_bytes(bytes)
        .map_or_else(Ok, |snapshot| Err(format!("accepted {snapshot:?}").into()))
}

// ── Post-quantum key material ───────────────────────────────────────────────

const ML_DSA_65: SignatureAlgorithm = SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65);
const ML_DSA_87: SignatureAlgorithm = SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa87);
const SLH_DSA_128S: SignatureAlgorithm = SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake128s);
const SLH_DSA_256S: SignatureAlgorithm = SignatureAlgorithm::SlhDsa(SlhDsaParameterSet::Shake256s);

const fn json() -> JsonLimits {
    JsonLimits::new(4096, 64)
}

/// A signer of `algorithm` derived from a seed of `fill` bytes.
struct Signer {
    key: SigningKeyMaterial,
    verfer: VerifyingKey<'static>,
}

impl Signer {
    fn new(algorithm: SignatureAlgorithm, fill: u8) -> Fallible<Self> {
        let key = SigningKeyMaterial::from_seed(algorithm, &vec![fill; algorithm.seed_len()])?;
        let verfer = VerifyingKey::from_matter(key.verfer(algorithm.verkey_code())?);
        Ok(Self { key, verfer })
    }

    /// The same key as a non-transferable witness or identifier prefix.
    fn nontransferable(&self) -> Fallible<BasicPrefix<'static>> {
        let code = self.key.algorithm().nontransferable_verkey_code();
        Ok(BasicPrefix::from_matter(self.key.verfer(code)?))
    }

    /// The Blake3-512 (`0D`) commitment to this signer's key.
    fn commitment(&self) -> Fallible<Digest<'static>> {
        Ok(Digest::from_matter(digest(
            DigestCode::Blake3_512,
            &self.verfer.to_qb64b(),
        )?))
    }
}

/// An inception whose prefix is the non-transferable `prefix` itself.
fn basic_inception(prefix: &BasicPrefix<'static>) -> Fallible<KeriEvent<'static>> {
    let placeholder = Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![0u8; 32])?
            .build()?,
    );
    let serialized = InceptionEvent::new_unchecked(InceptionFields {
        prefix: Identifier::Basic(prefix.clone()),
        sn: Number::new(0),
        said: placeholder,
        keys: vec![VerifyingKey::from_matter(prefix.as_matter().clone())],
        threshold: SigningThreshold::Simple(1),
        next_keys: vec![],
        next_threshold: SigningThreshold::Simple(0),
        witnesses: vec![],
        witness_threshold: Toad::exact(0, 0)?,
        config: vec![],
        anchors: vec![],
        threshold_form: ThresholdForm::HexString,
    })
    .serialize()?;
    Ok(KeriEvent::deserialize(serialized.as_bytes(), json())?)
}

/// Kilobyte ML-DSA keys, 32-byte SLH-DSA keys, Blake3-512 commitments,
/// post-quantum witnesses and multi-clause weighted thresholds on both the
/// current and the next key list all survive the byte form.
#[test]
fn post_quantum_keys_and_multi_clause_thresholds_round_trip() -> Fallible<()> {
    let keys = [
        Signer::new(ML_DSA_65, 1)?,
        Signer::new(ML_DSA_87, 2)?,
        Signer::new(SLH_DSA_128S, 3)?,
    ];
    let next = [
        Signer::new(ML_DSA_87, 4)?,
        Signer::new(SLH_DSA_256S, 5)?,
        Signer::new(ML_DSA_65, 6)?,
    ];
    let witnesses = vec![
        Signer::new(ML_DSA_65, 7)?.nontransferable()?,
        Signer::new(SLH_DSA_128S, 8)?.nontransferable()?,
        common::nontransferable_prefix_of(&Key::new()?)?,
    ];
    let threshold = weighted(&[&[(1, 2), (1, 2)], &[(1, 1)]])?;
    let next_threshold = weighted(&[&[(1, 3), (2, 3)], &[(1, 1)]])?;
    let config = vec![
        ConfigTrait::EstOnly,
        ConfigTrait::DoNotDelegate,
        ConfigTrait::NoBackers,
        ConfigTrait::RegistrarBackers,
        ConfigTrait::NoRegistrarBackers,
        ConfigTrait::DelegateIsDelegator,
    ];
    let serialized = InceptionBuilder::new()
        .keys(keys.iter().map(|signer| signer.verfer.clone()).collect())
        .threshold(threshold.clone())
        .next_keys(
            next.iter()
                .map(Signer::commitment)
                .collect::<Fallible<_>>()?,
        )
        .next_threshold(next_threshold.clone())
        .witnesses(witnesses.clone())
        .witness_threshold(2)
        .config(config.clone())
        .build()?;
    let event = KeriEvent::deserialize(serialized.as_bytes(), json())?;

    let snapshot = fold([&event])?;
    round_trips(&snapshot)?;
    let decoded = KeyStateSnapshot::from_bytes(&snapshot.to_bytes()?)?;
    let view = decoded.view();
    let key_shapes: Vec<(VerKeyCode, usize)> = view
        .keys()
        .iter()
        .map(|key| (*key.code(), key.raw().len()))
        .collect();
    assert_eq!(
        key_shapes,
        [
            (VerKeyCode::MlDsa65, 1952),
            (VerKeyCode::MlDsa87, 2592),
            (VerKeyCode::SlhDsaShake128s, 32),
        ]
    );
    let digest_shapes: Vec<(DigestCode, usize)> = view
        .next_keys()
        .iter()
        .map(|digest| (*digest.code(), digest.raw().len()))
        .collect();
    assert_eq!(digest_shapes, [(DigestCode::Blake3_512, 64); 3]);
    let witness_codes: Vec<VerKeyCode> = view.witnesses().iter().map(|w| *w.code()).collect();
    assert_eq!(
        witness_codes,
        [
            VerKeyCode::MlDsa65N,
            VerKeyCode::SlhDsaShake128sN,
            VerKeyCode::Ed25519N,
        ]
    );
    assert_eq!(view.threshold(), &threshold);
    assert_eq!(view.next_threshold(), &next_threshold);
    assert_eq!(view.config(), config.as_slice());
    Ok(())
}

/// A state the validating fold reached over real ML-DSA signatures and an
/// ML-DSA witness receipt — inception, then a rotation onto ML-DSA-87 keys
/// under weighted thresholds — reloads to what the trusted fold computes.
#[test]
fn a_validated_ml_dsa_kel_snapshot_round_trips() -> Fallible<()> {
    let (c0, c1) = (Signer::new(ML_DSA_65, 11)?, Signer::new(ML_DSA_87, 12)?);
    let (r0, r1) = (Signer::new(ML_DSA_87, 13)?, Signer::new(ML_DSA_87, 14)?);
    let (n0, n1) = (Signer::new(ML_DSA_65, 15)?, Signer::new(ML_DSA_65, 16)?);
    let witness = Signer::new(ML_DSA_65, 17)?;
    let halves = weighted(&[&[(1, 2), (1, 2)]])?;

    let icp = InceptionBuilder::new()
        .keys(vec![c0.verfer.clone(), c1.verfer.clone()])
        .threshold(halves.clone())
        .next_keys(vec![r0.commitment()?, r1.commitment()?])
        .next_threshold(halves.clone())
        .witnesses(vec![witness.nontransferable()?])
        .witness_threshold(1)
        .build()?;
    let prefix = icp.identifier().ok_or("self-addressing prefix")?;
    let rot = RotationBuilder::new()
        .prefix(prefix)
        .prior_event_said(icp.said().clone())
        .keys(vec![r0.verfer.clone(), r1.verfer.clone()])
        .prior_witnesses(vec![witness.nontransferable()?])
        .sn(1)
        .threshold(weighted(&[&[(1, 1)], &[(1, 1)]])?)
        .next_keys(vec![n0.commitment()?, n1.commitment()?])
        .next_threshold(halves)
        .witness_threshold(1)
        .build()?;
    let events = [
        KeriEvent::deserialize(icp.as_bytes(), json())?,
        KeriEvent::deserialize(rot.as_bytes(), json())?,
    ];
    let signed = |body: &[u8], signers: [&Signer; 2]| -> Fallible<Vec<_>> {
        signers
            .into_iter()
            .zip(0u32..)
            .map(|(signer, index)| Ok(signer.key.sign_indexed(body, index, IndexMode::Both)?))
            .collect()
    };
    let receipt = |body: &[u8]| -> Fallible<Vec<_>> {
        Ok(vec![witness.key.sign_indexed(
            body,
            0,
            IndexMode::CurrentOnly,
        )?])
    };

    let state = KeyState::incept(&Signed::from_host_asserted_parts(
        &events[0],
        icp.as_bytes(),
        signed(icp.as_bytes(), [&c0, &c1])?,
        receipt(icp.as_bytes())?,
    ))?
    .ingest(&Signed::from_host_asserted_parts(
        &events[1],
        rot.as_bytes(),
        signed(rot.as_bytes(), [&r0, &r1])?,
        receipt(rot.as_bytes())?,
    ))?;

    let snapshot = KeyStateSnapshot::from(&state);
    assert_eq!(snapshot, fold(&events)?);
    round_trips(&snapshot)?;
    Ok(())
}

/// A non-transferable post-quantum identifier — the prefix is the key —
/// round-trips as the non-transferable state it is.
#[test]
fn non_transferable_post_quantum_prefixes_round_trip() -> Fallible<()> {
    for (algorithm, code) in [
        (ML_DSA_65, VerKeyCode::MlDsa65N),
        (ML_DSA_87, VerKeyCode::MlDsa87N),
        (SLH_DSA_128S, VerKeyCode::SlhDsaShake128sN),
    ] {
        let prefix = Signer::new(algorithm, 21)?.nontransferable()?;
        assert_eq!(*prefix.code(), code);
        let snapshot = fold([&basic_inception(&prefix)?])?;
        round_trips(&snapshot)?;
        let decoded = KeyStateSnapshot::from_bytes(&snapshot.to_bytes()?)?;
        assert_eq!(decoded.view().prefix(), &Identifier::Basic(prefix));
        assert_eq!(
            decoded.view().transferability(),
            Transferability::NonTransferable
        );
    }
    Ok(())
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
    Ok(())
}

/// Every proper prefix of a snapshot is rejected as the error of the
/// primitive the cut lands in: nothing left of it is `Primitive`, part of
/// it is `Truncated` with the exact sizes, and a list element that no
/// longer has a quadlet of input fails its count first.
#[test]
fn every_truncation_is_the_typed_error_of_the_primitive_it_cuts() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let parts = primitives(&bytes)?;
    assert_eq!(parts.len(), SINGLE_KEY_FIELDS.len());
    let nothing_left = decode_error(&[])?;
    let SnapshotDecodeError::Primitive { source, .. } = &nothing_left else {
        return Err(format!("empty input is {nothing_left:?}").into());
    };

    let mut start = 0usize;
    for (index, (part, field)) in parts.iter().zip(SINGLE_KEY_FIELDS).enumerate() {
        let counted = matches!(index, 6 | 10);
        for remaining in 0..part.len() {
            let error = decode_error(&bytes[..start + remaining])?;
            let cut = format!("primitive {index}, {remaining} bytes left");
            if counted && remaining < 4 {
                assert_eq!(
                    error,
                    SnapshotDecodeError::CountExceedsInput { field, count: 1 },
                    "{cut}"
                );
            } else if remaining == 0 {
                let SnapshotDecodeError::Primitive {
                    field: found,
                    source: cause,
                } = &error
                else {
                    return Err(format!("{cut}: {error:?}").into());
                };
                assert_eq!((*found, cause), (field, source), "{cut}");
            } else {
                assert_eq!(
                    error,
                    SnapshotDecodeError::Truncated {
                        field,
                        needed: part.len(),
                        remaining,
                    },
                    "{cut}"
                );
            }
        }
        start += part.len();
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

// ── Numbers ─────────────────────────────────────────────────────────────────

/// A number must be in the smallest code that holds it, so a snapshot has
/// one byte form; a 17-byte number above `u128::MAX` does not lift at all.
#[test]
fn numbers_are_canonical_and_bounded() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let coded = |code: NumberCode, value: u128| -> Fallible<Vec<u8>> {
        Ok(Number::with_code(code, value).to_matter()?.to_qb64b())
    };
    for (index, field, code, value) in [
        (0, SnapshotField::Format, NumberCode::Big, 1),
        (2, SnapshotField::Sn, NumberCode::Long, 0),
        (5, SnapshotField::Keys, NumberCode::Tall, 1),
        (8, SnapshotField::Threshold, NumberCode::Vast, 1),
        (18, SnapshotField::LastEstablishmentSn, NumberCode::Great, 0),
        (2, SnapshotField::Sn, NumberCode::Large, 1 << 64),
        (2, SnapshotField::Sn, NumberCode::Great, 1 << 64),
        (2, SnapshotField::Sn, NumberCode::Long, 0xFFFF),
        (2, SnapshotField::Sn, NumberCode::Tall, 0xFFFF_FFFF),
        (2, SnapshotField::Sn, NumberCode::Big, 0xFF_FFFF_FFFF),
        (2, SnapshotField::Sn, NumberCode::Vast, u128::from(u64::MAX)),
    ] {
        assert_eq!(
            decode_error(&replaced(&bytes, index, &coded(code, value)?)?)?,
            SnapshotDecodeError::NonMinimalNumber { field, value },
            "{code:?} {value}"
        );
    }

    // The smallest code at each boundary passes the number check and
    // reaches the state checks: an inception cannot sit at these sns.
    for sn in [0x1_0000, 0x1_0000_0000, 0x100_0000_0000, 1 << 64, u128::MAX] {
        assert_eq!(
            decode_error(&replaced(&bytes, 2, &number(sn)?)?)?,
            SnapshotDecodeError::Inconsistent(SnapshotConsistencyError::MessageTypeAtSn {
                message_type: MessageType::Icp,
                sn,
            }),
            "{sn}"
        );
    }

    let above_u128 = primitive(NumberCode::Vast, vec![0xFF; 17])?;
    assert_eq!(
        decode_error(&replaced(&bytes, 2, &above_u128)?)?,
        SnapshotDecodeError::Number {
            field: SnapshotField::Sn,
            source: NumberError::ExceedsU128,
        }
    );
    Ok(())
}

/// `event` with its sequence number carried in `code`: the same value, a
/// different `Number`. The wire never yields one; the event constructors do.
fn recoded(event: &KeriEvent<'static>, code: NumberCode) -> Fallible<KeriEvent<'static>> {
    let sn = Number::with_code(code, event.sn().value());
    Ok(match event {
        KeriEvent::Interaction(ixn) => KeriEvent::Interaction(InteractionEvent::new(
            ixn.prefix().clone(),
            sn,
            ixn.said().clone(),
            ixn.prior_event_said().clone(),
            ixn.anchors().to_vec(),
        )),
        KeriEvent::Rotation(rot) => KeriEvent::Rotation(RotationEvent::new(RotationFields {
            prefix: rot.prefix().clone(),
            sn,
            said: rot.said().clone(),
            prior_event_said: rot.prior_event_said().clone(),
            keys: rot.keys().to_vec(),
            threshold: rot.threshold().clone(),
            next_keys: rot.next_keys().to_vec(),
            next_threshold: rot.next_threshold().clone(),
            witness_additions: rot.witness_additions().to_vec(),
            witness_removals: rot.witness_removals().to_vec(),
            witness_threshold: rot.witness_threshold(),
            anchors: rot.anchors().to_vec(),
            threshold_form: rot.threshold_form(),
        })?),
        _ => return Err("only interactions and rotations are re-coded".into()),
    })
}

/// `event` signed by `key` over `body`'s bytes: the association a host
/// asserts when it rehydrates an event it has accepted.
fn asserted<'e>(event: &'e KeriEvent<'e>, body: &'e Event, key: &Key) -> Fallible<Signed<'e>> {
    let sigs = vec![key.sign(&body.bytes, 0)?];
    Ok(Signed::from_host_asserted_parts(
        event,
        &body.bytes,
        sigs,
        vec![],
    ))
}

/// A sequence number is one value however an event codes it. Both folds
/// hold the minimal code, so a KEL whose events carry wider codes folds to
/// the state of the same KEL off the wire, and its snapshot re-reads.
#[test]
fn a_folded_sequence_number_is_held_in_its_minimal_code() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = common::genesis(&k0, &k1)?;
    let ixn = common::interaction(&icp, 1)?;
    let rot = common::plain_rotation(&ixn, 2, &k1, &k2)?;
    let head = common::interaction(&rot, 3)?;
    let wire = fold([&icp.parsed, &ixn.parsed, &rot.parsed, &head.parsed])?;

    let wide_ixn = recoded(&ixn.parsed, NumberCode::Long)?;
    let wide_rot = recoded(&rot.parsed, NumberCode::Big)?;
    let wide_head = recoded(&head.parsed, NumberCode::Great)?;
    assert_eq!(wide_rot.sn().value(), 2);
    assert_ne!(wide_rot.sn(), Number::new(2));

    let trusted = fold([&icp.parsed, &wide_ixn, &wide_rot, &wide_head])?;
    assert_eq!(trusted.view().sn(), Number::new(3));
    assert_eq!(trusted.view().last_establishment().sn, Number::new(2));
    assert_eq!(trusted, wire);
    round_trips(&trusted)?;

    let state = KeyState::incept(&asserted(&icp.parsed, &icp, &k0)?)?
        .ingest(&asserted(&wide_ixn, &ixn, &k0)?)?
        .ingest(&asserted(&wide_rot, &rot, &k1)?)?
        .ingest(&asserted(&wide_head, &head, &k1)?)?;
    let validated = KeyStateSnapshot::from(&state);
    assert_eq!(validated, wire);
    round_trips(&validated)
}

#[test]
fn integers_are_bounded_by_their_field_type() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let above_u32 = u128::from(u32::MAX) + 1;
    let above_u64 = u128::from(u64::MAX) + 1;
    let above_usize = u128::try_from(usize::MAX)? + 1;
    let u32_overflow = u32::try_from(above_u32).err().ok_or("fits u32")?;
    let u64_overflow = u64::try_from(above_u64).err().ok_or("fits u64")?;
    let usize_overflow = usize::try_from(above_usize).err().ok_or("fits usize")?;

    assert_eq!(
        decode_error(&replaced(&bytes, 14, &number(above_u32)?)?)?,
        SnapshotDecodeError::OutOfRange {
            field: SnapshotField::WitnessThreshold,
            value: above_u32,
            source: u32_overflow,
        }
    );
    assert_eq!(
        decode_error(&replaced(&bytes, 8, &number(above_u64)?)?)?,
        SnapshotDecodeError::OutOfRange {
            field: SnapshotField::Threshold,
            value: above_u64,
            source: u64_overflow,
        }
    );
    for (index, field) in [
        (5, SnapshotField::Keys),
        (9, SnapshotField::NextKeys),
        (13, SnapshotField::Witnesses),
        (15, SnapshotField::Config),
    ] {
        assert_eq!(
            decode_error(&replaced(&bytes, index, &number(above_usize)?)?)?,
            SnapshotDecodeError::OutOfRange {
                field,
                value: above_usize,
                source: usize_overflow,
            },
            "{field:?}"
        );
    }

    let pair = weighted_pair()?;
    for (index, field) in [
        (11, SnapshotField::Threshold),
        (12, SnapshotField::Threshold),
        (21, SnapshotField::NextThreshold),
        (22, SnapshotField::NextThreshold),
    ] {
        assert_eq!(
            decode_error(&replaced(&pair, index, &number(above_u64)?)?)?,
            SnapshotDecodeError::OutOfRange {
                field,
                value: above_u64,
                source: u64_overflow,
            },
            "weight primitive {index}"
        );
    }
    Ok(())
}

// ── Weighted thresholds ─────────────────────────────────────────────────────

#[test]
fn weights_are_fractions_in_zero_to_one() -> Fallible<()> {
    let pair = weighted_pair()?;
    for (numerator, denominator, field) in [
        (11, 12, SnapshotField::Threshold),
        (13, 14, SnapshotField::Threshold),
        (21, 22, SnapshotField::NextThreshold),
        (23, 24, SnapshotField::NextThreshold),
    ] {
        assert_eq!(
            decode_error(&replaced(&pair, denominator, &number(0)?)?)?,
            SnapshotDecodeError::Weight {
                field,
                source: WeightError::ZeroDenominator { numerator: 1 },
            },
            "primitive {denominator}"
        );
        assert_eq!(
            decode_error(&replaced(&pair, numerator, &number(3)?)?)?,
            SnapshotDecodeError::Weight {
                field,
                source: WeightError::ExceedsOne {
                    numerator: 3,
                    denominator: 2,
                },
            },
            "primitive {numerator}"
        );
    }
    Ok(())
}

/// Each malformed weighted threshold, on the current and on the next key
/// list: no clauses, an empty clause, a clause that sums below one, and
/// more weights than keys.
#[test]
fn weighted_thresholds_are_well_formed_for_their_key_lists() -> Fallible<()> {
    let pair = weighted_pair()?;
    let weights = |pairs: &[(u128, u128)]| -> Fallible<Vec<Vec<u8>>> {
        pairs
            .iter()
            .flat_map(|&(numerator, denominator)| [number(numerator), number(denominator)])
            .collect()
    };
    for (clauses_at, field) in [
        (9, SnapshotField::Threshold),
        (19, SnapshotField::NextThreshold),
    ] {
        let body = clauses_at..=clauses_at + 5;
        let rejected = |with: Vec<Vec<u8>>| -> Fallible<SnapshotDecodeError> {
            decode_error(&spliced(&pair, body.clone(), with)?)
        };
        let threshold = |source| SnapshotDecodeError::Threshold { field, source };

        assert_eq!(
            rejected(vec![number(0)?])?,
            threshold(SigningThresholdError::EmptyClauseList),
            "{field:?}"
        );
        assert_eq!(
            rejected(vec![number(1)?, number(0)?])?,
            threshold(SigningThresholdError::EmptyClause),
            "{field:?}"
        );
        let below_one = [vec![number(1)?, number(2)?], weights(&[(1, 3), (1, 3)])?].concat();
        assert_eq!(
            rejected(below_one)?,
            threshold(SigningThresholdError::UnsatisfiableClause { clause: 0 }),
            "{field:?}"
        );
        let second_below_one = [
            vec![number(2)?, number(1)?],
            weights(&[(1, 1)])?,
            vec![number(1)?],
            weights(&[(2, 3)])?,
        ]
        .concat();
        assert_eq!(
            rejected(second_below_one)?,
            threshold(SigningThresholdError::UnsatisfiableClause { clause: 1 }),
            "{field:?}"
        );
        let three_weights = [
            vec![number(1)?, number(3)?],
            weights(&[(1, 2), (1, 2), (1, 2)])?,
        ]
        .concat();
        assert_eq!(
            rejected(three_weights)?,
            threshold(SigningThresholdError::ExceedsKeyCount {
                required: 3,
                key_count: 2,
            }),
            "{field:?}"
        );
    }
    Ok(())
}

/// A simple next threshold of zero, and one above the digest count.
#[test]
fn a_simple_next_threshold_is_bounded_by_its_digest_count() -> Fallible<()> {
    let pair = weighted_pair()?;
    for (required, source) in [
        (0, SigningThresholdError::BelowMinimum),
        (
            3,
            SigningThresholdError::ExceedsKeyCount {
                required: 3,
                key_count: 2,
            },
        ),
    ] {
        assert_eq!(
            decode_error(&spliced(
                &pair,
                18..=24,
                vec![number(0)?, number(required)?]
            )?)?,
            SnapshotDecodeError::Threshold {
                field: SnapshotField::NextThreshold,
                source,
            }
        );
    }
    Ok(())
}

// ── The invariants of an accepted key state ─────────────────────────────────

/// A list longer than a signer set addresses is refused before its
/// threshold is examined: 128 members pass, 129 do not, and a threshold
/// that is itself malformed for 129 keys still reports the capacity.
#[test]
fn key_digest_and_witness_lists_are_bounded_by_the_signer_capacity() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let listed = |count: u16, code: MatterCode| -> Fallible<Vec<Vec<u8>>> {
        Ok([vec![number(u128::from(count))?], distinct(code, count)?].concat())
    };
    let capacity = |field, count| SnapshotDecodeError::Capacity {
        field,
        source: ThresholdBitmaskError::CapacityExceeded { count },
    };

    let at_capacity = edited(
        &bytes,
        [
            (5..=6, listed(128, MatterCode::Ed25519)?),
            (9..=10, listed(128, MatterCode::Blake3_256)?),
            (
                13..=14,
                [listed(128, MatterCode::Ed25519N)?, vec![number(128)?]].concat(),
            ),
        ],
    )?;
    let accepted = KeyStateSnapshot::from_bytes(&at_capacity)?;
    assert_eq!(accepted.view().keys().len(), 128);
    assert_eq!(accepted.view().next_keys().len(), 128);
    assert_eq!(accepted.view().witnesses().len(), 128);

    assert_eq!(
        decode_error(&spliced(&bytes, 5..=6, listed(129, MatterCode::Ed25519)?)?)?,
        capacity(SnapshotField::Keys, 129)
    );
    assert_eq!(
        decode_error(&spliced(
            &bytes,
            9..=10,
            listed(129, MatterCode::Blake3_256)?
        )?)?,
        capacity(SnapshotField::NextKeys, 129)
    );
    assert_eq!(
        decode_error(&spliced(
            &bytes,
            13..=14,
            [listed(129, MatterCode::Ed25519N)?, vec![number(1)?]].concat()
        )?)?,
        capacity(SnapshotField::Witnesses, 129)
    );

    let malformed_threshold = edited(
        &bytes,
        [
            (5..=6, listed(129, MatterCode::Ed25519)?),
            (8..=8, vec![number(200)?]),
        ],
    )?;
    assert_eq!(
        decode_error(&malformed_threshold)?,
        capacity(SnapshotField::Keys, 129)
    );
    Ok(())
}

/// A clause of 129 weights that brackets one on the fixed-point grid is the
/// input whose exact sum is quadratic; it is refused at the key count and
/// the sum is never taken.
#[test]
fn an_oversized_weighted_clause_is_refused_before_its_sum_is_taken() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let weights: Vec<Vec<u8>> = (0u128..129)
        .flat_map(|n| [number(1), number(129 + n)])
        .collect::<Fallible<_>>()?;
    let oversized = edited(
        &bytes,
        [
            (
                5..=6,
                [vec![number(129)?], distinct(MatterCode::Ed25519, 129)?].concat(),
            ),
            (
                7..=8,
                [vec![number(1)?, number(1)?, number(129)?], weights].concat(),
            ),
        ],
    )?;
    assert_eq!(
        decode_error(&oversized)?,
        SnapshotDecodeError::Capacity {
            field: SnapshotField::Keys,
            source: ThresholdBitmaskError::CapacityExceeded { count: 129 },
        }
    );
    Ok(())
}

#[test]
fn a_transferable_state_needs_a_prefix_that_can_rotate() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let fixed = common::nontransferable_prefix_of(&Key::new()?)?
        .as_matter()
        .to_qb64b();
    assert_eq!(
        decode_error(&replaced(&bytes, 1, &fixed)?)?,
        SnapshotDecodeError::NonTransferablePrefix
    );
    Ok(())
}

#[test]
fn the_witness_set_is_distinct_and_non_transferable() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let witness = common::nontransferable_prefix_of(&Key::new()?)?
        .as_matter()
        .to_qb64b();
    let rotatable = Key::new()?.verfer.as_matter().to_qb64b();
    let witnessed = |members: Vec<Vec<u8>>| -> Fallible<Vec<u8>> {
        let count = number(u128::try_from(members.len())?)?;
        spliced(
            &bytes,
            13..=14,
            [vec![count.clone()], members, vec![count]].concat(),
        )
    };

    assert_eq!(
        KeyStateSnapshot::from_bytes(&witnessed(vec![witness.clone()])?)?
            .view()
            .witnesses()
            .len(),
        1
    );
    assert_eq!(
        decode_error(&witnessed(vec![rotatable])?)?,
        SnapshotDecodeError::WitnessSet(MemberSetError::TransferableWitness { set: "witnesses" })
    );
    assert_eq!(
        decode_error(&witnessed(vec![witness.clone(), witness])?)?,
        SnapshotDecodeError::WitnessSet(MemberSetError::Duplicate { set: "witnesses" })
    );
    Ok(())
}

/// The consistency violation `bytes` is rejected for.
fn inconsistency(bytes: &[u8]) -> Fallible<SnapshotConsistencyError> {
    match decode_error(bytes)? {
        SnapshotDecodeError::Inconsistent(violation) => Ok(violation),
        other => Err(format!("expected an inconsistency, got {other:?}").into()),
    }
}

/// A delegator primitive pair for [`single_key`]'s presence slot (16).
fn delegator_of(event: &Event) -> Fallible<Vec<Vec<u8>>> {
    Ok(vec![number(1)?, event.said.as_matter().to_qb64b()])
}

/// Message type tags are `icp` 0, `rot` 1, `ixn` 2, `dip` 3, `drt` 4: a
/// delegated type needs a delegator, a direct one must not have one, and a
/// basic prefix is never delegated.
#[test]
fn the_message_type_and_the_delegator_name_the_same_kind_of_kel() -> Fallible<()> {
    let (event, bytes) = single_key()?;
    let key = primitives(&bytes)?[6].clone();
    assert_eq!(
        inconsistency(&edited(
            &bytes,
            [(1..=1, vec![key]), (16..=16, delegator_of(&event)?)],
        )?)?,
        SnapshotConsistencyError::DelegatedBasicPrefix
    );
    for (tag, message_type) in [(3, MessageType::Dip), (4, MessageType::Drt)] {
        assert_eq!(
            inconsistency(&replaced(&bytes, 4, &number(tag)?)?)?,
            SnapshotConsistencyError::MessageTypeOutsideKel {
                message_type,
                kel: DelegationKind::Direct,
            }
        );
    }
    for (tag, message_type) in [(0, MessageType::Icp), (1, MessageType::Rot)] {
        assert_eq!(
            inconsistency(&edited(
                &bytes,
                [
                    (4..=4, vec![number(tag)?]),
                    (16..=16, delegator_of(&event)?)
                ],
            )?)?,
            SnapshotConsistencyError::MessageTypeOutsideKel {
                message_type,
                kel: DelegationKind::Delegated,
            }
        );
    }
    Ok(())
}

/// An inception sits at sn 0 and nothing else does.
#[test]
fn only_an_inception_sits_at_sn_zero() -> Fallible<()> {
    let (event, bytes) = single_key()?;
    let one = number(1)?;
    assert_eq!(
        inconsistency(&replaced(&bytes, 2, &one)?)?,
        SnapshotConsistencyError::MessageTypeAtSn {
            message_type: MessageType::Icp,
            sn: 1,
        }
    );
    assert_eq!(
        inconsistency(&edited(
            &bytes,
            [
                (2..=2, vec![one]),
                (4..=4, vec![number(3)?]),
                (16..=16, delegator_of(&event)?),
            ],
        )?)?,
        SnapshotConsistencyError::MessageTypeAtSn {
            message_type: MessageType::Dip,
            sn: 1,
        }
    );
    for (tag, message_type) in [(1, MessageType::Rot), (2, MessageType::Ixn)] {
        assert_eq!(
            inconsistency(&replaced(&bytes, 4, &number(tag)?)?)?,
            SnapshotConsistencyError::MessageTypeAtSn {
                message_type,
                sn: 0,
            }
        );
    }
    assert_eq!(
        inconsistency(&edited(
            &bytes,
            [(4..=4, vec![number(4)?]), (16..=16, delegator_of(&event)?)],
        )?)?,
        SnapshotConsistencyError::MessageTypeAtSn {
            message_type: MessageType::Drt,
            sn: 0,
        }
    );
    Ok(())
}

/// A latest establishment event is the last establishment, by sn and by
/// SAID.
#[test]
fn a_latest_establishment_event_is_the_last_establishment() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let one = number(1)?;
    let next_digest = primitives(&bytes)?[10].clone();
    assert_eq!(
        inconsistency(&edited(
            &bytes,
            [(2..=2, vec![one.clone()]), (4..=4, vec![one])],
        )?)?,
        SnapshotConsistencyError::EstablishmentNotLast
    );
    assert_eq!(
        inconsistency(&replaced(&bytes, 19, &next_digest)?)?,
        SnapshotConsistencyError::EstablishmentNotLast
    );
    Ok(())
}

/// An interaction at sn 1 over the inception is a state the fold reaches;
/// each further edit makes it one it cannot: an interaction that is its own
/// establishment, one under `EO` (config tag 0), and one on a
/// non-transferable state (transferability tag 1).
#[test]
fn a_latest_interaction_follows_an_establishment_that_allows_it() -> Fallible<()> {
    let (_, bytes) = single_key()?;
    let one = number(1)?;
    let interaction = edited(
        &bytes,
        [(2..=2, vec![one.clone()]), (4..=4, vec![number(2)?])],
    )?;
    assert_eq!(
        KeyStateSnapshot::from_bytes(&interaction)?
            .view()
            .latest_message_type(),
        MessageType::Ixn
    );
    assert_eq!(
        inconsistency(&replaced(&interaction, 18, &one)?)?,
        SnapshotConsistencyError::InteractionAsEstablishment
    );
    assert_eq!(
        inconsistency(&spliced(
            &interaction,
            15..=15,
            vec![one.clone(), number(0)?]
        )?)?,
        SnapshotConsistencyError::InteractionOnEstablishmentOnly
    );
    assert_eq!(
        inconsistency(&edited(
            &interaction,
            [(9..=10, vec![number(0)?]), (17..=17, vec![one])],
        )?)?,
        SnapshotConsistencyError::InteractionOnNonTransferable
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
