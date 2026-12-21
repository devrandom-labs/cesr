//! The checked constructors are the production construction path: every
//! structural law that holds for one event without key state or
//! serialization is rejected here with its exact typed variant.
#![allow(
    clippy::unwrap_used,
    reason = "integration test binary — fixture builders unwrap valid constant inputs"
)]

use std::borrow::Cow;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, VerKeyCode};
use cesr::core::primitives::{Noncer, Number};
use keri_events::{
    BackedAnchorError, BackedIssue, BackedRevoke, BasicPrefix, DelegatedInceptionEvent,
    DelegatedPrefixError, DelegatedRotationEvent, Digest, Identifier, InceptionError,
    InceptionEvent, InceptionFields, InceptionIdentityError, MemberSetError, RegistryInception,
    RegistryInceptionError, RegistryInceptionFields, RegistryRotation, RegistryRotationFields,
    RotationError, RotationEvent, RotationFields, Said, Seal, SigningThreshold,
    SigningThresholdError, ThresholdForm, Toad, ToadError, VerifyingKey, Weight, WeightedThreshold,
};

fn nonce() -> Noncer<'static> {
    MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(Cow::<[u8]>::Owned(vec![0u8; 16]))
        .unwrap()
        .build()
        .unwrap()
}

fn said(fill: u8) -> Said<'static> {
    Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(Cow::<[u8]>::Owned(vec![fill; 32]))
            .unwrap()
            .build()
            .unwrap(),
    )
}

fn digest(fill: u8) -> Digest<'static> {
    Digest::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(Cow::<[u8]>::Owned(vec![fill; 32]))
            .unwrap()
            .build()
            .unwrap(),
    )
}

fn key(code: VerKeyCode, fill: u8) -> VerifyingKey<'static> {
    VerifyingKey::from_matter(
        MatterBuilder::new()
            .with_code(code)
            .with_raw(Cow::<[u8]>::Owned(vec![fill; 32]))
            .unwrap()
            .build()
            .unwrap(),
    )
}

fn witness(fill: u8) -> BasicPrefix<'static> {
    BasicPrefix::from_matter(key(VerKeyCode::Ed25519N, fill).as_matter().clone())
}

fn transferable_witness(fill: u8) -> BasicPrefix<'static> {
    BasicPrefix::from_matter(key(VerKeyCode::Ed25519, fill).as_matter().clone())
}

fn icp() -> InceptionFields<'static> {
    InceptionFields {
        prefix: Identifier::SelfAddressing(said(9)),
        sn: Number::new(0),
        said: said(9),
        keys: vec![key(VerKeyCode::Ed25519, 1), key(VerKeyCode::Ed25519, 2)],
        threshold: SigningThreshold::Simple(2),
        next_keys: vec![digest(3)],
        next_threshold: SigningThreshold::Simple(1),
        witnesses: vec![witness(4), witness(5)],
        witness_threshold: Toad::from_wire(2),
        config: vec![],
        anchors: vec![],
        threshold_form: ThresholdForm::HexString,
    }
}

fn rot() -> RotationFields<'static> {
    RotationFields {
        prefix: Identifier::SelfAddressing(said(9)),
        sn: Number::new(1),
        said: said(8),
        prior_event_said: said(9),
        keys: vec![key(VerKeyCode::Ed25519, 1)],
        threshold: SigningThreshold::Simple(1),
        next_keys: vec![digest(3)],
        next_threshold: SigningThreshold::Simple(1),
        witness_additions: vec![witness(6)],
        witness_removals: vec![witness(4)],
        witness_threshold: Toad::from_wire(1),
        anchors: vec![],
        threshold_form: ThresholdForm::HexString,
    }
}

fn event_seal() -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(said(9)),
        s: Number::new(1),
        d: said(8),
    }
}

#[test]
fn valid_inception_is_stored_field_for_field() {
    let fields = icp();
    let event = InceptionEvent::new(fields.clone()).unwrap();
    assert_eq!(event.prefix(), &fields.prefix);
    assert_eq!(event.keys(), fields.keys.as_slice());
    assert_eq!(event.threshold(), &fields.threshold);
    assert_eq!(event.next_keys(), fields.next_keys.as_slice());
    assert_eq!(event.witnesses(), fields.witnesses.as_slice());
    assert_eq!(event.witness_threshold(), fields.witness_threshold);
}

#[test]
fn inception_rejects_each_structural_law() {
    let mut duplicate = icp();
    duplicate.witnesses = vec![witness(4), witness(4)];
    assert_eq!(
        InceptionEvent::new(duplicate),
        Err(InceptionError::Witnesses(MemberSetError::Duplicate {
            set: "witnesses"
        }))
    );

    let mut transferable = icp();
    transferable.witnesses = vec![transferable_witness(4)];
    transferable.witness_threshold = Toad::from_wire(1);
    assert_eq!(
        InceptionEvent::new(transferable),
        Err(InceptionError::Witnesses(
            MemberSetError::TransferableWitness { set: "witnesses" }
        ))
    );

    let mut toad = icp();
    toad.witness_threshold = Toad::from_wire(3);
    assert_eq!(
        InceptionEvent::new(toad),
        Err(InceptionError::WitnessThreshold(ToadError::OutOfRange {
            toad: 3,
            witnesses: 2
        }))
    );

    let mut kt = icp();
    kt.threshold = SigningThreshold::Simple(3);
    assert_eq!(
        InceptionEvent::new(kt),
        Err(InceptionError::SigningThreshold {
            source: SigningThresholdError::ExceedsKeyCount {
                required: 3,
                key_count: 2
            }
        })
    );

    let mut nt = icp();
    nt.next_threshold = SigningThreshold::Simple(0);
    assert_eq!(
        InceptionEvent::new(nt),
        Err(InceptionError::NextThreshold {
            source: SigningThresholdError::BelowMinimum
        })
    );

    let mut basic = icp();
    basic.prefix = Identifier::Basic(BasicPrefix::from_matter(
        key(VerKeyCode::Ed25519, 7).as_matter().clone(),
    ));
    assert_eq!(
        InceptionEvent::new(basic),
        Err(InceptionError::Identity(
            InceptionIdentityError::BasicKeyCount { actual: 2 }
        ))
    );
}

fn weighted(clauses: &[&[(u64, u64)]]) -> SigningThreshold {
    SigningThreshold::Weighted(
        WeightedThreshold::from_nested(
            clauses
                .iter()
                .map(|clause| {
                    clause
                        .iter()
                        .map(|&(num, den)| Weight::new(num, den).unwrap())
                        .collect()
                })
                .collect(),
        )
        .unwrap(),
    )
}

/// A basic-prefix inception controlled by the key with `code`/`fill`.
fn basic(code: VerKeyCode, fill: u8) -> InceptionFields<'static> {
    let only = key(code, fill);
    InceptionFields {
        prefix: Identifier::Basic(BasicPrefix::from_matter(only.as_matter().clone())),
        keys: vec![only],
        threshold: SigningThreshold::Simple(1),
        ..icp()
    }
}

#[test]
fn inception_rejects_each_identity_law() {
    let transferable = basic(VerKeyCode::Ed25519, 7);
    assert!(InceptionEvent::new(transferable.clone()).is_ok());

    let mut threshold = transferable.clone();
    threshold.threshold = weighted(&[&[(1, 1)]]);
    let mut mismatch = transferable;
    mismatch.keys = vec![key(VerKeyCode::Ed25519, 8)];

    let mut next_keys = basic(VerKeyCode::Ed25519N, 7);
    next_keys.witnesses = vec![];
    next_keys.witness_threshold = Toad::from_wire(0);
    let mut witnesses = next_keys.clone();
    witnesses.next_keys = vec![];
    witnesses.next_threshold = SigningThreshold::Simple(0);
    let mut anchors = witnesses.clone();
    witnesses.witnesses = vec![witness(4)];
    witnesses.witness_threshold = Toad::from_wire(1);
    anchors.anchors = vec![event_seal()];
    let mut nontransferable = anchors.clone();
    nontransferable.anchors = vec![];
    assert!(InceptionEvent::new(nontransferable).is_ok());

    for (fields, expected) in [
        (threshold, InceptionIdentityError::BasicThreshold),
        (mismatch, InceptionIdentityError::BasicKeyMismatch),
        (next_keys, InceptionIdentityError::NonTransferableNextKeys),
        (witnesses, InceptionIdentityError::NonTransferableWitnesses),
        (anchors, InceptionIdentityError::NonTransferableAnchors),
    ] {
        assert_eq!(
            InceptionEvent::new(fields),
            Err(InceptionError::Identity(expected))
        );
    }
}

#[test]
fn inception_rejects_each_weighted_threshold_law() {
    for (threshold, expected) in [
        (weighted(&[]), SigningThresholdError::EmptyClauseList),
        (
            weighted(&[&[(1, 1)], &[]]),
            SigningThresholdError::EmptyClause,
        ),
        (
            weighted(&[&[(1, 2), (1, 2), (1, 2)]]),
            SigningThresholdError::ExceedsKeyCount {
                required: 3,
                key_count: 2,
            },
        ),
        (
            weighted(&[&[(1, 1)], &[(1, 2)]]),
            SigningThresholdError::UnsatisfiableClause { clause: 1 },
        ),
    ] {
        let mut kt = icp();
        kt.threshold = threshold.clone();
        assert_eq!(
            InceptionEvent::new(kt),
            Err(InceptionError::SigningThreshold { source: expected })
        );
        let mut nt = icp();
        nt.next_keys = vec![digest(3), digest(4)];
        nt.next_threshold = threshold;
        assert_eq!(
            InceptionEvent::new(nt),
            Err(InceptionError::NextThreshold { source: expected })
        );
    }
    let mut half = icp();
    half.threshold = weighted(&[&[(1, 2), (1, 2)]]);
    assert!(InceptionEvent::new(half).is_ok());
}

#[test]
fn abandoned_inception_skips_the_next_threshold_law() {
    let mut abandoned = icp();
    abandoned.next_keys = vec![];
    abandoned.next_threshold = SigningThreshold::Simple(0);
    assert!(InceptionEvent::new(abandoned).is_ok());
}

#[test]
fn rotation_rejects_each_structural_law() {
    assert!(RotationEvent::new(rot()).is_ok());

    let mut kt = rot();
    kt.threshold = SigningThreshold::Simple(2);
    assert_eq!(
        RotationEvent::new(kt),
        Err(RotationError::SigningThreshold {
            source: SigningThresholdError::ExceedsKeyCount {
                required: 2,
                key_count: 1
            }
        })
    );

    let mut nt = rot();
    nt.next_threshold = SigningThreshold::Simple(2);
    assert_eq!(
        RotationEvent::new(nt),
        Err(RotationError::NextThreshold {
            source: SigningThresholdError::ExceedsKeyCount {
                required: 2,
                key_count: 1
            }
        })
    );

    let mut overlap = rot();
    overlap.witness_additions = vec![witness(4)];
    assert_eq!(
        RotationEvent::new(overlap),
        Err(RotationError::WitnessDeltas(
            MemberSetError::CutAddOverlap {
                cuts: "witness removals",
                additions: "witness additions"
            }
        ))
    );

    let mut transferable = rot();
    transferable.witness_additions = vec![transferable_witness(6)];
    assert_eq!(
        RotationEvent::new(transferable),
        Err(RotationError::WitnessDeltas(
            MemberSetError::TransferableWitness {
                set: "witness additions"
            }
        ))
    );
}

#[test]
fn rotation_rejects_a_witness_repeated_within_one_delta() {
    let mut removals = rot();
    removals.witness_removals = vec![witness(4), witness(4)];
    let mut additions = rot();
    additions.witness_additions = vec![witness(6), witness(6)];
    for (fields, set) in [
        (removals, "witness removals"),
        (additions, "witness additions"),
    ] {
        assert_eq!(
            RotationEvent::new(fields),
            Err(RotationError::WitnessDeltas(MemberSetError::Duplicate {
                set
            }))
        );
    }
}

#[test]
fn delegated_events_require_a_self_addressing_prefix() {
    let delegator = Identifier::SelfAddressing(said(1));
    let inception = InceptionEvent::new(icp()).unwrap();
    assert!(DelegatedInceptionEvent::new(inception, delegator.clone()).is_ok());
    assert!(DelegatedRotationEvent::new(RotationEvent::new(rot()).unwrap()).is_ok());

    let mut basic_icp = icp();
    let only = key(VerKeyCode::Ed25519, 1);
    basic_icp.prefix = Identifier::Basic(BasicPrefix::from_matter(only.as_matter().clone()));
    basic_icp.keys = vec![only];
    basic_icp.threshold = SigningThreshold::Simple(1);
    let basic_inception = InceptionEvent::new(basic_icp).unwrap();
    assert_eq!(
        DelegatedInceptionEvent::new(basic_inception, delegator),
        Err(DelegatedPrefixError)
    );

    let mut basic_rot = rot();
    basic_rot.prefix = Identifier::Basic(witness(7));
    assert_eq!(
        DelegatedRotationEvent::new(RotationEvent::new(basic_rot).unwrap()),
        Err(DelegatedPrefixError)
    );
}

#[test]
fn registry_inception_rejects_duplicate_backers_and_bad_threshold() {
    let fields = |backers: Vec<BasicPrefix<'static>>, bt: u32| RegistryInceptionFields {
        said: said(1),
        issuer: Identifier::SelfAddressing(said(9)),
        config: vec![],
        backer_threshold: Toad::from_wire(bt),
        backers,
        nonce: nonce(),
    };
    assert!(RegistryInception::new(fields(vec![witness(1)], 1)).is_ok());
    assert_eq!(
        RegistryInception::new(fields(vec![witness(1), witness(1)], 1)),
        Err(RegistryInceptionError::Backers(MemberSetError::Duplicate {
            set: "backers"
        }))
    );
    assert_eq!(
        RegistryInception::new(fields(vec![witness(1)], 0)),
        Err(RegistryInceptionError::BackerThreshold(
            ToadError::OutOfRange {
                toad: 0,
                witnesses: 1
            }
        ))
    );
}

#[test]
fn registry_rotation_rejects_overlapping_deltas() {
    let fields =
        |cuts: Vec<BasicPrefix<'static>>, adds: Vec<BasicPrefix<'static>>| RegistryRotationFields {
            said: said(2),
            registry: said(1),
            prior: said(1),
            sn: Number::new(1),
            backer_threshold: Toad::from_wire(1),
            backer_cuts: cuts,
            backer_additions: adds,
        };
    assert!(RegistryRotation::new(fields(vec![witness(1)], vec![witness(2)])).is_ok());
    assert_eq!(
        RegistryRotation::new(fields(vec![witness(1)], vec![witness(1)])),
        Err(MemberSetError::CutAddOverlap {
            cuts: "backer cuts",
            additions: "backer additions"
        })
    );
    assert_eq!(
        RegistryRotation::new(fields(vec![witness(1), witness(1)], vec![])),
        Err(MemberSetError::Duplicate { set: "backer cuts" })
    );
    assert_eq!(
        RegistryRotation::new(fields(vec![], vec![witness(2), witness(2)])),
        Err(MemberSetError::Duplicate {
            set: "backer additions"
        })
    );
}

#[test]
fn backed_tel_events_require_an_event_seal_anchor() {
    let dt = || Cow::Borrowed("2026-12-21T00:00:00.000000+00:00");
    assert!(BackedIssue::new(said(1), said(2), said(3), event_seal(), dt()).is_ok());
    assert!(BackedRevoke::new(said(1), said(2), said(3), event_seal(), dt()).is_ok());
    let digest_seal = Seal::Digest { d: said(4) };
    assert_eq!(
        BackedIssue::new(said(1), said(2), said(3), digest_seal.clone(), dt()),
        Err(BackedAnchorError)
    );
    assert_eq!(
        BackedRevoke::new(said(1), said(2), said(3), digest_seal, dt()),
        Err(BackedAnchorError)
    );
}
