//! End-to-end key-state transition tests: real Ed25519 keypairs, real signatures
//! verified inside the transition, driven through `incept` + `ingest`.
//!
//! One test per invariant the transition enforces, in the order the rules apply.
//! Every rejection test asserts the EXACT [`Rejection`] variant and is built so it
//! would fail if the corresponding rule were removed. Fixtures live in
//! [`common`]; the crate consumes only cesr's public API, so events are built with
//! the serder builders and the fold rejects the invalid ones.
mod common;

use cesr::core::primitives::Number;
use keri_codec::{
    CodecError, Deserialize, DeserializeError, EventMessage, EventMessageError, InceptionBuilder,
    InteractionBuilder, RotationBuilder, Serialize,
};
use keri_events::{
    ConfigTrait, InceptionEvent, KeriEvent, MemberSetError, MessageType, RotationEvent,
    SigningThreshold, ThresholdBitmaskError, ThresholdForm, Toad, Weight, WeightedThreshold,
};

use common::{
    Fallible, Key, RotationKeys, WitnessChange, abandoning_rotation, basic_inception, commit,
    delegated_inception, delegated_rotation, excess_threshold_inception_bytes,
    excess_toad_inception_bytes, genesis, genesis_config, inception_full, inception_multi,
    interaction, overlap_rotation, plain_rotation, prefix_of, rotation, rotation_witnessed, seed,
};
use keri::{
    DelegationError, Disposition, EvidenceKind, KeyState, Rejection, Signed, StructuralError,
    WitnessSetError,
};
use keri_events::{InceptionFields, RotationFields};

// ── Happy-path chains and establishment acceptance ──────────────────────────

#[test]
fn a11_kel_retries_missing_signature_on_the_same_state() -> Fallible<()> {
    let (controller, next) = (Key::new()?, Key::new()?);
    let icp = genesis(&controller, &next)?;
    let ixn = interaction(&icp, 1)?;
    let mut state = seed(&icp, &controller)?;
    let original_said = state.latest_said();

    assert!(matches!(
        state.ingest_mut(&ixn.signed(vec![])),
        Err(Rejection::MissingSignatures { verified: 0 })
    ));
    assert_eq!(state.sn().value(), 0);
    assert_eq!(state.latest_said(), original_said);

    state.ingest_mut(&ixn.signed(vec![controller.sign(&ixn.bytes, 0)?]))?;
    assert_eq!(state.sn().value(), 1);
    assert_eq!(state.latest_said(), &ixn.said);
    Ok(())
}

#[test]
fn folds_a_four_event_kel() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);

    let icp = genesis(&k0, &k1)?;
    let ixn1 = interaction(&icp, 1)?;
    let rot = plain_rotation(&ixn1, 2, &k1, &k2)?;
    let ixn2 = interaction(&rot, 3)?;

    let latest = [
        ixn1.signed(vec![k0.sign(&ixn1.bytes, 0)?]),
        rot.signed(vec![k1.sign(&rot.bytes, 0)?]),
        ixn2.signed(vec![k1.sign(&ixn2.bytes, 0)?]),
    ]
    .into_iter()
    .try_fold(seed(&icp, &k0)?, |state, ev| state.ingest(&ev))?;

    assert_eq!(latest.sn().value(), 3);
    assert_eq!(latest.latest_message_type(), MessageType::Ixn);
    assert_eq!(latest.keys()[0].raw(), k1.verfer.raw());
    assert_eq!(latest.last_establishment().sn.value(), 2);
    assert_eq!(latest.next_keys()[0].raw(), commit(&k2.verfer)?.raw());
    Ok(())
}

#[test]
fn signed_wrong_identifier_interaction_cannot_advance_state() -> Fallible<()> {
    let (controller, next, other_controller, other_next) =
        (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&controller, &next)?;
    let other = genesis(&other_controller, &other_next)?;
    let serialized = InteractionBuilder::new()
        .prefix(other.prefix.clone())
        .prior_event_said(icp.said.clone())
        .sn(1)
        .build()?;
    let mut wire = serialized.as_bytes().to_vec();
    wire.extend_from_slice(b"-AAB");
    wire.extend_from_slice(
        controller
            .sign(serialized.as_bytes(), 0)?
            .to_qb64()
            .as_bytes(),
    );
    let (message, remainder) = EventMessage::parse(&wire, common::message_limits())?;
    assert!(remainder.is_empty());
    assert_ne!(message.event().prefix(), &icp.prefix);
    let state = seed(&icp, &controller)?;
    assert!(matches!(
        state.ingest(&Signed::from(&message)),
        Err(Rejection::Structural(StructuralError::IdentifierMismatch))
    ));
    Ok(())
}

#[test]
fn signed_wrong_identifier_rotation_cannot_advance_state() -> Fallible<()> {
    let (controller, reveal, next, other_controller, other_next) = (
        Key::new()?,
        Key::new()?,
        Key::new()?,
        Key::new()?,
        Key::new()?,
    );
    let icp = genesis(&controller, &reveal)?;
    let other = genesis(&other_controller, &other_next)?;
    let serialized = RotationBuilder::new()
        .prefix(other.prefix.clone())
        .prior_event_said(icp.said.clone())
        .keys(vec![reveal.verfer.clone()])
        .prior_witnesses(vec![])
        .sn(1)
        .next_keys(vec![commit(&next.verfer)?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let mut wire = serialized.as_bytes().to_vec();
    wire.extend_from_slice(b"-AAB");
    wire.extend_from_slice(reveal.sign(serialized.as_bytes(), 0)?.to_qb64().as_bytes());
    let (message, remainder) = EventMessage::parse(&wire, common::message_limits())?;
    assert!(remainder.is_empty());
    assert_ne!(message.event().prefix(), &icp.prefix);
    let state = seed(&icp, &controller)?;
    assert!(matches!(
        state.ingest(&Signed::from(&message)),
        Err(Rejection::Structural(StructuralError::IdentifierMismatch))
    ));
    Ok(())
}

#[test]
fn rotation_chains_across_two_rotations() -> Fallible<()> {
    let (k0, k1, k2, k3) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);

    let icp = genesis(&k0, &k1)?;
    let rot1 = plain_rotation(&icp, 1, &k1, &k2)?;
    let rot2 = plain_rotation(&rot1, 2, &k2, &k3)?;

    let latest = [
        rot1.signed(vec![k1.sign(&rot1.bytes, 0)?]),
        rot2.signed(vec![k2.sign(&rot2.bytes, 0)?]),
    ]
    .into_iter()
    .try_fold(seed(&icp, &k0)?, |state, ev| state.ingest(&ev))?;

    assert_eq!(latest.sn().value(), 2);
    assert_eq!(latest.latest_message_type(), MessageType::Rot);
    assert_eq!(latest.keys()[0].raw(), k2.verfer.raw());
    assert_eq!(latest.last_establishment().sn.value(), 2);
    assert_eq!(latest.next_keys()[0].raw(), commit(&k3.verfer)?.raw());
    Ok(())
}

#[test]
fn multisig_inception_accepts_a_threshold_signed_set() -> Fallible<()> {
    let (k0, k1, k2, next) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = inception_multi(&[&k0, &k1, &k2], &next, SigningThreshold::Simple(2))?;

    let state = KeyState::incept(&icp.signed(icp.sign_all(&[&k0, &k1])?))?;

    assert_eq!(state.keys().len(), 3);
    assert_eq!(state.sn().value(), 0);
    Ok(())
}

#[test]
fn weighted_threshold_inception_validates_when_signed() -> Fallible<()> {
    let (k0, k1, next) = (Key::new()?, Key::new()?, Key::new()?);
    let weighted = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![
        vec![Weight::new(1, 2)?; 2],
    ])?);
    let icp = inception_multi(&[&k0, &k1], &next, weighted)?;

    // Both half-weights signing sum to 1 and satisfy the clause.
    let state = KeyState::incept(&icp.signed(icp.sign_all(&[&k0, &k1])?))?;

    assert_eq!(state.keys().len(), 2);
    Ok(())
}

#[test]
fn rotation_swaps_a_witness() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let (w0, w1) = (Key::witness()?, Key::witness()?);

    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0],
        1,
        vec![],
    )?;
    let rot = rotation_witnessed(
        &icp,
        1,
        &k1,
        &k2,
        WitnessChange {
            prior: vec![prefix_of(&w0)],
            removals: vec![prefix_of(&w0)],
            additions: vec![prefix_of(&w1)],
            toad: 1,
        },
    )?;

    // The genesis is receipted by its declared witness (w0); the rotation by
    // the post-cut/add set (w1) — receipts index into the resolved set.
    let s0 =
        KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], icp.receipts(&[&w0])?))?;
    let latest = s0.ingest(&rot.receipted(vec![k1.sign(&rot.bytes, 0)?], rot.receipts(&[&w1])?))?;

    assert_eq!(latest.witnesses().len(), 1);
    assert_eq!(latest.witnesses()[0].raw(), w1.verfer.raw());
    assert_eq!(latest.witness_threshold().value(), 1);
    Ok(())
}

#[test]
fn rotation_adds_a_witness() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let w0 = Key::witness()?;

    let icp = genesis(&k0, &k1)?;
    let rot = rotation_witnessed(
        &icp,
        1,
        &k1,
        &k2,
        WitnessChange {
            prior: vec![],
            removals: vec![],
            additions: vec![prefix_of(&w0)],
            toad: 1,
        },
    )?;

    let latest = seed(&icp, &k0)?
        .ingest(&rot.receipted(vec![k1.sign(&rot.bytes, 0)?], rot.receipts(&[&w0])?))?;

    assert_eq!(latest.witnesses().len(), 1);
    assert_eq!(latest.witnesses()[0].raw(), w0.verfer.raw());
    assert_eq!(latest.witness_threshold().value(), 1);
    Ok(())
}

// ── Inception rejections ────────────────────────────────────────────────────

#[test]
fn duplicate_witness_wire_cannot_count_one_witness_twice() -> Fallible<()> {
    let (key, next, witness) = (Key::new()?, Key::new()?, Key::witness()?);
    let template = genesis(&key, &next)?;
    let duplicate = prefix_of(&witness);
    let event = InceptionEvent::new_unchecked(InceptionFields {
        prefix: template.prefix,
        sn: Number::new(0),
        said: template.said,
        keys: vec![key.verfer.clone()],
        threshold: SigningThreshold::Simple(1),
        next_keys: vec![commit(&next.verfer)?],
        next_threshold: SigningThreshold::Simple(1),
        witnesses: vec![duplicate.clone(), duplicate],
        witness_threshold: Toad::exact(2, 2)?,
        config: vec![],
        anchors: vec![],
        threshold_form: ThresholdForm::HexString,
    });
    let serialized = event.serialize()?;
    let controller = key.sign(serialized.as_bytes(), 0)?;
    let first_receipt = witness.sign(serialized.as_bytes(), 0)?;
    let second_receipt = witness.sign(serialized.as_bytes(), 1)?;
    let mut wire = serialized.as_bytes().to_vec();
    wire.extend_from_slice(b"-AAB");
    wire.extend_from_slice(controller.to_qb64().as_bytes());
    wire.extend_from_slice(b"-BAC");
    wire.extend_from_slice(first_receipt.to_qb64().as_bytes());
    wire.extend_from_slice(second_receipt.to_qb64().as_bytes());

    assert!(matches!(
        EventMessage::parse(&wire, common::message_limits()),
        Err(EventMessageError::Body(CodecError::Deserialize(
            DeserializeError::MemberSet(MemberSetError::Duplicate { set: "witnesses" })
        )))
    ));
    let parsed = keri_events::KeriEvent::Inception(event);
    let signed = Signed::from_host_asserted_parts(
        &parsed,
        serialized.as_bytes(),
        vec![controller],
        vec![first_receipt, second_receipt],
    );
    assert!(matches!(
        KeyState::incept(&signed),
        Err(Rejection::WitnessSet(WitnessSetError::Membership(
            MemberSetError::Duplicate { set: "witnesses" }
        )))
    ));
    Ok(())
}

#[test]
fn transferable_witness_is_rejected_by_builder_wire_and_fold() -> Fallible<()> {
    let (controller, next, transferable) = (Key::new()?, Key::new()?, Key::new()?);
    let witness = prefix_of(&transferable);
    assert!(matches!(
        InceptionBuilder::new()
            .keys(vec![controller.verfer.clone()])
            .next_keys(vec![commit(&next.verfer)?])
            .witnesses(vec![witness.clone()])
            .witness_threshold(1)
            .build(),
        Err(CodecError::Builder(keri_codec::BuilderError::MemberSet(
            MemberSetError::TransferableWitness { set: "witnesses" }
        )))
    ));

    let template = genesis(&controller, &next)?;
    let malformed = InceptionEvent::new_unchecked(InceptionFields {
        prefix: template.prefix,
        sn: Number::new(0),
        said: template.said,
        keys: vec![controller.verfer.clone()],
        threshold: SigningThreshold::Simple(1),
        next_keys: vec![commit(&next.verfer)?],
        next_threshold: SigningThreshold::Simple(1),
        witnesses: vec![witness],
        witness_threshold: Toad::exact(1, 1)?,
        config: vec![],
        anchors: vec![],
        threshold_form: ThresholdForm::HexString,
    });
    let serialized = malformed.serialize()?;
    let controller_sig = controller.sign(serialized.as_bytes(), 0)?;
    let witness_sig = transferable.sign(serialized.as_bytes(), 0)?;
    let mut wire = serialized.as_bytes().to_vec();
    wire.extend_from_slice(b"-AAB");
    wire.extend_from_slice(controller_sig.to_qb64().as_bytes());
    wire.extend_from_slice(b"-BAB");
    wire.extend_from_slice(witness_sig.to_qb64().as_bytes());
    assert!(matches!(
        EventMessage::parse(&wire, common::message_limits()),
        Err(EventMessageError::Body(CodecError::Deserialize(
            DeserializeError::MemberSet(MemberSetError::TransferableWitness { set: "witnesses" })
        )))
    ));
    let event = KeriEvent::Inception(malformed);
    let signed = Signed::from_host_asserted_parts(
        &event,
        serialized.as_bytes(),
        vec![controller_sig],
        vec![witness_sig],
    );
    assert!(matches!(
        KeyState::incept(&signed),
        Err(Rejection::WitnessSet(WitnessSetError::Membership(
            MemberSetError::TransferableWitness { set: "witnesses" }
        )))
    ));
    Ok(())
}

#[test]
fn genesis_without_signatures_is_missing_signatures() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let Err(r) = KeyState::incept(&icp.signed(vec![])) else {
        return Err("unsigned genesis was accepted".into());
    };
    assert!(matches!(r, Rejection::MissingSignatures { verified: 0 }));
    Ok(())
}

#[test]
fn genesis_with_only_a_bad_signature_is_missing_signatures() -> Fallible<()> {
    let (k0, k1, wrong) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    // Presented at index 0 (claiming to be k0) but produced by a different
    // key: filtered, leaving zero valid signatures.
    let Err(r) = KeyState::incept(&icp.signed(vec![wrong.sign(&icp.bytes, 0)?])) else {
        return Err("a genesis with a forged signature was accepted".into());
    };
    assert!(matches!(r, Rejection::MissingSignatures { verified: 0 }));
    Ok(())
}

#[test]
fn multisig_inception_below_threshold_is_missing_signatures() -> Fallible<()> {
    let (k0, k1, k2, next) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = inception_multi(&[&k0, &k1, &k2], &next, SigningThreshold::Simple(2))?;
    // One valid signature under a 2-of-3 threshold.
    let Err(r) = KeyState::incept(&icp.signed(vec![k0.sign(&icp.bytes, 0)?])) else {
        return Err("a 2-of-3 genesis with one signature was accepted".into());
    };
    assert!(matches!(r, Rejection::MissingSignatures { verified: 1 }));
    Ok(())
}

#[test]
fn inception_with_an_empty_weighted_threshold_is_rejected_at_construction() -> Fallible<()> {
    // A `kt:[]` (empty weighted) threshold requires no signatures — malformed.
    // The serder builder rejects it before an event can exist, and since spine
    // phase 3 `deserialize_event` rejects the same shape arriving over the wire
    // (see `wire_inception_with_kt_above_key_count_is_rejected` below) — all
    // three enforcement points (builder, reader, fold) share
    // `SigningThreshold::check_well_formed`. This guards the construction-time
    // rule.
    let (k0, next) = (Key::new()?, Key::new()?);
    assert!(
        inception_multi(
            &[&k0],
            &next,
            SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![]).unwrap())
        )
        .is_err(),
        "a kt:[] inception must be rejected at construction"
    );
    Ok(())
}

#[test]
fn inception_without_next_keys_is_accepted_like_keripy() -> Fallible<()> {
    // Spec: an empty-`n` inception MUST be deemed non-transferable and its
    // KEL closed (keripy eventing.py:2166 accepts; 2477 closes).
    let k0 = Key::new()?;
    let icp = inception_full(
        &[&k0],
        &[],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(0),
        &[],
        0,
        vec![],
    )?;
    let state = KeyState::incept(&icp.signed(vec![k0.sign(&icp.bytes, 0)?]))?;
    assert!(!state.is_transferable());
    Ok(())
}

/// A next-key commitment larger than a signer set addresses could never be
/// opened, so the event that makes it is refused where it is made: 128
/// digests are accepted and 129 are not, at inception and at rotation.
#[test]
fn a_next_key_commitment_is_bounded_by_the_signer_capacity() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let pool: Vec<Key> = (0..129).map(|_| Key::new()).collect::<Fallible<_>>()?;
    let committed: Vec<&Key> = pool.iter().collect();
    let incepting = |next: &[&Key]| {
        inception_full(
            &[&k0],
            next,
            SigningThreshold::Simple(1),
            SigningThreshold::Simple(1),
            &[],
            0,
            vec![],
        )
    };

    let at_capacity = incepting(&committed[..128])?;
    assert_eq!(seed(&at_capacity, &k0)?.next_keys().len(), 128);
    let over_capacity = incepting(&committed)?;
    assert!(matches!(
        KeyState::incept(&over_capacity.signed(vec![k0.sign(&over_capacity.bytes, 0)?])),
        Err(Rejection::SignerCapacity(
            ThresholdBitmaskError::CapacityExceeded { count: 129 }
        ))
    ));

    let icp = genesis(&k0, &k1)?;
    let rotating = |next: &[&Key]| {
        rotation(
            &icp,
            1,
            RotationKeys {
                reveal: &[&k1],
                next,
                threshold: SigningThreshold::Simple(1),
                next_threshold: SigningThreshold::Simple(1),
            },
            WitnessChange::none(),
        )
    };
    let widened = rotating(&committed[..128])?;
    let state = seed(&icp, &k0)?.ingest(&widened.signed(vec![k1.sign(&widened.bytes, 0)?]))?;
    assert_eq!(state.next_keys().len(), 128);
    let overflowing = rotating(&committed)?;
    assert!(matches!(
        seed(&icp, &k0)?.ingest(&overflowing.signed(vec![k1.sign(&overflowing.bytes, 0)?])),
        Err(Rejection::SignerCapacity(
            ThresholdBitmaskError::CapacityExceeded { count: 129 }
        ))
    ));
    Ok(())
}

#[test]
fn rotation_on_an_abandoned_at_birth_identifier_is_rejected() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = inception_full(
        &[&k0],
        &[],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(0),
        &[],
        0,
        vec![],
    )?;
    let state = KeyState::incept(&icp.signed(vec![k0.sign(&icp.bytes, 0)?]))?;
    let rot = plain_rotation(&icp, 1, &k1, &k2)?;
    let Err(r) = state.ingest(&rot.signed(vec![k1.sign(&rot.bytes, 0)?])) else {
        return Err("a rotation on an abandoned-at-birth identifier was accepted".into());
    };
    assert!(matches!(r, Rejection::NonTransferableState));
    Ok(())
}

#[test]
fn interaction_on_an_abandoned_at_birth_identifier_is_rejected() -> Fallible<()> {
    let k0 = Key::new()?;
    let icp = inception_full(
        &[&k0],
        &[],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(0),
        &[],
        0,
        vec![],
    )?;
    let state = KeyState::incept(&icp.signed(vec![k0.sign(&icp.bytes, 0)?]))?;
    let ixn = interaction(&icp, 1)?;
    let Err(r) = state.ingest(&ixn.signed(vec![k0.sign(&ixn.bytes, 0)?])) else {
        return Err("an interaction on an abandoned-at-birth identifier was accepted".into());
    };
    assert!(matches!(r, Rejection::NonTransferableState));
    Ok(())
}

#[test]
fn abandonment_rotation_closes_the_kel() -> Fallible<()> {
    // Spec: an empty-`n` rotation abandons the identifier; no more key events.
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let rot = abandoning_rotation(&icp, 1, &k1)?;
    let state = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign(&rot.bytes, 0)?]))?;
    assert!(!state.is_transferable());
    let ixn = interaction(&rot, 2)?;
    let Err(r) = state.ingest(&ixn.signed(vec![k1.sign(&ixn.bytes, 0)?])) else {
        return Err("an interaction after an abandonment rotation was accepted".into());
    };
    assert!(matches!(r, Rejection::NonTransferableState));
    Ok(())
}

#[test]
fn interaction_on_a_basic_non_transferable_identifier_is_rejected() -> Fallible<()> {
    let k0 = Key::new()?;
    let icp = basic_inception(&k0)?;
    let state = KeyState::incept(&icp.signed(vec![k0.sign(&icp.bytes, 0)?]))?;
    let ixn = interaction(&icp, 1)?;
    let Err(r) = state.ingest(&ixn.signed(vec![k0.sign(&ixn.bytes, 0)?])) else {
        return Err("an interaction on a basic non-transferable identifier was accepted".into());
    };
    assert!(matches!(r, Rejection::NonTransferableState));
    Ok(())
}

#[test]
fn inception_with_toad_above_witness_count_is_rejected_at_construction() -> Fallible<()> {
    // TOAD of 1 with zero witnesses. Unlike rotation, inception has no
    // separate "claimed prior" the builder trusts and the fold re-checks —
    // the declared witness set and TOAD are the same value on both sides, so
    // the builder's `Toad::exact` (#171) rejects this before an event can
    // exist. Unlike rotation, this rule is now also enforced at wire-parse
    // time (`InceptionEvent`/`DelegatedInceptionEvent` read via
    // `deserialize_event`, see `wire_inception_with_toad_above_witness_count_is_rejected`
    // below) — a forged wire event can no longer reach the fold's
    // `check_witness_threshold` for inception, only for rotation, where the
    // governing witness set is resolved rather than declared. This test
    // guards the construction-time rule, mirroring
    // `inception_with_an_empty_weighted_threshold_is_rejected_at_construction`.
    let (k0, k1) = (Key::new()?, Key::new()?);
    assert!(
        inception_full(
            &[&k0],
            &[&k1],
            SigningThreshold::Simple(1),
            SigningThreshold::Simple(1),
            &[],
            1,
            vec![]
        )
        .is_err(),
        "a genesis with TOAD above its witness count must be rejected at construction"
    );
    Ok(())
}

#[test]
fn wire_inception_with_toad_above_witness_count_is_rejected() -> Fallible<()> {
    // #171: cesr's read path now validates TOAD against the wire witness
    // count at parse time (`Toad::exact` inside `build_inception`), so a
    // forged wire event with this shape is rejected by `deserialize_event`
    // itself and never reaches `KeyState::incept` — the fold's own
    // `check_witness_threshold` is unreachable for inception now (it stays
    // reachable for rotation, see `rotation_with_toad_above_resolved_witness_count_is_rejected`,
    // because rotation TOAD is validated against a *resolved* witness set the
    // fold computes, not the wire body alone).
    let (k0, k1) = (Key::new()?, Key::new()?);
    let bytes = excess_toad_inception_bytes(&k0, &k1)?;
    let Err(err) =
        keri_events::KeriEvent::deserialize(&bytes, keri_codec::JsonLimits::new(4096, 64))
    else {
        return Err("a wire genesis with TOAD above its witness count was accepted".into());
    };
    assert!(matches!(
        err,
        keri_codec::CodecError::Builder(keri_codec::BuilderError::Toad(
            keri_events::ToadError::OutOfRange {
                toad: 1,
                witnesses: 0
            }
        ))
    ));
    Ok(())
}

#[test]
fn wire_inception_with_kt_above_key_count_is_rejected() -> Fallible<()> {
    // Spine phase 3: cesr's read path enforces the same threshold
    // well-formedness the builder and the fold enforce
    // (`SigningThreshold::check_well_formed`), so a forged wire event whose
    // `kt` exceeds its key count is rejected by `deserialize_event` itself
    // and never reaches the fold — whose own `Authority::well_formed` check
    // stays as defense in depth. Before phase 3 this shape deserialized
    // successfully and only the fold caught it.
    let (k0, k1) = (Key::new()?, Key::new()?);
    let bytes = excess_threshold_inception_bytes(&k0, &k1)?;
    let Err(err) =
        keri_events::KeriEvent::deserialize(&bytes, keri_codec::JsonLimits::new(4096, 64))
    else {
        return Err("a wire genesis with kt above its key count was accepted".into());
    };
    assert!(matches!(
        err,
        keri_codec::CodecError::Builder(keri_codec::BuilderError::SigningThresholdOutOfRange {
            field: "signing",
            source: keri_events::SigningThresholdError::ExceedsKeyCount {
                required: 2,
                key_count: 1
            }
        })
    ));
    Ok(())
}

// ── Dispatch rejections ─────────────────────────────────────────────────────

#[test]
fn a_second_inception_is_invalid() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let icp2 = genesis(&k0, &k1)?;
    let Err(r) = seed(&icp, &k0)?.ingest(&icp2.signed(vec![k0.sign(&icp2.bytes, 0)?])) else {
        return Err("a duplicate inception was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::Structural(StructuralError::DuplicateInception)
    ));
    Ok(())
}

#[test]
fn delegated_inception_requires_evidence() -> Fallible<()> {
    let (k0, k1, kd, kn) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let dip = delegated_inception(&kn, &kn, prefix_of(&kd).into())?;
    let Err(r) = seed(&icp, &k0)?.ingest(&dip.signed(vec![kn.sign(&dip.bytes, 0)?])) else {
        return Err("a delegated inception was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::Delegation(DelegationError::EvidenceRequired)
    ));
    Ok(())
}

#[test]
fn delegated_rotation_on_plain_state_is_terminal() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let drt = delegated_rotation(&icp, 1, &k1)?;
    let Err(r) = seed(&icp, &k0)?.ingest(&drt.signed(vec![k1.sign(&drt.bytes, 0)?])) else {
        return Err("a delegated rotation was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::Delegation(DelegationError::DelegatorUnknown)
    ));
    assert_eq!(r.disposition(), keri::Disposition::Terminal);
    Ok(())
}

#[test]
fn delegated_inception_at_genesis_requires_evidence() -> Fallible<()> {
    let (k0, k1, kd) = (Key::new()?, Key::new()?, Key::new()?);
    let dip = delegated_inception(&k0, &k1, prefix_of(&kd).into())?;
    let Err(r) = KeyState::incept(&dip.signed(vec![k0.sign(&dip.bytes, 0)?])) else {
        return Err("a dip passed the plain genesis entry".into());
    };
    assert!(matches!(
        r,
        Rejection::Delegation(DelegationError::EvidenceRequired)
    ));
    Ok(())
}

// ── Rotation rejections ─────────────────────────────────────────────────────

#[test]
fn rotation_revealing_the_wrong_key_awaits_signatures() -> Fallible<()> {
    let (k0, k1, k2, k3) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?; // commits to k1
    let rot = plain_rotation(&icp, 1, &k2, &k3)?; // reveals k2, not the committed k1
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k2.sign(&rot.bytes, 0)?])) else {
        return Err("a rotation revealing an uncommitted key was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::PriorNextThresholdUnsatisfied { exposed: 0 }
    ));
    assert_eq!(
        r.disposition(),
        Disposition::Awaiting(EvidenceKind::Signatures)
    );
    Ok(())
}

#[test]
fn augmented_rotation_with_uncommitted_extra_key_is_accepted() -> Fallible<()> {
    let (k0, k1, kx) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?; // commits to exactly one next key
    // Reveals the committed k1 plus a new key kx that was never pre-rotated:
    // an augmented rotation (spec L1470, L1496-1498).
    let rot = rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k1, &kx],
            next: &[&kx],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange::none(),
    )?;
    let state = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign(&rot.bytes, 0)?]))?;

    assert_eq!(state.keys().len(), 2);
    assert_eq!(state.keys()[0].raw(), k1.verfer.raw());
    assert_eq!(state.keys()[1].raw(), kx.verfer.raw());
    Ok(())
}

#[test]
fn partial_rotation_reveals_satisfying_subset_is_accepted() -> Fallible<()> {
    let (k0, k1, k2, k3) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    // Commit to three next keys and require exposure of any two.
    let icp = inception_full(
        &[&k0],
        &[&k1, &k2, &k3],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(2),
        &[],
        0,
        vec![],
    )?;
    // Reveal only k1 and k3, holding k2 in reserve.
    let rot = rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k1, &k3],
            next: &[&k3],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange::none(),
    )?;
    let state = seed(&icp, &k0)?.ingest(&rot.signed(vec![
        k1.sign_dual(&rot.bytes, 0, 0)?,
        k3.sign_dual(&rot.bytes, 1, 2)?,
    ]))?;

    assert_eq!(state.keys().len(), 2);
    assert_eq!(state.keys()[0].raw(), k1.verfer.raw());
    assert_eq!(state.keys()[1].raw(), k3.verfer.raw());
    Ok(())
}

#[test]
fn reordered_reveal_maps_by_ondex_is_accepted() -> Fallible<()> {
    let (k0, k1, k2, k3) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = inception_full(
        &[&k0],
        &[&k1, &k2],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(2),
        &[],
        0,
        vec![],
    )?;
    // Reveal in reverse order: current[0] is prior-next[1], current[1] is prior-next[0].
    let rot = rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k2, &k1],
            next: &[&k3],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange::none(),
    )?;
    let state = seed(&icp, &k0)?.ingest(&rot.signed(vec![
        k2.sign_dual(&rot.bytes, 0, 1)?,
        k1.sign_dual(&rot.bytes, 1, 0)?,
    ]))?;

    assert_eq!(state.keys().len(), 2);
    assert_eq!(state.keys()[0].raw(), k2.verfer.raw());
    assert_eq!(state.keys()[1].raw(), k1.verfer.raw());
    Ok(())
}

#[test]
fn partial_rotation_below_prior_next_threshold_awaits_signatures() -> Fallible<()> {
    let (k0, k1, k2, k3) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = inception_full(
        &[&k0],
        &[&k1, &k2, &k3],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(2),
        &[],
        0,
        vec![],
    )?;
    let rot = rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k1],
            next: &[&k3],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange::none(),
    )?;
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign_dual(&rot.bytes, 0, 0)?])) else {
        return Err("a rotation below prior next threshold was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::PriorNextThresholdUnsatisfied { exposed: 1 }
    ));
    assert_eq!(
        r.disposition(),
        Disposition::Awaiting(EvidenceKind::Signatures)
    );
    Ok(())
}

#[test]
fn current_only_signature_exposes_nothing() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let rot = plain_rotation(&icp, 1, &k1, &k2)?;
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign_current_only(&rot.bytes, 0)?]))
    else {
        return Err("a current-only signed rotation was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::PriorNextThresholdUnsatisfied { exposed: 0 }
    ));
    Ok(())
}

#[test]
fn ondex_out_of_range_is_skipped_not_fatal() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?; // commits to one prior-next key
    let rot = plain_rotation(&icp, 1, &k1, &k2)?;
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign_dual(&rot.bytes, 0, 7)?])) else {
        return Err("a rotation with ondex out of range was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::PriorNextThresholdUnsatisfied { exposed: 0 }
    ));
    Ok(())
}

#[test]
fn duplicate_ondex_counts_once() -> Fallible<()> {
    let (k0, k1, k2, k3) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = inception_full(
        &[&k0],
        &[&k1, &k2],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(2),
        &[],
        0,
        vec![],
    )?;
    // The same key appears twice in the current list, each signing with ondex 0.
    // keripy's numeric `_satisfy_numeric` counts duplicates; we dedup,
    // so this is a conservative divergence (exposed 1 < required 2).
    let rot = rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k1, &k1],
            next: &[&k3],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange::none(),
    )?;
    let sigs = vec![
        k1.sign_dual(&rot.bytes, 0, 0)?,
        k1.sign_dual(&rot.bytes, 1, 0)?,
    ];
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(sigs)) else {
        return Err("a rotation with duplicate ondex was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::PriorNextThresholdUnsatisfied { exposed: 1 }
    ));
    Ok(())
}

#[test]
fn out_of_order_rotation_is_rejected() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let rot = plain_rotation(&icp, 5, &k1, &k2)?; // expected sn 1, not 5
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign(&rot.bytes, 0)?])) else {
        return Err("an out-of-order rotation was accepted".into());
    };
    // expected the next sn (1), event carried 5 — the context is plumbed through.
    assert!(matches!(
        r,
        Rejection::OutOfOrder {
            expected: 1,
            actual: 5
        }
    ));
    Ok(())
}

#[test]
fn rotation_with_a_stale_prior_digest_is_rejected() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let ixn1 = interaction(&icp, 1)?;
    let s1 = seed(&icp, &k0)?.ingest(&ixn1.signed(vec![k0.sign(&ixn1.bytes, 0)?]))?;
    // sn 2 is expected, but this rotation chains onto the genesis SAID, not ixn1's.
    let stale = plain_rotation(&icp, 2, &k1, &k2)?;
    let Err(r) = s1.ingest(&stale.signed(vec![k1.sign(&stale.bytes, 0)?])) else {
        return Err("a rotation with a stale prior digest was accepted".into());
    };
    assert!(matches!(r, Rejection::PriorDigestMismatch));
    Ok(())
}

#[test]
fn rotation_below_threshold_is_missing_signatures() -> Fallible<()> {
    let (k0, k1a, k1b, k2) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    // Genesis commits to a two-key next set.
    let icp = inception_full(
        &[&k0],
        &[&k1a, &k1b],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(2),
        &[],
        0,
        vec![],
    )?;
    // Rotation reveals both committed keys under a 2-of-2 signing threshold.
    let rot = rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k1a, &k1b],
            next: &[&k2],
            threshold: SigningThreshold::Simple(2),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange::none(),
    )?;
    // Only one of the two required signatures.
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1a.sign(&rot.bytes, 0)?])) else {
        return Err("a below-threshold rotation was accepted".into());
    };
    assert!(matches!(r, Rejection::MissingSignatures { verified: 1 }));
    Ok(())
}

#[test]
fn rotation_removing_a_non_witness_is_rejected() -> Fallible<()> {
    let (k0, k1, k2, ghost) = (Key::new()?, Key::new()?, Key::new()?, Key::witness()?);
    let icp = genesis(&k0, &k1)?; // no witnesses
    let rot = rotation_witnessed(
        &icp,
        1,
        &k1,
        &k2,
        WitnessChange {
            // falsely claimed prior — the builder accepts, the fold knows better
            prior: vec![prefix_of(&ghost)],
            removals: vec![prefix_of(&ghost)],
            additions: vec![],
            toad: 0,
        },
    )?;
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign(&rot.bytes, 0)?])) else {
        return Err("a rotation cutting a non-witness was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::WitnessSet(WitnessSetError::RemovalNotCurrent)
    ));
    Ok(())
}

#[test]
fn wire_rotation_with_overlapping_cut_and_add_is_rejected() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let (w0, decoy) = (Key::witness()?, Key::witness()?);
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0],
        1,
        vec![],
    )?;
    let rot = overlap_rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k1],
            next: &[&k2],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        &w0,
        &decoy,
    )?;
    let mut wire = rot.clone();
    wire.extend_from_slice(b"-AAB");
    wire.extend_from_slice(k1.sign(&rot, 0)?.to_qb64().as_bytes());
    assert!(matches!(
        EventMessage::parse(&wire, common::message_limits()),
        Err(EventMessageError::Body(CodecError::Deserialize(
            DeserializeError::MemberSet(MemberSetError::CutAddOverlap {
                cuts: "witness removals",
                additions: "witness additions"
            })
        )))
    ));
    Ok(())
}

#[test]
fn rotation_zero_toad_with_a_witness_is_terminal() -> Fallible<()> {
    let (k0, k1, k2, witness) = (Key::new()?, Key::new()?, Key::new()?, Key::witness()?);
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&witness],
        1,
        vec![],
    )?;
    let valid = rotation(
        &icp,
        1,
        RotationKeys {
            reveal: &[&k1],
            next: &[&k2],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange {
            prior: vec![prefix_of(&witness)],
            removals: vec![],
            additions: vec![],
            toad: 1,
        },
    )?;
    let KeriEvent::Rotation(body) = &valid.parsed else {
        return Err("rotation fixture parsed as another event".into());
    };
    let malformed = RotationEvent::new_unchecked(RotationFields {
        prefix: body.prefix().clone(),
        sn: body.sn(),
        said: body.said().clone(),
        prior_event_said: body.prior_event_said().clone(),
        keys: body.keys().to_vec(),
        threshold: body.threshold().clone(),
        next_keys: body.next_keys().to_vec(),
        next_threshold: body.next_threshold().clone(),
        witness_additions: body.witness_additions().to_vec(),
        witness_removals: body.witness_removals().to_vec(),
        witness_threshold: Toad::from_wire(0),
        anchors: body.anchors().to_vec(),
        threshold_form: body.threshold_form(),
    });
    let serialized = malformed.serialize()?;
    let signature = k1.sign(serialized.as_bytes(), 0)?;
    let mut wire = serialized.as_bytes().to_vec();
    wire.extend_from_slice(b"-AAB");
    wire.extend_from_slice(signature.to_qb64().as_bytes());
    let (message, rest) = EventMessage::parse(&wire, common::message_limits())?;
    assert!(rest.is_empty());
    let state = KeyState::incept(
        &icp.receipted(vec![k0.sign(&icp.bytes, 0)?], icp.receipts(&[&witness])?),
    )?;
    assert!(matches!(
        state.ingest(&Signed::from(&message)),
        Err(Rejection::WitnessThresholdZeroWithWitnesses { count: 1 })
    ));
    Ok(())
}

#[test]
fn rotation_adding_an_existing_witness_is_rejected() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let w0 = Key::witness()?;
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0],
        1,
        vec![],
    )?;
    let rot = rotation_witnessed(
        &icp,
        1,
        &k1,
        &k2,
        WitnessChange {
            // falsely claimed empty prior — the builder sees add ∩ {} = ∅ and
            // accepts; the fold knows w0 is already a witness and rejects.
            prior: vec![],
            removals: vec![],
            additions: vec![prefix_of(&w0)],
            toad: 1,
        },
    )?;
    let s0 =
        KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], icp.receipts(&[&w0])?))?;
    let Err(r) = s0.ingest(&rot.signed(vec![k1.sign(&rot.bytes, 0)?])) else {
        return Err("a rotation re-adding a current witness was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::WitnessSet(WitnessSetError::AdditionAlreadyPresent)
    ));
    Ok(())
}

#[test]
fn rotation_with_toad_above_resolved_witness_count_is_rejected() -> Fallible<()> {
    let (k0, k1, k2, w0, decoy) = (
        Key::new()?,
        Key::new()?,
        Key::new()?,
        Key::witness()?,
        Key::witness()?,
    );
    let icp = genesis(&k0, &k1)?; // no witnesses
    let rot = rotation_witnessed(
        &icp,
        1,
        &k1,
        &k2,
        WitnessChange {
            // falsely claimed prior — builder sees {decoy, w0} (toad 2 in
            // bounds), the fold resolves {w0} and rejects.
            prior: vec![prefix_of(&decoy)],
            removals: vec![],
            additions: vec![prefix_of(&w0)],
            toad: 2, // one resolved witness cannot back a TOAD of 2
        },
    )?;
    let Err(r) = seed(&icp, &k0)?.ingest(&rot.signed(vec![k1.sign(&rot.bytes, 0)?])) else {
        return Err("a rotation with TOAD above its resolved witness count was accepted".into());
    };
    assert!(matches!(r, Rejection::WitnessThresholdExceeded { .. }));
    Ok(())
}

// ── Interaction rejections ──────────────────────────────────────────────────

#[test]
fn interaction_with_a_gap_is_out_of_order() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let ixn = interaction(&icp, 5)?; // expected sn 1, not 5
    let Err(r) = seed(&icp, &k0)?.ingest(&ixn.signed(vec![k0.sign(&ixn.bytes, 0)?])) else {
        return Err("an out-of-order interaction was accepted".into());
    };
    assert!(matches!(r, Rejection::OutOfOrder { .. }));
    Ok(())
}

#[test]
fn interaction_with_a_stale_prior_digest_is_rejected() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let ixn1 = interaction(&icp, 1)?;
    let s1 = seed(&icp, &k0)?.ingest(&ixn1.signed(vec![k0.sign(&ixn1.bytes, 0)?]))?;
    // sn 2 is expected, but this event chains onto the genesis SAID, not ixn1's.
    let stale = interaction(&icp, 2)?;
    let Err(r) = s1.ingest(&stale.signed(vec![k0.sign(&stale.bytes, 0)?])) else {
        return Err("a stale-prior interaction was accepted".into());
    };
    assert!(matches!(r, Rejection::PriorDigestMismatch));
    Ok(())
}

#[test]
fn establishment_only_forbids_interaction() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis_config(&k0, &k1, vec![ConfigTrait::EstOnly])?;
    let ixn = interaction(&icp, 1)?;
    let Err(r) = seed(&icp, &k0)?.ingest(&ixn.signed(vec![k0.sign(&ixn.bytes, 0)?])) else {
        return Err("an interaction on an est-only identifier was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::Structural(StructuralError::InteractionOnEstablishmentOnly)
    ));
    Ok(())
}

#[test]
fn interaction_below_threshold_is_missing_signatures() -> Fallible<()> {
    let (k0, k1, k2, next) = (Key::new()?, Key::new()?, Key::new()?, Key::new()?);
    let icp = inception_multi(&[&k0, &k1, &k2], &next, SigningThreshold::Simple(2))?;
    let s0 = KeyState::incept(&icp.signed(icp.sign_all(&[&k0, &k1])?))?;
    let ixn = interaction(&icp, 1)?;
    // Interaction verifies against the current 2-of-3 threshold; one sig is short.
    let Err(r) = s0.ingest(&ixn.signed(vec![k0.sign(&ixn.bytes, 0)?])) else {
        return Err("a below-threshold interaction was accepted".into());
    };
    assert!(matches!(r, Rejection::MissingSignatures { verified: 1 }));
    Ok(())
}

// ── Signature / index rejections ────────────────────────────────────────────

#[test]
fn a_signature_from_the_wrong_key_is_rejected() -> Fallible<()> {
    let (k0, k1, wrong) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let ixn = interaction(&icp, 1)?;
    // Signed by `wrong` but presented at index 0, claiming to be k0:
    // filtered, leaving zero valid signatures.
    let Err(r) = seed(&icp, &k0)?.ingest(&ixn.signed(vec![wrong.sign(&ixn.bytes, 0)?])) else {
        return Err("a signature from the wrong key was accepted".into());
    };
    assert!(matches!(r, Rejection::MissingSignatures { verified: 0 }));
    Ok(())
}

// ── Witness receipt verification ────────────────────────────────────────────
// Semantics pinned from keripy `Kever.valSigsWigsDel` (eventing.py:2735-2799
// at scripts/KERIPY_PIN): receipts verify over the event's raw bytes against
// the witness each index selects in the event's GOVERNING witness set;
// invalid/out-of-range receipts are skipped, duplicates count once, and the
// count of valid distinct receipts must reach the TOAD.

#[test]
fn witnessed_inception_with_sufficient_receipts_is_accepted() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let (w0, w1, w2) = (Key::witness()?, Key::witness()?, Key::witness()?);
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0, &w1, &w2],
        2,
        vec![],
    )?;
    // Receipts from w0 (index 0) and w2 (index 2) — exactly TOAD of them.
    let wigs = vec![w0.sign(&icp.bytes, 0)?, w2.sign(&icp.bytes, 2)?];
    let state = KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], wigs))?;
    assert_eq!(state.witnesses().len(), 3);
    assert_eq!(state.witness_threshold().value(), 2);
    Ok(())
}

#[test]
fn witnessed_inception_below_toad_is_insufficient_receipts() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let (w0, w1) = (Key::witness()?, Key::witness()?);
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0, &w1],
        2,
        vec![],
    )?;
    // One valid receipt under a TOAD of 2.
    let wigs = vec![w0.sign(&icp.bytes, 0)?];
    let Err(r) = KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], wigs)) else {
        return Err("an under-receipted witnessed genesis was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::InsufficientWitnessReceipts {
            valid: 1,
            required: 2
        }
    ));
    Ok(())
}

#[test]
fn duplicate_witness_receipts_count_once() -> Fallible<()> {
    // keripy dedups receipts before counting them against the TOAD
    // (verifySigs `oset` dedup, eventing.py:325): two receipts from the same
    // witness are one witness's agreement.
    let (k0, k1) = (Key::new()?, Key::new()?);
    let (w0, w1) = (Key::witness()?, Key::witness()?);
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0, &w1],
        2,
        vec![],
    )?;
    let wigs = vec![w0.sign(&icp.bytes, 0)?, w0.sign(&icp.bytes, 0)?];
    let Err(r) = KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], wigs)) else {
        return Err("duplicate receipts were double-counted against the TOAD".into());
    };
    assert!(matches!(
        r,
        Rejection::InsufficientWitnessReceipts {
            valid: 1,
            required: 2
        }
    ));
    Ok(())
}

#[test]
fn out_of_range_witness_receipt_index_is_ignored() -> Fallible<()> {
    // keripy SKIPS a receipt whose index addresses no witness rather than
    // rejecting the event (eventing.py:332-334) — it simply never counts.
    let (k0, k1) = (Key::new()?, Key::new()?);
    let w0 = Key::witness()?;
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0],
        1,
        vec![],
    )?;
    let wigs = vec![w0.sign(&icp.bytes, 5)?]; // index 5 in a 1-witness set
    let Err(r) = KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], wigs)) else {
        return Err("an out-of-range receipt index satisfied the TOAD".into());
    };
    assert!(matches!(
        r,
        Rejection::InsufficientWitnessReceipts {
            valid: 0,
            required: 1
        }
    ));

    // …and alongside a valid receipt it is inert, not an error.
    let mixed_wigs = vec![w0.sign(&icp.bytes, 5)?, w0.sign(&icp.bytes, 0)?];
    assert!(KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], mixed_wigs)).is_ok());
    Ok(())
}

#[test]
fn forged_witness_receipt_does_not_count() -> Fallible<()> {
    // A receipt at a valid index but produced by a different key: skipped
    // per keripy (verifySigs keeps only signatures that verify), so the
    // TOAD stays unmet — the exact counts prove it never counted.
    let (k0, k1) = (Key::new()?, Key::new()?);
    let (w0, impostor) = (Key::witness()?, Key::witness()?);
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0],
        1,
        vec![],
    )?;
    let wigs = vec![impostor.sign(&icp.bytes, 0)?];
    let Err(r) = KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], wigs)) else {
        return Err("a forged witness receipt satisfied the TOAD".into());
    };
    assert!(matches!(
        r,
        Rejection::InsufficientWitnessReceipts {
            valid: 0,
            required: 1
        }
    ));
    Ok(())
}

#[test]
fn unwitnessed_event_ignores_stray_receipts() -> Fallible<()> {
    // TOAD 0 (no witnesses) is vacuously satisfied — stray receipts change
    // nothing, and the unwitnessed KEL behavior is exactly as before.
    let (k0, k1, stray) = (Key::new()?, Key::new()?, Key::witness()?);
    let icp = genesis(&k0, &k1)?;
    let wigs = vec![stray.sign(&icp.bytes, 0)?];
    let state = KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], wigs))?;
    assert_eq!(state.witness_threshold().value(), 0);
    Ok(())
}

#[test]
fn rotation_receipt_by_a_cut_witness_does_not_count() -> Fallible<()> {
    // Receipt indices select into the POST-cut/add resolved set (keripy
    // passes `wits = list((witset - cutset) | addset)` into
    // valSigsWigsDel, eventing.py:2624/2390). After cutting w0 for w1, a
    // receipt by w0 at index 0 verifies against w1 — and fails.
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let (w0, w1) = (Key::witness()?, Key::witness()?);
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0],
        1,
        vec![],
    )?;
    let rot = rotation_witnessed(
        &icp,
        1,
        &k1,
        &k2,
        WitnessChange {
            prior: vec![prefix_of(&w0)],
            removals: vec![prefix_of(&w0)],
            additions: vec![prefix_of(&w1)],
            toad: 1,
        },
    )?;
    let s0 =
        KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], icp.receipts(&[&w0])?))?;
    let Err(r) = s0.ingest(&rot.receipted(
        vec![k1.sign(&rot.bytes, 0)?],
        rot.receipts(&[&w0])?, // the CUT witness, not the resolved one
    )) else {
        return Err("a cut witness's receipt satisfied the post-rotation TOAD".into());
    };
    assert!(matches!(
        r,
        Rejection::InsufficientWitnessReceipts {
            valid: 0,
            required: 1
        }
    ));
    Ok(())
}

#[test]
fn rotation_preserves_survivor_order_for_witness_indices() -> Fallible<()> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let (w0, w1, w2, w3) = (
        Key::witness()?,
        Key::witness()?,
        Key::witness()?,
        Key::witness()?,
    );
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0, &w1, &w2],
        2,
        vec![],
    )?;
    let rot = rotation_witnessed(
        &icp,
        1,
        &k1,
        &k2,
        WitnessChange {
            prior: vec![prefix_of(&w0), prefix_of(&w1), prefix_of(&w2)],
            removals: vec![prefix_of(&w1)],
            additions: vec![prefix_of(&w3)],
            toad: 2,
        },
    )?;
    let mut initial = KeyState::incept(&icp.receipted(
        vec![k0.sign(&icp.bytes, 0)?],
        vec![w0.sign(&icp.bytes, 0)?, w2.sign(&icp.bytes, 2)?],
    ))?;
    // The resolved order is [w0, w2, w3]. A valid signature from w2 at
    // index 2 addresses w3 and must not count toward the threshold.
    assert!(matches!(
        initial.ingest_mut(&rot.receipted(
            vec![k1.sign(&rot.bytes, 0)?],
            vec![w0.sign(&rot.bytes, 0)?, w2.sign(&rot.bytes, 2)?],
        )),
        Err(Rejection::InsufficientWitnessReceipts {
            valid: 1,
            required: 2
        })
    ));
    assert_eq!(initial.sn().value(), 0);
    assert_eq!(
        initial.witnesses(),
        &[prefix_of(&w0), prefix_of(&w1), prefix_of(&w2)]
    );
    initial.ingest_mut(&rot.receipted(
        vec![k1.sign(&rot.bytes, 0)?],
        vec![w2.sign(&rot.bytes, 1)?, w3.sign(&rot.bytes, 2)?],
    ))?;
    assert_eq!(
        initial.witnesses(),
        &[prefix_of(&w0), prefix_of(&w2), prefix_of(&w3)]
    );
    Ok(())
}

#[test]
fn witnessed_interaction_requires_receipts() -> Fallible<()> {
    // keripy validates an interaction's receipts against the state's carried
    // witness set and TOAD (ixn branch of Kever.update, eventing.py:2452-2461).
    let (k0, k1) = (Key::new()?, Key::new()?);
    let w0 = Key::witness()?;
    let icp = inception_full(
        &[&k0],
        &[&k1],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[&w0],
        1,
        vec![],
    )?;
    let ixn = interaction(&icp, 1)?;

    let s0 =
        KeyState::incept(&icp.receipted(vec![k0.sign(&icp.bytes, 0)?], icp.receipts(&[&w0])?))?;
    let Err(r) = s0
        .clone()
        .ingest(&ixn.signed(vec![k0.sign(&ixn.bytes, 0)?]))
    else {
        return Err("an unreceipted interaction on a witnessed identifier was accepted".into());
    };
    assert!(matches!(
        r,
        Rejection::InsufficientWitnessReceipts {
            valid: 0,
            required: 1
        }
    ));

    let latest = s0.ingest(&ixn.receipted(vec![k0.sign(&ixn.bytes, 0)?], ixn.receipts(&[&w0])?))?;
    assert_eq!(latest.sn().value(), 1);
    Ok(())
}

#[test]
fn an_out_of_range_signer_index_is_skipped_as_missing_signatures() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = genesis(&k0, &k1)?;
    let ixn = interaction(&icp, 1)?;
    // A single-key state has no signer at index 5: the signature is skipped,
    // leaving zero valid signatures.
    let Err(r) = seed(&icp, &k0)?.ingest(&ixn.signed(vec![k0.sign(&ixn.bytes, 5)?])) else {
        return Err("a signature at an out-of-range index was accepted".into());
    };
    assert!(matches!(r, Rejection::MissingSignatures { verified: 0 }));
    Ok(())
}
