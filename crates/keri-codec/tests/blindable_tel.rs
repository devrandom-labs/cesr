//! Blindable registry events (`rip`, `bup`, `upd`) and BLID commitments.
//!
//! The vectors are keripy-generated (`scripts/keripy_blindable_tel_gen.py`,
//! pin `de59bc7d`): the three event bodies from `regcept`, `blindate` and
//! `update`; `Blinder.makeUUID` blinding factors; `Blinder.blind` blocks with
//! and without key-state bindings; and `Labeler(text=...)` encodings across
//! the code boundaries. Every body round-trips byte-exactly in both
//! directions, every BLID recomputes to the keripy qb64, and every rejection
//! is its exact typed variant.
//!
//! Test names contain `keripy` where they consume keripy fixtures so the
//! nightly differential filter picks them up.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test binary — unwrap/panic documents the failing invariant"
)]

use std::borrow::Cow;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::{Labeler, Noncer, Number};
use cesr::core::version::{Protocol, VersionError};
use cesr::crypto::salt::Salt;
use keri_codec::error::{
    BlidError, BlindableCodecError, CodecError, DeserializeError, SaidError, VersionGrammarError,
};
use keri_codec::{
    BlidCommitment, BlindingSalt, Deserialize, JsonLimits, RevealCandidates, SadCodes, Serialize,
};
use keri_events::{
    BlidAttributeBlock, BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate,
    Identifier, InceptionSequenceError, KeyStateBinding, RegistryUpdateHeader, Said, StateUpdate,
    TransactionDisclosure, TransactionState,
};
use proptest::prelude::*;

const FIXTURE: &str = include_str!("fixtures/keripy_blindable_tel.json");
const LIMITS: JsonLimits = JsonLimits::new(64, 4);

#[derive(Debug, serde::Deserialize)]
struct Fixture {
    issuer: String,
    salt: String,
    registry_nonce: String,
    acdc: String,
    events: Events,
    uuids: Vec<UuidVector>,
    blinders: Vec<BlinderVector>,
    labelers: Vec<LabelerVector>,
}

#[derive(Debug, serde::Deserialize)]
struct Events {
    rip: String,
    bup: String,
    upd: String,
}

#[derive(Debug, serde::Deserialize)]
struct UuidVector {
    sn: u128,
    uuid: String,
}

#[derive(Debug, serde::Deserialize)]
struct BindingVector {
    sn: u128,
    said: String,
}

#[derive(Debug, serde::Deserialize)]
struct BlinderVector {
    sn: u128,
    acdc: String,
    state: String,
    binding: Option<BindingVector>,
    uuid: String,
    state_qb64: String,
    blid: String,
}

#[derive(Debug, serde::Deserialize)]
struct LabelerVector {
    text: String,
    qb64: String,
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).unwrap()
}

fn said(qb64: &str) -> Said<'static> {
    Said::from_matter(
        MatterBuilder::new()
            .from_qualified_base64(qb64.as_bytes().to_vec())
            .unwrap()
            .narrow()
            .unwrap(),
    )
}

fn noncer(qb64: &str) -> Noncer<'static> {
    MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes().to_vec())
        .unwrap()
        .narrow()
        .unwrap()
}

fn state(text: &str) -> Option<TransactionState<'static>> {
    (!text.is_empty()).then(|| TransactionState::new(Cow::Owned(text.to_owned())).unwrap())
}

fn acdc(qb64: &str) -> Option<Said<'static>> {
    (!qb64.is_empty()).then(|| said(qb64))
}

fn binding(vector: &BindingVector) -> KeyStateBinding<'static> {
    if vector.said.is_empty() {
        KeyStateBinding::Placeholder
    } else {
        KeyStateBinding::Event {
            sn: Number::new(vector.sn),
            said: said(&vector.said),
        }
    }
}

fn block(vector: &BlinderVector) -> BlidAttributeBlock<'static> {
    BlidAttributeBlock {
        uuid: noncer(&vector.uuid),
        disclosure: TransactionDisclosure {
            acdc: acdc(&vector.acdc),
            state: state(&vector.state),
        },
        binding: vector.binding.as_ref().map(binding),
    }
}

fn header(fx: &Fixture, sn: u128, prior: &str, datetime: &str) -> RegistryUpdateHeader<'static> {
    let rip = BlindableTelEvent::deserialize(fx.events.rip.as_bytes(), LIMITS).unwrap();
    RegistryUpdateHeader {
        said: said("EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        registry: rip.said().clone(),
        sn: Number::new(sn),
        prior: said(prior),
        datetime: Cow::Owned(datetime.to_owned()),
    }
}

/// Replace `from` with `to` in a keripy body, re-dummy `d` and re-saidify,
/// so the forged body reaches the lift with a valid SAID.
fn forge(raw: &str, from: &str, to: &str) -> Vec<u8> {
    let start = raw.find("\"d\":\"").unwrap() + 5;
    let mut dummied = raw.to_owned();
    dummied.replace_range(start..start + 44, &"#".repeat(44));
    let mut forged = dummied.replacen(from, to, 1).into_bytes();
    let codes = SadCodes::from_pairs(&[("d", DigestCode::Blake3_256)]).unwrap();
    codes.saidify(&mut forged).unwrap();
    forged
}

#[test]
fn keripy_bodies_round_trip_byte_exactly() {
    let fx = fixture();
    for raw in [&fx.events.rip, &fx.events.bup, &fx.events.upd] {
        let event = BlindableTelEvent::deserialize(raw.as_bytes(), LIMITS).unwrap();
        let serialized = event.serialize().unwrap();
        assert_eq!(serialized.as_bytes(), raw.as_bytes());
        assert_eq!(serialized.said(), event.said());
    }
}

#[test]
fn keripy_bodies_lift_to_their_exact_fields() {
    let fx = fixture();
    let rip = BlindableTelEvent::deserialize(fx.events.rip.as_bytes(), LIMITS).unwrap();
    let BlindableTelEvent::Inception(inception) = &rip else {
        panic!("rip lifted to {rip:?}");
    };
    assert_eq!(inception.uuid().to_qb64(), fx.registry_nonce);
    let Identifier::SelfAddressing(issuer) = inception.issuer() else {
        panic!("issuer {:?}", inception.issuer());
    };
    assert_eq!(issuer.to_qb64(), fx.issuer);
    assert_eq!(inception.datetime(), "2026-10-01T00:00:00.000000+00:00");
    assert_eq!(rip.sn(), Number::new(0));

    let bup = BlindableTelEvent::deserialize(fx.events.bup.as_bytes(), LIMITS).unwrap();
    let BlindableTelEvent::BlindedUpdate(blinded) = &bup else {
        panic!("bup lifted to {bup:?}");
    };
    assert_eq!(blinded.header().registry, *rip.said());
    assert_eq!(blinded.header().prior, *rip.said());
    assert_eq!(blinded.header().sn, Number::new(1));
    assert_eq!(blinded.blid().to_qb64(), fx.blinders[3].blid);

    let upd = BlindableTelEvent::deserialize(fx.events.upd.as_bytes(), LIMITS).unwrap();
    let BlindableTelEvent::Update(update) = &upd else {
        panic!("upd lifted to {upd:?}");
    };
    assert_eq!(update.header().prior, *bup.said());
    assert_eq!(update.header().sn, Number::new(2));
    assert_eq!(update.disclosure().acdc, Some(said(&fx.acdc)));
    assert_eq!(update.disclosure().state, state("revoked"));
}

#[test]
fn keripy_bodies_build_from_typed_events() {
    let fx = fixture();
    let rip = BlindableTelEvent::Inception(BlindableRegistryInception::new(
        said("EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        noncer(&fx.registry_nonce),
        Identifier::SelfAddressing(said(&fx.issuer)),
        Cow::Borrowed("2026-10-01T00:00:00.000000+00:00"),
    ));
    let rip_bytes = rip.serialize().unwrap();
    assert_eq!(rip_bytes.as_bytes(), fx.events.rip.as_bytes());

    let rip_said = rip_bytes.said().to_qb64();
    let bup = BlindableTelEvent::BlindedUpdate(
        BlindedStateUpdate::new(
            header(&fx, 1, &rip_said, "2026-10-01T00:00:01.000000+00:00"),
            said(&fx.blinders[3].blid),
        )
        .unwrap(),
    );
    let bup_bytes = bup.serialize().unwrap();
    assert_eq!(bup_bytes.as_bytes(), fx.events.bup.as_bytes());

    let upd = BlindableTelEvent::Update(
        StateUpdate::new(
            header(
                &fx,
                2,
                &bup_bytes.said().to_qb64(),
                "2026-10-01T00:00:02.000000+00:00",
            ),
            TransactionDisclosure {
                acdc: Some(said(&fx.acdc)),
                state: state("revoked"),
            },
        )
        .unwrap(),
    );
    assert_eq!(
        upd.serialize().unwrap().as_bytes(),
        fx.events.upd.as_bytes()
    );
}

#[test]
fn keripy_labeler_text_vectors() {
    for vector in fixture().labelers {
        let labeler = Labeler::from_text(&vector.text).unwrap();
        assert_eq!(
            labeler.to_qb64(),
            vector.qb64,
            "{:?}",
            vector.text.get(..20)
        );
        assert_eq!(labeler.text().unwrap(), vector.text.as_str());
    }
}

#[test]
fn keripy_blinding_factors_stretch_the_salt_along_hex_sn() {
    let fx = fixture();
    let salt = Salt::from_qb64(&fx.salt).unwrap();
    let blinding = BlindingSalt::new(&salt);
    assert_eq!(
        fx.uuids.iter().map(|vector| vector.sn).collect::<Vec<_>>(),
        [1, 2, 15, 16, 255]
    );
    for vector in &fx.uuids {
        assert_eq!(
            blinding.uuid(Number::new(vector.sn)).unwrap().to_qb64(),
            vector.uuid,
            "sn {}",
            vector.sn
        );
    }
}

/// `BlindingSalt::blind` derives the block keripy's `Blinder.blind` builds
/// at each sequence number: the same blinding factor, disclosure and
/// binding, hashing to keripy's BLID.
#[test]
fn keripy_blinding_salt_blinds_every_block() {
    let fx = fixture();
    let salt = Salt::from_qb64(&fx.salt).unwrap();
    let blinding = BlindingSalt::new(&salt);
    assert_eq!(fx.blinders.len(), 9);
    for vector in &fx.blinders {
        let blinded = blinding
            .blind(
                Number::new(vector.sn),
                TransactionDisclosure {
                    acdc: acdc(&vector.acdc),
                    state: state(&vector.state),
                },
                vector.binding.as_ref().map(binding),
            )
            .unwrap();
        assert_eq!(blinded, block(vector), "sn {}", vector.sn);
        assert_eq!(blinded.uuid.to_qb64(), vector.uuid, "sn {}", vector.sn);
        assert_eq!(
            blinded.blid(DigestCode::Blake3_256).unwrap().to_qb64(),
            vector.blid,
            "sn {} state {:?}",
            vector.sn,
            vector.state
        );
    }
}

#[test]
fn keripy_blids_recompute_and_verify() {
    let fx = fixture();
    for vector in &fx.blinders {
        let block = block(vector);
        assert_eq!(
            Labeler::from_text(&vector.state).unwrap().to_qb64(),
            vector.state_qb64
        );
        assert_eq!(
            block.blid(DigestCode::Blake3_256).unwrap().to_qb64(),
            vector.blid,
            "sn {} state {:?}",
            vector.sn,
            vector.state
        );
        block.verify_blid(&said(&vector.blid)).unwrap();
    }
}

#[test]
fn keripy_bup_blid_reveals_through_its_attribute_block() {
    let fx = fixture();
    let bup = BlindableTelEvent::deserialize(fx.events.bup.as_bytes(), LIMITS).unwrap();
    let BlindableTelEvent::BlindedUpdate(blinded) = &bup else {
        panic!("bup lifted to {bup:?}");
    };
    let candidates = RevealCandidates {
        acdc: Some(said(&fx.acdc)),
        states: vec![state("revoked").unwrap(), state("issued").unwrap()],
        bindings: None,
    };
    let revealed = candidates
        .unblind(blinded.blid(), &noncer(&fx.blinders[3].uuid))
        .unwrap();
    assert_eq!(revealed, block(&fx.blinders[3]));
    revealed.verify_blid(blinded.blid()).unwrap();
}

#[test]
fn keripy_unblind_tries_placeholders_and_bindings() {
    let fx = fixture();
    let placeholder = &fx.blinders[0];
    let unbound = RevealCandidates {
        acdc: Some(said(&fx.acdc)),
        states: vec![state("issued").unwrap()],
        bindings: None,
    }
    .unblind(&said(&placeholder.blid), &noncer(&placeholder.uuid))
    .unwrap();
    assert_eq!(unbound, block(placeholder));

    let bound = &fx.blinders[7];
    let bound_said = said(&bound.binding.as_ref().unwrap().said);
    let bound_found = RevealCandidates {
        acdc: Some(said(&fx.acdc)),
        states: vec![state("issued").unwrap()],
        bindings: Some(vec![KeyStateBinding::Event {
            sn: Number::new(5),
            said: bound_said,
        }]),
    }
    .unblind(&said(&bound.blid), &noncer(&bound.uuid))
    .unwrap();
    assert_eq!(bound_found, block(bound));
}

#[test]
fn keripy_unblind_without_the_state_finds_no_candidate() {
    let fx = fixture();
    let target = &fx.blinders[3];
    let error = RevealCandidates {
        acdc: Some(said(&fx.acdc)),
        states: vec![state("revoked").unwrap()],
        bindings: None,
    }
    .unblind(&said(&target.blid), &noncer(&target.uuid))
    .unwrap_err();
    let BlidError::NoCandidate { blid } = error else {
        panic!("expected NoCandidate, got {error:?}");
    };
    assert_eq!(blid, target.blid);
}

#[test]
fn keripy_tampered_blocks_fail_with_the_exact_mismatch() {
    let fx = fixture();
    let target = &fx.blinders[3];
    let claimed = said(&target.blid);
    let honest = block(target);
    let tampered = [
        BlidAttributeBlock {
            uuid: noncer(&fx.uuids[1].uuid),
            ..honest.clone()
        },
        BlidAttributeBlock {
            disclosure: TransactionDisclosure {
                state: state("revoked"),
                ..honest.disclosure.clone()
            },
            ..honest.clone()
        },
        BlidAttributeBlock {
            disclosure: TransactionDisclosure {
                acdc: None,
                ..honest.disclosure.clone()
            },
            ..honest.clone()
        },
        BlidAttributeBlock {
            binding: Some(KeyStateBinding::Placeholder),
            ..honest.clone()
        },
    ];
    for block in tampered {
        let computed = block.blid(DigestCode::Blake3_256).unwrap().to_qb64();
        let error = block.verify_blid(&claimed).unwrap_err();
        let BlidError::Mismatch {
            claimed: reported,
            computed: recomputed,
        } = error
        else {
            panic!("expected Mismatch, got {error:?}");
        };
        assert_eq!(reported, target.blid);
        assert_eq!(recomputed, computed);
        assert_ne!(recomputed, target.blid);
    }
}

#[test]
fn keripy_rip_off_sequence_zero_is_rejected() {
    let fx = fixture();
    let forged = forge(&fx.events.rip, "\"n\":\"0\"", "\"n\":\"1\"");
    let error = BlindableTelEvent::deserialize(&forged, LIMITS).unwrap_err();
    assert!(
        matches!(
            error,
            CodecError::Deserialize(DeserializeError::TelSequenceDomain { ilk: "rip", sn: 1 })
        ),
        "{error:?}"
    );
}

#[test]
fn keripy_updates_at_sequence_zero_are_rejected() {
    let fx = fixture();
    for raw in [&fx.events.bup, &fx.events.upd] {
        let sn = if raw.contains("\"t\":\"bup\"") {
            "1"
        } else {
            "2"
        };
        let forged = forge(raw, &format!("\"n\":\"{sn}\""), "\"n\":\"0\"");
        let error = BlindableTelEvent::deserialize(&forged, LIMITS).unwrap_err();
        assert!(
            matches!(
                error,
                CodecError::Blindable(BlindableCodecError::InceptionSequence(
                    InceptionSequenceError
                ))
            ),
            "{error:?}"
        );
    }
}

#[test]
fn keripy_non_canonical_sequence_numbers_are_rejected() {
    let fx = fixture();
    for wire in ["01", "A", "+1", ""] {
        let forged = forge(&fx.events.bup, "\"n\":\"1\"", &format!("\"n\":\"{wire}\""));
        let error = BlindableTelEvent::deserialize(&forged, LIMITS).unwrap_err();
        assert!(
            matches!(
                error,
                CodecError::Deserialize(DeserializeError::NonCanonical { .. })
            ),
            "{wire:?}: {error:?}"
        );
    }
}

#[test]
fn keripy_tampered_body_fails_said_verification() {
    let fx = fixture();
    let tampered = fx.events.upd.replacen("revoked", "Revoked", 1);
    let error = BlindableTelEvent::deserialize(tampered.as_bytes(), LIMITS).unwrap_err();
    assert!(
        matches!(error, CodecError::Said(SaidError::SaidMismatch { .. })),
        "{error:?}"
    );
}

#[test]
fn keripy_foreign_versions_are_rejected() {
    let fx = fixture();
    let keri = fx.events.rip.replacen("ACDCCAACAA", "KERICAACAA", 1);
    let foreign = BlindableTelEvent::deserialize(keri.as_bytes(), LIMITS).unwrap_err();
    assert!(
        matches!(
            foreign,
            CodecError::Version(VersionGrammarError::UnsupportedProtocolVersion {
                protocol: Protocol::Keri,
                major: 2,
                minor: 0,
            })
        ),
        "{foreign:?}"
    );
    let minor = fx.events.rip.replacen("ACDCCAACAA", "ACDCCABCAA", 1);
    let unsupported = BlindableTelEvent::deserialize(minor.as_bytes(), LIMITS).unwrap_err();
    assert!(
        matches!(
            unsupported,
            CodecError::Version(VersionGrammarError::UnsupportedProtocolVersion {
                protocol: Protocol::Acdc,
                major: 2,
                minor: 1,
            })
        ),
        "{unsupported:?}"
    );
    let genus = fx.events.rip.replacen("ACDCCAACAA", "ACDCCAACAB", 1);
    let unknown_genus = BlindableTelEvent::deserialize(genus.as_bytes(), LIMITS).unwrap_err();
    assert!(
        matches!(
            unknown_genus,
            CodecError::Version(VersionGrammarError::UnsupportedGenusVersion {
                major: 2,
                minor: 1
            })
        ),
        "{unknown_genus:?}"
    );
    let cbor = fx.events.rip.replacen("CAAJSON", "CAACBOR", 1);
    let non_json = BlindableTelEvent::deserialize(cbor.as_bytes(), LIMITS).unwrap_err();
    let CodecError::Version(VersionGrammarError::InvalidVersionString(message)) = &non_json else {
        panic!("expected InvalidVersionString, got {non_json:?}");
    };
    assert_eq!(message, "expected JSON, got CBOR");
}

/// Every proper prefix of a keripy body is rejected by the one error its
/// cut position selects: no head, a version string cut short, a cut version
/// string long enough to read as a V1 frame (the grammar `VersionField`
/// reports a malformed field against), or a declared size the prefix does
/// not have.
#[test]
fn keripy_every_truncation_is_its_exact_typed_error() {
    const HEAD: &str = "{\"v\":\"";
    const V1_FRAME: usize = 17;
    const V2_FRAME: usize = 19;
    let fx = fixture();
    for raw in [&fx.events.rip, &fx.events.bup, &fx.events.upd] {
        for end in 0..raw.len() {
            let prefix = &raw.as_bytes()[..end];
            let error = BlindableTelEvent::deserialize(prefix, LIMITS).unwrap_err();
            let version_bytes = end.saturating_sub(HEAD.len());
            let expected = if end < HEAD.len() {
                matches!(
                    &error,
                    CodecError::Deserialize(DeserializeError::NonCanonical {
                        offset: 0,
                        expected: HEAD,
                        found,
                    }) if *found == prefix.first().copied()
                )
            } else if version_bytes < V1_FRAME {
                matches!(
                    &error,
                    CodecError::Version(VersionGrammarError::Version(VersionError::Truncated {
                        needed,
                    })) if *needed == V1_FRAME - version_bytes
                )
            } else if version_bytes < V2_FRAME {
                matches!(
                    &error,
                    CodecError::Version(VersionGrammarError::Version(VersionError::UnknownKind {
                        found,
                    })) if found == b"ACAA"
                )
            } else {
                matches!(
                    &error,
                    CodecError::Version(VersionGrammarError::InvalidVersionString(message))
                        if *message == format!(
                            "version string size {} does not match actual size {end}",
                            raw.len()
                        )
                )
            };
            assert!(expected, "cut at {end}: {error:?}");
        }
    }
}

#[test]
fn placeholder_disclosures_round_trip_as_none() {
    let fx = fixture();
    let upd = BlindableTelEvent::Update(
        StateUpdate::new(
            header(
                &fx,
                u128::from(u64::MAX),
                &fx.acdc,
                "2026-10-01T00:00:02.000000+00:00",
            ),
            TransactionDisclosure {
                acdc: None,
                state: None,
            },
        )
        .unwrap(),
    );
    let bytes = upd.serialize().unwrap();
    let text = std::str::from_utf8(bytes.as_bytes()).unwrap();
    assert!(text.ends_with(",\"td\":\"\",\"ts\":\"\"}"), "{text}");
    let reparsed = BlindableTelEvent::deserialize(bytes.as_bytes(), LIMITS).unwrap();
    let BlindableTelEvent::Update(update) = &reparsed else {
        panic!("{reparsed:?}");
    };
    assert_eq!(update.disclosure().acdc, None);
    assert_eq!(update.disclosure().state, None);
    assert_eq!(reparsed.serialize().unwrap().as_bytes(), bytes.as_bytes());
}

proptest! {
    #[test]
    fn updates_round_trip(
        sn in prop_oneof![Just(1u128), Just(2), Just(u128::MAX - 1), Just(u128::MAX), 1u128..],
        text in "[ !#-\\[\\]-~é]{0,40}",
        blinded in any::<bool>(),
    ) {
        let fx = fixture();
        let header = header(&fx, sn, &fx.acdc, "2026-10-01T00:00:03.000000+00:00");
        let event = if blinded {
            BlindableTelEvent::BlindedUpdate(
                BlindedStateUpdate::new(header, said(&fx.blinders[0].blid)).unwrap(),
            )
        } else {
            BlindableTelEvent::Update(
                StateUpdate::new(
                    header,
                    TransactionDisclosure { acdc: acdc(&fx.acdc), state: state(&text) },
                )
                .unwrap(),
            )
        };
        let bytes = event.serialize().unwrap();
        let reparsed = BlindableTelEvent::deserialize(bytes.as_bytes(), LIMITS).unwrap();
        prop_assert_eq!(reparsed.said(), bytes.said());
        prop_assert_eq!(reparsed.sn(), Number::new(sn));
        let reserialized = reparsed.serialize().unwrap();
        prop_assert_eq!(reserialized.as_bytes(), bytes.as_bytes());
    }

    #[test]
    fn state_text_changes_the_blid(
        text in "[ -~é]{1,40}",
        other in "[ -~é]{1,40}",
    ) {
        prop_assume!(text != other);
        let fx = fixture();
        let block = |value: &str| BlidAttributeBlock {
            uuid: noncer(&fx.blinders[0].uuid),
            disclosure: TransactionDisclosure { acdc: None, state: state(value) },
            binding: None,
        };
        let honest = block(&text).blid(DigestCode::Blake3_256).unwrap();
        block(&text).verify_blid(&honest).unwrap();
        let tampered = block(&other).verify_blid(&honest);
        prop_assert!(matches!(tampered, Err(BlidError::Mismatch { .. })), "{:?}", tampered);
    }
}
