//! KERI 2.00 JSON key events: the 19-byte `KERICAACAAJSON<size>.` version
//! string, and rot/drt carrying `c` between `ba` and `a`.
//!
//! keripy is the oracle: `scripts/keripy_keri20_gen.py` (pin
//! v2.0.0.dev5-1030-gde59bc7d) serializes an icp -> rot -> ixn KEL as
//! KERI 2.00 JSON, signs it, frames it with CESR genus 2.00 counters, and
//! folds it through its own `Kever`. It does the same for a delegated KEL
//! (`delegated`): a delegator and its delegate's dip -> drt -> ixn -> drt,
//! through one `Kevery`. These tests read those bytes, rebuild them from
//! scratch with the builders, fold them into key state, and assert every
//! rejection as its exact typed variant.
//!
//! The plain KEL's rotation declares `EO`, which the KERI specification
//! reserves for inceptions; `rotation_traits.rs` owns what the fold makes
//! of that. The delegated KEL's rotations declare `RB` and `NRB`, the
//! traits a rotation may carry, so it folds end to end to keripy's state.
//!
//! Test names contain `keripy` where they consume keripy fixtures so the
//! nightly differential filter picks them up.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    reason = "integration test binary — unwrap documents the failing invariant"
)]

use std::error::Error;
use std::sync::LazyLock;

use bytes::{Bytes, BytesMut};
use cesr::core::indexer::IndexerBuilder;
use cesr::core::matter::MatterPart;
use cesr::core::matter::error::ParsingError;
use cesr::core::primitives::Siger;
use cesr::core::version::{
    CesrVersion, Protocol, SerializationKind, VersionError, VersionString, VersionStringV2,
};
use cesr_stream::error::ParseError;
use cesr_stream::scanner::{
    CesrStreamScanner, FinalStep, FrameKind, FrameRejectReason, FrameWorkLimits,
};
use cesr_stream::{CesrEncode, CesrGroup, V2};
use keri::{AnchoredDelegation, DelegationEvidence, KeyState, KeyStateSnapshot, Signed};
use keri_codec::{
    CesrFrameLimits, CodecError, DelegatedInceptionBuilder, DelegatedRotationBuilder, Deserialize,
    DeserializeError, InceptionBuilder, InteractionBuilder, JsonLimits, ParsedCesrFrame,
    ParsedFrameError, RotationBuilder, SaidError, Serialize, VersionGrammarError,
};
use keri_events::{
    ConfigTrait, Identifier, InceptionEvent, InteractionEvent, KeriEvent, ProtocolGenusVersion,
    Receipt, RotationEvent, RotationRevision, TelEvent,
};
use serde_json::Value;

type Fallible<T> = Result<T, Box<dyn Error>>;

const KERIPY_KERI20_KEL: &[u8] = include_bytes!("fixtures/keripy_keri20_kel_signed.cesr");

/// `scripts/keripy_keri20_gen.py`'s summary of the same KEL: bodies, SAIDs,
/// signatures and keripy's folded key state.
static KERIPY: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("fixtures/keripy_keri20_kel.json")).unwrap()
});

fn keripy_str(pointer: &str) -> &'static str {
    KERIPY.pointer(pointer).and_then(Value::as_str).unwrap()
}

fn icp_body() -> &'static str {
    keripy_str("/bodies/0")
}

fn rot_body() -> &'static str {
    keripy_str("/bodies/1")
}

fn ixn_body() -> &'static str {
    keripy_str("/bodies/2")
}

fn said_qb64(sn: usize) -> &'static str {
    keripy_str(&format!("/saids/{sn}"))
}

fn signature(sn: usize) -> &'static str {
    keripy_str(&format!("/signatures/{sn}"))
}

fn prefix_qb64() -> &'static str {
    keripy_str("/final_state/prefix_qb64")
}

const WORK: FrameWorkLimits = FrameWorkLimits {
    max_body_bytes: 1 << 20,
    max_attachment_bytes: 1 << 20,
    max_attachment_groups: 64,
    max_signatures: 256,
    max_nesting_depth: 4,
};

const fn json() -> JsonLimits {
    JsonLimits::new(4096, 64)
}

const fn limits() -> CesrFrameLimits {
    CesrFrameLimits::new(WORK, json())
}

fn split_genus_2_frames(mut stream: &[u8]) -> Fallible<Vec<&[u8]>> {
    let mut frames = Vec::new();
    while !stream.is_empty() {
        let FinalStep::Complete { frame, consumed } =
            CesrStreamScanner::with_genus(WORK, CesrVersion::V2)
                .into_eof()
                .scan(stream)
        else {
            return Err("fixture frame did not complete".into());
        };
        assert_eq!(frame.kind(), FrameKind::Message);
        let (wire, rest) = stream.split_at(consumed.get());
        frames.push(wire);
        stream = rest;
    }
    Ok(frames)
}

/// `body` with its `v` field replaced by `version` rendered at the body's
/// own length — a declaration consistent with the bytes, so only the
/// version-field rule under test can reject it.
fn redeclared(body: &str, version: impl Fn(u32) -> Fallible<String>) -> Fallible<Vec<u8>> {
    let mut bytes = body.as_bytes().to_vec();
    let rendered = version(u32::try_from(bytes.len())?)?;
    bytes.splice(6..25, rendered.into_bytes());
    Ok(bytes)
}

fn v2(
    proto: Protocol,
    proto_minor: u16,
    genus_minor: u16,
    kind: SerializationKind,
) -> impl Fn(u32) -> Fallible<String> {
    move |size| Ok(VersionStringV2::new(proto, proto_minor, genus_minor, kind, size)?.to_str())
}

#[test]
fn keripy_keri20_bodies_decode_and_reencode_byte_identically() -> Fallible<()> {
    for (sn, body) in [icp_body(), rot_body(), ixn_body()].into_iter().enumerate() {
        let event = KeriEvent::deserialize(body.as_bytes(), json())?;
        assert_eq!(event.protocol(), ProtocolGenusVersion::Keri20);
        assert_eq!(event.said().to_qb64(), said_qb64(sn));
        let reencoded = event.serialize()?;
        assert_eq!(reencoded.as_bytes(), body.as_bytes());
        assert_eq!(reencoded.said().to_qb64(), said_qb64(sn));
    }
    let rotation = RotationEvent::deserialize(rot_body().as_bytes(), json())?;
    assert_eq!(
        rotation.revision(),
        &RotationRevision::Keri20 {
            config: vec![ConfigTrait::EstOnly]
        }
    );
    assert_eq!(rotation.config(), [ConfigTrait::EstOnly].as_slice());
    Ok(())
}

#[test]
fn builders_reproduce_keripy_keri20_bodies() -> Fallible<()> {
    let icp = InceptionEvent::deserialize(icp_body().as_bytes(), json())?;
    let rot = RotationEvent::deserialize(rot_body().as_bytes(), json())?;

    let built_icp = InceptionBuilder::new()
        .keys(icp.keys().to_vec())
        .next_keys(icp.next_keys().to_vec())
        .protocol(ProtocolGenusVersion::Keri20)
        .build()?;
    assert_eq!(built_icp.as_bytes(), icp_body().as_bytes());
    let prefix = built_icp.identifier().ok_or("self-addressing prefix")?;

    let built_rot = RotationBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(built_icp.said().clone())
        .keys(rot.keys().to_vec())
        .prior_witnesses(vec![])
        .next_keys(rot.next_keys().to_vec())
        .revision(RotationRevision::Keri20 {
            config: vec![ConfigTrait::EstOnly],
        })
        .build()?;
    assert_eq!(built_rot.as_bytes(), rot_body().as_bytes());

    let built_ixn = InteractionBuilder::new()
        .prefix(prefix)
        .prior_event_said(built_rot.said().clone())
        .sn(2)
        .protocol(ProtocolGenusVersion::Keri20)
        .build()?;
    assert_eq!(built_ixn.as_bytes(), ixn_body().as_bytes());
    Ok(())
}

#[test]
fn the_said_commits_to_the_protocol_version() -> Fallible<()> {
    let icp = InceptionEvent::deserialize(icp_body().as_bytes(), json())?;
    let keri10 = InceptionBuilder::new()
        .keys(icp.keys().to_vec())
        .next_keys(icp.next_keys().to_vec())
        .build()?;
    assert_eq!(&keri10.as_bytes()[..24], br#"{"v":"KERI10JSON00012b_""#);
    assert_eq!(
        InceptionEvent::deserialize(keri10.as_bytes(), json())?.protocol(),
        ProtocolGenusVersion::Keri10
    );
    assert_ne!(keri10.said(), icp.said());
    Ok(())
}

#[test]
fn keripy_keri20_kel_frames_in_genus_2_and_seeds_keripy_key_state() -> Fallible<()> {
    let frames = split_genus_2_frames(KERIPY_KERI20_KEL)?
        .into_iter()
        .map(|wire| {
            ParsedCesrFrame::parse_with_genus(
                Bytes::copy_from_slice(wire),
                limits(),
                CesrVersion::V2,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(frames.len(), 3);
    for (sn, (frame, body)) in frames
        .iter()
        .zip([icp_body(), rot_body(), ixn_body()])
        .enumerate()
    {
        assert_eq!(frame.protocol(), ProtocolGenusVersion::Keri20);
        assert_eq!(frame.genus(), CesrVersion::V2);
        assert_eq!(frame.body(), body.as_bytes());
        let sigs: Vec<String> = frame.controller_sigs().iter().map(Siger::to_qb64).collect();
        assert_eq!(sigs, [signature(sn)]);
        assert!(frame.witness_sigs().is_empty());
    }

    // The fold stops at the inception: the rotation after it declares `EO`
    // (see the module docs).
    let genesis = frames.first().ok_or("empty KEL fixture")?;
    let state = KeyState::incept(&Signed::from(genesis))?;
    let Identifier::SelfAddressing(prefix) = state.prefix() else {
        return Err("expected a self-addressing prefix".into());
    };
    assert_eq!(prefix.to_qb64(), prefix_qb64());
    assert_eq!(state.sn().value(), 0);
    assert_eq!(state.latest_said().to_qb64(), said_qb64(0));
    Ok(())
}

// ── The delegated KERI 2.00 KEL ─────────────────────────────────────────────

const DELEGATOR: &str = "delegator";
const DELEGATE: &str = "delegate";

fn delegated_list(role: &str, field: &str) -> &'static [Value] {
    KERIPY
        .pointer(&format!("/delegated/{role}/{field}"))
        .and_then(Value::as_array)
        .unwrap()
}

fn delegated_bodies(role: &str) -> Vec<&'static str> {
    delegated_list(role, "bodies")
        .iter()
        .map(|body| body.as_str().unwrap())
        .collect()
}

fn delegated_events(role: &str) -> Fallible<Vec<KeriEvent<'static>>> {
    delegated_bodies(role)
        .into_iter()
        .map(|body| Ok(KeriEvent::deserialize(body.as_bytes(), json())?))
        .collect()
}

/// keripy's one controller signature per event, as wire-shaped sigers.
fn delegated_sigers(role: &str) -> Fallible<Vec<Siger<'static>>> {
    delegated_list(role, "signatures")
        .iter()
        .map(|sigs| {
            let qb64 = sigs.pointer("/0").and_then(Value::as_str).unwrap();
            let (indexer, _) = IndexerBuilder::new().from_qb64(qb64.as_bytes())?;
            Ok(Siger::new(indexer))
        })
        .collect()
}

fn delegated_final(role: &str, field: &str) -> &'static Value {
    KERIPY
        .pointer(&format!("/delegated/{role}/final_state/{field}"))
        .unwrap()
}

fn identifier_qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

fn assert_keripy_final_state(state: &KeyState<'_>, role: &str) {
    assert_eq!(
        Value::from(identifier_qb64(state.prefix())),
        *delegated_final(role, "prefix_qb64")
    );
    assert_eq!(
        Value::from(u64::try_from(state.sn().value()).unwrap()),
        *delegated_final(role, "sn")
    );
    assert_eq!(
        Value::from(state.latest_said().to_qb64()),
        *delegated_final(role, "latest_said_qb64")
    );
    let keys: Vec<Value> = state
        .keys()
        .iter()
        .map(|key| Value::from(key.to_qb64()))
        .collect();
    assert_eq!(Value::from(keys), *delegated_final(role, "keys_qb64"));
    assert_eq!(
        state
            .delegator()
            .map_or(Value::Null, |delegator| Value::from(identifier_qb64(
                delegator
            ))),
        *delegated_final(role, "delegator_qb64")
    );
}

#[test]
fn keripy_keri20_delegated_bodies_decode_and_reencode_byte_identically() -> Fallible<()> {
    for role in [DELEGATOR, DELEGATE] {
        for (body, event) in delegated_bodies(role).iter().zip(delegated_events(role)?) {
            assert_eq!(event.protocol(), ProtocolGenusVersion::Keri20);
            assert_eq!(event.serialize()?.as_bytes(), body.as_bytes());
        }
    }

    let delegate = delegated_events(DELEGATE)?;
    let [
        KeriEvent::DelegatedInception(dip),
        KeriEvent::DelegatedRotation(registrar),
        KeriEvent::Interaction(_),
        KeriEvent::DelegatedRotation(witnessed),
    ] = delegate.as_slice()
    else {
        return Err("expected dip, drt, ixn, drt".into());
    };
    assert_eq!(
        Value::from(identifier_qb64(dip.delegator())),
        *delegated_final(DELEGATOR, "prefix_qb64")
    );
    assert_eq!(dip.inception().config(), [].as_slice());
    assert_eq!(
        registrar.rotation().revision(),
        &RotationRevision::Keri20 {
            config: vec![ConfigTrait::RegistrarBackers]
        }
    );
    assert_eq!(
        witnessed.rotation().revision(),
        &RotationRevision::Keri20 {
            config: vec![ConfigTrait::NoRegistrarBackers]
        }
    );
    let bodies = delegated_bodies(DELEGATE);
    assert!(bodies[1].ends_with(r#""bt":"0","br":[],"ba":[],"c":["RB"],"a":[]}"#));
    assert!(bodies[3].ends_with(r#""bt":"0","br":[],"ba":[],"c":["NRB"],"a":[]}"#));
    Ok(())
}

#[test]
fn builders_reproduce_keripy_keri20_delegated_bodies() -> Fallible<()> {
    let bodies = delegated_bodies(DELEGATE);
    let delegate = delegated_events(DELEGATE)?;
    let [
        KeriEvent::DelegatedInception(dip),
        KeriEvent::DelegatedRotation(registrar),
        KeriEvent::Interaction(_),
        KeriEvent::DelegatedRotation(witnessed),
    ] = delegate.as_slice()
    else {
        return Err("expected dip, drt, ixn, drt".into());
    };

    let built_dip = DelegatedInceptionBuilder::new(dip.delegator().clone())
        .keys(dip.inception().keys().to_vec())
        .next_keys(dip.inception().next_keys().to_vec())
        .protocol(ProtocolGenusVersion::Keri20)
        .build()?;
    assert_eq!(built_dip.as_bytes(), bodies[0].as_bytes());
    let prefix = built_dip.identifier().ok_or("self-addressing prefix")?;

    let built_registrar = DelegatedRotationBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(built_dip.said().clone())
        .keys(registrar.rotation().keys().to_vec())
        .prior_witnesses(vec![])
        .next_keys(registrar.rotation().next_keys().to_vec())
        .revision(RotationRevision::Keri20 {
            config: vec![ConfigTrait::RegistrarBackers],
        })
        .build()?;
    assert_eq!(built_registrar.as_bytes(), bodies[1].as_bytes());

    let built_ixn = InteractionBuilder::new()
        .prefix(prefix.clone())
        .prior_event_said(built_registrar.said().clone())
        .sn(2)
        .protocol(ProtocolGenusVersion::Keri20)
        .build()?;
    assert_eq!(built_ixn.as_bytes(), bodies[2].as_bytes());

    let built_witnessed = DelegatedRotationBuilder::new()
        .prefix(prefix)
        .prior_event_said(built_ixn.said().clone())
        .keys(witnessed.rotation().keys().to_vec())
        .prior_witnesses(vec![])
        .sn(3)
        .next_keys(witnessed.rotation().next_keys().to_vec())
        .revision(RotationRevision::Keri20 {
            config: vec![ConfigTrait::NoRegistrarBackers],
        })
        .build()?;
    assert_eq!(built_witnessed.as_bytes(), bodies[3].as_bytes());
    Ok(())
}

/// Each delegate message is one genus 2.00 frame: `-C` enclosing the `-K`
/// controller signature and, on an establishment event, the `-S` source
/// couple naming the delegator event that anchors it.
#[test]
fn keripy_keri20_delegated_frames_carry_their_source_couples_in_genus_2() -> Fallible<()> {
    let bodies = delegated_bodies(DELEGATE);
    let delegator_events = delegated_events(DELEGATOR)?;
    let frames = delegated_list(DELEGATE, "messages")
        .iter()
        .zip(delegated_list(DELEGATE, "signatures"))
        .zip(delegated_list(DELEGATE, "anchor_sns"));
    for (index, ((message, signatures), anchored_at)) in frames.enumerate() {
        let wire = message.as_str().unwrap().as_bytes();
        assert_eq!(split_genus_2_frames(wire)?, [wire], "frame {index}");
        let attachments = wire
            .strip_prefix(bodies[index].as_bytes())
            .ok_or("frame does not start with its body")?;

        let (CesrGroup::AttachmentGroup(frame), rest) = CesrGroup::parse_v2(attachments)? else {
            return Err("expected an attachment group".into());
        };
        assert!(rest.is_empty());
        let mut inner = frame.into_iter();
        let Some(CesrGroup::ControllerIdxSigs(signed)) = inner.next().transpose()? else {
            return Err("expected ControllerIdxSigs first".into());
        };
        let sigs: Vec<Value> = signed
            .into_vec()?
            .iter()
            .map(|siger| Value::from(siger.to_qb64()))
            .collect();
        assert_eq!(Value::from(sigs), *signatures, "frame {index}");

        let Some(anchor_sn) = anchored_at.as_u64() else {
            assert!(inner.next().is_none(), "frame {index}");
            continue;
        };
        let Some(CesrGroup::SealSourceCouples(sourced)) = inner.next().transpose()? else {
            return Err("expected SealSourceCouples second".into());
        };
        assert!(inner.next().is_none(), "frame {index}");
        let [(sn, said)] =
            <[_; 1]>::try_from(sourced.into_vec()?).map_err(|_err| "expected one source couple")?;
        let anchor = delegator_events
            .get(usize::try_from(anchor_sn)?)
            .ok_or("anchor sn names a delegator event")?;
        assert_eq!(
            sn.to_qb64(),
            anchor.sn().to_matter()?.to_qb64(),
            "frame {index}"
        );
        assert_eq!(said.to_qb64(), anchor.said().to_qb64(), "frame {index}");
    }
    Ok(())
}

/// The delegator's KEL folds to keripy's key state, and so does the
/// delegate's with each establishment event authorized by the delegator
/// event keripy anchored it in. keripy keeps no record of `RB`/`NRB`
/// (`Kever` tracks `estOnly` and `doNotDelegate` only), so the config in
/// force after each rotation is asserted against the specification's rule:
/// of the two, the one declared last.
#[test]
fn keripy_keri20_delegated_kel_folds_to_keripy_key_state() -> Fallible<()> {
    let delegator_bodies = delegated_bodies(DELEGATOR);
    let delegator_events = delegated_events(DELEGATOR)?;
    let delegator_signed: Vec<Signed> = delegator_events
        .iter()
        .zip(&delegator_bodies)
        .zip(delegated_sigers(DELEGATOR)?)
        .map(|((event, body), siger)| {
            Signed::from_host_asserted_parts(event, body.as_bytes(), vec![siger], vec![])
        })
        .collect();
    let (genesis, rest) = delegator_signed
        .split_first()
        .ok_or("empty delegator KEL")?;
    let delegator = rest
        .iter()
        .try_fold(KeyState::incept(genesis)?, KeyState::ingest)?;
    assert_keripy_final_state(&delegator, DELEGATOR);

    let bodies = delegated_bodies(DELEGATE);
    let events = delegated_events(DELEGATE)?;
    let signed: Vec<Signed> = events
        .iter()
        .zip(&bodies)
        .zip(delegated_sigers(DELEGATE)?)
        .map(|((event, body), siger)| {
            Signed::from_host_asserted_parts(event, body.as_bytes(), vec![siger], vec![])
        })
        .collect();
    let anchored = |index: usize| -> Fallible<DelegationEvidence<'_>> {
        let anchor_sn = delegated_list(DELEGATE, "anchor_sns")
            .get(index)
            .and_then(Value::as_u64)
            .ok_or("an establishment event has an anchor")?;
        Ok(DelegationEvidence::Anchored(AnchoredDelegation {
            delegator: &delegator,
            delegating_event: delegator_events
                .get(usize::try_from(anchor_sn)?)
                .ok_or("anchor sn names a delegator event")?,
        }))
    };
    let [dip, registrar, ixn, witnessed] = signed.as_slice() else {
        return Err("expected dip, drt, ixn, drt".into());
    };

    let mut state = KeyState::incept_delegated(dip, &anchored(0)?)?;
    assert_eq!(state.config(), [].as_slice());
    state.ingest_delegated_mut(registrar, &anchored(1)?)?;
    assert_eq!(state.config(), [ConfigTrait::RegistrarBackers].as_slice());
    state.ingest_mut(ixn)?;
    assert_eq!(state.config(), [ConfigTrait::RegistrarBackers].as_slice());
    state.ingest_delegated_mut(witnessed, &anchored(3)?)?;
    assert_eq!(state.config(), [ConfigTrait::NoRegistrarBackers].as_slice());
    assert_keripy_final_state(&state, DELEGATE);

    let KeriEvent::DelegatedInception(seed) = events.first().ok_or("empty delegate KEL")? else {
        return Err("the delegate KEL starts with a dip".into());
    };
    let trusted = events.iter().fold(
        KeyStateSnapshot::genesis(seed.inception()),
        |snapshot, event| snapshot.advance(event),
    );
    assert_eq!(trusted, KeyStateSnapshot::from(&state));
    Ok(())
}

/// A delegated rotation obeys the same `c` rule as a plain one: required
/// in KERI 2.00, absent from KERI 1.0.
#[test]
fn a_delegated_rotation_carries_c_exactly_in_keri20() -> Fallible<()> {
    let bodies = delegated_bodies(DELEGATE);
    let without_c = redeclared(
        &bodies[1].replace(r#""c":["RB"],"#, ""),
        v2(Protocol::Keri, 0, 0, SerializationKind::Json),
    )?;
    let c_expected_at = without_c.len() - br#","a":[]}"#.len();
    assert!(matches!(
        KeriEvent::deserialize(&without_c, json()),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: r#","c":"#,
            found: Some(b','),
        })) if offset == c_expected_at
    ));

    let KeriEvent::DelegatedRotation(registrar) =
        KeriEvent::deserialize(bodies[1].as_bytes(), json())?
    else {
        return Err("expected a drt".into());
    };
    let keri10 = DelegatedRotationBuilder::new()
        .prefix(registrar.rotation().prefix().clone())
        .prior_event_said(registrar.rotation().prior_event_said().clone())
        .keys(registrar.rotation().keys().to_vec())
        .prior_witnesses(vec![])
        .next_keys(registrar.rotation().next_keys().to_vec())
        .build()?;
    let mut with_c = core::str::from_utf8(keri10.as_bytes())?
        .replace(r#","a":"#, r#","c":[],"a":"#)
        .into_bytes();
    let size = u32::try_from(with_c.len())?;
    let version = VersionString::keri_json_v1().with_size(size)?.to_str();
    with_c.splice(6..23, version.into_bytes());
    let a_expected_at = with_c.len() - br#","c":[],"a":[]}"#.len();
    assert!(matches!(
        KeriEvent::deserialize(&with_c, json()),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: r#","a":"#,
            found: Some(b','),
        })) if offset == a_expected_at
    ));
    Ok(())
}

/// Every nested attachment shape keripy's `messagize` emits in genus 2.00
/// — `-X` enclosing an endorser seal and a nested `-K`, `-L` witness sigs,
/// `-M` receipt couples — each counted in quadlets, parsed to keripy's
/// exact elements and re-encoded byte-identically.
#[test]
fn keripy_keri20_nested_attachment_groups_count_quadlets() -> Fallible<()> {
    let message = keripy_str("/nested/message").as_bytes();
    let attachments = message
        .get(ixn_body().len()..)
        .ok_or("nested frame shorter than its body")?;
    assert_eq!(attachments.get(..4), Some(&b"-CCf"[..]));

    let (CesrGroup::AttachmentGroup(frame), rest) = CesrGroup::parse_v2(attachments)? else {
        return Err("expected an attachment group".into());
    };
    assert!(rest.is_empty());
    assert_eq!(frame.quadlet_count(), 0x9f);

    let mut inner = frame.into_iter();
    let Some(CesrGroup::TransIdxSigGroups(endorsed)) = inner.next().transpose()? else {
        return Err("expected TransIdxSigGroups first".into());
    };
    let Some(CesrGroup::WitnessIdxSigs(witnessed)) = inner.next().transpose()? else {
        return Err("expected WitnessIdxSigs second".into());
    };
    let Some(CesrGroup::NonTransReceiptCouples(receipted)) = inner.next().transpose()? else {
        return Err("expected NonTransReceiptCouples third".into());
    };
    assert!(inner.next().is_none());

    let mut reencoded = BytesMut::new();
    CesrEncode::<V2>::encode_cesr(&endorsed, &mut reencoded)?;
    CesrEncode::<V2>::encode_cesr(&witnessed, &mut reencoded)?;
    CesrEncode::<V2>::encode_cesr(&receipted, &mut reencoded)?;
    assert_eq!(attachments.get(4..), Some(&reencoded[..]));

    assert_eq!(endorsed.count(), 1);
    let [(prefix, sn, said, sigs)] =
        <[_; 1]>::try_from(endorsed.into_vec()?).map_err(|_err| "expected one endorsement")?;
    assert_eq!(prefix.to_qb64(), keripy_str("/nested/endorser/prefix_qb64"));
    assert_eq!(sn.to_qb64(), "MAAB");
    assert_eq!(said.to_qb64(), keripy_str("/nested/endorser/said_qb64"));
    let endorser_sigs: Vec<String> = sigs.into_vec()?.iter().map(Siger::to_qb64).collect();
    assert_eq!(endorser_sigs, [signature(2)]);

    let witness_sigs: Vec<String> = witnessed.into_vec()?.iter().map(Siger::to_qb64).collect();
    assert_eq!(
        witness_sigs,
        [
            keripy_str("/nested/witness_signatures/0"),
            keripy_str("/nested/witness_signatures/1"),
        ]
    );

    let couples: Vec<[String; 2]> = receipted
        .into_vec()?
        .iter()
        .map(|(verfer, cigar)| [verfer.to_qb64(), cigar.to_qb64()])
        .collect();
    let expected: Vec<[String; 2]> = (0..2)
        .map(|i| [0, 1].map(|j| keripy_str(&format!("/nested/receipt_couples/{i}/{j}")).to_owned()))
        .collect();
    assert_eq!(couples, expected);

    Ok(())
}

#[test]
fn keripy_keri20_frame_under_genus_1_misreads_its_attachments() {
    let first_frame_len = icp_body().len() + "-CAX-KAW".len() + signature(0).len();
    let wire = Bytes::copy_from_slice(&KERIPY_KERI20_KEL[..first_frame_len]);
    // Genus 1.00 reads `-C` as non-transferable receipt couples, so the
    // first couple's prefix lands on the `-K` counter's lead byte.
    let error = ParsedCesrFrame::parse(wire, limits()).unwrap_err();
    assert!(matches!(
        error,
        ParsedFrameError::Scan(FrameRejectReason::Malformed(ParseError::Matter(
            ParsingError::MalformedCode {
                part: MatterPart::Head,
                ref found,
            }
        ))) if found == "45"
    ));
}

#[test]
fn a_rotation_carries_c_exactly_in_keri20() -> Fallible<()> {
    let without_c = redeclared(
        &rot_body().replace(r#""c":["EO"],"#, ""),
        v2(Protocol::Keri, 0, 0, SerializationKind::Json),
    )?;
    let c_expected_at = without_c.len() - br#","a":[]}"#.len();
    assert!(matches!(
        RotationEvent::deserialize(&without_c, json()),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: r#","c":"#,
            found: Some(b','),
        })) if offset == c_expected_at
    ));

    let keri10 = RotationEvent::deserialize(rot_body().as_bytes(), json())?
        .with_revision(RotationRevision::Keri10)
        .serialize()?;
    let mut with_c = core::str::from_utf8(keri10.as_bytes())?
        .replace(r#","a":"#, r#","c":[],"a":"#)
        .into_bytes();
    let size = u32::try_from(with_c.len())?;
    let version = VersionString::keri_json_v1().with_size(size)?.to_str();
    with_c.splice(6..23, version.into_bytes());
    let a_expected_at = with_c.len() - br#","c":[],"a":[]}"#.len();
    assert!(matches!(
        RotationEvent::deserialize(&with_c, json()),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: r#","a":"#,
            found: Some(b','),
        })) if offset == a_expected_at
    ));
    Ok(())
}

#[test]
fn keri20_version_fields_outside_the_supported_profile_are_typed() -> Fallible<()> {
    let proto_minor = redeclared(
        icp_body(),
        v2(Protocol::Keri, 1, 0, SerializationKind::Json),
    )?;
    assert!(matches!(
        KeriEvent::deserialize(&proto_minor, json()),
        Err(CodecError::Version(
            VersionGrammarError::UnsupportedProtocolVersion {
                protocol: Protocol::Keri,
                major: 2,
                minor: 1
            }
        ))
    ));

    let genus_minor = redeclared(
        icp_body(),
        v2(Protocol::Keri, 0, 1, SerializationKind::Json),
    )?;
    assert!(matches!(
        KeriEvent::deserialize(&genus_minor, json()),
        Err(CodecError::Version(
            VersionGrammarError::UnsupportedGenusVersion { major: 2, minor: 1 }
        ))
    ));

    let acdc = redeclared(
        icp_body(),
        v2(Protocol::Acdc, 0, 0, SerializationKind::Json),
    )?;
    assert!(matches!(
        KeriEvent::deserialize(&acdc, json()),
        Err(CodecError::Version(VersionGrammarError::InvalidVersionString(reason)))
            if reason == "expected KERI protocol, got ACDC"
    ));

    let cbor_declared = redeclared(
        icp_body(),
        v2(Protocol::Keri, 0, 0, SerializationKind::Cbor),
    )?;
    assert!(matches!(
        KeriEvent::deserialize(&cbor_declared, json()),
        Err(CodecError::Version(VersionGrammarError::InvalidVersionString(reason)))
            if reason == "expected JSON, got CBOR"
    ));

    let short = redeclared(icp_body(), |size| {
        Ok(VersionStringV2::new(Protocol::Keri, 0, 0, SerializationKind::Json, size - 1)?.to_str())
    })?;
    let understated = format!(
        "version string size {} does not match actual size {}",
        short.len() - 1,
        short.len()
    );
    assert!(matches!(
        KeriEvent::deserialize(&short, json()),
        Err(CodecError::Version(VersionGrammarError::InvalidVersionString(reason)))
            if reason == understated
    ));

    let mut unterminated = icp_body().as_bytes().to_vec();
    unterminated[24] = b'_';
    assert!(matches!(
        KeriEvent::deserialize(&unterminated, json()),
        Err(CodecError::Version(VersionGrammarError::Version(
            VersionError::UnknownKind { .. }
        )))
    ));
    Ok(())
}

#[test]
fn keri20_said_is_verified_over_the_v2_version_field() {
    let key = InceptionEvent::deserialize(icp_body().as_bytes(), json())
        .unwrap()
        .keys()[0]
        .to_qb64();
    let mut flipped = key.clone();
    flipped.replace_range(8..9, if &key[8..9] == "A" { "B" } else { "A" });
    let tampered = icp_body().replacen(&key, &flipped, 1);
    assert!(matches!(
        KeriEvent::deserialize(tampered.as_bytes(), json()),
        Err(CodecError::Said(SaidError::SaidMismatch { .. }))
    ));
}

#[test]
fn keri10_only_grammars_reject_keri20_bodies_with_a_typed_error() -> Fallible<()> {
    let rct = redeclared(
        &format!(
            r#"{{"v":"KERICAACAAJSONAAAA.","t":"rct","d":"{}","i":"{}","s":"0"}}"#,
            said_qb64(0),
            prefix_qb64()
        ),
        v2(Protocol::Keri, 0, 0, SerializationKind::Json),
    )?;
    assert!(matches!(
        Receipt::deserialize(&rct, json()),
        Err(CodecError::Version(
            VersionGrammarError::UnsupportedCesrVersion(CesrVersion::V2)
        ))
    ));
    assert!(matches!(
        TelEvent::deserialize(icp_body().as_bytes(), json()),
        Err(CodecError::Version(
            VersionGrammarError::UnsupportedCesrVersion(CesrVersion::V2)
        ))
    ));
    let type_at = br#"{"v":"KERICAACAAJSONAAAA.","t":""#.len();
    assert!(matches!(
        InteractionEvent::deserialize(icp_body().as_bytes(), json()),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: "ixn",
            found: Some(b'i'),
        })) if offset == type_at
    ));
    Ok(())
}
