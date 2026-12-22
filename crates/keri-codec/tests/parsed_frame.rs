//! [`ParsedCesrFrame`]: one owned, `'static` key event frame over a shared
//! [`Bytes`] buffer.
//!
//! Every event kind (`icp`/`rot`/`ixn`/`dip`/`drt`) round-trips through
//! both attachment layouts (framed `-V` and bare groups) and both CESR
//! domains (qb64 text and qb2 binary); keripy `messagize` fixtures parse to
//! the same event, body and signatures as [`EventMessage::parse`]; and every
//! rejection is asserted as its exact typed variant.
//!
//! Test names contain `keripy` where they consume keripy fixtures so the
//! nightly differential filter picks them up.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    reason = "integration test binary — unwrap documents the failing invariant"
)]

mod common;

use std::error::Error;

use bytes::{Bytes, BytesMut};
use cesr::b64::{Qb2, Qb64};
use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::indexer::error::IndexerParseError;
use cesr::core::layout::PayloadError;
use cesr::core::primitives::Siger;
use cesr_stream::encode::EncodeCount;
use cesr_stream::error::{LimitKind, ParseError};
use cesr_stream::group::{ControllerIdxSigs, WitnessIdxSigs};
use cesr_stream::{
    CesrEncode, CesrStreamScanner, ColdCode, FinalStep, FrameRejectReason, FrameWorkLimits, V1,
};
use common::{Event, Key};
use keri::{KeyState, Signed};
use keri_codec::{
    AttachmentRegion, CesrFrameLimits, CodecError, DeserializeError, EventMessage,
    EventMessageError, JsonLimits, ParsedCesrFrame, ParsedFrameError, SaidError,
};
use keri_events::{Identifier, MessageType};
use proptest::prelude::*;

type Fallible<T> = Result<T, Box<dyn Error>>;

const KERIPY_ICP_SIGNED: &[u8] = include_bytes!("fixtures/keripy_icp_signed.cesr");
const KERIPY_KEL_SIGNED: &[u8] = include_bytes!("fixtures/keripy_kel_signed.cesr");
const KERIPY_ICP_WITNESSED: &[u8] = include_bytes!("fixtures/keripy_icp_witnessed.cesr");

// Pinned from `scripts/keripy_spine_gen.py` (keripy v2.0.0.dev5-1030-gde59bc7d),
// the same values `spine.rs` asserts.
const ICP_PREFIX: &str = "EAgiYKF60TEknM7KiRxL1GTDzJDceCi6h09CaoeSmS67";
const KEL_FINAL_SAID: &str = "EKn6pBh5ZDiOL8245Xd2aVwkwyMU7xNDAKsxIodpK5qq";
const WITNESSED_ICP_PREFIX: &str = "DIHoEqLYCQdXmhLCCxKhifkJrw2LyFIQaSGjZYGMnKTw";

const WORK: FrameWorkLimits = FrameWorkLimits {
    max_body_bytes: 1 << 20,
    max_attachment_bytes: 1 << 20,
    max_attachment_groups: 64,
    max_signatures: 256,
    max_nesting_depth: 4,
};

const fn limits() -> CesrFrameLimits {
    CesrFrameLimits::new(WORK, JsonLimits::new(4096, 64))
}

/// How a test frame carries its signature groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// One `-V` attachment group enclosing the signature groups.
    Framed,
    /// The signature groups directly after the body.
    Bare,
}

/// The CESR domain a test frame's attachments are written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Domain {
    Text,
    Binary,
}

/// Text-domain `-A` (and `-B` when `wigs` is non-empty) groups.
fn signature_groups(sigs: &[Siger<'static>], wigs: &[Siger<'static>]) -> Fallible<Vec<u8>> {
    let mut groups = BytesMut::new();
    CesrEncode::<V1>::encode_cesr(
        &ControllerIdxSigs::from_indexed_signatures(sigs)?,
        &mut groups,
    )?;
    if !wigs.is_empty() {
        CesrEncode::<V1>::encode_cesr(
            &WitnessIdxSigs::from_indexed_signatures(wigs)?,
            &mut groups,
        )?;
    }
    Ok(groups.to_vec())
}

fn frame(
    body: &[u8],
    sigs: &[Siger<'static>],
    wigs: &[Siger<'static>],
    layout: Layout,
    domain: Domain,
) -> Fallible<Vec<u8>> {
    let groups = signature_groups(sigs, wigs)?;
    let mut text = match layout {
        Layout::Framed => {
            CounterCodeV1::AttachmentGroup.encode_count_auto(u32::try_from(groups.len() / 4)?)?
        }
        Layout::Bare => Vec::new(),
    };
    text.extend_from_slice(&groups);
    let mut out = body.to_vec();
    match domain {
        Domain::Text => out.extend_from_slice(&text),
        Domain::Binary => Qb64(&text).decode_into(&mut out)?,
    }
    Ok(out)
}

fn prefix_qb64(id: &Identifier<'_>) -> String {
    match id {
        Identifier::Basic(p) => p.to_qb64(),
        Identifier::SelfAddressing(s) => s.to_qb64(),
    }
}

fn qb64s(sigs: &[Siger<'_>]) -> Vec<String> {
    sigs.iter().map(Siger::to_qb64).collect()
}

/// The rejection [`ParsedCesrFrame::parse`] returns; acceptance fails the test.
fn rejection(raw: Bytes, limits: CesrFrameLimits) -> Fallible<ParsedFrameError> {
    ParsedCesrFrame::parse(raw, limits).map_or_else(Ok, |parsed| {
        Err(format!("accepted {} bytes", parsed.raw().len()).into())
    })
}

/// The frames of a concatenated stream, split by the stream scanner.
fn split_frames(stream: &[u8]) -> Fallible<Vec<&[u8]>> {
    let mut scanner = CesrStreamScanner::new(WORK).into_eof();
    let mut frames = Vec::new();
    let mut rest = stream;
    loop {
        match scanner.scan(rest) {
            FinalStep::Complete { consumed, .. } => {
                let (head, tail) = rest.split_at(consumed.get());
                frames.push(head);
                rest = tail;
            }
            FinalStep::Exhausted => return Ok(frames),
            FinalStep::Malformed(reason) => return Err(reason.into()),
        }
    }
}

/// A five-event fixture set: icp → rot → ixn for one controller, and
/// dip → drt for a delegate of it, each with its controller signature.
struct Kel {
    events: Vec<(Event, Vec<Siger<'static>>)>,
}

fn kel() -> Fallible<Kel> {
    let (k0, k1, k2) = (Key::new()?, Key::new()?, Key::new()?);
    let icp = common::genesis(&k0, &k1)?;
    let rot = common::plain_rotation(&icp, 1, &k1, &k2)?;
    let ixn = common::interaction(&rot, 2)?;
    let (d0, d1) = (Key::new()?, Key::new()?);
    let dip = common::delegated_inception(&d0, &d1, icp.prefix.clone())?;
    let drt = common::delegated_rotation(&dip, 1, &d1)?;
    let signed = [(icp, &k0), (rot, &k1), (ixn, &k1), (dip, &d0), (drt, &d1)]
        .into_iter()
        .map(|(event, key)| {
            let sig = key.sign(&event.bytes, 0)?;
            Ok((event, vec![sig]))
        })
        .collect::<Fallible<Vec<_>>>()?;
    Ok(Kel { events: signed })
}

/// Assert `parsed` is exactly `event` signed by `sigs` / `wigs`, with every
/// span exact against its own buffer.
fn assert_frame(
    parsed: &ParsedCesrFrame,
    event: &Event,
    sigs: &[Siger<'static>],
    wigs: &[Siger<'static>],
    domain: Domain,
) {
    assert_eq!(parsed.event(), &event.parsed);
    assert_eq!(parsed.body(), event.bytes.as_slice());
    assert_eq!(parsed.event_said(), &event.said);
    assert_eq!(parsed.subject_aid(), &event.prefix);
    assert_eq!(parsed.sequence_no(), event.parsed.sn());
    assert_eq!(qb64s(parsed.controller_sigs()), qb64s(sigs));
    assert_eq!(qb64s(parsed.witness_sigs()), qb64s(wigs));
    let body = parsed.body_span();
    assert_eq!(
        (body.offset(), body.len()),
        (0, u32::try_from(event.bytes.len()).unwrap())
    );
    let raw_len = u32::try_from(parsed.raw().len()).unwrap();
    let span = parsed.attachments().span().unwrap();
    let expected = match domain {
        Domain::Text => AttachmentRegion::Text { span },
        Domain::Binary => AttachmentRegion::Binary { span },
    };
    assert_eq!(parsed.attachments(), expected);
    assert_eq!(span.offset(), body.len());
    assert_eq!(span.offset() + span.len(), raw_len);
    assert_eq!(
        parsed.attachment_bytes(),
        &parsed.raw()[event.bytes.len()..]
    );
}

#[test]
fn every_event_kind_round_trips_in_every_layout_and_domain() -> Fallible<()> {
    let kel = kel()?;
    let kinds: Vec<MessageType> = kel
        .events
        .iter()
        .map(|(event, _)| event.parsed.message_type())
        .collect();
    assert_eq!(
        kinds,
        [
            MessageType::Icp,
            MessageType::Rot,
            MessageType::Ixn,
            MessageType::Dip,
            MessageType::Drt
        ]
    );
    for (event, sigs) in &kel.events {
        for layout in [Layout::Framed, Layout::Bare] {
            for domain in [Domain::Text, Domain::Binary] {
                let wire = frame(&event.bytes, sigs, &[], layout, domain)?;
                let parsed = ParsedCesrFrame::parse(Bytes::from(wire.clone()), limits())?;
                assert_eq!(parsed.raw().as_ref(), wire.as_slice());
                assert_frame(&parsed, event, sigs, &[], domain);
            }
        }
    }
    Ok(())
}

#[test]
fn witness_signatures_route_apart_from_controller_signatures() -> Fallible<()> {
    let kel = kel()?;
    let (event, sigs) = &kel.events[0];
    let wigs = [Key::witness()?, Key::witness()?]
        .iter()
        .enumerate()
        .map(|(i, w)| w.sign(&event.bytes, u32::try_from(i)?))
        .collect::<Fallible<Vec<_>>>()?;
    for domain in [Domain::Text, Domain::Binary] {
        let wire = frame(&event.bytes, sigs, &wigs, Layout::Framed, domain)?;
        let parsed = ParsedCesrFrame::parse(Bytes::from(wire), limits())?;
        assert_frame(&parsed, event, sigs, &wigs, domain);
    }
    Ok(())
}

#[test]
fn keripy_messagize_fixtures_parse_like_event_message() -> Fallible<()> {
    let mut frames = Vec::new();
    for stream in [KERIPY_ICP_SIGNED, KERIPY_KEL_SIGNED, KERIPY_ICP_WITNESSED] {
        frames.extend(split_frames(stream)?);
    }
    assert_eq!(frames.len(), 5, "icp + three-event KEL + witnessed icp");
    for wire in &frames {
        let parsed = ParsedCesrFrame::parse(Bytes::copy_from_slice(wire), limits())?;
        let (message, rest) = EventMessage::parse(wire, common::message_limits())?;
        assert!(rest.is_empty());
        assert_eq!(parsed.event(), message.event());
        assert_eq!(parsed.body(), message.body());
        assert_eq!(parsed.controller_sigs(), message.sigs());
        assert_eq!(parsed.witness_sigs(), message.wigs());
        assert_eq!(parsed.raw().as_ref(), *wire);
    }
    let first = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    assert_eq!(prefix_qb64(first.subject_aid()), ICP_PREFIX);
    assert_eq!(first.sequence_no().value(), 0);
    assert_eq!(first.controller_sigs().len(), 2);
    let last_of_kel = ParsedCesrFrame::parse(Bytes::copy_from_slice(frames[3]), limits())?;
    assert_eq!(last_of_kel.sequence_no().value(), 2);
    assert_eq!(last_of_kel.event_said().to_qb64(), KEL_FINAL_SAID);
    let witnessed = ParsedCesrFrame::parse(Bytes::copy_from_slice(frames[4]), limits())?;
    assert_eq!(prefix_qb64(witnessed.subject_aid()), WITNESSED_ICP_PREFIX);
    Ok(())
}

#[test]
fn keripy_kel_frames_fold_to_keripy_key_state() -> Fallible<()> {
    let frames = split_frames(KERIPY_KEL_SIGNED)?
        .into_iter()
        .map(|wire| ParsedCesrFrame::parse(Bytes::copy_from_slice(wire), limits()))
        .collect::<Result<Vec<_>, _>>()?;
    let signed: Vec<Signed> = frames.iter().map(Signed::from).collect();
    let (genesis, rest) = signed.split_first().ok_or("empty KEL fixture")?;
    let state = rest
        .iter()
        .try_fold(KeyState::incept(genesis)?, KeyState::ingest)?;
    assert_eq!(prefix_qb64(state.prefix()), ICP_PREFIX);
    assert_eq!(state.sn().value(), 2);
    assert_eq!(state.latest_said().to_qb64(), KEL_FINAL_SAID);
    Ok(())
}

#[test]
fn keripy_fixture_transcoded_to_binary_parses_to_the_same_frame() -> Fallible<()> {
    let text = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    let mut binary = text.body().to_vec();
    Qb64(text.attachment_bytes()).decode_into(&mut binary)?;
    let parsed = ParsedCesrFrame::parse(Bytes::from(binary), limits())?;
    assert!(matches!(
        parsed.attachments(),
        AttachmentRegion::Binary { .. }
    ));
    assert_eq!(parsed.event(), text.event());
    assert_eq!(parsed.body(), text.body());
    assert_eq!(parsed.controller_sigs(), text.controller_sigs());
    Ok(())
}

#[test]
fn clone_shares_the_buffer_and_the_decoded_event() -> Fallible<()> {
    let parsed = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    let cloned = parsed.clone();
    assert_eq!(cloned.raw().as_ptr(), parsed.raw().as_ptr());
    assert!(core::ptr::eq(cloned.event(), parsed.event()));
    assert!(core::ptr::eq(
        cloned.controller_sigs().as_ptr(),
        parsed.controller_sigs().as_ptr()
    ));
    assert_eq!(cloned.body().as_ptr(), parsed.body().as_ptr());
    Ok(())
}

#[test]
fn parsed_frame_is_send_sync_and_static() {
    fn assert_owned<T: Send + Sync + 'static>() {}
    assert_owned::<ParsedCesrFrame>();
}

#[test]
fn a_span_against_a_foreign_buffer_is_its_intersection() -> Fallible<()> {
    let parsed = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    let body = parsed.body_span();
    assert_eq!(body.slice(&Bytes::from_static(b"abc")), b"abc");
    assert_eq!(body.slice(&Bytes::new()), b"");
    let attachments = parsed.attachments().span().unwrap();
    assert_eq!(attachments.slice(&Bytes::from_static(b"abc")), b"");
    let short = parsed.raw().slice(..parsed.raw().len() - 1);
    assert_eq!(
        attachments.slice(&short),
        &parsed.attachment_bytes()[..parsed.attachment_bytes().len() - 1]
    );
    Ok(())
}

#[test]
fn sequence_numbers_span_the_full_keripy_ordinal_range() -> Fallible<()> {
    let (k0, k1) = (Key::new()?, Key::new()?);
    let icp = common::genesis(&k0, &k1)?;
    let past_u64 = u128::from(u64::MAX) + 1;
    for sn in [u128::from(u64::MAX), past_u64, u128::MAX - 1, u128::MAX] {
        let ixn = common::interaction(&icp, sn)?;
        let sig = k0.sign(&ixn.bytes, 0)?;
        let wire = frame(&ixn.bytes, &[sig], &[], Layout::Framed, Domain::Text)?;
        let parsed = ParsedCesrFrame::parse(Bytes::from(wire.clone()), limits())?;
        let (message, rest) = EventMessage::parse(&wire, common::message_limits())?;
        assert!(rest.is_empty());
        assert_eq!(parsed.sequence_no().value(), sn);
        assert_eq!(parsed.sequence_no(), message.event().sn());
    }
    Ok(())
}

#[test]
fn an_empty_buffer_is_rejected_as_empty() -> Fallible<()> {
    let err = rejection(Bytes::new(), limits())?;
    assert!(matches!(err, ParsedFrameError::Empty), "{err:?}");
    Ok(())
}

#[test]
fn every_truncation_of_a_framed_message_is_truncated_at_eof() -> Fallible<()> {
    let wire = KERIPY_ICP_SIGNED;
    let body_len = ParsedCesrFrame::parse(Bytes::from_static(wire), limits())?
        .body()
        .len();
    for cut in (1..wire.len()).filter(|&cut| cut != body_len) {
        let err = rejection(Bytes::copy_from_slice(&wire[..cut]), limits())?;
        let ParsedFrameError::Scan(FrameRejectReason::TruncatedAtEof { missing }) = err else {
            return Err(format!("cut at {cut} of {}: {err:?}", wire.len()).into());
        };
        // Past the version string the body size is known, and once the `-V`
        // counter is read so is the whole frame: the shortfall is exact.
        if (32..body_len).contains(&cut) || cut >= body_len + 4 {
            let expected = if cut < body_len {
                body_len - cut
            } else {
                wire.len() - cut
            };
            assert_eq!(missing.get(), expected, "cut at {cut}");
        }
    }
    Ok(())
}

#[test]
fn a_body_without_attachments_is_a_complete_unsigned_frame() -> Fallible<()> {
    let signed = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    let body_len = signed.body().len();
    let unsigned = ParsedCesrFrame::parse(signed.raw().slice(..body_len), limits())?;
    assert_eq!(unsigned.attachments(), AttachmentRegion::Absent);
    assert_eq!(unsigned.attachment_bytes(), b"");
    assert_eq!(unsigned.event(), signed.event());
    assert!(unsigned.controller_sigs().is_empty());
    assert!(unsigned.witness_sigs().is_empty());
    assert_eq!(unsigned.raw().as_ptr(), signed.raw().as_ptr());
    Ok(())
}

#[test]
fn trailing_bytes_after_one_frame_are_rejected_with_their_count() -> Fallible<()> {
    let frame_len = KERIPY_ICP_SIGNED.len();
    for trailer in [&b"x"[..], b"{\"v\"", KERIPY_ICP_SIGNED] {
        let mut wire = KERIPY_ICP_SIGNED.to_vec();
        wire.extend_from_slice(trailer);
        let err = rejection(Bytes::from(wire), limits())?;
        assert!(
            matches!(
                err,
                ParsedFrameError::TrailingBytes { frame_len: got, trailing }
                    if got == frame_len && trailing == trailer.len()
            ),
            "{err:?}"
        );
    }
    Ok(())
}

#[test]
fn a_said_that_does_not_match_the_body_is_rejected() -> Fallible<()> {
    let parsed = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    let said = parsed.event_said().to_qb64();
    let mut wire = KERIPY_ICP_SIGNED.to_vec();
    let at = wire
        .windows(said.len())
        .rposition(|w| w == said.as_bytes())
        .ok_or("said not found in body")?;
    let last = at + said.len() - 2;
    wire[last] = if wire[last] == b'A' { b'B' } else { b'A' };
    let err = rejection(Bytes::from(wire), limits())?;
    assert!(
        matches!(
            err,
            ParsedFrameError::Body(CodecError::Said(SaidError::SaidMismatch { .. }))
        ),
        "{err:?}"
    );
    Ok(())
}

#[test]
fn work_limits_reject_before_decoding() -> Fallible<()> {
    let parsed = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    let body_len = parsed.body().len();
    let small_body = CesrFrameLimits::new(
        FrameWorkLimits {
            max_body_bytes: u32::try_from(body_len - 1)?,
            ..WORK
        },
        JsonLimits::new(4096, 64),
    );
    let body_err = rejection(Bytes::from_static(KERIPY_ICP_SIGNED), small_body)?;
    assert!(
        matches!(
            body_err,
            ParsedFrameError::Scan(FrameRejectReason::LimitExceeded {
                kind: LimitKind::BodyBytes,
                limit,
                actual,
            }) if limit == body_len - 1 && actual == body_len
        ),
        "{body_err:?}"
    );

    let one_signature = CesrFrameLimits::new(
        FrameWorkLimits {
            max_signatures: 1,
            ..WORK
        },
        JsonLimits::new(4096, 64),
    );
    let signature_err = rejection(Bytes::from_static(KERIPY_ICP_SIGNED), one_signature)?;
    assert!(
        matches!(
            signature_err,
            ParsedFrameError::Scan(FrameRejectReason::LimitExceeded {
                kind: LimitKind::Signatures,
                limit: 1,
                actual: 2,
            })
        ),
        "{signature_err:?}"
    );
    Ok(())
}

#[test]
fn a_byte_no_domain_starts_with_is_an_invalid_cold_start() -> Fallible<()> {
    for byte in [b' ', b'\n', b'"', b'[', 0x00] {
        let err = rejection(Bytes::copy_from_slice(&[byte, b'{']), limits())?;
        assert!(
            matches!(
                err,
                ParsedFrameError::Scan(FrameRejectReason::InvalidColdStart { byte: got })
                    if got == byte
            ),
            "{byte:#04x}: {err:?}"
        );
    }
    Ok(())
}

#[test]
fn a_bare_attachment_group_has_no_event() -> Fallible<()> {
    let kel = kel()?;
    let (_, sigs) = &kel.events[0];
    let err = rejection(Bytes::from(signature_groups(sigs, &[])?), limits())?;
    assert!(matches!(err, ParsedFrameError::BareAttachment), "{err:?}");
    Ok(())
}

#[test]
fn a_cbor_body_is_unsupported() -> Fallible<()> {
    let mut cbor = vec![0xa1, 0x61, b'v', 0x71];
    cbor.extend_from_slice(b"KERI10CBOR000015_");
    assert_eq!(cbor.len(), 0x15);
    let err = rejection(Bytes::from(cbor), limits())?;
    assert!(
        matches!(
            err,
            ParsedFrameError::UnsupportedBody {
                domain: ColdCode::Cbor
            }
        ),
        "{err:?}"
    );
    Ok(())
}

#[test]
fn a_non_signature_group_is_an_unexpected_attachment() -> Fallible<()> {
    let kel = kel()?;
    let (event, sigs) = &kel.events[0];
    let mut wire = frame(&event.bytes, sigs, &[], Layout::Bare, Domain::Text)?;
    // `-G` seal source couple: an ordinal (`0A`) and a digest (`E`).
    wire.extend_from_slice(b"-GAB0AAAAAAAAAAAAAAAAAAAAAAB");
    wire.extend_from_slice(KEL_FINAL_SAID.as_bytes());
    let err = rejection(Bytes::from(wire), limits())?;
    assert!(
        matches!(
            err,
            ParsedFrameError::Attachments(EventMessageError::UnexpectedGroup {
                group: "SealSourceCouples"
            })
        ),
        "{err:?}"
    );
    Ok(())
}

fn assert_spans_within(parsed: &ParsedCesrFrame) {
    let raw_len = u64::try_from(parsed.raw().len()).unwrap();
    let body = parsed.body_span();
    assert_eq!(body.offset(), 0);
    assert!(u64::from(body.len()) <= raw_len);
    if let Some(span) = parsed.attachments().span() {
        assert_eq!(span.offset(), body.len());
        assert_eq!(u64::from(span.offset()) + u64::from(span.len()), raw_len);
    }
    assert_eq!(parsed.sequence_no(), parsed.event().sn());
}

/// Both read paths over one complete text-domain frame agree: whenever one
/// accepts `wire` as exactly one message, the other accepts it with the same
/// event, body and signatures. Binary-domain attachments are out of
/// [`EventMessage::parse`]'s contract, so frames the owned path reads as
/// binary are compared only when the borrowed path also accepts them whole.
fn agrees_with_event_message(wire: &[u8]) -> Result<(), TestCaseError> {
    let owned = ParsedCesrFrame::parse(Bytes::copy_from_slice(wire), limits());
    let borrowed = EventMessage::parse(wire, common::message_limits());
    let owned_text = owned
        .as_ref()
        .is_ok_and(|p| !matches!(p.attachments(), AttachmentRegion::Binary { .. }));
    let borrowed_whole = borrowed.as_ref().is_ok_and(|(_, rest)| rest.is_empty());
    match (owned, borrowed) {
        (Ok(parsed), Ok((message, rest))) if owned_text || borrowed_whole => {
            prop_assert!(
                rest.is_empty(),
                "frame accepted, message left {} bytes",
                rest.len()
            );
            prop_assert_eq!(parsed.event(), message.event());
            prop_assert_eq!(parsed.body(), message.body());
            prop_assert_eq!(parsed.controller_sigs(), message.sigs());
            prop_assert_eq!(parsed.witness_sigs(), message.wigs());
        }
        (Ok(parsed), Err(err)) if owned_text => {
            prop_assert!(
                false,
                "frame accepted ({:?}), message rejected: {err:?}",
                parsed.attachments()
            );
        }
        (Err(err), Ok(_)) if borrowed_whole => {
            prop_assert!(false, "message accepted, frame rejected: {err:?}");
        }
        _ => {}
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic_and_accepted_spans_are_in_bounds(
        raw in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        if let Ok(parsed) = ParsedCesrFrame::parse(Bytes::from(raw), limits()) {
            assert_spans_within(&parsed);
        }
    }

    #[test]
    fn mutated_keripy_frames_never_panic_and_accepted_spans_are_in_bounds(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..=4),
        cut in prop::option::of(any::<prop::sample::Index>()),
    ) {
        let mut wire = KERIPY_ICP_SIGNED.to_vec();
        for (at, byte) in edits {
            let i = at.index(wire.len());
            wire[i] = byte;
        }
        if let Some(at) = cut {
            wire.truncate(at.index(wire.len() + 1));
        }
        agrees_with_event_message(&wire)?;
        if let Ok(parsed) = ParsedCesrFrame::parse(Bytes::from(wire), limits()) {
            assert_spans_within(&parsed);
        }
    }
}

#[test]
fn equal_bytes_parse_to_equal_frames() -> Fallible<()> {
    let parsed = ParsedCesrFrame::parse(Bytes::from_static(KERIPY_ICP_SIGNED), limits())?;
    let reparsed = ParsedCesrFrame::parse(Bytes::copy_from_slice(KERIPY_ICP_SIGNED), limits())?;
    assert_eq!(parsed, reparsed);
    assert_eq!(parsed.clone(), parsed);
    let kel = kel()?;
    let (event, sigs) = &kel.events[0];
    let other = ParsedCesrFrame::parse(
        Bytes::from(frame(&event.bytes, sigs, &[], Layout::Bare, Domain::Text)?),
        limits(),
    )?;
    assert_ne!(parsed, other);
    Ok(())
}

/// A post-quantum indexed signature with its lead bytes or pad bits
/// forged non-zero, in a frame of either domain, is rejected by the
/// indexer's canonicality check — for every lead-bearing PQ code.
#[test]
fn post_quantum_signature_pad_and_lead_forgeries_are_rejected() -> Fallible<()> {
    let kel = kel()?;
    let (event, _) = &kel.events[0];
    let forgeable: Vec<_> = IndexedSigCode::ALL
        .iter()
        .filter(|code| code.layout().raw_bytes() > 114)
        .filter(|code| code.layout().lead_bytes() + code.layout().pad_size() > 0)
        .collect();
    assert!(!forgeable.is_empty());
    for code in forgeable {
        let layout = code.layout();
        let raw = vec![7u8; layout.raw_bytes()];
        let coded = IndexerBuilder::new().with_code(*code);
        let builder = match code.max_ondex() {
            Some(_) => coded.with_indices(0, 0)?,
            None => coded.with_index(0)?,
        };
        let qb2 = builder.with_raw(&raw)?.to_qb2();
        let pad_flips = (0..2 * layout.pad_size()).map(|bit| {
            (
                layout.code_bytes() - 1,
                1u8 << bit,
                PayloadError::NonZeroPadBits,
            )
        });
        let lead_flips = (0..8 * layout.lead_bytes()).map(|bit| {
            (
                layout.code_bytes() + bit / 8,
                1u8 << (bit % 8),
                PayloadError::NonZeroLeadBytes,
            )
        });
        for (byte, mask, expected) in pad_flips.chain(lead_flips) {
            let mut forged = qb2.clone();
            forged[byte] ^= mask;
            let mut text = CounterCodeV1::ControllerIdxSigs.encode_count_auto(1)?;
            text.extend_from_slice(&Qb2(&forged).encode()?);
            for domain in [Domain::Text, Domain::Binary] {
                let mut wire = event.bytes.clone();
                match domain {
                    Domain::Text => wire.extend_from_slice(&text),
                    Domain::Binary => Qb64(&text).decode_into(&mut wire)?,
                }
                let err = rejection(Bytes::from(wire), limits())?;
                assert!(
                    matches!(
                        err,
                        ParsedFrameError::Attachments(EventMessageError::Frame(
                            ParseError::Indexer(IndexerParseError::Payload(found))
                        )) if found == expected
                    ),
                    "{code:?} {domain:?} byte {byte} mask {mask:#04x}: {err:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn an_attachment_group_nested_in_another_is_an_unexpected_attachment() -> Fallible<()> {
    let kel = kel()?;
    let (event, sigs) = &kel.events[0];
    let groups = signature_groups(sigs, &[])?;
    let mut inner =
        CounterCodeV1::AttachmentGroup.encode_count_auto(u32::try_from(groups.len() / 4)?)?;
    inner.extend_from_slice(&groups);
    let mut outer =
        CounterCodeV1::AttachmentGroup.encode_count_auto(u32::try_from(inner.len() / 4)?)?;
    outer.extend_from_slice(&inner);
    for domain in [Domain::Text, Domain::Binary] {
        let mut wire = event.bytes.clone();
        match domain {
            Domain::Text => wire.extend_from_slice(&outer),
            Domain::Binary => Qb64(&outer).decode_into(&mut wire)?,
        }
        let err = rejection(Bytes::from(wire), limits())?;
        assert!(
            matches!(
                err,
                ParsedFrameError::Attachments(EventMessageError::UnexpectedGroup {
                    group: "AttachmentGroup"
                })
            ),
            "{domain:?}: {err:?}"
        );
    }
    Ok(())
}

#[test]
fn a_messagepack_body_is_unsupported() -> Fallible<()> {
    let mut msgpack = vec![0x81, 0xa1, b'v', 0xb1];
    msgpack.extend_from_slice(b"KERI10MGPK000015_");
    assert_eq!(msgpack.len(), 0x15);
    let err = rejection(Bytes::from(msgpack), limits())?;
    assert!(
        matches!(
            err,
            ParsedFrameError::UnsupportedBody {
                domain: ColdCode::MessagePack
            }
        ),
        "{err:?}"
    );
    Ok(())
}

#[test]
fn json_limits_reject_the_body() -> Fallible<()> {
    let kel = kel()?;
    let (event, sigs) = &kel.events[0];
    let wire = Bytes::from(frame(&event.bytes, sigs, &[], Layout::Bare, Domain::Text)?);
    let fields = CesrFrameLimits::new(WORK, JsonLimits::new(3, 64));
    let field_err = rejection(wire.clone(), fields)?;
    assert!(
        matches!(
            field_err,
            ParsedFrameError::Body(CodecError::Deserialize(DeserializeError::JsonFieldLimit {
                limit: 3,
                ..
            }))
        ),
        "{field_err:?}"
    );
    let depth = CesrFrameLimits::new(WORK, JsonLimits::new(4096, 1));
    let err = rejection(wire, depth)?;
    assert!(
        matches!(
            err,
            ParsedFrameError::Body(CodecError::Deserialize(DeserializeError::JsonDepthLimit {
                limit: 1,
                ..
            }))
        ),
        "{err:?}"
    );
    Ok(())
}

/// Attachment-byte, attachment-group and nesting-depth limits reject a
/// framed message at exactly one below what it needs, in both domains.
#[test]
fn attachment_limits_reject_one_below_the_frame() -> Fallible<()> {
    let kel = kel()?;
    let (event, sigs) = &kel.events[0];
    for domain in [Domain::Text, Domain::Binary] {
        let framed = frame(&event.bytes, sigs, &[], Layout::Framed, Domain::Text)?;
        let attachment_text = &framed[event.bytes.len()..];
        let framed_wire = frame(&event.bytes, sigs, &[], Layout::Framed, domain)?;
        let attachment_len = framed_wire.len() - event.bytes.len();
        assert_eq!(
            attachment_len,
            match domain {
                Domain::Text => attachment_text.len(),
                Domain::Binary => attachment_text.len() / 4 * 3,
            }
        );
        let wire = Bytes::from(framed_wire);
        ParsedCesrFrame::parse(wire.clone(), limits())?;
        let cases = [
            (
                FrameWorkLimits {
                    max_attachment_bytes: u32::try_from(attachment_len - 1)?,
                    ..WORK
                },
                LimitKind::AttachmentBytes,
                attachment_len - 1,
            ),
            (
                FrameWorkLimits {
                    max_attachment_groups: 0,
                    ..WORK
                },
                LimitKind::AttachmentGroups,
                0,
            ),
            (
                FrameWorkLimits {
                    max_nesting_depth: 0,
                    ..WORK
                },
                LimitKind::NestingDepth,
                0,
            ),
        ];
        for (work, kind, limit) in cases {
            let err = rejection(
                wire.clone(),
                CesrFrameLimits::new(work, JsonLimits::new(4096, 64)),
            )?;
            assert!(
                matches!(
                    err,
                    ParsedFrameError::Scan(FrameRejectReason::LimitExceeded {
                        kind: found,
                        limit: found_limit,
                        ..
                    }) if found == kind && found_limit == limit
                ),
                "{domain:?} {kind:?}: {err:?}"
            );
        }
    }
    Ok(())
}
