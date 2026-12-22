//! Transposable and SAD-path attachments on [`ParsedCesrFrame`].
//!
//! The vectors are keripy-generated (`scripts/keripy_transposable_gen.py`,
//! pin `de59bc7d`): a `cloneEvtMsg` replay with its first-seen couple, an
//! event `messagize`d with an establishment-seal source in both genera
//! (`-F` / `-X`), and an event carrying another event's attachments under
//! the SAD path `e.anc` composed exactly as `exchanging.exchange` composes
//! embeds (`-L` / `-P`). Every span is the exact keripy byte range; every
//! typed value is the keripy qb64; binary-domain spans map back 4:3; and
//! every rejection is its exact typed variant.
//!
//! Test names contain `keripy` where they consume keripy fixtures so the
//! nightly differential filter picks them up.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    reason = "integration test binary — unwrap documents the failing invariant"
)]

use std::collections::BTreeMap;
use std::error::Error;
use std::slice;

use bytes::Bytes;
use cesr::b64::Qb64;
use cesr::core::counter::CounterCodeV1;
use cesr::core::primitives::Siger;
use cesr::core::version::CesrVersion;
use cesr_stream::encode::EncodeCount;
use cesr_stream::error::ParseError;
use cesr_stream::{ColdCode, EnclosureKind, FrameRejectReason, FrameWorkLimits};
use keri_codec::{
    CesrFrameLimits, EndorsementGroup, EventMessageError, FirstSeenGroup, FrameSpan, JsonLimits,
    ParsedCesrFrame, ParsedFrameError, SadPathAttachment, TransposableAttachments,
};
use proptest::prelude::*;

type Fallible<T> = Result<T, Box<dyn Error>>;

const FIXTURE: &str = include_str!("fixtures/keripy_transposable.json");

const WORK: FrameWorkLimits = FrameWorkLimits {
    max_body_bytes: 1 << 20,
    max_attachment_bytes: 1 << 20,
    max_attachment_groups: 64,
    max_signatures: 256,
    max_nesting_depth: 4,
};

#[derive(Debug, serde::Deserialize)]
struct Fixture {
    prefix_qb64: String,
    icp_said_qb64: String,
    ixn_said_qb64: String,
    icp_signature: String,
    ixn_signature: String,
    first_seen_datetime_qb64: String,
    path_qb64: String,
    frames: BTreeMap<String, Vector>,
}

#[derive(Debug, serde::Deserialize)]
struct Vector {
    genus: u8,
    message: String,
    spans: BTreeMap<String, [u32; 2]>,
}

impl Vector {
    const fn genus(&self) -> CesrVersion {
        match self.genus {
            1 => CesrVersion::V1,
            _ => CesrVersion::V2,
        }
    }

    fn span(&self, name: &str) -> [u32; 2] {
        self.spans[name]
    }

    fn parse(&self) -> Result<ParsedCesrFrame, ParsedFrameError> {
        ParsedCesrFrame::parse_with_genus(
            Bytes::copy_from_slice(self.message.as_bytes()),
            limits(),
            self.genus(),
        )
    }
}

const fn limits() -> CesrFrameLimits {
    CesrFrameLimits::new(WORK, JsonLimits::new(4096, 64))
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).unwrap()
}

const fn pair(span: FrameSpan) -> [u32; 2] {
    [span.offset(), span.len()]
}

fn qb64s(sigs: &[Siger<'_>]) -> Vec<String> {
    sigs.iter().map(Siger::to_qb64).collect()
}

/// `parsed`'s body followed by `groups`, in `genus`.
fn reframe(
    parsed: &ParsedCesrFrame,
    groups: &[u8],
    genus: CesrVersion,
) -> Fallible<ParsedCesrFrame> {
    let mut wire = parsed.body().to_vec();
    wire.extend_from_slice(groups);
    Ok(ParsedCesrFrame::parse_with_genus(
        Bytes::from(wire),
        limits(),
        genus,
    )?)
}

/// `parsed` with its text attachments transcoded to qb2.
fn binary(parsed: &ParsedCesrFrame, genus: CesrVersion) -> Fallible<ParsedCesrFrame> {
    let mut wire = parsed.body().to_vec();
    Qb64(&parsed.raw()[parsed.body().len()..]).decode_into(&mut wire)?;
    Ok(ParsedCesrFrame::parse_with_genus(
        Bytes::from(wire),
        limits(),
        genus,
    )?)
}

/// A text-domain attachment span mapped to qb2: 3 bytes per quadlet past
/// the body.
const fn to_qb2(span: [u32; 2], body_len: u32) -> [u32; 2] {
    [body_len + (span[0] - body_len) / 4 * 3, span[1] / 4 * 3]
}

/// Every span `attachments` records, in walk order.
fn spans(attachments: &TransposableAttachments) -> Vec<[u32; 2]> {
    attachments
        .endorsements()
        .iter()
        .map(|group| pair(group.span()))
        .chain(
            attachments
                .first_seen()
                .iter()
                .map(|group| pair(group.span())),
        )
        .collect()
}

/// `attachments` with every span dropped: the typed values alone.
fn values(attachments: &TransposableAttachments) -> (Vec<String>, Vec<String>, Vec<String>) {
    let endorsements = attachments
        .endorsements()
        .iter()
        .flat_map(EndorsementGroup::endorsements)
        .map(|receipt| format!("{receipt:?}"))
        .collect();
    let replays = attachments
        .first_seen()
        .iter()
        .flat_map(FirstSeenGroup::replays)
        .map(|replay| format!("{replay:?}"))
        .collect();
    (qb64s(attachments.controller_sigs()), endorsements, replays)
}

#[test]
fn keripy_cloned_event_replay_routes_its_first_seen_couple() -> Fallible<()> {
    let fx = fixture();
    let vector = &fx.frames["cloned_icp"];
    let parsed = vector.parse()?;
    let routed = parsed.transposable();
    assert_eq!(parsed.event().said().to_qb64(), fx.icp_said_qb64);
    assert_eq!(
        qb64s(routed.controller_sigs()),
        slice::from_ref(&fx.icp_signature)
    );
    assert_eq!(routed.witness_sigs(), &[]);
    assert_eq!(routed.endorsements(), &[]);
    assert_eq!(parsed.sad_paths(), &[]);
    let [group] = routed.first_seen() else {
        return Err(format!("{:?}", routed.first_seen()).into());
    };
    assert_eq!(pair(group.span()), vector.span("first_seen"));
    let [replay] = group.replays() else {
        return Err(format!("{:?}", group.replays()).into());
    };
    assert_eq!(replay.ordinal().value(), 0);
    assert_eq!(replay.datetime().to_qb64(), fx.first_seen_datetime_qb64);
    Ok(())
}

#[test]
fn keripy_seal_sourced_signatures_route_as_endorsements_in_both_genera() -> Fallible<()> {
    let fx = fixture();
    for name in ["endorsed_ixn_v1", "endorsed_ixn_v2"] {
        let vector = &fx.frames[name];
        let parsed = vector.parse()?;
        let routed = parsed.transposable();
        assert_eq!(parsed.event().said().to_qb64(), fx.ixn_said_qb64, "{name}");
        assert_eq!(routed.controller_sigs(), &[], "{name}");
        assert_eq!(routed.first_seen(), &[], "{name}");
        assert_eq!(parsed.sad_paths(), &[], "{name}");
        let [group] = routed.endorsements() else {
            return Err(format!("{name}: {:?}", routed.endorsements()).into());
        };
        assert_eq!(pair(group.span()), vector.span("endorsements"), "{name}");
        let [endorsement] = group.endorsements() else {
            return Err(format!("{name}: {:?}", group.endorsements()).into());
        };
        let endorser = endorsement.receiptor().as_saider().unwrap();
        assert_eq!(endorser.to_qb64(), fx.prefix_qb64, "{name}");
        assert_eq!(endorsement.sn().value(), 0, "{name}");
        assert_eq!(endorsement.said().to_qb64(), fx.icp_said_qb64, "{name}");
        assert_eq!(
            qb64s(endorsement.signatures()),
            slice::from_ref(&fx.ixn_signature),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn keripy_sad_path_carries_the_embedded_attachments_in_both_genera() -> Fallible<()> {
    let fx = fixture();
    let cloned = fx.frames["cloned_icp"].parse()?;
    let [cloned_first_seen] = cloned.transposable().first_seen() else {
        return Err("cloned replay has one first-seen group".into());
    };
    let couple = &cloned_first_seen.span().slice(cloned.raw())[4..];
    for name in ["sad_path_v1", "sad_path_enclosed_v1", "sad_path_v2"] {
        let vector = &fx.frames[name];
        let parsed = vector.parse()?;
        assert_eq!(
            qb64s(parsed.controller_sigs()),
            slice::from_ref(&fx.ixn_signature),
            "{name}"
        );
        let [sad_path] = parsed.sad_paths() else {
            return Err(format!("{name}: {:?}", parsed.sad_paths()).into());
        };
        assert_eq!(pair(sad_path.span()), vector.span("pathed"), "{name}");
        assert_eq!(pair(sad_path.path()), vector.span("path"), "{name}");
        assert_eq!(pair(sad_path.material()), vector.span("material"), "{name}");
        assert_eq!(sad_path.path_qb64(), fx.path_qb64, "{name}");
        assert_eq!(
            sad_path.path().slice(parsed.raw()),
            fx.path_qb64.as_bytes(),
            "{name}"
        );
        let embedded = sad_path.attachments();
        assert_eq!(
            qb64s(embedded.controller_sigs()),
            slice::from_ref(&fx.icp_signature),
            "{name}"
        );
        assert_eq!(
            values(embedded).2,
            values(cloned.transposable()).2,
            "{name}"
        );
        let [first_seen] = embedded.first_seen() else {
            return Err(format!("{name}: {:?}", embedded.first_seen()).into());
        };
        let material = sad_path.material();
        assert_eq!(
            first_seen.span().offset() + first_seen.span().len(),
            material.offset() + material.len(),
            "{name}"
        );
        assert_eq!(
            &first_seen.span().slice(parsed.raw())[4..],
            couple,
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn keripy_v1_sad_path_material_is_the_embedded_replay_verbatim() -> Fallible<()> {
    let fx = fixture();
    let cloned = fx.frames["cloned_icp"].parse()?;
    let carrier = fx.frames["sad_path_v1"].parse()?;
    let material = carrier.sad_paths()[0].material().slice(carrier.raw());
    let rebuilt = reframe(&cloned, material, CesrVersion::V1)?;
    assert_eq!(rebuilt.raw(), cloned.raw());
    assert_eq!(rebuilt, cloned);
    Ok(())
}

#[test]
fn keripy_group_spans_reparse_to_the_same_attachments() -> Fallible<()> {
    let fx = fixture();
    for (name, vector) in &fx.frames {
        let parsed = vector.parse()?;
        let routed = parsed.transposable();
        let mut groups = Vec::new();
        let recorded = routed
            .endorsements()
            .iter()
            .map(EndorsementGroup::span)
            .chain(routed.first_seen().iter().map(FirstSeenGroup::span))
            .chain(parsed.sad_paths().iter().map(SadPathAttachment::span));
        for span in recorded {
            groups.extend_from_slice(span.slice(parsed.raw()));
        }
        let rebuilt = reframe(&parsed, &groups, vector.genus())?;
        let original = values(routed);
        let reparsed = values(rebuilt.transposable());
        assert_eq!(reparsed.1, original.1, "{name}: endorsements");
        assert_eq!(reparsed.2, original.2, "{name}: first-seen");
        assert_eq!(
            rebuilt
                .sad_paths()
                .iter()
                .map(|path| (path.path_qb64().to_owned(), values(path.attachments())))
                .collect::<Vec<_>>(),
            parsed
                .sad_paths()
                .iter()
                .map(|path| (path.path_qb64().to_owned(), values(path.attachments())))
                .collect::<Vec<_>>(),
            "{name}: sad paths"
        );
    }
    Ok(())
}

#[test]
fn keripy_binary_attachments_route_alike_with_spans_mapped_four_to_three() -> Fallible<()> {
    let fx = fixture();
    for (name, vector) in &fx.frames {
        let text = vector.parse()?;
        let qb2 = binary(&text, vector.genus())?;
        let body_len = text.body_span().len();
        assert_eq!(
            values(qb2.transposable()),
            values(text.transposable()),
            "{name}"
        );
        assert_eq!(
            spans(qb2.transposable()),
            spans(text.transposable())
                .into_iter()
                .map(|span| to_qb2(span, body_len))
                .collect::<Vec<_>>(),
            "{name}"
        );
        assert_eq!(qb2.sad_paths().len(), text.sad_paths().len(), "{name}");
        for (binary_path, text_path) in qb2.sad_paths().iter().zip(text.sad_paths()) {
            assert_eq!(binary_path.path_qb64(), text_path.path_qb64(), "{name}");
            assert_eq!(
                values(binary_path.attachments()),
                values(text_path.attachments()),
                "{name}"
            );
            for (binary_span, text_span) in [
                (binary_path.span(), text_path.span()),
                (binary_path.path(), text_path.path()),
                (binary_path.material(), text_path.material()),
            ] {
                assert_eq!(
                    pair(binary_span),
                    to_qb2(pair(text_span), body_len),
                    "{name}"
                );
            }
            assert_eq!(
                spans(binary_path.attachments()),
                spans(text_path.attachments())
                    .into_iter()
                    .map(|span| to_qb2(span, body_len))
                    .collect::<Vec<_>>(),
                "{name}"
            );
        }
    }
    Ok(())
}

/// The rejection of `parsed`'s body followed by `groups`.
fn rejection(parsed: &ParsedCesrFrame, groups: &[u8]) -> Fallible<ParsedFrameError> {
    reframe(parsed, groups, CesrVersion::V1).map_or_else(
        |err| err.downcast::<ParsedFrameError>().map(|boxed| *boxed),
        |accepted| Err(format!("accepted {:?}", accepted.transposable()).into()),
    )
}

/// A V1 `-L` group over `path` + `material`.
fn pathed(path: &[u8], material: &[u8]) -> Fallible<Vec<u8>> {
    let mut payload = path.to_vec();
    payload.extend_from_slice(material);
    let mut group = CounterCodeV1::PathedMaterialCouples
        .encode_count_auto(u32::try_from(payload.len() / 4)?)?;
    group.extend_from_slice(&payload);
    Ok(group)
}

#[test]
fn a_sad_path_nested_in_a_sad_path_is_an_unexpected_attachment() -> Fallible<()> {
    let fx = fixture();
    let parsed = fx.frames["sad_path_v1"].parse()?;
    let sad_path = &parsed.sad_paths()[0];
    let material = sad_path.material().slice(parsed.raw());
    let inner = pathed(fx.path_qb64.as_bytes(), material)?;
    let err = rejection(&parsed, &pathed(fx.path_qb64.as_bytes(), &inner)?)?;
    assert!(
        matches!(
            err,
            ParsedFrameError::Attachments(EventMessageError::UnexpectedGroup {
                group: "PathedMaterialCouples"
            })
        ),
        "{err:?}"
    );
    Ok(())
}

#[test]
fn an_attachment_group_nested_twice_under_a_sad_path_is_an_unexpected_attachment() -> Fallible<()> {
    let fx = fixture();
    let parsed = fx.frames["sad_path_v1"].parse()?;
    let material = parsed.sad_paths()[0].material().slice(parsed.raw());
    let mut nested =
        CounterCodeV1::AttachmentGroup.encode_count_auto(u32::try_from(material.len() / 4)?)?;
    nested.extend_from_slice(material);
    let err = rejection(&parsed, &pathed(fx.path_qb64.as_bytes(), &nested)?)?;
    assert!(
        matches!(
            err,
            ParsedFrameError::Attachments(EventMessageError::UnexpectedGroup {
                group: "AttachmentGroup"
            })
        ),
        "{err:?}"
    );
    Ok(())
}

#[test]
fn a_body_inside_sad_path_material_is_rejected_by_framing() -> Fallible<()> {
    let fx = fixture();
    let parsed = fx.frames["sad_path_v1"].parse()?;
    let mut material = parsed.sad_paths()[0]
        .material()
        .slice(parsed.raw())
        .to_vec();
    material.extend_from_slice(b"{{{{");
    let err = rejection(&parsed, &pathed(fx.path_qb64.as_bytes(), &material)?)?;
    assert!(
        matches!(
            err,
            ParsedFrameError::Scan(FrameRejectReason::Malformed(ParseError::EnclosedContent {
                enclosure: EnclosureKind::PathedMaterial,
                found: ColdCode::Json,
            }))
        ),
        "{err:?}"
    );
    Ok(())
}

#[test]
fn a_first_seen_couple_without_a_datetime_is_rejected() -> Fallible<()> {
    let fx = fixture();
    let parsed = fx.frames["cloned_icp"].parse()?;
    let mut group = b"-EAB0AAAAAAAAAAAAAAAAAAAAAAA".to_vec();
    group.extend_from_slice(fx.icp_said_qb64.as_bytes());
    let err = rejection(&parsed, &group)?;
    let ParsedFrameError::FirstSeenWithoutDateTime { found } = err else {
        return Err(format!("{err:?}").into());
    };
    assert_eq!(found, fx.icp_said_qb64);
    Ok(())
}

#[test]
fn every_truncation_of_an_enclosed_sad_path_frame_is_truncated_at_eof() -> Fallible<()> {
    let fx = fixture();
    let vector = &fx.frames["sad_path_enclosed_v1"];
    let body_len = usize::try_from(vector.parse()?.body_span().len())?;
    let wire = vector.message.as_bytes();
    for cut in (1..wire.len()).filter(|&cut| cut != body_len) {
        let truncated = ParsedCesrFrame::parse(Bytes::copy_from_slice(&wire[..cut]), limits());
        assert!(
            matches!(
                truncated,
                Err(ParsedFrameError::Scan(
                    FrameRejectReason::TruncatedAtEof { .. }
                ))
            ),
            "cut at {cut}: {truncated:?}"
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn mutated_keripy_transposable_frames_never_panic_and_spans_stay_in_bounds(
        frame in 0usize..6,
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..=4),
    ) {
        let fx = fixture();
        let vector = fx.frames.values().nth(frame).unwrap();
        let mut wire = vector.message.clone().into_bytes();
        for (at, byte) in edits {
            let i = at.index(wire.len());
            wire[i] = byte;
        }
        let raw_len = u32::try_from(wire.len()).unwrap();
        if let Ok(parsed) =
            ParsedCesrFrame::parse_with_genus(Bytes::from(wire), limits(), vector.genus())
        {
            let routed = parsed.transposable();
            let mut all = spans(routed);
            for path in parsed.sad_paths() {
                all.extend([pair(path.span()), pair(path.path()), pair(path.material())]);
                all.extend(spans(path.attachments()));
            }
            for [offset, len] in all {
                prop_assert!(offset + len <= raw_len, "{offset}+{len} > {raw_len}");
            }
        }
    }
}
