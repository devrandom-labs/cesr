//! The typed message entry points across CESR genera: `parse_with_genus`
//! on [`Message`], [`EventMessage`], [`ReceiptMessage`] and [`TelMessage`]
//! frames a KERI 1.0 or KERI 2.00 body with attachment groups counted under
//! either code table, where `parse` is the genus 1.00 framer for KERI 1.0
//! bodies.
//!
//! keripy is the oracle for every byte read here: the KERI 2.00 KEL of
//! `scripts/keripy_keri20_gen.py`, the routed messages of
//! `scripts/keripy_keri20_routed_oracle.py`, and the genus 1.00 KEL,
//! receipt and TEL corpora (pin `de59bc7d`). Test names contain `keripy`
//! where they consume those fixtures so the nightly differential filter
//! picks them up.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    reason = "integration test binary — unwrap documents the failing invariant"
)]

use std::error::Error;
use std::sync::LazyLock;

use bytes::BytesMut;
use cesr::core::counter::{CounterCodeV1, CounterCodeV2};
use cesr::core::matter::MatterPart;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::error::ParsingError;
use cesr::core::primitives::Siger;
use cesr::core::version::CesrVersion;
use cesr_stream::encode::EncodeCount;
use cesr_stream::error::{LimitKind, ParseError};
use cesr_stream::scanner::{FrameRejectReason, FrameWorkLimits};
use cesr_stream::{CesrEncode, CesrGroup, FrameLimits, V1, V2};
use keri_codec::{
    CesrFrameLimits, CodecError, DeserializeError, EventMessage, EventMessageError, ExnMessage,
    JsonLimits, Message, MessageError, MessageLimits, PathedAttachment, ReceiptMessage,
    ReceiptMessageError, TelMessage,
};
use keri_events::{MessageType, ProtocolGenusVersion};
use serde_json::Value;

type Fallible<T> = Result<T, Box<dyn Error>>;

const KERI20_KEL: &[u8] = include_bytes!("fixtures/keripy_keri20_kel_signed.cesr");
const KERI10_KEL: &[u8] = include_bytes!("fixtures/keripy_kel_signed.cesr");
const ROUTED: &str = include_str!("corpus/discovery/v2.jsonl");
const RECEIPTS: &str = include_str!("corpus/keripy/parity/receipts.jsonl");
const TEL: &str = include_str!("corpus/tel/signed.jsonl");
const IPEX: &str = include_str!("corpus/ipex/flow.jsonl");

static KERI20: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("fixtures/keripy_keri20_kel.json")).unwrap()
});

fn rows(corpus: &'static str) -> Vec<Value> {
    corpus
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn field<'v>(row: &'v Value, name: &str) -> &'v str {
    row[name].as_str().unwrap()
}

fn keri20(pointer: &str) -> &'static str {
    KERI20.pointer(pointer).and_then(Value::as_str).unwrap()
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

const fn scanned() -> CesrFrameLimits {
    CesrFrameLimits::new(WORK, json())
}

const fn framed() -> MessageLimits {
    MessageLimits::new(
        FrameLimits {
            max_body_bytes: 1 << 20,
            max_attachment_bytes: 1 << 20,
            max_attachment_groups: 64,
            max_group_elements: 256,
            max_signatures: 256,
            max_nested_groups: 64,
            max_nesting_depth: 4,
        },
        json(),
    )
}

fn qb64s(sigs: &[Siger<'_>]) -> Vec<String> {
    sigs.iter().map(Siger::to_qb64).collect()
}

/// `payload` under a genus 2.00 `code` counter of its quadlets.
fn counted_v2(code: CounterCodeV2, payload: &[u8]) -> Fallible<Vec<u8>> {
    assert_eq!(payload.len() % 4, 0);
    let mut group = code.encode_count_auto(u32::try_from(payload.len() / 4)?)?;
    group.extend_from_slice(payload);
    Ok(group)
}

/// The qb64 length of the primitive at the head of `text`.
fn primitive_len(text: &[u8]) -> Fallible<usize> {
    Ok(MatterBuilder::new()
        .from_qualified_base64(text)?
        .to_qb64()
        .len())
}

/// One genus 1.00 group counted under the genus 2.00 code table. The
/// group encoder re-emits a group's payload as parsed, so the counters
/// nested in a transferable endorsement or under a SAD path are re-counted
/// here.
fn recount_v2(group: CesrGroup, out: &mut BytesMut) -> Fallible<()> {
    match group {
        CesrGroup::TransIdxSigGroups(endorsements) => {
            let mut elements = BytesMut::new();
            for (prefix, sn, said, sigs) in endorsements.into_vec()? {
                elements.extend_from_slice(prefix.to_qb64().as_bytes());
                elements.extend_from_slice(sn.to_qb64().as_bytes());
                elements.extend_from_slice(said.to_qb64().as_bytes());
                CesrEncode::<V2>::encode_cesr(&sigs, &mut elements)?;
            }
            out.extend_from_slice(&counted_v2(CounterCodeV2::TransIdxSigGroups, &elements)?);
        }
        CesrGroup::PathedMaterialCouples(couple) => {
            let (path, material) = couple
                .raw_bytes()
                .split_at(primitive_len(couple.raw_bytes())?);
            let payload = joined(path, &recounted_v2(material)?);
            out.extend_from_slice(&counted_v2(CounterCodeV2::PathedMaterialCouples, &payload)?);
        }
        other => CesrEncode::<V2>::encode_cesr(&other, out)?,
    }
    Ok(())
}

/// A genus 1.00 attachment region with every group re-counted under the
/// genus 2.00 code table (and an enclosing `-V` envelope dropped).
fn recounted_v2(mut attachments: &[u8]) -> Fallible<Vec<u8>> {
    let mut out = BytesMut::new();
    while !attachments.is_empty() {
        let (group, rest) = CesrGroup::parse(attachments)?;
        match group {
            CesrGroup::AttachmentGroup(frame) => {
                for inner in frame {
                    recount_v2(inner?, &mut out)?;
                }
            }
            other => recount_v2(other, &mut out)?,
        }
        attachments = rest;
    }
    Ok(out.to_vec())
}

/// A genus 2.00 attachment region re-counted under the genus 1.00 table.
fn recounted_v1(mut attachments: &[u8]) -> Fallible<Vec<u8>> {
    let mut out = BytesMut::new();
    while !attachments.is_empty() {
        let (group, rest) = CesrGroup::parse_v2(attachments)?;
        match group {
            CesrGroup::AttachmentGroup(frame) => {
                for inner in frame {
                    CesrEncode::<V1>::encode_cesr(&inner?, &mut out)?;
                }
            }
            other => CesrEncode::<V1>::encode_cesr(&other, &mut out)?,
        }
        attachments = rest;
    }
    Ok(out.to_vec())
}

fn joined(body: &[u8], attachments: &[u8]) -> Vec<u8> {
    [body, attachments].concat()
}

// ---------------------------------------------------------------------------
// KERI 2.00 bodies
// ---------------------------------------------------------------------------

#[test]
fn keripy_keri20_kel_stream_parses_as_typed_event_messages() -> Fallible<()> {
    let mut stream = KERI20_KEL;
    for sn in 0..3 {
        let body = keri20(&format!("/bodies/{sn}"));
        let (message, rest) = Message::parse_with_genus(stream, scanned(), CesrVersion::V2)?;
        let Message::Event(event) = message else {
            return Err(format!("frame {sn} is not a key event message").into());
        };
        assert_eq!(event.body(), body.as_bytes(), "frame {sn}");
        assert_eq!(event.event().protocol(), ProtocolGenusVersion::Keri20);
        assert_eq!(
            qb64s(event.sigs()),
            [keri20(&format!("/signatures/{sn}"))],
            "frame {sn}"
        );
        assert!(event.wigs().is_empty(), "frame {sn}");

        let (direct, direct_rest) =
            EventMessage::parse_with_genus(stream, scanned(), CesrVersion::V2)?;
        assert_eq!(direct.body(), event.body(), "frame {sn}");
        assert_eq!(direct.sigs(), event.sigs(), "frame {sn}");
        assert_eq!(direct_rest, rest, "frame {sn}");
        stream = rest;
    }
    assert!(stream.is_empty());
    Ok(())
}

#[test]
fn keripy_keri20_body_parses_under_genus_1_counters_only_by_genus() -> Fallible<()> {
    let body = keri20("/bodies/0").as_bytes();
    let (first, _) = EventMessage::parse_with_genus(KERI20_KEL, scanned(), CesrVersion::V2)?;
    let frame_len = KERI20_KEL.len() - {
        let (_, rest) = EventMessage::parse_with_genus(KERI20_KEL, scanned(), CesrVersion::V2)?;
        rest.len()
    };
    let attachments = recounted_v1(&KERI20_KEL[body.len()..frame_len])?;
    assert_eq!(
        attachments,
        format!("-AAB{}", keri20("/signatures/0")).as_bytes()
    );
    let wire = joined(body, &attachments);

    let (message, rest) = EventMessage::parse_with_genus(&wire, scanned(), CesrVersion::V1)?;
    assert!(rest.is_empty());
    assert_eq!(message.body(), body);
    assert_eq!(message.sigs(), first.sigs());
    assert!(matches!(
        Message::parse_with_genus(&wire, scanned(), CesrVersion::V1)?,
        (Message::Event(_), [])
    ));

    // The genus 1.00 framer sizes bodies by the KERI 1.0 version string.
    assert!(matches!(
        EventMessage::parse(&wire, framed()),
        Err(EventMessageError::Frame(ParseError::UnsupportedVersion {
            version: CesrVersion::V2
        }))
    ));
    assert!(matches!(
        Message::parse(&wire, framed()),
        Err(MessageError::Frame(ParseError::UnsupportedVersion {
            version: CesrVersion::V2
        }))
    ));
    Ok(())
}

#[test]
fn keripy_keri20_routed_stream_dispatches_on_the_message_type() -> Fallible<()> {
    let corpus = rows(ROUTED);
    let cases = [
        ("qry_kel", MessageType::Qry),
        ("rpy_end_add", MessageType::Rpy),
        ("rpy_loc_nontrans", MessageType::Rpy),
        ("exn_apply", MessageType::Exn),
    ];
    let row = |case: &str| corpus.iter().find(|row| row["case"] == case).unwrap();
    let wire: Vec<u8> = cases
        .iter()
        .flat_map(|(case, _)| field(row(case), "signed").bytes())
        .collect();

    let mut stream = wire.as_slice();
    for (case, kind) in cases {
        let fixture = row(case);
        let (message, rest) = Message::parse_with_genus(stream, scanned(), CesrVersion::V2)?;
        assert_eq!(
            stream.len() - rest.len(),
            field(fixture, "signed").len(),
            "{case}"
        );
        match (&message, kind) {
            (Message::Routed(routed), MessageType::Qry | MessageType::Rpy) => {
                assert_eq!(routed.routed().kind(), kind, "{case}");
                assert_eq!(routed.body(), field(fixture, "raw").as_bytes(), "{case}");
                assert_eq!(
                    routed.routed().revision().protocol(),
                    ProtocolGenusVersion::Keri20,
                    "{case}"
                );
            }
            (Message::Exn(exchange), MessageType::Exn) => {
                assert_eq!(exchange.body(), field(fixture, "raw").as_bytes(), "{case}");
                assert_eq!(exchange.exn().protocol(), ProtocolGenusVersion::Keri20);
                assert_eq!(qb64s(exchange.sigs()), [field(fixture, "signature")]);
            }
            _ => return Err(format!("{case} dispatched as {message:?}").into()),
        }
        stream = rest;
    }
    assert!(stream.is_empty());
    Ok(())
}

// ---------------------------------------------------------------------------
// KERI 1.0 bodies in either genus
// ---------------------------------------------------------------------------

#[test]
fn keripy_keri10_kel_parses_identically_through_both_entry_points() -> Fallible<()> {
    let mut stream = KERI10_KEL;
    let mut count = 0;
    while !stream.is_empty() {
        let (Message::Event(reference), reference_rest) = Message::parse(stream, framed())? else {
            return Err("the genus 1.00 KEL holds only key events".into());
        };
        let (Message::Event(by_genus), scanned_rest) =
            Message::parse_with_genus(stream, scanned(), CesrVersion::V1)?
        else {
            return Err("the scanner dispatched a key event elsewhere".into());
        };
        assert_eq!(by_genus.body(), reference.body(), "frame {count}");
        assert_eq!(by_genus.event(), reference.event(), "frame {count}");
        assert_eq!(by_genus.sigs(), reference.sigs(), "frame {count}");
        assert_eq!(by_genus.wigs(), reference.wigs(), "frame {count}");
        assert_eq!(scanned_rest, reference_rest, "frame {count}");

        let frame_len = stream.len() - reference_rest.len();
        let recounted = joined(
            reference.body(),
            &recounted_v2(&stream[reference.body().len()..frame_len])?,
        );
        let (genus2, genus2_rest) =
            EventMessage::parse_with_genus(&recounted, scanned(), CesrVersion::V2)?;
        assert!(genus2_rest.is_empty(), "frame {count}");
        assert_eq!(genus2.event(), reference.event(), "frame {count}");
        assert_eq!(genus2.sigs(), reference.sigs(), "frame {count}");
        assert_eq!(genus2.wigs(), reference.wigs(), "frame {count}");

        stream = reference_rest;
        count += 1;
    }
    assert_eq!(count, 3);
    Ok(())
}

fn receipt_view(message: &ReceiptMessage<'_>) -> (Vec<(String, String)>, Vec<String>, String) {
    (
        message
            .couples()
            .iter()
            .map(|couple| {
                (
                    couple.receiptor().as_matter().to_qb64(),
                    couple.signature().to_qb64(),
                )
            })
            .collect(),
        qb64s(message.wigs()),
        format!("{:?}", message.trans_receipts()),
    )
}

#[test]
fn keripy_receipts_parse_identically_under_both_code_tables() -> Fallible<()> {
    let framed_rows: Vec<Value> = rows(RECEIPTS)
        .into_iter()
        .filter(|row| row["kind"] == "framed")
        .collect();
    assert_eq!(framed_rows.len(), 5);
    for row in &framed_rows {
        let case = field(row, "case");
        let stream = field(row, "stream").as_bytes();
        let (reference, rest) = ReceiptMessage::parse(stream, framed())?;
        assert!(rest.is_empty(), "{case}");
        let counts = &row["counts"];
        assert_eq!(
            [
                reference.couples().len(),
                reference.wigs().len(),
                reference.trans_receipts().len()
            ]
            .map(Value::from),
            [&counts["couples"], &counts["wigs"], &counts["trans"]].map(Value::clone),
            "{case}"
        );

        let (genus1, genus1_rest) =
            ReceiptMessage::parse_with_genus(stream, scanned(), CesrVersion::V1)?;
        assert!(genus1_rest.is_empty(), "{case}");
        assert_eq!(genus1.receipt(), reference.receipt(), "{case}");
        assert_eq!(receipt_view(&genus1), receipt_view(&reference), "{case}");

        let recounted = joined(
            reference.body(),
            &recounted_v2(&stream[reference.body().len()..])?,
        );
        assert_ne!(recounted, stream, "{case}");
        let (Message::Receipt(genus2), genus2_rest) =
            Message::parse_with_genus(&recounted, scanned(), CesrVersion::V2)?
        else {
            return Err(format!("{case} did not dispatch as a receipt").into());
        };
        assert!(genus2_rest.is_empty(), "{case}");
        assert_eq!(genus2.receipt(), reference.receipt(), "{case}");
        assert_eq!(receipt_view(&genus2), receipt_view(&reference), "{case}");
        assert_eq!(
            genus2.trans_receipts(),
            reference.trans_receipts(),
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn keripy_tel_events_parse_identically_under_both_code_tables() -> Fallible<()> {
    let corpus = rows(TEL);
    assert_eq!(corpus.len(), 7);
    for row in &corpus {
        let case = field(row, "case");
        let body = field(row, "raw").as_bytes();
        let signature = field(row, "sig_qb64");
        let genus1_wire = joined(body, format!("-AAB{signature}").as_bytes());
        let (reference, rest) = TelMessage::parse(&genus1_wire, framed())?;
        assert!(rest.is_empty(), "{case}");
        assert_eq!(qb64s(reference.sigs()), [signature], "{case}");

        let (genus1, genus1_rest) =
            TelMessage::parse_with_genus(&genus1_wire, scanned(), CesrVersion::V1)?;
        assert!(genus1_rest.is_empty(), "{case}");
        assert_eq!(genus1.event(), reference.event(), "{case}");
        assert_eq!(genus1.sigs(), reference.sigs(), "{case}");

        let genus2_wire = joined(body, &recounted_v2(&genus1_wire[body.len()..])?);
        assert_eq!(
            &genus2_wire[body.len()..],
            format!("-KAW{signature}").as_bytes(),
            "{case}"
        );
        let (Message::Tel(genus2), genus2_rest) =
            Message::parse_with_genus(&genus2_wire, scanned(), CesrVersion::V2)?
        else {
            return Err(format!("{case} did not dispatch as a TEL event").into());
        };
        assert!(genus2_rest.is_empty(), "{case}");
        assert_eq!(genus2.event(), reference.event(), "{case}");
        assert_eq!(genus2.sigs(), reference.sigs(), "{case}");
        assert_eq!(genus2.source(), None, "{case}");
        assert!(genus2.backer_sigs().is_empty(), "{case}");

        // Genus 2.00 counts quadlets: the genus 1.00 reading of `-KAW` is
        // 22 controller signatures, of which one arrived.
        assert!(
            matches!(
                TelMessage::parse(&genus2_wire, framed()),
                Err(EventMessageError::Frame(_))
            ),
            "{case}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pathed material on an exchange message
// ---------------------------------------------------------------------------

/// A pinned IPEX frame split at the end of its body.
struct Flow {
    case: String,
    wire: Vec<u8>,
    body_len: usize,
}

impl Flow {
    fn attachments(&self) -> &[u8] {
        &self.wire[self.body_len..]
    }
}

fn flows() -> Vec<Flow> {
    rows(IPEX)
        .iter()
        .map(|row| Flow {
            case: field(row, "case").to_owned(),
            wire: field(row, "wire").as_bytes().to_vec(),
            body_len: field(row, "raw").len(),
        })
        .collect()
}

fn flow(case: &str) -> Flow {
    flows().into_iter().find(|row| row.case == case).unwrap()
}

/// What one pathed couple carries: its path, material and signatures.
fn couple_view(couple: &PathedAttachment) -> Fallible<(String, Vec<u8>, Vec<String>)> {
    Ok((
        couple.path_qb64().to_owned(),
        couple.material().to_vec(),
        qb64s(&couple.controller_signatures()?),
    ))
}

/// A genus 1.00 `-L` group over `payload`.
fn pathed_v1(payload: &[u8]) -> Fallible<Vec<u8>> {
    assert_eq!(payload.len() % 4, 0);
    let mut group = CounterCodeV1::PathedMaterialCouples
        .encode_count_auto(u32::try_from(payload.len() / 4)?)?;
    group.extend_from_slice(payload);
    Ok(group)
}

/// The offer frame's `-A` signature group, its proof path and the path's
/// material, as written by keripy.
struct OfferParts {
    body: Vec<u8>,
    signatures: Vec<u8>,
    path: Vec<u8>,
    material: Vec<u8>,
}

fn offer_parts() -> Fallible<OfferParts> {
    let offer = flow("offer");
    let (CesrGroup::ControllerIdxSigs(_), pathed) = CesrGroup::parse(offer.attachments())? else {
        return Err("the offer leads with its controller signatures".into());
    };
    let signatures_len = offer.attachments().len() - pathed.len();
    let (CesrGroup::PathedMaterialCouples(couple), []) = CesrGroup::parse(pathed)? else {
        return Err("the offer ends with its proof path".into());
    };
    let (path, material) = couple
        .raw_bytes()
        .split_at(primitive_len(couple.raw_bytes())?);
    Ok(OfferParts {
        body: offer.wire[..offer.body_len].to_vec(),
        signatures: offer.attachments()[..signatures_len].to_vec(),
        path: path.to_vec(),
        material: material.to_vec(),
    })
}

/// `path` with its last character changed: another label of the same size.
fn sibling_path(path: &[u8]) -> Vec<u8> {
    let (last, head) = path.split_last().unwrap();
    [head, &[if *last == b'A' { b'B' } else { b'A' }]].concat()
}

#[test]
fn keripy_ipex_pathed_proofs_read_identically_under_both_code_tables() -> Fallible<()> {
    let corpus = flows();
    assert_eq!(corpus.len(), 13);
    let mut pathed_frames = 0;
    for row in &corpus {
        let case = row.case.as_str();
        let (reference, rest) = ExnMessage::parse(&row.wire, framed())?;
        assert!(rest.is_empty(), "{case}");

        let (genus1, genus1_rest) =
            ExnMessage::parse_with_genus(&row.wire, scanned(), CesrVersion::V1)?;
        assert!(genus1_rest.is_empty(), "{case}");
        assert_eq!(genus1.exn(), reference.exn(), "{case}");
        assert_eq!(genus1.sigs(), reference.sigs(), "{case}");
        assert_eq!(genus1.pathed().len(), reference.pathed().len(), "{case}");

        let recounted = joined(reference.body(), &recounted_v2(row.attachments())?);
        let (Message::Exn(genus2), genus2_rest) =
            Message::parse_with_genus(&recounted, scanned(), CesrVersion::V2)?
        else {
            return Err(format!("{case} did not dispatch as an exchange").into());
        };
        assert!(genus2_rest.is_empty(), "{case}");
        assert_eq!(genus2.exn(), reference.exn(), "{case}");
        assert_eq!(genus2.sigs(), reference.sigs(), "{case}");
        assert_eq!(genus2.pathed().len(), reference.pathed().len(), "{case}");
        for (couple, expected) in genus2.pathed().iter().zip(reference.pathed()) {
            assert_eq!(expected.genus(), CesrVersion::V1, "{case}");
            assert_eq!(couple.genus(), CesrVersion::V2, "{case}");
            assert_eq!(couple.path_qb64(), expected.path_qb64(), "{case}");
            assert_eq!(
                couple.material(),
                recounted_v2(expected.material())?,
                "{case}"
            );
            assert_eq!(
                couple.controller_signatures()?,
                expected.controller_signatures()?,
                "{case}"
            );
            pathed_frames += 1;
        }
    }
    assert_eq!(pathed_frames, 8);
    Ok(())
}

#[test]
fn keripy_ipex_one_pathed_group_carries_several_couples() -> Fallible<()> {
    let OfferParts {
        body,
        signatures,
        path,
        material,
    } = offer_parts()?;
    let other = sibling_path(&path);
    let proof = qb64s(
        &ExnMessage::parse(&flow("offer").wire, framed())?.0.pathed()[0].controller_signatures()?,
    );
    assert_eq!(proof.len(), 1);
    let expected = [&path, &other].map(|label| {
        (
            String::from_utf8(label.clone()).unwrap(),
            material.clone(),
            proof.clone(),
        )
    });

    let couples = [&path[..], &material, &other, &material].concat();
    let genus1 = [&body[..], &signatures, &pathed_v1(&couples)?].concat();
    let (message, rest) = ExnMessage::parse(&genus1, framed())?;
    assert!(rest.is_empty());
    let read = message
        .pathed()
        .iter()
        .map(couple_view)
        .collect::<Fallible<Vec<_>>>()?;
    assert_eq!(read, expected);

    let genus2_material = recounted_v2(&material)?;
    let genus2_couples = [&path[..], &genus2_material, &other, &genus2_material].concat();
    let genus2 = [
        &body[..],
        &recounted_v2(&signatures)?,
        &counted_v2(CounterCodeV2::PathedMaterialCouples, &genus2_couples)?,
    ]
    .concat();
    let (message2, rest2) = ExnMessage::parse_with_genus(&genus2, scanned(), CesrVersion::V2)?;
    assert!(rest2.is_empty());
    let read2 = message2
        .pathed()
        .iter()
        .map(couple_view)
        .collect::<Fallible<Vec<_>>>()?;
    assert_eq!(
        read2,
        expected.map(|(label, _, sigs)| (label, genus2_material.clone(), sigs))
    );
    Ok(())
}

#[test]
fn keripy_ipex_pathed_couples_share_the_frame_budgets() -> Fallible<()> {
    let OfferParts {
        body,
        signatures,
        path,
        material,
    } = offer_parts()?;
    let other = sibling_path(&path);
    let third = sibling_path(&other[..other.len() - 1])
        .into_iter()
        .chain(other.last().copied())
        .collect::<Vec<u8>>();
    let framed_with = |couples: &[u8], frame: FrameLimits| -> Fallible<_> {
        let wire = [&body[..], &signatures, &pathed_v1(couples)?].concat();
        Ok(ExnMessage::parse(&wire, MessageLimits::new(frame, json()))
            .map(|(message, _)| message.pathed().len()))
    };
    let two = [&path[..], &material, &other, &material].concat();
    let three = [&two[..], &third, &material].concat();

    // One exn signature and one proof signature per couple.
    let budget = |max_signatures| FrameLimits {
        max_signatures,
        ..framed().frame
    };
    assert_eq!(
        framed_with(&two, budget(3))?.map_err(|err| format!("{err:?}")),
        Ok(2)
    );
    let Err(EventMessageError::Frame(ParseError::LimitExceeded {
        kind: LimitKind::Signatures,
        limit: 2,
        actual: 3,
    })) = framed_with(&two, budget(2))?
    else {
        return Err("the second couple's signature must exceed the frame budget".into());
    };

    let groups = FrameLimits {
        max_attachment_groups: 2,
        ..framed().frame
    };
    assert_eq!(
        framed_with(&two, groups)?.map_err(|err| format!("{err:?}")),
        Ok(2)
    );
    let Err(EventMessageError::InvalidPathedMaterial { reason }) = framed_with(&three, groups)?
    else {
        return Err("a third couple must exceed the pathed group budget".into());
    };
    assert_eq!(reason, "too many pathed groups");
    Ok(())
}

/// The `InvalidPathedMaterial` reason one genus gives a pathed payload.
type Rejection<'r> = &'r dyn Fn(Vec<u8>) -> Fallible<&'static str>;

#[test]
fn keripy_ipex_malformed_pathed_couples_are_typed_in_both_genera() -> Fallible<()> {
    let OfferParts {
        body,
        signatures,
        path,
        material,
    } = offer_parts()?;
    let other = sibling_path(&path);
    let stray = b"EKqVgt8ZR9qm-cGEzooIC0-35PtXqpdmZYtTNdcfPYbU";
    let genus2_material = recounted_v2(&material)?;
    let genus2_signatures = recounted_v2(&signatures)?;

    let reason_v1 = |couples: Vec<u8>| -> Fallible<&'static str> {
        let wire = [&body[..], &signatures, &pathed_v1(&couples)?].concat();
        match ExnMessage::parse(&wire, framed()) {
            Err(EventMessageError::InvalidPathedMaterial { reason }) => Ok(reason),
            unexpected => {
                Err(format!("expected invalid pathed material, got {unexpected:?}").into())
            }
        }
    };
    let reason_v2 = |couples: Vec<u8>| -> Fallible<&'static str> {
        let wire = [
            &body[..],
            &genus2_signatures,
            &counted_v2(CounterCodeV2::PathedMaterialCouples, &couples)?,
        ]
        .concat();
        match ExnMessage::parse_with_genus(&wire, scanned(), CesrVersion::V2) {
            Err(EventMessageError::InvalidPathedMaterial { reason }) => Ok(reason),
            unexpected => {
                Err(format!("expected invalid pathed material, got {unexpected:?}").into())
            }
        }
    };

    let genera: [(Rejection<'_>, &Vec<u8>); 2] =
        [(&reason_v1, &material), (&reason_v2, &genus2_material)];
    for (reason, groups) in genera {
        // A path directly followed by the next path has no material.
        assert_eq!(
            reason([&path[..], &other, groups].concat())?,
            "path has no material"
        );
        // So has a path that ends the group.
        assert_eq!(
            reason([&path[..], groups, &other].concat())?,
            "path has no material"
        );
        // The primitive after a couple's groups must be the next path.
        assert_eq!(
            reason([&path[..], groups, stray, groups].concat())?,
            "path must be a CESR label"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rejections
// ---------------------------------------------------------------------------

#[test]
fn keripy_message_dispatch_rejections_are_typed() -> Fallible<()> {
    assert!(matches!(
        Message::parse_with_genus(b"", scanned(), CesrVersion::V2),
        Err(MessageError::Frame(ParseError::Truncated { missing: 1 }))
    ));

    let signature = keri20("/signatures/0");
    assert!(matches!(
        Message::parse_with_genus(
            format!("-KAW{signature}").as_bytes(),
            scanned(),
            CesrVersion::V2
        ),
        Err(MessageError::BareAttachment)
    ));

    // Genus 1.00 reads the frame's `-C` envelope as receipt couples, so the
    // first couple's prefix lands on the `-K` counter's lead byte.
    let Err(MessageError::Scan(FrameRejectReason::Malformed(ParseError::Matter(
        ParsingError::MalformedCode { part, found },
    )))) = Message::parse_with_genus(KERI20_KEL, scanned(), CesrVersion::V1)
    else {
        return Err("a genus 2.00 frame must not scan under genus 1.00".into());
    };
    assert_eq!((part, found.as_str()), (MatterPart::Head, "45"));

    let body = keri20("/bodies/0");
    let unknown = body.replacen("\"t\":\"icp\"", "\"t\":\"zzz\"", 1);
    let Err(MessageError::Body(CodecError::Deserialize(DeserializeError::UnknownMessageType(
        message_type,
    )))) = Message::parse_with_genus(unknown.as_bytes(), scanned(), CesrVersion::V2)
    else {
        return Err("an unknown message type must fail the head".into());
    };
    assert_eq!(message_type, "zzz");

    let receipt_stream = rows(RECEIPTS)
        .into_iter()
        .find(|row| row["case"] == "framed_couples")
        .ok_or("missing the framed_couples row")?;
    let stream = field(&receipt_stream, "stream").as_bytes();
    let (reference, _) = ReceiptMessage::parse(stream, framed())?;
    assert!(matches!(
        Message::parse_with_genus(reference.body(), scanned(), CesrVersion::V2),
        Err(MessageError::Receipt(
            ReceiptMessageError::MissingEndorsement
        ))
    ));

    let couples = recounted_v2(&stream[reference.body().len()..])?;
    let Err(MessageError::Event(EventMessageError::UnexpectedGroup { group })) =
        Message::parse_with_genus(
            &joined(body.as_bytes(), &couples),
            scanned(),
            CesrVersion::V2,
        )
    else {
        return Err("receipt couples cannot ride a key event".into());
    };
    assert_eq!(group, "NonTransReceiptCouples");
    Ok(())
}
