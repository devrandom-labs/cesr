//! KERI 2.00 routed messages: the SAID-bound sender `i` on `qry`/`rpy`,
//! the `i,ri,x,p` exchange fields on `exn`, genus 2.00 attachment framing,
//! and `sender == signer` on every authenticated path.
//!
//! keripy is the oracle: `scripts/keripy_keri20_routed_oracle.py` (pin
//! `de59bc7d`) builds each body with `eventing.query` / `reply` /
//! `exchange` at `pvrsn=Vrsn_2_0`, signs it, and `messagize`s it with
//! genus 2.00 counters. These tests decode those bytes, rebuild them from
//! scratch, frame them, and judge them against the signer's key state.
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

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Siger;
use cesr::core::version::{CesrVersion, VersionField};
use cesr_stream::error::{LimitKind, ParseError};
use cesr_stream::scanner::{FrameRejectReason, FrameWorkLimits};
use keri::{DiscoveryError, DiscoveryJudge, DiscoveryVerdict, ExchangeError, KeyStateSnapshot};
use keri_codec::{
    CesrFrameLimits, CodecError, Deserialize, DeserializeError, EventMessageError, Exn, ExnDraft,
    ExnEmbeds, ExnMessage, ExnRevision, IpexMessage, JsonLimits, ReceiptMessageError, RoutedBody,
    RoutedDraft, RoutedMessage, RoutedRevision, SaidError, Serialize, VersionGrammarError,
};
use keri_events::acdc::SadBlock;
use keri_events::primitive::Said;
use keri_events::{Identifier, KeriEvent, MessageType, ProtocolGenusVersion};
use proptest::prelude::*;
use serde_json::Value;

type Fallible<T> = Result<T, Box<dyn Error>>;

const CORPUS: &str = include_str!("corpus/discovery/v2.jsonl");

static ROWS: LazyLock<Vec<Value>> = LazyLock::new(|| {
    CORPUS
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
});

fn row(case: &str) -> &'static Value {
    ROWS.iter().find(|row| row["case"] == case).unwrap()
}

fn text(row: &'static Value, field: &str) -> &'static str {
    row[field].as_str().unwrap()
}

const fn json() -> JsonLimits {
    JsonLimits::new(4096, 64)
}

const fn limits() -> CesrFrameLimits {
    CesrFrameLimits::new(
        FrameWorkLimits {
            max_body_bytes: 4096,
            max_attachment_bytes: 4096,
            max_attachment_groups: 8,
            max_signatures: 8,
            max_nesting_depth: 4,
        },
        json(),
    )
}

fn qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.as_matter().to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

/// `body` with its version field re-declared at the body's own length, so
/// only the rule under test can reject the edited bytes.
fn resized(body: &str) -> Fallible<String> {
    let (field, _) = VersionField::parse(body.as_bytes().get(6..).ok_or("short body")?)?;
    let declared = field.with_size(u32::try_from(body.len())?)?.to_str();
    let mut resized = body.to_owned();
    resized.replace_range(6..6 + field.wire_len(), &declared);
    Ok(resized)
}

/// The sender a corpus `qry`/`rpy` body names, decoded by the SUT.
fn sender_of(case: &str) -> Identifier<'static> {
    let body = RoutedBody::parse(text(row(case), "raw").as_bytes(), json()).unwrap();
    body.revision().sender().unwrap().clone().into_static()
}

fn signer_snapshot(row: &'static Value) -> Fallible<KeyStateSnapshot> {
    let event = KeriEvent::deserialize(text(row, "signer_est_raw").as_bytes(), json())?;
    let KeriEvent::Inception(icp) = &event else {
        return Err("expected the signer's inception".into());
    };
    assert_eq!(icp.protocol(), ProtocolGenusVersion::Keri20);
    Ok(KeyStateSnapshot::genesis(icp))
}

fn routed(case: &str) -> Fallible<RoutedMessage<'static>> {
    let (message, rest) = RoutedMessage::parse_with_genus(
        text(row(case), "signed").as_bytes(),
        limits(),
        CesrVersion::V2,
    )?;
    assert!(rest.is_empty());
    Ok(message)
}

fn exn_message(case: &str) -> Fallible<ExnMessage<'static>> {
    let (message, rest) = ExnMessage::parse_with_genus(
        text(row(case), "signed").as_bytes(),
        limits(),
        CesrVersion::V2,
    )?;
    assert!(rest.is_empty());
    Ok(message)
}

#[test]
fn keripy_keri20_routed_bodies_decode_and_reencode_byte_identically() -> Fallible<()> {
    for case in [
        "qry_kel",
        "rpy_end_add",
        "rpy_loc_nontrans",
        "qry_sender_mismatch",
        "rpy_sender_mismatch",
    ] {
        let row = row(case);
        let raw = text(row, "raw");
        let body = RoutedBody::parse(raw.as_bytes(), json())?;
        let Some(sender) = body.revision().sender().cloned() else {
            return Err(format!("{case}: KERI 2.00 body without a sender").into());
        };
        assert_eq!(qb64(&sender), text(row, "sender"), "{case}");
        assert_eq!(body.revision().protocol(), ProtocolGenusVersion::Keri20);
        assert_eq!(body.route(), text(row, "route"));
        let draft = RoutedDraft {
            revision: RoutedRevision::Keri20 { sender },
            datetime: body.datetime(),
            route: body.route(),
            payload: body.payload().payload(),
        };
        let rebuilt = match body.kind() {
            MessageType::Qry => {
                RoutedBody::write_query(&draft, body.reply_route().unwrap(), json())?
            }
            _ => RoutedBody::write_reply(&draft, json())?,
        };
        assert_eq!(rebuilt, raw.as_bytes(), "{case}");
    }
    Ok(())
}

#[test]
fn keripy_keri20_exn_decodes_and_reencodes_byte_identically() -> Fallible<()> {
    for case in ["exn_apply", "exn_sender_mismatch"] {
        let row = row(case);
        let raw = text(row, "raw");
        let exn = Exn::deserialize(raw.as_bytes(), json())?;
        assert_eq!(exn.protocol(), ProtocolGenusVersion::Keri20);
        assert_eq!(qb64(exn.issuer()), text(row, "sender"));
        assert_eq!(
            exn.reply_to().map(qb64).as_deref(),
            Some(text(row, "receiver"))
        );
        assert_eq!(
            exn.exchange().map(|said| said.to_qb64()).as_deref(),
            Some(text(row, "exchange"))
        );
        assert_eq!(
            exn.prior().map(|said| said.to_qb64()).as_deref(),
            Some(text(row, "prior"))
        );
        assert_eq!(exn.route(), "/ipex/apply");
        assert_eq!(exn.embeds(), &ExnEmbeds::Absent);
        assert_eq!(exn.serialize()?.as_bytes(), raw.as_bytes(), "{case}");
    }
    Ok(())
}

#[test]
fn keripy_keri20_routed_frames_parse_in_genus_2() -> Fallible<()> {
    let query = routed("qry_kel")?;
    assert_eq!(query.body(), text(row("qry_kel"), "raw").as_bytes());
    assert!(query.nontransferable_signers().is_empty());
    let [group] = query.transferable_signers() else {
        return Err("expected one transferable signer group".into());
    };
    assert_eq!(qb64(group.receiptor()), text(row("qry_kel"), "authorizer"));
    assert_eq!(group.sn().value(), 0);
    let sigs: Vec<String> = group.signatures().iter().map(Siger::to_qb64).collect();
    assert_eq!(sigs, [text(row("qry_kel"), "signature")]);

    let location = routed("rpy_loc_nontrans")?;
    assert!(location.transferable_signers().is_empty());
    let [couple] = location.nontransferable_signers() else {
        return Err("expected one nontransferable couple".into());
    };
    assert_eq!(
        couple.receiptor().as_matter().to_qb64(),
        text(row("rpy_loc_nontrans"), "authorizer")
    );
    assert_eq!(
        couple.signature().to_qb64(),
        text(row("rpy_loc_nontrans"), "signature")
    );

    let exchange = exn_message("exn_apply")?;
    let exn_sigs: Vec<String> = exchange.sigs().iter().map(Siger::to_qb64).collect();
    assert_eq!(exn_sigs, [text(row("exn_apply"), "signature")]);
    assert!(exchange.pathed().is_empty());
    Ok(())
}

#[test]
fn keripy_keri20_sender_signed_messages_authenticate() -> Fallible<()> {
    let snapshot = signer_snapshot(row("qry_kel"))?;
    let state = snapshot.view();

    let query = DiscoveryJudge::query(&routed("qry_kel")?, Some(&state))?;
    assert_eq!(qb64(&query.requester), text(row("qry_kel"), "sender"));
    assert_eq!(qb64(&query.target), text(row("qry_kel"), "sender"));
    assert_eq!(query.from_sn, 0);

    let Ok(DiscoveryVerdict::Authenticated(version)) =
        DiscoveryJudge::reply(&routed("rpy_end_add")?, Some(&state), None, None)
    else {
        return Err("expected an authenticated end-role reply".into());
    };
    assert_eq!(version.establishment_sn, 0);

    let Ok(DiscoveryVerdict::Authenticated(location)) =
        DiscoveryJudge::reply(&routed("rpy_loc_nontrans")?, None, None, None)
    else {
        return Err("expected an authenticated nontransferable location reply".into());
    };
    assert_eq!(location.establishment_sn, 0);

    let exchange = exn_message("exn_apply")?;
    let proof = state.verify_exn(&exchange)?;
    let verified: Vec<String> = proof.sigs().iter().map(|sig| sig.to_qb64()).collect();
    assert_eq!(verified, [text(row("exn_apply"), "signature")]);
    Ok(())
}

#[test]
fn keripy_keri20_sender_other_than_the_signer_is_rejected_on_every_authenticated_path()
-> Fallible<()> {
    let snapshot = signer_snapshot(row("qry_sender_mismatch"))?;
    let state = snapshot.view();
    let peer = sender_of("qry_sender_mismatch");
    assert_ne!(&peer, state.prefix());
    assert_eq!(&sender_of("qry_kel"), state.prefix());

    assert_eq!(
        DiscoveryJudge::query(&routed("qry_sender_mismatch")?, Some(&state)).unwrap_err(),
        DiscoveryError::SenderMismatch
    );
    assert_eq!(
        DiscoveryJudge::reply(&routed("rpy_sender_mismatch")?, Some(&state), None, None),
        Err(DiscoveryError::SenderMismatch)
    );
    assert_eq!(
        DiscoveryError::SenderMismatch.disposition(),
        keri::Disposition::Terminal
    );
    assert!(matches!(
        state.verify_exn(&exn_message("exn_sender_mismatch")?),
        Err(ExchangeError::SenderMismatch)
    ));
    Ok(())
}

#[test]
fn keri20_routed_body_without_its_sender_is_noncanonical() -> Fallible<()> {
    let raw = text(row("rpy_end_add"), "raw");
    let sender = text(row("rpy_end_add"), "sender");
    let stripped = resized(&raw.replacen(&format!(",\"i\":\"{sender}\""), "", 1))?;
    let Err(CodecError::Deserialize(DeserializeError::NonCanonical { expected, .. })) =
        RoutedBody::parse(stripped.as_bytes(), json())
    else {
        return Err("a KERI 2.00 reply without `i` must be noncanonical".into());
    };
    assert_eq!(expected, ",\"i\":");
    Ok(())
}

#[test]
fn keri20_exn_rejects_a_v1_embeds_field_and_a_tampered_exchange_id() -> Fallible<()> {
    let raw = text(row("exn_apply"), "raw");
    let with_embeds = resized(&raw.replacen(
        "\"a\":{\"m\":\"keri20\"}}",
        "\"a\":{\"m\":\"keri20\"},\"e\":{}}",
        1,
    ))?;
    let Err(CodecError::Deserialize(DeserializeError::NonCanonical { expected, .. })) =
        Exn::deserialize(with_embeds.as_bytes(), json())
    else {
        return Err("a KERI 2.00 exn carries no `e`".into());
    };
    assert_eq!(expected, "}");

    let exchange = text(row("exn_apply"), "exchange");
    let prior = text(row("exn_apply"), "prior");
    let swapped = raw.replacen(
        &format!("\"x\":\"{exchange}\",\"p\":\"{prior}\""),
        &format!("\"x\":\"{prior}\",\"p\":\"{exchange}\""),
        1,
    );
    assert!(matches!(
        Exn::deserialize(swapped.as_bytes(), json()),
        Err(CodecError::Said(SaidError::SaidMismatch { .. }))
    ));
    Ok(())
}

#[test]
fn keri20_exn_is_outside_the_keri10_ipex_grammar() -> Fallible<()> {
    let exn = Exn::deserialize(text(row("exn_apply"), "raw").as_bytes(), json())?;
    assert!(matches!(
        IpexMessage::parse(&exn, json()),
        Err(CodecError::Version(
            VersionGrammarError::UnsupportedCesrVersion(CesrVersion::V2)
        ))
    ));
    Ok(())
}

/// The quadlets the genus-2.00 attachment group of `name` counts: its
/// attachments less the four-character counter itself.
fn attachment_quadlets(name: &str) -> usize {
    (text(row(name), "signed").len() - text(row(name), "raw").len() - 4) / 4
}

/// Under genus 1.00 the genus-2.00 attachment group counter reads as a
/// count of receipt couples, so its quadlet count is taken for that many
/// signatures and the scanner refuses the frame at the signature limit.
#[test]
fn keri20_frames_read_under_genus_1_are_rejected_by_the_scanner() {
    assert_eq!(attachment_quadlets("qry_kel"), 47);
    assert_eq!(attachment_quadlets("exn_apply"), 23);

    let signed = text(row("qry_kel"), "signed").as_bytes();
    assert!(matches!(
        RoutedMessage::parse_with_genus(signed, limits(), CesrVersion::V1),
        Err(ReceiptMessageError::Scan(
            FrameRejectReason::LimitExceeded {
                kind: LimitKind::Signatures,
                limit: 8,
                actual: 47,
            }
        ))
    ));
    let exn_signed = text(row("exn_apply"), "signed").as_bytes();
    assert!(matches!(
        ExnMessage::parse_with_genus(exn_signed, limits(), CesrVersion::V1),
        Err(EventMessageError::Scan(FrameRejectReason::LimitExceeded {
            kind: LimitKind::Signatures,
            limit: 8,
            actual: 23,
        }))
    ));
}

#[test]
fn routed_and_exn_parsers_reject_an_empty_or_bodiless_frame() {
    assert!(matches!(
        RoutedMessage::parse_with_genus(b"", limits(), CesrVersion::V2),
        Err(ReceiptMessageError::Frame(ParseError::Truncated {
            missing: 1
        }))
    ));
    assert!(matches!(
        ExnMessage::parse_with_genus(b"", limits(), CesrVersion::V2),
        Err(EventMessageError::Frame(ParseError::Truncated {
            missing: 1
        }))
    ));
    let signed = text(row("exn_apply"), "signed");
    let attachments = &signed[text(row("exn_apply"), "raw").len()..];
    assert!(matches!(
        ExnMessage::parse_with_genus(attachments.as_bytes(), limits(), CesrVersion::V2),
        Err(EventMessageError::BareAttachment)
    ));
}

fn sender_strategy() -> impl Strategy<Value = Identifier<'static>> {
    prop_oneof![
        Just(sender_of("qry_kel")),
        Just(sender_of("rpy_loc_nontrans")),
    ]
}

fn revision_strategy() -> impl Strategy<Value = RoutedRevision<'static>> {
    prop_oneof![
        Just(RoutedRevision::Keri10),
        sender_strategy().prop_map(|sender| RoutedRevision::Keri20 { sender }),
    ]
}

fn write(draft: &RoutedDraft<'_>, reply_route: Option<&str>) -> Vec<u8> {
    reply_route
        .map_or_else(
            || RoutedBody::write_reply(draft, json()),
            |answer_route| RoutedBody::write_query(draft, answer_route, json()),
        )
        .unwrap()
}

proptest! {
    #[test]
    fn routed_bodies_round_trip_in_both_protocol_versions(
        revision in revision_strategy(),
        datetime in "[0-9:T.+-]{0,32}",
        route in "/[a-z/]{0,24}",
        reply_route in proptest::option::of("/[a-z/]{0,24}"),
        value in "[a-zA-Z0-9]{0,16}",
    ) {
        let payload = format!("{{\"k\":\"{value}\"}}");
        let draft = RoutedDraft {
            revision: revision.clone(),
            datetime: &datetime,
            route: &route,
            payload: &payload,
        };
        let raw = write(&draft, reply_route.as_deref());
        let body = RoutedBody::parse(&raw, json()).unwrap();
        prop_assert_eq!(body.revision(), &revision);
        prop_assert_eq!(body.datetime(), datetime.as_str());
        prop_assert_eq!(body.route(), route.as_str());
        prop_assert_eq!(body.reply_route(), reply_route.as_deref());
        prop_assert_eq!(body.payload().payload(), payload.as_str());
        let rebuilt = RoutedDraft {
            revision: body.revision().clone(),
            datetime: body.datetime(),
            route: body.route(),
            payload: body.payload().payload(),
        };
        let again = write(&rebuilt, body.reply_route());
        prop_assert_eq!(again, raw);
    }
}

#[test]
fn exn_revisions_round_trip_through_serialize_and_deserialize() -> Fallible<()> {
    let v2 = Exn::deserialize(text(row("exn_apply"), "raw").as_bytes(), json())?;
    let ExnRevision::Keri20 { exchange } = v2.revision() else {
        return Err("expected a KERI 2.00 revision".into());
    };
    assert_eq!(
        exchange.as_ref().map(|said| said.to_qb64()).as_deref(),
        Some(text(row("exn_apply"), "exchange"))
    );
    let reparsed = Exn::deserialize(v2.serialize()?.as_bytes(), json())?;
    assert_eq!(reparsed, v2);
    Ok(())
}

// ---------------------------------------------------------------------------
// Exn write path — `ExnDraft` is keripy `eventing.exchange`'s argument list
// ---------------------------------------------------------------------------

fn said(qb64: &str) -> Fallible<Said<'static>> {
    Ok(Said::from_matter(
        MatterBuilder::new()
            .from_qualified_base64(qb64.as_bytes())?
            .narrow::<DigestCode>()?
            .into_static(),
    ))
}

fn self_addressing(qb64: &str) -> Fallible<Identifier<'static>> {
    said(qb64).map(Identifier::SelfAddressing)
}

/// The oracle's `exchange(sender, stamp)` call for one corpus row; the
/// stamps are the literals in `scripts/keripy_keri20_routed_oracle.py`.
fn oracle_draft(case: &'static str, stamp: &'static str) -> Fallible<ExnDraft<'static>> {
    let fixture = row(case);
    Ok(ExnDraft {
        sender: self_addressing(text(fixture, "sender"))?,
        receiver: Some(self_addressing(text(fixture, "receiver"))?),
        prior: Some(said(text(fixture, "prior"))?),
        datetime: stamp,
        route: "/ipex/apply",
        modifiers: "{}",
        attributes: r#"{"m":"keri20"}"#,
        revision: ExnRevision::Keri20 {
            exchange: Some(said(text(fixture, "exchange"))?),
        },
    })
}

#[test]
fn keripy_keri20_exn_draft_writes_the_oracle_bytes() -> Fallible<()> {
    for (case, stamp) in [
        ("exn_apply", "2026-10-01T00:00:03.000000+00:00"),
        ("exn_sender_mismatch", "2026-10-01T00:00:06.000000+00:00"),
    ] {
        let raw = text(row(case), "raw");
        let built = Exn::from_draft(&oracle_draft(case, stamp)?, json())?;
        assert_eq!(built.serialize()?.as_bytes(), raw.as_bytes(), "{case}");
        assert_eq!(built, Exn::deserialize(raw.as_bytes(), json())?, "{case}");
        assert_eq!(built.protocol(), ProtocolGenusVersion::Keri20, "{case}");
    }
    Ok(())
}

/// The body a draft writes, from its `i` field on: the head before it holds
/// only the size and the SAID, which the read-back in `from_draft` checks.
fn fields_from_sender(exn: &Exn<'_>) -> Fallible<String> {
    let serialized = exn.serialize()?;
    let body = std::str::from_utf8(serialized.as_bytes())?;
    let start = body.find(",\"i\":").ok_or("no sender field")?;
    Ok(body[start..].to_owned())
}

#[test]
fn exn_drafts_write_the_empty_string_for_every_absent_field() -> Fallible<()> {
    let sender = text(row("exn_apply"), "sender");
    let bare = ExnDraft {
        receiver: None,
        prior: None,
        revision: ExnRevision::Keri20 { exchange: None },
        ..oracle_draft("exn_apply", "2026-10-01T00:00:03.000000+00:00")?
    };
    let v2 = Exn::from_draft(&bare, json())?;
    assert_eq!(
        fields_from_sender(&v2)?,
        format!(
            ",\"i\":\"{sender}\",\"ri\":\"\",\"x\":\"\",\"p\":\"\",\"dt\":\"2026-10-01T00:00:03.000000+00:00\",\"r\":\"/ipex/apply\",\"q\":{{}},\"a\":{{\"m\":\"keri20\"}}}}"
        )
    );
    assert_eq!(v2.reply_to(), None);
    assert_eq!(v2.prior(), None);
    assert_eq!(v2.exchange(), None);
    assert_eq!(v2, Exn::deserialize(v2.serialize()?.as_bytes(), json())?);

    let v1 = Exn::from_draft(
        &ExnDraft {
            revision: ExnRevision::Keri10 {
                embeds: ExnEmbeds::Empty,
            },
            ..bare
        },
        json(),
    )?;
    assert_eq!(
        fields_from_sender(&v1)?,
        format!(
            ",\"i\":\"{sender}\",\"rp\":\"\",\"p\":\"\",\"dt\":\"2026-10-01T00:00:03.000000+00:00\",\"r\":\"/ipex/apply\",\"q\":{{}},\"a\":{{\"m\":\"keri20\"}},\"e\":{{}}}}"
        )
    );
    assert_eq!(v1.protocol(), ProtocolGenusVersion::Keri10);
    assert_eq!(v1.embeds(), &ExnEmbeds::Empty);
    assert_eq!(v1, Exn::deserialize(v1.serialize()?.as_bytes(), json())?);
    Ok(())
}

#[test]
fn exn_drafts_are_held_to_the_read_path_grammar() -> Fallible<()> {
    let sound = oracle_draft("exn_apply", "2026-10-01T00:00:03.000000+00:00")?;
    let rejected = |draft: ExnDraft<'static>| match Exn::from_draft(&draft, json()) {
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            expected, found, ..
        })) => Ok((expected, found)),
        other => Err(format!("expected a noncanonical draft, got {other:?}")),
    };

    assert_eq!(
        rejected(ExnDraft {
            attributes: "[]",
            ..sound.clone()
        })?,
        ("SAID string or JSON object", Some(b'['))
    );
    assert_eq!(
        rejected(ExnDraft {
            attributes: r#"{"m": "keri20"}"#,
            ..sound.clone()
        })?,
        ("a canonical JSON value", Some(b' '))
    );
    assert_eq!(
        rejected(ExnDraft {
            modifiers: r#""{}""#,
            ..sound.clone()
        })?,
        ("JSON object", Some(b'"'))
    );
    assert_eq!(
        rejected(ExnDraft {
            datetime: "2026-10-01T00:00:03\"",
            ..sound.clone()
        })?,
        (
            "unescaped string byte (canonical values never require escaping)",
            Some(b'\\')
        )
    );
    assert_eq!(
        rejected(ExnDraft {
            route: "/ipex\\apply",
            ..sound.clone()
        })?,
        (
            "unescaped string byte (canonical values never require escaping)",
            Some(b'\\')
        )
    );

    let Err(CodecError::Deserialize(DeserializeError::JsonFieldLimit { limit, .. })) =
        Exn::from_draft(&sound, JsonLimits::new(4, 64))
    else {
        return Err("a draft over the field limit must be rejected".into());
    };
    assert_eq!(limit, 4);
    Ok(())
}

#[test]
fn exn_drafts_reject_an_embeds_map_under_the_wrong_said() -> Fallible<()> {
    let embedded = text(row("exn_apply"), "raw");
    let wrong = said(text(row("exn_apply"), "prior"))?;
    let draft = ExnDraft {
        revision: ExnRevision::Keri10 {
            embeds: ExnEmbeds::Map {
                said: wrong.clone(),
                entries: vec![("exn".into(), SadBlock::verbatim(embedded.into()))],
            },
        },
        ..oracle_draft("exn_apply", "2026-10-01T00:00:03.000000+00:00")?
    };
    let Err(CodecError::Said(SaidError::SaidMismatch { expected, .. })) =
        Exn::from_draft(&draft, json())
    else {
        return Err("an embeds map under a foreign SAID must be rejected".into());
    };
    assert_eq!(expected, wrong.to_qb64());
    Ok(())
}
