//! Pinned V1 query/reply bodies and framed attachment forms.

use std::error::Error;

use cesr::core::matter::code::{DigestCode, NumberCode};
use cesr::core::primitives::Number;
use cesr_stream::FrameLimits;
use keri::{
    DiscoveryError, DiscoveryJudge, DiscoveryReply, DiscoverySigner, DiscoveryVerdict,
    EvidenceKind, KeyStateSnapshot,
};
use keri_codec::{
    CodecError, Deserialize, DeserializeError, JsonLimits, Message, MessageLimits, RoutedBody,
    RoutedDraft, RoutedMessage, RoutedRevision, SadCodes, SaidError, VersionGrammarError,
    VersionString,
};
use keri_events::{Identifier, KeriEvent, MessageType};

type Fallible<T> = Result<T, Box<dyn Error>>;

const CORPUS: &str = include_str!("corpus/discovery/v1.jsonl");

const fn v1_draft<'s>(datetime: &'s str, route: &'s str, payload: &'s str) -> RoutedDraft<'s> {
    RoutedDraft {
        revision: RoutedRevision::Keri10,
        datetime,
        route,
        payload,
    }
}

const fn limits() -> MessageLimits {
    MessageLimits::new(
        FrameLimits {
            max_body_bytes: 4096,
            max_attachment_bytes: 4096,
            max_attachment_groups: 8,
            max_group_elements: 8,
            max_signatures: 8,
            max_nested_groups: 8,
            max_nesting_depth: 2,
        },
        JsonLimits::new(4096, 64),
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one loop checks all pinned wire and attachment cases"
)]
fn pinned_v1_query_reply_messages_have_typed_routes() -> Fallible<()> {
    let codes = SadCodes::from_pairs(&[("d", DigestCode::Blake3_256)])?;
    let mut cases = 0;
    for line in CORPUS.lines() {
        let row: serde_json::Value = serde_json::from_str(line)?;
        let raw = row["raw"].as_str().ok_or("missing raw body")?;
        let signed = row["signed"].as_str().ok_or("missing framed message")?;
        let ilk = row["ilk"].as_str().ok_or("missing ilk")?;
        let route = row["route"].as_str().ok_or("missing route")?;
        let body: serde_json::Value = serde_json::from_str(raw)?;
        assert_eq!(body["t"], ilk);
        assert_eq!(body["r"], route);
        assert!(body.get("i").is_none(), "V1 {ilk} has no V2 sender field");
        codes.verify(raw.as_bytes())?;

        let tag = MessageType::from_code(ilk)?;
        assert_eq!(tag.code(), ilk);
        let (message, remainder) = Message::parse(signed.as_bytes(), limits())?;
        assert!(remainder.is_empty());
        let Message::Routed(routed) = message else {
            return Err(format!("{ilk} must dispatch to RoutedMessage").into());
        };
        assert_eq!(routed.body(), raw.as_bytes());
        assert_eq!(routed.routed().kind(), tag);
        assert_eq!(routed.routed().revision(), &RoutedRevision::Keri10);
        assert_eq!(routed.routed().route(), route);
        assert_eq!(routed.routed().datetime(), body["dt"].as_str().unwrap());
        let payload = if ilk == "qry" { &body["q"] } else { &body["a"] };
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(routed.routed().payload().payload())?,
            *payload
        );
        if ilk == "qry" {
            assert_eq!(routed.routed().reply_route(), body["rr"].as_str());
            let rebuilt = RoutedBody::write_query(
                &v1_draft(
                    body["dt"].as_str().unwrap(),
                    route,
                    routed.routed().payload().payload(),
                ),
                body["rr"].as_str().unwrap(),
                limits().json,
            )?;
            assert_eq!(rebuilt, raw.as_bytes());
        } else {
            assert_eq!(routed.routed().reply_route(), None);
            let rebuilt = RoutedBody::write_reply(
                &v1_draft(
                    body["dt"].as_str().unwrap(),
                    route,
                    routed.routed().payload().payload(),
                ),
                limits().json,
            )?;
            assert_eq!(rebuilt, raw.as_bytes());
        }
        let signer_groups = routed.transferable_signers();
        if row["authorizer"].is_null() {
            assert!(signer_groups.is_empty());
            assert!(routed.nontransferable_signers().is_empty());
        } else if row["signer_est_raw"].is_null() {
            assert!(signer_groups.is_empty());
            assert_eq!(routed.nontransferable_signers().len(), 1);
            assert_eq!(
                routed.nontransferable_signers()[0]
                    .receiptor()
                    .as_matter()
                    .to_qb64(),
                row["authorizer"].as_str().unwrap()
            );
        } else {
            assert_eq!(signer_groups.len(), 1);
            let signer_prefix = match signer_groups[0].receiptor() {
                Identifier::Basic(prefix) => prefix.as_matter().to_qb64(),
                Identifier::SelfAddressing(said) => said.as_matter().to_qb64(),
            };
            assert_eq!(signer_prefix, row["authorizer"].as_str().unwrap());
            assert_eq!(
                signer_groups[0].sn().value().to_string(),
                row["signer_est_sn"].as_str().unwrap()
            );
            assert_eq!(
                signer_groups[0].said().as_matter().to_qb64(),
                row["signer_est_said"].as_str().unwrap()
            );
            assert_eq!(signer_groups[0].signatures().len(), 1);
        }
        let combined = format!("{signed}{signed}");
        let (_, suffix) = Message::parse(combined.as_bytes(), limits())?;
        assert_eq!(suffix, signed.as_bytes());
        cases += 1;
    }
    assert_eq!(cases, 7);
    Ok(())
}

/// `body` with its KERI 1.0 version string restating the body's size.
fn resized(body: &str) -> Fallible<Vec<u8>> {
    let mut bytes = body.as_bytes().to_vec();
    let size = u32::try_from(bytes.len())?;
    let version = VersionString::keri_json_v1().with_size(size)?.to_str();
    bytes.splice(6..23, version.into_bytes());
    Ok(bytes)
}

/// The pinned `/end/role/add` reply: its row and its body.
fn add_reply() -> Fallible<(serde_json::Value, String)> {
    let row: serde_json::Value =
        serde_json::from_str(CORPUS.lines().nth(1).ok_or("missing reply")?)?;
    let raw = row["raw"].as_str().ok_or("missing reply body")?.to_owned();
    Ok((row, raw))
}

/// A KERI 1.0 routed body has no sender field, and the reader says where:
/// at the byte the datetime label is due. A body whose version string
/// still states the size it had before the field was added is refused for
/// that first.
#[test]
fn v1_routed_reader_rejects_a_v2_sender_field() -> Fallible<()> {
    let (_, raw) = add_reply()?;
    let sender_at = raw.find(",\"dt\":").ok_or("missing datetime label")?;
    let injected = raw.replacen(",\"dt\":", ",\"i\":\"Dbad\",\"dt\":", 1);

    let stale_size = format!(
        "version string size {} does not match actual size {}",
        raw.len(),
        injected.len()
    );
    assert!(matches!(
        RoutedBody::parse(injected.as_bytes(), limits().json),
        Err(CodecError::Version(VersionGrammarError::InvalidVersionString(reason)))
            if reason == stale_size
    ));
    assert!(matches!(
        RoutedBody::parse(&resized(&injected)?, limits().json),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: r#","dt":"#,
            found: Some(b','),
        })) if offset == sender_at
    ));
    Ok(())
}

/// A route changed under an unchanged SAID is a mismatch naming both.
#[test]
fn v1_routed_reader_rejects_a_body_its_said_does_not_commit_to() -> Fallible<()> {
    let (_, raw) = add_reply()?;
    let body: serde_json::Value = serde_json::from_str(&raw)?;
    let tampered = raw.replacen("/end/role/add", "/end/role/cut", 1);
    assert_eq!(tampered.len(), raw.len());
    assert!(matches!(
        RoutedBody::parse(tampered.as_bytes(), limits().json),
        Err(CodecError::Said(SaidError::SaidMismatch { expected, computed }))
            if body["d"] == expected.as_str()
                && computed == "EC8zNDu_semUvvD2elVoE5W5unKa-Fe5sT0PLFAXfqti"
    ));
    Ok(())
}

/// Where the datetime text starts in a KERI 1.0 reply body: after the
/// version string, the type, the 44-character SAID and the `dt` label.
const REPLY_DATETIME_AT: usize =
    r#"{"v":"KERI10JSON000000_","t":"rpy","d":""#.len() + 44 + r#"","dt":""#.len();

/// The reply writer refuses what the canonical reader would: a datetime
/// that needs escaping, at the escape, and a payload that is not a JSON
/// object, at its first byte.
#[test]
fn the_v1_reply_writer_rejects_a_non_canonical_datetime_and_payload() {
    assert!(matches!(
        RoutedBody::write_reply(&v1_draft("bad\"date", "/route", "{}"), limits().json),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: "unescaped string byte (canonical values never require escaping)",
            found: Some(b'\\'),
        })) if offset == REPLY_DATETIME_AT + "bad".len()
    ));

    let datetime = "2026-10-01T00:00:00Z";
    let payload_at = REPLY_DATETIME_AT + datetime.len() + r#"","r":"/route","a":"#.len();
    assert!(matches!(
        RoutedBody::write_reply(&v1_draft(datetime, "/route", "[]"), limits().json),
        Err(CodecError::Deserialize(DeserializeError::NonCanonical {
            offset,
            expected: "JSON object",
            found: Some(b'['),
        })) if offset == payload_at
    ));
}

/// The signer's historical coordinate is a sequence number, whatever code
/// carries it: a wider code than the value needs names the same
/// establishment event, and another value still names another.
#[test]
fn a_signer_coordinate_is_compared_by_value_not_by_code() -> Fallible<()> {
    let (row, _) = add_reply()?;
    let signed = row["signed"].as_str().ok_or("missing framed message")?;
    let (msg, _) = RoutedMessage::parse(signed.as_bytes(), limits())?;
    let establishment_raw = row["signer_est_raw"]
        .as_str()
        .ok_or("missing KEL evidence")?;
    let event = KeriEvent::deserialize(establishment_raw.as_bytes(), limits().json)?;
    let KeriEvent::Inception(icp) = &event else {
        return Err("expected signer inception".into());
    };
    let snapshot = KeyStateSnapshot::genesis(icp);
    let historical = snapshot.view();
    let [group] = msg.transferable_signers() else {
        return Err("expected one transferable signer".into());
    };
    let judged = |sn: Number| {
        DiscoveryReply {
            owner: historical.prefix(),
            sender: None,
            body: msg.body(),
            datetime: msg.routed().datetime(),
            signer: DiscoverySigner::Transferable {
                identifier: group.receiptor(),
                sn,
                said: group.said(),
                signatures: group.signatures(),
            },
        }
        .judge(Some(&historical), None)
    };

    let smallest = judged(Number::new(0))?;
    assert_eq!(smallest.establishment_sn, 0);
    assert_eq!(judged(Number::with_code(NumberCode::Long, 0)), Ok(smallest));
    assert_eq!(judged(Number::with_code(NumberCode::Vast, 0)), Ok(smallest));
    assert_eq!(
        judged(Number::new(1)),
        Err(DiscoveryError::SignerStateMismatch)
    );
    Ok(())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one loop checks all pinned signer forms and replay outcomes"
)]
fn pinned_replies_require_historical_authority_and_reject_replay() -> Fallible<()> {
    for line in CORPUS.lines() {
        let row: serde_json::Value = serde_json::from_str(line)?;
        let signed = row["signed"].as_str().ok_or("missing framed message")?;
        let (msg, rest) = RoutedMessage::parse(signed.as_bytes(), limits())?;
        assert!(rest.is_empty());
        if row["authorizer"].is_null() {
            assert_eq!(
                DiscoveryJudge::reply(&msg, None, None, None)?,
                DiscoveryVerdict::UntrustedHint
            );
            continue;
        }
        if row["ilk"] == "qry" {
            assert_eq!(
                DiscoveryJudge::query(&msg, None).err(),
                Some(DiscoveryError::MissingSignerState)
            );
            let establishment_raw = row["signer_est_raw"]
                .as_str()
                .ok_or("missing query signer state")?;
            let event = KeriEvent::deserialize(establishment_raw.as_bytes(), limits().json)?;
            let KeriEvent::Inception(icp) = &event else {
                return Err("expected pinned query signer inception".into());
            };
            let snapshot = KeyStateSnapshot::genesis(icp);
            let historical = snapshot.view();
            let query = DiscoveryJudge::query(&msg, Some(&historical))?;
            assert_eq!(query.target, *historical.prefix());
            assert_eq!(query.requester, *historical.prefix());
            assert_eq!(query.from_sn, 0);
            continue;
        }
        if row["signer_est_raw"].is_null() {
            let verdict = DiscoveryJudge::reply(&msg, None, None, None)?;
            let DiscoveryVerdict::Authenticated(version) = verdict else {
                return Err("nontransferable reply must authenticate".into());
            };
            assert_eq!(version.establishment_sn, 0);
            assert_eq!(
                DiscoveryJudge::reply(&msg, None, None, Some(version)),
                Err(DiscoveryError::Stale)
            );
            continue;
        }
        assert_eq!(
            DiscoveryJudge::reply(&msg, None, None, None),
            Err(DiscoveryError::MissingSignerState)
        );
        let establishment_raw = row["signer_est_raw"]
            .as_str()
            .ok_or("missing KEL evidence")?;
        let event = KeriEvent::deserialize(establishment_raw.as_bytes(), limits().json)?;
        let KeriEvent::Inception(icp) = &event else {
            return Err("expected pinned signer inception".into());
        };
        let snapshot = KeyStateSnapshot::genesis(icp);
        let historical = snapshot.view();
        if row["case"] == "rpy_ksn" {
            assert_eq!(
                DiscoveryJudge::reply(&msg, Some(&historical), None, None),
                Err(DiscoveryError::MissingSubjectState)
            );
        }
        let verdict = DiscoveryJudge::reply(&msg, Some(&historical), Some(&historical), None)?;
        let DiscoveryVerdict::Authenticated(version) = verdict else {
            return Err("signed reply must authenticate".into());
        };
        assert_eq!(
            DiscoveryJudge::reply(&msg, Some(&historical), Some(&historical), Some(version)),
            Err(DiscoveryError::Stale)
        );
        let prior = keri::ReplyVersion {
            utc_nanos: version.utc_nanos - 1,
            ..version
        };
        assert_eq!(
            DiscoveryJudge::reply(&msg, Some(&historical), Some(&historical), Some(prior))?,
            verdict
        );
    }
    assert_eq!(
        DiscoveryError::MissingSignerState.disposition(),
        keri::Disposition::Awaiting(EvidenceKind::DiscoverySignerState)
    );
    assert_eq!(
        DiscoveryError::Stale.disposition(),
        keri::Disposition::Terminal
    );
    Ok(())
}

#[test]
fn route_owner_and_signature_must_match_pinned_reply() -> Fallible<()> {
    let row: serde_json::Value =
        serde_json::from_str(CORPUS.lines().nth(1).ok_or("missing add reply")?)?;
    let raw = row["raw"].as_str().ok_or("missing body")?;
    let framed = row["signed"].as_str().ok_or("missing message")?;
    let suffix = framed
        .strip_prefix(raw)
        .ok_or("missing attachment suffix")?;
    let establishment_raw = row["signer_est_raw"]
        .as_str()
        .ok_or("missing KEL evidence")?;
    let event = KeriEvent::deserialize(establishment_raw.as_bytes(), limits().json)?;
    let KeriEvent::Inception(icp) = &event else {
        return Err("expected signer inception".into());
    };
    let snapshot = KeyStateSnapshot::genesis(icp);
    let historical = snapshot.view();
    let alternate = icp.keys()[0].as_matter().to_qb64();
    let original_payload: serde_json::Value = serde_json::from_str(raw)?;
    let timestamp = original_payload["dt"].as_str().ok_or("missing timestamp")?;
    let wrong_owner_payload = format!(
        "{{\"cid\":\"{alternate}\",\"role\":\"witness\",\"eid\":\"{}\"}}",
        row["authorizer"].as_str().ok_or("missing owner")?
    );
    let wrong_owner = RoutedBody::write_reply(
        &v1_draft(timestamp, "/end/role/add", &wrong_owner_payload),
        limits().json,
    )?;
    let wrong_owner_framed = format!("{}{suffix}", std::str::from_utf8(&wrong_owner)?);
    let (wrong_owner_msg, _) = RoutedMessage::parse(wrong_owner_framed.as_bytes(), limits())?;
    assert_eq!(
        DiscoveryJudge::reply(&wrong_owner_msg, Some(&historical), None, None),
        Err(DiscoveryError::WrongSigner)
    );

    let same_owner_payload = original_payload["a"].to_string();
    let changed_body = RoutedBody::write_reply(
        &v1_draft(
            "2026-10-01T00:00:06.000000+00:00",
            "/end/role/add",
            &same_owner_payload,
        ),
        limits().json,
    )?;
    let changed_framed = format!("{}{suffix}", std::str::from_utf8(&changed_body)?);
    let (changed_msg, _) = RoutedMessage::parse(changed_framed.as_bytes(), limits())?;
    assert_eq!(
        DiscoveryJudge::reply(&changed_msg, Some(&historical), None, None),
        Err(DiscoveryError::BadSignature)
    );
    Ok(())
}
