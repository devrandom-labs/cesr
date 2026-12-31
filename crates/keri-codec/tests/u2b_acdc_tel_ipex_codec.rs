//! U2b codec contract: strict nested-block SAIDs, the ACDC write path and its
//! disclosure forms, graduated schema validation, pathed EXN and V1 TEL
//! framing, blindable TEL messages, thresholds, and KERI 2.00 / blindable IPEX.
//!
//! Expected bytes are rendered here field by field and sealed with
//! [`SadCodes`], or come from pinned keripy fixtures, so the builders under
//! test never act as their own oracle. This binary depends on no `keri-rs`
//! item, which keeps `cargo package -p keri-codec` free of a cycle.
#![cfg(feature = "std")]

use std::borrow::Cow;
use std::error::Error;
use std::slice::from_ref;
use std::str::from_utf8;

use bytes::BytesMut;
use cesr::Pather;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, TexterCode, VerKeyCode};
use cesr::core::primitives::{Labeler, Noncer, Number, Saider, Siger, Texter};
use cesr::core::version::CesrVersion;
use cesr::crypto::{Ed25519, KeyPair, verify};
use cesr_stream::FrameLimits;
use cesr_stream::group::{
    BlindedStateQuadruple, BlindedStateQuadruples, BoundStateSextuple, BoundStateSextuples,
    ControllerIdxSigs, TypedMediaQuadruple, TypedMediaQuadruples,
};
use cesr_stream::scanner::FrameWorkLimits;
use cesr_stream::version::{CesrEncode, V1, V2};
#[cfg(feature = "jsonschema")]
use keri_codec::VerifiedSchema;
use keri_codec::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, BlindableTelMessage,
    BlindedStateUpdateBuilder, BoundStateUpdateBuilder, BuilderError, CesrFrameLimits, CodecError,
    CredentialSchema, Deserialize, DeserializeError, EdgeOperator, EdgeRule, Exn, ExnDraft,
    ExnMessage, ExnRevision, FrameError, InceptionBuilder, InteractionBuilder, IpexMessage,
    IssueBuilder, JsonLimits, JsonObjectView, JsonValueView, Message, MessageLimits,
    MostCompactForm, RegistryInceptionBuilder, RevokeBuilder, SadCodes, SaidError,
    SaidPinnedSchema, SchemaDisclosure, SchemaError, SectionDisclosure, Serialize, SerializedEvent,
    TelMessage, TelSource, ThresholdCodec,
};
use keri_events::acdc::{Acdc, AcdcField, SadBlock};
use keri_events::threshold::{Weight, WeightedThreshold};
use keri_events::{
    BlindableIlk, BlindableTelEvent, ConfigTrait, Digest, Identifier, MessageType, Said,
    SigningThreshold, ThresholdForm, Toad, TransactionState, VerifyingKey,
};
use proptest::prelude::*;
use serde_json::{Value, json};

type Fallible<T> = Result<T, Box<dyn Error>>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);
const DT: &str = "2026-10-01T00:00:00.000000+00:00";
/// Same-width stand-in for a 44-character Blake3-256 SAID.
const PLACEHOLDER: &str = "############################################";
const KERIPY_IPEX: &str = include_str!("corpus/ipex/flow.jsonl");
const KERIPY_BLINDABLE: &str = include_str!("fixtures/keripy_blindable_tel.json");

const fn message_limits() -> MessageLimits {
    MessageLimits::new(
        FrameLimits {
            max_body_bytes: 8192,
            max_attachment_bytes: 8192,
            max_attachment_groups: 16,
            max_group_elements: 16,
            max_signatures: 16,
            max_nested_groups: 16,
            max_nesting_depth: 4,
        },
        JSON,
    )
}

const fn frame_limits() -> CesrFrameLimits {
    CesrFrameLimits::new(
        FrameWorkLimits {
            max_body_bytes: 8192,
            max_attachment_bytes: 8192,
            max_attachment_groups: 16,
            max_signatures: 16,
            max_nesting_depth: 4,
        },
        JSON,
    )
}

fn digest_said(byte: u8) -> Fallible<Said<'static>> {
    let matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(vec![byte; 32])?
        .build()?
        .into_static();
    Ok(Said::from_matter(matter))
}

fn said_of(qb64: &str) -> Fallible<Said<'static>> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())?
        .narrow::<DigestCode>()?
        .into_static();
    Ok(Said::from_matter(matter))
}

fn blinder_from_qb64(qb64: &str) -> Fallible<Noncer<'static>> {
    Ok(MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())?
        .narrow::<NoncerCode>()?
        .into_static())
}

fn aid(byte: u8) -> Fallible<Identifier<'static>> {
    Ok(Identifier::SelfAddressing(digest_said(byte)?))
}

fn qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

/// A deterministic 128-bit salty blinder, distinct for each `seed`.
fn salty_blinder(seed: u8) -> Fallible<Noncer<'static>> {
    let derived = Saider::digest(DigestCode::Blake3_256, &[seed])?;
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt_128)
        .with_raw(derived.raw()[..16].to_vec())?
        .build()?
        .into_static())
}

/// The present-but-empty blinder that marks a metadata credential.
fn empty_blinder_marker() -> Fallible<Noncer<'static>> {
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Empty)
        .with_raw(Cow::Borrowed(&[][..]))?
        .build()?)
}

/// Seal `template`, whose own `label` slot holds [`PLACEHOLDER`].
fn sealed(label: &'static str, template: &str) -> Fallible<String> {
    let mut raw = template.as_bytes().to_vec();
    SadCodes::from_pairs(&[(label, DigestCode::Blake3_256)])?.saidify(&mut raw)?;
    Ok(String::from_utf8(raw)?)
}

/// The value a sealed document carries under `label`.
fn slot(document: &str, label: &str) -> Fallible<String> {
    let value: Value = serde_json::from_str(document)?;
    Ok(value[label].as_str().ok_or("missing SAID slot")?.to_owned())
}

/// A canonical ACDC 1.0 body around already rendered `tail` sections, with a
/// valid size and outer SAID. `tail` starts with a comma or is empty.
fn acdc_with(schema: &str, tail: &str) -> Fallible<Vec<u8>> {
    let issuer = qb64(&aid(0x11)?);
    let body = sealed(
        "d",
        &format!(
            r#"{{"v":"ACDC10JSON000000_","d":"{PLACEHOLDER}","i":"{issuer}","s":"{schema}"{tail}}}"#
        ),
    )?;
    Ok(body.into_bytes())
}

fn acdc(tail: &str) -> Fallible<Vec<u8>> {
    acdc_with(&digest_said(0x33)?.to_qb64(), tail)
}

struct Signer(KeyPair<Ed25519>);

impl Signer {
    fn new(seed: u8) -> Self {
        Self(KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]))
    }

    fn sign(&self, bytes: &[u8]) -> Fallible<Siger<'static>> {
        let signature = self.0.sign(bytes)?;
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(0)?
            .with_raw(signature.raw().to_vec())?;
        Ok(Siger::new(indexer))
    }

    fn group(&self, bytes: &[u8]) -> Fallible<ControllerIdxSigs> {
        Ok(ControllerIdxSigs::from_indexed_signatures(&[
            self.sign(bytes)?
        ])?)
    }

    fn verifies(&self, bytes: &[u8], signature: &Siger<'_>) -> Fallible<bool> {
        let key = self.0.verfer(VerKeyCode::Ed25519)?;
        Ok(verify(&key, bytes, signature).is_ok())
    }
}

fn v1_bytes(group: &impl CesrEncode<V1>) -> Fallible<Vec<u8>> {
    let mut out = BytesMut::new();
    group.encode_cesr(&mut out)?;
    Ok(out.to_vec())
}

fn v2_bytes(group: &impl CesrEncode<V2>) -> Fallible<Vec<u8>> {
    let mut out = BytesMut::new();
    group.encode_cesr(&mut out)?;
    Ok(out.to_vec())
}

// ── 1. Strict nested-block `d` ─────────────────────────────────────────────

const SECTIONS: [&str; 3] = ["a", "e", "r"];

#[test]
fn nested_block_said_that_is_no_digest_is_rejected() -> Fallible<()> {
    // A verification key is well-formed CESR, yet it can name no block.
    let key = format!("D{}", "A".repeat(43));
    let short = "E".repeat(43);
    for section in SECTIONS {
        for hostile in ["not-a-valid-cesr-digest", "E", key.as_str(), short.as_str()] {
            let raw = acdc(&format!(
                r#","{section}":{{"d":"{hostile}","note":"unbound"}}"#
            ))?;
            let outcome = Acdc::deserialize(&raw, JSON);
            assert!(
                matches!(outcome, Err(CodecError::Said(_))),
                "{section} accepted d={hostile}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn nested_block_said_that_is_no_string_is_rejected() -> Fallible<()> {
    for section in SECTIONS {
        for hostile in ["123", "0", "null", "true", "[]", r#"{"d":""}"#] {
            let raw = acdc(&format!(
                r#","{section}":{{"d":{hostile},"note":"unbound"}}"#
            ))?;
            let outcome = Acdc::deserialize(&raw, JSON);
            assert!(outcome.is_err(), "{section} accepted d={hostile}");
        }
    }
    Ok(())
}

#[test]
fn nested_block_said_must_match_the_block_bytes() -> Fallible<()> {
    for section in SECTIONS {
        let block = sealed(
            "d",
            &format!(r#"{{"d":"{PLACEHOLDER}","note":"original"}}"#),
        )?;
        let honest = acdc(&format!(r#","{section}":{block}"#))?;
        assert_eq!(
            Acdc::deserialize(&honest, JSON)?.serialize()?.as_bytes(),
            honest
        );

        let foreign = block.replace(&slot(&block, "d")?, &digest_said(0x7f)?.to_qb64());
        let edited = block.replace("original", "0riginal");
        for tampered in [foreign, edited] {
            let raw = acdc(&format!(r#","{section}":{tampered}"#))?;
            let outcome = Acdc::deserialize(&raw, JSON);
            assert!(
                matches!(
                    outcome,
                    Err(CodecError::Said(SaidError::SaidMismatch { .. }))
                ),
                "{section} accepted {tampered}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn unsaidified_edge_block_stays_readable() -> Fallible<()> {
    let parent = digest_said(0x44)?.to_qb64();
    let raw = acdc(&format!(r#","e":{{"d":"","qvi":{{"n":"{parent}"}}}}"#))?;
    let credential = Acdc::deserialize(&raw, JSON)?;
    let Some(AcdcField::Block(edges)) = credential.edges() else {
        return Err("edges must stay inline".into());
    };
    let expected = format!(r#"{{"d":"","qvi":{{"n":"{parent}"}}}}"#);
    assert_eq!(edges.payload(), expected);
    assert_eq!(credential.serialize()?.as_bytes(), raw);
    Ok(())
}

/// A well-formed Blake3-256 SAID that no block in this file digests to.
fn forged_said() -> String {
    format!("E{}", "A".repeat(43))
}

#[test]
fn schema_id_ahead_of_a_forged_said_never_hides_it() -> Fallible<()> {
    let forged = forged_said();
    // `$id` is valid over the block as it stands, forged `d` included.
    let id_first = sealed(
        "$id",
        &format!(r#"{{"$id":"{PLACEHOLDER}","d":"{forged}","note":"unbound"}}"#),
    )?;
    SadCodes::from_pairs(&[("$id", DigestCode::Blake3_256)])?.verify(id_first.as_bytes())?;
    let said_first = sealed(
        "$id",
        &format!(r#"{{"d":"{forged}","$id":"{PLACEHOLDER}","note":"unbound"}}"#),
    )?;
    for block in [&id_first, &said_first] {
        let nested = SadCodes::verify_nested_block(block.as_bytes());
        assert!(
            matches!(
                nested,
                Err(CodecError::Said(SaidError::SaidMismatch { .. }))
            ),
            "{block}: {nested:?}"
        );
        for section in SECTIONS {
            let raw = acdc(&format!(r#","{section}":{block}"#))?;
            let outcome = Acdc::deserialize(&raw, JSON);
            assert!(
                matches!(
                    outcome,
                    Err(CodecError::Said(SaidError::SaidMismatch { .. }))
                ),
                "{section} accepted {block}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn nested_block_verification_accepts_each_honest_said_label() -> Fallible<()> {
    for label in ["d", "$id"] {
        let block = sealed(
            label,
            &format!(r#"{{"{label}":"{PLACEHOLDER}","note":"bound"}}"#),
        )?;
        SadCodes::verify_nested_block(block.as_bytes())?;
        let edited = block.replace("bound", "b0und");
        assert!(
            matches!(
                SadCodes::verify_nested_block(edited.as_bytes()),
                Err(CodecError::Said(SaidError::SaidMismatch { .. }))
            ),
            "{label}"
        );
    }
    Ok(())
}

#[test]
fn unrelated_schema_id_is_plain_data_beside_an_honest_said() -> Fallible<()> {
    let unrelated = forged_said();
    let built = untargeted_with(&format!(r#"{{"$id":"{unrelated}","claim":"ok"}}"#))?;
    let attributes = section(&built, "a")?;
    let expected = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","$id":"{unrelated}","claim":"ok"}}"#),
    )?;
    assert_eq!(attributes, expected);
    SadCodes::verify_nested_block(attributes.as_bytes())?;
    assert_eq!(
        Acdc::deserialize(&built, JSON)?.serialize()?.as_bytes(),
        built
    );

    let id_first = sealed(
        "d",
        &format!(r#"{{"$id":"{unrelated}","d":"{PLACEHOLDER}","claim":"ok"}}"#),
    )?;
    for block in [&expected, &id_first] {
        SadCodes::verify_nested_block(block.as_bytes())?;
        for label in SECTIONS {
            let raw = acdc(&format!(r#","{label}":{block}"#))?;
            assert_eq!(&section(&raw, label)?, block, "{label}");
            assert_eq!(Acdc::deserialize(&raw, JSON)?.serialize()?.as_bytes(), raw);
        }
    }
    Ok(())
}

#[test]
fn said_computed_with_the_schema_id_also_blanked_is_rejected() -> Fallible<()> {
    // A section has one SAID label. Blanking `$id` beside `d` yields a digest
    // that no reader blanking `d` alone can reproduce.
    let both_labels = SadCodes::from_pairs(&[
        ("d", DigestCode::Blake3_256),
        ("$id", DigestCode::Blake3_256),
    ])?;
    for template in [
        format!(r#"{{"d":"{PLACEHOLDER}","$id":"{PLACEHOLDER}","claim":"ok"}}"#),
        format!(r#"{{"$id":"{PLACEHOLDER}","d":"{PLACEHOLDER}","claim":"ok"}}"#),
    ] {
        let mut forged = template.into_bytes();
        both_labels.saidify(&mut forged)?;
        both_labels.verify(&forged)?;
        let block = from_utf8(&forged)?;

        let nested = SadCodes::verify_nested_block(&forged);
        assert!(
            matches!(
                nested,
                Err(CodecError::Said(SaidError::SaidMismatch { .. }))
            ),
            "{block}: {nested:?}"
        );
        for label in SECTIONS {
            let raw = acdc(&format!(r#","{label}":{block}"#))?;
            let outcome = Acdc::deserialize(&raw, JSON);
            assert!(
                matches!(
                    outcome,
                    Err(CodecError::Said(SaidError::SaidMismatch { .. }))
                ),
                "{label} accepted {block}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn compact_rule_map_must_carry_its_own_root_said() -> Fallible<()> {
    let honest = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","l":"honest"}}"#))?;
    let form = MostCompactForm::verify_saidified_map(honest.as_bytes(), JSON)?;
    assert_eq!(
        form.said().map(|said| said.to_qb64()),
        Some(slot(&honest, "d")?),
        "a flat map is its own most compact form"
    );

    let outcome = MostCompactForm::verify_saidified_map(
        br#"{"d":"EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","l":"forged"}"#,
        JSON,
    );
    assert!(
        matches!(
            outcome,
            Err(CodecError::Said(SaidError::SaidMismatch { .. }))
        ),
        "{outcome:?}"
    );
    let garbage =
        MostCompactForm::verify_saidified_map(br#"{"d":"not-even-cesr","l":"forged"}"#, JSON);
    assert!(garbage.is_err(), "{garbage:?}");
    Ok(())
}

// ── 2. ACDC builder ────────────────────────────────────────────────────────

const LEI: &str = r#"{"LEI":"5493001KJTIIGC8Y1R12"}"#;
const RULES: &str = r#"{"d":"","usageDisclaimer":{"l":"Valid vLEI"}}"#;

/// Accepts a wire lift returning either `Option` or `Result`.
trait Lifted<T> {
    fn lifted(self) -> Option<T>;
}

impl<T> Lifted<T> for Option<T> {
    fn lifted(self) -> Self {
        self
    }
}

impl<T, E> Lifted<T> for Result<T, E> {
    fn lifted(self) -> Option<T> {
        self.ok()
    }
}

/// The full targeted credential, in the requested disclosure form. Only the
/// metadata form carries no salty top-level nonce of its own.
fn vlei(disclosure: AcdcDisclosure) -> Fallible<Vec<u8>> {
    let unsalted = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?);
    let builder = if disclosure == AcdcDisclosure::Metadata {
        unsalted
    } else {
        unsalted.nonce(salty_blinder(0x01)?)
    };
    let built = builder
        .subject_nonce(salty_blinder(0x02)?)
        .registry(digest_said(0x22)?)
        .targeted_attributes(aid(0x12)?, Some(LEI))?
        .edges(
            Some(EdgeOperator::I2I),
            &[
                EdgeRule::new("qvi", digest_said(0x44)?)
                    .with_schema(digest_said(0x45)?)
                    .with_operator(EdgeOperator::Di2I),
                EdgeRule::new("auth", digest_said(0x46)?),
            ],
        )?
        .rules_json(RULES)?
        .disclosure(disclosure)
        .build()?;
    Ok(built.as_bytes().to_vec())
}

/// The inline payload of one section of `raw`.
fn section(raw: &[u8], label: &str) -> Fallible<String> {
    let credential = Acdc::deserialize(raw, JSON)?;
    let field = match label {
        "a" => credential.attributes(),
        "e" => credential.edges(),
        "r" => credential.rules(),
        _ => return Err("unknown section".into()),
    };
    match field {
        Some(AcdcField::Block(block)) => Ok(block.payload().to_owned()),
        _ => Err(format!("section {label} is not inline").into()),
    }
}

/// The SAID one section of `raw` was compacted to.
fn compacted(raw: &[u8], label: &str) -> Fallible<String> {
    let credential = Acdc::deserialize(raw, JSON)?;
    let field = match label {
        "a" => credential.attributes(),
        "e" => credential.edges(),
        "r" => credential.rules(),
        _ => return Err("unknown section".into()),
    };
    match field {
        Some(AcdcField::Said(said)) => Ok(said.to_qb64()),
        _ => Err(format!("section {label} is not compacted").into()),
    }
}

#[test]
fn edge_operators_round_trip_their_exact_wire_spelling() {
    for (operator, wire) in [
        (EdgeOperator::I2I, "I2I"),
        (EdgeOperator::Di2I, "DI2I"),
        (EdgeOperator::Ni2I, "NI2I"),
    ] {
        assert_eq!(operator.as_str(), wire);
        assert_eq!(EdgeOperator::from_wire(wire).lifted(), Some(operator));
    }
    for hostile in ["i2i", "Di2I", "ni2i", "UNKNOWN", "", " I2I", "I2I "] {
        assert_eq!(
            EdgeOperator::from_wire(hostile).lifted(),
            None,
            "{hostile:?}"
        );
    }
}

#[test]
fn full_credential_matches_independently_rendered_bytes() -> Fallible<()> {
    let raw = vlei(AcdcDisclosure::Full)?;
    assert_eq!(Acdc::deserialize(&raw, JSON)?.serialize()?.as_bytes(), raw);

    let attributes = sealed(
        "d",
        &format!(
            r#"{{"d":"{PLACEHOLDER}","u":"{}","i":"{}","LEI":"5493001KJTIIGC8Y1R12"}}"#,
            salty_blinder(0x02)?.to_qb64(),
            qb64(&aid(0x12)?),
        ),
    )?;
    assert_eq!(section(&raw, "a")?, attributes);
    let rules = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","usageDisclaimer":{{"l":"Valid vLEI"}}}}"#),
    )?;
    assert_eq!(section(&raw, "r")?, rules);

    let edges = section(&raw, "e")?;
    let edge_values: Value = serde_json::from_str(&edges)?;
    assert_eq!(
        edge_values,
        json!({
            "d": slot(&edges, "d")?,
            "o": "I2I",
            "qvi": {
                "n": digest_said(0x44)?.to_qb64(),
                "s": digest_said(0x45)?.to_qb64(),
                "o": "DI2I",
            },
            "auth": { "n": digest_said(0x46)?.to_qb64() },
        })
    );

    let expected = sealed(
        "d",
        &format!(
            r#"{{"v":"ACDC10JSON000000_","d":"{PLACEHOLDER}","u":"{}","i":"{}","ri":"{}","s":"{}","a":{attributes},"e":{edges},"r":{rules}}}"#,
            salty_blinder(0x01)?.to_qb64(),
            qb64(&aid(0x11)?),
            digest_said(0x22)?.to_qb64(),
            digest_said(0x33)?.to_qb64(),
        ),
    )?;
    assert_eq!(String::from_utf8(raw)?, expected);
    Ok(())
}

#[test]
fn every_full_section_carries_a_verified_blake3_said() -> Fallible<()> {
    let raw = vlei(AcdcDisclosure::Full)?;
    let codes = SadCodes::from_pairs(&[("d", DigestCode::Blake3_256)])?;
    for label in SECTIONS {
        let block = section(&raw, label)?;
        let said = slot(&block, "d")?;
        assert_eq!(said.len(), 44, "{label}");
        assert!(said.starts_with('E'), "{label}");
        codes.verify(block.as_bytes())?;
        assert_eq!(
            sealed("d", &block.replace(&said, PLACEHOLDER))?,
            block,
            "{label}"
        );
    }
    Ok(())
}

#[test]
fn explicit_schema_field_builds_the_same_credential_as_a_schema_said() -> Fallible<()> {
    let from_said = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .targeted_attributes(aid(0x12)?, None)?
        .build()?;
    let from_field = AcdcBuilder::new(aid(0x11)?, AcdcField::Said(digest_said(0x33)?))
        .targeted_attributes(aid(0x12)?, None)?
        .build()?;
    assert_eq!(from_said.as_bytes(), from_field.as_bytes());
    let attributes = section(from_said.as_bytes(), "a")?;
    let expected = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","i":"{}"}}"#, qb64(&aid(0x12)?)),
    )?;
    assert_eq!(attributes, expected);
    Ok(())
}

fn targeted_with(extra: &str) -> Fallible<Vec<u8>> {
    let built = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .subject_nonce(salty_blinder(0x02)?)
        .targeted_attributes(aid(0x12)?, Some(extra))?
        .build()?;
    Ok(built.as_bytes().to_vec())
}

fn untargeted_with(extra: &str) -> Fallible<Vec<u8>> {
    let built = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .untargeted_attributes(extra)?
        .build()?;
    Ok(built.as_bytes().to_vec())
}

#[test]
fn extra_attributes_cannot_shadow_reserved_fields() -> Fallible<()> {
    targeted_with(r#"{"LEI":"1","nested":{"d":"x","u":"y","i":"z"}}"#)?;
    untargeted_with(r#"{"role":"dossier"}"#)?;
    for reserved in ["d", "u", "i"] {
        for extra in [
            format!(r#"{{"{reserved}":"shadow","LEI":"1"}}"#),
            format!(r#"{{"LEI":"1","{reserved}":"shadow"}}"#),
        ] {
            assert!(targeted_with(&extra).is_err(), "targeted {extra}");
            assert!(untargeted_with(&extra).is_err(), "untargeted {extra}");
        }
    }
    Ok(())
}

#[test]
fn extra_attributes_must_be_one_json_object() {
    for hostile in [
        "",
        "[]",
        "null",
        r#""LEI""#,
        r#"{"LEI":"#,
        r#"{"LEI":"1"}{"i":"shadow"}"#,
        r#"{"LEI":"1"},"i":"shadow""#,
    ] {
        assert!(targeted_with(hostile).is_err(), "targeted {hostile:?}");
        assert!(untargeted_with(hostile).is_err(), "untargeted {hostile:?}");
    }
}

fn edges_labelled(labels: &[&str]) -> Fallible<Vec<u8>> {
    let target = digest_said(0x44)?;
    let rules: Vec<_> = labels
        .iter()
        .map(|label| EdgeRule::new(*label, target.clone()))
        .collect();
    let built = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .edges(None, &rules)?
        .build()?;
    Ok(built.as_bytes().to_vec())
}

#[test]
fn edge_labels_are_unique_and_never_reserved() -> Fallible<()> {
    let control = section(&edges_labelled(&["left", "right"])?, "e")?;
    let edges: Value = serde_json::from_str(&control)?;
    assert_eq!(edges["left"]["n"], digest_said(0x44)?.to_qb64());
    assert_eq!(edges["right"]["n"], digest_said(0x44)?.to_qb64());
    assert_eq!(edges.get("o"), None);
    for hostile in [
        ["d", "right"],
        ["left", "d"],
        ["o", "right"],
        ["left", "o"],
        ["same", "same"],
    ] {
        assert!(edges_labelled(&hostile).is_err(), "{hostile:?}");
    }
    Ok(())
}

#[test]
fn edge_label_cannot_inject_json() -> Fallible<()> {
    let hostile = r#"x":{"n":"forged"},"y"#;
    // Refusing the label or escaping it are both sound; splicing it is not.
    if let Ok(raw) = edges_labelled(&[hostile]) {
        let edges: Value = serde_json::from_str(&section(&raw, "e")?)?;
        assert_eq!(edges[hostile]["n"], digest_said(0x44)?.to_qb64());
        assert_eq!(edges.get("x"), None);
        assert_eq!(edges.get("y"), None);
    }
    Ok(())
}

#[test]
fn dossier_omits_attributes_and_registry() -> Fallible<()> {
    let built = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .edges(
            Some(EdgeOperator::Ni2I),
            &[EdgeRule::new("doc", digest_said(0x44)?)],
        )?
        .build()?;
    let credential = Acdc::deserialize(built.as_bytes(), JSON)?;
    assert!(credential.attributes().is_none());
    assert!(credential.aggregate_attributes().is_none());
    assert!(credential.registry().is_none());
    assert!(credential.rules().is_none());
    let edges: Value = serde_json::from_str(&section(built.as_bytes(), "e")?)?;
    assert_eq!(edges["o"], "NI2I");
    assert_eq!(credential.serialize()?.as_bytes(), built.as_bytes());
    Ok(())
}

#[test]
fn untargeted_attributes_are_saidified_without_an_issuee() -> Fallible<()> {
    let raw = untargeted_with(r#"{"dt":"2026-10-01T00:00:00Z","role":"dossier"}"#)?;
    let expected = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","dt":"2026-10-01T00:00:00Z","role":"dossier"}}"#),
    )?;
    assert_eq!(section(&raw, "a")?, expected);
    Ok(())
}

#[test]
fn compact_and_metadata_forms_name_the_full_sections() -> Fallible<()> {
    let full = vlei(AcdcDisclosure::Full)?;
    // `1AAP` is the CESR text of an empty nonce, never its JSON spelling.
    for (form, blinder) in [
        (AcdcDisclosure::Compact, salty_blinder(0x01)?.to_qb64()),
        (AcdcDisclosure::Metadata, "1AAP".to_owned()),
    ] {
        let reduced = vlei(form)?;
        for label in SECTIONS {
            assert_eq!(
                compacted(&reduced, label)?,
                slot(&section(&full, label)?, "d")?,
                "{label}"
            );
        }
        let credential = Acdc::deserialize(&reduced, JSON)?;
        assert_eq!(credential.nonce().map(Noncer::to_qb64), Some(blinder));
        assert_eq!(credential.serialize()?.as_bytes(), reduced);
    }
    Ok(())
}

/// A metadata credential over one targeted section, with `blinder` if any.
fn metadata(blinder: Option<Noncer<'static>>) -> Fallible<Result<Vec<u8>, CodecError>> {
    let unsalted = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .subject_nonce(salty_blinder(0x02)?)
        .targeted_attributes(aid(0x12)?, Some(LEI))?
        .disclosure(AcdcDisclosure::Metadata);
    let builder = match blinder {
        Some(value) => unsalted.nonce(value),
        None => unsalted,
    };
    Ok(builder.build().map(|built| built.as_bytes().to_vec()))
}

/// The bytes [`metadata`] must emit, with `u` spelled as `blinder`.
fn metadata_wire(blinder: &str) -> Fallible<String> {
    let attributes = sealed(
        "d",
        &format!(
            r#"{{"d":"{PLACEHOLDER}","u":"{}","i":"{}","LEI":"5493001KJTIIGC8Y1R12"}}"#,
            salty_blinder(0x02)?.to_qb64(),
            qb64(&aid(0x12)?),
        ),
    )?;
    sealed(
        "d",
        &format!(
            r#"{{"v":"ACDC10JSON000000_","d":"{PLACEHOLDER}","u":"{blinder}","i":"{}","s":"{}","a":"{}"}}"#,
            qb64(&aid(0x11)?),
            digest_said(0x33)?.to_qb64(),
            slot(&attributes, "d")?,
        ),
    )
}

#[test]
fn metadata_disclosure_emits_a_present_but_empty_nonce() -> Fallible<()> {
    let raw = metadata(None)??;
    let text = from_utf8(&raw)?;
    assert!(text.contains(r#","u":"","i":"#), "{text}");
    assert_eq!(text, metadata_wire("")?);

    let credential = Acdc::deserialize(&raw, JSON)?;
    let marker = credential.nonce().ok_or("`u` is present on the wire")?;
    assert_eq!(marker.code(), &NoncerCode::Empty);
    assert_eq!(credential.serialize()?.as_bytes(), raw);

    // Naming the empty nonce outright changes nothing.
    assert_eq!(metadata(Some(empty_blinder_marker()?))??, raw);
    Ok(())
}

#[test]
fn metadata_disclosure_refuses_a_correlatable_nonce() -> Fallible<()> {
    for salty in [
        salty_blinder(0x01)?,
        blinder_from_qb64(&digest_said(0x01)?.to_qb64())?,
    ] {
        let outcome = metadata(Some(salty))?;
        assert!(
            matches!(
                outcome,
                Err(CodecError::Builder(
                    BuilderError::MetadataForbidsNonEmptyNonce
                ))
            ),
            "{outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn empty_nonce_has_one_json_spelling() -> Fallible<()> {
    Acdc::deserialize(metadata_wire("")?.as_bytes(), JSON)?;
    // Same credential, valid outer SAID: only the spelling of `u` differs.
    let outcome = Acdc::deserialize(metadata_wire("1AAP")?.as_bytes(), JSON).map(Acdc::into_static);
    assert!(outcome.is_err(), "{outcome:?}");
    Ok(())
}

#[test]
fn empty_subject_nonce_is_an_empty_string_inside_attributes() -> Fallible<()> {
    let marker = empty_blinder_marker()?;
    assert_eq!(marker.to_qb64(), "1AAP");
    let built = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .subject_nonce(marker)
        .untargeted_attributes(r#"{"claim":"ok"}"#)?
        .build()?;
    let expected = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","u":"","claim":"ok"}}"#),
    )?;
    assert_eq!(section(built.as_bytes(), "a")?, expected);
    assert_eq!(
        Acdc::deserialize(built.as_bytes(), JSON)?
            .serialize()?
            .as_bytes(),
        built.as_bytes()
    );
    Ok(())
}

#[test]
fn selective_disclosure_compacts_only_the_named_sections() -> Fallible<()> {
    let full = vlei(AcdcDisclosure::Full)?;
    let selective = vlei(AcdcDisclosure::Selective {
        attributes: SectionDisclosure::CompactSaid,
        edges: SectionDisclosure::Expanded,
        rules: SectionDisclosure::CompactSaid,
    })?;
    for label in ["a", "r"] {
        assert_eq!(
            compacted(&selective, label)?,
            slot(&section(&full, label)?, "d")?,
            "{label}"
        );
    }
    assert_eq!(section(&selective, "e")?, section(&full, "e")?);

    let inverse = vlei(AcdcDisclosure::Selective {
        attributes: SectionDisclosure::Expanded,
        edges: SectionDisclosure::CompactSaid,
        rules: SectionDisclosure::Expanded,
    })?;
    assert_eq!(section(&inverse, "a")?, section(&full, "a")?);
    assert_eq!(section(&inverse, "r")?, section(&full, "r")?);
    assert_eq!(compacted(&inverse, "e")?, slot(&section(&full, "e")?, "d")?);
    Ok(())
}

const RULE_LIMITS: JsonLimits = JsonLimits::new(256, 128);

/// The rule map `root > group > clause`, sealed from the inside out over the
/// expanded bytes of each level.
struct NestedRules {
    clause: String,
    group: String,
    root: String,
}

impl NestedRules {
    fn sealed_around(clause: String) -> Fallible<Self> {
        let group = sealed(
            "d",
            &format!(r#"{{"d":"{PLACEHOLDER}","clause":{clause}}}"#),
        )?;
        let root = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","group":{group}}}"#))?;
        Ok(Self {
            clause,
            group,
            root,
        })
    }

    fn honest() -> Fallible<Self> {
        Self::sealed_around(sealed(
            "d",
            &format!(r#"{{"d":"{PLACEHOLDER}","l":"Valid vLEI 3-level"}}"#),
        )?)
    }
}

#[test]
fn three_level_rules_are_sealed_and_verified_under_one_law() -> Fallible<()> {
    let built = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .rules_json(r#"{"d":"","group":{"d":"","clause":{"d":"","l":"Valid vLEI 3-level"}}}"#)?
        .build()?;
    let rules = section(built.as_bytes(), "r")?;
    let honest = NestedRules::honest()?;
    assert_eq!(rules, honest.root);
    let accepted = SadCodes::verify_saidified_map(rules.as_bytes(), RULE_LIMITS);
    assert!(matches!(accepted, Ok(())), "{accepted:?}");
    Ok(())
}

#[test]
fn stale_rule_said_is_caught_at_every_level() -> Fallible<()> {
    let honest = NestedRules::honest()?;
    let edit = |text: &str| text.replace("Valid vLEI 3-level", "Valid vLEI 3-levem");
    let edited_clause = edit(&honest.clause);
    let resealed_clause = sealed(
        "d",
        &edited_clause.replace(&slot(&honest.clause, "d")?, PLACEHOLDER),
    )?;
    // The group keeps its old SAID over a validly resealed clause.
    let stale_group = honest.group.replace(&honest.clause, &resealed_clause);
    let reroot = |group: &str| sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","group":{group}}}"#));
    for (case, rules) in [
        ("nothing resealed", edit(&honest.root)),
        (
            "clause stale",
            NestedRules::sealed_around(edited_clause)?.root,
        ),
        ("group stale", reroot(&stale_group)?),
        ("clause and group stale", reroot(&edit(&honest.group))?),
    ] {
        assert_ne!(rules, honest.root, "{case}");
        let outcome = SadCodes::verify_saidified_map(rules.as_bytes(), RULE_LIMITS);
        assert!(
            matches!(
                outcome,
                Err(CodecError::Said(SaidError::SaidMismatch { .. }))
            ),
            "{case}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn declared_but_empty_rule_said_is_rejected() -> Fallible<()> {
    let empty_clause = r#"{"d":"","l":"Valid vLEI 3-level"}"#.to_owned();
    let honest = NestedRules::honest()?;
    let empty_group = honest.group.replace(&slot(&honest.group, "d")?, "");
    for rules in [
        NestedRules::sealed_around(empty_clause)?.root,
        sealed(
            "d",
            &format!(r#"{{"d":"{PLACEHOLDER}","group":{empty_group}}}"#),
        )?,
        honest.root.replace(&slot(&honest.root, "d")?, ""),
    ] {
        let outcome = SadCodes::verify_saidified_map(rules.as_bytes(), RULE_LIMITS);
        assert!(outcome.is_err(), "{rules}");
    }
    // A nested map that declares no `d` at all makes no claim to check.
    let undeclared = NestedRules::sealed_around(r#"{"l":"Valid vLEI 3-level"}"#.to_owned())?;
    SadCodes::verify_saidified_map(undeclared.root.as_bytes(), RULE_LIMITS)?;
    Ok(())
}

fn nested_maps(levels: usize) -> String {
    format!("{}{{}}{}", r#"{"a":"#.repeat(levels), "}".repeat(levels))
}

#[test]
fn over_deep_rules_fail_before_any_recursion() -> Fallible<()> {
    // The last one overflows the stack of a sealer that recurses first.
    for levels in [130, 200, 50_000] {
        let outcome = AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
            .rules_json(&nested_maps(levels))
            .map(drop);
        assert!(
            matches!(
                outcome,
                Err(CodecError::Deserialize(
                    DeserializeError::JsonDepthLimit { .. }
                ))
            ),
            "{levels} levels: {outcome:?}"
        );
        // Its own `d` is valid, so depth is all that is wrong with this map.
        let rooted = sealed(
            "d",
            &format!(r#"{{"d":"{PLACEHOLDER}","a":{}}}"#, nested_maps(levels)),
        )?;
        let verified = SadCodes::verify_saidified_map(rooted.as_bytes(), RULE_LIMITS);
        assert!(
            matches!(
                verified,
                Err(CodecError::Deserialize(
                    DeserializeError::JsonDepthLimit { .. }
                ))
            ),
            "{levels} levels: {verified:?}"
        );
    }
    AcdcBuilder::with_schema_said(aid(0x11)?, digest_said(0x33)?)
        .rules_json(&nested_maps(16))?
        .build()?;
    Ok(())
}

// ── 3. Schema disclosure ───────────────────────────────────────────────────

#[cfg(feature = "jsonschema")]
fn schema(required: &str, properties: &str) -> Fallible<(VerifiedSchema, String)> {
    let raw = sealed(
        "$id",
        &format!(
            r#"{{"$id":"{PLACEHOLDER}","$schema":"http://json-schema.org/draft-07/schema#","type":"object","required":{required},"properties":{properties}}}"#
        ),
    )?;
    Ok((
        VerifiedSchema::from_bytes(raw.as_bytes(), JSON)?,
        slot(&raw, "$id")?,
    ))
}

fn dossier_edges() -> Fallible<String> {
    sealed(
        "d",
        &format!(
            r#"{{"d":"{PLACEHOLDER}","doc":{{"n":"{}"}}}}"#,
            digest_said(0x44)?.to_qb64()
        ),
    )
}

#[cfg(feature = "jsonschema")]
#[test]
fn schema_without_required_attributes_admits_a_dossier() -> Fallible<()> {
    let (dossier, said) = schema(r#"["v","d","i","s","e"]"#, r#"{"e":{"type":"object"}}"#)?;
    let raw = acdc_with(&said, &format!(r#","e":{}"#, dossier_edges()?))?;
    let credential = dossier.validate_credential(&raw, JSON)?;
    assert!(credential.attributes().is_none());
    assert_eq!(credential.serialize()?.as_bytes(), raw);

    let without_edges = acdc_with(&said, "")?;
    assert!(matches!(
        dossier.validate_credential(&without_edges, JSON),
        Err(SchemaError::InvalidCredential(_))
    ));
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn schema_requiring_attributes_rejects_a_dossier() -> Fallible<()> {
    let (targeted, said) = schema(r#"["v","d","i","s","a"]"#, r#"{"a":{"type":"object"}}"#)?;
    let raw = acdc_with(&said, &format!(r#","e":{}"#, dossier_edges()?))?;
    let outcome = targeted.validate_credential(&raw, JSON);
    assert!(
        matches!(outcome, Err(SchemaError::InvalidCredential(_))),
        "{outcome:?}"
    );
    Ok(())
}

#[cfg(feature = "jsonschema")]
const GRADUATED: &str = r#"{"a":{"oneOf":[{"type":"string"},{"type":"object","required":["d","LEI"],"properties":{"LEI":{"type":"string"}}}]},"r":{"type":"object"}}"#;

#[cfg(feature = "jsonschema")]
#[test]
fn compact_attributes_need_graduated_disclosure() -> Fallible<()> {
    let (graduated, said) = schema(r#"["v","d","i","s","a"]"#, GRADUATED)?;
    let compact = acdc_with(
        &said,
        &format!(r#","a":"{}""#, digest_said(0x55)?.to_qb64()),
    )?;
    assert!(matches!(
        graduated.validate_credential(&compact, JSON),
        Err(SchemaError::UnsupportedDisclosure)
    ));
    let credential = graduated.validate_credential_with_disclosure(
        &compact,
        SchemaDisclosure::Graduated,
        JSON,
    )?;
    let Some(AcdcField::Said(found)) = credential.attributes() else {
        return Err("attributes must stay compact".into());
    };
    assert_eq!(found.to_qb64(), digest_said(0x55)?.to_qb64());
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn graduated_disclosure_still_enforces_the_schema() -> Fallible<()> {
    let compact = format!(r#","a":"{}""#, digest_said(0x55)?.to_qb64());
    let wrong_type = format!(
        r#","a":{}"#,
        sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","LEI":7}}"#))?
    );
    let (inline_only, inline_said) =
        schema(r#"["v","d","i","s","a"]"#, r#"{"a":{"type":"object"}}"#)?;
    let (ruled, ruled_said) = schema(r#"["v","d","i","s","a","r"]"#, GRADUATED)?;
    let (graduated, graduated_said) = schema(r#"["v","d","i","s","a"]"#, GRADUATED)?;
    for (verified, said, tail) in [
        (&inline_only, &inline_said, &compact),
        (&ruled, &ruled_said, &compact),
        (&graduated, &graduated_said, &wrong_type),
    ] {
        let raw = acdc_with(said, tail)?;
        let outcome =
            verified.validate_credential_with_disclosure(&raw, SchemaDisclosure::Graduated, JSON);
        assert!(
            matches!(outcome, Err(SchemaError::InvalidCredential(_))),
            "{tail}: {outcome:?}"
        );
    }
    let foreign = acdc_with(&digest_said(0x66)?.to_qb64(), &compact)?;
    assert!(matches!(
        graduated.validate_credential_with_disclosure(&foreign, SchemaDisclosure::Graduated, JSON),
        Err(SchemaError::SchemaMismatch)
    ));
    Ok(())
}

/// The SAID-pinned schema document the pinning tests share.
fn pinnable_schema() -> Fallible<String> {
    sealed(
        "$id",
        &format!(
            r#"{{"$id":"{PLACEHOLDER}","$schema":"http://json-schema.org/draft-07/schema#","title":"pinned","type":"object"}}"#
        ),
    )
}

/// [`plain_acdc`]'s sections under `schema`, compacting those in `compact`.
fn sectioned_acdc(schema: &str, compact: &[&str]) -> Fallible<Vec<u8>> {
    let attributes = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","LEI":"1"}}"#))?;
    let rules = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","l":"terms"}}"#))?;
    let tail = SECTIONS
        .iter()
        .zip([attributes, dossier_edges()?, rules])
        .map(|(label, block)| {
            Ok(if compact.contains(label) {
                format!(r#","{label}":"{}""#, slot(&block, "d")?)
            } else {
                format!(r#","{label}":{block}"#)
            })
        })
        .collect::<Fallible<String>>()?;
    acdc_with(schema, &tail)
}

#[test]
fn pinned_schema_admits_only_credentials_naming_its_said() -> Fallible<()> {
    let document = pinnable_schema()?;
    let said = slot(&document, "$id")?;
    let honest = sectioned_acdc(&said, &[])?;
    let foreign = sectioned_acdc(&digest_said(0x66)?.to_qb64(), &[])?;
    for pinned in [
        SaidPinnedSchema::from_schema_bytes(document.as_bytes(), JSON)?,
        SaidPinnedSchema::from_said(said_of(&said)?),
    ] {
        let erased: &dyn CredentialSchema = &pinned;
        for disclosure in [SchemaDisclosure::ExpandedOnly, SchemaDisclosure::Graduated] {
            let accepted = CredentialSchema::validate_credential_with_disclosure(
                &pinned, &honest, disclosure, JSON,
            )?;
            assert_eq!(accepted.serialize()?.as_bytes(), honest);
            let refused = erased
                .validate_credential_with_disclosure(&foreign, disclosure, JSON)
                .map(drop);
            assert!(
                matches!(refused, Err(SchemaError::CredentialSchemaMismatch)),
                "{disclosure:?}: {refused:?}"
            );
        }
        // Pinning replaces the schema body, never the credential's own SAID.
        let forged = String::from_utf8(honest.clone())?.replace("terms", "t3rms");
        let tampered = erased
            .validate_credential_with_disclosure(
                forged.as_bytes(),
                SchemaDisclosure::Graduated,
                JSON,
            )
            .map(drop);
        assert!(
            matches!(
                tampered,
                Err(SchemaError::Codec(CodecError::Said(
                    SaidError::SaidMismatch { .. }
                )))
            ),
            "{tampered:?}"
        );
    }
    Ok(())
}

#[test]
fn pinned_schema_rejects_a_document_its_id_does_not_name() -> Fallible<()> {
    let document = pinnable_schema()?;
    let said = slot(&document, "$id")?;
    for tampered in [
        document.replace(&said, &forged_said()),
        document.replace("pinned", "forged"),
    ] {
        let outcome = SaidPinnedSchema::from_schema_bytes(tampered.as_bytes(), JSON).map(drop);
        assert!(
            matches!(
                outcome,
                Err(SchemaError::Codec(CodecError::Said(
                    SaidError::SaidMismatch { .. }
                )))
            ),
            "{tampered}: {outcome:?}"
        );
    }
    for unnamed in [
        document.replace(&said, ""),
        document.replace(&said, "not-a-said"),
        document.replace("$id", "$ID"),
        format!("{document}{document}"),
        "[]".to_owned(),
        String::new(),
    ] {
        assert!(
            SaidPinnedSchema::from_schema_bytes(unnamed.as_bytes(), JSON).is_err(),
            "{unnamed}"
        );
    }
    Ok(())
}

#[test]
fn pinned_schema_admits_compact_sections_only_when_graduated() -> Fallible<()> {
    let document = pinnable_schema()?;
    let said = slot(&document, "$id")?;
    let pinned = SaidPinnedSchema::from_schema_bytes(document.as_bytes(), JSON)?;
    for compact in [&["a"][..], &["e"], &["r"], &SECTIONS] {
        let raw = sectioned_acdc(&said, compact)?;
        let expanded = CredentialSchema::validate_credential_with_disclosure(
            &pinned,
            &raw,
            SchemaDisclosure::ExpandedOnly,
            JSON,
        )
        .map(drop);
        assert!(
            matches!(expanded, Err(SchemaError::UnsupportedDisclosure)),
            "{compact:?}: {expanded:?}"
        );
        let graduated = CredentialSchema::validate_credential_with_disclosure(
            &pinned,
            &raw,
            SchemaDisclosure::Graduated,
            JSON,
        )?;
        assert_eq!(graduated.serialize()?.as_bytes(), raw);
    }
    Ok(())
}

/// Either disclosure form of `a`, `e` and `r`, so only the policy can refuse one.
#[cfg(feature = "jsonschema")]
const GRADUATED_SECTIONS: &str = r#"{"a":{"oneOf":[{"type":"string"},{"type":"object"}]},"e":{"oneOf":[{"type":"string"},{"type":"object"}]},"r":{"oneOf":[{"type":"string"},{"type":"object"}]}}"#;

#[cfg(feature = "jsonschema")]
#[test]
fn verified_schema_admits_compact_sections_only_when_graduated() -> Fallible<()> {
    let (verified, said) = schema(r#"["v","d","i","s","a","e","r"]"#, GRADUATED_SECTIONS)?;
    let expanded = sectioned_acdc(&said, &[])?;
    let accepted = verified.validate_credential(&expanded, JSON)?;
    assert_eq!(accepted.serialize()?.as_bytes(), expanded);

    for compact in [&["a"][..], &["e"], &["r"], &["e", "r"], &SECTIONS] {
        let raw = sectioned_acdc(&said, compact)?;
        let outcome = verified
            .validate_credential_with_disclosure(&raw, SchemaDisclosure::ExpandedOnly, JSON)
            .map(drop);
        assert!(
            matches!(outcome, Err(SchemaError::UnsupportedDisclosure)),
            "{compact:?}: {outcome:?}"
        );
        let graduated = verified.validate_credential_with_disclosure(
            &raw,
            SchemaDisclosure::Graduated,
            JSON,
        )?;
        assert_eq!(graduated.serialize()?.as_bytes(), raw);
    }
    Ok(())
}

/// `A` aggregate attributes are rejected under `ExpandedOnly` and admitted
/// under `Graduated` disclosure when the schema allows `A`.
fn assert_aggregate_disclosure(schema: &dyn CredentialSchema) -> Fallible<()> {
    let agid_said = digest_said(0x55)?;
    let agid = Digest::from_matter(agid_said.as_matter().clone());
    let tail = format!(r#","A":"{}""#, agid.to_qb64());
    let raw = acdc_with(&schema.said().to_qb64(), &tail)?;
    let credential = Acdc::deserialize(&raw, JSON)?;
    assert_eq!(credential.aggregate_attributes(), Some(&agid));

    let expanded = schema
        .validate_credential_with_disclosure(&raw, SchemaDisclosure::ExpandedOnly, JSON)
        .map(drop);
    assert!(
        matches!(expanded, Err(SchemaError::UnsupportedDisclosure)),
        "ExpandedOnly: {expanded:?}"
    );

    let graduated =
        schema.validate_credential_with_disclosure(&raw, SchemaDisclosure::Graduated, JSON)?;
    assert_eq!(graduated.aggregate_attributes(), Some(&agid));
    assert_eq!(graduated.serialize()?.as_bytes(), raw);
    Ok(())
}

#[test]
fn pinned_schema_gates_aggregate_attributes_by_disclosure() -> Fallible<()> {
    let document = pinnable_schema()?;
    let pinned = SaidPinnedSchema::from_schema_bytes(document.as_bytes(), JSON)?;
    assert_aggregate_disclosure(&pinned)?;

    let issuer = aid(0x41)?;
    let agid = Digest::from_matter(digest_said(0x56)?.as_matter().clone());
    let built = AcdcBuilder::with_schema_said(issuer.clone(), pinned.said().clone())
        .aggregate_attributes(agid.clone())
        .build()?;
    let validated = pinned.validate_credential_with_disclosure(
        built.as_bytes(),
        SchemaDisclosure::Graduated,
        JSON,
    )?;
    assert_eq!(validated.aggregate_attributes(), Some(&agid));

    let rejected = AcdcBuilder::with_schema_said(issuer, pinned.said().clone())
        .subject_nonce(salty_blinder(0x57)?)
        .aggregate_attributes(agid)
        .build();
    assert!(matches!(
        rejected,
        Err(CodecError::Builder(
            BuilderError::AggregateForbidsSubjectNonce
        ))
    ));
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn verified_schema_gates_aggregate_attributes_by_disclosure() -> Fallible<()> {
    let (verified, _) = schema(r#"["v","d","i","s"]"#, r#"{"A":{"type":"string"}}"#)?;
    assert_aggregate_disclosure(&verified)
}

/// A sealed Draft 2020-12 schema whose `a` is described by `attributes`.
#[cfg(feature = "jsonschema")]
fn schema_2020_12(dialect: &str, attributes: &str) -> Fallible<String> {
    sealed(
        "$id",
        &format!(
            r#"{{"$id":"{PLACEHOLDER}","$schema":"{dialect}","type":"object","required":["v","d","i","s","a"],"properties":{{"v":{{"type":"string"}},"d":{{"type":"string"}},"i":{{"type":"string"}},"s":{{"type":"string"}},"a":{attributes}}},"additionalProperties":false}}"#
        ),
    )
}

#[cfg(feature = "jsonschema")]
const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
/// `dependentRequired` is unknown to Draft 7, whose validators ignore it.
#[cfg(feature = "jsonschema")]
const DEPENDENT_ATTRIBUTES: &str = r#"{"type":"object","required":["d"],"properties":{"d":{"type":"string"},"role":{"type":"string"},"LEI":{"type":"string"}},"additionalProperties":false,"dependentRequired":{"role":["LEI"]}}"#;

#[cfg(feature = "jsonschema")]
#[test]
fn draft_2020_12_schema_enforces_its_own_vocabulary() -> Fallible<()> {
    let document = schema_2020_12(DRAFT_2020_12, DEPENDENT_ATTRIBUTES)?;
    let said = slot(&document, "$id")?;
    let verified = VerifiedSchema::from_bytes(document.as_bytes(), JSON)?;
    assert_eq!(verified.said().to_qb64(), said);

    let attributes = |members: &str| -> Fallible<String> {
        let block = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}"{members}}}"#))?;
        Ok(format!(r#","a":{block}"#))
    };
    for members in ["", r#","LEI":"1""#, r#","role":"agent","LEI":"1""#] {
        let raw = acdc_with(&said, &attributes(members)?)?;
        let accepted = verified.validate_credential(&raw, JSON)?;
        assert_eq!(accepted.serialize()?.as_bytes(), raw);
    }
    for (case, tail) in [
        ("missing `a`", String::new()),
        (
            "undeclared section",
            format!("{},\"e\":{}", attributes("")?, dossier_edges()?),
        ),
        ("undeclared attribute", attributes(r#","extra":"1""#)?),
        ("wrong attribute type", attributes(r#","LEI":7"#)?),
        ("dependent attribute", attributes(r#","role":"agent""#)?),
    ] {
        let raw = acdc_with(&said, &tail)?;
        let outcome = verified.validate_credential(&raw, JSON).map(drop);
        assert!(
            matches!(outcome, Err(SchemaError::InvalidCredential(_))),
            "{case}: {outcome:?}"
        );
    }
    Ok(())
}

#[cfg(feature = "jsonschema")]
#[test]
fn draft_2020_12_support_opens_no_other_dialect_or_reference() -> Fallible<()> {
    let older = schema_2020_12(
        "https://json-schema.org/draft/2019-09/schema",
        DEPENDENT_ATTRIBUTES,
    )?;
    let dialect = VerifiedSchema::from_bytes(older.as_bytes(), JSON).map(drop);
    assert!(matches!(dialect, Err(SchemaError::Header)), "{dialect:?}");

    // Each keyword is a way to point elsewhere, whichever draft defined it.
    for reference in [
        r##"{"$ref":"#"}"##,
        r##"{"$dynamicRef":"#"}"##,
        r##"{"$recursiveRef":"#"}"##,
    ] {
        let document = schema_2020_12(DRAFT_2020_12, reference)?;
        let outcome = VerifiedSchema::from_bytes(document.as_bytes(), JSON).map(drop);
        assert!(
            matches!(outcome, Err(SchemaError::UnsupportedReference)),
            "{reference}: {outcome:?}"
        );
    }
    Ok(())
}

// ── 3b. Whitespace-tolerant JSON view ──────────────────────────────────────

const VIEW_LIMITS: JsonLimits = JsonLimits::new(512, 32);

const DID_DOCUMENT: &str = r##"{
  "@context": [ "https://www.w3.org/ns/did/v1" ],
  "id": "did:webs:example.com:issuer",
  "verificationMethod": [
    {
      "id": "#signing",
      "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519" }
    }
  ],
  "service" : [ ],
  "metadata": { },
  "versionId": 18446744073709551615,
  "offset": -9223372036854775808,
  "deactivated": false,
  "updated": null,
  "note": "tea\u00e9 \"quoted\"\n",
  "surrogates": "\ud83d\ude80"
}
"##;

fn view(raw: &str) -> Result<JsonObjectView, CodecError> {
    JsonObjectView::parse(raw.as_bytes(), VIEW_LIMITS)
}

#[test]
fn json_view_reads_a_pretty_printed_did_document() -> Fallible<()> {
    for raw in [
        DID_DOCUMENT.to_owned(),
        DID_DOCUMENT.replace('\n', "\r\n\t"),
        format!(" \n{DID_DOCUMENT}"),
    ] {
        let document = view(&raw)?;
        assert_eq!(document.len(), 11);
        assert!(!document.is_empty());
        assert_eq!(document.get_str("id"), Some("did:webs:example.com:issuer"));
        assert_eq!(document.get_str("note"), Some("tea\u{e9} \"quoted\"\n"));
        assert_eq!(document.get_str("surrogates"), Some("\u{1f680}"));
        assert_eq!(document.get_u64("versionId"), Some(u64::MAX));
        assert_eq!(document.get_bool("deactivated"), Some(false));
        assert_eq!(document.get_array("service").map(<[_]>::len), Some(0));
        assert_eq!(
            document
                .get_object("metadata")
                .map(JsonObjectView::is_empty),
            Some(true)
        );
        assert_eq!(
            document.get("offset").and_then(JsonValueView::as_i64),
            Some(i64::MIN)
        );
        assert_eq!(
            document.get("updated").map(JsonValueView::is_null),
            Some(true)
        );
        let [context] = document.get_array("@context").ok_or("@context")? else {
            return Err("one context expected".into());
        };
        assert_eq!(context.as_str(), Some("https://www.w3.org/ns/did/v1"));
        let [method] = document
            .get("verificationMethod")
            .and_then(JsonValueView::as_array)
            .ok_or("verificationMethod")?
        else {
            return Err("one method expected".into());
        };
        let key = method
            .as_object()
            .and_then(|entry| entry.get_object("publicKeyJwk"))
            .ok_or("publicKeyJwk")?;
        assert_eq!(key.get_str("crv"), Some("Ed25519"));

        let mut labels: Vec<_> = document.iter().map(|(label, _)| label).collect();
        labels.sort_unstable();
        assert_eq!(
            labels,
            [
                "@context",
                "deactivated",
                "id",
                "metadata",
                "note",
                "offset",
                "service",
                "surrogates",
                "updated",
                "verificationMethod",
                "versionId",
            ]
        );
        for (label, value) in document.iter() {
            assert_eq!(
                value.is_null(),
                label == "updated",
                "{label} is misreported"
            );
        }
    }
    assert_eq!(view("{ }")?.len(), 0);
    Ok(())
}

#[test]
fn json_view_getters_never_coerce_another_type() -> Fallible<()> {
    let document = view(
        r#"{ "text": "1", "negative": -1, "fraction": 1.5, "wide": 18446744073709551616, "flag": true, "nothing": null, "list": [ 1 ], "map": { "a": 1 } }"#,
    )?;
    for (label, value) in document.iter() {
        assert_eq!(value.as_str().is_some(), label == "text", "{label}");
        assert_eq!(value.as_bool().is_some(), label == "flag", "{label}");
        assert_eq!(value.as_array().is_some(), label == "list", "{label}");
        assert_eq!(value.as_object().is_some(), label == "map", "{label}");
        assert_eq!(value.is_null(), label == "nothing", "{label}");
        assert_eq!(value.as_u64(), None, "{label}");
        let signed = (label == "negative").then_some(-1);
        assert_eq!(value.as_i64(), signed, "{label}");

        assert_eq!(document.get_str(label), value.as_str());
        assert_eq!(document.get_u64(label), value.as_u64());
        assert_eq!(document.get_bool(label), value.as_bool());
        assert_eq!(
            document.get_array(label).is_some(),
            value.as_array().is_some()
        );
        assert_eq!(
            document.get_object(label).is_some(),
            value.as_object().is_some()
        );
    }
    assert!(document.get("absent").is_none());
    assert!(document.get("a").is_none(), "nested members stay nested");
    let top = view(r#"{"max":18446744073709551615}"#)?;
    assert_eq!(top.get("max").and_then(JsonValueView::as_i64), None);
    let spoof = view(r#"{"nested":{"$serde_json::private::Number":"42"}}"#)?;
    assert_eq!(spoof.get_u64("nested"), None);
    assert_eq!(
        spoof
            .get_object("nested")
            .and_then(|map| map.get_str("$serde_json::private::Number")),
        Some("42")
    );
    Ok(())
}

#[test]
fn json_view_rejects_other_roots_trailing_bytes_and_bad_grammar() {
    for hostile in [
        "",
        " \n",
        "[]",
        r#""text""#,
        "1",
        "true",
        "null",
        "{} x",
        "{}{}",
        "{},",
        "{}\0",
        "{",
        r#"{"a""#,
        r#"{"a":}"#,
        r#"{"a":1,}"#,
        r#"{"a":[1,]}"#,
        r#"{"a":1 "b":2}"#,
        "{ a : 1 }",
        r#"{"a":01}"#,
        r#"{"a":NaN}"#,
        r#"{"a":"\x"}"#,
        r#"{"a":"\ud800"}"#,
        r#"{"a":"\udc00"}"#,
        r#"{"a":"\ud800\u0041"}"#,
        "{\"a\":\"\n\"}",
        "{}/**/",
    ] {
        let outcome = view(hostile).map(drop);
        assert!(
            matches!(outcome, Err(CodecError::Deserialize(_))),
            "{hostile:?}: {outcome:?}"
        );
    }
    assert!(JsonObjectView::parse(b"{\"a\":\"\xff\"}", VIEW_LIMITS).is_err());
}

#[test]
fn json_view_rejects_duplicate_keys_in_any_object() -> Fallible<()> {
    for hostile in [
        r#"{"a":1,"a":1}"#,
        r#"{"a":1,"b":2,"a":3}"#,
        r#"{"outer":{"a":1,"a":2}}"#,
        r#"{"list":[{"a":1},{"a":1,"a":2}]}"#,
        // Both names decode to `a`.
        r#"{"a":1,"\u0061":2}"#,
    ] {
        let outcome = view(hostile).map(drop);
        assert!(
            matches!(outcome, Err(CodecError::Deserialize(_))),
            "{hostile}: {outcome:?}"
        );
    }
    let siblings = view(r#"{"a":{"a":1},"list":[{"a":1},{"a":2}]}"#)?;
    assert_eq!(siblings.len(), 2);
    Ok(())
}

fn nested_arrays(levels: usize) -> String {
    format!(r#"{{"a":{}{}}}"#, "[".repeat(levels), "]".repeat(levels))
}

#[test]
fn json_view_depth_limit_holds_without_recursion() -> Fallible<()> {
    // The root object is itself one open container.
    for shape in [nested_maps, nested_arrays] {
        assert_eq!(view(&shape(31))?.len(), 1);
        for levels in [32, 200, 50_000] {
            let outcome = view(&shape(levels)).map(drop);
            assert!(
                matches!(
                    outcome,
                    Err(CodecError::Deserialize(DeserializeError::JsonDepthLimit {
                        limit: 32,
                        ..
                    }))
                ),
                "{levels} levels: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn json_view_caps_depth_below_a_larger_caller_limit() -> Fallible<()> {
    // Dropping a view recurses, so its depth cannot be left to the caller.
    let oversized = JsonLimits::new(512, 50_000);
    for shape in [nested_maps, nested_arrays] {
        let deepest = shape(MostCompactForm::MAX_DEPTH - 1);
        assert_eq!(
            JsonObjectView::parse(deepest.as_bytes(), oversized)?.len(),
            1
        );
        // The shallow case fails first, before 50,000 levels can abort the run.
        for levels in [MostCompactForm::MAX_DEPTH, 50_000] {
            let outcome = JsonObjectView::parse(shape(levels).as_bytes(), oversized).map(drop);
            assert!(
                matches!(
                    outcome,
                    Err(CodecError::Deserialize(
                        DeserializeError::JsonDepthLimit { .. }
                    ))
                ),
                "{levels} levels: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn json_view_field_limit_counts_the_whole_document() -> Fallible<()> {
    let flat = |fields: usize| {
        let members: Vec<_> = (0..fields)
            .map(|index| format!(r#""f{index}": 1"#))
            .collect();
        format!("{{ {} }}", members.join(" , "))
    };
    assert_eq!(view(&flat(511))?.len(), 511);
    assert_eq!(view(&flat(512))?.len(), 512);
    let over = view(&flat(513)).map(drop);
    assert!(
        matches!(
            over,
            Err(CodecError::Deserialize(DeserializeError::JsonFieldLimit {
                limit: 512,
                ..
            }))
        ),
        "{over:?}"
    );

    let nested = br#"{ "a": { "b": 1 }, "c": [ { "d": 1 } ] }"#;
    assert_eq!(
        JsonObjectView::parse(nested, JsonLimits::new(4, 3))?.len(),
        2
    );
    let short = JsonObjectView::parse(nested, JsonLimits::new(3, 3)).map(drop);
    assert!(
        matches!(
            short,
            Err(CodecError::Deserialize(DeserializeError::JsonFieldLimit {
                limit: 3,
                ..
            }))
        ),
        "{short:?}"
    );
    Ok(())
}

proptest! {
    #[test]
    fn json_view_agrees_with_any_pretty_printed_document(
        text in any::<String>(),
        unsigned in prop_oneof![Just(0), Just(1), Just(u64::MAX - 1), Just(u64::MAX), any::<u64>()],
        signed in prop_oneof![Just(i64::MIN), Just(-1), Just(0), Just(i64::MAX), any::<i64>()],
        flag in any::<bool>(),
    ) {
        let source = json!({ "text": text, "map": { "unsigned": unsigned }, "list": [signed, flag] });
        let raw = serde_json::to_vec_pretty(&source)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let document = JsonObjectView::parse(&raw, VIEW_LIMITS)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        prop_assert_eq!(document.get_str("text"), Some(text.as_str()));
        prop_assert_eq!(
            document.get_object("map").and_then(|map| map.get_u64("unsigned")),
            Some(unsigned)
        );
        let list = document.get_array("list").unwrap_or_default();
        prop_assert_eq!(list.len(), 2);
        prop_assert_eq!(list[0].as_i64(), Some(signed));
        prop_assert_eq!(list[1].as_bool(), Some(flag));
    }
}

// ── 4. Pathed EXN and V1 TEL framing ───────────────────────────────────────

fn plain_acdc() -> Fallible<Vec<u8>> {
    let block = sealed(
        "d",
        &format!(
            r#"{{"d":"{PLACEHOLDER}","i":"{}","LEI":"1"}}"#,
            qb64(&aid(0x12)?)
        ),
    )?;
    acdc(&format!(r#","a":{block}"#))
}

fn sad(raw: &[u8]) -> Fallible<SadBlock<'static>> {
    Ok(SadBlock::verbatim(Cow::Owned(String::from_utf8(
        raw.to_vec(),
    )?)))
}

fn offer() -> Fallible<Exn<'static>> {
    Ok(Exn::ipex_offer(
        &aid(0x11)?,
        DT,
        "offer",
        &sad(&plain_acdc()?)?,
        None,
        JSON,
    )?)
}

#[test]
fn pather_from_parts_encodes_the_embedded_credential_path() -> Fallible<()> {
    assert_eq!(
        Pather::from_parts(&["e", "acdc"])?.to_qb64(),
        "4AACA-e-acdc"
    );
    Ok(())
}

#[test]
fn pathed_v1_frame_wraps_the_exact_keripy_attachments() -> Fallible<()> {
    let row = KERIPY_IPEX
        .lines()
        .map(serde_json::from_str::<Value>)
        .find(|row| row.as_ref().is_ok_and(|value| value["case"] == "offer"))
        .ok_or("missing keripy offer row")??;
    let wire = row["wire"].as_str().ok_or("wire")?;
    let (message, rest) = ExnMessage::parse(wire.as_bytes(), message_limits())?;
    assert!(rest.is_empty());
    let [attachment] = message.pathed() else {
        return Err("keripy offer carries one pathed attachment".into());
    };
    let signatures = ControllerIdxSigs::from_indexed_signatures(message.sigs())?;
    let path = Pather::from_parts(&["e", "acdc"])?;
    let framed = message
        .exn()
        .serialize()?
        .frame_v1_with_pathed(&signatures, &[(&path, attachment.material())])?;
    // keripy streams the bare `-A` and `-L` groups; this frame wraps the same
    // 50 quadlets in one `-V` attachment group.
    let body = from_utf8(message.body())?;
    let groups = wire.strip_prefix(body).ok_or("wire starts with body")?;
    assert_eq!(groups.len(), 50 * 4);
    assert_eq!(String::from_utf8(framed)?, format!("{body}-VAy{groups}"));
    Ok(())
}

#[test]
fn pathed_v1_frame_keeps_each_path_with_its_own_signature() -> Fallible<()> {
    let (outer, inner, other) = (Signer::new(1), Signer::new(2), Signer::new(3));
    let exn = offer()?.serialize()?;
    let credential = plain_acdc()?;
    let on_acdc = v1_bytes(&inner.group(&credential)?)?;
    let on_iss = v1_bytes(&other.group(b"iss")?)?;
    let acdc_path = Pather::from_parts(&["e", "acdc"])?;
    let iss_path = Pather::from_parts(&["e", "iss"])?;
    let wire = exn.frame_v1_with_pathed(
        &outer.group(exn.as_bytes())?,
        &[
            (&acdc_path, on_acdc.as_slice()),
            (&iss_path, on_iss.as_slice()),
        ],
    )?;
    let attachments = wire
        .strip_prefix(exn.as_bytes())
        .ok_or("frame must start with the EXN body")?;
    assert!(attachments.starts_with(b"-V"));
    assert_eq!(attachments.get(4..8), Some(b"-AAB".as_slice()));

    let trailer = [wire.as_slice(), b"next"].concat();
    let (message, rest) = ExnMessage::parse(&trailer, message_limits())?;
    assert_eq!(rest, b"next");
    assert_eq!(message.body(), exn.as_bytes());
    assert_eq!(message.sigs().len(), 1);
    assert!(outer.verifies(exn.as_bytes(), &message.sigs()[0])?);
    assert_eq!(message.pathed().len(), 2);
    assert_eq!(message.pathed()[0].path_qb64(), "4AACA-e-acdc");
    assert_eq!(message.pathed()[1].path_qb64(), "5AACAA-e-iss");
    let acdc_signatures = message.pathed()[0].controller_signatures()?;
    let iss_signatures = message.pathed()[1].controller_signatures()?;
    assert_eq!((acdc_signatures.len(), iss_signatures.len()), (1, 1));
    assert!(inner.verifies(&credential, &acdc_signatures[0])?);
    assert!(other.verifies(b"iss", &iss_signatures[0])?);
    assert!(!inner.verifies(b"iss", &iss_signatures[0])?);
    Ok(())
}

#[test]
fn exn_frame_without_any_authenticator_is_refused() -> Fallible<()> {
    let exn = offer()?.serialize()?;
    let nobody = ControllerIdxSigs::from_indexed_signatures(&[])?;
    assert!(matches!(
        exn.frame_v1_with_pathed(&nobody, &[]),
        Err(FrameError::MissingAuthenticator)
    ));
    assert!(matches!(
        exn.frame_v2(&nobody, &[]),
        Err(FrameError::MissingAuthenticator)
    ));
    Ok(())
}

#[test]
fn pathed_v2_frame_round_trips_through_both_parsers() -> Fallible<()> {
    let (outer, inner) = (Signer::new(1), Signer::new(2));
    let credential = plain_acdc()?;
    let exn = offer()?.serialize()?;
    let nested = v2_bytes(&inner.group(&credential)?)?;
    let path = Pather::from_parts(&["e", "acdc"])?;
    let wire = exn.frame_v2(&outer.group(exn.as_bytes())?, &[(&path, nested.as_slice())])?;
    assert!(wire.starts_with(exn.as_bytes()));

    let (direct, direct_rest) =
        ExnMessage::parse_with_genus(&wire, frame_limits(), CesrVersion::V2)?;
    let (Message::Exn(dispatched), dispatched_rest) =
        Message::parse_with_genus(&wire, frame_limits(), CesrVersion::V2)?
    else {
        return Err("exn must dispatch to Message::Exn".into());
    };
    assert!(direct_rest.is_empty());
    assert!(dispatched_rest.is_empty());
    for message in [&direct, dispatched.as_ref()] {
        assert_eq!(message.body(), exn.as_bytes());
        assert_eq!(message.sigs().len(), 1);
        assert!(outer.verifies(exn.as_bytes(), &message.sigs()[0])?);
        let [attachment] = message.pathed() else {
            return Err("one pathed attachment expected".into());
        };
        assert_eq!(attachment.path_qb64(), "4AACA-e-acdc");
        assert_eq!(attachment.genus(), CesrVersion::V2);
        let signatures = attachment.controller_signatures()?;
        assert_eq!(signatures.len(), 1);
        assert!(inner.verifies(&credential, &signatures[0])?);
    }
    Ok(())
}

fn tel_events() -> Fallible<[(MessageType, SerializedEvent); 3]> {
    let registry = digest_said(0x22)?;
    let credential = digest_said(0x23)?;
    let vcp = RegistryInceptionBuilder::new(aid(0x11)?, salty_blinder(0x05)?)
        .config(vec![ConfigTrait::NoBackers])
        .build()?;
    let iss = IssueBuilder::new(credential.clone(), registry.clone(), DT).build()?;
    let rev =
        RevokeBuilder::new(credential, registry, iss.said().clone().into_static(), DT).build()?;
    Ok([
        (MessageType::Vcp, vcp),
        (MessageType::Iss, iss),
        (MessageType::Rev, rev),
    ])
}

#[test]
fn tel_v1_frame_is_one_seal_source_couple_with_a_fixed_width_seqner() -> Fallible<()> {
    let anchor = digest_said(0x77)?;
    let source = TelSource::new(Number::new(7), anchor.clone());
    for (kind, event) in tel_events()? {
        let wire = event.frame_tel_v1(None, Some(&source), None)?;
        let expected = [
            event.as_bytes(),
            // `-V` counting 18 quadlets, split so the spell checker sees no word.
            b"-VA",
            b"S-GAB0AAAAAAAAAAAAAAAAAAAAAAH",
            anchor.to_qb64().as_bytes(),
        ]
        .concat();
        assert_eq!(
            String::from_utf8(wire.clone())?,
            String::from_utf8(expected)?
        );

        let (direct, direct_rest) = TelMessage::parse(&wire, message_limits())?;
        let (Message::Tel(dispatched), dispatched_rest) = Message::parse(&wire, message_limits())?
        else {
            return Err("TEL event must dispatch to Message::Tel".into());
        };
        assert!(direct_rest.is_empty());
        assert!(dispatched_rest.is_empty());
        for message in [&direct, dispatched.as_ref()] {
            assert_eq!(message.event().message_type(), kind);
            assert_eq!(message.body(), event.as_bytes());
            assert!(message.sigs().is_empty());
            let parsed = message.source().ok_or("source seal")?;
            assert_eq!(parsed.sn().value(), 7);
            assert_eq!(parsed.said(), &anchor);
        }
    }
    Ok(())
}

#[test]
fn tel_v1_frame_keeps_the_whole_sequence_number_range() -> Fallible<()> {
    let [(_, vcp), ..] = tel_events()?;
    let sequence_numbers = [
        0,
        1,
        u128::from(u32::MAX),
        u128::from(u64::MAX),
        u128::MAX - 1,
        u128::MAX,
    ];
    for sn in sequence_numbers {
        let source = TelSource::new(Number::new(sn), digest_said(0x77)?);
        let wire = vcp.frame_tel_v1(None, Some(&source), None)?;
        let (message, _) = TelMessage::parse(&wire, message_limits())?;
        assert_eq!(message.source().ok_or("source seal")?.sn().value(), sn);
    }
    Ok(())
}

#[test]
fn tel_v1_frame_carries_signatures_and_refuses_an_empty_attachment() -> Fallible<()> {
    let signer = Signer::new(9);
    let [(_, vcp), ..] = tel_events()?;
    let source = TelSource::new(Number::new(7), digest_said(0x77)?);
    let signatures = signer.group(vcp.as_bytes())?;
    let wire = vcp.frame_tel_v1(Some(&signatures), Some(&source), None)?;
    let (message, rest) = TelMessage::parse(&wire, message_limits())?;
    assert!(rest.is_empty());
    assert_eq!(message.sigs().len(), 1);
    assert!(signer.verifies(vcp.as_bytes(), &message.sigs()[0])?);
    assert_eq!(message.source(), Some(&source));

    let nobody = ControllerIdxSigs::from_indexed_signatures(&[])?;
    for empty in [None, Some(&nobody)] {
        assert!(matches!(
            vcp.frame_tel_v1(empty, None, None),
            Err(FrameError::MissingAuthenticator)
        ));
    }
    Ok(())
}

#[test]
fn tel_v1_frame_refuses_key_events() -> Fallible<()> {
    let signer = Signer::new(9);
    let key = VerifyingKey::from_matter(signer.0.verfer(VerKeyCode::Ed25519)?.into_static());
    let icp = InceptionBuilder::new()
        .keys(vec![key])
        .threshold(SigningThreshold::Simple(1))
        .build()?;
    let ixn = InteractionBuilder::new()
        .prefix(aid(0x11)?)
        .prior_event_said(digest_said(0x71)?)
        .sn(1)
        .anchors(vec![])
        .build()?;
    let source = TelSource::new(Number::new(7), digest_said(0x77)?);
    for event in [&icp, &ixn] {
        let signatures = signer.group(event.as_bytes())?;
        for attached in [None, Some(&signatures)] {
            let outcome = event.frame_tel_v1(attached, Some(&source), None);
            assert!(
                matches!(outcome, Err(FrameError::NotTelEvent { .. })),
                "{outcome:?}"
            );
        }
    }
    Ok(())
}

// ── 5. Blindable TEL ───────────────────────────────────────────────────────

struct KeripyBlindable(Value);

impl KeripyBlindable {
    fn load() -> Fallible<Self> {
        Ok(Self(serde_json::from_str(KERIPY_BLINDABLE)?))
    }

    fn text(&self, pointer: &str) -> Fallible<&str> {
        self.0
            .pointer(pointer)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("fixture misses {pointer}").into())
    }

    fn said(&self, pointer: &str) -> Fallible<Said<'static>> {
        said_of(self.text(pointer)?)
    }

    /// The SAID a fixture event names itself by.
    fn event_said(&self, ilk: &str) -> Fallible<Said<'static>> {
        said_of(&slot(self.text(&format!("/events/{ilk}"))?, "d")?)
    }
}

#[test]
fn blindable_builders_reproduce_keripy_bytes() -> Fallible<()> {
    let keripy = KeripyBlindable::load()?;
    let registry = keripy.event_said("rip")?;
    let rip = BlindableRegistryInceptionBuilder::new(
        Identifier::SelfAddressing(keripy.said("/issuer")?),
        blinder_from_qb64(keripy.text("/registry_nonce")?)?,
        "2026-10-01T00:00:00.000000+00:00",
    )
    .build()?;
    assert_eq!(rip.as_bytes(), keripy.text("/events/rip")?.as_bytes());
    assert_eq!(rip.said(), &registry);

    let bup = BlindedStateUpdateBuilder::new(
        registry.clone(),
        1,
        registry.clone(),
        "2026-10-01T00:00:01.000000+00:00",
        keripy.said("/blinders/3/blid")?,
    )
    .build()?;
    assert_eq!(bup.as_bytes(), keripy.text("/events/bup")?.as_bytes());

    let upd = BoundStateUpdateBuilder::new(
        registry,
        2,
        keripy.event_said("bup")?,
        "2026-10-01T00:00:02.000000+00:00",
    )
    .acdc(keripy.said("/acdc")?)
    .state(TransactionState::new("revoked".into())?)
    .build()?;
    assert_eq!(upd.as_bytes(), keripy.text("/events/upd")?.as_bytes());
    Ok(())
}

#[test]
fn blindable_updates_cannot_claim_the_inception_sequence_number() -> Fallible<()> {
    let said = digest_said(0x22)?;
    let blinded = BlindedStateUpdateBuilder::new(said.clone(), 0, said.clone(), DT, said.clone());
    assert!(blinded.build().is_err());
    let bound = BoundStateUpdateBuilder::new(said.clone(), 0, said.clone(), DT)
        .acdc(said)
        .state(TransactionState::new("issued".into())?);
    assert!(bound.build().is_err());
    Ok(())
}

#[test]
fn built_blindable_events_name_their_registry_and_sequence_number() -> Fallible<()> {
    let rip =
        BlindableRegistryInceptionBuilder::new(aid(0x11)?, salty_blinder(0x05)?, DT).build()?;
    let registry = rip.said().clone();
    let bup = BlindedStateUpdateBuilder::new(
        registry.clone(),
        1,
        registry.clone(),
        DT,
        digest_said(0x51)?,
    )
    .build()?;
    let upd = BoundStateUpdateBuilder::new(registry.clone(), 2, bup.said().clone(), DT)
        .acdc(digest_said(0x23)?)
        .state(TransactionState::new("issued".into())?)
        .build()?;
    for (event, sn) in [(&rip, 0), (&bup, 1), (&upd, 2)] {
        assert_eq!(event.registry(), &registry, "sn {sn}");
        assert_eq!(event.sn(), Number::new(sn));
        let parsed = BlindableTelEvent::deserialize(event.as_bytes(), JSON)?;
        assert_eq!(event.registry(), parsed.registry(), "sn {sn}");
        assert_eq!(event.sn(), parsed.sn());
    }
    assert_ne!(bup.said(), &registry);
    assert_ne!(upd.said(), &registry);

    let last = BlindedStateUpdateBuilder::new(
        registry.clone(),
        u128::MAX,
        registry,
        DT,
        digest_said(0x51)?,
    )
    .build()?;
    assert_eq!(last.sn(), Number::new(u128::MAX));
    Ok(())
}

struct BlindableAttachments {
    blinded: BlindedStateQuadruple<'static>,
    bound: BoundStateSextuple<'static>,
    media: TypedMediaQuadruple<'static>,
}

fn blindable_attachments() -> Fallible<BlindableAttachments> {
    let blid = digest_said(0x51)?.as_matter().clone();
    let uuid = salty_blinder(0x52)?;
    let acdc = blinder_from_qb64(&digest_said(0x53)?.to_qb64())?;
    let state = Labeler::from_text("issued")?;
    let media: Texter<'static> = MatterBuilder::new()
        .with_code(TexterCode::Bytes_L0)
        .with_raw(b"abc123".to_vec())?
        .build()?
        .into_static();
    Ok(BlindableAttachments {
        blinded: BlindedStateQuadruple {
            blid: blid.clone(),
            uuid: uuid.clone(),
            acdc: acdc.clone(),
            state: state.clone(),
        },
        bound: BoundStateSextuple {
            blid: blid.clone(),
            uuid: uuid.clone(),
            acdc,
            state,
            bound_sn: Number::new(4),
            bound_said: blinder_from_qb64(&digest_said(0x54)?.to_qb64())?,
        },
        media: TypedMediaQuadruple {
            blid,
            uuid,
            mt: Labeler::from_text("application/cesr")?,
            mv: media,
        },
    })
}

#[test]
fn blindable_message_keeps_every_attachment() -> Fallible<()> {
    let signer = Signer::new(4);
    let registry = digest_said(0x22)?;
    let event = BlindedStateUpdateBuilder::new(
        registry.clone(),
        1,
        registry.clone(),
        DT,
        digest_said(0x51)?,
    )
    .build()?;
    let source = TelSource::new(Number::new(3), digest_said(0x77)?);
    let attached = blindable_attachments()?;
    let wire = event.frame_v2(
        Some(&source),
        Some(&signer.group(event.as_bytes())?),
        Some(&BlindedStateQuadruples::from_quadruples(from_ref(
            &attached.blinded,
        ))?),
        Some(&BoundStateSextuples::from_sextuples(from_ref(
            &attached.bound,
        ))?),
        Some(&TypedMediaQuadruples::from_quadruples(from_ref(
            &attached.media,
        ))?),
    )?;
    let (direct, direct_rest) =
        BlindableTelMessage::parse_with_genus(&wire, frame_limits(), CesrVersion::V2)?;
    let (Message::BlindableTel(dispatched), dispatched_rest) =
        Message::parse_with_genus(&wire, frame_limits(), CesrVersion::V2)?
    else {
        return Err("bup must dispatch to Message::BlindableTel".into());
    };
    assert!(direct_rest.is_empty());
    assert!(dispatched_rest.is_empty());
    for message in [&direct, dispatched.as_ref()] {
        assert_eq!(message.body(), event.as_bytes());
        assert_eq!(message.event().said(), event.said());
        assert_eq!(message.event().registry(), &registry);
        assert_eq!(message.source(), Some(&source));
        assert_eq!(message.sigs().len(), 1);
        assert!(signer.verifies(event.as_bytes(), &message.sigs()[0])?);
        let [blinded] = message.blinded_quadruples() else {
            return Err("one blinded quadruple expected".into());
        };
        assert_eq!(blinded, &attached.blinded);
        let [bound] = message.bound_sextuples() else {
            return Err("one bound sextuple expected".into());
        };
        assert_eq!(bound, &attached.bound);
        let [media] = message.typed_media() else {
            return Err("one typed media quadruple expected".into());
        };
        assert_eq!(media, &attached.media);
    }
    Ok(())
}

#[test]
fn every_blindable_ilk_dispatches_with_only_a_source_seal() -> Fallible<()> {
    let said = digest_said(0x22)?;
    let events = [
        (
            BlindableIlk::Rip,
            BlindableRegistryInceptionBuilder::new(aid(0x11)?, salty_blinder(0x05)?, DT).build()?,
        ),
        (
            BlindableIlk::Bup,
            BlindedStateUpdateBuilder::new(said.clone(), 1, said.clone(), DT, said.clone())
                .build()?,
        ),
        (
            BlindableIlk::Upd,
            BoundStateUpdateBuilder::new(said.clone(), 2, said.clone(), DT)
                .acdc(said)
                .state(TransactionState::new("issued".into())?)
                .build()?,
        ),
    ];
    let source = TelSource::new(Number::new(3), digest_said(0x77)?);
    for (ilk, event) in events {
        let wire = event.frame_v2(Some(&source), None, None, None, None)?;
        let (Message::BlindableTel(message), rest) =
            Message::parse_with_genus(&wire, frame_limits(), CesrVersion::V2)?
        else {
            return Err(format!("{} must dispatch as blindable", ilk.code()).into());
        };
        assert!(rest.is_empty());
        assert_eq!(message.event().ilk(), ilk);
        assert_eq!(message.source(), Some(&source));
        assert!(message.sigs().is_empty());
        assert!(message.blinded_quadruples().is_empty());
        assert!(message.bound_sextuples().is_empty());
        assert!(message.typed_media().is_empty());
        assert!(matches!(
            event.frame_v2(None, None, None, None, None),
            Err(FrameError::MissingAuthenticator)
        ));
    }
    Ok(())
}

// ── 6. Threshold codec ─────────────────────────────────────────────────────

/// Accepts an encoder returning the bytes directly or through a `Result`.
trait Encoded {
    fn encoded(self) -> Fallible<Vec<u8>>;
}

impl Encoded for Vec<u8> {
    fn encoded(self) -> Fallible<Vec<u8>> {
        Ok(self)
    }
}

impl<E: Error + 'static> Encoded for Result<Vec<u8>, E> {
    fn encoded(self) -> Fallible<Vec<u8>> {
        Ok(self?)
    }
}

fn signing(threshold: &SigningThreshold, form: ThresholdForm) -> Fallible<Vec<u8>> {
    ThresholdCodec::encode_signing(threshold, form).encoded()
}

fn toad(count: u32, form: ThresholdForm) -> Fallible<Vec<u8>> {
    ThresholdCodec::encode_toad(Toad::from_wire(count), form).encoded()
}

#[test]
fn signing_thresholds_have_exact_wire_forms() -> Fallible<()> {
    let half = Weight::new(1, 2)?;
    let single = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![vec![
        half,
        half,
        Weight::ONE,
    ]])?);
    let multi = SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![
        vec![half, half],
        vec![Weight::ONE],
    ])?);
    for (threshold, form, wire) in [
        (
            SigningThreshold::Simple(2),
            ThresholdForm::HexString,
            r#""2""#,
        ),
        (SigningThreshold::Simple(2), ThresholdForm::Integer, "2"),
        (
            SigningThreshold::Simple(26),
            ThresholdForm::HexString,
            r#""1a""#,
        ),
        (SigningThreshold::Simple(26), ThresholdForm::Integer, "26"),
        (single, ThresholdForm::HexString, r#"["1/2","1/2","1"]"#),
        (multi, ThresholdForm::HexString, r#"[["1/2","1/2"],["1"]]"#),
    ] {
        assert_eq!(String::from_utf8(signing(&threshold, form)?)?, wire);
        assert_eq!(
            ThresholdCodec::decode_signing(wire.as_bytes())?,
            threshold,
            "{wire}"
        );
    }
    Ok(())
}

#[test]
fn malformed_signing_thresholds_are_rejected() {
    for hostile in [
        "",
        "-1",
        "1.5",
        "null",
        "{}",
        r#""zz""#,
        r#""2"#,
        r#"["1/0"]"#,
        r#"["3/2"]"#,
        r#"["1/2",1]"#,
        r#"[["1/2"],"1"]"#,
        r#""2"x"#,
        "2,3",
    ] {
        assert!(
            ThresholdCodec::decode_signing(hostile.as_bytes()).is_err(),
            "{hostile:?}"
        );
    }
}

#[test]
fn malformed_or_oversized_witness_thresholds_are_rejected() -> Fallible<()> {
    assert_eq!(
        ThresholdCodec::decode_toad(b"4294967295")?,
        Toad::from_wire(u32::MAX)
    );
    assert_eq!(
        ThresholdCodec::decode_toad(br#""ffffffff""#)?,
        Toad::from_wire(u32::MAX)
    );
    for hostile in [
        "4294967296",
        r#""100000000""#,
        "340282366920938463463374607431768211456",
        "-1",
        r#""-1""#,
        "",
        "1.5",
        "null",
        "[1]",
        r#""zz""#,
        r#""1"#,
        "1 2",
    ] {
        assert!(
            ThresholdCodec::decode_toad(hostile.as_bytes()).is_err(),
            "{hostile:?}"
        );
    }
    Ok(())
}

fn boundary_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(u32::MAX - 1),
        Just(u32::MAX),
        any::<u32>()
    ]
}

proptest! {
    #[test]
    fn witness_thresholds_round_trip_in_both_forms(count in boundary_u32()) {
        for (form, wire) in [
            (ThresholdForm::HexString, format!("\"{count:x}\"")),
            (ThresholdForm::Integer, count.to_string()),
        ] {
            let encoded = toad(count, form)
                .map_err(|error| TestCaseError::fail(error.to_string()))?;
            prop_assert_eq!(&encoded, wire.as_bytes());
            let decoded = ThresholdCodec::decode_toad(&encoded)
                .map_err(|error| TestCaseError::fail(error.to_string()))?;
            prop_assert_eq!(decoded.value(), count);
        }
    }

    #[test]
    fn simple_signing_thresholds_round_trip_in_both_forms(count in boundary_u32()) {
        let threshold = SigningThreshold::Simple(u64::from(count));
        for (form, wire) in [
            (ThresholdForm::HexString, format!("\"{count:x}\"")),
            (ThresholdForm::Integer, count.to_string()),
        ] {
            let encoded = signing(&threshold, form)
                .map_err(|error| TestCaseError::fail(error.to_string()))?;
            prop_assert_eq!(&encoded, wire.as_bytes());
            let decoded = ThresholdCodec::decode_signing(&encoded)
                .map_err(|error| TestCaseError::fail(error.to_string()))?;
            prop_assert_eq!(&decoded, &threshold);
        }
    }
}

// ── 7. KERI 2.00 and blindable IPEX ────────────────────────────────────────

fn keri20(route: &str, attributes: &str, prior: Option<Said<'static>>) -> Fallible<Vec<u8>> {
    let draft = ExnDraft {
        sender: aid(0x11)?,
        receiver: Some(aid(0x12)?),
        prior,
        datetime: DT,
        route,
        modifiers: "{}",
        attributes,
        revision: ExnRevision::Keri20 {
            exchange: Some(digest_said(0x61)?),
        },
    };
    Ok(Exn::from_draft(&draft, JSON)?
        .serialize()?
        .as_bytes()
        .to_vec())
}

#[test]
fn keri20_apply_lifts_its_recipient_and_schema() -> Fallible<()> {
    let attributes = format!(
        r#"{{"m":"please","s":"{}","a":{{"LEI":"1"}},"i":"{}"}}"#,
        digest_said(0x33)?.to_qb64(),
        qb64(&aid(0x12)?),
    );
    let raw = keri20("/ipex/apply", &attributes, None)?;
    let exn = Exn::deserialize(&raw, JSON)?;
    assert!(matches!(
        exn.revision(),
        ExnRevision::Keri20 { exchange: Some(found) } if *found == digest_said(0x61)?
    ));
    let IpexMessage::Apply(apply) = IpexMessage::parse_any_revision(&exn, JSON)? else {
        return Err("apply route must lift to IpexMessage::Apply".into());
    };
    assert_eq!(apply.message(), "please");
    assert_eq!(apply.schema(), &digest_said(0x33)?);
    assert_eq!(apply.recipient(), &aid(0x12)?);
    assert_eq!(apply.attrs().payload(), r#"{"LEI":"1"}"#);
    assert!(apply.prior().is_none());
    Ok(())
}

#[test]
fn keri20_responses_lift_with_their_prior() -> Fallible<()> {
    let prior = digest_said(0x62)?;
    for route in ["/ipex/agree", "/ipex/admit", "/ipex/spurn"] {
        let raw = keri20(route, r#"{"m":"reply"}"#, Some(prior.clone()))?;
        let exn = Exn::deserialize(&raw, JSON)?;
        let lifted = IpexMessage::parse_any_revision(&exn, JSON)?;
        assert_eq!(lifted.route().route(), route);
        let (message, found) = match &lifted {
            IpexMessage::Agree(agree) => (agree.message(), agree.prior()),
            IpexMessage::Admit(admit) => (admit.message(), admit.prior()),
            IpexMessage::Spurn(spurn) => (spurn.message(), spurn.prior()),
            _ => return Err(format!("{route} lifted to another route").into()),
        };
        assert_eq!(message, "reply");
        assert_eq!(found, Some(&prior));
    }
    Ok(())
}

#[test]
fn keri20_grant_and_offer_without_an_embedded_credential_are_rejected() -> Fallible<()> {
    let grant = format!(r#"{{"m":"grant","i":"{}"}}"#, qb64(&aid(0x12)?));
    for (route, attributes) in [
        ("/ipex/grant", grant.as_str()),
        ("/ipex/offer", r#"{"m":"offer"}"#),
    ] {
        let raw = keri20(route, attributes, None)?;
        let exn = Exn::deserialize(&raw, JSON)?;
        assert!(
            IpexMessage::parse_any_revision(&exn, JSON).is_err(),
            "{route}"
        );
    }
    Ok(())
}

fn anchor_block() -> Fallible<SadBlock<'static>> {
    let ixn = InteractionBuilder::new()
        .prefix(aid(0x11)?)
        .prior_event_said(digest_said(0x71)?)
        .sn(1)
        .anchors(vec![])
        .build()?;
    sad(ixn.as_bytes())
}

/// Build, serialize and re-read a blindable grant, returning the exact wire.
fn blindable_grant(update: Option<&[u8]>) -> Fallible<Vec<u8>> {
    let issue = update.map(sad).transpose()?;
    let exn = Exn::ipex_grant_blindable(
        &aid(0x11)?,
        DT,
        "grant",
        &aid(0x12)?,
        &sad(&plain_acdc()?)?,
        issue.as_ref(),
        Some(&anchor_block()?),
        Some(&digest_said(0x62)?),
        JSON,
    )?;
    let raw = exn.serialize()?.as_bytes().to_vec();
    IpexMessage::parse(&Exn::deserialize(&raw, JSON)?, JSON)?;
    Ok(raw)
}

#[test]
fn blindable_grant_lifts_the_embedded_update() -> Fallible<()> {
    let registry = digest_said(0x22)?;
    let bup = BlindedStateUpdateBuilder::new(
        registry.clone(),
        1,
        registry.clone(),
        DT,
        digest_said(0x51)?,
    )
    .build()?;
    let upd = BoundStateUpdateBuilder::new(registry.clone(), 2, bup.said().clone(), DT)
        .acdc(digest_said(0x23)?)
        .state(TransactionState::new("issued".into())?)
        .build()?;
    for (ilk, update) in [(BlindableIlk::Bup, &bup), (BlindableIlk::Upd, &upd)] {
        let raw = blindable_grant(Some(update.as_bytes()))?;
        let exn = Exn::deserialize(&raw, JSON)?;
        let IpexMessage::Grant(grant) = IpexMessage::parse(&exn, JSON)? else {
            return Err("grant route must lift to IpexMessage::Grant".into());
        };
        assert!(grant.blindable_iss().is_some());
        let event = grant.blindable_iss().ok_or("blindable update")?;
        assert_eq!(event.ilk(), ilk);
        assert_eq!(event.said(), update.said());
        assert_eq!(event.registry(), &registry);
        assert!(grant.iss().is_none());
        assert_eq!(grant.recipient(), &aid(0x12)?);
        assert_eq!(
            grant.anc().map(SadBlock::payload),
            Some(anchor_block()?.payload())
        );
    }
    Ok(())
}

#[test]
fn blindable_grant_rejects_a_tampered_update() -> Fallible<()> {
    let registry = digest_said(0x22)?;
    let honest = BoundStateUpdateBuilder::new(registry.clone(), 2, registry, DT)
        .acdc(digest_said(0x23)?)
        .state(TransactionState::new("revoked".into())?)
        .build()?;
    blindable_grant(Some(honest.as_bytes()))?;
    let forged = String::from_utf8(honest.as_bytes().to_vec())?.replace("revoked", "issued!");
    assert_ne!(forged.as_bytes(), honest.as_bytes());
    assert!(BlindableTelEvent::deserialize(forged.as_bytes(), JSON).is_err());
    assert!(blindable_grant(Some(forged.as_bytes())).is_err());

    let raw = blindable_grant(None)?;
    let exn = Exn::deserialize(&raw, JSON)?;
    let IpexMessage::Grant(grant) = IpexMessage::parse(&exn, JSON)? else {
        return Err("grant route must lift to IpexMessage::Grant".into());
    };
    assert!(grant.blindable_iss().is_none());
    Ok(())
}
