//! KERI event deserialization from canonical JSON with SAID verification.
//!
//! The public surface is the [`Deserialize`] impls. The module-private
//! parsing cores **borrow the input buffer** (`KeriEvent<'_>` et al.); the
//! impls detach via `into_static()` (near-free — decoded payloads are
//! already owned). qb64 decode still allocates per primitive, so the borrow
//! covers `Matter` soft fields and opaque-seal payloads — this is API shape
//! for a future qb2 reader, not a JSON-path performance feature (rung-6
//! spec §1).
//!
//! The read path is a strict single-pass canonical parser
//! ([`codec::event`](crate::codec::event)): compact JSON, spec field order, no escapes — any
//! deviation is a typed [`DeserializeError::NonCanonical`]. SAID verification
//! is offset-based: one scratch copy of the raw bytes, every digestive
//! said-field span (`d`, and `i` for `icp`/`dip` when `i`'s code is
//! digestive) overwritten with `#`, one hash per said field — no
//! parse-mutate-re-render.

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{
    borrow::Cow, borrow::ToOwned, format, string::String, string::ToString, vec, vec::Vec,
};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::NoncerCode;
use cesr::core::matter::error::ValidationError;
use cesr::core::primitives::{Noncer, Number};
use keri_events::acdc::{AcdcAttributes, AcdcField, AcdcFields, SadBlock};
use keri_events::primitive::{BasicPrefix, Digest, Said, VerifyingKey};
use keri_events::tel::{
    BackedIssue, BackedRevoke, Issue, RegistryInception, RegistryInceptionFields, RegistryRotation,
    RegistryRotationFields, Revoke,
};
use keri_events::threshold_form::ThresholdForm;
use keri_events::toad::Toad;
use keri_events::{
    Acdc, ConfigTrait, DelegatedInceptionEvent, DelegatedRotationEvent, Identifier, InceptionError,
    InceptionEvent, InceptionFields, InteractionEvent, KeriEvent, Receipt, RegistryInceptionError,
    RotationError, RotationEvent, RotationFields, RotationRevision, Seal, SigningThreshold,
    TelEvent,
};

use crate::codec::acdc::{AcdcAttributesSpan, AcdcFieldSpan, ParsedAcdc};
use crate::codec::event::{
    ParsedDip, ParsedEvent, ParsedIcp, ParsedIxn, ParsedRot, ParsedRotRevision,
};
use crate::codec::exn::ParsedExn;
use crate::codec::field::{Field, FromWire};
use crate::codec::receipt::ParsedRct;
use crate::codec::tel::{
    ParsedBis, ParsedBrv, ParsedIss, ParsedRev, ParsedTel, ParsedVcp, ParsedVrt, TelSadConfig,
};
use crate::codec::threshold::{ParsedCount, ParsedTholder};
#[cfg(test)]
use crate::error::SaidError;
use crate::error::{
    BuilderError, CodecError, DeserializeError, InternalError, VersionGrammarError,
};
use crate::exn::Exn;
use crate::said::infer_digest_code;
use crate::traits::{Deserialize, JsonLimits};

pub(crate) mod opaque_scan;

#[cfg(test)]
pub(crate) mod reference;

// ---------------------------------------------------------------------------
// The Deserialize impls (the public read surface) over the borrowed
// module-private parsers below
// ---------------------------------------------------------------------------

impl Deserialize for KeriEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_serialization_kind(raw)?;
        deserialize_event(raw, limits).map(KeriEvent::into_static)
    }
}

impl Deserialize for InceptionEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_serialization_kind(raw)?;
        deserialize_inception(raw, limits).map(InceptionEvent::into_static)
    }
}

impl Deserialize for RotationEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_serialization_kind(raw)?;
        deserialize_rotation(raw, limits).map(RotationEvent::into_static)
    }
}

impl Deserialize for InteractionEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_serialization_kind(raw)?;
        deserialize_interaction(raw, limits).map(InteractionEvent::into_static)
    }
}

impl Deserialize for DelegatedInceptionEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_serialization_kind(raw)?;
        deserialize_delegated_inception(raw, limits).map(DelegatedInceptionEvent::into_static)
    }
}

impl Deserialize for DelegatedRotationEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_serialization_kind(raw)?;
        deserialize_delegated_rotation(raw, limits).map(DelegatedRotationEvent::into_static)
    }
}

/// Deserializes a receipt (`rct`) body.
///
/// No SAID verification happens here — a receipt's `d` is the *receipted*
/// event's SAID, carried as data; whether it matches an accepted event is
/// the downstream judge's question (K5), not a codec invariant.
impl Deserialize for Receipt<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_json_body(raw)?;
        deserialize_receipt(raw, limits).map(Receipt::into_static)
    }
}

/// Deserializes a TEL registry event (`vcp`/`vrt`/`iss`/`rev`/`bis`/`brv`).
///
/// SAID verification goes through the generic public SAD machinery: the
/// strict parse recovers the ilk and every span, the derivation code is
/// inferred from the wire `d`, and [`SadCodes::verify`](crate::SadCodes)
/// checks every configured digestive slot (`d`, and `i` for `vcp`) over one
/// scratch copy. There is no TEL-specific digest logic.
impl Deserialize for TelEvent<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_json_body(raw)?;
        deserialize_tel(raw, limits).map(TelEvent::into_static)
    }
}

// ---------------------------------------------------------------------------
// Borrowed deserialization cores (module-private): events borrow the input
// buffer; the trait impls detach via `into_static`
// ---------------------------------------------------------------------------

/// Deserialize any KERI event from strict canonical JSON bytes.
///
/// Dispatches on the wire `t` (`message_type`) field, then verifies the SAID in place
/// over the raw bytes before building the domain event.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar (whitespace, reordered or duplicate fields,
/// escapes, trailing bytes), [`VersionGrammarError::Version`] if the version string
/// is malformed, [`VersionGrammarError::InvalidVersionString`] if it is inconsistent
/// with the input length,
/// [`DeserializeError::UnknownMessageType`] if `t` is not a KEL `message_type`,
/// [`BuilderError::SigningThresholdOutOfRange`] if `kt` is not well-formed
/// for the key count or `nt` for the next-key count (the same rule the
/// builders enforce, shared via `SigningThreshold::check_well_formed`),
/// or another [`CodecError`] if a field is invalid or the SAID does not
/// verify.
fn deserialize_event(raw: &[u8], limits: JsonLimits) -> Result<KeriEvent<'_>, CodecError> {
    let parsed = ParsedEvent::parse(raw, limits)?;
    parsed.verify_said(raw)?;
    match parsed {
        ParsedEvent::Inception(p) => Ok(KeriEvent::Inception(build_inception(&p)?)),
        ParsedEvent::Rotation(p) => Ok(KeriEvent::Rotation(build_rotation(&p)?)),
        ParsedEvent::Interaction(p) => Ok(KeriEvent::Interaction(build_interaction(&p)?)),
        ParsedEvent::DelegatedInception(p) => Ok(KeriEvent::DelegatedInception(
            build_delegated_inception(&p)?,
        )),
        ParsedEvent::DelegatedRotation(p) => {
            Ok(KeriEvent::DelegatedRotation(build_delegated_rotation(&p)?))
        }
    }
}

/// Deserialize an inception event from strict canonical JSON bytes.
///
/// Verifies every digestive said field under its own code: `d` always, and
/// the `i` span too when `i`'s code is digestive (keripy's rule) — spans
/// are filled with placeholders in place over the raw bytes before hashing.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar or its `message_type` is not `icp`,
/// [`VersionGrammarError::Version`] if the version string is malformed,
/// [`VersionGrammarError::InvalidVersionString`] if it is inconsistent with the
/// input length,
/// [`BuilderError::SigningThresholdOutOfRange`] if `kt` is not well-formed
/// for the key count or `nt` for the next-key count,
/// or another [`CodecError`] if a
/// field is invalid or the SAID does not verify.
fn deserialize_inception(raw: &[u8], limits: JsonLimits) -> Result<InceptionEvent<'_>, CodecError> {
    let parsed = ParsedIcp::parse(raw, limits)?;
    parsed.verify_said(raw)?;
    build_inception(&parsed)
}

/// Deserialize a rotation event from strict canonical JSON bytes.
///
/// The SAID is verified in place over the raw bytes.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar or its `message_type` is not `rot`,
/// [`VersionGrammarError::Version`] if the version string is malformed,
/// [`VersionGrammarError::InvalidVersionString`] if it is inconsistent with the
/// input length,
/// [`BuilderError::SigningThresholdOutOfRange`] if `kt` is not well-formed
/// for the key count or `nt` for the next-key count,
/// or another [`CodecError`] if a
/// field is invalid or the SAID does not verify.
fn deserialize_rotation(raw: &[u8], limits: JsonLimits) -> Result<RotationEvent<'_>, CodecError> {
    let parsed = ParsedRot::parse(raw, limits)?;
    parsed.verify_said(raw)?;
    build_rotation(&parsed)
}

/// Deserialize an interaction event from strict canonical JSON bytes.
///
/// The SAID is verified in place over the raw bytes.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar or its `message_type` is not `ixn`,
/// [`VersionGrammarError::Version`] if the version string is malformed,
/// [`VersionGrammarError::InvalidVersionString`] if it is inconsistent with the
/// input length, or another [`CodecError`] if a
/// field is invalid or the SAID does not verify.
fn deserialize_interaction(
    raw: &[u8],
    limits: JsonLimits,
) -> Result<InteractionEvent<'_>, CodecError> {
    let parsed = ParsedIxn::parse(raw, limits)?;
    parsed.verify_said(raw)?;
    build_interaction(&parsed)
}

/// Deserialize a delegated inception event from strict canonical JSON bytes.
///
/// Verifies every digestive said field under its own code: `d` always, and
/// the `i` span too when `i`'s code is digestive (keripy's rule) — spans
/// are filled with placeholders in place over the raw bytes before hashing.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar or its `message_type` is not `dip`,
/// [`VersionGrammarError::Version`] if the version string is malformed,
/// [`VersionGrammarError::InvalidVersionString`] if it is inconsistent with the
/// input length,
/// [`BuilderError::SigningThresholdOutOfRange`] if `kt` is not well-formed
/// for the key count or `nt` for the next-key count,
/// or another [`CodecError`] if a
/// field is invalid or the SAID does not verify.
fn deserialize_delegated_inception(
    raw: &[u8],
    limits: JsonLimits,
) -> Result<DelegatedInceptionEvent<'_>, CodecError> {
    let parsed = ParsedDip::parse(raw, limits)?;
    parsed.icp.verify_said(raw)?;
    build_delegated_inception(&parsed)
}

/// Deserialize a delegated rotation event from strict canonical JSON bytes.
///
/// The SAID is verified in place over the raw bytes.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar or its `message_type` is not `drt`,
/// [`VersionGrammarError::Version`] if the version string is malformed,
/// [`VersionGrammarError::InvalidVersionString`] if it is inconsistent with the
/// input length,
/// [`BuilderError::SigningThresholdOutOfRange`] if `kt` is not well-formed
/// for the key count or `nt` for the next-key count,
/// or another [`CodecError`] if a
/// field is invalid or the SAID does not verify.
fn deserialize_delegated_rotation(
    raw: &[u8],
    limits: JsonLimits,
) -> Result<DelegatedRotationEvent<'_>, CodecError> {
    let parsed = ParsedRot::parse_delegated(raw, limits)?;
    parsed.verify_said(raw)?;
    build_delegated_rotation(&parsed)
}

/// Deserialize a receipt from strict canonical JSON bytes.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from
/// the strict canonical grammar or its `message_type` is not `rct`,
/// [`VersionGrammarError::Version`] if the version string is malformed,
/// [`VersionGrammarError::InvalidVersionString`] if it is inconsistent with
/// the input length, or another [`CodecError`] if a field is invalid.
fn deserialize_receipt(raw: &[u8], limits: JsonLimits) -> Result<Receipt<'_>, CodecError> {
    let parsed = ParsedRct::parse(raw, limits)?;
    build_receipt(&parsed)
}

// ---------------------------------------------------------------------------
// Domain-event builders over parsed views
// ---------------------------------------------------------------------------

fn build_receipt<'a>(p: &ParsedRct<'a>) -> Result<Receipt<'a>, CodecError> {
    Ok(Receipt::new(
        Field::new("i", p.prefix).decode::<Identifier>()?,
        Field::new("s", p.sn).decode::<Number>()?,
        Field::new("d", p.said).decode::<Said>()?,
    ))
}

/// Deserialize a TEL registry event from strict canonical JSON bytes.
///
/// The derivation code comes from the wire `d` (parsed events re-serialize
/// under their own algorithm); [`SadCodes::verify`](crate::SadCodes) is the
/// sole SAID check — one scratch, one hash per configured slot.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar, [`DeserializeError::UnknownMessageType`] if `t`
/// is not a TEL ilk, [`DeserializeError::RegistryIdentifierMismatch`] if the
/// `vcp` `i` differs from `d`, [`DeserializeError::TelSequenceDomain`] if the
/// wire `s` is off the ilk's pinned value, [`DeserializeError::BackerThresholdOutOfRange`]
/// if the `vcp` `bt` is out of bounds for its backer set,
/// [`BuilderError::BackedAnchor`] if a backed event's `ra`
/// is not the event-seal shape, or another [`CodecError`] if a field is
/// invalid or the SAID does not verify.
fn deserialize_tel(raw: &[u8], limits: JsonLimits) -> Result<TelEvent<'_>, CodecError> {
    let parsed = ParsedTel::parse(raw, limits)?;
    validate_registry_identity(&parsed)?;
    let code = infer_digest_code(parsed.said())?;
    parsed.message_type().tel_sad_config(code)?.verify(raw)?;
    build_tel(&parsed)
}

/// The registry identity is a structural law checked before any digest
/// work: a `vcp`'s `i` must equal its `d`. Both slots are configured under
/// the same digest code, so verification would otherwise reduce the check
/// to a [`SaidError::SaidMismatch`]; rejecting here names the actual defect
/// — a non-self-addressing registry identity — and keeps the typed lift
/// free of re-checks.
fn validate_registry_identity(parsed: &ParsedTel<'_>) -> Result<(), CodecError> {
    let ParsedTel::RegistryInception(p) = parsed else {
        return Ok(());
    };
    if p.registry != p.said {
        return Err(DeserializeError::RegistryIdentifierMismatch.into());
    }
    Ok(())
}

/// Build the typed TEL event, enforcing the ilk's laws the codec owns:
/// pinned sequence numbers (`vcp`/`iss`/`bis` at 0, `rev`/`brv` at 1 — the
/// typed events carry no sequence field for those ilks), the `vcp` toad
/// bounds against its own backer set, and the event-seal shape of backed
/// anchors. The `vrt` sequence is stored, so any value parses here — the
/// ≥ 1 floor is the fold's law.
///
/// # Errors
///
/// See [`deserialize_tel`].
fn build_tel<'a>(parsed: &ParsedTel<'a>) -> Result<TelEvent<'a>, CodecError> {
    match parsed {
        ParsedTel::RegistryInception(p) => Ok(TelEvent::RegistryInception(build_vcp(p)?)),
        ParsedTel::RegistryRotation(p) => Ok(TelEvent::RegistryRotation(build_vrt(p)?)),
        ParsedTel::Issue(p) => Ok(TelEvent::Issue(build_iss(p)?)),
        ParsedTel::Revoke(p) => Ok(TelEvent::Revoke(build_rev(p)?)),
        ParsedTel::BackedIssue(p) => Ok(TelEvent::BackedIssue(build_bis(p)?)),
        ParsedTel::BackedRevoke(p) => Ok(TelEvent::BackedRevoke(build_brv(p)?)),
    }
}

/// Lift a parsed `vcp`. The registry identity is already validated by
/// [`validate_registry_identity`] before any digest work; this lift
/// enforces the pinned sequence and threshold bounds.
///
/// # Errors
///
/// See [`deserialize_tel`].
fn build_vcp<'a>(p: &ParsedVcp<'a>) -> Result<RegistryInception<'a>, CodecError> {
    let said = Field::new("d", p.said).decode::<Said>()?;
    // `i` is not decoded separately: the registry-identity check already
    // enforces `i == d` byte-for-byte, so the same Said carries both.
    pin_sn(p.sn, 0, "vcp")?;
    let issuer = Field::new("ii", p.issuer).decode::<Identifier>()?;
    let config = Field::each("c", &p.config).decode::<Vec<ConfigTrait>>()?;
    let backers = Field::each("b", &p.backers).decode::<Vec<BasicPrefix>>()?;
    let backer_threshold = Toad::from_wire(Field::new("bt", &p.backer_threshold).decode::<u32>()?);
    let nonce = Field::new("n", p.nonce).decode::<Noncer>()?;
    RegistryInception::new(RegistryInceptionFields {
        said,
        issuer,
        config,
        backer_threshold,
        backers,
        nonce,
    })
    .map_err(|error| match error {
        RegistryInceptionError::Backers(source) => DeserializeError::MemberSet(source).into(),
        RegistryInceptionError::BackerThreshold(source) => {
            DeserializeError::BackerThresholdOutOfRange {
                field: "bt",
                source,
            }
            .into()
        }
    })
}

/// Lift a parsed `vrt`. The sequence is stored on the event, so any
/// canonical value represents — the ≥ 1 floor is the fold's law — and the
/// threshold is the from-wire form (`Toad::from_wire`), unlike `vcp`'s
/// exactness law.
///
/// # Errors
///
/// See [`deserialize_tel`].
fn build_vrt<'a>(p: &ParsedVrt<'a>) -> Result<RegistryRotation<'a>, CodecError> {
    let said = Field::new("d", p.said).decode::<Said>()?;
    let registry = Field::new("i", p.registry).decode::<Said>()?;
    let prior = Field::new("p", p.prior).decode::<Said>()?;
    let sn = Field::new("s", p.sn).decode::<Number>()?;
    let backer_threshold = Toad::from_wire(Field::new("bt", &p.backer_threshold).decode::<u32>()?);
    let backer_cuts = Field::each("br", &p.backer_cuts).decode::<Vec<BasicPrefix>>()?;
    let backer_additions = Field::each("ba", &p.backer_additions).decode::<Vec<BasicPrefix>>()?;
    RegistryRotation::new(RegistryRotationFields {
        said,
        registry,
        prior,
        sn,
        backer_threshold,
        backer_cuts,
        backer_additions,
    })
    .map_err(|source| DeserializeError::MemberSet(source).into())
}

/// Lift a parsed `iss` — sequence pinned to 0.
///
/// # Errors
///
/// See [`deserialize_tel`].
fn build_iss<'a>(p: &ParsedIss<'a>) -> Result<Issue<'a>, CodecError> {
    let said = Field::new("d", p.said).decode::<Said>()?;
    let credential = Field::new("i", p.credential).decode::<Said>()?;
    pin_sn(p.sn, 0, "iss")?;
    let registry = Field::new("ri", p.registry).decode::<Said>()?;
    Ok(Issue::new(
        said,
        credential,
        registry,
        Cow::Borrowed(p.datetime),
    ))
}

/// Lift a parsed `rev` — sequence pinned to 1.
///
/// # Errors
///
/// See [`deserialize_tel`].
fn build_rev<'a>(p: &ParsedRev<'a>) -> Result<Revoke<'a>, CodecError> {
    let said = Field::new("d", p.said).decode::<Said>()?;
    let credential = Field::new("i", p.credential).decode::<Said>()?;
    pin_sn(p.sn, 1, "rev")?;
    let registry = Field::new("ri", p.registry).decode::<Said>()?;
    let prior = Field::new("p", p.prior).decode::<Said>()?;
    Ok(Revoke::new(
        said,
        credential,
        registry,
        prior,
        Cow::Borrowed(p.datetime),
    ))
}

/// Lift a parsed `bis` — sequence pinned to 0, `ii` the issuing registry,
/// `ra` the anchoring key event (event-seal shape only).
///
/// # Errors
///
/// See [`deserialize_tel`].
fn build_bis<'a>(p: &ParsedBis<'a>) -> Result<BackedIssue<'a>, CodecError> {
    let said = Field::new("d", p.said).decode::<Said>()?;
    let credential = Field::new("i", p.credential).decode::<Said>()?;
    pin_sn(p.sn, 0, "bis")?;
    let registry = Field::new("ii", p.issuer).decode::<Said>()?;
    let anchor = Seal::from_wire("ra", p.anchor)?;
    BackedIssue::new(
        said,
        credential,
        registry,
        anchor,
        Cow::Borrowed(p.datetime),
    )
    .map_err(|source| BuilderError::from(source).into())
}

/// Lift a parsed `brv` — sequence pinned to 1, `ra` the anchoring key
/// event (event-seal shape only).
///
/// # Errors
///
/// See [`deserialize_tel`].
fn build_brv<'a>(p: &ParsedBrv<'a>) -> Result<BackedRevoke<'a>, CodecError> {
    let said = Field::new("d", p.said).decode::<Said>()?;
    let credential = Field::new("i", p.credential).decode::<Said>()?;
    pin_sn(p.sn, 1, "brv")?;
    let prior = Field::new("p", p.prior).decode::<Said>()?;
    let anchor = Seal::from_wire("ra", p.anchor)?;
    BackedRevoke::new(said, credential, prior, anchor, Cow::Borrowed(p.datetime))
        .map_err(|source| BuilderError::from(source).into())
}

/// Reject a wire `s` off the ilk's pinned value. The typed events for the
/// pinned ilks carry no sequence field, so the wire pin is the only
/// representable state; the decode itself validates canonical numh form.
/// Module-private so it stays off the free-fn ratchet.
fn pin_sn(wire: &str, pinned: u128, ilk: &'static str) -> Result<(), CodecError> {
    let sn = Field::new("s", wire).decode::<Number>()?;
    if sn.value() != pinned {
        return Err(DeserializeError::TelSequenceDomain {
            ilk,
            sn: sn.value(),
        }
        .into());
    }
    Ok(())
}

fn build_inception<'a>(p: &ParsedIcp<'a>) -> Result<InceptionEvent<'a>, CodecError> {
    let form = threshold_form_of(&p.witness_threshold);
    check_form_consistency("kt", &p.threshold, form)?;
    check_form_consistency("nt", &p.next_threshold, form)?;
    InceptionEvent::new(InceptionFields {
        prefix: Field::new("i", p.prefix.value).decode::<Identifier>()?,
        sn: Field::new("s", p.sn).decode::<Number>()?,
        said: Field::new("d", p.said.value).decode::<Said>()?,
        keys: Field::each("k", &p.keys).decode::<Vec<VerifyingKey>>()?,
        threshold: Field::new("kt", &p.threshold).decode::<SigningThreshold>()?,
        next_keys: Field::each("n", &p.next_keys).decode::<Vec<Digest>>()?,
        next_threshold: Field::new("nt", &p.next_threshold).decode::<SigningThreshold>()?,
        witnesses: Field::each("b", &p.witnesses).decode::<Vec<BasicPrefix>>()?,
        witness_threshold: Toad::from_wire(Field::new("bt", &p.witness_threshold).decode::<u32>()?),
        config: Field::each("c", &p.config).decode::<Vec<ConfigTrait>>()?,
        anchors: Field::each("a", &p.anchors).decode::<Vec<Seal>>()?,
        threshold_form: form,
    })
    .map(|event| event.with_protocol(p.protocol))
    .map_err(|error| match error {
        InceptionError::Witnesses(source) => DeserializeError::MemberSet(source).into(),
        InceptionError::Identity(source) => DeserializeError::InceptionIdentity(source).into(),
        threshold_law @ (InceptionError::WitnessThreshold(_)
        | InceptionError::SigningThreshold { .. }
        | InceptionError::NextThreshold { .. }) => BuilderError::from(threshold_law).into(),
    })
}

fn build_delegated_inception<'a>(
    p: &ParsedDip<'a>,
) -> Result<DelegatedInceptionEvent<'a>, CodecError> {
    let inception = build_inception(&p.icp)?;
    let delegator = Field::new("di", p.delegator).decode::<Identifier>()?;
    DelegatedInceptionEvent::new(inception, delegator)
        .map_err(|source| DeserializeError::from(source).into())
}

fn build_delegated_rotation<'a>(
    p: &ParsedRot<'a>,
) -> Result<DelegatedRotationEvent<'a>, CodecError> {
    DelegatedRotationEvent::new(build_rotation(p)?)
        .map_err(|source| DeserializeError::from(source).into())
}

fn build_rotation<'a>(p: &ParsedRot<'a>) -> Result<RotationEvent<'a>, CodecError> {
    let revision = match &p.revision {
        ParsedRotRevision::Keri10 => RotationRevision::Keri10,
        ParsedRotRevision::Keri20 { config } => RotationRevision::Keri20 {
            config: Field::each("c", config).decode::<Vec<ConfigTrait>>()?,
        },
    };
    let form = threshold_form_of(&p.witness_threshold);
    check_form_consistency("kt", &p.threshold, form)?;
    check_form_consistency("nt", &p.next_threshold, form)?;
    RotationEvent::new(RotationFields {
        prefix: Field::new("i", p.prefix).decode::<Identifier>()?,
        sn: Field::new("s", p.sn).decode::<Number>()?,
        said: Field::new("d", p.said.value).decode::<Said>()?,
        prior_event_said: Field::new("p", p.prior).decode::<Said>()?,
        keys: Field::each("k", &p.keys).decode::<Vec<VerifyingKey>>()?,
        threshold: Field::new("kt", &p.threshold).decode::<SigningThreshold>()?,
        next_keys: Field::each("n", &p.next_keys).decode::<Vec<Digest>>()?,
        next_threshold: Field::new("nt", &p.next_threshold).decode::<SigningThreshold>()?,
        witness_additions: Field::each("ba", &p.witness_additions).decode::<Vec<BasicPrefix>>()?,
        witness_removals: Field::each("br", &p.witness_removals).decode::<Vec<BasicPrefix>>()?,
        witness_threshold: Toad::from_wire(Field::new("bt", &p.witness_threshold).decode::<u32>()?),
        anchors: Field::each("a", &p.anchors).decode::<Vec<Seal>>()?,
        threshold_form: form,
    })
    .map(|event| event.with_revision(revision))
    .map_err(|error| match error {
        RotationError::WitnessDeltas(source) => DeserializeError::MemberSet(source).into(),
        threshold_law @ (RotationError::SigningThreshold { .. }
        | RotationError::NextThreshold { .. }) => BuilderError::from(threshold_law).into(),
    })
}

fn build_interaction<'a>(p: &ParsedIxn<'a>) -> Result<InteractionEvent<'a>, CodecError> {
    Ok(InteractionEvent::new(
        Field::new("i", p.prefix).decode::<Identifier>()?,
        Field::new("s", p.sn).decode::<Number>()?,
        Field::new("d", p.said.value).decode::<Said>()?,
        Field::new("p", p.prior).decode::<Said>()?,
        Field::each("a", &p.anchors).decode::<Vec<Seal>>()?,
    )
    .with_protocol(p.protocol))
}

// ---------------------------------------------------------------------------
// Cross-field threshold checks (not single-field lifts, so they stay here
// rather than moving into the `Field`/`FromWire` vocabulary in `codec::field`)
// ---------------------------------------------------------------------------

/// Infer the event's numeric-threshold wire form from `bt` — the field that
/// is always present and always numeric-capable on icp/rot, so it is the
/// reliable signal for keripy's per-event `intive` flag.
const fn threshold_form_of(bt: &ParsedCount<'_>) -> ThresholdForm {
    match bt {
        ParsedCount::Hex(_) => ThresholdForm::HexString,
        ParsedCount::Number(_) => ThresholdForm::Integer,
    }
}

/// A simple-numeric `kt`/`nt` must agree with `bt`'s wire form; weighted
/// thresholds are always arrays and thus exempt. keripy renders every numeric
/// threshold field of one event under a single `intive` flag, so a mixed
/// event is not in its output language.
///
/// An integer-form value above `u32::MAX` is likewise a disagreement:
/// keripy's `MaxIntThold = 2^32 - 1` means it would have fallen back to hex,
/// so an integer wire form at that magnitude cannot be keripy output.
fn check_form_consistency(
    field: &'static str,
    t: &ParsedTholder<'_>,
    form: ThresholdForm,
) -> Result<(), BuilderError> {
    let consistent = match (t, form) {
        (ParsedTholder::Weighted(_), _) | (ParsedTholder::Hex(_), ThresholdForm::HexString) => true,
        (ParsedTholder::Number(s), ThresholdForm::Integer) => s.parse::<u32>().is_ok(),
        (ParsedTholder::Hex(_), ThresholdForm::Integer)
        | (ParsedTholder::Number(_), ThresholdForm::HexString) => false,
    };
    if consistent {
        Ok(())
    } else {
        Err(BuilderError::MixedThresholdForms { field })
    }
}

// ---------------------------------------------------------------------------
// ACDC credentials
// ---------------------------------------------------------------------------

impl Deserialize for Acdc<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_json_body(raw)?;
        deserialize_acdc(raw, limits).map(Acdc::into_static)
    }
}

/// The ACDC parse core: strict scan, generic SAID verification of the outer
/// body, generic verification of every nested block's own top-level SAID,
/// then the typed lift. The derivation code comes from the wire `d`; the
/// nested blocks are checked under their own detected labels and codes —
/// no ACDC-specific digest logic anywhere in the path.
///
/// # Errors
///
/// Returns [`DeserializeError::NonCanonical`] if the input deviates from the
/// strict canonical grammar (including the fixed field order), a
/// [`SaidError::SaidMismatch`](crate::SaidError) wrapped in
/// [`CodecError::Said`] if the outer or a nested SAID does not verify, or
/// another [`CodecError`] if a field is invalid.
fn deserialize_acdc(raw: &[u8], limits: JsonLimits) -> Result<Acdc<'_>, CodecError> {
    let parsed = ParsedAcdc::parse(raw, limits)?;
    let code = infer_digest_code(parsed.said)?;
    ParsedAcdc::sad_config(code)?.verify(raw)?;
    parsed.verify_nested_blocks()?;
    build_acdc(&parsed)
}

/// Lift one block-or-SAID span to its [`AcdcField`] form.
///
/// A SAID span decodes through the shared `Field` pipeline; a block span is
/// carried verbatim (the scanner guarantees canonical-JSON bytes, so the
/// UTF-8 conversion cannot fail for any parsed span — a failure is the
/// internal layout error it would be).
///
/// # Errors
///
/// [`DeserializeError::UnparseablePrimitive`] for an invalid SAID qb64;
/// [`InternalError::EventLayout`] for a non-UTF-8 block payload.
fn lift_block_or_said<'a>(
    span: &AcdcFieldSpan<'a>,
    label: &'static str,
) -> Result<AcdcField<'a, SadBlock<'a>>, CodecError> {
    match span {
        AcdcFieldSpan::Said(qb64) => {
            Ok(AcdcField::Said(Field::new(label, *qb64).decode::<Said>()?))
        }
        AcdcFieldSpan::Block(payload) => {
            let text = core::str::from_utf8(payload)
                .map_err(|_err| InternalError::EventLayout("nested ACDC block is not UTF-8"))?;
            Ok(AcdcField::Block(SadBlock::verbatim(Cow::Borrowed(text))))
        }
    }
}

/// Build the typed credential from the parsed spans. Every field decodes
/// through the shared `Field`/`FromWire` vocabulary — this function adds no
/// validation beyond that vocabulary, mirroring the TEL builders.
///
/// # Errors
///
/// See [`deserialize_acdc`].
fn build_acdc<'a>(p: &ParsedAcdc<'a>) -> Result<Acdc<'a>, CodecError> {
    let said = Field::new("d", p.said).decode::<Said>()?;
    let nonce = match p.nonce {
        None => None,
        Some("") => {
            let empty = MatterBuilder::new()
                .with_code(NoncerCode::Empty)
                .with_raw(Cow::<[u8]>::Borrowed(&[]))
                .map_err(|source| InternalError::PlaceholderPrimitive {
                    source: source.into(),
                })?
                .build()
                .map_err(|source| InternalError::PlaceholderPrimitive { source })?;
            Some(empty)
        }
        Some(wire) => {
            let decoded = Field::new("u", wire).decode::<Noncer>()?;
            if decoded.code() == &NoncerCode::Empty {
                return Err(DeserializeError::InvalidPrimitive {
                    field: "u",
                    source: ValidationError::UnknownMatterCode(
                        "empty ACDC nonce must be encoded as `\"\"`, not `\"1AAP\"`".to_owned(),
                    ),
                }
                .into());
            }
            Some(decoded)
        }
    };
    let issuer = Field::new("i", p.issuer).decode::<Identifier>()?;
    let registry = p
        .registry
        .as_ref()
        .map(|f| lift_block_or_said(f, "ri"))
        .transpose()?;
    let schema = lift_block_or_said(&p.schema, "s")?;
    let attributes = p
        .attributes
        .as_ref()
        .map(|alternate| match alternate {
            AcdcAttributesSpan::Section(section) => {
                lift_block_or_said(section, "a").map(AcdcAttributes::Section)
            }
            AcdcAttributesSpan::Aggregate(digest) => Field::new("A", *digest)
                .decode::<Digest>()
                .map(AcdcAttributes::Aggregate)
                .map_err(CodecError::from),
        })
        .transpose()?;
    let edges = p
        .edges
        .as_ref()
        .map(|f| lift_block_or_said(f, "e"))
        .transpose()?;
    let rules = p
        .rules
        .as_ref()
        .map(|f| lift_block_or_said(f, "r"))
        .transpose()?;
    Ok(Acdc::new(AcdcFields {
        said,
        nonce,
        issuer,
        registry,
        schema,
        attributes,
        edges,
        rules,
    }))
}

/// Deserialize one canonical exn message and verify its outer SAID, the
/// embeds map's SAID, and each embedded SAD's digest. The typed IPEX
/// route lift ([`crate::ipex::IpexMessage::parse`]) consumes the
/// [`Exn`] this returns.
///
/// # Errors
///
/// A [`DeserializeError`] variant on head, field, canonicality, or SAID
/// rejection.
fn deserialize_exn(raw: &[u8], limits: JsonLimits) -> Result<Exn<'_>, CodecError> {
    let p = ParsedExn::parse(raw, limits)?;

    // Outer SAID: verify the full body under the wire's own derivation
    // code. The generic `verify` re-checks the `d` slot against the
    // version string's declared size, so a tampered digest fails here
    // before any typed lift runs.
    let code = infer_digest_code(p.said)?;
    ParsedExn::sad_config(code)?.verify(raw)?;
    p.verify_embeds()?;

    p.build()
}

impl Deserialize for Exn<'static> {
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        VersionGrammarError::check_serialization_kind(raw)?;
        deserialize_exn(raw, limits).map(Exn::into_static)
    }
}

#[cfg(test)]
#[allow(
    clippy::unreachable,
    reason = "test code: variant destructuring assertions"
)]
mod tests {
    use super::*;
    use crate::builder::icp::InceptionBuilder;
    use crate::builder::rot::RotationBuilder;
    use crate::event_strategies::{EventSpec, IcpSpec, IxnSpec};
    use crate::traits::Serialize;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode, VerserCode};
    use cesr::core::primitives::{Number, Saider, Verser};
    use keri_events::DelegatedPrefixError;
    use keri_events::primitive::{BasicPrefix, Digest, Said, VerifyingKey};
    use keri_events::toad::ToadError;
    use keri_events::{
        DelegatedInceptionEvent, DelegatedRotationEvent, Identifier, InceptionEvent,
        InteractionEvent, OpaqueSeal, RotationEvent, Seal, SigningThresholdError, Weight,
        WeightError, WeightedThreshold,
    };
    use serde_json::Value;

    fn weighted(clauses: Vec<Vec<(u64, u64)>>) -> SigningThreshold {
        SigningThreshold::Weighted(
            WeightedThreshold::from_nested(
                clauses
                    .into_iter()
                    .map(|clause| {
                        clause
                            .into_iter()
                            .map(|(num, den)| Weight::new(num, den).unwrap())
                            .collect()
                    })
                    .collect(),
            )
            .unwrap(),
        )
    }

    /// The one genuine JSON-path borrow: an opaque seal's verbatim payload
    /// points into the input buffer, not a fresh allocation.
    #[test]
    fn parsed_opaque_seal_borrows_the_input_buffer() {
        let spec: IxnSpec = (
            (true, [0; 32]),
            1,
            [1; 32],
            [2; 32],
            vec![(7, [3; 32], [4; 32], 0, false)], // selector 7 = Opaque (pool)
        );
        let event = spec.build();
        let bytes = event.serialize().unwrap();
        let parsed =
            deserialize_interaction(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        let [Seal::Opaque(opaque)] = parsed.anchors() else {
            unreachable!("the strategy built exactly one opaque anchor");
        };
        let payload = opaque.as_str();
        let raw = bytes.as_bytes();
        assert!(
            raw.as_ptr_range().contains(&payload.as_ptr()),
            "opaque payload must borrow from the input buffer"
        );
    }

    /// `into_static` detaches: the owned event outlives the buffer and
    /// re-serializes byte-identically. (That this compiles at all — the
    /// buffer drops inside the block — is the detachment assertion.)
    #[test]
    fn into_static_detaches_and_reserializes_identically() {
        let spec: IcpSpec = (
            (false, [0; 32]),
            0,
            [1; 32],
            vec![[2; 32]],
            (true, 1, vec![]),
            vec![[3; 32]],
            (true, 1, vec![]),
            vec![[4; 32]],
            1,
            vec![false],
            vec![(7, [5; 32], [6; 32], 0, false)],
        );
        let event = spec.build();
        let bytes = event.serialize().unwrap();
        let detached = {
            let scoped = bytes.as_bytes().to_vec();
            deserialize_inception(&scoped, crate::JsonLimits::new(4096, 64))
                .unwrap()
                .into_static()
        };
        let again = detached.serialize().unwrap();
        assert_eq!(bytes.as_bytes(), again.as_bytes());
    }

    fn make_prefixer() -> BasicPrefix<'static> {
        BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_witness() -> BasicPrefix<'static> {
        BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519N)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_saider() -> Said<'static> {
        Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_verfer() -> VerifyingKey<'static> {
        VerifyingKey::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_diger() -> Digest<'static> {
        Digest::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![2u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_verser() -> Verser<'static> {
        MatterBuilder::new()
            .from_qualified_base64(b"YKERIBAA")
            .unwrap()
            .narrow::<VerserCode>()
            .unwrap()
            .into_static()
    }

    fn qb64(m: &cesr::core::matter::matter::Matter<'_, impl CesrCode>) -> String {
        m.to_qb64()
    }

    fn identifier_qb64(id: &Identifier<'_>) -> String {
        match id {
            Identifier::Basic(p) => p.to_qb64(),
            Identifier::SelfAddressing(s) => s.to_qb64(),
        }
    }

    // -----------------------------------------------------------------------
    // Roundtrip tests: serialize -> deserialize -> compare fields
    // -----------------------------------------------------------------------

    #[test]
    fn roundtrip_icp() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: Identifier::SelfAddressing(make_saider()),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![make_witness()],
            witness_threshold: Toad::exact(1, 1).unwrap(),
            config: vec![ConfigTrait::EstOnly],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_inception(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();

        assert_eq!(deserialized.sn().value(), 0);
        assert_eq!(deserialized.keys().len(), 1);
        assert_eq!(deserialized.next_keys().len(), 1);
        assert_eq!(*deserialized.threshold(), SigningThreshold::Simple(1));
        assert_eq!(*deserialized.next_threshold(), SigningThreshold::Simple(1));
        assert_eq!(deserialized.witnesses().len(), 1);
        assert_eq!(deserialized.witness_threshold().value(), 1);
        assert_eq!(deserialized.config(), [ConfigTrait::EstOnly]);
        assert!(deserialized.anchors().is_empty());
        assert_eq!(qb64(deserialized.said()), qb64(serialized.said()));
        assert_eq!(
            deserialized.prefix().as_saider().unwrap().raw(),
            deserialized.said().raw(),
            "self-addressing prefix raw bytes should match SAID raw bytes"
        );
    }

    #[test]
    fn roundtrip_icp_basic_derivation() {
        // A basic-derivation inception (#144): `i` is the public key, not the
        // SAID. The writer must carry it verbatim and the reader must narrow
        // it back to Identifier::Basic with the same qb64.
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_inception(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();

        let prefixer = deserialized
            .prefix()
            .as_prefixer()
            .expect("basic-derivation prefix must deserialize as Identifier::Basic");
        assert_eq!(qb64(prefixer), qb64(&make_prefixer()));
        assert_eq!(qb64(deserialized.said()), qb64(serialized.said()));
        assert_ne!(
            qb64(prefixer),
            qb64(deserialized.said()),
            "basic inception is single-SAID: i != d"
        );
    }

    #[test]
    fn roundtrip_rot() {
        let event = RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![make_witness()],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(1),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_rotation(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();

        assert_eq!(deserialized.sn().value(), 1);
        assert_eq!(deserialized.keys().len(), 1);
        assert_eq!(deserialized.next_keys().len(), 1);
        assert_eq!(*deserialized.threshold(), SigningThreshold::Simple(1));
        assert_eq!(deserialized.witness_additions().len(), 1);
        assert!(deserialized.witness_removals().is_empty());
        assert_eq!(deserialized.witness_threshold().value(), 1);
        assert!(deserialized.anchors().is_empty());
        assert_eq!(qb64(deserialized.said()), qb64(serialized.said()));
        assert_eq!(
            identifier_qb64(deserialized.prefix()),
            identifier_qb64(event.prefix())
        );
    }

    #[test]
    fn roundtrip_ixn() {
        let event = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(3),
            make_saider(),
            make_saider(),
            vec![
                Seal::Digest { d: make_saider() },
                Seal::Source {
                    s: Number::new(1),
                    d: make_saider(),
                },
            ],
        );
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_interaction(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();

        assert_eq!(deserialized.sn().value(), 3);
        assert_eq!(deserialized.anchors().len(), 2);
        assert_eq!(qb64(deserialized.said()), qb64(serialized.said()));
        assert_eq!(
            identifier_qb64(deserialized.prefix()),
            identifier_qb64(event.prefix())
        );
    }

    #[test]
    fn roundtrip_dip() {
        let event = DelegatedInceptionEvent::new_unchecked(
            InceptionEvent::new_unchecked(InceptionFields {
                prefix: Identifier::SelfAddressing(make_saider()),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![make_witness()],
                witness_threshold: Toad::exact(1, 1).unwrap(),
                config: vec![],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            }),
            make_prefixer().into(),
        );
        let serialized = event.serialize().unwrap();
        let deserialized = deserialize_delegated_inception(
            serialized.as_bytes(),
            crate::JsonLimits::new(4096, 64),
        )
        .unwrap();

        assert_eq!(deserialized.inception().sn().value(), 0);
        assert_eq!(deserialized.inception().keys().len(), 1);
        assert_eq!(deserialized.inception().witnesses().len(), 1);
        assert_eq!(deserialized.inception().witness_threshold().value(), 1);
        assert_eq!(
            qb64(deserialized.inception().said()),
            qb64(serialized.said())
        );
        assert_eq!(
            identifier_qb64(deserialized.delegator()),
            identifier_qb64(event.delegator())
        );
    }

    #[test]
    fn roundtrip_drt() {
        let event =
            DelegatedRotationEvent::new_unchecked(RotationEvent::new_unchecked(RotationFields {
                prefix: Identifier::SelfAddressing(make_saider()),
                sn: Number::new(1),
                said: make_saider(),
                prior_event_said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witness_additions: vec![make_witness()],
                witness_removals: vec![],
                witness_threshold: Toad::from_wire(1),
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            }));
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_delegated_rotation(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();

        assert_eq!(deserialized.rotation().sn().value(), 1);
        assert_eq!(deserialized.rotation().keys().len(), 1);
        assert_eq!(deserialized.rotation().witness_additions().len(), 1);
        assert!(deserialized.rotation().witness_removals().is_empty());
        assert_eq!(
            qb64(deserialized.rotation().said()),
            qb64(serialized.said())
        );
        assert_eq!(
            identifier_qb64(deserialized.rotation().prefix()),
            identifier_qb64(event.rotation().prefix())
        );
    }

    // -----------------------------------------------------------------------
    // Unified dispatch via deserialize_event
    // -----------------------------------------------------------------------

    #[test]
    fn deserialize_event_dispatches_icp() {
        let icp = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let ser = KeriEvent::Inception(icp).serialize().unwrap();
        let deser = deserialize_event(ser.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        assert!(matches!(deser, KeriEvent::Inception(_)));
    }

    #[test]
    fn deserialize_event_dispatches_rot() {
        let rot = RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let ser = KeriEvent::Rotation(rot).serialize().unwrap();
        let deser = deserialize_event(ser.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        assert!(matches!(deser, KeriEvent::Rotation(_)));
    }

    #[test]
    fn deserialize_event_dispatches_ixn() {
        let ixn = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(1),
            make_saider(),
            make_saider(),
            vec![],
        );
        let ser = KeriEvent::Interaction(ixn).serialize().unwrap();
        let deser = deserialize_event(ser.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        assert!(matches!(deser, KeriEvent::Interaction(_)));
    }

    // -----------------------------------------------------------------------
    // SAID tamper detection
    // -----------------------------------------------------------------------

    #[test]
    fn tampered_said_fails_verification() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let mut json_str = String::from_utf8(serialized.as_bytes().to_vec()).unwrap();

        // Tamper with the JSON by modifying the sn value
        json_str = json_str.replace("\"s\":\"0\"", "\"s\":\"1\"");

        let result = deserialize_inception(json_str.as_bytes(), crate::JsonLimits::new(4096, 64));
        assert!(
            result.is_err(),
            "tampered event should fail SAID verification"
        );
        let err = result.err().unwrap();
        assert!(matches!(
            err,
            CodecError::Said(SaidError::SaidMismatch { .. })
        ));
    }

    #[test]
    fn tampered_rot_said_fails() {
        let event = RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let mut json_str = String::from_utf8(serialized.as_bytes().to_vec()).unwrap();

        json_str = json_str.replace("\"s\":\"1\"", "\"s\":\"2\"");

        let result = deserialize_rotation(json_str.as_bytes(), crate::JsonLimits::new(4096, 64));
        assert!(
            result.is_err(),
            "tampered rotation should fail SAID verification"
        );
    }

    // -----------------------------------------------------------------------
    // Seal roundtrips through serialize/deserialize
    // -----------------------------------------------------------------------

    #[test]
    fn roundtrip_all_seal_types() {
        let seals = vec![
            Seal::Digest { d: make_saider() },
            Seal::Root { rd: make_saider() },
            Seal::Source {
                s: Number::new(5),
                d: make_saider(),
            },
            Seal::Event {
                i: Identifier::Basic(make_prefixer()),
                s: Number::new(0xff),
                d: make_saider(),
            },
            Seal::Last {
                i: Identifier::Basic(make_prefixer()),
            },
        ];
        let event = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(2),
            make_saider(),
            make_saider(),
            seals,
        );
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_interaction(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();

        assert_eq!(deserialized.anchors().len(), 5);

        let Seal::Digest { d: dig_d } = &deserialized.anchors()[0] else {
            unreachable!()
        };
        assert_eq!(*dig_d.code(), DigestCode::Blake3_256);

        let Seal::Root { rd: root_rd } = &deserialized.anchors()[1] else {
            unreachable!()
        };
        assert_eq!(*root_rd.code(), DigestCode::Blake3_256);

        let Seal::Source { s: src_s, d: src_d } = &deserialized.anchors()[2] else {
            unreachable!()
        };
        assert_eq!(src_s.value(), 5);
        assert_eq!(*src_d.code(), DigestCode::Blake3_256);

        let Seal::Event {
            i: ev_i,
            s: ev_sn,
            d: ev_d,
        } = &deserialized.anchors()[3]
        else {
            unreachable!()
        };
        let Identifier::Basic(ev_p) = ev_i else {
            unreachable!()
        };
        assert_eq!(*ev_p.code(), VerKeyCode::Ed25519);
        assert_eq!(ev_sn.value(), 0xff);
        assert_eq!(*ev_d.code(), DigestCode::Blake3_256);

        let Seal::Last { i: last_i } = &deserialized.anchors()[4] else {
            unreachable!()
        };
        let Identifier::Basic(last_p) = last_i else {
            unreachable!()
        };
        assert_eq!(*last_p.code(), VerKeyCode::Ed25519);
    }

    // -----------------------------------------------------------------------
    // Weighted threshold roundtrip
    // -----------------------------------------------------------------------

    #[test]
    fn roundtrip_weighted_threshold() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: Identifier::SelfAddressing(make_saider()),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer(), make_verfer()],
            threshold: weighted(vec![vec![(1, 2), (1, 2)]]),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_inception(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();

        assert_eq!(
            *deserialized.threshold(),
            weighted(vec![vec![(1, 2), (1, 2)]])
        );
    }

    // -----------------------------------------------------------------------
    // Config trait roundtrip
    // -----------------------------------------------------------------------

    #[test]
    fn roundtrip_config_traits() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![ConfigTrait::EstOnly, ConfigTrait::DoNotDelegate],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_inception(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();

        assert_eq!(
            deserialized.config(),
            [ConfigTrait::EstOnly, ConfigTrait::DoNotDelegate]
        );
    }

    // -----------------------------------------------------------------------
    // Weighted threshold boundary values (0 and 1)
    // -----------------------------------------------------------------------

    #[test]
    fn roundtrip_weighted_threshold_boundary_values() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: Identifier::SelfAddressing(make_saider()),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer(), make_verfer(), make_verfer()],
            threshold: weighted(vec![vec![(0, 1), (1, 2), (1, 1)]]),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(serialized.as_bytes()).expect("valid json");
        let kt = json["kt"].as_array().expect("kt is array");

        assert_eq!(kt[0].as_str().expect("0 boundary"), "0");
        assert_eq!(kt[1].as_str().expect("fraction"), "1/2");
        assert_eq!(kt[2].as_str().expect("1 boundary"), "1");

        let deserialized =
            deserialize_inception(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        assert_eq!(
            *deserialized.threshold(),
            weighted(vec![vec![(0, 1), (1, 2), (1, 1)]])
        );
    }

    // -----------------------------------------------------------------------
    // Version-string validation at every public entry point
    // -----------------------------------------------------------------------

    /// Insert one space after the first comma: the parsed JSON (and therefore
    /// the SAID computed over its compact re-serialization) is unchanged, but
    /// the raw length no longer matches the version-string size field.
    fn whitespace_padded(raw: &[u8]) -> Vec<u8> {
        let idx = raw
            .iter()
            .position(|b| *b == b',')
            .expect("event JSON has a comma");
        let mut padded = Vec::with_capacity(raw.len() + 1);
        padded.extend_from_slice(&raw[..=idx]);
        padded.push(b' ');
        padded.extend_from_slice(&raw[idx + 1..]);
        padded
    }

    fn probe_icp() -> InceptionEvent<'static> {
        InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        })
    }

    fn probe_rot() -> RotationEvent<'static> {
        RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        })
    }

    #[test]
    fn deserialize_inception_rejects_length_mismatched_raw() {
        let raw = probe_icp().serialize().unwrap();
        let padded = whitespace_padded(raw.as_bytes());
        // Precondition making this a real probe: the padded bytes are still
        // valid JSON with an intact SAID — only the length lies.
        assert!(serde_json::from_slice::<Value>(&padded).is_ok());
        assert!(
            matches!(
                deserialize_inception(&padded, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Version(
                    VersionGrammarError::InvalidVersionString(_)
                ))
            ),
            "deserialize_inception must reject raw whose length contradicts its version string"
        );
    }

    #[test]
    fn deserialize_event_rejects_length_mismatched_raw() {
        let raw = probe_icp().serialize().unwrap();
        let padded = whitespace_padded(raw.as_bytes());
        assert!(
            matches!(
                deserialize_event(&padded, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Version(
                    VersionGrammarError::InvalidVersionString(_)
                ))
            ),
            "deserialize_event must keep rejecting length-mismatched raw"
        );
    }

    #[test]
    fn deserialize_rotation_rejects_length_mismatched_raw() {
        let raw = probe_rot().serialize().unwrap();
        assert!(
            matches!(
                deserialize_rotation(
                    &whitespace_padded(raw.as_bytes()),
                    crate::JsonLimits::new(4096, 64)
                ),
                Err(CodecError::Version(
                    VersionGrammarError::InvalidVersionString(_)
                ))
            ),
            "deserialize_rotation must reject length-mismatched raw"
        );
    }

    #[test]
    fn deserialize_interaction_rejects_length_mismatched_raw() {
        let event = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(1),
            make_saider(),
            make_saider(),
            vec![],
        );
        let raw = event.serialize().unwrap();
        assert!(
            matches!(
                deserialize_interaction(
                    &whitespace_padded(raw.as_bytes()),
                    crate::JsonLimits::new(4096, 64)
                ),
                Err(CodecError::Version(
                    VersionGrammarError::InvalidVersionString(_)
                ))
            ),
            "deserialize_interaction must reject length-mismatched raw"
        );
    }

    #[test]
    fn deserialize_delegated_inception_rejects_length_mismatched_raw() {
        let event = DelegatedInceptionEvent::new_unchecked(probe_icp(), make_prefixer().into());
        let raw = event.serialize().unwrap();
        assert!(
            matches!(
                deserialize_delegated_inception(
                    &whitespace_padded(raw.as_bytes()),
                    crate::JsonLimits::new(4096, 64)
                ),
                Err(CodecError::Version(
                    VersionGrammarError::InvalidVersionString(_)
                ))
            ),
            "deserialize_delegated_inception must reject length-mismatched raw"
        );
    }

    #[test]
    fn deserialize_delegated_rotation_rejects_length_mismatched_raw() {
        let event = DelegatedRotationEvent::new_unchecked(probe_rot());
        let raw = event.serialize().unwrap();
        assert!(
            matches!(
                deserialize_delegated_rotation(
                    &whitespace_padded(raw.as_bytes()),
                    crate::JsonLimits::new(4096, 64)
                ),
                Err(CodecError::Version(
                    VersionGrammarError::InvalidVersionString(_)
                ))
            ),
            "deserialize_delegated_rotation must reject length-mismatched raw"
        );
    }

    // -----------------------------------------------------------------------
    // Strict-path behavior probes: intive acceptance and per-message_type rejection
    // -----------------------------------------------------------------------

    /// Rewrite the size field and recompute + splice the SAID so byte-level
    /// surgery on a serialized event stays canonical and verifiable.
    /// Single-SAID recomputation — valid for icp probes only when d != i
    /// (`probe_icp` uses a basic prefix, so that holds).
    fn resaid(mut raw: Vec<u8>) -> Vec<u8> {
        let size = raw.len();
        let hex = format!("{size:06x}");
        raw[16..22].copy_from_slice(hex.as_bytes());
        let d_pos = raw.windows(5).position(|w| w == b"\"d\":\"").unwrap() + 5;
        let span = d_pos..d_pos + 44;
        let placeholder = DigestCode::Blake3_256.placeholder().unwrap();
        let mut scratch = raw.clone();
        scratch[span.clone()].copy_from_slice(placeholder.as_bytes());
        let computed = Saider::digest(DigestCode::Blake3_256, &scratch).unwrap();
        let qb64_said = computed.to_qb64();
        raw[span].copy_from_slice(qb64_said.as_bytes());
        raw
    }

    /// Double-SAID re-seal for same-code self-addressing icp/dip (`d == i`
    /// under Blake3-256): both the `d` and `i` spans are dummied in the
    /// scratch, the digest is computed once over that, then spliced into
    /// both. Valid only for same-code probes — the write path computes each
    /// said field under its own code, so `i == d` exactly when the codes
    /// coincide. Needed because [`resaid`] recomputes only `d`.
    fn resaid_double(mut raw: Vec<u8>) -> Vec<u8> {
        let size = raw.len();
        let hex = format!("{size:06x}");
        raw[16..22].copy_from_slice(hex.as_bytes());
        let d_pos = raw.windows(5).position(|w| w == b"\"d\":\"").unwrap() + 5;
        let i_pos = raw.windows(5).position(|w| w == b"\"i\":\"").unwrap() + 5;
        let d_span = d_pos..d_pos + 44;
        let i_span = i_pos..i_pos + 44;
        let placeholder = DigestCode::Blake3_256.placeholder().unwrap();
        let mut scratch = raw.clone();
        scratch[d_span.clone()].copy_from_slice(placeholder.as_bytes());
        scratch[i_span.clone()].copy_from_slice(placeholder.as_bytes());
        let computed = Saider::digest(DigestCode::Blake3_256, &scratch).unwrap();
        let qb64_said = computed.to_qb64();
        raw[d_span].copy_from_slice(qb64_said.as_bytes());
        raw[i_span].copy_from_slice(qb64_said.as_bytes());
        raw
    }

    /// Bug-probe #150: a SAID-valid rot carrying a `c` field must be
    /// rejected by BOTH read paths — the v1 rot grammar has no `c` slot.
    #[test]
    fn rot_with_config_field_is_rejected_by_both_paths() {
        let raw = probe_rot().serialize().unwrap().as_bytes().to_vec();
        let pos = raw.windows(5).position(|w| w == b",\"a\":").unwrap();
        let mut mutated = Vec::with_capacity(raw.len() + 7);
        mutated.extend_from_slice(&raw[..pos]);
        mutated.extend_from_slice(b",\"c\":[]");
        mutated.extend_from_slice(&raw[pos..]);
        let canonical = resaid(mutated);

        assert!(matches!(
            deserialize_rotation(&canonical, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(
                DeserializeError::NonCanonical { .. }
            ))
        ));
        assert!(matches!(
            reference::deserialize_rotation(&canonical),
            Err(CodecError::Deserialize(DeserializeError::UnexpectedField(
                "c"
            )))
        ));
    }

    /// #168: `probe_icp` renders `kt`/`nt`/`bt` all as hex strings. Flipping
    /// ONLY `bt` to the integer form yields a mixed event — `bt` integer, `kt`
    /// hex — which is not in keripy's output language (one `intive` flag per
    /// event). The strict parser must reject it as `MixedThresholdForms` on the
    /// first disagreeing simple-numeric field (`kt`).
    #[test]
    fn intive_bt_only_is_rejected_as_mixed_form() {
        let raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
        let pos = raw.windows(9).position(|w| w == b"\"bt\":\"0\",").unwrap();
        let mut mutated = Vec::with_capacity(raw.len());
        mutated.extend_from_slice(&raw[..pos]);
        mutated.extend_from_slice(b"\"bt\":0,");
        mutated.extend_from_slice(&raw[pos + 9..]);
        let canonical = resaid(mutated);
        assert!(matches!(
            deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Builder(BuilderError::MixedThresholdForms {
                field: "kt"
            }))
        ));
    }

    /// #171: icp TOAD is validated against the wire witness count at parse
    /// time (`Toad::exact` in `build_inception`), and the differential
    /// proptests `prop_assume!` that region away — so strict/reference
    /// agreement on REJECTING it needs its own deterministic probe. A
    /// SAID-valid icp with `bt` out of range (1 with no witnesses) must be
    /// rejected by BOTH read paths with the same typed payload.
    #[test]
    fn invalid_toad_icp_is_rejected_by_both_paths() {
        let raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
        let pos = raw.windows(9).position(|w| w == b"\"bt\":\"0\",").unwrap();
        let mut mutated = raw;
        mutated[pos + 6] = b'1';
        let canonical = resaid(mutated);

        assert!(
            matches!(
                deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Builder(BuilderError::Toad(
                    ToadError::OutOfRange {
                        toad: 1,
                        witnesses: 0
                    }
                )))
            ),
            "strict path must reject an out-of-range icp toad"
        );
        assert!(
            matches!(
                reference::deserialize_inception(&canonical),
                Err(CodecError::Builder(BuilderError::Toad(
                    ToadError::OutOfRange {
                        toad: 1,
                        witnesses: 0
                    }
                )))
            ),
            "reference path must reject an out-of-range icp toad with the same payload"
        );
    }

    /// Phase 3 (spine §3): the read path enforces the same signing-threshold
    /// well-formedness the builder enforces (`SigningThreshold::check_well_formed`
    /// via the shared `validate_threshold`). A SAID-valid icp whose `kt`
    /// exceeds its key count must be rejected by BOTH read paths with the
    /// builder's exact error payload.
    #[test]
    fn kt_exceeding_key_count_is_rejected_by_both_paths() {
        let raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
        let pos = raw.windows(9).position(|w| w == b"\"kt\":\"1\",").unwrap();
        let mut mutated = raw;
        mutated[pos + 6] = b'2'; // one key, kt = 2
        let canonical = resaid(mutated);

        assert!(
            matches!(
                deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Builder(
                    BuilderError::SigningThresholdOutOfRange {
                        field: "signing",
                        source: SigningThresholdError::ExceedsKeyCount {
                            required: 2,
                            key_count: 1
                        }
                    }
                ))
            ),
            "strict path must reject kt exceeding the key count"
        );
        assert!(
            matches!(
                reference::deserialize_inception(&canonical),
                Err(CodecError::Builder(
                    BuilderError::SigningThresholdOutOfRange {
                        field: "signing",
                        source: SigningThresholdError::ExceedsKeyCount {
                            required: 2,
                            key_count: 1
                        }
                    }
                ))
            ),
            "reference path must reject kt exceeding the key count with the same payload"
        );
    }

    /// Phase 3 (spine §3): a zero simple threshold requires no signatures —
    /// malformed regardless of key count, rejected at deserialize.
    #[test]
    fn kt_zero_is_rejected_at_deserialize() {
        let raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
        let pos = raw.windows(9).position(|w| w == b"\"kt\":\"1\",").unwrap();
        let mut mutated = raw;
        mutated[pos + 6] = b'0';
        let canonical = resaid(mutated);

        assert!(matches!(
            deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Builder(
                BuilderError::SigningThresholdOutOfRange {
                    field: "signing",
                    source: SigningThresholdError::BelowMinimum
                }
            ))
        ));
    }

    /// Phase 3 (spine §3): a weighted `kt` with more weights than keys is an
    /// arity mismatch the builder rejects; the read path must reject the same
    /// shape arriving over the wire. Built via `InceptionEvent::new` (which,
    /// unlike the builder, does not validate) and the writer, so the bytes are
    /// SAID-valid.
    #[test]
    fn weighted_kt_arity_above_key_count_is_rejected_at_deserialize() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer(), make_verfer()],
            threshold: weighted(vec![vec![(1, 2), (1, 2), (1, 2)]]),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();

        assert!(matches!(
            deserialize_inception(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Builder(
                BuilderError::SigningThresholdOutOfRange {
                    field: "signing",
                    source: SigningThresholdError::ExceedsKeyCount {
                        required: 3,
                        key_count: 2
                    }
                }
            ))
        ));
    }

    /// A weighted `kt` clause whose full weight sum is below one can never be
    /// satisfied; keripy `Tholder._processWeighted` rejects it, so both read
    /// paths must too (and with the builder's exact payload), or a decoded
    /// event would carry a threshold keripy refuses to construct.
    #[test]
    fn weighted_kt_clause_below_one_is_rejected_by_both_paths() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer(), make_verfer(), make_verfer()],
            threshold: weighted(vec![vec![(1, 1)], vec![(1, 2), (1, 3)]]),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let expected = |result| {
            matches!(
                result,
                Err(CodecError::Builder(
                    BuilderError::SigningThresholdOutOfRange {
                        field: "signing",
                        source: SigningThresholdError::UnsatisfiableClause { clause: 1 }
                    }
                ))
            )
        };
        assert!(expected(deserialize_inception(
            serialized.as_bytes(),
            crate::JsonLimits::new(4096, 64)
        )));
        assert!(expected(reference::deserialize_inception(
            serialized.as_bytes()
        )));
    }

    /// A `kt` weight above one (`"3/2"`) is not a keripy weight; both read
    /// paths reject it as `InvalidWeight` before any threshold check.
    #[test]
    fn weight_above_one_is_rejected_by_both_paths() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer(), make_verfer()],
            threshold: weighted(vec![vec![(1, 2), (1, 2)]]),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let raw = event.serialize().unwrap().as_bytes().to_vec();
        let needle = br#""kt":["1/2","1/2"]"#;
        let pos = raw.windows(needle.len()).position(|w| w == needle).unwrap();
        let mut mutated = raw;
        mutated[pos + 7] = b'3';
        mutated[pos + 9] = b'2';
        let canonical = resaid(mutated);
        let expected = WeightError::ExceedsOne {
            numerator: 3,
            denominator: 2,
        };
        let invalid_weight = |err: Option<CodecError>| match err {
            Some(CodecError::Deserialize(DeserializeError::InvalidWeight { field, source })) => {
                Some((field, source))
            }
            _ => None,
        };
        assert_eq!(
            invalid_weight(
                deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64)).err()
            ),
            Some(("kt", expected)),
            "strict path"
        );
        assert_eq!(
            invalid_weight(reference::deserialize_inception(&canonical).err()),
            Some(("kt", expected)),
            "reference path"
        );
    }

    /// Phase 3 (spine §3): `nt` must be well-formed against the next-key
    /// count (when next keys are committed), exactly as the builder enforces.
    #[test]
    fn nt_exceeding_next_key_count_is_rejected_at_deserialize() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(2), // one next key, nt = 2
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();

        assert!(matches!(
            deserialize_inception(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Builder(
                BuilderError::SigningThresholdOutOfRange {
                    field: "next signing",
                    source: SigningThresholdError::ExceedsKeyCount {
                        required: 2,
                        key_count: 1
                    }
                }
            ))
        ));
    }

    /// Phase 3 (spine §3): the same `kt` well-formedness applies to the
    /// rotation read path (`build_rotation`, shared by `rot` and `drt`).
    #[test]
    fn rot_kt_exceeding_key_count_is_rejected_at_deserialize() {
        let event = RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(2), // one key, kt = 2
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();

        assert!(matches!(
            deserialize_rotation(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Builder(
                BuilderError::SigningThresholdOutOfRange {
                    field: "signing",
                    source: SigningThresholdError::ExceedsKeyCount {
                        required: 2,
                        key_count: 1
                    }
                }
            ))
        ));
    }

    /// Phase 3 (spine §3): an abandonment rotation (no next keys, `nt` 0)
    /// stays accepted — the next-threshold check applies only when next keys
    /// are committed, exactly as in the builder.
    #[test]
    fn rot_with_no_next_keys_and_zero_nt_still_deserializes() {
        let event = RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![],
            next_threshold: SigningThreshold::Simple(0),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let serialized = event.serialize().unwrap();
        let deserialized =
            deserialize_rotation(serialized.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
        assert!(deserialized.next_keys().is_empty());
        assert_eq!(*deserialized.next_threshold(), SigningThreshold::Simple(0));
    }

    /// #168: mirror of `intive_bt_only_is_rejected_as_mixed_form` from the
    /// other side — flipping ONLY `kt` to integer while `bt` stays hex is
    /// equally a mixed event. The strict parser rejects it as
    /// `MixedThresholdForms` on `kt` (its integer form disagrees with the
    /// hex form inferred from `bt`).
    #[test]
    fn intive_kt_only_is_rejected_as_mixed_form() {
        let raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
        let pos = raw.windows(9).position(|w| w == b"\"kt\":\"1\",").unwrap();
        let mut mutated = Vec::with_capacity(raw.len());
        mutated.extend_from_slice(&raw[..pos]);
        mutated.extend_from_slice(b"\"kt\":1,");
        mutated.extend_from_slice(&raw[pos + 9..]);
        let canonical = resaid(mutated);
        assert!(matches!(
            deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Builder(BuilderError::MixedThresholdForms {
                field: "kt"
            }))
        ));
    }

    /// #168: an intive (`ThresholdForm::Integer`) inception renders `kt`/`nt`/
    /// `bt` as JSON integers; reading it back and re-serializing must reproduce
    /// the writer's own bytes exactly, and the parsed event must carry the
    /// `Integer` form. Built in-code via the builder (qb64 comes from the
    /// fixed-salt `MatterBuilder`, no pasted keripy literal); keripy-agreement
    /// on the real intive bytes is owned by the `keripy_parity::events` sweep.
    #[test]
    fn intive_icp_round_trips_byte_identically() {
        let built = InceptionBuilder::new()
            .keys(vec![make_verfer()])
            .threshold_form(ThresholdForm::Integer)
            .build()
            .expect("intive icp builds");
        let event = deserialize_event(built.as_bytes(), crate::JsonLimits::new(4096, 64))
            .expect("intive icp reads");
        assert!(matches!(
            &event,
            KeriEvent::Inception(icp) if icp.threshold_form() == ThresholdForm::Integer
        ));
        let re = event.serialize().expect("intive icp writes");
        assert_eq!(re.as_bytes(), built.as_bytes());
    }

    /// #168: same round-trip + form guarantee for an intive rotation, built
    /// in-code via the builder (no pasted keripy literal).
    #[test]
    fn intive_rot_round_trips_byte_identically() {
        let built = RotationBuilder::new()
            .prefix(make_prefixer())
            .prior_event_said(make_saider())
            .keys(vec![make_verfer()])
            .prior_witnesses(vec![])
            .threshold_form(ThresholdForm::Integer)
            .build()
            .expect("intive rot builds");
        let event = deserialize_event(built.as_bytes(), crate::JsonLimits::new(4096, 64))
            .expect("intive rot reads");
        assert!(matches!(
            &event,
            KeriEvent::Rotation(rot) if rot.threshold_form() == ThresholdForm::Integer
        ));
        let re = event.serialize().expect("intive rot writes");
        assert_eq!(re.as_bytes(), built.as_bytes());
    }

    /// #168 mixed-form rejection: an intive inception renders `kt`/`nt`/`bt`
    /// all as integers. Flipping only `bt` back to the hex-string form
    /// (`0` → `"0"`) yields a mixed event, which is not keripy output; after
    /// re-sealing the double-SAID the strict parser must reject it as
    /// `MixedThresholdForms` on `kt` (the first simple-numeric field whose
    /// integer form disagrees with `bt`'s inferred hex form). Built in-code
    /// (no pasted keripy literal).
    #[test]
    fn intive_fixture_bt_flipped_to_hex_is_rejected_as_mixed_form() {
        let built = InceptionBuilder::new()
            .keys(vec![make_verfer()])
            .threshold_form(ThresholdForm::Integer)
            .build()
            .expect("intive icp builds");
        let raw = built.as_bytes();
        let pos = raw
            .windows(7)
            .position(|w| w == b"\"bt\":0,")
            .expect("intive icp renders an integer bt");
        let mut mutated = Vec::with_capacity(raw.len() + 2);
        mutated.extend_from_slice(&raw[..pos]);
        mutated.extend_from_slice(b"\"bt\":\"0\",");
        mutated.extend_from_slice(&raw[pos + 7..]);
        let canonical = resaid_double(mutated);
        assert!(matches!(
            deserialize_event(&canonical, crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Builder(BuilderError::MixedThresholdForms {
                field: "kt"
            }))
        ));
    }

    #[test]
    fn deserialize_rotation_rejects_drt_bytes() {
        let drt = DelegatedRotationEvent::new_unchecked(probe_rot());
        let raw = drt.serialize().unwrap();
        assert!(matches!(
            deserialize_rotation(raw.as_bytes(), crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(DeserializeError::NonCanonical {
                expected: "rot",
                ..
            }))
        ));
    }

    #[test]
    fn deserialize_inception_rejects_dip_bytes() {
        let dip = DelegatedInceptionEvent::new_unchecked(probe_icp(), make_prefixer().into());
        let raw = dip.serialize().unwrap();
        assert!(matches!(
            deserialize_inception(raw.as_bytes(), crate::JsonLimits::new(4096, 64)),
            Err(CodecError::Deserialize(DeserializeError::NonCanonical {
                expected: "icp",
                ..
            }))
        ));
    }

    // -----------------------------------------------------------------------
    // Differential: strict canonical parser vs. the pre-#142 tolerant oracle
    // -----------------------------------------------------------------------

    mod differential {
        use super::super::reference;
        use super::*;
        use crate::event_strategies::{EventSpec, IcpSpec, IdSpec, IxnSpec, RotSpec, TholderSpec};
        use keri_events::{ProtocolGenusVersion, RotationRevision};
        use proptest::prelude::*;

        fn protocol_strategy() -> impl Strategy<Value = ProtocolGenusVersion> {
            prop_oneof![
                Just(ProtocolGenusVersion::Keri10),
                Just(ProtocolGenusVersion::Keri20)
            ]
        }

        fn revision_strategy() -> impl Strategy<Value = RotationRevision> {
            let traits = proptest::collection::vec(
                prop_oneof![
                    Just(ConfigTrait::EstOnly),
                    Just(ConfigTrait::DoNotDelegate),
                    Just(ConfigTrait::NoBackers),
                    Just(ConfigTrait::RegistrarBackers),
                    Just(ConfigTrait::NoRegistrarBackers),
                    Just(ConfigTrait::DelegateIsDelegator),
                ],
                0..=3,
            );
            prop_oneof![
                Just(RotationRevision::Keri10),
                traits.prop_map(|config| RotationRevision::Keri20 { config }),
            ]
        }

        /// `build_inception` now validates `bt` against the wire witness
        /// count via [`Toad::exact`] (icp/dip are read-time-validated;
        /// rotation stays [`Toad::from_wire`], unvalidated). The icp/dip
        /// differential strategies draw `bt` and the witness list
        /// independently, so an arbitrary draw is out of range far more
        /// often than not — filter to the domain `deserialize_inception`
        /// actually accepts.
        fn has_valid_toad(bt: u32, witness_count: usize) -> bool {
            Toad::exact(bt, witness_count).is_ok()
        }

        /// Phase 3: `deserialize_*` validates `kt` against the key count and
        /// `nt` against the next-key count (when next keys are committed) via
        /// the builder-shared `SigningThreshold::check_well_formed`. The
        /// strategies draw thresholds and key lists independently (arbitrary
        /// `u64` simple values vs 0..3-element key lists), so a filter would
        /// reject virtually every draw — instead REPAIR the drawn spec into
        /// the accepted domain: clamp a simple value into `1..=len(keys)`
        /// (seeding one key if the list is empty), drop empty weighted
        /// clauses (seeding one `1/1` clause if none remain), complete each
        /// clause whose weights sum below one with a `1/1` weight (the
        /// strategy's denominators divide 6, so the sum is exact in sixths),
        /// and grow the key list to the weighted arity so weighted coverage
        /// survives. The
        /// repaired spec is checked against the SUT's own
        /// `check_well_formed`, so drift between repair and validation fails
        /// the test rather than silently re-starving it.
        fn repair_threshold(spec: TholderSpec, keys: &mut Vec<[u8; 32]>) -> TholderSpec {
            let (simple, value, clauses) = spec;
            if keys.is_empty() {
                keys.push([0xA5; 32]);
            }
            let repaired = if simple {
                let max = u64::try_from(keys.len()).expect("bounded strategy key count");
                (true, value.clamp(1, max), clauses)
            } else {
                let mut kept: Vec<Vec<(u64, u64)>> = clauses
                    .into_iter()
                    .filter(|c| !c.is_empty())
                    .map(|mut clause| {
                        let sixths: u64 = clause.iter().map(|(num, den)| num * (6 / den)).sum();
                        if sixths < 6 {
                            clause.push((1, 1));
                        }
                        clause
                    })
                    .collect();
                if kept.is_empty() {
                    kept.push(vec![(1, 1)]);
                }
                let total: usize = kept.iter().map(Vec::len).sum();
                while keys.len() < total {
                    let tag = u8::try_from(keys.len()).expect("bounded weighted arity");
                    keys.push([tag; 32]);
                }
                (false, value, kept)
            };
            assert!(
                repaired
                    .clone()
                    .build()
                    .check_well_formed(keys.len())
                    .is_ok(),
                "repair must land in the domain check_well_formed accepts"
            );
            repaired
        }

        /// Repair both thresholds of an icp/dip spec (`kt` vs `k`, `nt` vs
        /// `n` — the latter only when next keys are committed, mirroring the
        /// read path's conditional).
        fn repair_icp_thresholds(spec: IcpSpec) -> IcpSpec {
            let (id, sn, said, mut keys, kt, mut next, nt, wits, bt, config, anchors) = spec;
            let signing = if id.0 {
                keys = vec![id.1];
                (true, 1, vec![])
            } else {
                repair_threshold(kt, &mut keys)
            };
            let next_signing = if next.is_empty() {
                nt
            } else {
                repair_threshold(nt, &mut next)
            };
            (
                id,
                sn,
                said,
                keys,
                signing,
                next,
                next_signing,
                wits,
                bt,
                config,
                anchors,
            )
        }

        /// [`repair_icp_thresholds`] for a rot/drt spec.
        fn repair_rot_thresholds(spec: RotSpec) -> RotSpec {
            let (id, sn, said, prior, mut keys, kt, mut next, nt, wits, bt, anchors) = spec;
            let signing = repair_threshold(kt, &mut keys);
            let next_signing = if next.is_empty() {
                nt
            } else {
                repair_threshold(nt, &mut next)
            };
            (
                id,
                sn,
                said,
                prior,
                keys,
                signing,
                next,
                next_signing,
                wits,
                bt,
                anchors,
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]

            #[test]
            fn icp_strict_equals_reference(spec in IcpSpec::strategy()) {
                prop_assume!(has_valid_toad(spec.8, spec.7.len()));
                let event = repair_icp_thresholds(spec).build();
                let bytes = event.serialize().unwrap();
                if let Err(expected) = keri_events::member_set::MemberSet::check_witnesses(event.witnesses(), "witnesses") {
                    prop_assert!(matches!(
                        deserialize_inception(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)),
                        Err(CodecError::Deserialize(DeserializeError::MemberSet(actual))) if actual == expected
                    ));
                    return Ok(());
                }
                let strict = deserialize_inception(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                let oracle = reference::deserialize_inception(bytes.as_bytes()).unwrap();
                let strict_bytes = strict.serialize().unwrap();
                let oracle_bytes = oracle.serialize().unwrap();
                prop_assert_eq!(strict_bytes.as_bytes(), oracle_bytes.as_bytes());
                prop_assert_eq!(strict_bytes.as_bytes(), bytes.as_bytes());
            }

            #[test]
            fn rot_strict_equals_reference(spec in RotSpec::strategy()) {
                let event = repair_rot_thresholds(spec).build();
                let bytes = event.serialize().unwrap();
                if let Err(expected) = keri_events::member_set::MemberSet::check_witness_deltas(
                    event.witness_removals(), event.witness_additions(),
                    "witness removals", "witness additions",
                ) {
                    prop_assert!(matches!(
                        deserialize_rotation(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)),
                        Err(CodecError::Deserialize(DeserializeError::MemberSet(actual))) if actual == expected
                    ));
                    return Ok(());
                }
                let strict = deserialize_rotation(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                let oracle = reference::deserialize_rotation(bytes.as_bytes()).unwrap();
                let strict_bytes = strict.serialize().unwrap();
                let oracle_bytes = oracle.serialize().unwrap();
                prop_assert_eq!(strict_bytes.as_bytes(), oracle_bytes.as_bytes());
                prop_assert_eq!(strict_bytes.as_bytes(), bytes.as_bytes());
            }

            #[test]
            fn ixn_strict_equals_reference(spec in IxnSpec::strategy()) {
                let event = spec.build();
                let bytes = event.serialize().unwrap();
                let strict = deserialize_interaction(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                let oracle = reference::deserialize_interaction(bytes.as_bytes()).unwrap();
                let strict_bytes = strict.serialize().unwrap();
                let oracle_bytes = oracle.serialize().unwrap();
                prop_assert_eq!(strict_bytes.as_bytes(), oracle_bytes.as_bytes());
                prop_assert_eq!(strict_bytes.as_bytes(), bytes.as_bytes());
            }

            #[test]
            fn dip_strict_equals_reference(mut spec in IcpSpec::strategy(), delegator in any::<IdSpec>()) {
                prop_assume!(has_valid_toad(spec.8, spec.7.len()));
                spec.0.0 = false;
                let dip = DelegatedInceptionEvent::new_unchecked(
                    repair_icp_thresholds(spec).build(),
                    delegator.build(),
                );
                let bytes = dip.serialize().unwrap();
                if let Err(expected) = keri_events::member_set::MemberSet::check_witnesses(dip.inception().witnesses(), "witnesses") {
                    prop_assert!(matches!(
                        deserialize_delegated_inception(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)),
                        Err(CodecError::Deserialize(DeserializeError::MemberSet(actual))) if actual == expected
                    ));
                    return Ok(());
                }
                let strict = deserialize_delegated_inception(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                let oracle = reference::deserialize_delegated_inception(bytes.as_bytes()).unwrap();
                let strict_bytes = strict.serialize().unwrap();
                let oracle_bytes = oracle.serialize().unwrap();
                prop_assert_eq!(strict_bytes.as_bytes(), oracle_bytes.as_bytes());
                prop_assert_eq!(strict_bytes.as_bytes(), bytes.as_bytes());
            }

            #[test]
            fn drt_strict_equals_reference(mut spec in RotSpec::strategy()) {
                spec.0.0 = false;
                let drt = DelegatedRotationEvent::new_unchecked(repair_rot_thresholds(spec).build());
                let bytes = drt.serialize().unwrap();
                if let Err(expected) = keri_events::member_set::MemberSet::check_witness_deltas(
                    drt.rotation().witness_removals(), drt.rotation().witness_additions(),
                    "witness removals", "witness additions",
                ) {
                    prop_assert!(matches!(
                        deserialize_delegated_rotation(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)),
                        Err(CodecError::Deserialize(DeserializeError::MemberSet(actual))) if actual == expected
                    ));
                    return Ok(());
                }
                let strict = deserialize_delegated_rotation(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                let oracle = reference::deserialize_delegated_rotation(bytes.as_bytes()).unwrap();
                let strict_bytes = strict.serialize().unwrap();
                let oracle_bytes = oracle.serialize().unwrap();
                prop_assert_eq!(strict_bytes.as_bytes(), oracle_bytes.as_bytes());
                prop_assert_eq!(strict_bytes.as_bytes(), bytes.as_bytes());
            }

            /// Both protocol versions round-trip: decode(encode(x))
            /// re-encodes to the same bytes, keeps the protocol version
            /// (and a KERI 2.00 rotation's `c`), and verifies the SAID the
            /// writer computed over the version-specific `v` field.
            #[test]
            fn icp_round_trips_in_both_protocol_versions(
                spec in IcpSpec::strategy(),
                protocol in protocol_strategy(),
            ) {
                prop_assume!(has_valid_toad(spec.8, spec.7.len()));
                let event = repair_icp_thresholds(spec).build().with_protocol(protocol);
                prop_assume!(keri_events::member_set::MemberSet::check_witnesses(event.witnesses(), "witnesses").is_ok());
                let bytes = event.serialize().unwrap();
                let decoded = deserialize_inception(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                prop_assert_eq!(decoded.protocol(), protocol);
                prop_assert_eq!(decoded.said(), bytes.said());
                let reencoded = decoded.serialize().unwrap();
                prop_assert_eq!(reencoded.as_bytes(), bytes.as_bytes());
            }

            #[test]
            fn rot_round_trips_in_both_protocol_versions(
                spec in RotSpec::strategy(),
                revision in revision_strategy(),
            ) {
                let event = repair_rot_thresholds(spec).build().with_revision(revision.clone());
                prop_assume!(keri_events::member_set::MemberSet::check_witness_deltas(
                    event.witness_removals(), event.witness_additions(),
                    "witness removals", "witness additions",
                ).is_ok());
                let bytes = event.serialize().unwrap();
                let decoded = deserialize_rotation(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                prop_assert_eq!(decoded.revision(), &revision);
                prop_assert_eq!(decoded.said(), bytes.said());
                let reencoded = decoded.serialize().unwrap();
                prop_assert_eq!(reencoded.as_bytes(), bytes.as_bytes());
            }

            #[test]
            fn ixn_round_trips_in_both_protocol_versions(
                spec in IxnSpec::strategy(),
                protocol in protocol_strategy(),
            ) {
                let event = spec.build().with_protocol(protocol);
                let bytes = event.serialize().unwrap();
                let decoded = deserialize_interaction(bytes.as_bytes(), crate::JsonLimits::new(4096, 64)).unwrap();
                prop_assert_eq!(decoded.protocol(), protocol);
                prop_assert_eq!(decoded.said(), bytes.said());
                let reencoded = decoded.serialize().unwrap();
                prop_assert_eq!(reencoded.as_bytes(), bytes.as_bytes());
            }

            /// Strict acceptance is a subset of tolerant acceptance: any
            /// single-byte mutation the strict parser accepts, the reference
            /// oracle must also accept — and both must see the same event.
            #[test]
            fn strict_acceptance_is_subset_of_reference(
                spec in IxnSpec::strategy(),
                idx in any::<prop::sample::Index>(),
                byte in any::<u8>(),
            ) {
                let event = spec.build();
                let bytes = event.serialize().unwrap();
                let mut mutated = bytes.as_bytes().to_vec();
                let i = idx.index(mutated.len());
                mutated[i] = byte;
                if let Ok(strict) = deserialize_interaction(&mutated, crate::JsonLimits::new(4096, 64)) {
                    let oracle = reference::deserialize_interaction(&mutated);
                    prop_assert!(
                        oracle.is_ok(),
                        "strict accepted a mutation the tolerant oracle rejects"
                    );
                    let strict_bytes = strict.serialize().unwrap();
                    let oracle_bytes = oracle.unwrap().serialize().unwrap();
                    prop_assert_eq!(strict_bytes.as_bytes(), oracle_bytes.as_bytes());
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Deterministic per-variant coverage matrix (#142, Task 15).
    //
    // The `differential` proptests above hit enum variants by RANDOM draw.
    // This module pins EVERY variant and EVERY SAID branch explicitly, once,
    // deterministically: each builds a canonical serialized event embedding
    // exactly one variant, then asserts strict == oracle == original-bytes
    // AND pattern-matches the specific parsed arm. This is the guaranteed
    // complement to the probabilistic differential suite.
    // -----------------------------------------------------------------------
    mod variant_matrix {
        use super::super::reference;
        use super::*;

        // Per-message_type equivalence helpers: assert strict accepts, oracle accepts,
        // and both re-serialize to each other and to the original bytes.
        // Return the strict-parsed event so the caller can pin its variant.

        fn ixn_strict_eq_oracle(bytes: &[u8]) -> InteractionEvent<'static> {
            let strict = deserialize_interaction(bytes, crate::JsonLimits::new(4096, 64))
                .expect("strict must accept");
            let oracle = reference::deserialize_interaction(bytes).expect("oracle must accept");
            let sb = strict.serialize().unwrap();
            let ob = oracle.serialize().unwrap();
            assert_eq!(sb.as_bytes(), ob.as_bytes(), "strict vs oracle divergence");
            assert_eq!(
                sb.as_bytes(),
                bytes,
                "re-serialization must reproduce original"
            );
            strict.into_static()
        }

        fn icp_strict_eq_oracle(bytes: &[u8]) -> InceptionEvent<'static> {
            let strict = deserialize_inception(bytes, crate::JsonLimits::new(4096, 64))
                .expect("strict must accept");
            let oracle = reference::deserialize_inception(bytes).expect("oracle must accept");
            let sb = strict.serialize().unwrap();
            let ob = oracle.serialize().unwrap();
            assert_eq!(sb.as_bytes(), ob.as_bytes(), "strict vs oracle divergence");
            assert_eq!(
                sb.as_bytes(),
                bytes,
                "re-serialization must reproduce original"
            );
            strict.into_static()
        }

        fn ixn_with_anchor(seal: Seal<'static>) -> Vec<u8> {
            let event = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(2),
                make_saider(),
                make_saider(),
                vec![seal],
            );
            event.serialize().unwrap().as_bytes().to_vec()
        }

        fn icp_with_kt(kt: SigningThreshold, key_count: usize) -> Vec<u8> {
            let keys: Vec<VerifyingKey<'static>> = (0..key_count).map(|_| make_verfer()).collect();
            let event = InceptionEvent::new_unchecked(InceptionFields {
                prefix: Identifier::SelfAddressing(make_saider()),
                sn: Number::new(0),
                said: make_saider(),
                keys,
                threshold: kt,
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![],
                witness_threshold: Toad::exact(0, 0).unwrap(),
                config: vec![],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            });
            event.serialize().unwrap().as_bytes().to_vec()
        }

        // -------------------------------------------------------------------
        // Matrix A — every `ParsedSeal` / `seal_from_parsed` arm (all 8),
        // driven through the ixn `a` array, one deterministic seal per test.
        // -------------------------------------------------------------------

        #[test]
        fn seal_digest_variant_is_pinned() {
            let bytes = ixn_with_anchor(Seal::Digest { d: make_saider() });
            let strict = ixn_strict_eq_oracle(&bytes);
            assert!(matches!(strict.anchors()[0], Seal::Digest { .. }));
        }

        #[test]
        fn seal_root_variant_is_pinned() {
            let bytes = ixn_with_anchor(Seal::Root { rd: make_saider() });
            let strict = ixn_strict_eq_oracle(&bytes);
            assert!(matches!(strict.anchors()[0], Seal::Root { .. }));
        }

        #[test]
        fn seal_source_variant_is_pinned() {
            let bytes = ixn_with_anchor(Seal::Source {
                s: Number::new(5),
                d: make_saider(),
            });
            let strict = ixn_strict_eq_oracle(&bytes);
            let Seal::Source { s, .. } = &strict.anchors()[0] else {
                unreachable!("expected Source seal")
            };
            assert_eq!(s.value(), 5);
        }

        #[test]
        fn seal_event_variant_is_pinned() {
            let bytes = ixn_with_anchor(Seal::Event {
                i: Identifier::Basic(make_prefixer()),
                s: Number::new(0xff),
                d: make_saider(),
            });
            let strict = ixn_strict_eq_oracle(&bytes);
            let Seal::Event { s, .. } = &strict.anchors()[0] else {
                unreachable!("expected Event seal")
            };
            assert_eq!(s.value(), 0xff);
        }

        #[test]
        fn seal_last_variant_is_pinned() {
            let bytes = ixn_with_anchor(Seal::Last {
                i: Identifier::Basic(make_prefixer()),
            });
            let strict = ixn_strict_eq_oracle(&bytes);
            assert!(matches!(strict.anchors()[0], Seal::Last { .. }));
        }

        #[test]
        fn seal_back_variant_is_pinned() {
            let bytes = ixn_with_anchor(Seal::Back {
                bi: make_prefixer(),
                d: make_saider(),
            });
            let strict = ixn_strict_eq_oracle(&bytes);
            assert!(matches!(strict.anchors()[0], Seal::Back { .. }));
        }

        #[test]
        fn seal_kind_variant_is_pinned() {
            let bytes = ixn_with_anchor(Seal::Kind {
                t: make_verser(),
                d: make_saider(),
            });
            let strict = ixn_strict_eq_oracle(&bytes);
            assert!(matches!(strict.anchors()[0], Seal::Kind { .. }));
        }

        #[test]
        fn seal_opaque_variant_is_pinned() {
            let raw = "{\"purpose\":\"demo\",\"nested\":{\"n\":[1,null,true]}}";
            let bytes = ixn_with_anchor(Seal::Opaque(OpaqueSeal::verbatim(raw.to_owned())));
            let strict = ixn_strict_eq_oracle(&bytes);
            let Seal::Opaque(opaque) = &strict.anchors()[0] else {
                unreachable!("expected Opaque seal")
            };
            assert_eq!(opaque.as_str(), raw);
        }

        #[test]
        fn signed_interaction_rejects_ambiguous_opaque_anchor_keys() {
            // The writer rejects ambiguous anchors, so the wire bytes are
            // forged: serialize a same-length distinct-key template, splice
            // the duplicate-key payload over it, and re-seal the SAID.
            for (template, raw) in [
                (r#"{"x":1,"y":2}"#, r#"{"x":1,"x":2}"#),
                (r#"{"x":1,"\u0079":2}"#, r#"{"x":1,"\u0078":2}"#),
                (r#"{"child":{"x":1,"y":2}}"#, r#"{"child":{"x":1,"x":2}}"#),
            ] {
                assert_eq!(template.len(), raw.len());
                let mut bytes =
                    ixn_with_anchor(Seal::Opaque(OpaqueSeal::verbatim(template.to_owned())));
                let at = bytes
                    .windows(template.len())
                    .position(|w| w == template.as_bytes())
                    .unwrap();
                bytes[at..at + raw.len()].copy_from_slice(raw.as_bytes());
                let sealed = resaid(bytes);
                assert!(
                    matches!(
                        deserialize_interaction(&sealed, crate::JsonLimits::new(4096, 64)),
                        Err(CodecError::Deserialize(DeserializeError::InvalidAnchor {
                            source: crate::error::OpaqueScanError::DuplicateKey { .. },
                            ..
                        }))
                    ),
                    "signed interaction accepted ambiguous anchor: {raw}"
                );
            }
        }

        #[test]
        fn signed_interaction_preserves_opaque_anchor_large_json_integer() {
            let raw = format!("{{\"n\":1{}}}", "0".repeat(400));
            let bytes = ixn_with_anchor(Seal::Opaque(OpaqueSeal::verbatim(raw.clone())));
            let parsed = deserialize_interaction(&bytes, crate::JsonLimits::new(4096, 64)).unwrap();
            let Seal::Opaque(anchor) = &parsed.anchors()[0] else {
                unreachable!("large-integer anchor was not opaque")
            };
            assert_eq!(anchor.as_str(), raw);
        }

        /// A codex-SHAPED seal whose primitive fails to parse is an error,
        /// not an opaque fallback: `{"d":"!..."}` still parses as a codex
        /// SHAPE at the scanner layer (the digest is a well-formed JSON
        /// string), so the primitive failure surfaces from the conversion
        /// layer (`seal_from_parsed`) — never as an `Opaque` success.
        #[test]
        fn codex_shaped_seal_with_bad_primitive_errors() {
            let good = ixn_with_anchor(Seal::Digest { d: make_saider() });
            // Find the anchor array first, then corrupt the digest INSIDE it
            // (the event's own `d` field appears earlier and must stay valid).
            let a_pos = good.windows(5).position(|w| w == b"\"a\":[").unwrap();
            let d_rel = good[a_pos..]
                .windows(6)
                .position(|w| w == b"\"d\":\"E")
                .unwrap();
            let mut mutated = good;
            mutated[a_pos + d_rel + 5] = b'!';
            let resealed = resaid(mutated);
            assert!(matches!(
                deserialize_interaction(&resealed, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Deserialize(
                    DeserializeError::UnparseablePrimitive { .. }
                        | DeserializeError::InvalidPrimitive { .. }
                ))
            ));
        }

        /// A codex key SET whose values are not all JSON strings is a shape
        /// mismatch, not a typed seal: both paths must capture it verbatim
        /// as `Opaque` (strict: `string()` fails and the scanner rewinds;
        /// oracle: typed branches require string values).
        #[test]
        fn mistyped_codex_key_sets_are_opaque_on_both_paths() {
            let d = qb64(&make_saider());
            let cases = [
                "{\"bi\":123}".to_owned(),
                format!("{{\"bi\":123,\"d\":\"{d}\"}}"),
                "{\"d\":5}".to_owned(),
            ];
            for raw in cases {
                let bytes = ixn_with_anchor(Seal::Opaque(OpaqueSeal::verbatim(raw.clone())));
                let strict = ixn_strict_eq_oracle(&bytes);
                let Seal::Opaque(opaque) = &strict.anchors()[0] else {
                    unreachable!("expected Opaque seal for {raw}")
                };
                assert_eq!(opaque.as_str(), raw);
            }
        }

        /// A Kind-SHAPED anchor (all-string `t`+`d`) whose `t` is not a
        /// valid Verser shape-matches on BOTH paths and then errors in
        /// conversion on field `t` — documented policy: no opaque fallback
        /// for a shape-matched seal with an invalid primitive.
        #[test]
        fn kind_shaped_anchor_with_invalid_verser_errors_on_both_paths() {
            let d = qb64(&make_saider());
            let raw = format!("{{\"t\":\"icp\",\"d\":\"{d}\"}}");
            let bytes = ixn_with_anchor(Seal::Opaque(OpaqueSeal::verbatim(raw)));
            assert!(matches!(
                deserialize_interaction(&bytes, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Deserialize(
                    DeserializeError::UnparseablePrimitive { field: "t", .. }
                        | DeserializeError::InvalidPrimitive { field: "t", .. }
                ))
            ));
            assert!(matches!(
                reference::deserialize_interaction(&bytes),
                Err(CodecError::Deserialize(
                    DeserializeError::UnparseablePrimitive { field: "t", .. }
                        | DeserializeError::InvalidPrimitive { field: "t", .. }
                ))
            ));
        }

        // -------------------------------------------------------------------
        // Matrix B — Identifier prefix + SAID single/double, both branches
        // of the digestive-code gate in `ParsedIcp::verify_said` (`i` is
        // dummied and verified iff its code is digestive).
        // -------------------------------------------------------------------

        /// Splice a genuine basic-derivation prefix into the `i` field of a
        /// canonical icp, then re-SAID single-SAID (only `d` placeholdered).
        /// The write path emits `i` under the prefix's own code — a basic
        /// prefix serializes verbatim — so only the self-addressing shape is
        /// reachable through the builder; byte surgery constructs the basic
        /// shape, and `super::resaid` recomputes the single-SAID form.
        fn splice_basic_prefix_icp() -> Vec<u8> {
            let mut raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
            // A basic Ed25519 prefix is 44 qb64 chars, exactly the width of a
            // Blake3_256 SAID, so the `i` span width is preserved.
            let basic = make_prefixer().to_qb64();
            assert_eq!(basic.len(), 44, "basic prefix must be 44 qb64 chars");
            let i_key = raw.windows(6).position(|w| w == b",\"i\":\"").unwrap();
            let i_val = i_key + 6;
            raw[i_val..i_val + 44].copy_from_slice(basic.as_bytes());
            super::resaid(raw)
        }

        /// single-SAID (d != i): a basic-derivation prefix. Exercises the
        /// non-digestive (FALSE) branch of `ParsedIcp::verify_said` (only `d`
        /// placeholdered).
        ///
        /// The write path serializes a basic prefix verbatim (single-SAID),
        /// so this asserts that strict and oracle build the SAME event
        /// (identical re-serialization to each other), plus the Basic-prefix
        /// arm.
        #[test]
        fn identifier_basic_single_said_is_pinned() {
            let bytes = splice_basic_prefix_icp();
            let strict = deserialize_inception(&bytes, crate::JsonLimits::new(4096, 64))
                .expect("strict must accept");
            let oracle = reference::deserialize_inception(&bytes).expect("oracle must accept");
            let sb = strict.serialize().unwrap();
            let ob = oracle.serialize().unwrap();
            assert_eq!(sb.as_bytes(), ob.as_bytes(), "strict vs oracle divergence");
            assert!(matches!(strict.prefix(), Identifier::Basic(_)));
            // d != i for a basic prefix: the SAID and the prefix differ.
            let said_qb64 = qb64(strict.said());
            let prefix_qb64 = identifier_qb64(strict.prefix());
            assert_ne!(said_qb64, prefix_qb64, "basic prefix must differ from SAID");
        }

        /// double-SAID (d == i): a self-addressing inception where prefix ==
        /// said, produced by the write path's `InceptionBuilder`. Exercises
        /// the digestive (TRUE) branch of `ParsedIcp::verify_said` (both `d`
        /// and `i` placeholdered under the same code) — today hit only by
        /// chance in the differential.
        #[test]
        fn identifier_self_addressing_double_said_is_pinned() {
            use crate::builder::icp::InceptionBuilder;

            let built = InceptionBuilder::new()
                .keys(vec![make_verfer()])
                .build()
                .unwrap();
            let bytes = built.as_bytes().to_vec();
            let strict = icp_strict_eq_oracle(&bytes);
            assert!(matches!(strict.prefix(), Identifier::SelfAddressing(_)));
            assert_eq!(
                strict.prefix().as_saider().unwrap().raw(),
                strict.said().raw(),
                "self-addressing prefix raw bytes must equal SAID raw bytes"
            );
        }

        /// A SAID-valid dip with a basic prefix is rejected after the SAID
        /// check: delegated identifiers require a digestive prefix.
        #[test]
        fn dip_basic_single_said_is_rejected() {
            let dip = DelegatedInceptionEvent::new_unchecked(probe_icp(), make_prefixer().into());
            let mut raw = dip.serialize().unwrap().as_bytes().to_vec();
            let basic = make_prefixer().to_qb64();
            let i_key = raw.windows(6).position(|w| w == b",\"i\":\"").unwrap();
            let i_val = i_key + 6;
            raw[i_val..i_val + 44].copy_from_slice(basic.as_bytes());
            let bytes = super::resaid(raw);

            assert!(matches!(
                deserialize_delegated_inception(&bytes, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Deserialize(DeserializeError::DelegatedPrefix(
                    DelegatedPrefixError
                )))
            ));
        }

        // -------------------------------------------------------------------
        // Matrix C — every `ParsedTholder` rendering through kt.
        // -------------------------------------------------------------------

        #[test]
        fn tholder_simple_one_is_pinned() {
            let bytes = icp_with_kt(SigningThreshold::Simple(1), 1);
            // kt renders as hex: 1 -> "1".
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["kt"].as_str().unwrap(), "1");
            let strict = icp_strict_eq_oracle(&bytes);
            assert_eq!(*strict.threshold(), SigningThreshold::Simple(1));
        }

        #[test]
        fn tholder_simple_ten_renders_hex_not_decimal() {
            let bytes = icp_with_kt(SigningThreshold::Simple(10), 10);
            // Hex-not-decimal: 10 -> "a", never "10".
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["kt"].as_str().unwrap(), "a");
            let strict = icp_strict_eq_oracle(&bytes);
            assert_eq!(*strict.threshold(), SigningThreshold::Simple(10));
        }

        #[test]
        fn tholder_weighted_single_clause_is_flat_array() {
            let expected = weighted(vec![vec![(1, 2), (1, 2)]]);
            let bytes = icp_with_kt(expected.clone(), 2);
            // Single clause flattens to a flat array of fraction strings.
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            let kt = json["kt"].as_array().expect("kt flat array");
            assert_eq!(kt[0].as_str().unwrap(), "1/2");
            assert_eq!(kt[1].as_str().unwrap(), "1/2");
            let strict = icp_strict_eq_oracle(&bytes);
            assert_eq!(*strict.threshold(), expected);
        }

        #[test]
        fn tholder_weighted_multi_clause_is_nested_array() {
            let expected = weighted(vec![vec![(1, 2), (1, 2)], vec![(1, 1)]]);
            let bytes = icp_with_kt(expected.clone(), 3);
            // Multi-clause stays a nested array of arrays.
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            let kt = json["kt"].as_array().expect("kt nested array");
            assert!(kt[0].is_array(), "first clause is a nested array");
            assert!(kt[1].is_array(), "second clause is a nested array");
            let strict = icp_strict_eq_oracle(&bytes);
            assert_eq!(*strict.threshold(), expected);
        }

        // -------------------------------------------------------------------
        // Matrix D — `ParsedCount::Hex` through a non-trivial bt.
        // (intive `bt` Number is covered by `intive_integer_bt_is_accepted`.)
        // -------------------------------------------------------------------

        #[test]
        fn count_hex_bt_ten_renders_hex_and_roundtrips() {
            // Toad::exact requires a governing witness set of exactly 10 for
            // bt=10 to be in range; the read path now validates this at
            // `build_inception`, so the wire witness count must agree.
            let event = InceptionEvent::new_unchecked(InceptionFields {
                prefix: Identifier::SelfAddressing(make_saider()),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: (0..10)
                    .map(|tag| {
                        BasicPrefix::from_matter(
                            MatterBuilder::new()
                                .with_code(VerKeyCode::Ed25519N)
                                .with_raw(Cow::<[u8]>::Owned(vec![tag; 32]))
                                .unwrap()
                                .build()
                                .unwrap(),
                        )
                    })
                    .collect(),
                witness_threshold: Toad::exact(10, 10).unwrap(),
                config: vec![],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            });
            let bytes = event.serialize().unwrap().as_bytes().to_vec();
            // bt renders as hex: 10 -> "a".
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["bt"].as_str().unwrap(), "a");
            let strict = icp_strict_eq_oracle(&bytes);
            assert_eq!(strict.witness_threshold().value(), 10);
        }

        // -------------------------------------------------------------------
        // Matrix E — `config_from_parsed` for both known codes.
        // -------------------------------------------------------------------

        /// Extends the pre-existing `roundtrip_config_traits` with oracle equivalence.
        #[test]
        fn config_both_known_codes_are_pinned() {
            let event = InceptionEvent::new_unchecked(InceptionFields {
                prefix: make_prefixer().into(),
                sn: Number::new(0),
                said: make_saider(),
                keys: vec![make_verfer()],
                threshold: SigningThreshold::Simple(1),
                next_keys: vec![make_diger()],
                next_threshold: SigningThreshold::Simple(1),
                witnesses: vec![],
                witness_threshold: Toad::exact(0, 0).unwrap(),
                config: vec![ConfigTrait::EstOnly, ConfigTrait::DoNotDelegate],
                anchors: vec![],
                threshold_form: ThresholdForm::HexString,
            });
            let bytes = event.serialize().unwrap().as_bytes().to_vec();
            let strict = icp_strict_eq_oracle(&bytes);
            assert_eq!(
                strict.config(),
                [ConfigTrait::EstOnly, ConfigTrait::DoNotDelegate]
            );
        }

        // -------------------------------------------------------------------
        // Matrix F — `deserialize_event` message_type dispatch, all 5 arms.
        // -------------------------------------------------------------------

        /// Extends `deserialize_event_dispatches_icp` with byte-reproduction of the original.
        #[test]
        fn dispatch_icp_arm_is_pinned() {
            let bytes = KeriEvent::Inception(probe_icp())
                .serialize()
                .unwrap()
                .as_bytes()
                .to_vec();
            let event = deserialize_event(&bytes, crate::JsonLimits::new(4096, 64)).unwrap();
            assert!(matches!(event, KeriEvent::Inception(_)));
            let re = event.serialize().unwrap();
            assert_eq!(re.as_bytes(), bytes, "dispatch re-serializes to original");
        }

        /// Extends `deserialize_event_dispatches_rot` with byte-reproduction of the original.
        #[test]
        fn dispatch_rot_arm_is_pinned() {
            let bytes = KeriEvent::Rotation(probe_rot())
                .serialize()
                .unwrap()
                .as_bytes()
                .to_vec();
            let event = deserialize_event(&bytes, crate::JsonLimits::new(4096, 64)).unwrap();
            assert!(matches!(event, KeriEvent::Rotation(_)));
            let re = event.serialize().unwrap();
            assert_eq!(re.as_bytes(), bytes, "dispatch re-serializes to original");
        }

        /// Extends `deserialize_event_dispatches_ixn` with byte-reproduction of the original.
        #[test]
        fn dispatch_ixn_arm_is_pinned() {
            let ixn = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(1),
                make_saider(),
                make_saider(),
                vec![],
            );
            let bytes = KeriEvent::Interaction(ixn)
                .serialize()
                .unwrap()
                .as_bytes()
                .to_vec();
            let event = deserialize_event(&bytes, crate::JsonLimits::new(4096, 64)).unwrap();
            assert!(matches!(event, KeriEvent::Interaction(_)));
            let re = event.serialize().unwrap();
            assert_eq!(re.as_bytes(), bytes, "dispatch re-serializes to original");
        }

        #[test]
        fn dispatch_dip_arm_is_pinned() {
            let dip = DelegatedInceptionEvent::new_unchecked(
                InceptionEvent::new_unchecked(InceptionFields {
                    prefix: Identifier::SelfAddressing(make_saider()),
                    sn: Number::new(0),
                    said: make_saider(),
                    keys: vec![make_verfer()],
                    threshold: SigningThreshold::Simple(1),
                    next_keys: vec![make_diger()],
                    next_threshold: SigningThreshold::Simple(1),
                    witnesses: vec![],
                    witness_threshold: Toad::exact(0, 0).unwrap(),
                    config: vec![],
                    anchors: vec![],
                    threshold_form: ThresholdForm::HexString,
                }),
                make_prefixer().into(),
            );
            let bytes = KeriEvent::DelegatedInception(dip)
                .serialize()
                .unwrap()
                .as_bytes()
                .to_vec();
            let event = deserialize_event(&bytes, crate::JsonLimits::new(4096, 64)).unwrap();
            assert!(matches!(event, KeriEvent::DelegatedInception(_)));
            let re = event.serialize().unwrap();
            assert_eq!(re.as_bytes(), bytes, "dispatch re-serializes to original");
        }

        #[test]
        fn dispatch_drt_arm_is_pinned() {
            let drt = DelegatedRotationEvent::new_unchecked(RotationEvent::new_unchecked(
                RotationFields {
                    prefix: Identifier::SelfAddressing(make_saider()),
                    sn: Number::new(1),
                    said: make_saider(),
                    prior_event_said: make_saider(),
                    keys: vec![make_verfer()],
                    threshold: SigningThreshold::Simple(1),
                    next_keys: vec![make_diger()],
                    next_threshold: SigningThreshold::Simple(1),
                    witness_additions: vec![],
                    witness_removals: vec![],
                    witness_threshold: Toad::from_wire(0),
                    anchors: vec![],
                    threshold_form: ThresholdForm::HexString,
                },
            ));
            let bytes = KeriEvent::DelegatedRotation(drt)
                .serialize()
                .unwrap()
                .as_bytes()
                .to_vec();
            let event = deserialize_event(&bytes, crate::JsonLimits::new(4096, 64)).unwrap();
            assert!(matches!(event, KeriEvent::DelegatedRotation(_)));
            let re = event.serialize().unwrap();
            assert_eq!(re.as_bytes(), bytes, "dispatch re-serializes to original");
        }

        // -------------------------------------------------------------------
        // Matrix G — reachability of each read-path error variant.
        //
        // Invariant of the #142 rewrite: the STRICT read path never returns
        // `MissingField` — in the fixed canonical grammar a missing/absent
        // field is a `NonCanonical` (the grammar expected a literal at that
        // byte). `MissingField` is now oracle-only. `InternalError::EventLayout`
        // and `VersionError::FieldOverflow` (via `VersionGrammarError::Version`)
        // are internal / write-path signals, not reachable from untrusted read
        // input, so they are NOT probed here.
        // -------------------------------------------------------------------

        /// `NonCanonical`: a reordered field name (same length keeps the size
        /// field consistent) through a public `deserialize_*` entry point.
        #[test]
        fn error_non_canonical_from_reordered_field() {
            let mut bytes = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(3),
                make_saider(),
                make_saider(),
                vec![],
            )
            .serialize()
            .unwrap()
            .as_bytes()
            .to_vec();
            // Swap the `"s"` and `"p"` key names (equal length).
            let s_pos = bytes.windows(5).position(|w| w == b",\"s\":").unwrap();
            let p_pos = bytes.windows(5).position(|w| w == b",\"p\":").unwrap();
            bytes[s_pos + 2] = b'p';
            bytes[p_pos + 2] = b's';
            assert!(matches!(
                deserialize_interaction(&bytes, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Deserialize(
                    DeserializeError::NonCanonical { .. }
                ))
            ));
        }

        /// The strict read path returns `NonCanonical`, NOT `MissingField`,
        /// when a field is deleted: the grammar expected a literal at that
        /// byte offset. This is the distinguishing property of the rewrite.
        #[test]
        fn field_deletion_is_non_canonical_never_missing_field() {
            let bytes = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(3),
                make_saider(),
                make_saider(),
                vec![],
            )
            .serialize()
            .unwrap()
            .as_bytes()
            .to_vec();
            // Delete the `,"p":"..."` field entirely (find `,"p":"` .. next `"`).
            let p_key = bytes.windows(6).position(|w| w == b",\"p\":\"").unwrap();
            let val_start = p_key + 6;
            let val_end =
                val_start + bytes[val_start..].iter().position(|b| *b == b'"').unwrap() + 1;
            let mut mutated = Vec::new();
            mutated.extend_from_slice(&bytes[..p_key]);
            mutated.extend_from_slice(&bytes[val_end..]);
            // Fix the version-string size field so the length check passes and
            // the grammar itself is what rejects the missing field — otherwise
            // `InvalidVersionString` (the length lie) would fire first.
            let hex = format!("{:06x}", mutated.len());
            mutated[16..22].copy_from_slice(hex.as_bytes());
            let Err(err) = deserialize_interaction(&mutated, crate::JsonLimits::new(4096, 64))
            else {
                unreachable!("field deletion must not deserialize")
            };
            assert!(
                matches!(
                    err,
                    CodecError::Deserialize(DeserializeError::NonCanonical { .. })
                ),
                "strict deletion must be NonCanonical, got {err:?}"
            );
            assert!(
                !matches!(
                    err,
                    CodecError::Deserialize(DeserializeError::MissingField(_))
                ),
                "strict read path must never return MissingField"
            );
        }

        /// `InvalidVersionString`: a non-JSON serialization kind in the
        /// version string. `deserialize_*_rejects_length_mismatched_raw`
        /// already pins the length-mismatch route; this pins the wrong-kind
        /// route through the strict path.
        #[test]
        fn error_invalid_version_string_wrong_kind() {
            let mut mutated = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(1),
                make_saider(),
                make_saider(),
                vec![],
            )
            .serialize()
            .unwrap()
            .as_bytes()
            .to_vec();
            // The version string `KERI10JSON......_` starts at raw offset 6
            // (after `{"v":"`), so its kind field sits at raw bytes 12..16.
            // Overwrite `JSON` with `CBOR` — a different, valid serialization
            // kind. Length is unchanged, so the version string still parses
            // and the size check still passes; the kind check is what fires.
            // (This test previously overwrote bytes 6..10 — the protocol
            // field — and passed only because unknown-protocol shared the
            // same error variant before #spine-1 split it out.)
            mutated[12..16].copy_from_slice(b"CBOR");
            assert!(
                matches!(
                    deserialize_interaction(&mutated, crate::JsonLimits::new(4096, 64)),
                    Err(CodecError::Version(
                        VersionGrammarError::InvalidVersionString(_)
                    ))
                ),
                "wrong version-string kind must be InvalidVersionString"
            );
        }

        /// `SaidMismatch`: `tampered_said_fails_verification` already pins
        /// this for icp via the strict path. Re-assert here for ixn to keep
        /// the map complete (tamper a byte OUTSIDE the SAID span — the `s`
        /// value — so the SAID no longer matches).
        #[test]
        fn error_said_mismatch_on_tampered_field() {
            let mut mutated = InteractionEvent::new(
                make_prefixer().into(),
                Number::new(1),
                make_saider(),
                make_saider(),
                vec![],
            )
            .serialize()
            .unwrap()
            .as_bytes()
            .to_vec();
            // Replace sn value "1" with "2": same length, SAID span untouched.
            let pos = mutated
                .windows(8)
                .position(|w| w == b",\"s\":\"1\"")
                .unwrap();
            mutated[pos + 6] = b'2';
            assert!(matches!(
                deserialize_interaction(&mutated, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Said(SaidError::SaidMismatch { .. }))
            ));
        }

        /// `UnknownMessageType` at the public dispatch layer (`deserialize_event`,
        /// behind `KeriEvent::deserialize`): an unknown
        /// (but correctly-lengthed) message type code. `codec/event.rs::unknown_message_type_is_typed`
        /// pins the parse layer; this pins the public dispatch layer.
        #[test]
        fn error_unknown_message_type_at_public_dispatch() {
            let mut bytes = KeriEvent::Interaction(InteractionEvent::new(
                make_prefixer().into(),
                Number::new(1),
                make_saider(),
                make_saider(),
                vec![],
            ))
            .serialize()
            .unwrap()
            .as_bytes()
            .to_vec();
            let pos = bytes.windows(5).position(|w| w == b"\"ixn\"").unwrap();
            bytes[pos + 1..pos + 4].copy_from_slice(b"xxx");
            assert!(matches!(
                deserialize_event(&bytes, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Deserialize(DeserializeError::UnknownMessageType(ref s))) if s == "xxx"
            ));
        }

        /// I1: a well-formed event body whose `t` is a dead code (`rct` —
        /// An `rct` body through the KEY-EVENT dispatch is rejected with its
        /// own typed error — a receipt is a known message type but not a key
        /// event (#82), so it must not fall into `UnknownMessageType`, and
        /// must never panic. Receipt bodies parse via `Receipt::deserialize`
        /// or `Message::parse`.
        #[test]
        fn receipt_message_type_rejected_at_key_event_dispatch() {
            let mut bytes = KeriEvent::Interaction(InteractionEvent::new(
                make_prefixer().into(),
                Number::new(1),
                make_saider(),
                make_saider(),
                vec![],
            ))
            .serialize()
            .unwrap()
            .as_bytes()
            .to_vec();
            let pos = bytes.windows(5).position(|w| w == b"\"ixn\"").unwrap();
            bytes[pos + 1..pos + 4].copy_from_slice(b"rct");
            assert!(matches!(
                deserialize_event(&bytes, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Deserialize(
                    DeserializeError::ReceiptNotKeyEvent
                ))
            ));
        }

        /// `InvalidPrimitive`: a structurally-scannable but invalid field
        /// value — a non-hex `s` (sequence number). The scanner accepts it as
        /// a canonical string; `parse_sn` rejects it. Re-SAID first so the
        /// mutation reaches the build layer (SAID verification passes over the
        /// literal bytes).
        #[test]
        fn error_invalid_primitive_bad_hex_sn() {
            let mut raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
            let pos = raw.windows(8).position(|w| w == b",\"s\":\"0\"").unwrap();
            // "0" -> "z": same length; not a hex digit.
            raw[pos + 6] = b'z';
            let canonical = super::resaid(raw);
            assert!(matches!(
                deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64)),
                Err(CodecError::Deserialize(
                    DeserializeError::InvalidPrimitive { field: "s", .. }
                ))
            ));
        }

        /// `UnparseablePrimitive`: a malformed qb64 code in a field. The unit
        /// test `matter_lift_malformed_qb64_is_unparseable` in `codec::field`
        /// already pins this directly on the `Matter<C>` `FromWire` lift;
        /// here we drive it through the public read path by corrupting a
        /// key's leading code character to an unparseable code, then re-SAID.
        #[test]
        fn error_unparseable_primitive_bad_qb64_key() {
            let mut raw = probe_icp().serialize().unwrap().as_bytes().to_vec();
            // Corrupt the first key's leading code char: the `k` array is
            // `"k":["D..."]`; overwrite the `D` with `-` (a count-code lead,
            // not a Matter primitive code) to force a parse-domain failure.
            let k_pos = raw.windows(6).position(|w| w == b"\"k\":[\"").unwrap();
            let code_pos = k_pos + 6;
            raw[code_pos] = b'-';
            let canonical = super::resaid(raw);
            let Err(err) = deserialize_inception(&canonical, crate::JsonLimits::new(4096, 64))
            else {
                unreachable!("corrupt key code must not deserialize")
            };
            assert!(
                matches!(
                    err,
                    CodecError::Deserialize(DeserializeError::UnparseablePrimitive {
                        field: "k",
                        ..
                    })
                ),
                "corrupt key code must be UnparseablePrimitive, got {err:?}"
            );
        }
    }
}
