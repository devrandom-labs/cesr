//! The pre-#142 tolerant read path (`serde_json::Value` + re-render SAID
//! verification), preserved verbatim as the differential-test oracle for
//! the strict canonical parser. Test-only: never compiled into production.

use crate::said::infer_digest_code;
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{borrow::ToOwned, format, string::String, string::ToString, vec, vec::Vec};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode, VerserCode};
use cesr::core::matter::error::{MatterBuildError, ValidationError};
use cesr::core::primitives::{Number, Saider, Verser};
use cesr::core::version::{SerializationKind, VERSION_STRING_LEN, VersionString};
use keri_events::primitive::{BasicPrefix, Digest, Said, VerifyingKey};
use keri_events::threshold_form::ThresholdForm;
use keri_events::toad::Toad;
use keri_events::{
    ConfigTrait, DelegatedInceptionEvent, DelegatedRotationEvent, Identifier, InceptionEvent,
    InteractionEvent, KeriEvent, MessageType, OpaqueSeal, RotationEvent, Seal, SigningThreshold,
    WeightedThreshold,
};
use serde_json::Value;

use crate::builder::validate_threshold;
use crate::deserialize::opaque_scan::OpaqueScan;
use crate::error::{
    BuilderError, CodecError, DeserializeError, InternalError, SaidError, VersionGrammarError,
};
use keri_events::{InceptionFields, RotationFields};

// ---------------------------------------------------------------------------
// Primitive parsing helpers — the oracle's own copy of the pre-#193 lift
// layer. Kept independent of the strict path's `Field`/`FromWire` vocabulary
// (`codec::field`) so this differential oracle never shares an implementation
// with the code it is checking.
// ---------------------------------------------------------------------------

/// The oracle's own threshold well-formedness check: `kt` for the key count,
/// `nt` for the next-key count only when next keys are committed.
fn check_thresholds_well_formed(
    threshold: &SigningThreshold,
    key_count: usize,
    next_threshold: &SigningThreshold,
    next_key_count: usize,
) -> Result<(), CodecError> {
    validate_threshold(threshold, key_count, "signing")?;
    if next_key_count != 0 {
        validate_threshold(next_threshold, next_key_count, "next signing")?;
    }
    Ok(())
}

fn parse_qb64_prefixer<'a>(
    s: &'a str,
    field: &'static str,
) -> Result<BasicPrefix<'a>, DeserializeError> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(s.as_bytes())
        .map_err(|e| map_qb64_error(field, e))?;
    matter
        .narrow::<VerKeyCode>()
        .map(BasicPrefix::from_matter)
        .map_err(|e| DeserializeError::InvalidPrimitive { field, source: e })
}

/// Parse a qb64 string as a KERI identifier prefix, which may be either a
/// verification key (basic derivation) or a digest (self-addressing derivation).
///
/// Tries `VerKeyCode` first (basic derivation like `D`); if that fails, tries
/// `DigestCode` (self-addressing like `E`). Returns the typed [`Identifier`]
/// enum preserving the original code.
fn parse_qb64_identifier<'a>(
    s: &'a str,
    field: &'static str,
) -> Result<Identifier<'a>, CodecError> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(s.as_bytes())
        .map_err(|e| map_qb64_error(field, e))?;

    if let Ok(narrowed) = matter.narrow::<VerKeyCode>() {
        return Ok(Identifier::Basic(BasicPrefix::from_matter(narrowed)));
    }

    let digest_matter = MatterBuilder::new()
        .from_qualified_base64(s.as_bytes())
        .map_err(|e| map_qb64_error(field, e))?;
    let saider = digest_matter
        .narrow::<DigestCode>()
        .map_err(|e| DeserializeError::InvalidPrimitive { field, source: e })?;
    Ok(Identifier::SelfAddressing(Said::from_matter(saider)))
}

fn parse_qb64_verfer<'a>(
    s: &'a str,
    field: &'static str,
) -> Result<VerifyingKey<'a>, DeserializeError> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(s.as_bytes())
        .map_err(|e| map_qb64_error(field, e))?;
    matter
        .narrow::<VerKeyCode>()
        .map(VerifyingKey::from_matter)
        .map_err(|e| DeserializeError::InvalidPrimitive { field, source: e })
}

fn parse_qb64_diger<'a>(s: &'a str, field: &'static str) -> Result<Digest<'a>, DeserializeError> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(s.as_bytes())
        .map_err(|e| map_qb64_error(field, e))?;
    matter
        .narrow::<DigestCode>()
        .map(Digest::from_matter)
        .map_err(|e| DeserializeError::InvalidPrimitive { field, source: e })
}

fn parse_qb64_saider<'a>(s: &'a str, field: &'static str) -> Result<Said<'a>, DeserializeError> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(s.as_bytes())
        .map_err(|e| map_qb64_error(field, e))?;
    matter
        .narrow::<DigestCode>()
        .map(Said::from_matter)
        .map_err(|e| DeserializeError::InvalidPrimitive { field, source: e })
}

fn parse_qb64_verser<'a>(s: &'a str, field: &'static str) -> Result<Verser<'a>, DeserializeError> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(s.as_bytes())
        .map_err(|e| map_qb64_error(field, e))?;
    matter
        .narrow::<VerserCode>()
        .map_err(|e| DeserializeError::InvalidPrimitive { field, source: e })
}

fn map_qb64_error(field: &'static str, err: MatterBuildError) -> DeserializeError {
    match err {
        MatterBuildError::Validation(source) => {
            DeserializeError::InvalidPrimitive { field, source }
        }
        MatterBuildError::Parsing(source) => {
            DeserializeError::UnparseablePrimitive { field, source }
        }
    }
}

fn parse_sn(s: &str) -> Result<u128, DeserializeError> {
    u128::from_str_radix(s, 16).map_err(|_| DeserializeError::InvalidPrimitive {
        field: "s",
        source: ValidationError::UnknownMatterCode(format!("invalid hex sn: {s}")),
    })
}

fn parse_weight(s: &str) -> Result<(u64, u64), CodecError> {
    if let Some((num_s, den_s)) = s.split_once('/') {
        let num: u64 = num_s
            .parse()
            .map_err(|_| DeserializeError::InvalidPrimitive {
                field: "kt",
                source: ValidationError::UnknownMatterCode(format!(
                    "invalid fraction numerator: {s}"
                )),
            })?;
        let den: u64 = den_s
            .parse()
            .map_err(|_| DeserializeError::InvalidPrimitive {
                field: "kt",
                source: ValidationError::UnknownMatterCode(format!(
                    "invalid fraction denominator: {s}"
                )),
            })?;
        if den == 0 {
            return Err(CodecError::Deserialize(
                DeserializeError::InvalidPrimitive {
                    field: "kt",
                    source: ValidationError::UnknownMatterCode(format!(
                        "zero denominator in weight: {s}"
                    )),
                },
            ));
        }
        Ok((num, den))
    } else {
        let val: u64 = s.parse().map_err(|_| DeserializeError::InvalidPrimitive {
            field: "kt",
            source: ValidationError::UnknownMatterCode(format!("invalid weight: {s}")),
        })?;
        Ok((val, 1))
    }
}

// ---------------------------------------------------------------------------
// Tolerant deserialization entry points (oracle)
// ---------------------------------------------------------------------------

/// Deserialize any KERI event from canonical JSON bytes (tolerant oracle).
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn deserialize_event(raw: &[u8]) -> Result<KeriEvent<'static>, CodecError> {
    validate_version_string(raw)?;
    let val: Value = serde_json::from_slice(raw)?;
    let message_type_str = get_str(&val, "t")?;
    let message_type = MessageType::from_code(message_type_str)
        .map_err(|_| DeserializeError::UnknownMessageType(message_type_str.to_owned()))?;

    match message_type {
        MessageType::Icp => Ok(KeriEvent::Inception(deserialize_inception(raw)?)),
        MessageType::Rot => Ok(KeriEvent::Rotation(deserialize_rotation(raw)?)),
        MessageType::Ixn => Ok(KeriEvent::Interaction(deserialize_interaction(raw)?)),
        MessageType::Dip => Ok(KeriEvent::DelegatedInception(
            deserialize_delegated_inception(raw)?,
        )),
        MessageType::Drt => Ok(KeriEvent::DelegatedRotation(
            deserialize_delegated_rotation(raw)?,
        )),
        MessageType::Rct => Err(DeserializeError::ReceiptNotKeyEvent.into()),
        // This tolerant reference oracle covers only the five KEL event
        // bodies; other ilks use their dedicated strict readers.
        MessageType::Vcp
        | MessageType::Vrt
        | MessageType::Iss
        | MessageType::Rev
        | MessageType::Bis
        | MessageType::Brv
        | MessageType::Exn
        | MessageType::Qry
        | MessageType::Rpy => Err(DeserializeError::UnknownMessageType(String::from(
            "non-KEL body (TEL/exn/qry/rpy)",
        ))
        .into()),
    }
}

/// Deserialize an inception event from canonical JSON bytes (tolerant oracle).
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn deserialize_inception(raw: &[u8]) -> Result<InceptionEvent<'static>, CodecError> {
    validate_version_string(raw)?;
    let val: Value = serde_json::from_slice(raw)?;
    let digest_code = infer_digest_code(get_str(&val, "d")?)?;
    let i_str = get_str(&val, "i")?;

    if let Ok(i_code) = infer_digest_code(i_str) {
        verify_said_double(raw, digest_code, i_code)?;
    } else {
        verify_said_single(raw, digest_code)?;
    }

    let said = parse_qb64_saider(get_str(&val, "d")?, "d")?;
    let prefix = parse_qb64_identifier(get_str(&val, "i")?, "i")?;
    let sn = parse_sn(get_str(&val, "s")?)?;
    let kt = get_field(&val, "kt")?;
    let nt = get_field(&val, "nt")?;
    let bt = get_field(&val, "bt")?;
    let form = threshold_form_of(bt);
    check_form_consistency("kt", kt, form)?;
    check_form_consistency("nt", nt, form)?;
    let threshold = tholder_from_json(kt, "signing")?;
    let keys = parse_qb64_verfer_array(get_field(&val, "k")?)?;
    let next_threshold = tholder_from_json(nt, "next signing")?;
    let next_keys = parse_qb64_diger_array(get_field(&val, "n")?)?;
    check_thresholds_well_formed(&threshold, keys.len(), &next_threshold, next_keys.len())?;
    let witness_threshold_wire = parse_witness_threshold(bt)?;
    let witnesses = parse_qb64_prefixer_array(get_field(&val, "b")?)?;
    let config = parse_config_array(get_field(&val, "c")?)?;
    let anchors = parse_seal_array(get_field(&val, "a")?)?;
    let witness_threshold =
        Toad::exact(witness_threshold_wire, witnesses.len()).map_err(BuilderError::from)?;

    Ok(InceptionEvent::new_unchecked(InceptionFields {
        prefix,
        sn: Number::new(sn),
        said,
        keys,
        threshold,
        next_keys,
        next_threshold,
        witnesses,
        witness_threshold,
        config,
        anchors,
        threshold_form: form,
    })
    .into_static())
}

/// Deserialize a rotation event from canonical JSON bytes (tolerant oracle).
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn deserialize_rotation(raw: &[u8]) -> Result<RotationEvent<'static>, CodecError> {
    validate_version_string(raw)?;
    let val: Value = serde_json::from_slice(raw)?;
    let digest_code = infer_digest_code(get_str(&val, "d")?)?;

    verify_said_single(raw, digest_code)?;

    let said = parse_qb64_saider(get_str(&val, "d")?, "d")?;
    let prefix = parse_qb64_identifier(get_str(&val, "i")?, "i")?;
    let sn = parse_sn(get_str(&val, "s")?)?;
    let prior_event_said = parse_qb64_saider(get_str(&val, "p")?, "p")?;
    let kt = get_field(&val, "kt")?;
    let nt = get_field(&val, "nt")?;
    let bt = get_field(&val, "bt")?;
    let form = threshold_form_of(bt);
    check_form_consistency("kt", kt, form)?;
    check_form_consistency("nt", nt, form)?;
    let threshold = tholder_from_json(kt, "signing")?;
    let keys = parse_qb64_verfer_array(get_field(&val, "k")?)?;
    let next_threshold = tholder_from_json(nt, "next signing")?;
    let next_keys = parse_qb64_diger_array(get_field(&val, "n")?)?;
    check_thresholds_well_formed(&threshold, keys.len(), &next_threshold, next_keys.len())?;
    let witness_threshold = parse_witness_threshold(bt)?;
    let witness_removals = parse_qb64_prefixer_array(get_field(&val, "br")?)?;
    let witness_additions = parse_qb64_prefixer_array(get_field(&val, "ba")?)?;
    if val.get("c").is_some() {
        return Err(CodecError::Deserialize(DeserializeError::UnexpectedField(
            "c",
        )));
    }
    let anchors = parse_seal_array(get_field(&val, "a")?)?;

    Ok(RotationEvent::new_unchecked(RotationFields {
        prefix,
        sn: Number::new(sn),
        said,
        prior_event_said,
        keys,
        threshold,
        next_keys,
        next_threshold,
        witness_additions,
        witness_removals,
        witness_threshold: Toad::from_wire(witness_threshold),
        anchors,
        threshold_form: form,
    })
    .into_static())
}

/// Deserialize an interaction event from canonical JSON bytes (tolerant oracle).
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn deserialize_interaction(raw: &[u8]) -> Result<InteractionEvent<'static>, CodecError> {
    validate_version_string(raw)?;
    let val: Value = serde_json::from_slice(raw)?;
    let digest_code = infer_digest_code(get_str(&val, "d")?)?;

    verify_said_single(raw, digest_code)?;

    let said = parse_qb64_saider(get_str(&val, "d")?, "d")?;
    let prefix = parse_qb64_identifier(get_str(&val, "i")?, "i")?;
    let sn = parse_sn(get_str(&val, "s")?)?;
    let prior_event_said = parse_qb64_saider(get_str(&val, "p")?, "p")?;
    let anchors = parse_seal_array(get_field(&val, "a")?)?;

    Ok(
        InteractionEvent::new(prefix, Number::new(sn), said, prior_event_said, anchors)
            .into_static(),
    )
}

/// Deserialize a delegated inception event from canonical JSON bytes
/// (tolerant oracle).
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn deserialize_delegated_inception(
    raw: &[u8],
) -> Result<DelegatedInceptionEvent<'static>, CodecError> {
    validate_version_string(raw)?;
    let val: Value = serde_json::from_slice(raw)?;
    let digest_code = infer_digest_code(get_str(&val, "d")?)?;
    let i_str = get_str(&val, "i")?;

    if let Ok(i_code) = infer_digest_code(i_str) {
        verify_said_double(raw, digest_code, i_code)?;
    } else {
        verify_said_single(raw, digest_code)?;
    }

    let said = parse_qb64_saider(get_str(&val, "d")?, "d")?;
    let prefix = parse_qb64_identifier(get_str(&val, "i")?, "i")?;
    let sn = parse_sn(get_str(&val, "s")?)?;
    let kt = get_field(&val, "kt")?;
    let nt = get_field(&val, "nt")?;
    let bt = get_field(&val, "bt")?;
    let form = threshold_form_of(bt);
    check_form_consistency("kt", kt, form)?;
    check_form_consistency("nt", nt, form)?;
    let threshold = tholder_from_json(kt, "signing")?;
    let keys = parse_qb64_verfer_array(get_field(&val, "k")?)?;
    let next_threshold = tholder_from_json(nt, "next signing")?;
    let next_keys = parse_qb64_diger_array(get_field(&val, "n")?)?;
    check_thresholds_well_formed(&threshold, keys.len(), &next_threshold, next_keys.len())?;
    let witness_threshold_wire = parse_witness_threshold(bt)?;
    let witnesses = parse_qb64_prefixer_array(get_field(&val, "b")?)?;
    let config = parse_config_array(get_field(&val, "c")?)?;
    let anchors = parse_seal_array(get_field(&val, "a")?)?;
    let delegator = parse_qb64_identifier(get_str(&val, "di")?, "di")?;
    let witness_threshold =
        Toad::exact(witness_threshold_wire, witnesses.len()).map_err(BuilderError::from)?;

    Ok(DelegatedInceptionEvent::new_unchecked(
        InceptionEvent::new_unchecked(InceptionFields {
            prefix,
            sn: Number::new(sn),
            said,
            keys,
            threshold,
            next_keys,
            next_threshold,
            witnesses,
            witness_threshold,
            config,
            anchors,
            threshold_form: form,
        }),
        delegator,
    )
    .into_static())
}

/// Deserialize a delegated rotation event from canonical JSON bytes
/// (tolerant oracle).
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn deserialize_delegated_rotation(
    raw: &[u8],
) -> Result<DelegatedRotationEvent<'static>, CodecError> {
    let rotation = deserialize_rotation(raw)?;
    Ok(DelegatedRotationEvent::new_unchecked(rotation))
}

// ---------------------------------------------------------------------------
// Version string validation
// ---------------------------------------------------------------------------

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn validate_version_string(raw: &[u8]) -> Result<(), CodecError> {
    let val: Value = serde_json::from_slice(raw)?;
    let vs_str = val
        .get("v")
        .and_then(Value::as_str)
        .ok_or(DeserializeError::MissingField("v"))?;

    if vs_str.len() < VERSION_STRING_LEN {
        return Err(CodecError::Version(
            VersionGrammarError::InvalidVersionString(format!(
                "version string too short: {}",
                vs_str.len()
            )),
        ));
    }
    let (vs, _) = VersionString::parse(vs_str.as_bytes()).map_err(VersionGrammarError::from)?;
    if vs.kind() != SerializationKind::Json {
        return Err(CodecError::Version(
            VersionGrammarError::InvalidVersionString(format!(
                "expected JSON, got {}",
                vs.kind().as_str()
            )),
        ));
    }
    let expected_size = usize::try_from(vs.size())
        .map_err(|e| VersionGrammarError::InvalidVersionString(e.to_string()))?;
    if expected_size != raw.len() {
        return Err(CodecError::Version(
            VersionGrammarError::InvalidVersionString(format!(
                "version string size {} does not match actual size {}",
                expected_size,
                raw.len()
            )),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SAID verification helpers
// ---------------------------------------------------------------------------

/// Verify a single-SAID event (rot, ixn, drt): only `d` is replaced with a
/// placeholder before computing the digest.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn verify_said_single(raw: &[u8], code: DigestCode) -> Result<(), CodecError> {
    let mut value: Value = serde_json::from_slice(raw)?;
    let obj = value
        .as_object_mut()
        .ok_or(DeserializeError::MissingField("d"))?;

    let original_said = obj
        .get("d")
        .and_then(Value::as_str)
        .ok_or(DeserializeError::MissingField("d"))?
        .to_owned();

    let placeholder = code
        .placeholder()
        .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;
    obj.insert("d".to_owned(), Value::String(placeholder));

    let reser = serde_json::to_string(&value)?;
    let computed = Saider::digest(code, reser.as_bytes()).map_err(SaidError::from)?;
    let computed_qb64 = computed.to_qb64();

    if original_said != computed_qb64 {
        return Err(CodecError::Said(SaidError::SaidMismatch {
            expected: original_said,
            computed: computed_qb64,
        }));
    }
    Ok(())
}

/// Verify a double-SAID event (icp, dip): BOTH `d` and `i` are replaced
/// with placeholders — each under its OWN code, so the placeholder widths
/// may differ — and each field's value is then verified against the digest
/// of the single dummied re-render under that field's own code, mirroring
/// keripy's per-field `makify`.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn verify_said_double(
    raw: &[u8],
    d_code: DigestCode,
    i_code: DigestCode,
) -> Result<(), CodecError> {
    let mut value: Value = serde_json::from_slice(raw)?;
    let obj = value
        .as_object_mut()
        .ok_or(DeserializeError::MissingField("d"))?;

    let original_d = obj
        .get("d")
        .and_then(Value::as_str)
        .ok_or(DeserializeError::MissingField("d"))?
        .to_owned();
    let original_i = obj
        .get("i")
        .and_then(Value::as_str)
        .ok_or(DeserializeError::MissingField("i"))?
        .to_owned();

    let d_placeholder = d_code
        .placeholder()
        .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;
    let i_placeholder = i_code
        .placeholder()
        .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;
    obj.insert("d".to_owned(), Value::String(d_placeholder));
    obj.insert("i".to_owned(), Value::String(i_placeholder));

    let reser = serde_json::to_string(&value)?;
    for (original, code) in [(original_d, d_code), (original_i, i_code)] {
        let computed = Saider::digest(code, reser.as_bytes()).map_err(SaidError::from)?;
        let computed_qb64 = computed.to_qb64();
        if original != computed_qb64 {
            return Err(CodecError::Said(SaidError::SaidMismatch {
                expected: original,
                computed: computed_qb64,
            }));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Array parsing helpers
// ---------------------------------------------------------------------------

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn parse_qb64_prefixer_array(
    val: &Value,
) -> Result<Vec<BasicPrefix<'static>>, DeserializeError> {
    let arr = val.as_array().ok_or(DeserializeError::MissingField("b"))?;
    arr.iter()
        .map(|v| {
            let s = v.as_str().ok_or(DeserializeError::MissingField("b"))?;
            parse_qb64_prefixer(s, "b").map(BasicPrefix::into_static)
        })
        .collect()
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn parse_qb64_verfer_array(
    val: &Value,
) -> Result<Vec<VerifyingKey<'static>>, DeserializeError> {
    let arr = val.as_array().ok_or(DeserializeError::MissingField("k"))?;
    arr.iter()
        .map(|v| {
            let s = v.as_str().ok_or(DeserializeError::MissingField("k"))?;
            parse_qb64_verfer(s, "k").map(VerifyingKey::into_static)
        })
        .collect()
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn parse_qb64_diger_array(
    val: &Value,
) -> Result<Vec<Digest<'static>>, DeserializeError> {
    let arr = val.as_array().ok_or(DeserializeError::MissingField("n"))?;
    arr.iter()
        .map(|v| {
            let s = v.as_str().ok_or(DeserializeError::MissingField("n"))?;
            parse_qb64_diger(s, "n").map(Digest::into_static)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Signing-threshold parsing
// ---------------------------------------------------------------------------

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn tholder_from_json(
    val: &Value,
    field: &'static str,
) -> Result<SigningThreshold, CodecError> {
    if let Some(s) = val.as_str() {
        let n = u64::from_str_radix(s, 16).map_err(|_| DeserializeError::InvalidPrimitive {
            field: "kt",
            source: ValidationError::UnknownMatterCode(format!("invalid hex threshold: {s}")),
        })?;
        return Ok(SigningThreshold::Simple(n));
    }

    if let Some(n) = val.as_u64() {
        return Ok(SigningThreshold::Simple(n));
    }

    if let Some(outer) = val.as_array() {
        // keripy flattens single-clause weighted thresholds: [["1/2","1/2"]]
        // becomes ["1/2","1/2"]. Detect flat vs nested by checking if the
        // first element is a string (flat) or an array (nested).
        let is_flat = outer.first().is_some_and(Value::is_string);

        let clauses: Result<Vec<Vec<(u64, u64)>>, CodecError> = if is_flat {
            // Flat list of fraction strings → single clause
            let clause: Result<Vec<(u64, u64)>, CodecError> = outer
                .iter()
                .map(|frac_val| {
                    let frac_str = frac_val
                        .as_str()
                        .ok_or(DeserializeError::MissingField("kt"))?;
                    parse_weight(frac_str)
                })
                .collect();
            Ok(vec![clause?])
        } else {
            // Nested list of lists
            outer
                .iter()
                .map(|clause_val| {
                    let clause_arr = clause_val
                        .as_array()
                        .ok_or(DeserializeError::MissingField("kt"))?;
                    clause_arr
                        .iter()
                        .map(|frac_val| {
                            let frac_str = frac_val
                                .as_str()
                                .ok_or(DeserializeError::MissingField("kt"))?;
                            parse_weight(frac_str)
                        })
                        .collect()
                })
                .collect()
        };
        let weighted = WeightedThreshold::from_nested(clauses?)
            .map_err(|source| BuilderError::SigningThresholdOutOfRange { field, source })?;
        return Ok(SigningThreshold::Weighted(weighted));
    }

    Err(CodecError::Deserialize(DeserializeError::MissingField(
        "kt",
    )))
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn parse_witness_threshold(val: &Value) -> Result<u32, DeserializeError> {
    if let Some(n) = val.as_u64() {
        return u32::try_from(n).map_err(|_| DeserializeError::InvalidPrimitive {
            field: "bt",
            source: ValidationError::UnknownMatterCode(format!(
                "witness threshold {n} exceeds u32::MAX"
            )),
        });
    }
    let s = val.as_str().ok_or(DeserializeError::MissingField("bt"))?;
    let n = u128::from_str_radix(s, 16).map_err(|_| DeserializeError::InvalidPrimitive {
        field: "bt",
        source: ValidationError::UnknownMatterCode(format!("invalid hex bt: {s}")),
    })?;
    u32::try_from(n).map_err(|_| DeserializeError::InvalidPrimitive {
        field: "bt",
        source: ValidationError::UnknownMatterCode(format!(
            "witness threshold {n} exceeds u32::MAX"
        )),
    })
}

/// Mirror of the strict path's `threshold_form_of`: a JSON-number `bt`
/// signals keripy `intive=True`, a JSON-string `bt` signals hex. Anything
/// else is treated as hex (the downstream `parse_witness_threshold` rejects
/// truly malformed `bt`).
fn threshold_form_of(bt: &Value) -> ThresholdForm {
    if bt.is_number() {
        ThresholdForm::Integer
    } else {
        ThresholdForm::HexString
    }
}

/// Mirror of the strict path's `check_form_consistency`: a simple-numeric
/// `kt`/`nt` must agree with `bt`'s wire form; weighted (array) thresholds
/// are exempt. An integer-form value above `u32::MAX` is a disagreement
/// (keripy's `MaxIntThold` would have forced hex).
fn check_form_consistency(
    field: &'static str,
    t: &Value,
    form: ThresholdForm,
) -> Result<(), CodecError> {
    let consistent = if t.is_array() {
        true
    } else {
        match form {
            ThresholdForm::HexString => t.is_string(),
            ThresholdForm::Integer => t.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
        }
    };
    if consistent {
        Ok(())
    } else {
        Err(CodecError::Builder(BuilderError::MixedThresholdForms {
            field,
        }))
    }
}

// ---------------------------------------------------------------------------
// Seal parsing
// ---------------------------------------------------------------------------

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn seal_from_json(val: &Value) -> Result<Seal<'static>, CodecError> {
    let obj = val.as_object().ok_or(DeserializeError::MissingField("a"))?;

    let n = obj.len();
    let str_field = |k: &str| obj.get(k).and_then(Value::as_str);

    // A typed branch matches on key set, field count, AND all matched
    // values being JSON strings — mirroring the strict scanner, where a
    // non-string value fails `string()` and the whole object falls back
    // to the opaque capture below.
    if n == 3
        && let (Some(i), Some(s), Some(d)) = (str_field("i"), str_field("s"), str_field("d"))
    {
        return Ok(Seal::Event {
            i: parse_qb64_identifier(i, "i")?,
            s: Number::new(parse_sn(s)?),
            d: parse_qb64_saider(d, "d")?,
        }
        .into_static());
    }
    if n == 2
        && let (Some(s), Some(d)) = (str_field("s"), str_field("d"))
    {
        return Ok(Seal::Source {
            s: Number::new(parse_sn(s)?),
            d: parse_qb64_saider(d, "d")?,
        }
        .into_static());
    }
    if n == 2
        && let (Some(bi), Some(d)) = (str_field("bi"), str_field("d"))
    {
        return Ok(Seal::Back {
            bi: parse_qb64_prefixer(bi, "bi")?,
            d: parse_qb64_saider(d, "d")?,
        }
        .into_static());
    }
    if n == 2
        && let (Some(t), Some(d)) = (str_field("t"), str_field("d"))
    {
        return Ok(Seal::Kind {
            t: parse_qb64_verser(t, "t")?,
            d: parse_qb64_saider(d, "d")?,
        }
        .into_static());
    }
    if n == 1
        && let Some(rd) = str_field("rd")
    {
        return Ok(Seal::Root {
            rd: parse_qb64_saider(rd, "rd")?,
        }
        .into_static());
    }
    if n == 1
        && let Some(d) = str_field("d")
    {
        return Ok(Seal::Digest {
            d: parse_qb64_saider(d, "d")?,
        }
        .into_static());
    }
    if n == 1
        && let Some(i) = str_field("i")
    {
        return Ok(Seal::Last {
            i: parse_qb64_identifier(i, "i")?,
        }
        .into_static());
    }
    // Non-codex anchor: keep it verbatim. `preserve_order` keeps the
    // wire key order through the serde_json round-trip; note the oracle
    // NORMALIZES exotic number/escape spellings (it re-serializes a
    // parsed `Value`), so strict-vs-oracle comparisons must use
    // normalization-stable payloads (integers, minimal escaping). The
    // strict path is the wire-fidelity authority.
    let raw = serde_json::to_string(val).map_err(CodecError::from)?;
    OpaqueScan::object_len(
        raw.as_bytes(),
        &mut crate::codec::scanner::JsonBudget::unlimited(),
    )
    .map_err(|source| DeserializeError::InvalidAnchor { offset: 0, source })?;
    Ok(Seal::Opaque(OpaqueSeal::verbatim(raw)))
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn parse_seal_array(val: &Value) -> Result<Vec<Seal<'static>>, CodecError> {
    let arr = val.as_array().ok_or(DeserializeError::MissingField("a"))?;
    arr.iter().map(seal_from_json).collect()
}

// ---------------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------------

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn parse_config_array(val: &Value) -> Result<Vec<ConfigTrait>, DeserializeError> {
    let arr = val.as_array().ok_or(DeserializeError::MissingField("c"))?;
    arr.iter()
        .map(|v| {
            let s = v.as_str().ok_or(DeserializeError::MissingField("c"))?;
            ConfigTrait::from_code(s)
                .map_err(|_| DeserializeError::UnknownMessageType(s.to_owned()))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// JSON field access helpers
// ---------------------------------------------------------------------------

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn get_str<'a>(val: &'a Value, field: &'static str) -> Result<&'a str, CodecError> {
    val.get(field)
        .and_then(Value::as_str)
        .ok_or(CodecError::Deserialize(DeserializeError::MissingField(
            field,
        )))
}

#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) fn get_field<'a>(val: &'a Value, field: &'static str) -> Result<&'a Value, CodecError> {
    val.get(field)
        .ok_or(CodecError::Deserialize(DeserializeError::MissingField(
            field,
        )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::Serialize;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode};
    use keri_events::{InceptionFields, RotationFields};

    fn weighted(clauses: Vec<Vec<(u64, u64)>>) -> SigningThreshold {
        SigningThreshold::Weighted(WeightedThreshold::from_nested(clauses).unwrap())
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

    fn make_diger() -> Digest<'static> {
        Digest::from_matter(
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
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn qb64(m: &cesr::core::matter::matter::Matter<'_, impl CesrCode>) -> String {
        m.to_qb64()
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
            witnesses: vec![make_prefixer()],
            witness_threshold: Toad::exact(1, 1).unwrap(),
            config: vec![ConfigTrait::EstOnly],
            anchors: vec![Seal::Digest { d: make_saider() }],
            threshold_form: ThresholdForm::HexString,
        })
    }

    fn probe_rot() -> RotationEvent<'static> {
        RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(2),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![make_prefixer()],
            witness_removals: vec![],
            witness_threshold: Toad::from_wire(1),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        })
    }

    // -----------------------------------------------------------------------
    // Oracle round-trips: every tolerant entry point stays green on writer
    // output (the property the differential suite diffs the strict path
    // against).
    // -----------------------------------------------------------------------

    #[test]
    fn oracle_roundtrips_icp() {
        let ser = probe_icp().serialize().unwrap();
        let event = deserialize_inception(ser.as_bytes()).unwrap();
        assert_eq!(qb64(event.said()), qb64(ser.said()));
        assert!(matches!(
            deserialize_event(ser.as_bytes()).unwrap(),
            KeriEvent::Inception(_)
        ));
    }

    #[test]
    fn oracle_roundtrips_rot() {
        let ser = probe_rot().serialize().unwrap();
        let event = deserialize_rotation(ser.as_bytes()).unwrap();
        assert_eq!(qb64(event.said()), qb64(ser.said()));
        assert!(matches!(
            deserialize_event(ser.as_bytes()).unwrap(),
            KeriEvent::Rotation(_)
        ));
    }

    #[test]
    fn oracle_roundtrips_ixn() {
        let ixn = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(3),
            make_saider(),
            make_saider(),
            vec![Seal::Digest { d: make_saider() }],
        );
        let ser = ixn.serialize().unwrap();
        let event = deserialize_interaction(ser.as_bytes()).unwrap();
        assert_eq!(qb64(event.said()), qb64(ser.said()));
        assert!(matches!(
            deserialize_event(ser.as_bytes()).unwrap(),
            KeriEvent::Interaction(_)
        ));
    }

    #[test]
    fn oracle_roundtrips_dip() {
        let dip = DelegatedInceptionEvent::new_unchecked(probe_icp(), make_prefixer().into());
        let ser = dip.serialize().unwrap();
        let event = deserialize_delegated_inception(ser.as_bytes()).unwrap();
        assert_eq!(qb64(event.inception().said()), qb64(ser.said()));
        assert!(matches!(
            deserialize_event(ser.as_bytes()).unwrap(),
            KeriEvent::DelegatedInception(_)
        ));
    }

    #[test]
    fn oracle_roundtrips_drt() {
        let drt = DelegatedRotationEvent::new_unchecked(probe_rot());
        let ser = drt.serialize().unwrap();
        let event = deserialize_delegated_rotation(ser.as_bytes()).unwrap();
        assert_eq!(qb64(event.rotation().said()), qb64(ser.said()));
        assert!(matches!(
            deserialize_event(ser.as_bytes()).unwrap(),
            KeriEvent::DelegatedRotation(_)
        ));
    }

    // -----------------------------------------------------------------------
    // Signing-threshold parsing
    // -----------------------------------------------------------------------

    #[test]
    fn tholder_simple_from_json() {
        let val = Value::String("3".to_owned());
        let th = tholder_from_json(&val, "signing").unwrap();
        assert_eq!(th, SigningThreshold::Simple(3));
    }

    #[test]
    fn tholder_weighted_from_json() {
        let val = serde_json::json!([["1/2", "1/2"], ["1/3", "1/3", "1/3"]]);
        let th = tholder_from_json(&val, "signing").unwrap();
        assert_eq!(
            th,
            weighted(vec![vec![(1, 2), (1, 2)], vec![(1, 3), (1, 3), (1, 3)],])
        );
    }

    #[test]
    fn tholder_invalid_returns_error() {
        let val = Value::Bool(true);
        let result = tholder_from_json(&val, "signing");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Seal parsing
    // -----------------------------------------------------------------------

    #[test]
    fn seal_digest_from_json() {
        let saider = make_saider();
        let qb64_str = qb64(&saider);
        let val = serde_json::json!({"d": qb64_str});
        let seal = seal_from_json(&val).unwrap();
        assert!(matches!(seal, Seal::Digest { .. }));
    }

    #[test]
    fn seal_root_from_json() {
        let saider = make_saider();
        let qb64_str = qb64(&saider);
        let val = serde_json::json!({"rd": qb64_str});
        let seal = seal_from_json(&val).unwrap();
        assert!(matches!(seal, Seal::Root { .. }));
    }

    #[test]
    fn seal_source_from_json() {
        let saider = make_saider();
        let qb64_str = qb64(&saider);
        let val = serde_json::json!({"s": "1", "d": qb64_str});
        let seal = seal_from_json(&val).unwrap();
        let Seal::Source { s, d } = seal else {
            unreachable!()
        };
        assert_eq!(s.value(), 1);
        assert_eq!(qb64(&d), qb64_str);
    }

    #[test]
    fn seal_event_from_json() {
        let saider = make_saider();
        let prefixer = make_prefixer();
        let d_str = qb64(&saider);
        let i_str = qb64(&prefixer);
        let val = serde_json::json!({"i": i_str, "s": "a", "d": d_str});
        let seal = seal_from_json(&val).unwrap();
        let Seal::Event { i, s, d } = seal else {
            unreachable!()
        };
        let Identifier::Basic(p) = &i else {
            unreachable!()
        };
        assert_eq!(qb64(p), i_str);
        assert_eq!(s.value(), 10);
        assert_eq!(qb64(&d), d_str);
    }

    #[test]
    fn seal_last_from_json() {
        let prefixer = make_prefixer();
        let i_str = qb64(&prefixer);
        let val = serde_json::json!({"i": i_str});
        let seal = seal_from_json(&val).unwrap();
        let Seal::Last { i } = seal else {
            unreachable!()
        };
        let Identifier::Basic(p) = &i else {
            unreachable!()
        };
        assert_eq!(qb64(p), i_str);
    }

    // -----------------------------------------------------------------------
    // intive=True integer threshold deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn tholder_from_json_integer() {
        let val = serde_json::json!(2);
        let tholder = tholder_from_json(&val, "signing").unwrap();
        assert_eq!(tholder, SigningThreshold::Simple(2));
    }

    #[test]
    fn parse_witness_threshold_integer() {
        let val = serde_json::json!(3);
        let bt = parse_witness_threshold(&val).unwrap();
        assert_eq!(bt, 3);
    }
}
