//! Nested SAD block and iterative multi-level SAIDified map verification.

#[cfg(feature = "alloc")]
use alloc::{collections::BTreeSet, string::String, string::ToString, vec::Vec};

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::DigestCode;

use super::{SadCodes, infer_digest_code};
use crate::codec::scanner::{JsonBudget, Scanner};
use crate::compact::MostCompactForm;
use crate::error::{CodecError, DeserializeError, InternalError, SaidError};
use crate::traits::JsonLimits;

#[cfg(feature = "alloc")]
enum SaidSlotPresence {
    Absent,
    Empty,
    Digest(DigestCode),
}

#[cfg(feature = "alloc")]
enum SchemaIdPresence {
    Absent,
    NonString,
    UriOrOther,
    Digest(DigestCode),
}

#[cfg(feature = "alloc")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SaidMapRole {
    Root,
    Nested,
}

#[cfg(feature = "alloc")]
enum SaidMapContainer {
    Object {
        start: usize,
        role: SaidMapRole,
        d_code: Option<DigestCode>,
    },
    Array,
}

#[cfg(feature = "alloc")]
enum SaidMapStep {
    StartValue,
    ObjectFirstMember,
    ObjectNextMember,
    ArrayFirstItem,
    AfterValue,
}

#[cfg(feature = "alloc")]
impl SadCodes {
    /// Verify one nested SAD block against its single governing SAID label.
    ///
    /// In KERI/ACDC (`keripy` `serdering.py:2895`), a nested block has at most
    /// one SAID label: `d` for SAD sections (`ri`, `a`, `e`, `r`, and embedded
    /// events) or `$id` for JSON Schema blocks (`s`) that carry no `d`.
    ///
    /// - When a top-level `d` member is present, `d` is the block's sole SAID
    ///   slot (any `$id` member is ordinary data and is never blanked): `"d": ""`
    ///   verifies trivially, a valid digest `d` is verified alone, and a
    ///   non-string, escaped, or non-digest non-empty `d` fails closed with
    ///   [`SaidError::InvalidNestedSaid`].
    /// - Only when top-level `d` is absent does `$id` act as the SAID slot:
    ///   a non-string `$id` fails closed, a URI/non-digest string `$id` passes,
    ///   and an exact-width CESR digest `$id` is verified alone.
    ///
    /// # Errors
    ///
    /// [`SaidError::InvalidNestedSaid`] on a malformed SAID slot,
    /// [`SaidError::SaidMismatch`] when the digest does not verify, or a
    /// [`DeserializeError`] for non-canonical JSON.
    pub fn verify_nested_block(raw: &[u8]) -> Result<(), CodecError> {
        let scan = scan_nested_candidates(raw)?;
        match scan.said_slot {
            SaidSlotPresence::Digest(code) => verify_single_slot(raw, "d", code),
            SaidSlotPresence::Empty => Ok(()),
            SaidSlotPresence::Absent => match scan.schema_id {
                SchemaIdPresence::NonString => Err(SaidError::InvalidNestedSaid {
                    label: "$id",
                    reason: String::from("nested `$id` field must be a string"),
                }
                .into()),
                SchemaIdPresence::Digest(code) => verify_single_slot(raw, "$id", code),
                SchemaIdPresence::Absent | SchemaIdPresence::UriOrOther => Ok(()),
            },
        }
    }

    /// Verify an ACDC non-schema section block (`ri`, `a`, `e`, `r`) against
    /// `d` alone, treating any `$id` member as ordinary JSON data.
    pub(crate) fn verify_nested_said_block(raw: &[u8]) -> Result<(), CodecError> {
        let scan = scan_nested_candidates(raw)?;
        match scan.said_slot {
            SaidSlotPresence::Digest(code) => verify_single_slot(raw, "d", code),
            SaidSlotPresence::Absent | SaidSlotPresence::Empty => Ok(()),
        }
    }

    /// Verify an ACDC schema block (`s`) against `$id` alone, treating any `d`
    /// member as ordinary JSON data.
    pub(crate) fn verify_nested_schema_block(raw: &[u8]) -> Result<(), CodecError> {
        let schema_id = scan_schema_id_only(raw)?;
        match schema_id {
            SchemaIdPresence::NonString => Err(SaidError::InvalidNestedSaid {
                label: "$id",
                reason: String::from("nested `$id` field must be a string"),
            }
            .into()),
            SchemaIdPresence::Digest(code) => verify_single_slot(raw, "$id", code),
            SchemaIdPresence::Absent | SchemaIdPresence::UriOrOther => Ok(()),
        }
    }

    /// Iteratively verify a canonical JSON map and every nested JSON object
    /// declaring `d` under the V1 expanded nested-SAID law.
    ///
    /// Enforces canonical JSON and container nesting `<= min(limits.max_depth,
    /// MostCompactForm::MAX_DEPTH)` upfront with zero call-stack recursion. The
    /// root object must declare a non-empty exact-width CESR digest `d`, and
    /// every nested JSON object that declares `d` must carry a non-empty
    /// exact-width CESR digest matching [`SadCodes::verify`] over that nested
    /// object's expanded JSON byte slice. Nested objects without `d` are
    /// allowed as plain JSON sub-objects.
    ///
    /// # Errors
    ///
    /// [`DeserializeError::JsonDepthLimit`] or [`DeserializeError::JsonFieldLimit`]
    /// when `limits` (or [`MostCompactForm::MAX_DEPTH`]) are exceeded,
    /// [`SaidError::MissingDigestiveField`] when the root object omits `d`,
    /// [`SaidError::InvalidNestedSaid`] when any declared `d` is empty,
    /// non-string, escaped, or non-digest, [`SaidError::SaidMismatch`] on any
    /// root or nested digest mismatch, or another [`DeserializeError`] for
    /// non-canonical JSON.
    pub fn verify_saidified_map(raw: &[u8], limits: JsonLimits) -> Result<(), CodecError> {
        let bounded = JsonLimits::new(
            limits.max_fields,
            limits.max_depth.min(MostCompactForm::MAX_DEPTH),
        );
        let mut check = Scanner::with_budget(raw, JsonBudget::from(bounded));
        check.object_value_span()?;
        check.finish()?;

        let mut sc = Scanner::new(raw);
        let mut stack: Vec<SaidMapContainer> = Vec::new();
        let mut step = SaidMapStep::StartValue;

        loop {
            step = match step {
                SaidMapStep::StartValue => scan_said_map_value(&mut sc, &mut stack)?,
                SaidMapStep::ObjectFirstMember => match sc.peek() {
                    Some(b'}') => {
                        sc.expect("}")?;
                        if close_said_map_object(raw, sc.pos, &mut stack)? {
                            break;
                        }
                        SaidMapStep::AfterValue
                    }
                    _ => scan_said_map_member(&mut sc, &mut stack)?,
                },
                SaidMapStep::ObjectNextMember => scan_said_map_member(&mut sc, &mut stack)?,
                SaidMapStep::ArrayFirstItem => match sc.peek() {
                    Some(b']') => {
                        sc.expect("]")?;
                        stack.pop();
                        if stack.is_empty() {
                            break;
                        }
                        SaidMapStep::AfterValue
                    }
                    _ => SaidMapStep::StartValue,
                },
                SaidMapStep::AfterValue => match sc.peek() {
                    Some(b',') => {
                        sc.expect(",")?;
                        match stack.last() {
                            Some(SaidMapContainer::Object { .. }) => SaidMapStep::ObjectNextMember,
                            Some(SaidMapContainer::Array) => SaidMapStep::StartValue,
                            None => {
                                return Err(
                                    InternalError::EventLayout("SAID map stack underflow").into()
                                );
                            }
                        }
                    }
                    Some(b'}') => {
                        sc.expect("}")?;
                        if close_said_map_object(raw, sc.pos, &mut stack)? {
                            break;
                        }
                        SaidMapStep::AfterValue
                    }
                    Some(b']') => {
                        sc.expect("]")?;
                        stack.pop();
                        if stack.is_empty() {
                            break;
                        }
                        SaidMapStep::AfterValue
                    }
                    _ => return Err(sc.err("',' or container closer").into()),
                },
            };
        }
        sc.finish()?;
        Ok(())
    }
}

#[cfg(feature = "alloc")]
fn verify_single_slot(raw: &[u8], label: &'static str, code: DigestCode) -> Result<(), CodecError> {
    let config = SadCodes::from_pairs(&[(label, code)]).map_err(InternalError::SadConfiguration)?;
    config.verify(raw).map(|_| ())
}

#[cfg(feature = "alloc")]
struct NestedCandidates {
    said_slot: SaidSlotPresence,
    schema_id: SchemaIdPresence,
}

#[cfg(feature = "alloc")]
fn scan_nested_candidates(payload: &[u8]) -> Result<NestedCandidates, CodecError> {
    let mut sc = Scanner::new(payload);
    sc.expect("{")?;
    if sc.take_lit("}")? {
        sc.finish()?;
        return Ok(NestedCandidates {
            said_slot: SaidSlotPresence::Absent,
            schema_id: SchemaIdPresence::Absent,
        });
    }
    let mut said_slot = SaidSlotPresence::Absent;
    let mut schema_id = SchemaIdPresence::Absent;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut containers = Vec::new();
    loop {
        let key = sc.json_string()?;
        if !seen.insert(key.value) {
            return Err(sc.err_at(key.span.start, "unique field label").into());
        }
        sc.expect(":")?;
        match key.value {
            "d" => {
                said_slot = parse_nested_d_slot(&mut sc)?;
            }
            "$id" => {
                schema_id = parse_nested_schema_id(&mut sc, &mut containers)?;
            }
            _ => {
                containers.clear();
                sc.canonical_value(&mut containers)?;
            }
        }
        if !sc.take_lit(",")? {
            break;
        }
    }
    sc.expect("}")?;
    sc.finish()?;
    Ok(NestedCandidates {
        said_slot,
        schema_id,
    })
}

#[cfg(feature = "alloc")]
fn scan_schema_id_only(payload: &[u8]) -> Result<SchemaIdPresence, CodecError> {
    let mut sc = Scanner::new(payload);
    sc.expect("{")?;
    if sc.take_lit("}")? {
        sc.finish()?;
        return Ok(SchemaIdPresence::Absent);
    }
    let mut schema_id = SchemaIdPresence::Absent;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut containers = Vec::new();
    loop {
        let key = sc.json_string()?;
        if !seen.insert(key.value) {
            return Err(sc.err_at(key.span.start, "unique field label").into());
        }
        sc.expect(":")?;
        if key.value == "$id" {
            schema_id = parse_nested_schema_id(&mut sc, &mut containers)?;
        } else {
            containers.clear();
            sc.canonical_value(&mut containers)?;
        }
        if !sc.take_lit(",")? {
            break;
        }
    }
    sc.expect("}")?;
    sc.finish()?;
    Ok(schema_id)
}

#[cfg(feature = "alloc")]
fn parse_nested_d_slot(sc: &mut Scanner<'_>) -> Result<SaidSlotPresence, CodecError> {
    if sc.peek() != Some(b'"') {
        return Err(SaidError::InvalidNestedSaid {
            label: "d",
            reason: String::from("nested `d` field must be a string"),
        }
        .into());
    }
    let value = sc.json_string()?;
    if value.value.is_empty() {
        return Ok(SaidSlotPresence::Empty);
    }
    if value.value.as_bytes().contains(&b'\\') {
        return Err(SaidError::InvalidNestedSaid {
            label: "d",
            reason: String::from("nested `d` field contains escapes"),
        }
        .into());
    }
    let code = infer_digest_code(value.value).map_err(|err| SaidError::InvalidNestedSaid {
        label: "d",
        reason: err.to_string(),
    })?;
    Ok(SaidSlotPresence::Digest(code))
}

#[cfg(feature = "alloc")]
fn parse_nested_schema_id(
    sc: &mut Scanner<'_>,
    containers: &mut Vec<bool>,
) -> Result<SchemaIdPresence, CodecError> {
    if sc.peek() != Some(b'"') {
        containers.clear();
        sc.canonical_value(containers)?;
        return Ok(SchemaIdPresence::NonString);
    }
    let value = sc.json_string()?;
    if !value.value.as_bytes().contains(&b'\\')
        && let Ok(matter) = MatterBuilder::new().from_qualified_base64(value.value.as_bytes())
        && matter.to_qb64().len() == value.value.len()
        && let Ok(code) = DigestCode::try_from(*matter.code())
    {
        return Ok(SchemaIdPresence::Digest(code));
    }
    Ok(SchemaIdPresence::UriOrOther)
}

#[cfg(feature = "alloc")]
fn scan_said_map_value(
    sc: &mut Scanner<'_>,
    stack: &mut Vec<SaidMapContainer>,
) -> Result<SaidMapStep, CodecError> {
    match sc.peek() {
        Some(b'{') => {
            if stack.len() >= MostCompactForm::MAX_DEPTH {
                return Err(DeserializeError::JsonDepthLimit {
                    offset: sc.pos,
                    limit: MostCompactForm::MAX_DEPTH,
                }
                .into());
            }
            let start = sc.pos;
            let role = if stack.is_empty() {
                SaidMapRole::Root
            } else {
                SaidMapRole::Nested
            };
            sc.expect("{")?;
            stack.push(SaidMapContainer::Object {
                start,
                role,
                d_code: None,
            });
            Ok(SaidMapStep::ObjectFirstMember)
        }
        Some(b'[') => {
            if stack.len() >= MostCompactForm::MAX_DEPTH {
                return Err(DeserializeError::JsonDepthLimit {
                    offset: sc.pos,
                    limit: MostCompactForm::MAX_DEPTH,
                }
                .into());
            }
            sc.expect("[")?;
            stack.push(SaidMapContainer::Array);
            Ok(SaidMapStep::ArrayFirstItem)
        }
        Some(b'"') => {
            sc.json_string()?;
            Ok(SaidMapStep::AfterValue)
        }
        Some(b'-' | b'0'..=b'9') => {
            sc.json_number()?;
            Ok(SaidMapStep::AfterValue)
        }
        _ => {
            if sc.take_lit("true")? || sc.take_lit("false")? || sc.take_lit("null")? {
                Ok(SaidMapStep::AfterValue)
            } else {
                Err(sc.err("a canonical JSON value").into())
            }
        }
    }
}

#[cfg(feature = "alloc")]
fn scan_said_map_member(
    sc: &mut Scanner<'_>,
    stack: &mut [SaidMapContainer],
) -> Result<SaidMapStep, CodecError> {
    let key = sc.json_string()?;
    sc.expect(":")?;
    if key.value != "d" {
        return Ok(SaidMapStep::StartValue);
    }
    if sc.peek() != Some(b'"') {
        return Err(SaidError::InvalidNestedSaid {
            label: "d",
            reason: String::from("declared `d` field must be a string"),
        }
        .into());
    }
    let value = sc.json_string()?;
    if value.value.is_empty() {
        return Err(SaidError::InvalidNestedSaid {
            label: "d",
            reason: String::from("declared `d` field must not be empty"),
        }
        .into());
    }
    if value.value.as_bytes().contains(&b'\\') {
        return Err(SaidError::InvalidNestedSaid {
            label: "d",
            reason: String::from("declared `d` field contains escapes"),
        }
        .into());
    }
    let code = infer_digest_code(value.value).map_err(|err| SaidError::InvalidNestedSaid {
        label: "d",
        reason: err.to_string(),
    })?;
    match stack.last_mut() {
        Some(SaidMapContainer::Object { d_code, .. }) => *d_code = Some(code),
        _ => return Err(InternalError::EventLayout("`d` member outside JSON object").into()),
    }
    Ok(SaidMapStep::AfterValue)
}

#[cfg(feature = "alloc")]
fn close_said_map_object(
    raw: &[u8],
    end_pos: usize,
    stack: &mut Vec<SaidMapContainer>,
) -> Result<bool, CodecError> {
    let Some(SaidMapContainer::Object {
        start,
        role,
        d_code,
    }) = stack.pop()
    else {
        return Err(InternalError::EventLayout("mismatched JSON object closer").into());
    };
    let obj_bytes = raw
        .get(start..end_pos)
        .ok_or(InternalError::EventLayout("object span out of bounds"))?;
    match (role, d_code) {
        (SaidMapRole::Root, None) => {
            return Err(SaidError::MissingDigestiveField {
                label: String::from("d"),
            }
            .into());
        }
        (SaidMapRole::Nested, None) => {}
        (SaidMapRole::Root | SaidMapRole::Nested, Some(code)) => {
            verify_single_slot(obj_bytes, "d", code)?;
        }
    }
    Ok(stack.is_empty())
}
