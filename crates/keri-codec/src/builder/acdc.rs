//! ACDC v1 credential builder and disclosure forms (`#![no_std]` + `alloc`).
//!
//! Produces canonical ACDC 1.0 JSON bodies matching `keripy` `vc/proving.py`
//! `credential` and `SerderACDC`, with strict canonical-JSON validation,
//! duplicate/reserved field rejection, [`SadCodes`] section sealing, and
//! full, compact, metadata, or per-section selective disclosure.

use alloc::borrow::{Cow, ToOwned};
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::{IntoIter, Vec};
use core::ops::Range;
use core::str::from_utf8;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode as _, DigestCode, NoncerCode};
use cesr::core::primitives::Noncer;
use keri_events::Identifier;
use keri_events::acdc::{Acdc, AcdcAttributes, AcdcField, AcdcFields, SadBlock};
use keri_events::primitive::{Digest, Said};

use super::dummy_saider;
use crate::codec::field::Field;
use crate::codec::scanner::{JsonBudget, Scanner};
use crate::codec::{Encode as _, JsonWriter};
use crate::compact::MostCompactForm;
use crate::error::{BuilderError, CodecError, DeserializeError, InternalError, SaidError};
use crate::said::{SadCodes, infer_digest_code};
use crate::serialize::SerializedAcdc;
use crate::traits::{JsonLimits, Serialize as _};

/// Default digest derivation for ACDC builder outputs (`keripy` `Saider.saidify`).
const ACDC_SAID_CODE: DigestCode = DigestCode::Blake3_256;

/// Upfront JSON nesting ceiling enforced on every builder JSON input before
/// scanning or sealing.
const BUILDER_JSON_LIMITS: JsonLimits = JsonLimits::new(usize::MAX, MostCompactForm::MAX_DEPTH);

/// How an individual ACDC section (`a`, `e`, or `r`) is rendered on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SectionDisclosure {
    /// Keep the full `SAIDified` JSON object inline.
    Expanded,
    /// Replace the section object with its bare qb64 SAID string.
    CompactSaid,
}

/// Disclosure form for a built V1 ACDC credential.
///
/// In V1 ACDC (`ACDC10JSON...`), the outer credential SAID `d` is always
/// computed over the literal serialized wire bytes of the selected disclosure
/// form (whereas ACDC v2 [`MostCompactForm::saidify_acdc`] computes the outer
/// SAID over the most compact form across disclosures).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AcdcDisclosure {
    /// Every present section (`a`, `e`, `r`) is rendered inline as a `SAIDified`
    /// JSON block.
    #[default]
    Full,
    /// Every present section (`a`, `e`, `r`) is compacted to its SAID string.
    Compact,
    /// Metadata ACDC: every present section (`a`, `e`, `r`) is compacted to its
    /// SAID string, and the top-level nonce `u` is emitted as the present-but-empty
    /// JSON string `"u":""` ([`NoncerCode::Empty`]). Any non-empty top-level
    /// nonce is rejected with [`BuilderError::MetadataForbidsNonEmptyNonce`].
    Metadata,
    /// Selective disclosure per section.
    Selective {
        /// Disclosure form for the `a` attributes section.
        attributes: SectionDisclosure,
        /// Disclosure form for the `e` edges section.
        edges: SectionDisclosure,
        /// Disclosure form for the `r` rules section.
        rules: SectionDisclosure,
    },
}

struct SectionDisclosures {
    attributes: SectionDisclosure,
    edges: SectionDisclosure,
    rules: SectionDisclosure,
}

impl AcdcDisclosure {
    const fn sections(self) -> SectionDisclosures {
        match self {
            Self::Full => SectionDisclosures {
                attributes: SectionDisclosure::Expanded,
                edges: SectionDisclosure::Expanded,
                rules: SectionDisclosure::Expanded,
            },
            Self::Compact | Self::Metadata => SectionDisclosures {
                attributes: SectionDisclosure::CompactSaid,
                edges: SectionDisclosure::CompactSaid,
                rules: SectionDisclosure::CompactSaid,
            },
            Self::Selective {
                attributes,
                edges,
                rules,
            } => SectionDisclosures {
                attributes,
                edges,
                rules,
            },
        }
    }
}

/// Edge operator binding a child credential's issuer to a parent credential's
/// issuee in an ACDC `e` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeOperator {
    /// Issuer-to-Issuee: child issuer equals parent issuee.
    I2I,
    /// Delegated-Issuer-to-Issuee: child issuer equals or is delegated from
    /// parent issuee.
    Di2I,
    /// Not-Issuer-to-Issuee: no issuee binding is required.
    Ni2I,
}

impl EdgeOperator {
    /// Exact ACDC wire spelling (`"I2I"`, `"DI2I"`, `"NI2I"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I2I => "I2I",
            Self::Di2I => "DI2I",
            Self::Ni2I => "NI2I",
        }
    }

    /// Parse an exact wire spelling into an [`EdgeOperator`].
    #[must_use]
    pub fn from_wire(wire: &str) -> Option<Self> {
        match wire {
            "I2I" => Some(Self::I2I),
            "DI2I" => Some(Self::Di2I),
            "NI2I" => Some(Self::Ni2I),
            _ => None,
        }
    }
}

/// One typed outgoing edge entry inside an ACDC `e` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRule<'a> {
    label: Cow<'a, str>,
    node: Said<'static>,
    schema: Option<Said<'static>>,
    operator: Option<EdgeOperator>,
}

impl<'a> EdgeRule<'a> {
    /// Construct an edge named `label` pointing to `node` (`"n"`).
    #[must_use]
    pub fn new(label: impl Into<Cow<'a, str>>, node: Said<'_>) -> Self {
        Self {
            label: label.into(),
            node: node.into_static(),
            schema: None,
            operator: None,
        }
    }

    /// Constrain the target credential's schema SAID (`"s"`).
    #[must_use]
    pub fn with_schema(mut self, schema: Said<'_>) -> Self {
        self.schema = Some(schema.into_static());
        self
    }

    /// Set an explicit per-edge operator (`"o"`), overriding any top-level `e.o`.
    #[must_use]
    pub const fn with_operator(mut self, operator: EdgeOperator) -> Self {
        self.operator = Some(operator);
        self
    }

    /// The edge's member label in `e`.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Target credential SAID (`"n"`).
    #[must_use]
    pub const fn node(&self) -> &Said<'static> {
        &self.node
    }

    /// Optional target schema SAID constraint (`"s"`).
    #[must_use]
    pub const fn schema(&self) -> Option<&Said<'static>> {
        self.schema.as_ref()
    }

    /// Optional per-edge operator (`"o"`).
    #[must_use]
    pub const fn operator(&self) -> Option<EdgeOperator> {
        self.operator
    }
}

/// Validated attributes payload waiting to be assembled with an optional
/// subject nonce (`a.u`) at build time.
#[derive(Debug, Clone)]
struct AttributesSpec {
    issuee: Option<Identifier<'static>>,
    /// Exact canonical inner member bytes (between `{` and `}`), empty when `{}`
    /// or omitted.
    extra_members: String,
}

/// Exclusive attribute configuration on [`AcdcBuilder`]: either an `a` section
/// or a top-level `A` aggregate digest (`AGID`).
#[derive(Debug, Clone)]
enum BuilderAttributes {
    Section(AttributesSpec),
    Aggregate(Digest<'static>),
}

/// A sealed section ready to emit either expanded or compacted.
#[derive(Debug, Clone)]
struct SealedSection {
    said: Said<'static>,
    block: SadBlock<'static>,
}

impl SealedSection {
    fn into_field(self, disclosure: SectionDisclosure) -> AcdcField<'static, SadBlock<'static>> {
        match disclosure {
            SectionDisclosure::Expanded => AcdcField::Block(self.block),
            SectionDisclosure::CompactSaid => AcdcField::Said(self.said),
        }
    }
}

/// Builder for V1 ACDC credentials (`ACDC10JSON...`) with graduated disclosure.
#[derive(Debug, Clone)]
#[must_use]
pub struct AcdcBuilder {
    issuer: Identifier<'static>,
    schema: AcdcField<'static, SadBlock<'static>>,
    nonce: Option<Noncer<'static>>,
    subject_nonce: Option<Noncer<'static>>,
    registry: Option<AcdcField<'static, SadBlock<'static>>>,
    attributes: Option<BuilderAttributes>,
    edges: Option<SealedSection>,
    rules: Option<SealedSection>,
    disclosure: AcdcDisclosure,
}

impl AcdcBuilder {
    /// Start an ACDC credential for `issuer` and `schema` (bare SAID or inline
    /// schema block).
    pub fn new(issuer: Identifier<'_>, schema: AcdcField<'_, SadBlock<'_>>) -> Self {
        Self {
            issuer: issuer.into_static(),
            schema: schema.into_static(),
            nonce: None,
            subject_nonce: None,
            registry: None,
            attributes: None,
            edges: None,
            rules: None,
            disclosure: AcdcDisclosure::Full,
        }
    }

    /// Start an ACDC credential referencing `schema` by its SAID.
    pub fn with_schema_said(issuer: Identifier<'_>, schema: Said<'_>) -> Self {
        Self::new(issuer, AcdcField::Said(schema))
    }

    /// Set the top-level credential nonce (`u`).
    pub fn nonce(mut self, nonce: Noncer<'_>) -> Self {
        self.nonce = Some(nonce.into_static());
        self
    }

    /// Set the subject attributes block nonce (`a.u`).
    pub fn subject_nonce(mut self, nonce: Noncer<'_>) -> Self {
        self.subject_nonce = Some(nonce.into_static());
        self
    }

    /// Set the governing registry SAID (`ri`).
    pub fn registry(mut self, registry: Said<'_>) -> Self {
        self.registry = Some(AcdcField::Said(registry.into_static()));
        self
    }

    /// Configure a targeted `a` attributes block naming `issuee` (`a.i`) and
    /// optional extra canonical JSON object fields.
    ///
    /// # Errors
    ///
    /// Rejects non-canonical JSON, non-object inputs, nesting past
    /// [`MostCompactForm::MAX_DEPTH`], duplicate keys, or top-level fields
    /// shadowing the reserved `"d"`, `"u"`, or `"i"` slots.
    pub fn targeted_attributes(
        mut self,
        issuee: Identifier<'_>,
        extra_json: Option<&str>,
    ) -> Result<Self, CodecError> {
        let extra_members = match extra_json {
            Some(extra) => extract_extra_attribute_members(extra)?,
            None => String::new(),
        };
        self.attributes = Some(BuilderAttributes::Section(AttributesSpec {
            issuee: Some(issuee.into_static()),
            extra_members,
        }));
        Ok(self)
    }

    /// Configure an untargeted `a` attributes block (no `a.i`) from a canonical
    /// JSON object of extra fields.
    ///
    /// # Errors
    ///
    /// Rejects non-canonical JSON, non-object inputs, nesting past
    /// [`MostCompactForm::MAX_DEPTH`], duplicate keys, or top-level fields
    /// shadowing the reserved `"d"`, `"u"`, or `"i"` slots.
    pub fn untargeted_attributes(mut self, extra_json: &str) -> Result<Self, CodecError> {
        let extra_members = extract_extra_attribute_members(extra_json)?;
        self.attributes = Some(BuilderAttributes::Section(AttributesSpec {
            issuee: None,
            extra_members,
        }));
        Ok(self)
    }

    /// Configure top-level aggregate attributes (`A`) carrying `agid`
    /// (`keripy` `Aggor` AGID), replacing any `a` attributes section.
    pub fn aggregate_attributes(mut self, agid: Digest<'_>) -> Self {
        self.attributes = Some(BuilderAttributes::Aggregate(agid.into_static()));
        self
    }

    /// Configure and `SAIDify` the `e` edges section from typed [`EdgeRule`]s.
    ///
    /// # Errors
    ///
    /// Rejects reserved labels (`"d"`, `"o"`), duplicate edge labels, or SAID
    /// computation errors.
    pub fn edges(
        mut self,
        top_operator: Option<EdgeOperator>,
        rules: &[EdgeRule<'_>],
    ) -> Result<Self, CodecError> {
        let mut seen = BTreeSet::new();
        for rule in rules {
            let label = rule.label();
            if matches!(label, "d" | "o") {
                return Err(BuilderError::ReservedSectionField {
                    section: "e",
                    field: label.to_owned(),
                }
                .into());
            }
            if !seen.insert(label) {
                return Err(BuilderError::DuplicateSectionField {
                    section: "e",
                    field: label.to_owned(),
                }
                .into());
            }
        }

        let placeholder =
            ACDC_SAID_CODE
                .placeholder()
                .map_err(|source| InternalError::PlaceholderPrimitive {
                    source: source.into(),
                })?;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"{\"d\":\"");
        buf.extend_from_slice(placeholder.as_bytes());
        buf.push(b'"');
        if let Some(op) = top_operator {
            buf.extend_from_slice(b",\"o\":");
            JsonWriter::write_str(&mut buf, op.as_str());
        }
        for rule in rules {
            buf.push(b',');
            JsonWriter::write_str(&mut buf, rule.label());
            buf.extend_from_slice(b":{\"n\":");
            rule.node().encode(&mut buf);
            if let Some(schema) = rule.schema() {
                buf.extend_from_slice(b",\"s\":");
                schema.encode(&mut buf);
            }
            if let Some(op) = rule.operator() {
                buf.extend_from_slice(b",\"o\":");
                JsonWriter::write_str(&mut buf, op.as_str());
            }
            buf.push(b'}');
        }
        buf.push(b'}');

        self.edges = Some(saidify_section(buf)?);
        Ok(self)
    }

    /// Configure and `SAIDify` the `r` rules section from a canonical JSON object.
    ///
    /// Any empty `"d": ""` slots (top-level or nested rule clauses) are
    /// `SAIDified` leaf-first over their expanded JSON bytes, and any pre-filled
    /// nested SAIDs are verified under [`SadCodes::verify_saidified_map`].
    ///
    /// # Errors
    ///
    /// Rejects non-canonical JSON, non-object inputs, nesting past
    /// [`MostCompactForm::MAX_DEPTH`], duplicate keys, malformed or mismatched
    /// nested `d` values, or SAID computation failures.
    pub fn rules_json(mut self, rules: &str) -> Result<Self, CodecError> {
        let raw = rules.as_bytes();
        let mut sc = Scanner::with_budget(raw, JsonBudget::from(BUILDER_JSON_LIMITS));
        sc.object_value_span()?;
        sc.finish()?;

        let sealed = seal_rule_object(raw)?;
        let said = sealed.said.ok_or(DeserializeError::MissingField("d"))?;
        SadCodes::verify_saidified_map(&sealed.bytes, BUILDER_JSON_LIMITS)?;
        let payload = from_utf8(&sealed.bytes)
            .map_err(|_err| InternalError::EventLayout("sealed rule block is not UTF-8"))?
            .to_owned();
        self.rules = Some(SealedSection {
            said,
            block: SadBlock::verbatim(Cow::Owned(payload)),
        });
        Ok(self)
    }

    /// Select the credential's disclosure form (default [`AcdcDisclosure::Full`]).
    pub const fn disclosure(mut self, disclosure: AcdcDisclosure) -> Self {
        self.disclosure = disclosure;
        self
    }

    /// Seal all sections, apply the selected disclosure form, and serialize
    /// the outer ACDC credential.
    ///
    /// # Errors
    ///
    /// Returns [`BuilderError::MetadataForbidsNonEmptyNonce`] when
    /// [`AcdcDisclosure::Metadata`] is selected alongside a non-empty top-level
    /// `nonce`, or any canonical-JSON / SAID validation error.
    pub fn build(self) -> Result<SerializedAcdc, CodecError> {
        let nonce = if self.disclosure == AcdcDisclosure::Metadata {
            match self.nonce {
                None => Some(empty_noncer()?),
                Some(existing) if existing.code() == &NoncerCode::Empty => Some(existing),
                Some(_) => return Err(BuilderError::MetadataForbidsNonEmptyNonce.into()),
            }
        } else {
            self.nonce
        };
        if let AcdcField::Block(schema_block) = &self.schema {
            let mut sc = Scanner::with_budget(
                schema_block.payload().as_bytes(),
                JsonBudget::from(BUILDER_JSON_LIMITS),
            );
            sc.object_value_span()?;
            sc.finish()?;
            SadCodes::verify_nested_schema_block(schema_block.payload().as_bytes())?;
        }

        let disclosures = self.disclosure.sections();

        let attributes = match self.attributes {
            Some(BuilderAttributes::Section(spec)) => {
                let sealed = build_attributes_section(&spec, self.subject_nonce.as_ref())?;
                Some(AcdcAttributes::Section(
                    sealed.into_field(disclosures.attributes),
                ))
            }
            Some(BuilderAttributes::Aggregate(agid)) => {
                if self.subject_nonce.is_some() {
                    return Err(BuilderError::AggregateForbidsSubjectNonce.into());
                }
                Some(AcdcAttributes::Aggregate(agid))
            }
            None => None,
        };
        let edges = self
            .edges
            .map(|section| section.into_field(disclosures.edges));
        let rules = self
            .rules
            .map(|section| section.into_field(disclosures.rules));

        let placeholder_said = Said::from_matter(dummy_saider(ACDC_SAID_CODE)?);
        let acdc = Acdc::new(AcdcFields {
            said: placeholder_said,
            nonce,
            issuer: self.issuer,
            registry: self.registry,
            schema: self.schema,
            attributes,
            edges,
            rules,
        });
        acdc.serialize()
    }
}

fn empty_noncer() -> Result<Noncer<'static>, CodecError> {
    MatterBuilder::new()
        .with_code(NoncerCode::Empty)
        .with_raw(Cow::<[u8]>::Borrowed(&[]))
        .map_err(|source| InternalError::PlaceholderPrimitive {
            source: source.into(),
        })?
        .build()
        .map_err(|source| InternalError::PlaceholderPrimitive { source }.into())
}

/// Validate `extra` as one canonical JSON object with no top-level `"d"`, `"u"`,
/// or `"i"` keys, returning the inner member slice between `{` and `}`.
fn extract_extra_attribute_members(extra: &str) -> Result<String, CodecError> {
    let raw = extra.as_bytes();
    let mut sc = Scanner::with_budget(raw, JsonBudget::from(BUILDER_JSON_LIMITS));
    sc.expect("{")?;
    let mut seen = BTreeSet::new();
    let mut containers = Vec::new();
    if !sc.take_lit("}")? {
        loop {
            let key = sc.json_string()?;
            if matches!(key.value, "d" | "u" | "i") {
                return Err(BuilderError::ReservedSectionField {
                    section: "a",
                    field: key.value.to_owned(),
                }
                .into());
            }
            if !seen.insert(key.value) {
                return Err(BuilderError::DuplicateSectionField {
                    section: "a",
                    field: key.value.to_owned(),
                }
                .into());
            }
            sc.expect(":")?;
            containers.clear();
            sc.canonical_value(&mut containers)?;
            if !sc.take_lit(",")? {
                break;
            }
        }
        sc.expect("}")?;
    }
    sc.finish()?;
    let end = extra
        .len()
        .checked_sub(1)
        .ok_or(InternalError::EventLayout(
            "validated JSON object too short",
        ))?;
    let inner = extra.get(1..end).ok_or(InternalError::EventLayout(
        "validated JSON object too short",
    ))?;
    Ok(inner.to_owned())
}

fn build_attributes_section(
    spec: &AttributesSpec,
    subject_nonce: Option<&Noncer<'static>>,
) -> Result<SealedSection, CodecError> {
    let placeholder =
        ACDC_SAID_CODE
            .placeholder()
            .map_err(|source| InternalError::PlaceholderPrimitive {
                source: source.into(),
            })?;
    let mut buf = Vec::new();
    buf.extend_from_slice(b"{\"d\":\"");
    buf.extend_from_slice(placeholder.as_bytes());
    buf.push(b'"');
    if let Some(nonce) = subject_nonce {
        buf.extend_from_slice(b",\"u\":");
        if nonce.code() == &NoncerCode::Empty {
            buf.extend_from_slice(b"\"\"");
        } else {
            nonce.encode(&mut buf);
        }
    }
    if let Some(issuee) = &spec.issuee {
        buf.extend_from_slice(b",\"i\":");
        issuee.encode(&mut buf);
    }
    if !spec.extra_members.is_empty() {
        buf.push(b',');
        buf.extend_from_slice(spec.extra_members.as_bytes());
    }
    buf.push(b'}');
    saidify_section(buf)
}

fn saidify_section(mut buf: Vec<u8>) -> Result<SealedSection, CodecError> {
    let codes =
        SadCodes::from_pairs(&[("d", ACDC_SAID_CODE)]).map_err(InternalError::SadConfiguration)?;
    let parsed = codes.saidify(&mut buf)?;
    let said_str = parsed
        .said("d")
        .ok_or(DeserializeError::MissingField("d"))?;
    let said = Field::new("d", said_str).decode::<Said>()?.into_static();
    let payload = from_utf8(&buf)
        .map_err(|_err| InternalError::EventLayout("SAIDified section is not UTF-8"))?
        .to_owned();
    Ok(SealedSection {
        said,
        block: SadBlock::verbatim(Cow::Owned(payload)),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleScope {
    Root,
    NestedClause,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemberSeparator {
    First,
    Subsequent,
}

#[derive(Clone, Copy)]
struct RuleSaidClaim<'a> {
    code: DigestCode,
    claimed: Option<&'a str>,
}

struct RuleMember<'a> {
    key: &'a str,
    value_span: Range<usize>,
}

struct ScannedRuleObject<'a> {
    members: Vec<RuleMember<'a>>,
    d_claim: Option<RuleSaidClaim<'a>>,
}

struct SealedRuleObject {
    bytes: Vec<u8>,
    said: Option<Said<'static>>,
}

struct RuleSealFrame<'a> {
    raw: &'a [u8],
    effective_claim: Option<RuleSaidClaim<'a>>,
    out: Vec<u8>,
    separator: MemberSeparator,
    members: IntoIter<RuleMember<'a>>,
}

fn scan_rule_object(raw: &[u8]) -> Result<ScannedRuleObject<'_>, CodecError> {
    let mut sc = Scanner::new(raw);
    sc.expect("{")?;
    let mut members: Vec<RuleMember<'_>> = Vec::new();
    let mut d_claim: Option<RuleSaidClaim<'_>> = None;

    if !sc.take_lit("}")? {
        loop {
            let key = sc.json_string()?;
            sc.expect(":")?;
            let value_span = sc.value_span()?;
            if key.value == "d" {
                d_claim = Some(parse_rule_said_claim(raw, value_span.clone())?);
            }
            members.push(RuleMember {
                key: key.value,
                value_span,
            });
            if !sc.take_lit(",")? {
                break;
            }
        }
        sc.expect("}")?;
    }
    sc.finish()?;
    Ok(ScannedRuleObject { members, d_claim })
}

fn parse_rule_said_claim(
    raw: &[u8],
    val_span: Range<usize>,
) -> Result<RuleSaidClaim<'_>, CodecError> {
    let val_bytes = raw
        .get(val_span)
        .ok_or(InternalError::EventLayout("rule value span out of bounds"))?;
    if val_bytes.first() != Some(&b'"') {
        return Err(SaidError::InvalidNestedSaid {
            label: "d",
            reason: String::from("rule `d` field must be a string"),
        }
        .into());
    }
    let mut val_sc = Scanner::new(val_bytes);
    let val_str = val_sc.json_string()?.value;
    if val_str.as_bytes().contains(&b'\\') {
        return Err(SaidError::InvalidNestedSaid {
            label: "d",
            reason: String::from("rule `d` field contains escapes"),
        }
        .into());
    }
    if val_str.is_empty() || val_str.bytes().all(|b| b == b'#') {
        return Ok(RuleSaidClaim {
            code: ACDC_SAID_CODE,
            claimed: None,
        });
    }
    let code = infer_digest_code(val_str).map_err(|err| SaidError::InvalidNestedSaid {
        label: "d",
        reason: err.to_string(),
    })?;
    Ok(RuleSaidClaim {
        code,
        claimed: Some(val_str),
    })
}

fn open_rule_frame(raw: &[u8], scope: RuleScope) -> Result<RuleSealFrame<'_>, CodecError> {
    let scanned = scan_rule_object(raw)?;
    let capacity = raw
        .len()
        .checked_add(64)
        .ok_or(InternalError::EventLayout("rule buffer capacity overflow"))?;
    let mut out = Vec::with_capacity(capacity);
    out.push(b'{');
    let (effective_claim, separator) =
        match (scanned.d_claim, scope) {
            (Some(claim), _) => (Some(claim), MemberSeparator::First),
            (None, RuleScope::Root) => {
                let claim = RuleSaidClaim {
                    code: ACDC_SAID_CODE,
                    claimed: None,
                };
                let placeholder = claim.code.placeholder().map_err(|source| {
                    InternalError::PlaceholderPrimitive {
                        source: source.into(),
                    }
                })?;
                out.extend_from_slice(b"\"d\":\"");
                out.extend_from_slice(placeholder.as_bytes());
                out.push(b'"');
                (Some(claim), MemberSeparator::Subsequent)
            }
            (None, RuleScope::NestedClause) => (None, MemberSeparator::First),
        };
    Ok(RuleSealFrame {
        raw,
        effective_claim,
        out,
        separator,
        members: scanned.members.into_iter(),
    })
}

fn finish_rule_frame(mut frame: RuleSealFrame<'_>) -> Result<SealedRuleObject, CodecError> {
    frame.out.push(b'}');
    let Some(claim) = frame.effective_claim else {
        return Ok(SealedRuleObject {
            bytes: frame.out,
            said: None,
        });
    };
    let codes =
        SadCodes::from_pairs(&[("d", claim.code)]).map_err(InternalError::SadConfiguration)?;
    let parsed = codes.saidify(&mut frame.out)?;
    let computed_str = parsed
        .said("d")
        .ok_or(DeserializeError::MissingField("d"))?;
    if let Some(claimed) = claim.claimed
        && claimed != computed_str
    {
        return Err(SaidError::SaidMismatch {
            expected: claimed.to_owned(),
            computed: computed_str.to_owned(),
        }
        .into());
    }
    let said = Field::new("d", computed_str)
        .decode::<Said>()?
        .into_static();
    Ok(SealedRuleObject {
        bytes: frame.out,
        said: Some(said),
    })
}

/// Iteratively seal a canonical JSON rule map leaf-first without recursion. At
/// [`RuleScope::Root`], a missing top-level `"d"` is prepended; any `"d": ""`
/// or placeholder `"d"` is backfilled via [`SadCodes::saidify`], and any
/// pre-filled `"d"` must match its expanded block digest.
fn seal_rule_object(raw: &[u8]) -> Result<SealedRuleObject, CodecError> {
    let mut stack: Vec<RuleSealFrame<'_>> = Vec::new();
    stack.push(open_rule_frame(raw, RuleScope::Root)?);

    loop {
        let next_nested = {
            let current = stack
                .last_mut()
                .ok_or(InternalError::EventLayout("rule seal stack underflow"))?;
            if let Some(member) = current.members.next() {
                if current.separator == MemberSeparator::Subsequent {
                    current.out.push(b',');
                }
                current.separator = MemberSeparator::Subsequent;
                current.out.push(b'"');
                current.out.extend_from_slice(member.key.as_bytes());
                current.out.extend_from_slice(b"\":");
                if member.key == "d" {
                    let claim = current
                        .effective_claim
                        .ok_or(InternalError::EventLayout("`d` member without claim"))?;
                    let placeholder = claim.code.placeholder().map_err(|source| {
                        InternalError::PlaceholderPrimitive {
                            source: source.into(),
                        }
                    })?;
                    current.out.push(b'"');
                    current.out.extend_from_slice(placeholder.as_bytes());
                    current.out.push(b'"');
                    continue;
                }
                let val_bytes = current
                    .raw
                    .get(member.value_span)
                    .ok_or(InternalError::EventLayout("rule member span out of bounds"))?;
                if val_bytes.first() == Some(&b'{') {
                    Some(val_bytes)
                } else {
                    current.out.extend_from_slice(val_bytes);
                    continue;
                }
            } else {
                None
            }
        };

        if let Some(nested_bytes) = next_nested {
            if stack.len() >= MostCompactForm::MAX_DEPTH {
                return Err(DeserializeError::JsonDepthLimit {
                    offset: 0,
                    limit: MostCompactForm::MAX_DEPTH,
                }
                .into());
            }
            stack.push(open_rule_frame(nested_bytes, RuleScope::NestedClause)?);
            continue;
        }

        let finished_frame = stack
            .pop()
            .ok_or(InternalError::EventLayout("rule seal stack underflow"))?;
        let sealed = finish_rule_frame(finished_frame)?;
        if let Some(parent) = stack.last_mut() {
            parent.out.extend_from_slice(&sealed.bytes);
        } else {
            return Ok(sealed);
        }
    }
}
