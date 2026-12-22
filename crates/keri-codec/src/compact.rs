//! The ACDC most-compact SAID algorithm.
//!
//! keripy `core/mapping.py` `Compactor.compact` at pin `de59bc7d`: a field
//! map is compacted leaf-first. Every nested map is compacted first; a
//! nested map carrying a `d` field is then replaced by its SAID, computed
//! over its own compacted rendering with `d` dummied. A nested map without
//! `d` stays inline in compacted form. Each `d` digests under the code of
//! its present value, or Blake3-256 when that value is empty or does not
//! parse; a value with a non-digest code is rejected.
//!
//! An ACDC v2 message's SAID is computed over its most compact form
//! (`core/serdering.py` `SerderACDC._compute`): a non-empty schema map `s`
//! is replaced by its `$id` (digested over the schema with `$id` dummied,
//! without compacting its nested maps), each non-empty `a`, `e` and `r` map
//! with a `d` by its compacted SAID, and the version string carries the
//! compact size. A section without its own said field stays as written. The
//! expanded message keeps its own size and the compact SAID.
//!
//! keripy's verification recomputes every nested SAID and never reads a
//! filled nested `d`. [`MostCompactForm::verify_acdc`] is stricter: a filled
//! nested `d` must equal its computed value, while an empty one (keripy's
//! expanded output) is accepted.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use core::str::from_utf8;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode as _, DigestCode};
use cesr::core::primitives::Saider;
use cesr::core::version::VersionField;
use keri_events::Said;

use crate::codec::blindable::AcdcV2Version;
use crate::codec::scanner::{JsonBudget, Scanner};
use crate::error::{CodecError, CompactSaidError, InternalError, SaidError, VersionGrammarError};
use crate::said::SadCodes;
use crate::serialize::VersionSlot;
use crate::traits::JsonLimits;

/// The said label of every compactable map.
const SAID: &str = "d";
/// The said label of a schema section.
const SCHEMA_ID: &str = "$id";
/// The ilks keripy compacts; an absent `t` compacts too.
const COMPACTABLE: [&str; 4] = ["acm", "act", "acg", "ace"];

/// A field map's most compact rendering, its SAID, and every block SAID
/// computed on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MostCompactForm {
    raw: Vec<u8>,
    said: Option<Said<'static>>,
    leaves: Vec<(String, Said<'static>)>,
}

/// How a filled nested said field is treated.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Nested {
    /// Overwritten by its computed value, as keripy's `makify` does.
    Recompute,
    /// Compared with its computed value unless empty.
    Verify,
}

/// One member of a canonical JSON object.
struct Member<'a> {
    label: &'a str,
    value: &'a [u8],
    span: Range<usize>,
}

impl<'a> Member<'a> {
    /// Every member of the object `raw`, which has already been validated
    /// under the caller's limits.
    fn all(raw: &'a [u8]) -> Result<Vec<Self>, CodecError> {
        let mut sc = Scanner::new(raw);
        sc.expect("{")?;
        let mut members = Vec::new();
        if sc.take_lit("}")? {
            return Ok(members);
        }
        loop {
            let label = sc.string()?.value;
            sc.expect(":")?;
            let span = sc.value_span()?;
            let value = raw
                .get(span.clone())
                .ok_or(InternalError::EventLayout("member span out of bounds"))?;
            members.push(Self { label, value, span });
            if !sc.take_lit(",")? {
                sc.expect("}")?;
                return Ok(members);
            }
        }
    }

    fn non_empty_object(&self) -> bool {
        self.value.first() == Some(&b'{') && self.value != b"{}"
    }

    fn non_empty_array(&self) -> bool {
        self.value.first() == Some(&b'[') && self.value != b"[]"
    }

    /// A string value's encoded contents and their span.
    fn text(&self) -> Option<(&'a str, Range<usize>)> {
        let inner = self.value.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
        let start = self.span.start.checked_add(1)?;
        let end = self.span.end.checked_sub(1)?;
        Some((from_utf8(inner).ok()?, start..end))
    }
}

/// A dummied said slot in a rendering.
struct Slot<'a> {
    /// The placeholder's span in the rendering.
    span: Range<usize>,
    code: DigestCode,
    /// The value as written and its span in the source object.
    claimed: &'a str,
    source: Range<usize>,
}

/// A said computed over a rendering, with the value it replaces.
struct Sealed<'a> {
    said: Said<'static>,
    claimed: &'a str,
    source: Range<usize>,
}

/// A rendering under construction.
struct Render<'a> {
    raw: Vec<u8>,
    slot: Option<Slot<'a>>,
}

impl<'a> Render<'a> {
    /// Re-render the object `raw`, dummying its `said_label` member at
    /// `path` and handing every other member to `other`.
    fn fold(
        raw: &'a [u8],
        path: &str,
        said_label: &str,
        mut other: impl FnMut(&Member<'a>, &mut Vec<u8>) -> Result<(), CodecError>,
    ) -> Result<Self, CodecError> {
        let mut render = Self {
            raw: Vec::with_capacity(raw.len()),
            slot: None,
        };
        render.raw.push(b'{');
        for (index, member) in Member::all(raw)?.iter().enumerate() {
            if index > 0 {
                render.raw.push(b',');
            }
            render.raw.push(b'"');
            render.raw.extend_from_slice(member.label.as_bytes());
            render.raw.extend_from_slice(b"\":");
            if member.label == said_label {
                render.dummy(path, member)?;
            } else {
                other(member, &mut render.raw)?;
            }
        }
        render.raw.push(b'}');
        Ok(render)
    }

    fn dummy(&mut self, path: &str, member: &Member<'a>) -> Result<(), CodecError> {
        let (claimed, source) = member
            .text()
            .ok_or_else(|| CompactSaidError::NonStringSaid {
                path: path.to_owned(),
            })?;
        let code = Self::code(path, claimed)?;
        let placeholder = code
            .placeholder()
            .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;
        self.raw.push(b'"');
        let start = self.raw.len();
        self.raw.extend_from_slice(placeholder.as_bytes());
        self.slot = Some(Slot {
            span: start..self.raw.len(),
            code,
            claimed,
            source,
        });
        self.raw.push(b'"');
        Ok(())
    }

    /// keripy `Mapper` said-code rule: the present value's code, Blake3-256
    /// for an empty or unparseable value.
    fn code(path: &str, claimed: &str) -> Result<DigestCode, CompactSaidError> {
        MatterBuilder::new()
            .from_qualified_base64(claimed.as_bytes())
            .ok()
            .map_or(Ok(DigestCode::Blake3_256), |matter| {
                DigestCode::try_from(*matter.code()).map_err(|source| {
                    CompactSaidError::NonDigestiveSaid {
                        path: path.to_owned(),
                        source,
                    }
                })
            })
    }

    /// Digest the dummied rendering and splice the said into its slot.
    fn seal(mut self) -> Result<(Vec<u8>, Option<Sealed<'a>>), CodecError> {
        let Some(slot) = self.slot else {
            return Ok((self.raw, None));
        };
        let said = Saider::digest(slot.code, &self.raw).map_err(SaidError::from)?;
        SadCodes::patch_slot(&mut self.raw, &slot.span, said.to_qb64().as_bytes())?;
        Ok((
            self.raw,
            Some(Sealed {
                said: Said::from_matter(said),
                claimed: slot.claimed,
                source: slot.source,
            }),
        ))
    }
}

/// The leaf-first walk over nested maps.
struct Walk {
    nested: Nested,
    leaves: Vec<(String, Said<'static>)>,
}

impl Walk {
    const fn new(nested: Nested) -> Self {
        Self {
            nested,
            leaves: Vec::new(),
        }
    }

    /// Compact the map `raw` at `path`: its compact rendering and, when it
    /// has a `d`, its SAID.
    fn map(
        &mut self,
        raw: &[u8],
        path: &str,
    ) -> Result<(Vec<u8>, Option<Said<'static>>), CodecError> {
        let render = Render::fold(raw, path, SAID, |member, out| {
            if member.value.first() != Some(&b'{') {
                out.extend_from_slice(member.value);
                return Ok(());
            }
            match self.map(member.value, &format!("{path}.{}", member.label))? {
                (_, Some(said)) => Self::quote(out, &said.to_qb64()),
                (compact, None) => out.extend_from_slice(&compact),
            }
            Ok(())
        })?;
        let (compact, said) = render.seal()?;
        let Some(sealed) = said else {
            return Ok((compact, None));
        };
        self.check(path, &sealed)?;
        self.leaves.push((path.to_owned(), sealed.said.clone()));
        Ok((compact, Some(sealed.said)))
    }

    /// A schema section's `$id`, digested without compacting nested maps.
    fn schema(&self, raw: &[u8]) -> Result<Option<Said<'static>>, CodecError> {
        let render = Render::fold(raw, ".s", SCHEMA_ID, |member, out| {
            out.extend_from_slice(member.value);
            Ok(())
        })?;
        let (_, id) = render.seal()?;
        let Some(sealed) = id else {
            return Ok(None);
        };
        self.check(".s", &sealed)?;
        Ok(Some(sealed.said))
    }

    fn check(&self, path: &str, sealed: &Sealed<'_>) -> Result<(), CompactSaidError> {
        let computed = sealed.said.to_qb64();
        if self.nested == Nested::Verify && !sealed.claimed.is_empty() && sealed.claimed != computed
        {
            return Err(CompactSaidError::NestedSaidMismatch {
                path: path.to_owned(),
                claimed: sealed.claimed.to_owned(),
                computed,
            });
        }
        Ok(())
    }

    fn quote(out: &mut Vec<u8>, text: &str) {
        out.push(b'"');
        out.extend_from_slice(text.as_bytes());
        out.push(b'"');
    }
}

/// The version field of an ACDC message: its span in the source and in the
/// compact form.
struct TopVersion {
    field: VersionField,
    source: Range<usize>,
    compact: Range<usize>,
}

/// The top-level fields of an ACDC message that compaction rewrites.
#[derive(Default)]
struct Top {
    version: Option<TopVersion>,
}

impl Top {
    fn member(
        &mut self,
        walk: &mut Walk,
        member: &Member<'_>,
        out: &mut Vec<u8>,
    ) -> Result<(), CodecError> {
        match member.label {
            "v" => self.version(member, out)?,
            "t" => match member.text() {
                Some((ilk, _)) if COMPACTABLE.contains(&ilk) => {
                    out.extend_from_slice(member.value);
                }
                _ => {
                    return Err(CompactSaidError::NotCompactable {
                        ilk: member.text().map_or_else(
                            || String::from_utf8_lossy(member.value).into_owned(),
                            |(ilk, _)| ilk.to_owned(),
                        ),
                    }
                    .into());
                }
            },
            "A" if member.non_empty_array() => {
                return Err(CompactSaidError::UnsupportedAggregate.into());
            }
            "s" if member.non_empty_object() => match walk.schema(member.value)? {
                Some(id) => Walk::quote(out, &id.to_qb64()),
                None => out.extend_from_slice(member.value),
            },
            "a" | "e" | "r" if member.non_empty_object() => {
                match walk.map(member.value, &format!(".{}", member.label))?.1 {
                    Some(said) => Walk::quote(out, &said.to_qb64()),
                    None => out.extend_from_slice(member.value),
                }
            }
            _ => out.extend_from_slice(member.value),
        }
        Ok(())
    }

    fn version(&mut self, member: &Member<'_>, out: &mut Vec<u8>) -> Result<(), CodecError> {
        let (text, source) = member.text().ok_or_else(|| {
            VersionGrammarError::InvalidVersionString("version is not a string".to_owned())
        })?;
        let (field, rest) =
            VersionField::parse(text.as_bytes()).map_err(VersionGrammarError::from)?;
        if !rest.is_empty() {
            return Err(VersionGrammarError::InvalidVersionString(format!(
                "expected exactly a {}-byte version string, got {} bytes",
                field.wire_len(),
                text.len()
            ))
            .into());
        }
        AcdcV2Version::check(&field)?;
        out.push(b'"');
        let start = out.len();
        out.extend_from_slice(text.as_bytes());
        self.version = Some(TopVersion {
            field,
            source,
            compact: start..out.len(),
        });
        out.push(b'"');
        Ok(())
    }
}

/// An ACDC message compacted, with the source spans its SAID and size go in.
struct CompactMessage {
    form: MostCompactForm,
    said: Said<'static>,
    version: VersionSlot,
    said_source: Range<usize>,
    claimed: String,
}

impl MostCompactForm {
    /// Compact a canonical JSON field map leaf-first (keripy
    /// `Compactor.compact`), computing every nested SAID.
    ///
    /// # Errors
    ///
    /// A canonical-JSON rejection under `limits`, or a
    /// [`CompactSaidError`] for a said field that is not a string or carries
    /// a non-digest code.
    pub fn of_map(map: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        Self::validate(map, limits)?;
        let mut walk = Walk::new(Nested::Recompute);
        let (raw, said) = walk.map(map, "")?;
        Ok(Self {
            raw,
            said,
            leaves: walk.leaves,
        })
    }

    /// Fill an expanded ACDC v2 message's `d` with the SAID of its most
    /// compact form and its version size with its own length, in place
    /// (keripy `SerderACDC(makify=True)`). Filled nested `d` values are
    /// recomputed, not checked, and left as written.
    ///
    /// # Errors
    ///
    /// [`SaidError::InvalidSlotWidth`] when the `d` value is not as wide as
    /// its code's SAID; otherwise as [`Self::verify_acdc`], without the SAID
    /// comparisons.
    pub fn saidify_acdc(raw: &mut [u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let message = Self::acdc(raw, limits, Nested::Recompute)?;
        let qb64 = message.said.to_qb64();
        if message.said_source.len() != qb64.len() {
            return Err(SaidError::InvalidSlotWidth {
                label: SAID.to_owned(),
                expected: qb64.len(),
                found: message.said_source.len(),
            }
            .into());
        }
        message.version.backpatch(raw, raw.len())?;
        SadCodes::patch_slot(raw, &message.said_source, qb64.as_bytes())?;
        Ok(message.form)
    }

    /// Verify an expanded or compact ACDC v2 message: its version size, its
    /// `d` against the SAID of its most compact form, and every filled
    /// nested `d` against its computed value. Returns the message's most
    /// compact form (keripy `compactify=True`).
    ///
    /// # Errors
    ///
    /// A canonical-JSON or version rejection, [`SaidError::SaidMismatch`]
    /// for the message SAID, or a [`CompactSaidError`]:
    /// [`NestedSaidMismatch`](CompactSaidError::NestedSaidMismatch) for a
    /// nested one, [`NotCompactable`](CompactSaidError::NotCompactable) for
    /// an ilk keripy does not compact, and
    /// [`UnsupportedAggregate`](CompactSaidError::UnsupportedAggregate) for
    /// an `A` aggregate list.
    pub fn verify_acdc(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        let message = Self::acdc(raw, limits, Nested::Verify)?;
        let declared = message.version.field.size();
        if !u32::try_from(raw.len()).is_ok_and(|len| declared == len) {
            return Err(VersionGrammarError::InvalidVersionString(format!(
                "version string size {declared} does not match actual size {}",
                raw.len()
            ))
            .into());
        }
        let computed = message.said.to_qb64();
        if message.claimed != computed {
            return Err(SaidError::SaidMismatch {
                expected: message.claimed,
                computed,
            }
            .into());
        }
        Ok(message.form)
    }

    fn validate(raw: &[u8], limits: JsonLimits) -> Result<(), CodecError> {
        let mut sc = Scanner::with_budget(raw, JsonBudget::from(limits));
        sc.object_value_span()?;
        sc.finish()?;
        Ok(())
    }

    fn acdc(raw: &[u8], limits: JsonLimits, nested: Nested) -> Result<CompactMessage, CodecError> {
        Self::validate(raw, limits)?;
        let mut walk = Walk::new(nested);
        let mut top = Top::default();
        let mut render = Render::fold(raw, "", SAID, |member, out| {
            top.member(&mut walk, member, out)
        })?;
        let version = top
            .version
            .ok_or(CompactSaidError::MissingField { label: "v" })?;
        let compact_len = render.raw.len();
        VersionSlot {
            span: version.compact,
            field: version.field,
        }
        .backpatch(&mut render.raw, compact_len)?;
        let (compact, said) = render.seal()?;
        let sealed = said.ok_or(CompactSaidError::MissingField { label: SAID })?;
        Ok(CompactMessage {
            form: Self {
                raw: compact,
                said: Some(sealed.said.clone()),
                leaves: walk.leaves,
            },
            said: sealed.said,
            version: VersionSlot {
                span: version.source,
                field: version.field,
            },
            said_source: sealed.source,
            claimed: sealed.claimed.to_owned(),
        })
    }

    /// The most compact rendering, its SAID filled in.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The map's own SAID, when it has a said field.
    #[must_use]
    pub const fn said(&self) -> Option<&Said<'static>> {
        self.said.as_ref()
    }

    /// Every nested block SAID, deepest first, keyed by keripy's dotted path
    /// (`""` for the map itself, `.a.b` for a block nested under `a.b`).
    #[must_use]
    pub fn leaves(&self) -> &[(String, Said<'static>)] {
        &self.leaves
    }
}
