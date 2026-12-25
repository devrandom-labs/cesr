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
//!
//! The walk is one pass over the validated source with an explicit stack of
//! open maps, rendering into a single buffer: a nested map is rendered in
//! place and, once it closes with a said field, digested and cut back to its
//! SAID. No byte is rendered or digested more than once, and nesting never
//! reaches the call stack. Nesting is bounded by
//! [`MostCompactForm::MAX_DEPTH`] whatever the caller's limits allow.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use core::str::from_utf8;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode as _, DigestCode};
use cesr::core::matter::error::ValidationError;
use cesr::core::primitives::Saider;
use cesr::core::version::VersionField;
use keri_events::Said;

use crate::codec::blindable::AcdcV2Version;
use crate::codec::scanner::{JsonBudget, Scanner, Spanned};
use crate::error::{
    CodecError, CompactSaidError, DeserializeError, InternalError, SaidError, VersionGrammarError,
};
use crate::said::SadCodes;
use crate::serialize::VersionSlot;
use crate::traits::JsonLimits;

/// The said label of every compactable map.
const SAID: &str = "d";
/// The said label of a schema section.
const SCHEMA_ID: &str = "$id";
/// The version label, which leads an ACDC message.
const VERSION: &str = "v";
/// The ilks keripy compacts; an absent `t` compacts too.
const COMPACTABLE: [&str; 4] = ["acm", "act", "acg", "ace"];

/// A field map's most compact rendering, its SAID, and every block SAID
/// computed on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MostCompactForm {
    raw: Vec<u8>,
    said: Option<Said<'static>>,
    leaves: Vec<CompactLeaf>,
}

/// The SAID of one block, computed while its map was compacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactLeaf {
    path: String,
    said: Said<'static>,
}

impl CompactLeaf {
    /// keripy's dotted path of the block: `""` for the map itself, `.a.b`
    /// for a block nested under `a.b`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The SAID of the block's compact rendering.
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }
}

/// How a filled nested said field is treated.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Nested {
    /// Overwritten by its computed value, as keripy's `makify` does.
    Recompute,
    /// Compared with its computed value unless empty.
    Verify,
    /// Compared with its computed value even when empty (every declared `d`
    /// must already carry its verified SAID).
    VerifyStrict,
}

/// What a map being rendered is, which decides how its members are read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    /// An ACDC message: `v` leads, `t` names a compactable ilk, and the
    /// `s`, `a`, `e` and `r` sections compact.
    Message,
    /// A compactable field map: its said label is `d` and every nested map
    /// compacts first.
    Block,
    /// A schema: its said label is `$id` and nested maps stay as written.
    Schema,
}

/// A dummied said slot in the rendering.
struct Slot<'a> {
    /// The placeholder's span in the rendering.
    span: Range<usize>,
    code: DigestCode,
    /// The value as written and its span in the source.
    claimed: &'a str,
    source: Range<usize>,
}

/// A said computed over a rendering, with the value it replaces.
struct Sealed<'a> {
    said: Said<'static>,
    claimed: &'a str,
    source: Range<usize>,
}

/// One map open in the walk.
struct Frame<'a> {
    section: Section,
    /// The label this map sits under; empty for the root.
    label: &'a str,
    /// Where its rendering starts in the output.
    rendered: usize,
    /// Where it starts in the source.
    source: usize,
    members: usize,
    slot: Option<Slot<'a>>,
}

/// The version field of an ACDC message: its span in the source and in the
/// compact form.
struct TopVersion {
    field: VersionField,
    source: Range<usize>,
    compact: Range<usize>,
}

/// A root map rendered compact, its own said slot still dummied.
struct Rendered<'a> {
    raw: Vec<u8>,
    slot: Option<Slot<'a>>,
    leaves: Vec<CompactLeaf>,
    version: Option<TopVersion>,
}

/// A root map rendered compact with its own said, if it has one, filled in.
struct SealedRoot<'a> {
    raw: Vec<u8>,
    sealed: Option<Sealed<'a>>,
    leaves: Vec<CompactLeaf>,
}

impl<'a> Rendered<'a> {
    /// Digest the dummied rendering and splice the said into its slot.
    fn seal(mut self) -> Result<SealedRoot<'a>, CodecError> {
        let Some(slot) = self.slot else {
            return Ok(SealedRoot {
                raw: self.raw,
                sealed: None,
                leaves: self.leaves,
            });
        };
        let said = Saider::digest(slot.code, &self.raw).map_err(SaidError::from)?;
        SadCodes::patch_slot(&mut self.raw, &slot.span, said.to_qb64().as_bytes())?;
        Ok(SealedRoot {
            raw: self.raw,
            sealed: Some(Sealed {
                said: Said::from_matter(said),
                claimed: slot.claimed,
                source: slot.source,
            }),
            leaves: self.leaves,
        })
    }
}

/// The leaf-first walk over nested maps: one scanner over the source, one
/// output buffer, and the maps open at the cursor.
struct Walk<'a> {
    source: &'a [u8],
    scanner: Scanner<'a>,
    nested: Nested,
    out: Vec<u8>,
    open: Vec<Frame<'a>>,
    leaves: Vec<CompactLeaf>,
    version: Option<TopVersion>,
}

impl<'a> Walk<'a> {
    /// Render the map `source`, already validated under the caller's
    /// limits, as a `root` section.
    fn render(source: &'a [u8], root: Section, nested: Nested) -> Result<Rendered<'a>, CodecError> {
        let mut walk = Self {
            source,
            scanner: Scanner::new(source),
            nested,
            out: Vec::with_capacity(source.len()),
            open: Vec::new(),
            leaves: Vec::new(),
            version: None,
        };
        walk.enter(root, "")?;
        loop {
            if !walk.scanner.take_lit("}")? {
                let label = walk.label()?;
                walk.member(label)?;
                continue;
            }
            if let Some(closed) = walk.close()? {
                walk.scanner.finish()?;
                return Ok(Rendered {
                    raw: walk.out,
                    slot: closed.slot,
                    leaves: walk.leaves,
                    version: walk.version,
                });
            }
        }
    }

    /// Open the map at the cursor, nested under `label`.
    fn enter(&mut self, section: Section, label: &'a str) -> Result<(), CodecError> {
        if self.open.len() >= MostCompactForm::MAX_DEPTH {
            return Err(DeserializeError::JsonDepthLimit {
                offset: self.scanner.pos,
                limit: MostCompactForm::MAX_DEPTH,
            }
            .into());
        }
        let source = self.scanner.pos;
        self.scanner.expect("{")?;
        self.open.push(Frame {
            section,
            label,
            rendered: self.out.len(),
            source,
            members: 0,
            slot: None,
        });
        self.out.push(b'{');
        Ok(())
    }

    fn innermost(&mut self) -> Result<&mut Frame<'a>, InternalError> {
        self.open
            .last_mut()
            .ok_or(InternalError::EventLayout("compaction outside a map"))
    }

    /// Read and render the next member's label in the innermost map.
    fn label(&mut self) -> Result<&'a str, CodecError> {
        let frame = self
            .open
            .last_mut()
            .ok_or(InternalError::EventLayout("compaction outside a map"))?;
        if frame.members > 0 {
            self.scanner.expect(",")?;
            self.out.push(b',');
        }
        frame.members = frame
            .members
            .checked_add(1)
            .ok_or(InternalError::EventLayout("member count overflow"))?;
        let label = self.scanner.json_string()?.value;
        self.scanner.expect(":")?;
        self.out.push(b'"');
        self.out.extend_from_slice(label.as_bytes());
        self.out.extend_from_slice(b"\":");
        Ok(label)
    }

    /// Render the value at the cursor, the innermost map's `label` member.
    fn member(&mut self, label: &'a str) -> Result<(), CodecError> {
        let frame = self.innermost()?;
        match (frame.section, frame.members) {
            (Section::Message, 1) if label == VERSION => self.version(),
            (Section::Message, 1) => Err(CompactSaidError::VersionNotLeading {
                found: label.to_owned(),
            }
            .into()),
            (Section::Message, _) => self.message_member(label),
            (Section::Block, _) if label == SAID => self.dummy(),
            (Section::Block, _) if self.scanner.peek() == Some(b'{') => {
                self.enter(Section::Block, label)
            }
            (Section::Schema, _) if label == SCHEMA_ID => self.dummy(),
            (Section::Block | Section::Schema, _) => self.verbatim().map(|_| ()),
        }
    }

    /// A member of an ACDC message after its leading `v`.
    fn message_member(&mut self, label: &'a str) -> Result<(), CodecError> {
        match label {
            SAID => self.dummy(),
            "t" => self.ilk(),
            "A" if self.holds(*b"[]") => Err(CompactSaidError::UnsupportedAggregate.into()),
            "s" if self.holds(*b"{}") => self.enter(Section::Schema, label),
            "a" | "e" | "r" if self.holds(*b"{}") => self.enter(Section::Block, label),
            _ => self.verbatim().map(|_| ()),
        }
    }

    /// Whether the value at the cursor is the container `empty` spells
    /// empty, with something in it.
    fn holds(&self, empty: [u8; 2]) -> bool {
        self.source
            .get(self.scanner.pos..)
            .is_some_and(|rest| rest.first() == empty.first() && !rest.starts_with(&empty))
    }

    /// Copy the value at the cursor as written.
    fn verbatim(&mut self) -> Result<&'a [u8], CodecError> {
        let span = self.scanner.value_span()?;
        let value = self
            .source
            .get(span)
            .ok_or(InternalError::EventLayout("member span out of bounds"))?;
        self.out.extend_from_slice(value);
        Ok(value)
    }

    fn ilk(&mut self) -> Result<(), CodecError> {
        let value = self.verbatim()?;
        let ilk = value
            .strip_prefix(b"\"")
            .and_then(|rest| rest.strip_suffix(b"\""))
            .and_then(|inner| from_utf8(inner).ok());
        match ilk {
            Some(compactable) if COMPACTABLE.contains(&compactable) => Ok(()),
            other => Err(CompactSaidError::NotCompactable {
                ilk: other.map_or_else(
                    || String::from_utf8_lossy(value).into_owned(),
                    ToOwned::to_owned,
                ),
            }
            .into()),
        }
    }

    fn version(&mut self) -> Result<(), CodecError> {
        if self.scanner.peek() != Some(b'"') {
            return Err(VersionGrammarError::InvalidVersionString(
                "version is not a string".to_owned(),
            )
            .into());
        }
        let Spanned {
            value: text,
            span: source,
        } = self.scanner.json_string()?;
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
        self.out.push(b'"');
        let start = self.out.len();
        self.out.extend_from_slice(text.as_bytes());
        self.version = Some(TopVersion {
            field,
            source,
            compact: start..self.out.len(),
        });
        self.out.push(b'"');
        Ok(())
    }

    /// Render the said field at the cursor as its code's placeholder.
    fn dummy(&mut self) -> Result<(), CodecError> {
        if self.scanner.peek() != Some(b'"') {
            return Err(CompactSaidError::NonStringSaid { path: self.path() }.into());
        }
        let Spanned {
            value: claimed,
            span: source,
        } = self.scanner.json_string()?;
        let code = self.code(claimed)?;
        let placeholder = code
            .placeholder()
            .map_err(|e| InternalError::PlaceholderPrimitive { source: e.into() })?;
        self.out.push(b'"');
        let start = self.out.len();
        self.out.extend_from_slice(placeholder.as_bytes());
        let span = start..self.out.len();
        self.out.push(b'"');
        self.innermost()?.slot = Some(Slot {
            span,
            code,
            claimed,
            source,
        });
        Ok(())
    }

    /// keripy `Mapper` said-code rule under recomputation (and for a message's
    /// outer `d` before its version size is checked): the present value's code,
    /// or Blake3-256 for an empty or unparseable value. Under strict map
    /// verification and nested block verification, any non-empty `d` must be a
    /// valid exact-width CESR digest.
    fn code(&self, claimed: &str) -> Result<DigestCode, CodecError> {
        match self.nested {
            Nested::Recompute => Self::permissive_code(&self.path(), claimed),
            Nested::Verify if self.open.len() == 1 => Self::permissive_code(&self.path(), claimed),
            Nested::Verify | Nested::VerifyStrict if claimed.is_empty() => {
                Ok(DigestCode::Blake3_256)
            }
            Nested::Verify | Nested::VerifyStrict => Self::strict_code(&self.path(), claimed),
        }
    }

    fn permissive_code(path: &str, claimed: &str) -> Result<DigestCode, CodecError> {
        MatterBuilder::new()
            .from_qualified_base64(claimed.as_bytes())
            .ok()
            .filter(|matter| matter.to_qb64().len() == claimed.len())
            .map_or(Ok(DigestCode::Blake3_256), |matter| {
                DigestCode::try_from(*matter.code()).map_err(|source| {
                    CompactSaidError::NonDigestiveSaid {
                        path: path.to_owned(),
                        source,
                    }
                    .into()
                })
            })
    }

    fn strict_code(path: &str, claimed: &str) -> Result<DigestCode, CodecError> {
        if claimed.as_bytes().contains(&b'\\') {
            return Err(CompactSaidError::NonDigestiveSaid {
                path: path.to_owned(),
                source: ValidationError::UnknownMatterCode(claimed.to_owned()),
            }
            .into());
        }
        let matter = MatterBuilder::new()
            .from_qualified_base64(claimed.as_bytes())
            .map_err(|err| CompactSaidError::NonDigestiveSaid {
                path: path.to_owned(),
                source: ValidationError::UnknownMatterCode(format!("{err}")),
            })?;
        if matter.to_qb64().len() != claimed.len() {
            return Err(CompactSaidError::NonDigestiveSaid {
                path: path.to_owned(),
                source: ValidationError::UnknownMatterCode(claimed.to_owned()),
            }
            .into());
        }
        DigestCode::try_from(*matter.code()).map_err(|source| {
            CompactSaidError::NonDigestiveSaid {
                path: path.to_owned(),
                source,
            }
            .into()
        })
    }

    /// keripy's dotted path of the innermost open map.
    fn path(&self) -> String {
        self.open
            .iter()
            .skip(1)
            .fold(String::new(), |mut path, frame| {
                path.push('.');
                path.push_str(frame.label);
                path
            })
    }

    /// Close the innermost map. A nested map with a said field is digested
    /// and cut back to its SAID; one without stays inline, compacted inside
    /// a block and as written inside a message. The root is returned for
    /// its caller to seal.
    fn close(&mut self) -> Result<Option<Frame<'a>>, CodecError> {
        self.out.push(b'}');
        let frame = self
            .open
            .pop()
            .ok_or(InternalError::EventLayout("compaction outside a map"))?;
        let Some(parent) = self.open.last().map(|parent| parent.section) else {
            return Ok(Some(frame));
        };
        let Some(slot) = frame.slot else {
            if parent == Section::Message {
                let written = self
                    .source
                    .get(frame.source..self.scanner.pos)
                    .ok_or(InternalError::EventLayout("section span out of bounds"))?;
                self.out.truncate(frame.rendered);
                self.out.extend_from_slice(written);
            }
            return Ok(None);
        };
        let rendering = self
            .out
            .get(frame.rendered..)
            .ok_or(InternalError::EventLayout("rendering out of bounds"))?;
        let said =
            Said::from_matter(Saider::digest(slot.code, rendering).map_err(SaidError::from)?);
        let computed = said.to_qb64();
        let mut path = self.path();
        path.push('.');
        path.push_str(frame.label);
        let should_verify = match self.nested {
            Nested::Recompute => false,
            Nested::Verify => !slot.claimed.is_empty(),
            Nested::VerifyStrict => true,
        };
        if should_verify && slot.claimed != computed {
            return Err(CompactSaidError::NestedSaidMismatch {
                path,
                claimed: slot.claimed.to_owned(),
                computed,
            }
            .into());
        }
        self.out.truncate(frame.rendered);
        self.out.push(b'"');
        self.out.extend_from_slice(computed.as_bytes());
        self.out.push(b'"');
        if frame.section == Section::Block {
            self.leaves.push(CompactLeaf { path, said });
        }
        Ok(None)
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
    /// The deepest JSON nesting compaction accepts. A caller's larger
    /// [`JsonLimits::max_depth`] is bounded by it, so a deeper body is
    /// [`DeserializeError::JsonDepthLimit`] naming this limit.
    pub const MAX_DEPTH: usize = 128;

    /// Compact a canonical JSON field map leaf-first (keripy
    /// `Compactor.compact`), computing every nested SAID.
    ///
    /// # Errors
    ///
    /// A canonical-JSON rejection under `limits` and [`Self::MAX_DEPTH`], or
    /// a [`CompactSaidError`] for a said field that is not a string or
    /// carries a non-digest code.
    pub fn of_map(map: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        Self::validate(map, limits)?;
        let SealedRoot {
            raw,
            sealed,
            mut leaves,
        } = Walk::render(map, Section::Block, Nested::Recompute)?.seal()?;
        let said = sealed.map(|root| root.said);
        leaves.extend(said.iter().cloned().map(|own| CompactLeaf {
            path: String::new(),
            said: own,
        }));
        Ok(Self { raw, said, leaves })
    }

    /// Verify that a SAIDified rule/field map carries a non-empty top-level
    /// `d` and that every nested map declaring `d` matches its compacted SAID.
    ///
    /// # Errors
    ///
    /// Returns [`CompactSaidError::MissingField`] if the root map has no `d`
    /// or its `d` is empty, [`CompactSaidError::NestedSaidMismatch`] if any
    /// nested `d` is empty or differs from its compacted digest, or any
    /// canonical-JSON / non-string / non-digest SAID rejection.
    pub fn verify_saidified_map(map: &[u8], limits: JsonLimits) -> Result<Self, CodecError> {
        Self::validate(map, limits)?;
        let SealedRoot {
            raw,
            sealed,
            mut leaves,
        } = Walk::render(map, Section::Block, Nested::VerifyStrict)?.seal()?;
        let Some(root) = sealed else {
            return Err(CompactSaidError::MissingField { label: SAID }.into());
        };
        if root.claimed.is_empty() {
            return Err(CompactSaidError::MissingField { label: SAID }.into());
        }
        let computed = root.said.to_qb64();
        if root.claimed != computed {
            return Err(SaidError::SaidMismatch {
                expected: root.claimed.to_owned(),
                computed,
            }
            .into());
        }
        let said = Some(root.said.clone());
        leaves.push(CompactLeaf {
            path: String::new(),
            said: root.said,
        });
        Ok(Self { raw, said, leaves })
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
    /// A canonical-JSON rejection under `limits` and [`Self::MAX_DEPTH`], a
    /// version rejection, [`SaidError::SaidMismatch`] for the message SAID,
    /// or a [`CompactSaidError`]:
    /// [`VersionNotLeading`](CompactSaidError::VersionNotLeading) when `v`
    /// is not the first field,
    /// [`NestedSaidMismatch`](CompactSaidError::NestedSaidMismatch) for a
    /// nested SAID, [`NotCompactable`](CompactSaidError::NotCompactable) for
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

    /// Canonical JSON under the caller's limits, nesting bounded by
    /// [`Self::MAX_DEPTH`].
    fn validate(raw: &[u8], limits: JsonLimits) -> Result<(), CodecError> {
        let bounded = JsonLimits::new(limits.max_fields, limits.max_depth.min(Self::MAX_DEPTH));
        let mut sc = Scanner::with_budget(raw, JsonBudget::from(bounded));
        sc.object_value_span()?;
        sc.finish()?;
        Ok(())
    }

    fn acdc(raw: &[u8], limits: JsonLimits, nested: Nested) -> Result<CompactMessage, CodecError> {
        Self::validate(raw, limits)?;
        let mut rendered = Walk::render(raw, Section::Message, nested)?;
        let version = rendered
            .version
            .take()
            .ok_or(CompactSaidError::MissingField { label: VERSION })?;
        let compact_len = rendered.raw.len();
        VersionSlot {
            span: version.compact,
            field: version.field,
        }
        .backpatch(&mut rendered.raw, compact_len)?;
        let SealedRoot {
            raw: compact,
            sealed: own,
            leaves,
        } = rendered.seal()?;
        let sealed = own.ok_or(CompactSaidError::MissingField { label: SAID })?;
        Ok(CompactMessage {
            form: Self {
                raw: compact,
                said: Some(sealed.said.clone()),
                leaves,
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

    /// Every block SAID, deepest first.
    #[must_use]
    pub fn leaves(&self) -> &[CompactLeaf] {
        &self.leaves
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code: unwrap and panic document the failing invariant"
)]
mod tests {
    use super::*;

    const LINK: &str = r#"{"d":"","a":"#;

    fn chain(depth: usize) -> String {
        format!(
            "{}{}{}",
            LINK.repeat(depth - 1),
            r#"{"d":""}"#,
            "}".repeat(depth - 1)
        )
    }

    /// The walk bounds its own stack of open maps, so a source that was
    /// never validated under limits still cannot nest past the ceiling.
    #[test]
    fn the_walk_bounds_its_open_maps_on_an_unvalidated_source() {
        let max = MostCompactForm::MAX_DEPTH;
        let deepest = chain(max);
        let Ok(rendered) = Walk::render(deepest.as_bytes(), Section::Block, Nested::Recompute)
        else {
            panic!("the deepest admitted map did not render");
        };
        assert_eq!(rendered.leaves.len(), max - 1);

        let too_deep = chain(max + 1);
        let Err(CodecError::Deserialize(DeserializeError::JsonDepthLimit { offset, limit })) =
            Walk::render(too_deep.as_bytes(), Section::Block, Nested::Recompute)
        else {
            panic!("expected a depth limit");
        };
        assert_eq!((offset, limit), (LINK.len() * max, max));
    }
}
