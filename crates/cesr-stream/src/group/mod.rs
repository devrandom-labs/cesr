//! Counter-delimited CESR attachment groups.
//!
//! One generic carrier per counting regime, mirroring how `core` models
//! primitives with [`Matter<'a, C>`](cesr::core::matter::Matter):
//!
//! - [`Group<K>`](crate::group::Group) carries every **element-counted** group — `count` elements
//!   of `K`'s wire grammar backed by their raw qb64 span. The concrete group
//!   types are aliases (`ControllerIdxSigs` = `Group<ControllerIdxSig>`),
//!   the per-family wire knowledge lives in the sealed [`GroupKind`] kinds
//!   declared in [`kinds`], and all shared behavior — framing
//!   (`Group::parse`), lazy element iteration ([`Group::iter`]), encoding
//!   ([`CesrEncode`]) — is written once on the carrier.
//! - [`Frame<K>`](crate::group::Frame) carries every **quadlet-counted** framing group — the
//!   counter tallies the enclosed material's size in quadlets (4-byte
//!   units), and the payload is nested groups parsed lazily via
//!   [`QuadletGroup`].
//!
//! [`CesrGroup`] is the version-independent sum over all group families;
//! `dispatch_v1`/`dispatch_v2` are the only places wire counter codes
//! meet kinds. Which counter tables a family has is type-level: every kind
//! encodes as V2, only kinds implementing [`V1GroupKind`]/[`V1FrameKind`]
//! encode as V1. Which version a payload is written in is a run-time fact
//! each carrier records, so encoding it under the other version's counters
//! fails with [`ParseError::VersionMismatch`] unless the family is
//! [`GroupKind::VERSION_NEUTRAL`].
//!
//! [`GroupKind`]: crate::group::GroupKind
//! [`kinds`]: crate::group::kinds
//! [`Group::iter`]: crate::group::Group::iter
//! [`QuadletGroup`]: crate::group::QuadletGroup
//! [`V1GroupKind`]: crate::group::V1GroupKind
//! [`V1FrameKind`]: crate::group::V1FrameKind

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{format, vec, vec::Vec};
use core::fmt;
use core::marker::PhantomData;

/// The group families: sealed kinds, element grammars, and public aliases.
pub mod kinds;

/// Lazy unwrapping of a `QuadletGroup` generic payload into its constituent
/// groups, with genus-version switching.
mod unwrap;

pub use unwrap::UnwrapGeneric;

use cesr::core::counter::CounterCodeV1;
use cesr::core::counter::CounterCodeV2;
use cesr::core::version::CesrVersion;

pub use kinds::AttachmentGroup;
pub use kinds::BackerRegistrarSealCouples;
pub use kinds::BlindedStateQuadruple;
pub use kinds::BlindedStateQuadruples;
pub use kinds::BodyWithAttachmentGroup;
pub use kinds::BoundStateSextuple;
pub use kinds::BoundStateSextuples;
pub use kinds::ControllerIdxSigs;
pub use kinds::DatagramSegmentGroup;
pub use kinds::DigestSealSingles;
pub use kinds::ESSRPayloadGroup;
pub use kinds::ESSRWrapperGroup;
pub use kinds::FirstSeenReplayCouples;
pub use kinds::FixBodyGroup;
pub use kinds::GenericGroup;
pub use kinds::GenericListGroup;
pub use kinds::GenericMapGroup;
pub use kinds::MapBodyGroup;
pub use kinds::MerkleRootSealSingles;
pub use kinds::NonNativeBodyGroup;
pub use kinds::NonTransReceiptCouples;
pub use kinds::PathedMaterialCouples;
pub use kinds::SealSourceCouples;
pub use kinds::SealSourceLastSingles;
pub use kinds::SealSourceTriples;
pub use kinds::TransIdxSigGroups;
pub use kinds::TransLastIdxSigGroups;
pub use kinds::TransReceiptQuadruples;
pub use kinds::TypedDigestSealCouples;
pub use kinds::TypedMediaQuadruple;
pub use kinds::TypedMediaQuadruples;
pub use kinds::WitnessIdxSigs;

use crate::cold::ColdCode;
use crate::encode::EncodeCount;
use crate::error::LimitKind;
use crate::error::ParseError;
use crate::error::SpanKind;
use crate::parse::TextStream;
use crate::version::CesrEncode;
use crate::version::V1;
use crate::version::V2;
use crate::version::Version;
use bytes::Bytes;
use bytes::BytesMut;

mod private {
    pub trait Sealed {}
}

// ── The element-counted carrier ──────────────────────────────────────────

/// A group family's wire knowledge: its counter code(s) and element grammar.
///
/// This trait is **sealed** — the kinds in [`kinds`] are the complete set.
/// Each kind is named after the KERI/CESR concept its elements represent: an
/// uninhabited marker enum, or the element struct itself where the element
/// has named fields. The public group types are aliases of [`Group<K>`] over
/// these kinds.
pub trait GroupKind: private::Sealed + 'static {
    /// The typed element this group yields on iteration.
    type Element;

    /// The family's CESR V2.0 counter code (total — every family has one).
    const CODE_V2: CounterCodeV2;

    /// The family name, as printed by `Debug` (matches the public alias).
    const NAME: &'static str;

    /// Parse one element from the head of `input`, returning it and the
    /// bytes consumed. `version` selects the counter table for nested
    /// counters inside the element (only the transferable indexed-sig
    /// families have any).
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] if the bytes do not form one well-typed
    /// element of this family.
    fn element(input: &[u8], version: CesrVersion) -> Result<(Self::Element, usize), ParseError>;

    /// Compute the wire size of one element without decoding it.
    ///
    /// This is the framing grammar: deliberately cheaper *and* more lenient
    /// than [`element`](Self::element) (it sizes primitives by code class
    /// without narrowing to the family's typed codes), exactly matching the
    /// per-group parsers this carrier replaced. Element typing is enforced
    /// lazily on iteration.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] if the bytes do not frame one element of this
    /// family.
    fn skip(input: &[u8], version: CesrVersion) -> Result<usize, ParseError>;

    /// Grammar for the two families whose elements end in a nested indexed
    /// signature group. The incremental framer retains their inner progress.
    #[must_use]
    fn nested_sig_grammar() -> Option<(u8, &'static str, &'static str)> {
        None
    }

    /// Signatures carried directly by each element, excluding nested groups.
    const SIGNATURES_PER_ELEMENT: usize = 0;

    /// Whether an element has the same wire form in both CESR versions, so a
    /// group read or built in one encodes losslessly in the other. A family
    /// whose elements hold a sequence number or a nested counter does not.
    const VERSION_NEUTRAL: bool = false;
}

/// Refinement for group families that also exist in the CESR V1.0 counter
/// table. V2-only families do not implement it, so encoding them with V1
/// counters is a **compile-time** error:
///
/// ```compile_fail,E0277
/// use bytes::BytesMut;
/// use cesr_stream::group::DigestSealSingles;
/// use cesr_stream::version::{CesrEncode, V1};
///
/// fn encode_v1(group: &DigestSealSingles, dst: &mut BytesMut) {
///     let _ = CesrEncode::<V1>::encode_cesr(group, dst); // V2-only: no impl
/// }
/// ```
pub trait V1GroupKind: GroupKind {
    /// The family's CESR V1.0 counter code.
    const CODE_V1: CounterCodeV1;
}

/// An element-counted attachment group: `count` elements of `K`'s wire
/// grammar, backed by their raw qb64 span.
///
/// The count/raw invariant is held by construction: a parsed group's span
/// was framed by [`GroupKind::skip`] over exactly `count` elements, and a
/// built group (e.g. [`ControllerIdxSigs::from_indexed_signatures`]) derives `count`
/// from its input. Elements are decoded lazily via [`iter`](Self::iter).
pub struct Group<K: GroupKind> {
    raw: Bytes,
    count: u32,
    version: CesrVersion,
    kind: PhantomData<K>,
}

impl<K: GroupKind> Group<K> {
    /// Internal constructor. `version` is the CESR version the payload is
    /// written in: it selects the table that counters nested in elements
    /// (e.g. the `-A`/`-K` inside a `-F`/`-X` group) are read with, and
    /// encoding under the other version's counters is refused unless the
    /// family is [`VERSION_NEUTRAL`](GroupKind::VERSION_NEUTRAL).
    pub(crate) const fn new(raw: Bytes, count: u32, version: CesrVersion) -> Self {
        Self {
            raw,
            count,
            version,
            kind: PhantomData,
        }
    }

    /// Frame one group of `count` elements from the head of `input`,
    /// returning the group and the unconsumed remainder as O(1) slices.
    pub(crate) fn parse(
        buf: &Bytes,
        start: usize,
        count: u32,
        version: CesrVersion,
    ) -> Result<(Self, Bytes), ParseError> {
        let base = buf
            .get(start..)
            .ok_or(ParseError::Overflow(SpanKind::GroupStart))?;
        let (offset, elements) = match version {
            CesrVersion::V1 => {
                let mut offset = 0_usize;
                for _ in 0..count {
                    let size = K::skip(&base[offset..], version)?;
                    offset = offset
                        .checked_add(size)
                        .ok_or(ParseError::Overflow(SpanKind::GroupSpan))?;
                }
                (offset, count)
            }
            CesrVersion::V2 => {
                let payload = QuadletPayload::at(base, count)?;
                let elements = payload.elements(|element| K::skip(element, version))?;
                (payload.bytes.len(), elements)
            }
        };
        let end = start
            .checked_add(offset)
            .ok_or(ParseError::Overflow(SpanKind::GroupSpan))?;
        let raw = buf.slice(start..end);
        let rest = buf.slice(end..);
        Ok((Self::new(raw, elements, version), rest))
    }

    /// Returns a lazy iterator over the elements in this group.
    #[must_use]
    pub fn iter(&self) -> Elements<K> {
        Elements {
            raw: self.raw.clone(),
            cursor: 0,
            remaining: self.count,
            version: self.version,
            errored: false,
            kind: PhantomData,
        }
    }

    /// Collects all elements into a `Vec`, parsing each on demand.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] if any element fails to parse.
    pub fn into_vec(self) -> Result<Vec<K::Element>, ParseError> {
        self.iter().collect()
    }

    /// Returns the number of elements in this group.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// The CESR version this group's payload is written in.
    #[must_use]
    pub const fn version(&self) -> CesrVersion {
        self.version
    }

    /// Returns the raw CESR bytes backing this group.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    fn check_encodes_as(&self, target_version: CesrVersion) -> Result<(), ParseError> {
        if K::VERSION_NEUTRAL || self.version == target_version {
            return Ok(());
        }
        Err(ParseError::VersionMismatch {
            group: K::NAME,
            group_version: self.version,
            target_version,
        })
    }
}

impl<K: GroupKind> fmt::Debug for Group<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(K::NAME)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

impl<K: GroupKind> IntoIterator for &Group<K> {
    type Item = Result<K::Element, ParseError>;
    type IntoIter = Elements<K>;

    fn into_iter(self) -> Elements<K> {
        self.iter()
    }
}

/// A lazy iterator over a [`Group`]'s elements.
///
/// Backed by the group's `Bytes` span (ref-counted, `'static`). Each
/// `next()` decodes exactly one element via [`GroupKind::element`]; the
/// first parse error is yielded once, then iteration ends.
pub struct Elements<K: GroupKind> {
    raw: Bytes,
    cursor: usize,
    remaining: u32,
    version: CesrVersion,
    errored: bool,
    kind: PhantomData<K>,
}

impl<K: GroupKind> fmt::Debug for Elements<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Elements")
            .field("kind", &K::NAME)
            .field("remaining", &self.remaining)
            .field("cursor", &self.cursor)
            .field("errored", &self.errored)
            .finish_non_exhaustive()
    }
}

impl<K: GroupKind> Iterator for Elements<K> {
    type Item = Result<K::Element, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.errored {
            return None;
        }
        self.remaining -= 1;
        match K::element(&self.raw[self.cursor..], self.version) {
            Ok((element, consumed)) => {
                if let Some(cursor) = self.cursor.checked_add(consumed) {
                    self.cursor = cursor;
                    Some(Ok(element))
                } else {
                    self.errored = true;
                    Some(Err(ParseError::Overflow(SpanKind::ElementSpan)))
                }
            }
            Err(e) => {
                self.errored = true;
                Some(Err(e))
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        (0, Some(remaining))
    }
}

// ── The quadlet-counted carrier ──────────────────────────────────────────

/// A lazy, streaming iterator over inner groups in a quadlet-counted CESR container.
///
/// The total byte size is known upfront from the counter (`count * 4`).
/// Inner groups are parsed on-demand as the iterator is advanced.
pub struct QuadletGroup {
    input: Bytes,
    cursor: usize,
    errored: bool,
    version: CesrVersion,
}

impl QuadletGroup {
    /// `version` selects the counter table the inner groups are read with.
    pub(crate) const fn new(input: Bytes, version: CesrVersion) -> Self {
        Self {
            input,
            cursor: 0,
            errored: false,
            version,
        }
    }

    /// Total size of this group in quadlets (4-byte units).
    pub const fn quadlet_count(&self) -> usize {
        self.input.len() / 4
    }

    /// Returns the raw payload bytes (without any counter prefix).
    pub fn raw_bytes(&self) -> &[u8] {
        &self.input
    }

    /// Returns the group's payload as a cheap (O(1) refcount) `Bytes` handle
    /// sharing the underlying buffer.
    ///
    /// Named `to_bytes` (not `raw`) because crate-wide `raw()` returns a
    /// borrowed `&[u8]`; this returns an owned, cheaply-cloned `Bytes`.
    #[must_use]
    pub fn to_bytes(&self) -> Bytes {
        self.input.clone()
    }
}

impl fmt::Debug for QuadletGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuadletGroup")
            .field("quadlets", &self.quadlet_count())
            .field("cursor", &self.cursor)
            .field("errored", &self.errored)
            .finish_non_exhaustive()
    }
}

impl Iterator for QuadletGroup {
    type Item = Result<CesrGroup, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor >= self.input.len() || self.errored {
            return None;
        }
        let remaining = self.input.slice(self.cursor..);
        let parsed = match self.version {
            CesrVersion::V1 => CesrGroup::parse_bytes(&remaining),
            CesrVersion::V2 => CesrGroup::parse_bytes_v2(&remaining),
        };
        match parsed {
            Ok((group, rest)) => {
                self.cursor = self.input.len() - rest.len();
                Some(Ok(group))
            }
            Err(e) => {
                self.errored = true;
                Some(Err(e))
            }
        }
    }
}

fn parse_quadlets(
    buf: &Bytes,
    start: usize,
    count: u32,
) -> Result<(QuadletGroup, Bytes), ParseError> {
    // checked_mul guards 32-bit usize targets (wasm32) where u32 * 4 can overflow.
    let total_bytes = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(4))
        .ok_or(ParseError::Overflow(SpanKind::QuadletCount))?;
    let avail = buf
        .len()
        .checked_sub(start)
        .ok_or(ParseError::Overflow(SpanKind::GroupStart))?;
    if avail < total_bytes {
        return Err(ParseError::NeedBytes(total_bytes - avail));
    }
    let end = start
        .checked_add(total_bytes)
        .ok_or(ParseError::Overflow(SpanKind::QuadletSpan))?;
    let group_bytes = buf.slice(start..end);
    let rest = buf.slice(end..);
    Ok((QuadletGroup::new(group_bytes, CesrVersion::V1), rest))
}

fn parse_quadlets_v2(
    buf: &Bytes,
    start: usize,
    count: u32,
) -> Result<(QuadletGroup, Bytes), ParseError> {
    // checked_mul guards 32-bit usize targets (wasm32) where u32 * 4 can overflow.
    let total_bytes = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(4))
        .ok_or(ParseError::Overflow(SpanKind::QuadletCount))?;
    let avail = buf
        .len()
        .checked_sub(start)
        .ok_or(ParseError::Overflow(SpanKind::GroupStart))?;
    if avail < total_bytes {
        return Err(ParseError::NeedBytes(total_bytes - avail));
    }
    let end = start
        .checked_add(total_bytes)
        .ok_or(ParseError::Overflow(SpanKind::QuadletSpan))?;
    let group_bytes = buf.slice(start..end);
    let rest = buf.slice(end..);
    Ok((QuadletGroup::new(group_bytes, CesrVersion::V2), rest))
}

/// A framing-group family's wire knowledge: its counter code(s).
///
/// This trait is **sealed** — the kinds in [`kinds`] are the complete set.
/// Framing counters tally the enclosed material's size in quadlets; the
/// payload is opaque at framing time and parsed lazily as nested groups.
pub trait FrameKind: private::Sealed + 'static {
    /// The family's CESR V2.0 counter code (total — every family has one).
    const CODE_V2: CounterCodeV2;

    /// The family name, as printed by `Debug` (matches the public alias).
    const NAME: &'static str;
}

/// Refinement for framing-group families in the CESR V1.0 counter table.
///
/// V2-only families do not implement it, so encoding them with V1 counters
/// is a compile-time error (see [`V1GroupKind`]).
pub trait V1FrameKind: FrameKind {
    /// The family's CESR V1.0 counter code.
    const CODE_V1: CounterCodeV1;
}

/// A quadlet-counted framing group: the counter tallies the payload's size
/// in quadlets, and the payload holds nested CESR groups parsed lazily.
///
/// Iterate the frame (it is [`IntoIterator`]) to parse the nested groups
/// one at a time.
pub struct Frame<K: FrameKind> {
    quadlets: QuadletGroup,
    kind: PhantomData<K>,
}

impl<K: FrameKind> Frame<K> {
    pub(crate) const fn new(quadlets: QuadletGroup) -> Self {
        Self {
            quadlets,
            kind: PhantomData,
        }
    }

    /// Total size of this frame's payload in quadlets (4-byte units).
    #[must_use]
    pub const fn quadlet_count(&self) -> usize {
        self.quadlets.quadlet_count()
    }

    /// Returns the raw payload bytes (without the counter prefix).
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        self.quadlets.raw_bytes()
    }

    /// Returns the payload as a cheap (O(1) refcount) `Bytes` handle
    /// sharing the underlying buffer.
    #[must_use]
    pub fn to_bytes(&self) -> Bytes {
        self.quadlets.to_bytes()
    }

    /// The CESR version this frame's nested groups are written in.
    #[must_use]
    pub const fn version(&self) -> CesrVersion {
        self.quadlets.version
    }

    fn check_encodes_as(&self, target_version: CesrVersion) -> Result<(), ParseError> {
        if self.version() == target_version {
            return Ok(());
        }
        Err(ParseError::VersionMismatch {
            group: K::NAME,
            group_version: self.version(),
            target_version,
        })
    }
}

impl<K: FrameKind> fmt::Debug for Frame<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple(K::NAME)
            .field(&format_args!("[{} quadlets]", self.quadlet_count()))
            .finish()
    }
}

impl<K: FrameKind> IntoIterator for Frame<K> {
    type Item = Result<CesrGroup, ParseError>;
    type IntoIter = QuadletGroup;

    fn into_iter(self) -> QuadletGroup {
        self.quadlets
    }
}

// ── The version-independent sum ──────────────────────────────────────────

/// Top-level enum over all CESR attachment group types.
///
/// These group types are version-independent — the same parsed structure
/// is produced regardless of whether V1.0 or V2.0 wire encoding was used.
#[derive(Debug)]
pub enum CesrGroup {
    /// Controller indexed signatures.
    ControllerIdxSigs(ControllerIdxSigs),
    /// Witness indexed signatures.
    WitnessIdxSigs(WitnessIdxSigs),
    /// Non-transferable receipt couples.
    NonTransReceiptCouples(NonTransReceiptCouples),
    /// Transferable receipt quadruples.
    TransReceiptQuadruples(TransReceiptQuadruples),
    /// First-seen replay couples.
    FirstSeenReplayCouples(FirstSeenReplayCouples),
    /// Transferable indexed sig groups.
    TransIdxSigGroups(TransIdxSigGroups),
    /// Seal source couples.
    SealSourceCouples(SealSourceCouples),
    /// Transferable last-event indexed sig groups.
    TransLastIdxSigGroups(TransLastIdxSigGroups),
    /// Seal source triples.
    SealSourceTriples(SealSourceTriples),
    /// Pathed material couples.
    PathedMaterialCouples(PathedMaterialCouples),
    /// Attachment group (quadlet-counted).
    AttachmentGroup(AttachmentGroup),
    /// Generic group (quadlet-counted).
    GenericGroup(GenericGroup),
    /// Body with attachment group (quadlet-counted).
    BodyWithAttachmentGroup(BodyWithAttachmentGroup),
    /// Non-native body group (quadlet-counted).
    NonNativeBodyGroup(NonNativeBodyGroup),
    /// ESSR payload group (quadlet-counted).
    ESSRPayloadGroup(ESSRPayloadGroup),
    /// Datagram segment group (V2 only, quadlet-counted).
    DatagramSegmentGroup(DatagramSegmentGroup),
    /// ESSR wrapper group (V2 only, quadlet-counted).
    ESSRWrapperGroup(ESSRWrapperGroup),
    /// Fixed body group (V2 only, quadlet-counted).
    FixBodyGroup(FixBodyGroup),
    /// Map body group (V2 only, quadlet-counted).
    MapBodyGroup(MapBodyGroup),
    /// Generic map group (V2 only, quadlet-counted).
    GenericMapGroup(GenericMapGroup),
    /// Generic list group (V2 only, quadlet-counted).
    GenericListGroup(GenericListGroup),
    /// Digest seal singles (V2 only).
    DigestSealSingles(DigestSealSingles),
    /// Merkle root seal singles (V2 only).
    MerkleRootSealSingles(MerkleRootSealSingles),
    /// Seal source last singles (V2 only).
    SealSourceLastSingles(SealSourceLastSingles),
    /// Backer registrar seal couples (V2 only).
    BackerRegistrarSealCouples(BackerRegistrarSealCouples),
    /// Typed digest seal couples (V2 only).
    TypedDigestSealCouples(TypedDigestSealCouples),
    /// Blinded state quadruples (V2 only).
    BlindedStateQuadruples(BlindedStateQuadruples),
    /// Bound state sextuples (V2 only).
    BoundStateSextuples(BoundStateSextuples),
    /// Typed media quadruples (V2 only).
    TypedMediaQuadruples(TypedMediaQuadruples),
}

// ── Parsing entry points and dispatch ────────────────────────────────────

/// The payload of a CESR 2.00 group. Every genus 2.00 counter declares its
/// payload size in quadlets (keripy `Counter.byteCount`, used by every
/// `Parser._*2` group extractor), so the payload is located before any
/// element is read and the elements must tile it exactly.
pub(crate) struct QuadletPayload<'a> {
    bytes: &'a [u8],
}

impl<'a> QuadletPayload<'a> {
    /// The `quadlets`-sized payload at the head of `input`.
    ///
    /// # Errors
    ///
    /// [`ParseError::NeedBytes`] when `input` is shorter than the payload,
    /// or [`ParseError::Overflow`] when the declared size overflows.
    pub(crate) fn at(input: &'a [u8], quadlets: u32) -> Result<Self, ParseError> {
        let len = Self::span(quadlets)?;
        input
            .get(..len)
            .map(|bytes| Self { bytes })
            .ok_or_else(|| ParseError::NeedBytes(len - input.len()))
    }

    /// Byte length of a `quadlets`-sized text payload.
    pub(crate) fn span(quadlets: u32) -> Result<usize, ParseError> {
        usize::try_from(quadlets)
            .ok()
            .and_then(|count| count.checked_mul(4))
            .ok_or(ParseError::Overflow(SpanKind::QuadletSpan))
    }

    /// Count the elements tiling the payload, each measured by `skip`. The
    /// payload is complete, so an element that needs more bytes crosses the
    /// declared boundary: [`ParseError::Truncated`].
    pub(crate) fn elements(
        &self,
        mut skip: impl FnMut(&[u8]) -> Result<usize, ParseError>,
    ) -> Result<u32, ParseError> {
        let mut offset = 0_usize;
        let mut elements = 0_u32;
        while let Some(rest) = self.bytes.get(offset..).filter(|rest| !rest.is_empty()) {
            let size = skip(rest).map_err(|error| match error {
                ParseError::NeedBytes(missing) => ParseError::Truncated { missing },
                other => other,
            })?;
            if size == 0 {
                return Err(ParseError::Overflow(SpanKind::ElementSpan));
            }
            offset = offset
                .checked_add(size)
                .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
            elements = elements
                .checked_add(1)
                .ok_or(ParseError::Overflow(SpanKind::ElementCount))?;
        }
        Ok(elements)
    }

    /// The payload bytes.
    pub(crate) const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Framing position for one group. Completed elements are never revisited
/// when the caller extends the same prefix with more bytes.
type SkipElement = fn(&[u8], CesrVersion) -> Result<usize, ParseError>;

/// One `-F`/`-H` element. Completed primitives are never rescanned as the
/// caller extends an incomplete element, including its nested `-A` list.
pub(crate) struct NestedSigCursor {
    pos: usize,
    initial_matters: u8,
    matters_left: u8,
    sigs_left: Option<u32>,
    declared_sigs: Option<u32>,
    outer_v1: &'static str,
    outer_v2: &'static str,
}

impl NestedSigCursor {
    pub(crate) const fn new(matters: u8, outer_v1: &'static str, outer_v2: &'static str) -> Self {
        Self {
            pos: 0,
            initial_matters: matters,
            matters_left: matters,
            sigs_left: None,
            declared_sigs: None,
            outer_v1,
            outer_v2,
        }
    }

    const fn reset(&mut self) {
        self.pos = 0;
        self.matters_left = self.initial_matters;
        self.sigs_left = None;
        self.declared_sigs = None;
    }

    pub(crate) fn advance(
        &mut self,
        input: &[u8],
        version: CesrVersion,
    ) -> Result<usize, ParseError> {
        self.advance_bounded(input, version, usize::MAX, usize::MAX)
    }

    fn advance_bounded(
        &mut self,
        input: &[u8],
        version: CesrVersion,
        max_group_elements: usize,
        max_signatures: usize,
    ) -> Result<usize, ParseError> {
        while self.matters_left > 0 {
            let tail = input
                .get(self.pos..)
                .ok_or_else(|| ParseError::NeedBytes(self.pos - input.len()))?;
            let mut ts = TextStream::new(tail);
            ts.skip_matter()?;
            self.pos = self
                .pos
                .checked_add(ts.offset())
                .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
            self.matters_left -= 1;
        }
        if self.sigs_left.is_none() {
            self.read_nested_counter(input, version, max_group_elements, max_signatures)?;
        }
        while let Some(left @ 1..) = self.sigs_left {
            let tail = input
                .get(self.pos..)
                .ok_or_else(|| ParseError::NeedBytes(self.pos - input.len()))?;
            let mut ts = TextStream::new(tail);
            ts.skip_indexer()?;
            self.pos = self
                .pos
                .checked_add(ts.offset())
                .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
            self.sigs_left = Some(left - 1);
        }
        Ok(self.pos)
    }

    /// Read the nested controller-signature counter. V1 counts signatures;
    /// V2 counts payload quadlets, so the signatures are tallied over the
    /// complete payload up front and the cursor steps past it.
    fn read_nested_counter(
        &mut self,
        input: &[u8],
        version: CesrVersion,
        max_group_elements: usize,
        max_signatures: usize,
    ) -> Result<(), ParseError> {
        let tail = input
            .get(self.pos..)
            .ok_or_else(|| ParseError::NeedBytes(self.pos - input.len()))?;
        let mut ts = TextStream::new(tail);
        let (count, payload_len) = match version {
            CesrVersion::V1 => {
                let (code, count) = ts.read_counter_v1()?;
                if code != CounterCodeV1::ControllerIdxSigs {
                    return Err(ParseError::NestedCounterMismatch {
                        outer: self.outer_v1,
                        expected: "-A",
                        got: code.as_str(),
                    });
                }
                (count, None)
            }
            CesrVersion::V2 => {
                let (code, quadlets) = ts.read_counter_v2()?;
                if code != CounterCodeV2::ControllerIdxSigs {
                    return Err(ParseError::NestedCounterMismatch {
                        outer: self.outer_v2,
                        expected: "-K",
                        got: code.as_str(),
                    });
                }
                let payload = QuadletPayload::at(ts.remaining(), quadlets)?;
                let count = payload.elements(|sig| {
                    let mut sig_stream = TextStream::new(sig);
                    sig_stream.skip_indexer()?;
                    Ok(sig_stream.offset())
                })?;
                (count, Some(payload.bytes().len()))
            }
        };
        let actual =
            usize::try_from(count).map_err(|_err| ParseError::Overflow(SpanKind::ElementCount))?;
        if actual > max_group_elements {
            return Err(ParseError::LimitExceeded {
                kind: LimitKind::GroupElements,
                limit: max_group_elements,
                actual,
            });
        }
        if actual > max_signatures {
            return Err(ParseError::LimitExceeded {
                kind: LimitKind::Signatures,
                limit: max_signatures,
                actual,
            });
        }
        self.pos = self
            .pos
            .checked_add(ts.offset())
            .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
        self.declared_sigs = Some(count);
        self.sigs_left = match payload_len {
            None => Some(count),
            Some(len) => {
                self.pos = self
                    .pos
                    .checked_add(len)
                    .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
                Some(0)
            }
        };
        Ok(())
    }
}

pub(crate) struct GroupFrameCursor {
    end: usize,
    count: u32,
    remaining: u32,
    skip: Option<SkipElement>,
    nested: Option<NestedSigCursor>,
    nested_counted: bool,
    signature_total: usize,
    version: CesrVersion,
    enclosure: Option<EnclosureKind>,
    payload_start: Option<usize>,
    quadlet_bound: Option<QuadletBound>,
}

/// Where a CESR 2.00 element group's payload ends, and how many signatures
/// each of its elements carries outside a nested signature list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QuadletBound {
    end: usize,
    signatures_per_element: usize,
}

/// How a group's payload relates to the groups and bodies inside it. A
/// group the framer does not look inside has no enclosure kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnclosureKind {
    /// An attachment group (`-V`): nested groups only, closing the frame.
    AttachmentEnvelope,
    /// A generic (`-T`) or body-with-attachment (`-U`) group: nested groups,
    /// primitives and serialized bodies, framed natively only in the text
    /// domain.
    Bodies,
    /// Pathed material (`-L`): CESR primitives and nested groups.
    PathedMaterial,
    /// CESR-native material — a datagram segment (`-D`), ESSR wrapper
    /// (`-E`), native message body (`-F`, `-G`), generic map (`-I`) or
    /// generic list (`-J`): CESR primitives and nested groups, read with the
    /// enclosing counter table.
    NativeMaterial,
}

impl EnclosureKind {
    /// Whether an atom whose lead byte selects `cold` may appear directly
    /// inside this enclosure's payload. Nested groups are always permitted.
    pub(crate) const fn admits(self, cold: ColdCode) -> bool {
        match self {
            Self::AttachmentEnvelope => false,
            Self::Bodies => true,
            Self::PathedMaterial | Self::NativeMaterial => matches!(cold, ColdCode::CesrBase64),
        }
    }
}

/// The complete payload of an enclosing group, tagged with the grammar that
/// governs what may appear inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnclosedPayload<'a> {
    pub(crate) kind: EnclosureKind,
    pub(crate) bytes: &'a [u8],
}

impl GroupFrameCursor {
    fn elements<K: GroupKind>(start: usize, count: u32, version: CesrVersion) -> Self {
        let nested =
            K::nested_sig_grammar().map(|(matters, v1, v2)| NestedSigCursor::new(matters, v1, v2));
        Self {
            end: start,
            count,
            remaining: count,
            skip: Some(K::skip),
            nested,
            nested_counted: false,
            signature_total: usize::try_from(count)
                .unwrap_or(usize::MAX)
                .saturating_mul(K::SIGNATURES_PER_ELEMENT),
            version,
            enclosure: None,
            payload_start: None,
            quadlet_bound: None,
        }
    }

    /// A CESR 2.00 element group: the payload size is declared, the element
    /// count is discovered by walking the payload.
    fn quadlet_elements<K: GroupKind>(start: usize, quadlets: u32) -> Result<Self, ParseError> {
        let end = start
            .checked_add(QuadletPayload::span(quadlets)?)
            .ok_or(ParseError::Overflow(SpanKind::QuadletSpan))?;
        let nested =
            K::nested_sig_grammar().map(|(matters, v1, v2)| NestedSigCursor::new(matters, v1, v2));
        Ok(Self {
            end: start,
            count: 0,
            remaining: 0,
            skip: Some(K::skip),
            nested,
            nested_counted: false,
            signature_total: 0,
            version: CesrVersion::V2,
            enclosure: None,
            payload_start: None,
            quadlet_bound: Some(QuadletBound {
                end,
                signatures_per_element: K::SIGNATURES_PER_ELEMENT,
            }),
        })
    }

    fn quadlets(start: usize, count: u32, version: CesrVersion) -> Result<Self, ParseError> {
        let bytes = usize::try_from(count)
            .ok()
            .and_then(|c| c.checked_mul(4))
            .ok_or(ParseError::Overflow(SpanKind::QuadletCount))?;
        let end = start
            .checked_add(bytes)
            .ok_or(ParseError::Overflow(SpanKind::QuadletSpan))?;
        Ok(Self {
            end,
            count,
            remaining: 0,
            skip: None,
            nested: None,
            nested_counted: false,
            signature_total: 0,
            version,
            enclosure: None,
            payload_start: Some(start),
            quadlet_bound: None,
        })
    }

    pub(crate) const fn element_count(&self) -> Option<u32> {
        if self.skip.is_some() && self.quadlet_bound.is_none() {
            Some(self.count)
        } else {
            None
        }
    }

    pub(crate) const fn is_attachment_envelope(&self) -> bool {
        matches!(self.enclosure, Some(EnclosureKind::AttachmentEnvelope))
    }

    /// Whether this group encloses serialized bodies (`-T` generic, `-U`
    /// body-with-attachment), which only the text domain frames natively.
    pub(crate) const fn is_body_enclosure(&self) -> bool {
        matches!(self.enclosure, Some(EnclosureKind::Bodies))
    }

    pub(crate) fn enclosing_payload<'a>(
        &self,
        input: &'a [u8],
    ) -> Result<Option<EnclosedPayload<'a>>, ParseError> {
        let Some(kind) = self.enclosure else {
            return Ok(None);
        };
        let start = self
            .payload_start
            .ok_or(ParseError::Overflow(SpanKind::GroupStart))?;
        input
            .get(start..self.end)
            .map(|bytes| Some(EnclosedPayload { kind, bytes }))
            .ok_or(ParseError::Overflow(SpanKind::GroupSpan))
    }

    pub(crate) const fn signature_count(&self) -> usize {
        self.signature_total
    }

    /// Advance only across elements that are now complete. `NeedBytes` leaves
    /// the current element at its start, so it is the only one retried.
    pub(crate) fn advance(&mut self, input: &[u8]) -> Result<usize, ParseError> {
        self.advance_bounded(input, usize::MAX)
    }

    pub(crate) fn advance_bounded(
        &mut self,
        input: &[u8],
        max_bytes: usize,
    ) -> Result<usize, ParseError> {
        self.advance_limited(input, max_bytes, usize::MAX, usize::MAX)
    }

    pub(crate) fn advance_limited(
        &mut self,
        input: &[u8],
        max_bytes: usize,
        max_group_elements: usize,
        max_signatures: usize,
    ) -> Result<usize, ParseError> {
        if self.signature_total > max_signatures {
            return Err(ParseError::LimitExceeded {
                kind: LimitKind::Signatures,
                limit: max_signatures,
                actual: self.signature_total,
            });
        }
        if let Some(bound) = self.quadlet_bound {
            if bound.end > max_bytes {
                return Err(ParseError::LimitExceeded {
                    kind: LimitKind::AttachmentBytes,
                    limit: max_bytes,
                    actual: bound.end,
                });
            }
            let payload = input
                .get(..bound.end)
                .ok_or_else(|| ParseError::NeedBytes(bound.end - input.len()))?;
            return self.advance_quadlet_elements(
                payload,
                bound.signatures_per_element,
                max_group_elements,
                max_signatures,
            );
        }
        self.advance_counted_elements(input, max_bytes, max_group_elements, max_signatures)
    }

    /// Walk a CESR 1.00 group whose counter declares its element count.
    fn advance_counted_elements(
        &mut self,
        input: &[u8],
        max_bytes: usize,
        max_group_elements: usize,
        max_signatures: usize,
    ) -> Result<usize, ParseError> {
        if self.end > max_bytes {
            return Err(ParseError::LimitExceeded {
                kind: LimitKind::AttachmentBytes,
                limit: max_bytes,
                actual: self.end,
            });
        }
        if let Some(skip) = self.skip {
            while self.remaining > 0 {
                // A coalesced hostile input must not make the scanner work
                // past the caller's attachment-byte budget.
                let tail = input
                    .get(self.end..input.len().min(max_bytes))
                    .ok_or(ParseError::Overflow(SpanKind::GroupSpan))?;
                let result = match self.nested.as_mut() {
                    Some(nested) => {
                        let outcome = nested.advance_bounded(
                            tail,
                            self.version,
                            max_group_elements,
                            max_signatures - self.signature_total,
                        );
                        if !self.nested_counted
                            && let Some(count) = nested.declared_sigs
                        {
                            self.signature_total =
                                self.signature_total
                                    .checked_add(usize::try_from(count).map_err(|_err| {
                                        ParseError::Overflow(SpanKind::ElementCount)
                                    })?)
                                    .ok_or(ParseError::Overflow(SpanKind::ElementCount))?;
                            self.nested_counted = true;
                        }
                        outcome
                    }
                    None => skip(tail, self.version),
                };
                let size = match result {
                    Err(ParseError::NeedBytes(missing)) if input.len() >= max_bytes => {
                        return Err(ParseError::LimitExceeded {
                            kind: LimitKind::AttachmentBytes,
                            limit: max_bytes,
                            actual: max_bytes
                                .checked_add(missing)
                                .ok_or(ParseError::Overflow(SpanKind::GroupSpan))?,
                        });
                    }
                    outcome => outcome?,
                };
                if size == 0 {
                    return Err(ParseError::Overflow(SpanKind::ElementSpan));
                }
                self.end = self
                    .end
                    .checked_add(size)
                    .ok_or(ParseError::Overflow(SpanKind::GroupSpan))?;
                if self.end > max_bytes {
                    return Err(ParseError::LimitExceeded {
                        kind: LimitKind::AttachmentBytes,
                        limit: max_bytes,
                        actual: self.end,
                    });
                }
                self.remaining -= 1;
                if let Some(nested) = self.nested.as_mut() {
                    nested.reset();
                    self.nested_counted = false;
                }
            }
        }
        if input.len() < self.end {
            return Err(ParseError::NeedBytes(self.end - input.len()));
        }
        Ok(self.end)
    }

    /// Walk the complete payload of a CESR 2.00 element group: its size is
    /// declared, so the elements must tile it exactly, and the element and
    /// signature limits are enforced as elements are counted.
    fn advance_quadlet_elements(
        &mut self,
        payload: &[u8],
        signatures_per_element: usize,
        max_group_elements: usize,
        max_signatures: usize,
    ) -> Result<usize, ParseError> {
        let skip = self
            .skip
            .ok_or(ParseError::Overflow(SpanKind::ElementSpan))?;
        while let Some(tail) = payload.get(self.end..).filter(|tail| !tail.is_empty()) {
            let signatures_left = max_signatures.checked_sub(self.signature_total).ok_or(
                ParseError::LimitExceeded {
                    kind: LimitKind::Signatures,
                    limit: max_signatures,
                    actual: self.signature_total,
                },
            )?;
            let (outcome, tally) = match self.nested.as_mut() {
                Some(nested) => {
                    nested.reset();
                    let outcome = nested.advance_bounded(
                        tail,
                        self.version,
                        max_group_elements,
                        signatures_left,
                    );
                    let declared = nested
                        .declared_sigs
                        .map(usize::try_from)
                        .transpose()
                        .map_err(|_err| ParseError::Overflow(SpanKind::ElementCount))?;
                    (outcome, declared)
                }
                None => (skip(tail, self.version), Some(signatures_per_element)),
            };
            let size = outcome.map_err(|error| match error {
                ParseError::NeedBytes(missing) => ParseError::Truncated { missing },
                other => other,
            })?;
            if size == 0 {
                return Err(ParseError::Overflow(SpanKind::ElementSpan));
            }
            self.end = self
                .end
                .checked_add(size)
                .ok_or(ParseError::Overflow(SpanKind::GroupSpan))?;
            self.count = self
                .count
                .checked_add(1)
                .ok_or(ParseError::Overflow(SpanKind::ElementCount))?;
            if let Some(signatures) = tally {
                self.signature_total = self
                    .signature_total
                    .checked_add(signatures)
                    .ok_or(ParseError::Overflow(SpanKind::ElementCount))?;
            }
            let elements = usize::try_from(self.count)
                .map_err(|_err| ParseError::Overflow(SpanKind::ElementCount))?;
            if elements > max_group_elements {
                return Err(ParseError::LimitExceeded {
                    kind: LimitKind::GroupElements,
                    limit: max_group_elements,
                    actual: elements,
                });
            }
            if self.signature_total > max_signatures {
                return Err(ParseError::LimitExceeded {
                    kind: LimitKind::Signatures,
                    limit: max_signatures,
                    actual: self.signature_total,
                });
            }
        }
        Ok(payload.len())
    }
}

impl GroupFrameCursor {
    pub(crate) fn new_v1(input: &[u8]) -> Result<Self, ParseError> {
        use kinds as k;
        let mut ts = TextStream::new(input);
        let (code, count) = ts.read_counter_v1()?;
        let start = ts.offset();
        let version = CesrVersion::V1;
        let frame = match code {
            CounterCodeV1::ControllerIdxSigs => {
                Ok(Self::elements::<k::ControllerIdxSig>(start, count, version))
            }
            CounterCodeV1::WitnessIdxSigs => {
                Ok(Self::elements::<k::WitnessIdxSig>(start, count, version))
            }
            CounterCodeV1::NonTransReceiptCouples => Ok(
                Self::elements::<k::NonTransReceiptCouple>(start, count, version),
            ),
            CounterCodeV1::TransReceiptQuadruples => Ok(
                Self::elements::<k::TransReceiptQuadruple>(start, count, version),
            ),
            CounterCodeV1::FirstSeenReplayCouples => Ok(
                Self::elements::<k::FirstSeenReplayCouple>(start, count, version),
            ),
            CounterCodeV1::TransIdxSigGroups => {
                Ok(Self::elements::<k::TransIdxSigGroup>(start, count, version))
            }
            CounterCodeV1::SealSourceCouples => {
                Ok(Self::elements::<k::SealSourceCouple>(start, count, version))
            }
            CounterCodeV1::TransLastIdxSigGroups => Ok(Self::elements::<k::TransLastIdxSigGroup>(
                start, count, version,
            )),
            CounterCodeV1::SealSourceTriples => {
                Ok(Self::elements::<k::SealSourceTriple>(start, count, version))
            }
            CounterCodeV1::AttachmentGroup
            | CounterCodeV1::BigAttachmentGroup
            | CounterCodeV1::GenericGroup
            | CounterCodeV1::BigGenericGroup
            | CounterCodeV1::BodyWithAttachmentGroup
            | CounterCodeV1::BigBodyWithAttachmentGroup
            | CounterCodeV1::NonNativeBodyGroup
            | CounterCodeV1::BigNonNativeBodyGroup
            | CounterCodeV1::ESSRPayloadGroup
            | CounterCodeV1::BigESSRPayloadGroup
            | CounterCodeV1::PathedMaterialCouples
            | CounterCodeV1::BigPathedMaterialCouples => Self::quadlets(start, count, version),
            CounterCodeV1::KERIACDCGenusVersion => Err(ParseError::GenusVersionNotAGroup),
        }?;
        let enclosure = match code {
            CounterCodeV1::AttachmentGroup | CounterCodeV1::BigAttachmentGroup => {
                Some(EnclosureKind::AttachmentEnvelope)
            }
            CounterCodeV1::GenericGroup
            | CounterCodeV1::BigGenericGroup
            | CounterCodeV1::BodyWithAttachmentGroup
            | CounterCodeV1::BigBodyWithAttachmentGroup => Some(EnclosureKind::Bodies),
            CounterCodeV1::PathedMaterialCouples | CounterCodeV1::BigPathedMaterialCouples => {
                Some(EnclosureKind::PathedMaterial)
            }
            _ => None,
        };
        Ok(Self { enclosure, ..frame })
    }

    /// The group at the head of `input`, read with `version`'s counter table.
    pub(crate) fn new(version: CesrVersion, input: &[u8]) -> Result<Self, ParseError> {
        match version {
            CesrVersion::V1 => Self::new_v1(input),
            CesrVersion::V2 => Self::new_v2(input),
        }
    }

    pub(crate) fn new_v2(input: &[u8]) -> Result<Self, ParseError> {
        let mut ts = TextStream::new(input);
        let (code, count) = ts.read_counter_v2()?;
        let start = ts.offset();
        let version = CesrVersion::V2;
        let frame = match code {
            CounterCodeV2::AttachmentGroup
            | CounterCodeV2::BigAttachmentGroup
            | CounterCodeV2::GenericGroup
            | CounterCodeV2::BigGenericGroup
            | CounterCodeV2::BodyWithAttachmentGroup
            | CounterCodeV2::BigBodyWithAttachmentGroup
            | CounterCodeV2::NonNativeBodyGroup
            | CounterCodeV2::BigNonNativeBodyGroup
            | CounterCodeV2::ESSRPayloadGroup
            | CounterCodeV2::BigESSRPayloadGroup
            | CounterCodeV2::PathedMaterialCouples
            | CounterCodeV2::BigPathedMaterialCouples
            | CounterCodeV2::DatagramSegmentGroup
            | CounterCodeV2::BigDatagramSegmentGroup
            | CounterCodeV2::ESSRWrapperGroup
            | CounterCodeV2::BigESSRWrapperGroup
            | CounterCodeV2::FixBodyGroup
            | CounterCodeV2::BigFixBodyGroup
            | CounterCodeV2::MapBodyGroup
            | CounterCodeV2::BigMapBodyGroup
            | CounterCodeV2::GenericMapGroup
            | CounterCodeV2::BigGenericMapGroup
            | CounterCodeV2::GenericListGroup
            | CounterCodeV2::BigGenericListGroup => Self::quadlets(start, count, version),
            CounterCodeV2::KERIACDCGenusVersion => Err(ParseError::GenusVersionNotAGroup),
            _ => Self::v2_elements(code, start, count)
                .ok_or(ParseError::NotAnAttachmentGroup { got: code.as_str() })?,
        }?;
        let enclosure = match code {
            CounterCodeV2::AttachmentGroup | CounterCodeV2::BigAttachmentGroup => {
                Some(EnclosureKind::AttachmentEnvelope)
            }
            CounterCodeV2::GenericGroup
            | CounterCodeV2::BigGenericGroup
            | CounterCodeV2::BodyWithAttachmentGroup
            | CounterCodeV2::BigBodyWithAttachmentGroup => Some(EnclosureKind::Bodies),
            CounterCodeV2::PathedMaterialCouples | CounterCodeV2::BigPathedMaterialCouples => {
                Some(EnclosureKind::PathedMaterial)
            }
            CounterCodeV2::DatagramSegmentGroup
            | CounterCodeV2::BigDatagramSegmentGroup
            | CounterCodeV2::ESSRWrapperGroup
            | CounterCodeV2::BigESSRWrapperGroup
            | CounterCodeV2::FixBodyGroup
            | CounterCodeV2::BigFixBodyGroup
            | CounterCodeV2::MapBodyGroup
            | CounterCodeV2::BigMapBodyGroup
            | CounterCodeV2::GenericMapGroup
            | CounterCodeV2::BigGenericMapGroup
            | CounterCodeV2::GenericListGroup
            | CounterCodeV2::BigGenericListGroup => Some(EnclosureKind::NativeMaterial),
            _ => None,
        };
        Ok(Self { enclosure, ..frame })
    }

    fn v2_elements(
        code: CounterCodeV2,
        start: usize,
        count: u32,
    ) -> Option<Result<Self, ParseError>> {
        use kinds as k;
        match code {
            CounterCodeV2::ControllerIdxSigs | CounterCodeV2::BigControllerIdxSigs => {
                Some(Self::quadlet_elements::<k::ControllerIdxSig>(start, count))
            }
            CounterCodeV2::WitnessIdxSigs | CounterCodeV2::BigWitnessIdxSigs => {
                Some(Self::quadlet_elements::<k::WitnessIdxSig>(start, count))
            }
            CounterCodeV2::NonTransReceiptCouples | CounterCodeV2::BigNonTransReceiptCouples => {
                Some(Self::quadlet_elements::<k::NonTransReceiptCouple>(
                    start, count,
                ))
            }
            CounterCodeV2::TransReceiptQuadruples | CounterCodeV2::BigTransReceiptQuadruples => {
                Some(Self::quadlet_elements::<k::TransReceiptQuadruple>(
                    start, count,
                ))
            }
            CounterCodeV2::FirstSeenReplayCouples | CounterCodeV2::BigFirstSeenReplayCouples => {
                Some(Self::quadlet_elements::<k::FirstSeenReplayCouple>(
                    start, count,
                ))
            }
            CounterCodeV2::TransIdxSigGroups | CounterCodeV2::BigTransIdxSigGroups => {
                Some(Self::quadlet_elements::<k::TransIdxSigGroup>(start, count))
            }
            CounterCodeV2::SealSourceCouples | CounterCodeV2::BigSealSourceCouples => {
                Some(Self::quadlet_elements::<k::SealSourceCouple>(start, count))
            }
            CounterCodeV2::TransLastIdxSigGroups | CounterCodeV2::BigTransLastIdxSigGroups => Some(
                Self::quadlet_elements::<k::TransLastIdxSigGroup>(start, count),
            ),
            CounterCodeV2::SealSourceTriples | CounterCodeV2::BigSealSourceTriples => {
                Some(Self::quadlet_elements::<k::SealSourceTriple>(start, count))
            }
            CounterCodeV2::DigestSealSingles | CounterCodeV2::BigDigestSealSingles => {
                Some(Self::quadlet_elements::<k::DigestSealSingle>(start, count))
            }
            CounterCodeV2::MerkleRootSealSingles | CounterCodeV2::BigMerkleRootSealSingles => Some(
                Self::quadlet_elements::<k::MerkleRootSealSingle>(start, count),
            ),
            CounterCodeV2::SealSourceLastSingles | CounterCodeV2::BigSealSourceLastSingles => Some(
                Self::quadlet_elements::<k::SealSourceLastSingle>(start, count),
            ),
            CounterCodeV2::BackerRegistrarSealCouples
            | CounterCodeV2::BigBackerRegistrarSealCouples => Some(Self::quadlet_elements::<
                k::BackerRegistrarSealCouple,
            >(start, count)),
            CounterCodeV2::TypedDigestSealCouples | CounterCodeV2::BigTypedDigestSealCouples => {
                Some(Self::quadlet_elements::<k::TypedDigestSealCouple>(
                    start, count,
                ))
            }
            CounterCodeV2::BlindedStateQuadruples | CounterCodeV2::BigBlindedStateQuadruples => {
                Some(Self::quadlet_elements::<k::BlindedStateQuadruple>(
                    start, count,
                ))
            }
            CounterCodeV2::BoundStateSextuples | CounterCodeV2::BigBoundStateSextuples => Some(
                Self::quadlet_elements::<k::BoundStateSextuple>(start, count),
            ),
            CounterCodeV2::TypedMediaQuadruples | CounterCodeV2::BigTypedMediaQuadruples => Some(
                Self::quadlet_elements::<k::TypedMediaQuadruple>(start, count),
            ),
            _ => None,
        }
    }
}

impl CesrGroup {
    pub(crate) fn frame_len_v2(input: &[u8]) -> Result<usize, ParseError> {
        GroupFrameCursor::new_v2(input)?.advance(input)
    }
}

impl CesrGroup {
    /// Parse one CESR attachment group (counter + elements) from the input.
    ///
    /// Uses V1.0 counter codes. Only the framed group is copied into a
    /// [`Bytes`]; later groups and messages are not retained. The returned
    /// group is fully owned (`'static`), borrowing nothing from `input`.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] on malformed data, unknown codes, or
    /// insufficient bytes.
    pub fn parse(input: &[u8]) -> Result<(Self, &[u8]), ParseError> {
        let mut cursor = GroupFrameCursor::new_v1(input)?;
        let payload_start = cursor.end;
        let count = cursor.count;
        let len = cursor.advance(input)?;
        // These common signature families have already had every element
        // framed by the same GroupKind::skip used by Group::parse. Build the
        // owned group directly so the payload is not scanned a second time.
        let group = if input.starts_with(b"-A") {
            Self::ControllerIdxSigs(Group::new(
                Bytes::copy_from_slice(&input[payload_start..len]),
                count,
                CesrVersion::V1,
            ))
        } else if input.starts_with(b"-B") {
            Self::WitnessIdxSigs(Group::new(
                Bytes::copy_from_slice(&input[payload_start..len]),
                count,
                CesrVersion::V1,
            ))
        } else {
            let buf = Bytes::copy_from_slice(&input[..len]);
            Self::parse_bytes(&buf)?.0
        };
        Ok((group, &input[len..]))
    }

    /// Parse one CESR attachment group using V2.0 counter codes.
    ///
    /// V2.0 remaps wire letters but produces the same version-independent
    /// [`CesrGroup`] variants for shared semantics. Like [`parse`](Self::parse)
    /// this copies only the framed group into a [`Bytes`] and the returned
    /// group is fully owned (`'static`).
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] on malformed data, unknown codes, or
    /// insufficient bytes.
    pub fn parse_v2(input: &[u8]) -> Result<(Self, &[u8]), ParseError> {
        let len = Self::frame_len_v2(input)?;
        let buf = Bytes::copy_from_slice(&input[..len]);
        let (group, _) = Self::parse_bytes_v2(&buf)?;
        Ok((group, &input[len..]))
    }

    /// Shared-buffer parsing core: slices `buf` for the counter and hands the
    /// element region to the dispatch. Returns the remaining bytes as an
    /// O(1) `Bytes` slice. Does no copying itself — ownership is established
    /// by the public parser before this call.
    pub(crate) fn parse_bytes(buf: &Bytes) -> Result<(Self, Bytes), ParseError> {
        Self::parse_bytes_at(buf, 0)
    }

    /// Shared-buffer parsing core: parses the group whose counter begins at
    /// absolute `start` within `buf`. The shared buffer is sliced only for
    /// each group's own `raw` span — no intermediate slice of the remaining
    /// input per group, and no copy at this layer.
    fn parse_bytes_at(buf: &Bytes, start: usize) -> Result<(Self, Bytes), ParseError> {
        let head = buf
            .get(start..)
            .ok_or(ParseError::Overflow(SpanKind::GroupStart))?;
        let mut ts = TextStream::new(head);
        let (code, count) = ts.read_counter_v1()?;
        let body = start
            .checked_add(ts.offset())
            .ok_or(ParseError::Overflow(SpanKind::GroupOffset))?;
        dispatch_v1(buf, body, code, count)
    }

    /// Parse one CESR attachment group using V2.0 counter codes.
    ///
    /// V2.0 remaps wire letters but produces the same version-independent
    /// [`CesrGroup`] variants for shared semantics.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] on malformed data, unknown codes, or
    /// insufficient bytes.
    pub(crate) fn parse_bytes_v2(buf: &Bytes) -> Result<(Self, Bytes), ParseError> {
        Self::parse_bytes_v2_at(buf, 0)
    }

    /// V2 twin of [`Self::parse_bytes_at`].
    fn parse_bytes_v2_at(buf: &Bytes, start: usize) -> Result<(Self, Bytes), ParseError> {
        let head = buf
            .get(start..)
            .ok_or(ParseError::Overflow(SpanKind::GroupStart))?;
        let mut ts = TextStream::new(head);
        let (code, count) = ts.read_counter_v2()?;
        let body = start
            .checked_add(ts.offset())
            .ok_or(ParseError::Overflow(SpanKind::GroupOffset))?;
        dispatch_v2(buf, body, code, count)
    }
}

/// Frame `count` elements of kind `K` and wrap them in their [`CesrGroup`]
/// variant — the shared body of every element-group dispatch arm.
fn parse_kind<K: GroupKind>(
    buf: &Bytes,
    start: usize,
    count: u32,
    version: CesrVersion,
    wrap: fn(Group<K>) -> CesrGroup,
) -> Result<(CesrGroup, Bytes), ParseError> {
    let (group, rest) = Group::parse(buf, start, count, version)?;
    Ok((wrap(group), rest))
}

/// Slice `count` quadlets of frame kind `K` and wrap them in their
/// [`CesrGroup`] variant — the shared body of every V1 frame dispatch arm.
fn parse_frame<K: FrameKind>(
    buf: &Bytes,
    start: usize,
    count: u32,
    wrap: fn(Frame<K>) -> CesrGroup,
) -> Result<(CesrGroup, Bytes), ParseError> {
    let (quadlets, rest) = parse_quadlets(buf, start, count)?;
    Ok((wrap(Frame::new(quadlets)), rest))
}

/// V2 twin of [`parse_frame`]: nested groups parse with the V2 code table.
fn parse_frame_v2<K: FrameKind>(
    buf: &Bytes,
    start: usize,
    count: u32,
    wrap: fn(Frame<K>) -> CesrGroup,
) -> Result<(CesrGroup, Bytes), ParseError> {
    let (quadlets, rest) = parse_quadlets_v2(buf, start, count)?;
    Ok((wrap(Frame::new(quadlets)), rest))
}

fn dispatch_v1(
    buf: &Bytes,
    start: usize,
    code: CounterCodeV1,
    count: u32,
) -> Result<(CesrGroup, Bytes), ParseError> {
    let v = CesrVersion::V1;
    match code {
        CounterCodeV1::ControllerIdxSigs => {
            parse_kind(buf, start, count, v, CesrGroup::ControllerIdxSigs)
        }
        CounterCodeV1::WitnessIdxSigs => {
            parse_kind(buf, start, count, v, CesrGroup::WitnessIdxSigs)
        }
        CounterCodeV1::NonTransReceiptCouples => {
            parse_kind(buf, start, count, v, CesrGroup::NonTransReceiptCouples)
        }
        CounterCodeV1::TransReceiptQuadruples => {
            parse_kind(buf, start, count, v, CesrGroup::TransReceiptQuadruples)
        }
        CounterCodeV1::FirstSeenReplayCouples => {
            parse_kind(buf, start, count, v, CesrGroup::FirstSeenReplayCouples)
        }
        CounterCodeV1::TransIdxSigGroups => {
            parse_kind(buf, start, count, v, CesrGroup::TransIdxSigGroups)
        }
        CounterCodeV1::SealSourceCouples => {
            parse_kind(buf, start, count, v, CesrGroup::SealSourceCouples)
        }
        CounterCodeV1::TransLastIdxSigGroups => {
            parse_kind(buf, start, count, v, CesrGroup::TransLastIdxSigGroups)
        }
        CounterCodeV1::SealSourceTriples => {
            parse_kind(buf, start, count, v, CesrGroup::SealSourceTriples)
        }
        CounterCodeV1::AttachmentGroup | CounterCodeV1::BigAttachmentGroup => {
            parse_frame(buf, start, count, CesrGroup::AttachmentGroup)
        }
        CounterCodeV1::GenericGroup | CounterCodeV1::BigGenericGroup => {
            parse_frame(buf, start, count, CesrGroup::GenericGroup)
        }
        CounterCodeV1::BodyWithAttachmentGroup | CounterCodeV1::BigBodyWithAttachmentGroup => {
            parse_frame(buf, start, count, CesrGroup::BodyWithAttachmentGroup)
        }
        CounterCodeV1::NonNativeBodyGroup | CounterCodeV1::BigNonNativeBodyGroup => {
            parse_frame(buf, start, count, CesrGroup::NonNativeBodyGroup)
        }
        CounterCodeV1::ESSRPayloadGroup | CounterCodeV1::BigESSRPayloadGroup => {
            parse_frame(buf, start, count, CesrGroup::ESSRPayloadGroup)
        }
        CounterCodeV1::PathedMaterialCouples | CounterCodeV1::BigPathedMaterialCouples => {
            parse_frame(buf, start, count, CesrGroup::PathedMaterialCouples)
        }
        CounterCodeV1::KERIACDCGenusVersion => Err(ParseError::GenusVersionNotAGroup),
    }
}

/// An iterator that yields successive [`CesrGroup`]s from a byte stream,
/// parsed with version `V`'s counter table (default [`V1`]).
///
/// Each group owns only its framed bytes. Retaining one group therefore does
/// not retain the rest of a concatenated stream or any following message.
///
/// The `V = V1` default is only reachable in a type position, never through a
/// bare call: `Groups::over(x)` alone hits `E0283` (cannot infer `V`) because
/// Rust does not use struct-level defaults as inference fallback for method
/// calls. Give the compiler a type-position hint instead — `Groups::<V1>::over(x)`,
/// a `let g: Groups<'_> = Groups::over(x);` annotation, or a struct field typed
/// `Groups<'a>` (which supplies the default through field-type propagation).
pub struct Groups<'a, V: Version = V1> {
    input: &'a [u8],
    cursor: usize,
    version: PhantomData<V>,
}

impl<'a, V: Version> Groups<'a, V> {
    /// The iterator over the successive CESR groups laid over `input`.
    #[must_use]
    pub const fn over(input: &'a [u8]) -> Self {
        Self {
            input,
            cursor: 0,
            version: PhantomData,
        }
    }
}

impl<V: Version> fmt::Debug for Groups<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Groups")
            .field("len", &self.input.len())
            .field("cursor", &self.cursor)
            .field("version", &V::VERSION)
            .finish_non_exhaustive()
    }
}

impl<V: Version> Iterator for Groups<'_, V> {
    type Item = Result<CesrGroup, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor >= self.input.len() {
            return None;
        }
        let tail = &self.input[self.cursor..];
        let parsed = match V::VERSION {
            CesrVersion::V1 => CesrGroup::parse(tail),
            CesrVersion::V2 => CesrGroup::parse_v2(tail),
        };
        match parsed {
            Ok((group, rest)) => {
                self.cursor += tail.len() - rest.len();
                Some(Ok(group))
            }
            Err(e) => {
                self.cursor = self.input.len();
                Some(Err(e))
            }
        }
    }
}

fn dispatch_v2(
    buf: &Bytes,
    start: usize,
    code: CounterCodeV2,
    count: u32,
) -> Result<(CesrGroup, Bytes), ParseError> {
    let v = CesrVersion::V2;
    match code {
        CounterCodeV2::ControllerIdxSigs | CounterCodeV2::BigControllerIdxSigs => {
            parse_kind(buf, start, count, v, CesrGroup::ControllerIdxSigs)
        }
        CounterCodeV2::WitnessIdxSigs | CounterCodeV2::BigWitnessIdxSigs => {
            parse_kind(buf, start, count, v, CesrGroup::WitnessIdxSigs)
        }
        CounterCodeV2::NonTransReceiptCouples | CounterCodeV2::BigNonTransReceiptCouples => {
            parse_kind(buf, start, count, v, CesrGroup::NonTransReceiptCouples)
        }
        CounterCodeV2::TransReceiptQuadruples | CounterCodeV2::BigTransReceiptQuadruples => {
            parse_kind(buf, start, count, v, CesrGroup::TransReceiptQuadruples)
        }
        CounterCodeV2::FirstSeenReplayCouples | CounterCodeV2::BigFirstSeenReplayCouples => {
            parse_kind(buf, start, count, v, CesrGroup::FirstSeenReplayCouples)
        }
        CounterCodeV2::SealSourceCouples | CounterCodeV2::BigSealSourceCouples => {
            parse_kind(buf, start, count, v, CesrGroup::SealSourceCouples)
        }
        CounterCodeV2::SealSourceTriples | CounterCodeV2::BigSealSourceTriples => {
            parse_kind(buf, start, count, v, CesrGroup::SealSourceTriples)
        }
        CounterCodeV2::TransIdxSigGroups | CounterCodeV2::BigTransIdxSigGroups => {
            parse_kind(buf, start, count, v, CesrGroup::TransIdxSigGroups)
        }
        CounterCodeV2::TransLastIdxSigGroups | CounterCodeV2::BigTransLastIdxSigGroups => {
            parse_kind(buf, start, count, v, CesrGroup::TransLastIdxSigGroups)
        }
        _ => dispatch_v2_frames(buf, start, code, count),
    }
}

fn dispatch_v2_frames(
    buf: &Bytes,
    start: usize,
    code: CounterCodeV2,
    count: u32,
) -> Result<(CesrGroup, Bytes), ParseError> {
    match code {
        CounterCodeV2::AttachmentGroup | CounterCodeV2::BigAttachmentGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::AttachmentGroup)
        }
        CounterCodeV2::GenericGroup | CounterCodeV2::BigGenericGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::GenericGroup)
        }
        CounterCodeV2::BodyWithAttachmentGroup | CounterCodeV2::BigBodyWithAttachmentGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::BodyWithAttachmentGroup)
        }
        CounterCodeV2::NonNativeBodyGroup | CounterCodeV2::BigNonNativeBodyGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::NonNativeBodyGroup)
        }
        CounterCodeV2::ESSRPayloadGroup | CounterCodeV2::BigESSRPayloadGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::ESSRPayloadGroup)
        }
        CounterCodeV2::DatagramSegmentGroup | CounterCodeV2::BigDatagramSegmentGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::DatagramSegmentGroup)
        }
        CounterCodeV2::ESSRWrapperGroup | CounterCodeV2::BigESSRWrapperGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::ESSRWrapperGroup)
        }
        CounterCodeV2::FixBodyGroup | CounterCodeV2::BigFixBodyGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::FixBodyGroup)
        }
        CounterCodeV2::MapBodyGroup | CounterCodeV2::BigMapBodyGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::MapBodyGroup)
        }
        CounterCodeV2::GenericMapGroup | CounterCodeV2::BigGenericMapGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::GenericMapGroup)
        }
        CounterCodeV2::GenericListGroup | CounterCodeV2::BigGenericListGroup => {
            parse_frame_v2(buf, start, count, CesrGroup::GenericListGroup)
        }
        CounterCodeV2::PathedMaterialCouples | CounterCodeV2::BigPathedMaterialCouples => {
            parse_frame_v2(buf, start, count, CesrGroup::PathedMaterialCouples)
        }
        _ => dispatch_v2_seals(buf, start, code, count),
    }
}

fn dispatch_v2_seals(
    buf: &Bytes,
    start: usize,
    code: CounterCodeV2,
    count: u32,
) -> Result<(CesrGroup, Bytes), ParseError> {
    let v = CesrVersion::V2;
    match code {
        CounterCodeV2::DigestSealSingles | CounterCodeV2::BigDigestSealSingles => {
            parse_kind(buf, start, count, v, CesrGroup::DigestSealSingles)
        }
        CounterCodeV2::MerkleRootSealSingles | CounterCodeV2::BigMerkleRootSealSingles => {
            parse_kind(buf, start, count, v, CesrGroup::MerkleRootSealSingles)
        }
        CounterCodeV2::SealSourceLastSingles | CounterCodeV2::BigSealSourceLastSingles => {
            parse_kind(buf, start, count, v, CesrGroup::SealSourceLastSingles)
        }
        CounterCodeV2::BackerRegistrarSealCouples
        | CounterCodeV2::BigBackerRegistrarSealCouples => {
            parse_kind(buf, start, count, v, CesrGroup::BackerRegistrarSealCouples)
        }
        CounterCodeV2::TypedDigestSealCouples | CounterCodeV2::BigTypedDigestSealCouples => {
            parse_kind(buf, start, count, v, CesrGroup::TypedDigestSealCouples)
        }
        CounterCodeV2::BlindedStateQuadruples | CounterCodeV2::BigBlindedStateQuadruples => {
            parse_kind(buf, start, count, v, CesrGroup::BlindedStateQuadruples)
        }
        CounterCodeV2::BoundStateSextuples | CounterCodeV2::BigBoundStateSextuples => {
            parse_kind(buf, start, count, v, CesrGroup::BoundStateSextuples)
        }
        CounterCodeV2::TypedMediaQuadruples | CounterCodeV2::BigTypedMediaQuadruples => {
            parse_kind(buf, start, count, v, CesrGroup::TypedMediaQuadruples)
        }
        CounterCodeV2::KERIACDCGenusVersion => Err(ParseError::GenusVersionNotAGroup),
        _ => Err(ParseError::NotAnAttachmentGroup { got: code.as_str() }),
    }
}

// ── Encoding: one blanket impl per (carrier, version) ────────────────────

impl<K: V1GroupKind> CesrEncode<V1> for Group<K> {
    fn encode_cesr(&self, dst: &mut BytesMut) -> Result<(), ParseError> {
        self.check_encodes_as(CesrVersion::V1)?;
        K::CODE_V1.encode_count_auto_into(self.count(), dst)?;
        dst.extend_from_slice(self.raw_bytes());
        Ok(())
    }
}

impl<K: GroupKind> CesrEncode<V2> for Group<K> {
    fn encode_cesr(&self, dst: &mut BytesMut) -> Result<(), ParseError> {
        self.check_encodes_as(CesrVersion::V2)?;
        K::CODE_V2.encode_count_auto_into(frame_quadlet_count(self.raw_bytes())?, dst)?;
        dst.extend_from_slice(self.raw_bytes());
        Ok(())
    }
}

/// The quadlet tally of a frame payload, validating quadlet alignment.
fn frame_quadlet_count(payload: &[u8]) -> Result<u32, ParseError> {
    if !payload.len().is_multiple_of(4) {
        return Err(ParseError::Misaligned {
            len: payload.len(),
            unit: 4,
        });
    }
    u32::try_from(payload.len() / 4).map_err(|_err| ParseError::Overflow(SpanKind::QuadletCount))
}

impl<K: V1FrameKind> CesrEncode<V1> for Frame<K> {
    fn encode_cesr(&self, dst: &mut BytesMut) -> Result<(), ParseError> {
        self.check_encodes_as(CesrVersion::V1)?;
        K::CODE_V1.encode_count_auto_into(frame_quadlet_count(self.raw_bytes())?, dst)?;
        dst.extend_from_slice(self.raw_bytes());
        Ok(())
    }
}

impl<K: FrameKind> CesrEncode<V2> for Frame<K> {
    fn encode_cesr(&self, dst: &mut BytesMut) -> Result<(), ParseError> {
        self.check_encodes_as(CesrVersion::V2)?;
        K::CODE_V2.encode_count_auto_into(frame_quadlet_count(self.raw_bytes())?, dst)?;
        dst.extend_from_slice(self.raw_bytes());
        Ok(())
    }
}

// CesrGroup enum — V2 handles all variants
impl CesrEncode<V2> for CesrGroup {
    fn encode_cesr(&self, dst: &mut BytesMut) -> Result<(), ParseError> {
        match self {
            Self::ControllerIdxSigs(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::WitnessIdxSigs(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::NonTransReceiptCouples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::TransReceiptQuadruples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::FirstSeenReplayCouples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::TransIdxSigGroups(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::SealSourceCouples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::TransLastIdxSigGroups(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::SealSourceTriples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::PathedMaterialCouples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::AttachmentGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::GenericGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::BodyWithAttachmentGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::NonNativeBodyGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::ESSRPayloadGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::DatagramSegmentGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::ESSRWrapperGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::FixBodyGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::MapBodyGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::GenericMapGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::GenericListGroup(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::DigestSealSingles(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::MerkleRootSealSingles(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::SealSourceLastSingles(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::BackerRegistrarSealCouples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::TypedDigestSealCouples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::BlindedStateQuadruples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::BoundStateSextuples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
            Self::TypedMediaQuadruples(g) => CesrEncode::<V2>::encode_cesr(g, dst),
        }
    }
}

// CesrGroup enum — V1 returns runtime error for V2-only variants
impl CesrEncode<V1> for CesrGroup {
    fn encode_cesr(&self, dst: &mut BytesMut) -> Result<(), ParseError> {
        match self {
            Self::ControllerIdxSigs(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::WitnessIdxSigs(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::NonTransReceiptCouples(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::TransReceiptQuadruples(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::FirstSeenReplayCouples(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::TransIdxSigGroups(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::SealSourceCouples(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::TransLastIdxSigGroups(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::SealSourceTriples(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::PathedMaterialCouples(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::AttachmentGroup(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::GenericGroup(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::BodyWithAttachmentGroup(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::NonNativeBodyGroup(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::ESSRPayloadGroup(g) => CesrEncode::<V1>::encode_cesr(g, dst),
            Self::DatagramSegmentGroup(_)
            | Self::ESSRWrapperGroup(_)
            | Self::FixBodyGroup(_)
            | Self::MapBodyGroup(_)
            | Self::GenericMapGroup(_)
            | Self::GenericListGroup(_)
            | Self::DigestSealSingles(_)
            | Self::MerkleRootSealSingles(_)
            | Self::SealSourceLastSingles(_)
            | Self::BackerRegistrarSealCouples(_)
            | Self::TypedDigestSealCouples(_)
            | Self::BlindedStateQuadruples(_)
            | Self::BoundStateSextuples(_)
            | Self::TypedMediaQuadruples(_) => Err(ParseError::VersionMismatch {
                group: "V2-only group type",
                group_version: CesrVersion::V2,
                target_version: CesrVersion::V1,
            }),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::needless_collect,
    reason = "test code: panics and type conversions acceptable"
)]
mod tests {
    use super::*;
    use cesr::core::counter::CounterCodeV1;
    use cesr::core::indexer::IndexerBuilder;
    use cesr::core::indexer::code::IndexedSigCode;
    use core::num::NonZeroUsize;

    fn build_siger_qb64(index: u32) -> Vec<u8> {
        IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap()
            .to_qb64()
            .into_bytes()
    }

    fn build_counter_qb64(code: CounterCodeV1, count: u32) -> Vec<u8> {
        let hard = code.as_str();
        let ss = code.soft_size();
        let ss_nz = NonZeroUsize::new(ss).unwrap();
        let soft = cesr::b64::encode_int(count, ss_nz);
        format!("{hard}{soft}").into_bytes()
    }

    fn encode_group_v1(group: &CesrGroup) -> Result<Vec<u8>, ParseError> {
        let mut dst = BytesMut::new();
        CesrEncode::<V1>::encode_cesr(group, &mut dst)?;
        Ok(dst.to_vec())
    }

    fn encode_group_v2(group: &CesrGroup) -> Result<Vec<u8>, ParseError> {
        let mut dst = BytesMut::new();
        CesrEncode::<V2>::encode_cesr(group, &mut dst)?;
        Ok(dst.to_vec())
    }

    #[test]
    fn dispatch_controller_idx_sigs() {
        let mut input = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        input.extend_from_slice(&build_siger_qb64(0));
        let (group, rest) = CesrGroup::parse(&input).unwrap();
        assert!(matches!(group, CesrGroup::ControllerIdxSigs(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_witness_idx_sigs() {
        let mut input = build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1);
        input.extend_from_slice(&build_siger_qb64(0));
        let (group, rest) = CesrGroup::parse(&input).unwrap();
        assert!(matches!(group, CesrGroup::WitnessIdxSigs(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_attachment_group() {
        let mut inner = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        inner.extend_from_slice(&build_siger_qb64(0));
        let quadlets = inner.len() / 4;

        let mut input = build_counter_qb64(CounterCodeV1::AttachmentGroup, quadlets as u32);
        input.extend_from_slice(&inner);
        let (group, rest) = CesrGroup::parse(&input).unwrap();
        assert!(matches!(group, CesrGroup::AttachmentGroup(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_generic_group() {
        let mut inner = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        inner.extend_from_slice(&build_siger_qb64(0));
        let quadlets = inner.len() / 4;

        let mut input = build_counter_qb64(CounterCodeV1::GenericGroup, quadlets as u32);
        input.extend_from_slice(&inner);
        let (group, rest) = CesrGroup::parse(&input).unwrap();
        assert!(matches!(group, CesrGroup::GenericGroup(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_pathed_material_quadlet_counted() {
        // Build counter `-L` with count=2 (2 quadlets = 8 bytes) + 8 bytes payload
        let counter = build_counter_qb64(CounterCodeV1::PathedMaterialCouples, 2);
        let payload = b"ABCDEFGH"; // exactly 8 bytes = 2 quadlets
        let mut input = counter;
        input.extend_from_slice(payload);
        input.extend_from_slice(b"TRAILING");
        let (group, rest) = CesrGroup::parse(&input).unwrap();
        match &group {
            CesrGroup::PathedMaterialCouples(pmc) => {
                assert_eq!(pmc.quadlet_count(), 2);
                assert_eq!(pmc.raw_bytes(), b"ABCDEFGH");
            }
            other => panic!("expected PathedMaterialCouples, got {other:?}"),
        }
        assert_eq!(rest, b"TRAILING");
    }

    #[test]
    fn dispatch_empty_input() {
        let result = CesrGroup::parse(b"");
        assert!(result.is_err());
    }

    #[test]
    fn groups_iterator_multiple_groups() {
        let mut input = Vec::new();
        input.extend_from_slice(&build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 2));
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(&build_siger_qb64(1));
        input.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1));
        input.extend_from_slice(&build_siger_qb64(0));

        let results: Vec<_> = Groups::<V1>::over(&input).collect();
        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        assert!(matches!(
            results[0].as_ref().unwrap(),
            CesrGroup::ControllerIdxSigs(_)
        ));
        assert!(matches!(
            results[1].as_ref().unwrap(),
            CesrGroup::WitnessIdxSigs(_)
        ));
    }

    #[test]
    fn groups_iterator_empty_input() {
        let results: Vec<_> = Groups::<V1>::over(b"").collect();
        assert!(results.is_empty());
    }

    #[test]
    fn groups_iterator_stops_on_error() {
        let input = b"INVALID";
        let results: Vec<_> = Groups::<V1>::over(input).collect();
        assert_eq!(results.len(), 1);
        assert!(results[0].is_err());
    }

    #[test]
    fn groups_iterator_owns_each_framed_group() {
        let counter0 = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        let sig0 = build_siger_qb64(0);
        let counter1 = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        let sig1 = build_siger_qb64(1);

        let mut stream = Vec::new();
        stream.extend_from_slice(&counter0);
        stream.extend_from_slice(&sig0);
        stream.extend_from_slice(&counter1);
        stream.extend_from_slice(&sig1);

        let out: Vec<CesrGroup> = Groups::<V1>::over(&stream)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(out.len(), 2);

        let raw0 = match &out[0] {
            CesrGroup::ControllerIdxSigs(g) => g.raw_bytes(),
            other => panic!("expected ControllerIdxSigs, got {other:?}"),
        };
        let raw1 = match &out[1] {
            CesrGroup::ControllerIdxSigs(g) => g.raw_bytes(),
            other => panic!("expected ControllerIdxSigs, got {other:?}"),
        };

        assert_eq!(raw0, sig0);
        assert_eq!(raw1, sig1);
    }

    #[test]
    fn groups_default_type_param_is_v1() {
        let mut input = Vec::new();
        input.extend_from_slice(&build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 2));
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(&build_siger_qb64(1));
        input.extend_from_slice(&build_counter_qb64(CounterCodeV1::WitnessIdxSigs, 1));
        input.extend_from_slice(&build_siger_qb64(0));

        // No turbofish on `over` itself — binding `iter` to the bare `Groups<'_>`
        // type (parameter elided) is what pins the call to the struct's default,
        // proving `Groups::over` selects `V1` when the caller doesn't say otherwise.
        let iter: Groups<'_> = Groups::over(&input);
        let out: Vec<CesrGroup> = iter.collect::<Result<_, _>>().unwrap();
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0], CesrGroup::ControllerIdxSigs(_)));
        assert!(matches!(out[1], CesrGroup::WitnessIdxSigs(_)));
    }

    #[test]
    fn groups_generic_v2_matches_old_groupsv2_behavior() {
        let mut input = Vec::new();
        input.extend_from_slice(&build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 44));
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(&build_siger_qb64(1));
        input.extend_from_slice(&build_counter_v2_qb64(CounterCodeV2::WitnessIdxSigs, 22));
        input.extend_from_slice(&build_siger_qb64(0));

        let out: Vec<CesrGroup> = Groups::<V2>::over(&input)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0], CesrGroup::ControllerIdxSigs(_)));
        assert!(matches!(out[1], CesrGroup::WitnessIdxSigs(_)));
    }

    #[test]
    fn parse_group_trailing_bytes() {
        let mut input = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(b"EXTRA");
        let (group, rest) = CesrGroup::parse(&input).unwrap();
        assert!(matches!(group, CesrGroup::ControllerIdxSigs(_)));
        assert_eq!(rest, b"EXTRA");
    }

    #[test]
    fn pathed_material_couples_roundtrip() {
        // Build some payload bytes (must be multiple of 4)
        let payload = b"ABCDEFGHIJKLMNOP"; // 16 bytes = 4 quadlets
        let counter = build_counter_qb64(CounterCodeV1::PathedMaterialCouples, 4);
        let mut input = counter;
        input.extend_from_slice(payload);
        let (group, rest) = CesrGroup::parse(&input).unwrap();
        assert!(rest.is_empty());

        // Roundtrip: encode and re-parse
        let encoded = encode_group_v1(&group).unwrap();
        let (reparsed, rest2) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::PathedMaterialCouples(a), CesrGroup::PathedMaterialCouples(b)) => {
                assert_eq!(a.raw_bytes(), b.raw_bytes());
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    // ── V2 seal group helpers ────────────────────────────────────────────

    fn build_counter_v2_qb64(code: CounterCodeV2, count: u32) -> Vec<u8> {
        let hard = code.as_str();
        let ss = code.soft_size();
        let ss_nz = NonZeroUsize::new(ss).unwrap();
        let soft = cesr::b64::encode_int(count, ss_nz);
        format!("{hard}{soft}").into_bytes()
    }

    fn build_blake3_256_qb64() -> Vec<u8> {
        use base64::{Engine, engine::general_purpose as b64};
        let raw = [0xCD_u8; 32];
        let ps = 1_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("E{}", &payload_b64[ps..]).into_bytes()
    }

    fn build_ed25519_qb64() -> Vec<u8> {
        use base64::{Engine, engine::general_purpose as b64};
        let raw = [0xAB_u8; 32];
        let ps = 1_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("D{}", &payload_b64[ps..]).into_bytes()
    }

    // ── V2 seal group dispatch tests ─────────────────────────────────────

    #[test]
    fn dispatch_v2_digest_seal_singles() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::DigestSealSingles, 11);
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::DigestSealSingles(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_merkle_root_seal_singles() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::MerkleRootSealSingles, 11);
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::MerkleRootSealSingles(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_seal_source_last_singles() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::SealSourceLastSingles, 11);
        input.extend_from_slice(&build_ed25519_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::SealSourceLastSingles(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_backer_registrar_seal_couples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::BackerRegistrarSealCouples, 22);
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::BackerRegistrarSealCouples(_)));
        assert!(rest.is_empty());
    }

    // ── V2 seal group roundtrip tests ────────────────────────────────────

    #[test]
    fn digest_seal_singles_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::DigestSealSingles, 22);
        for _ in 0..2 {
            input.extend_from_slice(&build_blake3_256_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::DigestSealSingles(a), CesrGroup::DigestSealSingles(b)) => {
                assert_eq!(a.count(), b.count());
                for (da, db) in a.iter().zip(b.iter()) {
                    assert_eq!(da.unwrap().raw(), db.unwrap().raw());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    #[test]
    fn merkle_root_seal_singles_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::MerkleRootSealSingles, 22);
        for _ in 0..2 {
            input.extend_from_slice(&build_blake3_256_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::MerkleRootSealSingles(a), CesrGroup::MerkleRootSealSingles(b)) => {
                assert_eq!(a.count(), b.count());
                for (da, db) in a.iter().zip(b.iter()) {
                    assert_eq!(da.unwrap().raw(), db.unwrap().raw());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    #[test]
    fn seal_source_last_singles_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::SealSourceLastSingles, 22);
        for _ in 0..2 {
            input.extend_from_slice(&build_ed25519_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::SealSourceLastSingles(a), CesrGroup::SealSourceLastSingles(b)) => {
                assert_eq!(a.count(), b.count());
                for (pa, pb) in a.iter().zip(b.iter()) {
                    assert_eq!(pa.unwrap().raw(), pb.unwrap().raw());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    #[test]
    fn backer_registrar_seal_couples_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::BackerRegistrarSealCouples, 44);
        for _ in 0..2 {
            input.extend_from_slice(&build_ed25519_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (
                CesrGroup::BackerRegistrarSealCouples(a),
                CesrGroup::BackerRegistrarSealCouples(b),
            ) => {
                assert_eq!(a.count(), b.count());
                for (ea, eb) in a.iter().zip(b.iter()) {
                    let (pa, da) = ea.unwrap();
                    let (pb, db) = eb.unwrap();
                    assert_eq!(pa.raw(), pb.raw());
                    assert_eq!(da.raw(), db.raw());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    // ── Complex V2 seal group helpers ─────────────────────────────────────

    fn build_tag7_verser_qb64() -> Vec<u8> {
        b"YAAAAAAA".to_vec()
    }

    fn build_tag3_labeler_qb64() -> Vec<u8> {
        b"XAAA".to_vec()
    }

    fn build_short_number_qb64() -> Vec<u8> {
        b"MAAF".to_vec()
    }

    fn build_texter_qb64() -> Vec<u8> {
        b"4BACW19uJT6H".to_vec()
    }

    // ── Complex V2 seal group dispatch tests ──────────────────────────────

    #[test]
    fn dispatch_v2_typed_digest_seal_couples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::TypedDigestSealCouples, 13);
        input.extend_from_slice(&build_tag7_verser_qb64());
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::TypedDigestSealCouples(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_blinded_state_quadruples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::BlindedStateQuadruples, 34);
        input.extend_from_slice(&build_blake3_256_qb64()); // diger
        input.extend_from_slice(&build_blake3_256_qb64()); // noncer1
        input.extend_from_slice(&build_blake3_256_qb64()); // noncer2
        input.extend_from_slice(&build_tag3_labeler_qb64()); // labeler
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::BlindedStateQuadruples(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_bound_state_sextuples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::BoundStateSextuples, 46);
        input.extend_from_slice(&build_blake3_256_qb64()); // diger
        input.extend_from_slice(&build_blake3_256_qb64()); // noncer1
        input.extend_from_slice(&build_blake3_256_qb64()); // noncer2
        input.extend_from_slice(&build_tag3_labeler_qb64()); // labeler
        input.extend_from_slice(&build_short_number_qb64()); // number
        input.extend_from_slice(&build_blake3_256_qb64()); // noncer3
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::BoundStateSextuples(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_typed_media_quadruples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::TypedMediaQuadruples, 26);
        input.extend_from_slice(&build_blake3_256_qb64()); // diger
        input.extend_from_slice(&build_blake3_256_qb64()); // noncer
        input.extend_from_slice(&build_tag3_labeler_qb64()); // labeler
        input.extend_from_slice(&build_texter_qb64()); // texter
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::TypedMediaQuadruples(_)));
        assert!(rest.is_empty());
    }

    // ── Complex V2 seal group roundtrip tests ─────────────────────────────

    #[test]
    fn typed_digest_seal_couples_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::TypedDigestSealCouples, 26);
        for _ in 0..2 {
            input.extend_from_slice(&build_tag7_verser_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::TypedDigestSealCouples(a), CesrGroup::TypedDigestSealCouples(b)) => {
                assert_eq!(a.count(), b.count());
                for (ea, eb) in a.iter().zip(b.iter()) {
                    let (va, da) = ea.unwrap();
                    let (vb, db) = eb.unwrap();
                    assert_eq!(va.soft(), vb.soft());
                    assert_eq!(da.raw(), db.raw());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    #[test]
    fn blinded_state_quadruples_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::BlindedStateQuadruples, 68);
        for _ in 0..2 {
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_tag3_labeler_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::BlindedStateQuadruples(a), CesrGroup::BlindedStateQuadruples(b)) => {
                assert_eq!(a.count(), b.count());
                for (ea, eb) in a.iter().zip(b.iter()) {
                    assert_eq!(ea.unwrap(), eb.unwrap());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    #[test]
    fn bound_state_sextuples_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::BoundStateSextuples, 92);
        for _ in 0..2 {
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_tag3_labeler_qb64());
            input.extend_from_slice(&build_short_number_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::BoundStateSextuples(a), CesrGroup::BoundStateSextuples(b)) => {
                assert_eq!(a.count(), b.count());
                for (ea, eb) in a.iter().zip(b.iter()) {
                    assert_eq!(ea.unwrap(), eb.unwrap());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    #[test]
    fn typed_media_quadruples_roundtrip_v2() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::TypedMediaQuadruples, 52);
        for _ in 0..2 {
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_blake3_256_qb64());
            input.extend_from_slice(&build_tag3_labeler_qb64());
            input.extend_from_slice(&build_texter_qb64());
        }
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(rest.is_empty());

        let encoded = encode_group_v2(&group).unwrap();
        assert_eq!(encoded, input, "byte-level roundtrip identity");
        let (reparsed, rest2) = CesrGroup::parse_v2(&encoded).unwrap();
        assert!(rest2.is_empty());
        match (&group, &reparsed) {
            (CesrGroup::TypedMediaQuadruples(a), CesrGroup::TypedMediaQuadruples(b)) => {
                assert_eq!(a.count(), b.count());
                for (ea, eb) in a.iter().zip(b.iter()) {
                    assert_eq!(ea.unwrap(), eb.unwrap());
                }
            }
            _ => panic!("type mismatch after roundtrip"),
        }
    }

    #[test]
    fn parse_group_bytes_matches_slice_path() {
        let mut input = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        input.extend_from_slice(&build_siger_qb64(0));

        let bytes = Bytes::copy_from_slice(&input);
        let (group, rest) = CesrGroup::parse_bytes(&bytes).unwrap();
        assert!(matches!(group, CesrGroup::ControllerIdxSigs(_)));
        assert!(rest.is_empty());
    }

    // ── Groups<V2> iterator tests ────────────────────────────────────────────

    #[test]
    fn groups_v2_iterator_multiple_groups() {
        let mut input = Vec::new();
        input.extend_from_slice(&build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 44));
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(&build_siger_qb64(1));
        input.extend_from_slice(&build_counter_v2_qb64(CounterCodeV2::WitnessIdxSigs, 22));
        input.extend_from_slice(&build_siger_qb64(0));

        let results: Vec<_> = Groups::<V2>::over(&input).collect();
        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        assert!(matches!(
            results[0].as_ref().unwrap(),
            CesrGroup::ControllerIdxSigs(_)
        ));
        assert!(matches!(
            results[1].as_ref().unwrap(),
            CesrGroup::WitnessIdxSigs(_)
        ));
    }

    #[test]
    fn groups_v2_iterator_empty_input() {
        let results: Vec<_> = Groups::<V2>::over(b"").collect();
        assert!(results.is_empty());
    }

    #[test]
    fn groups_v2_iterator_stops_on_error() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 22);
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(b"INVALID");

        let results: Vec<_> = Groups::<V2>::over(&input).collect();
        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok());
        assert!(matches!(
            results[0].as_ref().unwrap(),
            CesrGroup::ControllerIdxSigs(_)
        ));
        assert!(results[1].is_err());
    }

    #[test]
    fn groups_v2_owns_each_framed_group() {
        let counter0 = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 22);
        let sig0 = build_siger_qb64(0);
        let counter1 = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 22);
        let sig1 = build_siger_qb64(1);

        let mut stream = Vec::new();
        stream.extend_from_slice(&counter0);
        stream.extend_from_slice(&sig0);
        stream.extend_from_slice(&counter1);
        stream.extend_from_slice(&sig1);

        let out: Vec<CesrGroup> = Groups::<V2>::over(&stream)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(out.len(), 2);

        let raw0 = match &out[0] {
            CesrGroup::ControllerIdxSigs(g) => g.raw_bytes(),
            other => panic!("expected ControllerIdxSigs, got {other:?}"),
        };
        let raw1 = match &out[1] {
            CesrGroup::ControllerIdxSigs(g) => g.raw_bytes(),
            other => panic!("expected ControllerIdxSigs, got {other:?}"),
        };

        assert_eq!(raw0, sig0);
        assert_eq!(raw1, sig1);
    }

    // ── V2 quadlet-group dispatch coverage (dispatch_v2_frames arms) ────────
    //
    // Quadlet-counted groups parse lazily: the payload is just `count * 4`
    // bytes, sliced without inspecting its contents. Each code must dispatch to
    // its own `CesrGroup` variant. Deleting any arm in `dispatch_v2_frames`
    // makes that code fall through to the next dispatcher and either error or
    // pick the wrong variant, so asserting the exact variant per code kills the
    // arm-deletion mutants.

    type QuadletDispatchCase = (CounterCodeV2, fn(&CesrGroup) -> bool, &'static str);

    fn quadlet_v2_dispatch_cases() -> Vec<QuadletDispatchCase> {
        vec![
            (
                CounterCodeV2::AttachmentGroup,
                (|g| matches!(g, CesrGroup::AttachmentGroup(_))) as fn(&CesrGroup) -> bool,
                "AttachmentGroup",
            ),
            (
                CounterCodeV2::GenericGroup,
                |g| matches!(g, CesrGroup::GenericGroup(_)),
                "GenericGroup",
            ),
            (
                CounterCodeV2::BodyWithAttachmentGroup,
                |g| matches!(g, CesrGroup::BodyWithAttachmentGroup(_)),
                "BodyWithAttachmentGroup",
            ),
            (
                CounterCodeV2::NonNativeBodyGroup,
                |g| matches!(g, CesrGroup::NonNativeBodyGroup(_)),
                "NonNativeBodyGroup",
            ),
            (
                CounterCodeV2::ESSRPayloadGroup,
                |g| matches!(g, CesrGroup::ESSRPayloadGroup(_)),
                "ESSRPayloadGroup",
            ),
            (
                CounterCodeV2::DatagramSegmentGroup,
                |g| matches!(g, CesrGroup::DatagramSegmentGroup(_)),
                "DatagramSegmentGroup",
            ),
            (
                CounterCodeV2::ESSRWrapperGroup,
                |g| matches!(g, CesrGroup::ESSRWrapperGroup(_)),
                "ESSRWrapperGroup",
            ),
            (
                CounterCodeV2::FixBodyGroup,
                |g| matches!(g, CesrGroup::FixBodyGroup(_)),
                "FixBodyGroup",
            ),
            (
                CounterCodeV2::MapBodyGroup,
                |g| matches!(g, CesrGroup::MapBodyGroup(_)),
                "MapBodyGroup",
            ),
            (
                CounterCodeV2::GenericMapGroup,
                |g| matches!(g, CesrGroup::GenericMapGroup(_)),
                "GenericMapGroup",
            ),
            (
                CounterCodeV2::GenericListGroup,
                |g| matches!(g, CesrGroup::GenericListGroup(_)),
                "GenericListGroup",
            ),
            (
                CounterCodeV2::PathedMaterialCouples,
                |g| matches!(g, CesrGroup::PathedMaterialCouples(_)),
                "PathedMaterialCouples",
            ),
        ]
    }

    #[test]
    fn parse_group_v2_quadlet_dispatch_maps_each_code() {
        for (code, is_variant, name) in quadlet_v2_dispatch_cases() {
            // count=1 quadlet = 4 payload bytes; quadlet parsing is lazy so any
            // 4 bytes suffice to exercise the dispatch arm.
            let mut input = build_counter_v2_qb64(code, 1);
            input.extend_from_slice(b"AAAA");
            let (group, rest) = CesrGroup::parse_v2(&input)
                .unwrap_or_else(|e| panic!("{name}: parse_group_v2 failed: {e:?}"));
            assert!(
                is_variant(&group),
                "{name}: dispatched to wrong CesrGroup variant: {group:?}"
            );
            assert!(rest.is_empty(), "{name}: unexpected remainder");
        }
    }

    // ── V2 leaf-group dispatch coverage (dispatch_v2 arms) ─────────────────

    #[test]
    fn dispatch_v2_non_trans_receipt_couples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::NonTransReceiptCouples, 22);
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::NonTransReceiptCouples(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_trans_receipt_quadruples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::TransReceiptQuadruples, 55);
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_blake3_256_qb64());
        input.extend_from_slice(&build_siger_qb64(0));
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::TransReceiptQuadruples(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_first_seen_replay_couples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::FirstSeenReplayCouples, 22);
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::FirstSeenReplayCouples(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_seal_source_couples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::SealSourceCouples, 22);
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::SealSourceCouples(_)));
        assert!(rest.is_empty());
    }

    #[test]
    fn dispatch_v2_seal_source_triples() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::SealSourceTriples, 33);
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_ed25519_qb64());
        input.extend_from_slice(&build_blake3_256_qb64());
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::SealSourceTriples(_)));
        assert!(rest.is_empty());
    }

    // ── V2 special dispatch: KERIACDCGenusVersion is not an attachment group ─
    //
    // Deleting the `KERIACDCGenusVersion` arm in `dispatch_v2_seals` falls
    // through to the generic `_` arm, which returns `NotAnAttachmentGroup`.
    // Asserting the exact variant distinguishes the two error domains.

    #[test]
    fn dispatch_v2_genus_version_is_rejected_with_its_own_variant() {
        // "-_AAA" + 3 soft chars encoding major=2, minor=0.
        let input = b"-_AAACAA";
        let err = CesrGroup::parse_v2(input).unwrap_err();
        assert_eq!(err, ParseError::GenusVersionNotAGroup);
    }

    // ── CesrGroup::parse_v2 remainder slicing (line `consumed = len - rest`) ─
    //
    // The public `CesrGroup::parse_v2` returns `&input[consumed..]`. If the
    // `consumed = input.len() - rest.len()` computation is corrupted (e.g.
    // `-` → `+`), the returned remainder is wrong (and out-of-range slicing
    // panics). Asserting the exact trailing bytes pins the arithmetic.

    #[test]
    fn parse_group_v2_returns_exact_trailing_remainder() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 22);
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(b"TRAILING_V2");
        let (group, rest) = CesrGroup::parse_v2(&input).unwrap();
        assert!(matches!(group, CesrGroup::ControllerIdxSigs(_)));
        assert_eq!(rest, b"TRAILING_V2");
    }

    // ── CESR 2.00 quadlet payloads: elements must tile the declared size ───

    #[test]
    fn v2_element_crossing_the_declared_payload_is_truncated() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 21);
        input.extend_from_slice(&build_siger_qb64(0));
        assert_eq!(
            CesrGroup::parse_v2(&input).unwrap_err(),
            ParseError::Truncated { missing: 4 }
        );
        assert_eq!(
            CesrGroup::frame_len_v2(&input).unwrap_err(),
            ParseError::Truncated { missing: 4 }
        );
    }

    #[test]
    fn v2_payload_shorter_than_declared_needs_the_missing_bytes() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 44);
        input.extend_from_slice(&build_siger_qb64(0));
        assert_eq!(
            CesrGroup::parse_v2(&input).unwrap_err(),
            ParseError::NeedBytes(88)
        );
    }

    #[test]
    fn v2_nested_sigs_crossing_the_outer_payload_are_truncated() {
        let mut element = build_ed25519_qb64();
        element.extend_from_slice(b"MAAB");
        element.extend_from_slice(&build_blake3_256_qb64());
        element.extend_from_slice(&build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 22));
        element.extend_from_slice(&build_siger_qb64(0));
        let quadlets = u32::try_from(element.len() / 4 - 1).unwrap();
        let mut input = build_counter_v2_qb64(CounterCodeV2::TransIdxSigGroups, quadlets);
        input.extend_from_slice(&element);
        assert_eq!(
            CesrGroup::parse_v2(&input).unwrap_err(),
            ParseError::Truncated { missing: 4 }
        );
    }

    #[test]
    fn v2_walk_counts_signatures_and_elements_against_the_limits() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 44);
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(&build_siger_qb64(1));
        let advance = |elements, signatures| {
            GroupFrameCursor::new_v2(&input).unwrap().advance_limited(
                &input,
                input.len(),
                elements,
                signatures,
            )
        };
        assert_eq!(advance(2, 2), Ok(input.len()));
        assert_eq!(
            advance(2, 1),
            Err(ParseError::LimitExceeded {
                kind: LimitKind::Signatures,
                limit: 1,
                actual: 2,
            })
        );
        assert_eq!(
            advance(1, 2),
            Err(ParseError::LimitExceeded {
                kind: LimitKind::GroupElements,
                limit: 1,
                actual: 2,
            })
        );
    }

    #[test]
    fn v2_nested_signatures_count_against_the_signature_limit() {
        let mut element = build_ed25519_qb64();
        element.extend_from_slice(b"MAAB");
        element.extend_from_slice(&build_blake3_256_qb64());
        element.extend_from_slice(&build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 44));
        element.extend_from_slice(&build_siger_qb64(0));
        element.extend_from_slice(&build_siger_qb64(1));
        let quadlets = u32::try_from(element.len() / 4).unwrap();
        let mut input = build_counter_v2_qb64(CounterCodeV2::TransIdxSigGroups, quadlets);
        input.extend_from_slice(&element);
        let advance = |signatures| {
            GroupFrameCursor::new_v2(&input).unwrap().advance_limited(
                &input,
                input.len(),
                8,
                signatures,
            )
        };
        assert_eq!(advance(2), Ok(input.len()));
        assert_eq!(
            advance(1),
            Err(ParseError::LimitExceeded {
                kind: LimitKind::Signatures,
                limit: 1,
                actual: 2,
            })
        );
    }

    #[test]
    fn v2_group_reencodes_its_quadlet_count() {
        let mut input = build_counter_v2_qb64(CounterCodeV2::ControllerIdxSigs, 44);
        input.extend_from_slice(&build_siger_qb64(0));
        input.extend_from_slice(&build_siger_qb64(1));
        let (CesrGroup::ControllerIdxSigs(group), rest) = CesrGroup::parse_v2(&input).unwrap()
        else {
            panic!("expected ControllerIdxSigs");
        };
        assert!(rest.is_empty());
        assert_eq!(group.count(), 2);
        let mut encoded = BytesMut::new();
        CesrEncode::<V2>::encode_cesr(&group, &mut encoded).unwrap();
        assert_eq!(&encoded[..], &input[..]);
    }

    // ── Elements iterator (carrier behavior) ────────────────────────────────

    mod elements {
        use super::*;

        fn controller_group(sig_count: u32) -> ControllerIdxSigs {
            let mut raw = Vec::new();
            for i in 0..sig_count {
                raw.extend_from_slice(&build_siger_qb64(i));
            }
            let buf = Bytes::copy_from_slice(&raw);
            let (group, rest) =
                ControllerIdxSigs::parse(&buf, 0, sig_count, cesr::core::version::CesrVersion::V1)
                    .unwrap();
            assert!(rest.is_empty());
            group
        }

        #[test]
        fn iter_yields_correct_count() {
            let group = controller_group(3);
            let items: Vec<_> = group.iter().collect();
            assert_eq!(items.len(), 3);
            for (i, item) in items.into_iter().enumerate() {
                assert_eq!(item.unwrap().index(), u32::try_from(i).unwrap());
            }
        }

        #[test]
        fn iter_zero_count_yields_nothing() {
            let group = controller_group(0);
            assert_eq!(group.iter().count(), 0);
        }

        #[test]
        fn iter_stops_on_error() {
            // Count claims 2 elements but the raw span is truncated mid-second:
            // one Ok, one Err, then iteration ends.
            let mut raw = build_siger_qb64(0);
            raw.extend_from_slice(&build_siger_qb64(1)[..40]);
            let group = ControllerIdxSigs::new(
                Bytes::copy_from_slice(&raw),
                2,
                cesr::core::version::CesrVersion::V1,
            );
            let items: Vec<_> = group.iter().collect();
            assert_eq!(items.len(), 2);
            assert!(items[0].is_ok());
            assert!(items[1].is_err());
        }

        #[test]
        fn ref_group_is_into_iterator() {
            let group = controller_group(2);
            let mut indices = Vec::new();
            for item in &group {
                indices.push(item.unwrap().index());
            }
            assert_eq!(indices, vec![0, 1]);
        }

        #[test]
        fn size_hint_upper_bound_is_remaining() {
            let group = controller_group(2);
            let mut iter = group.iter();
            assert_eq!(iter.size_hint(), (0, Some(2)));
            let _ = iter.next();
            assert_eq!(iter.size_hint(), (0, Some(1)));
        }
    }

    // ── Quadlet framing (carrier behavior, was quadlet_group.rs) ───────────

    mod quadlets {
        use super::*;

        fn build_controller_idx_sigs_group() -> Vec<u8> {
            let mut g = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
            g.extend_from_slice(&build_siger_qb64(0));
            g
        }

        #[test]
        fn parse_quadlets_huge_count_needs_bytes_no_panic() {
            let input = Bytes::from_static(b"AAAA");
            let err = parse_quadlets(&input, 0, u32::MAX).unwrap_err();
            assert!(matches!(err, ParseError::NeedBytes(_)));
        }

        #[test]
        fn parse_quadlets_v2_huge_count_needs_bytes_no_panic() {
            let input = Bytes::from_static(b"AAAA");
            let err = parse_quadlets_v2(&input, 0, u32::MAX).unwrap_err();
            assert!(matches!(err, ParseError::NeedBytes(_)));
        }

        // `NeedBytes` value = `total_bytes - input.len()`. count=2 → total 8, input
        // 4 → exactly 4 missing. `-` → `+` gives 12, `-` → `/` gives 2; the exact
        // assertion pins the shortfall arithmetic for both parse_quadlets and _v2.
        #[test]
        fn parse_quadlets_need_bytes_reports_exact_shortfall() {
            let input = Bytes::from_static(b"AAAA");
            let err = parse_quadlets(&input, 0, 2).unwrap_err();
            assert_eq!(err, ParseError::NeedBytes(4));
        }

        #[test]
        fn parse_quadlets_v2_need_bytes_reports_exact_shortfall() {
            let input = Bytes::from_static(b"AAAA");
            let err = parse_quadlets_v2(&input, 0, 2).unwrap_err();
            assert_eq!(err, ParseError::NeedBytes(4));
        }

        // Exact-size boundary: `input.len() == total_bytes` must SUCCEED. `<` → `<=`
        // turns the exact-fit case into `NeedBytes(0)`. count=2 → total 8, input 8.
        #[test]
        fn parse_quadlets_v2_exact_size_succeeds() {
            let input = Bytes::from_static(b"AAAABBBB");
            let (group, rest) = parse_quadlets_v2(&input, 0, 2).unwrap();
            assert_eq!(group.quadlet_count(), 2);
            assert_eq!(group.raw_bytes(), b"AAAABBBB");
            assert!(rest.is_empty());
        }

        #[test]
        fn parse_quadlets_exact_size_succeeds() {
            let input = Bytes::from_static(b"AAAABBBB");
            let (group, rest) = parse_quadlets(&input, 0, 2).unwrap();
            assert_eq!(group.quadlet_count(), 2);
            assert_eq!(group.raw_bytes(), b"AAAABBBB");
            assert!(rest.is_empty());
        }

        // Iterating a QuadletGroup over two inner groups must yield BOTH. The cursor
        // advance `self.input.len() - rest.len()` (`-` → `+`) overshoots past the
        // end after the first group, and the `cursor >= input.len()` guard
        // (`>=` → `<`) stops immediately; either way the count drops below 2.
        #[test]
        fn quadlet_group_iterates_all_inner_groups() {
            let mut payload = build_controller_idx_sigs_group();
            payload.extend_from_slice(&build_controller_idx_sigs_group());
            let quadlets = u32::try_from(payload.len() / 4).unwrap();

            let parent = Bytes::copy_from_slice(&payload);
            let (group, rest) = parse_quadlets(&parent, 0, quadlets).unwrap();
            assert!(rest.is_empty());

            let inner: Vec<_> = group.collect::<Result<_, _>>().unwrap();
            assert_eq!(inner.len(), 2, "QuadletGroup must yield both inner groups");
            assert!(matches!(inner[0], CesrGroup::ControllerIdxSigs(_)));
            assert!(matches!(inner[1], CesrGroup::ControllerIdxSigs(_)));
        }

        #[test]
        fn parse_quadlets_slices_without_copying() {
            let payload = b"AAAABBBB";
            let parent = Bytes::copy_from_slice(payload);
            let parent_start = parent.as_ptr() as usize;
            let parent_end = parent_start + parent.len();

            let (group, _rest) = parse_quadlets(&parent, 0, 2).unwrap();
            let raw_ptr = group.raw_bytes().as_ptr() as usize;

            assert!(
                raw_ptr >= parent_start && raw_ptr < parent_end,
                "QuadletGroup raw must be a slice of the parent buffer, not a copy"
            );
        }

        // ── was attachment_group.rs ─────────────────────────────────────────

        #[test]
        fn attachment_parse_zero_quadlets() {
            let (quadlets, rest) = parse_quadlets(&Bytes::new(), 0, 0).unwrap();
            let group = AttachmentGroup::new(quadlets);
            assert_eq!(group.quadlet_count(), 0);
            assert!(rest.is_empty());
        }

        #[test]
        fn attachment_parse_single_inner_group() {
            let payload = build_controller_idx_sigs_group();
            let quadlet_count = payload.len() / 4;
            assert_eq!(payload.len() % 4, 0);

            let (quadlets, rest) = parse_quadlets(
                &Bytes::copy_from_slice(&payload),
                0,
                u32::try_from(quadlet_count).unwrap(),
            )
            .unwrap();
            let group = AttachmentGroup::new(quadlets);
            let items: Vec<_> = group.into_iter().collect();
            assert_eq!(items.len(), 1);
            assert!(items[0].is_ok());
            assert!(rest.is_empty());
        }

        #[test]
        fn attachment_trailing_bytes_preserved() {
            let mut payload = build_controller_idx_sigs_group();
            let quadlet_count = payload.len() / 4;

            payload.extend_from_slice(b"TRAILING");
            let (quadlets, rest) = parse_quadlets(
                &Bytes::copy_from_slice(&payload),
                0,
                u32::try_from(quadlet_count).unwrap(),
            )
            .unwrap();
            let group = AttachmentGroup::new(quadlets);
            let items: Vec<_> = group.into_iter().collect();
            assert_eq!(items.len(), 1);
            assert!(items[0].is_ok());
            assert_eq!(rest, Bytes::from_static(b"TRAILING"));
        }

        #[test]
        fn attachment_insufficient_data_errors() {
            let result = parse_quadlets(&Bytes::from_static(b"ABCD"), 0, 10);
            assert!(result.is_err());
        }
    }

    mod debug_repr {
        use super::*;

        fn one_controller_idx_sig_stream() -> Vec<u8> {
            let mut input = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
            input.extend_from_slice(&build_siger_qb64(0));
            input
        }

        #[test]
        fn groups_reports_length_and_cursor_not_bytes() {
            let input = one_controller_idx_sig_stream();
            let mut groups: Groups<'_> = Groups::over(&input);

            assert_eq!(
                format!("{groups:?}"),
                "Groups { len: 92, cursor: 0, version: V1, .. }",
                "before iteration the cursor sits at the start"
            );
            assert!(groups.next().unwrap().is_ok());
            assert_eq!(
                format!("{groups:?}"),
                "Groups { len: 92, cursor: 92, version: V1, .. }",
                "the cursor advances past the consumed group"
            );
        }

        #[test]
        fn groups_v2_reports_length_and_cursor_not_bytes() {
            let input = one_controller_idx_sig_stream();
            let groups = Groups::<V2>::over(&input);

            assert_eq!(
                format!("{groups:?}"),
                "Groups { len: 92, cursor: 0, version: V2, .. }"
            );
        }

        #[test]
        fn elements_reports_kind_and_remaining_not_bytes() {
            let input = one_controller_idx_sig_stream();
            let (group, _) = CesrGroup::parse(&input).unwrap();
            let CesrGroup::ControllerIdxSigs(sigs) = group else {
                panic!("expected ControllerIdxSigs");
            };
            let mut elements = sigs.iter();

            assert_eq!(
                format!("{elements:?}"),
                "Elements { kind: \"ControllerIdxSigs\", remaining: 1, cursor: 0, errored: false, .. }"
            );
            assert!(elements.next().unwrap().is_ok());
            assert_eq!(
                format!("{elements:?}"),
                "Elements { kind: \"ControllerIdxSigs\", remaining: 0, cursor: 88, errored: false, .. }"
            );
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::as_conversions,
    reason = "test code: panics and type conversions acceptable"
)]
mod encode_tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose as b64;
    use cesr::core::indexer::IndexerBuilder;
    use cesr::core::indexer::code::IndexedSigCode;
    use cesr::core::primitives::Siger;
    use cesr::core::version::CesrVersion;
    use core::num::NonZeroUsize;

    fn build_siger(index: u32) -> Siger<'static> {
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap();
        Siger::new(indexer)
    }

    fn build_prefixer_qb64() -> Vec<u8> {
        let raw = [0xABu8; 32];
        let ps = 1_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("D{}", &payload_b64[ps..]).into_bytes()
    }

    fn build_cigar_qb64() -> Vec<u8> {
        let raw = [0xEFu8; 64];
        let ps = 2_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("0B{}", &payload_b64[ps..]).into_bytes()
    }

    fn build_saider_qb64() -> Vec<u8> {
        let raw = [0xCDu8; 32];
        let ps = 1_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("E{}", &payload_b64[ps..]).into_bytes()
    }

    fn build_seqner_qb64() -> Vec<u8> {
        b"MAAB".to_vec()
    }

    fn build_dater_qb64() -> Vec<u8> {
        let raw = [0x11u8; 32];
        let ps = 1_usize;
        let mut padded = vec![0u8; ps];
        padded.extend_from_slice(&raw);
        let payload_b64 = b64::URL_SAFE_NO_PAD.encode(&padded);
        format!("D{}", &payload_b64[ps..]).into_bytes()
    }

    fn encode_v1<T: CesrEncode<V1>>(group: &T) -> Result<Vec<u8>, ParseError> {
        let mut dst = BytesMut::new();
        group.encode_cesr(&mut dst)?;
        Ok(dst.to_vec())
    }

    fn group_v1<K: GroupKind>(raw: Vec<u8>, count: u32) -> Group<K> {
        Group::new(Bytes::from(raw), count, CesrVersion::V1)
    }

    // ── Element-counted group encoding (was encode.rs::element_groups) ────

    #[test]
    fn encode_controller_idx_sigs_roundtrip() {
        let siger0 = build_siger(0);
        let siger1 = build_siger(1);
        let mut raw = Vec::new();
        raw.extend_from_slice(siger0.to_qb64().as_bytes());
        raw.extend_from_slice(siger1.to_qb64().as_bytes());
        let group: ControllerIdxSigs = group_v1(raw, 2);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::ControllerIdxSigs(g) => assert_eq!(g.count() as usize, 2),
            other => panic!("expected ControllerIdxSigs, got {other:?}"),
        }
    }

    #[test]
    fn encode_controller_idx_sigs_empty() {
        let group: ControllerIdxSigs = group_v1(Vec::new(), 0);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::ControllerIdxSigs(g) => assert_eq!(g.count() as usize, 0),
            other => panic!("expected ControllerIdxSigs, got {other:?}"),
        }
    }

    #[test]
    fn encode_witness_idx_sigs_roundtrip() {
        let siger0 = build_siger(0);
        let mut raw = Vec::new();
        raw.extend_from_slice(siger0.to_qb64().as_bytes());
        let group: WitnessIdxSigs = group_v1(raw, 1);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::WitnessIdxSigs(g) => assert_eq!(g.count() as usize, 1),
            other => panic!("expected WitnessIdxSigs, got {other:?}"),
        }
    }

    #[test]
    fn encode_non_trans_receipt_couples_roundtrip() {
        let mut raw = build_prefixer_qb64();
        raw.extend_from_slice(&build_cigar_qb64());
        let group: NonTransReceiptCouples = group_v1(raw, 1);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::NonTransReceiptCouples(g) => assert_eq!(g.count() as usize, 1),
            other => panic!("expected NonTransReceiptCouples, got {other:?}"),
        }
    }

    #[test]
    fn encode_trans_receipt_quadruples_roundtrip() {
        let mut raw = build_prefixer_qb64();
        raw.extend_from_slice(&build_seqner_qb64());
        raw.extend_from_slice(&build_saider_qb64());
        raw.extend_from_slice(build_siger(0).to_qb64().as_bytes());
        let group: TransReceiptQuadruples = group_v1(raw, 1);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::TransReceiptQuadruples(g) => assert_eq!(g.count() as usize, 1),
            other => panic!("expected TransReceiptQuadruples, got {other:?}"),
        }
    }

    #[test]
    fn encode_first_seen_replay_couples_roundtrip() {
        let mut raw = build_seqner_qb64();
        raw.extend_from_slice(&build_dater_qb64());
        let group: FirstSeenReplayCouples = group_v1(raw, 1);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::FirstSeenReplayCouples(g) => assert_eq!(g.count() as usize, 1),
            other => panic!("expected FirstSeenReplayCouples, got {other:?}"),
        }
    }

    #[test]
    fn encode_seal_source_couples_roundtrip() {
        let mut raw = build_seqner_qb64();
        raw.extend_from_slice(&build_saider_qb64());
        let group: SealSourceCouples = group_v1(raw, 1);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::SealSourceCouples(g) => assert_eq!(g.count() as usize, 1),
            other => panic!("expected SealSourceCouples, got {other:?}"),
        }
    }

    #[test]
    fn encode_seal_source_triples_roundtrip() {
        let mut raw = build_prefixer_qb64();
        raw.extend_from_slice(&build_seqner_qb64());
        raw.extend_from_slice(&build_saider_qb64());
        let group: SealSourceTriples = group_v1(raw, 1);
        let encoded = encode_v1(&group).unwrap();
        let (parsed, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match parsed {
            CesrGroup::SealSourceTriples(g) => assert_eq!(g.count() as usize, 1),
            other => panic!("expected SealSourceTriples, got {other:?}"),
        }
    }

    // ── Quadlet-counted frame encoding (was encode.rs::quadlet_groups) ────

    fn build_siger_qb64(index: u32) -> Vec<u8> {
        build_siger(index).to_qb64().into_bytes()
    }

    fn build_counter_qb64(code: CounterCodeV1, count: u32) -> Vec<u8> {
        let hard = code.as_str();
        let ss = code.soft_size();
        let ss_nz = NonZeroUsize::new(ss).unwrap();
        let soft = cesr::b64::encode_int(count, ss_nz);
        format!("{hard}{soft}").into_bytes()
    }

    fn build_inner_group() -> Vec<u8> {
        let mut inner = build_counter_qb64(CounterCodeV1::ControllerIdxSigs, 1);
        inner.extend_from_slice(&build_siger_qb64(0));
        inner
    }

    fn frame_v1<K: FrameKind>(payload: Vec<u8>) -> Frame<K> {
        Frame::new(QuadletGroup::new(Bytes::from(payload), CesrVersion::V1))
    }

    #[test]
    fn encode_attachment_group_roundtrip() {
        let frame: AttachmentGroup = frame_v1(build_inner_group());
        let encoded = encode_v1(&frame).unwrap();
        let (group, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(group, CesrGroup::AttachmentGroup(_)));
    }

    #[test]
    fn encode_generic_group_roundtrip() {
        let frame: GenericGroup = frame_v1(build_inner_group());
        let encoded = encode_v1(&frame).unwrap();
        let (group, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(group, CesrGroup::GenericGroup(_)));
    }

    #[test]
    fn encode_body_with_attachment_group_roundtrip() {
        let frame: BodyWithAttachmentGroup = frame_v1(build_inner_group());
        let encoded = encode_v1(&frame).unwrap();
        let (group, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(group, CesrGroup::BodyWithAttachmentGroup(_)));
    }

    #[test]
    fn encode_non_native_body_group_roundtrip() {
        let frame: NonNativeBodyGroup = frame_v1(build_inner_group());
        let encoded = encode_v1(&frame).unwrap();
        let (group, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(group, CesrGroup::NonNativeBodyGroup(_)));
    }

    #[test]
    fn encode_essr_payload_group_roundtrip() {
        let frame: ESSRPayloadGroup = frame_v1(build_inner_group());
        let encoded = encode_v1(&frame).unwrap();
        let (group, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(group, CesrGroup::ESSRPayloadGroup(_)));
    }

    #[test]
    fn encode_quadlet_group_rejects_non_multiple_of_4() {
        let frame: AttachmentGroup = frame_v1(vec![0u8; 5]);
        let result = encode_v1(&frame);
        assert!(result.is_err());
    }

    #[test]
    fn encode_quadlet_group_empty() {
        let frame: AttachmentGroup = frame_v1(Vec::new());
        let encoded = encode_v1(&frame).unwrap();
        let (group, rest) = CesrGroup::parse(&encoded).unwrap();
        assert!(rest.is_empty());
        match group {
            CesrGroup::AttachmentGroup(ag) => assert_eq!(ag.quadlet_count(), 0),
            other => panic!("expected AttachmentGroup, got {other:?}"),
        }
    }

    // ── CesrEncode trait direct tests (was encode.rs::encode_cesr) ────────

    #[test]
    fn encode_cesr_v1_element_roundtrips() {
        let raw = build_siger_qb64(0);
        let group: ControllerIdxSigs = group_v1(raw, 1);

        let mut dst = BytesMut::new();
        CesrEncode::<V1>::encode_cesr(&group, &mut dst).unwrap();

        let (parsed, rest) = CesrGroup::parse(&dst).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(parsed, CesrGroup::ControllerIdxSigs(g) if g.count() == 1));
    }

    #[test]
    fn encode_cesr_v2_element_roundtrips() {
        let raw = build_siger_qb64(0);
        let group: ControllerIdxSigs = group_v1(raw, 1);

        let mut dst = BytesMut::new();
        CesrEncode::<V2>::encode_cesr(&group, &mut dst).unwrap();

        let (parsed, rest) = CesrGroup::parse_v2(&dst).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(parsed, CesrGroup::ControllerIdxSigs(g) if g.count() == 1));
    }

    #[test]
    fn encode_cesr_v2_only_type_works() {
        let raw = build_siger_qb64(0);
        let group: DigestSealSingles = Group::new(Bytes::from(raw), 1, CesrVersion::V2);

        let mut dst = BytesMut::new();
        CesrEncode::<V2>::encode_cesr(&group, &mut dst).unwrap();
        assert!(!dst.is_empty());
    }

    #[test]
    fn encode_cesr_v1_enum_rejects_v2_only() {
        let qg = QuadletGroup::new(Bytes::from_static(b"ABCD"), CesrVersion::V2);
        let group = CesrGroup::DatagramSegmentGroup(DatagramSegmentGroup::new(qg));

        let mut dst = BytesMut::new();
        let result = CesrEncode::<V1>::encode_cesr(&group, &mut dst);
        assert!(result.is_err());
    }

    #[test]
    fn encode_cesr_v2_enum_accepts_all() {
        let raw = build_siger_qb64(0);
        let group = CesrGroup::ControllerIdxSigs(group_v1(raw, 1));

        let mut dst = BytesMut::new();
        CesrEncode::<V2>::encode_cesr(&group, &mut dst).unwrap();

        let (parsed, rest) = CesrGroup::parse_v2(&dst).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(parsed, CesrGroup::ControllerIdxSigs(g) if g.count() == 1));
    }

    #[test]
    fn encode_cesr_quadlet_v1_roundtrips() {
        let mut inner_raw = Vec::new();
        inner_raw.extend_from_slice(&CounterCodeV1::ControllerIdxSigs.encode_count(1).unwrap());
        inner_raw.extend_from_slice(&build_siger_qb64(0));

        let frame: AttachmentGroup = frame_v1(inner_raw);

        let mut dst = BytesMut::new();
        CesrEncode::<V1>::encode_cesr(&frame, &mut dst).unwrap();

        let (parsed, rest) = CesrGroup::parse(&dst).unwrap();
        assert!(rest.is_empty());
        assert!(matches!(parsed, CesrGroup::AttachmentGroup(_)));
    }
}
