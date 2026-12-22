//! An owned, `'static` key event frame over one shared buffer.
//!
//! [`ParsedCesrFrame::parse`] frames a [`Bytes`] buffer with
//! [`CesrStreamScanner`] (end-of-input mode, so the frame must be complete),
//! decodes the body as strict canonical JSON with SAID verification, and
//! routes the attachment groups — text or binary domain — into controller and
//! witness indexed signatures. Byte regions are stored as validated
//! [`FrameSpan`]s into the shared buffer rather than as borrows, so the frame
//! carries no lifetime, is `Send + Sync + 'static`, and clones in O(1): one
//! reference-count increment for the buffer and one for the decoded event.

use alloc::borrow::Cow;
use alloc::sync::Arc;
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::vec::Vec;
use core::ops::Range;

use bytes::Bytes;
use cesr::b64::Qb2;
use cesr::core::primitives::{Number, Siger};
use cesr::core::version::CesrVersion;
use cesr_stream::cold::ColdCode;
use cesr_stream::{CesrStreamScanner, FinalStep, FrameDomain, FrameWorkLimits};
use keri_events::{Identifier, KeriEvent, ProtocolGenusVersion, Said};

use super::transposed::{
    AttachmentMap, AttachmentWalker, SadPathAttachment, TransposableAttachments,
};
use crate::error::{FrameSpanError, ParsedFrameError};
use crate::traits::{Deserialize, JsonLimits};

const _: () = assert!(
    usize::BITS >= u32::BITS,
    "keri-codec frame spans require a usize of at least 32 bits"
);

/// Work policy for [`ParsedCesrFrame::parse`]: stream framing and canonical
/// JSON body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CesrFrameLimits {
    /// Body, attachment, group, signature and nesting bounds for framing.
    pub work: FrameWorkLimits,
    /// Cumulative object-member and open-container bounds for the body.
    pub json: JsonLimits,
}

impl CesrFrameLimits {
    /// Combine caller-selected framing and JSON work limits.
    #[must_use]
    pub const fn new(work: FrameWorkLimits, json: JsonLimits) -> Self {
        Self { work, json }
    }
}

/// A validated byte region of the buffer a [`ParsedCesrFrame`] owns.
///
/// Constructed only by [`ParsedCesrFrame::parse`], which checks
/// `offset + len <= raw.len()` against the frame's own buffer, so
/// [`ParsedCesrFrame::body`] and [`ParsedCesrFrame::attachment_bytes`] are
/// always exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameSpan {
    offset: u32,
    len: u32,
}

impl FrameSpan {
    pub(super) fn within(range: Range<usize>, raw_len: usize) -> Result<Self, FrameSpanError> {
        let Range { start, end } = range;
        let len = end
            .checked_sub(start)
            .ok_or(FrameSpanError::Inverted { start, end })?;
        if end > raw_len {
            return Err(FrameSpanError::OutOfBounds {
                start,
                end,
                raw_len,
            });
        }
        let narrow = |value: usize| {
            u32::try_from(value).map_err(|source| FrameSpanError::ExceedsU32 { start, end, source })
        };
        narrow(end)?;
        Ok(Self {
            offset: narrow(start)?,
            len: narrow(len)?,
        })
    }

    #[allow(
        clippy::as_conversions,
        reason = "usize is at least 32 bits (asserted at compile time above); `From<u32> for usize` does not exist"
    )]
    const fn widen(value: u32) -> usize {
        value as usize
    }

    /// Byte offset of the region from the start of the frame.
    #[must_use]
    pub const fn offset(self) -> u32 {
        self.offset
    }

    /// Byte length of the region.
    #[must_use]
    pub const fn len(self) -> u32 {
        self.len
    }

    /// Whether the region holds no bytes.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// The bytes of this region within `raw`.
    ///
    /// Against the buffer of the frame that produced the span this is exactly
    /// the region. Against any other buffer it is the intersection of the
    /// region with that buffer, which is shorter (possibly empty) when the
    /// buffer ends before the region does; it never panics.
    #[inline]
    #[must_use]
    pub fn slice(self, raw: &Bytes) -> &[u8] {
        let tail = raw.get(Self::widen(self.offset)..).unwrap_or_default();
        tail.get(..Self::widen(self.len)).unwrap_or(tail)
    }
}

/// Where a frame's attachment groups sit and which CESR domain they use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttachmentRegion {
    /// The body is followed by no attachment group.
    Absent,
    /// qb64 text-domain groups.
    Text {
        /// Where the groups sit in the frame.
        span: FrameSpan,
    },
    /// qb2 binary-domain groups.
    Binary {
        /// Where the groups sit in the frame.
        span: FrameSpan,
    },
}

impl AttachmentRegion {
    /// The region's span, or `None` when there are no attachments.
    #[must_use]
    pub const fn span(self) -> Option<FrameSpan> {
        match self {
            Self::Absent => None,
            Self::Text { span } | Self::Binary { span } => Some(span),
        }
    }
}

/// The decoded part of a frame, shared between clones.
#[derive(Debug, PartialEq, Eq)]
struct DecodedEvent {
    event: KeriEvent<'static>,
    attachments: TransposableAttachments,
    sad_paths: Vec<SadPathAttachment>,
}

impl DecodedEvent {
    /// Route the frame's attachment groups into `event`'s signatures,
    /// transposable attachments and SAD paths; binary groups are
    /// transcoded to text first and their spans mapped back.
    fn attach(
        event: KeriEvent<'static>,
        raw: &Bytes,
        attachments: AttachmentRegion,
        genus: CesrVersion,
    ) -> Result<Self, ParsedFrameError> {
        let (span, domain) = match attachments {
            AttachmentRegion::Absent => {
                return Ok(Self {
                    event,
                    attachments: TransposableAttachments::default(),
                    sad_paths: Vec::new(),
                });
            }
            AttachmentRegion::Text { span } => (span, FrameDomain::Text),
            AttachmentRegion::Binary { span } => (span, FrameDomain::Binary),
        };
        let text: Cow<'_, [u8]> = match domain {
            FrameDomain::Text => Cow::Borrowed(span.slice(raw)),
            FrameDomain::Binary => {
                let mut text = Vec::new();
                Qb2(span.slice(raw)).encode_into(&mut text)?;
                Cow::Owned(text)
            }
        };
        let routed = AttachmentWalker {
            text: &text,
            map: AttachmentMap {
                offset: FrameSpan::widen(span.offset()),
                domain,
                raw_len: raw.len(),
            },
            genus,
        }
        .route_all()?;
        Ok(Self {
            event,
            attachments: routed.transposable,
            sad_paths: routed.sad_paths,
        })
    }
}

/// One complete key event message, owned and `'static`.
///
/// The buffer is the exact frame (body followed by its attachment groups);
/// the body span is what the attached signatures sign. The event and its
/// signatures are decoded once and shared by every clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCesrFrame {
    raw: Bytes,
    body: FrameSpan,
    attachments: AttachmentRegion,
    genus: CesrVersion,
    decoded: Arc<DecodedEvent>,
}

impl ParsedCesrFrame {
    /// Parse `raw` as exactly one complete key event message in a CESR
    /// genus 1.00 stream — [`Self::parse_with_genus`] with
    /// [`CesrVersion::V1`].
    ///
    /// # Errors
    ///
    /// See [`Self::parse_with_genus`].
    pub fn parse(raw: Bytes, limits: CesrFrameLimits) -> Result<Self, ParsedFrameError> {
        Self::parse_with_genus(raw, limits, CesrVersion::V1)
    }

    /// Parse `raw` as exactly one complete key event message whose
    /// attachment groups are counted under `genus`'s code table.
    ///
    /// The genus is the stream's, not the body's: a KERI 1.0 or KERI 2.00
    /// body may sit in either genus, and only a genus-version counter
    /// changes which table counts the attachments (keripy
    /// `Parser.msgParsator` switches `self.version` on those counters
    /// alone). A body's own protocol version is [`Self::protocol`].
    ///
    /// # Errors
    ///
    /// - [`ParsedFrameError::Empty`] for an empty buffer.
    /// - [`ParsedFrameError::Scan`] when framing rejects the buffer: a limit
    ///   in `limits.work` is exceeded, the buffer ends inside the frame, the
    ///   first byte cannot start a frame, or a group is malformed.
    /// - [`ParsedFrameError::TrailingBytes`] when bytes follow the frame.
    /// - [`ParsedFrameError::BareAttachment`] when the frame has no body.
    /// - [`ParsedFrameError::UnsupportedBody`] for a CBOR or `MessagePack`
    ///   body.
    /// - [`ParsedFrameError::Body`] when the body is not a canonical KERI
    ///   1.0 or KERI 2.00 JSON key event or its SAID does not verify.
    /// - [`ParsedFrameError::BinaryAttachments`] when binary attachments do
    ///   not transcode, [`ParsedFrameError::Attachments`] when a group is not
    ///   one a key event frame carries (indexed signatures, `-F`/`-X`
    ///   endorsements, `-E`/`-O` first-seen replays, `-L`/`-P` SAD paths) or
    ///   sits deeper than one enclosure or SAD path.
    /// - [`ParsedFrameError::Endorsements`] when an endorsement's prefix or
    ///   ordinal does not lift, [`ParsedFrameError::FirstSeenWithoutDateTime`]
    ///   when a first-seen replay's second primitive is not a datetime.
    /// - [`ParsedFrameError::UnroutedAttachmentBytes`] when the framed
    ///   attachment region holds bytes the router does not consume.
    /// - [`ParsedFrameError::Span`] when the frame exceeds `u32` offsets.
    pub fn parse_with_genus(
        raw: Bytes,
        limits: CesrFrameLimits,
        genus: CesrVersion,
    ) -> Result<Self, ParsedFrameError> {
        let offsets = match CesrStreamScanner::with_genus(limits.work, genus)
            .into_eof()
            .scan(&raw)
        {
            FinalStep::Complete { frame, consumed } => {
                let frame_len = consumed.get();
                let trailing = raw.len().checked_sub(frame_len).ok_or_else(|| {
                    FrameSpanError::OutOfBounds {
                        start: 0,
                        end: frame_len,
                        raw_len: raw.len(),
                    }
                })?;
                if trailing > 0 {
                    return Err(ParsedFrameError::TrailingBytes {
                        frame_len,
                        trailing,
                    });
                }
                frame
            }
            FinalStep::Exhausted => return Err(ParsedFrameError::Empty),
            FinalStep::Malformed(reason) => return Err(ParsedFrameError::Scan(reason)),
        };
        let body_range = offsets.body().ok_or(ParsedFrameError::BareAttachment)?;
        let body = FrameSpan::within(body_range, raw.len())?;
        let attachment_span = FrameSpan::within(offsets.attachments(), raw.len())?;
        let attachments = match offsets.attachment_domain() {
            None => AttachmentRegion::Absent,
            Some(FrameDomain::Text) => AttachmentRegion::Text {
                span: attachment_span,
            },
            Some(FrameDomain::Binary) => AttachmentRegion::Binary {
                span: attachment_span,
            },
        };
        let body_bytes = body.slice(&raw);
        if let Some(&first) = body_bytes.first()
            && let domain @ (ColdCode::Cbor | ColdCode::MessagePack) =
                ColdCode::detect(first).map_err(|source| ParsedFrameError::Scan(source.into()))?
        {
            return Err(ParsedFrameError::UnsupportedBody { domain });
        }
        let event = KeriEvent::deserialize(body_bytes, limits.json)?.into_static();
        let decoded = DecodedEvent::attach(event, &raw, attachments, genus)?;
        Ok(Self {
            raw,
            body,
            attachments,
            genus,
            decoded: Arc::new(decoded),
        })
    }

    /// The exact frame: body followed by its attachment groups.
    #[must_use]
    pub const fn raw(&self) -> &Bytes {
        &self.raw
    }

    /// The serialized body the attached signatures sign.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.body.slice(&self.raw)
    }

    /// The body's span within [`raw`](Self::raw).
    #[must_use]
    pub const fn body_span(&self) -> FrameSpan {
        self.body
    }

    /// The attachment groups' span and domain.
    #[must_use]
    pub const fn attachments(&self) -> AttachmentRegion {
        self.attachments
    }

    /// The attachment groups as received (empty when there are none).
    #[must_use]
    pub fn attachment_bytes(&self) -> &[u8] {
        self.attachments
            .span()
            .map_or(&[], |span| span.slice(&self.raw))
    }

    /// The protocol version the body's `v` field declares.
    #[must_use]
    pub fn protocol(&self) -> ProtocolGenusVersion {
        self.decoded.event.protocol()
    }

    /// The CESR genus whose code table counted the attachment groups.
    #[must_use]
    pub const fn genus(&self) -> CesrVersion {
        self.genus
    }

    /// The decoded key event.
    #[must_use]
    pub fn event(&self) -> &KeriEvent<'static> {
        &self.decoded.event
    }

    /// The event's SAID (`d`), verified against the body.
    #[must_use]
    pub fn event_said(&self) -> &Said<'static> {
        self.decoded.event.said()
    }

    /// The identifier the event belongs to (`i`).
    #[must_use]
    pub fn subject_aid(&self) -> &Identifier<'static> {
        self.decoded.event.prefix()
    }

    /// The event's sequence number (`s`), over the full 128-bit ordinal range
    /// keripy accepts.
    #[must_use]
    pub fn sequence_no(&self) -> Number {
        self.decoded.event.sn()
    }

    /// Controller indexed signatures (`-A` / `-K`).
    #[must_use]
    pub fn controller_sigs(&self) -> &[Siger<'static>] {
        self.decoded.attachments.controller_sigs()
    }

    /// Witness indexed signatures (`-B` / `-L`).
    #[must_use]
    pub fn witness_sigs(&self) -> &[Siger<'static>] {
        self.decoded.attachments.witness_sigs()
    }

    /// Every top-level attachment that keeps its meaning when transposed:
    /// signatures, transferable signature groups (`-F` / `-X`) and
    /// first-seen replay groups (`-E` / `-O`), with exact spans.
    #[must_use]
    pub fn transposable(&self) -> &TransposableAttachments {
        &self.decoded.attachments
    }

    /// The SAD-path groups (`-L` / `-P`): each path and the transposed
    /// attachments of the message embedded there, with exact spans.
    #[must_use]
    pub fn sad_paths(&self) -> &[SadPathAttachment] {
        &self.decoded.sad_paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_end_must_fit_u32() {
        let max = FrameSpan::widen(u32::MAX);
        assert_eq!(
            FrameSpan::within(0..max, max),
            Ok(FrameSpan {
                offset: 0,
                len: u32::MAX
            })
        );
        assert_eq!(
            FrameSpan::within(max..max, max),
            Ok(FrameSpan {
                offset: u32::MAX,
                len: 0
            })
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn span_ending_past_u32_is_rejected_even_when_offset_and_len_fit() {
        let start = FrameSpan::widen(u32::MAX);
        let end = start + 1;
        assert!(matches!(
            FrameSpan::within(start..end, end),
            Err(FrameSpanError::ExceedsU32 { start: s, end: e, .. }) if (s, e) == (start, end)
        ));
    }
}
