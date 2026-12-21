//! Typestate sans-I/O framing of a CESR stream in either domain.
//!
//! [`CesrStreamScanner`] finds frame boundaries in a caller-owned buffer: a
//! serialized body (JSON, CBOR, `MessagePack`) with the attachment groups that
//! follow it, or one standalone attachment group. It returns offsets, never
//! copies of the input. Attachment groups may be in the text domain (qb64) or
//! the binary domain (qb2); a binary group is framed by transcoding exactly
//! the triplets its grammar asks for into a text window and walking that with
//! the text group grammar.
//!
//! The scanner's mode is a type. While more bytes may arrive
//! ([`OpenStream`]), a body followed by unenclosed attachment groups is
//! complete only once the next frame's first byte arrives, because another
//! group could still follow. [`CesrStreamScanner::into_eof`] consumes the open
//! scanner and returns an [`EndOfInput`] scanner that completes such frames
//! at the end of the buffer and reports an unfinished frame as
//! [`FrameRejectReason::TruncatedAtEof`]. Every limit in [`FrameWorkLimits`]
//! is checked before the bytes it governs are walked or transcoded.

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use core::num::NonZeroUsize;
use core::ops::Range;

use cesr::b64::error::Error as Base64Error;
use cesr::b64::{Qb2, Qb64};
use cesr::core::version::CesrVersion;
use thiserror::Error as ThisError;

use crate::cold::ColdCode;
use crate::error::{LimitKind, ParseError, SpanKind};
use crate::framing::FrameLimits;
use crate::group::GroupFrameCursor;
use crate::message::JsonVersionHead;

/// Scanner mode: the stream is open and more bytes may follow the buffer.
#[derive(Debug)]
pub enum OpenStream {}

/// Scanner mode: the stream has ended; no byte follows the buffer.
#[derive(Debug)]
pub enum EndOfInput {}

/// Caller limits on the work one frame may demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameWorkLimits {
    /// Maximum serialized body size declared by a version string.
    pub max_body_bytes: u32,
    /// Maximum attachment bytes after one body, or of one standalone group,
    /// counted in the domain the bytes arrive in.
    pub max_attachment_bytes: u32,
    /// Maximum top-level attachment groups after one body (a standalone
    /// group counts as one); also bounds the groups nested inside each
    /// attachment envelope.
    pub max_attachment_groups: u16,
    /// Maximum signatures declared across one frame, including those inside
    /// attachment envelopes.
    pub max_signatures: u16,
    /// Maximum attachment-envelope nesting depth (the outer envelope is one).
    pub max_nesting_depth: u8,
}

const _: () = assert!(
    usize::BITS >= u32::BITS && usize::BITS <= u64::BITS,
    "cesr-stream requires a usize of 32 to 64 bits"
);

#[allow(
    clippy::as_conversions,
    reason = "usize is at most 64 bits (asserted at compile time above); `From<usize> for u64` does not exist"
)]
const fn stream_bytes(value: usize) -> u64 {
    value as u64
}

impl FrameWorkLimits {
    #[allow(
        clippy::as_conversions,
        reason = "usize is at least 32 bits (asserted at compile time above); `From<u32> for usize` does not exist"
    )]
    const fn widen(value: u32) -> usize {
        value as usize
    }

    /// The engine limits these work limits imply. Every element of a group
    /// occupies at least one binary triplet (one text quadlet), so a declared
    /// element count above `max_attachment_bytes / 3` can never fit.
    fn frame_limits(self) -> FrameLimits {
        let attachment_bytes = Self::widen(self.max_attachment_bytes);
        FrameLimits {
            max_body_bytes: Self::widen(self.max_body_bytes),
            max_attachment_bytes: attachment_bytes,
            max_attachment_groups: usize::from(self.max_attachment_groups),
            max_group_elements: attachment_bytes / 3,
            max_signatures: usize::from(self.max_signatures),
            max_nested_groups: usize::from(self.max_attachment_groups),
            max_nesting_depth: usize::from(self.max_nesting_depth),
        }
    }
}

/// The CESR domain of a frame's attachment groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameDomain {
    /// qb64: Base64 text, four characters per 24 bits.
    Text,
    /// qb2: raw binary, three bytes per 24 bits.
    Binary,
}

/// The validated layout of one frame, relative to the start of the buffer
/// passed to the scan that produced it.
///
/// `body` (when present) starts at 0 and `attachments` starts where the body
/// ends; together they cover exactly the frame's consumed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrameOffsets {
    body: Option<Range<usize>>,
    attachments: Range<usize>,
    attachment_domain: Option<FrameDomain>,
}

impl RawFrameOffsets {
    /// The serialized body, or `None` for a standalone attachment group.
    #[must_use]
    pub fn body(&self) -> Option<Range<usize>> {
        self.body.clone()
    }

    /// The attachment groups following the body (empty when there are none).
    #[must_use]
    pub fn attachments(&self) -> Range<usize> {
        self.attachments.clone()
    }

    /// The domain of every attachment group, or `None` when there are none.
    #[must_use]
    pub const fn attachment_domain(&self) -> Option<FrameDomain> {
        self.attachment_domain
    }

    /// Total bytes of the frame.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.attachments.end
    }

    /// Whether the frame is empty; never true for a scanned frame.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.attachments.end == 0
    }

    /// Appends `frame` — the bytes these offsets describe — to `out` with its
    /// attachments re-encoded in `domain`. The body is copied unchanged.
    /// Every group is a whole number of quadlets (text) or triplets (binary),
    /// so transcoding frames one by one equals transcoding their concatenation.
    ///
    /// # Errors
    ///
    /// [`TranscodeError::FrameLength`] when `frame` is not this frame's
    /// length; [`TranscodeError::Base64`] when the attachments do not
    /// transcode. `out` is unchanged on error.
    pub fn transcode_into(
        &self,
        frame: &[u8],
        domain: FrameDomain,
        out: &mut Vec<u8>,
    ) -> Result<(), TranscodeError> {
        if frame.len() != self.len() {
            return Err(TranscodeError::FrameLength {
                expected: self.len(),
                actual: frame.len(),
            });
        }
        let (body, attachments) = frame.split_at(self.attachments.start);
        let mark = out.len();
        out.extend_from_slice(body);
        let converted = match (self.attachment_domain, domain) {
            (Some(FrameDomain::Text), FrameDomain::Binary) => Qb64(attachments).decode_into(out),
            (Some(FrameDomain::Binary), FrameDomain::Text) => Qb2(attachments).encode_into(out),
            _ => {
                out.extend_from_slice(attachments);
                Ok(())
            }
        };
        converted.map_err(|error| {
            out.truncate(mark);
            TranscodeError::Base64(error)
        })
    }
}

/// Why a frame cannot be re-encoded in another domain.
#[derive(Debug, PartialEq, Eq, ThisError)]
pub enum TranscodeError {
    /// The bytes passed are not the frame the offsets describe.
    #[error("frame is {actual} bytes, offsets describe {expected}")]
    FrameLength {
        /// Length the offsets describe.
        expected: usize,
        /// Length passed.
        actual: usize,
    },
    /// The attachment bytes are not whole quadlets/triplets of CESR.
    #[error(transparent)]
    Base64(#[from] Base64Error),
}

/// Why the scanner rejected the stream.
#[derive(Debug, PartialEq, Eq, ThisError)]
pub enum FrameRejectReason {
    /// A [`FrameWorkLimits`] bound was exceeded.
    #[error("{kind:?} limit {limit} exceeded: {actual}")]
    LimitExceeded {
        /// The bound that was exceeded.
        kind: LimitKind,
        /// The configured bound.
        limit: usize,
        /// The size or count the input declared or reached.
        actual: usize,
    },
    /// The stream ended inside a frame.
    #[error("stream ended at least {missing} bytes short of the end of a frame")]
    TruncatedAtEof {
        /// Lower bound on the bytes the frame still needed.
        missing: NonZeroUsize,
    },
    /// A frame starts with a byte no CESR domain or serialization begins with.
    #[error("byte {byte:#04x} cannot start a CESR frame")]
    InvalidColdStart {
        /// The offending byte.
        byte: u8,
    },
    /// The buffer is shorter than one the scanner already examined: the
    /// caller dropped bytes it had not been told to consume.
    #[error("buffer shrank from {seen} to {now} bytes inside a pending frame")]
    InputRewound {
        /// Length already examined.
        seen: usize,
        /// Length passed.
        now: usize,
    },
    /// One frame's attachment groups switch between text and binary.
    #[error("{found:?} attachment group after {expected:?} groups of the same frame")]
    MixedAttachmentDomains {
        /// Domain of the frame's earlier groups.
        expected: FrameDomain,
        /// Domain of the group that switched.
        found: FrameDomain,
    },
    /// An earlier scan rejected the stream; the scanner does not resume.
    #[error("stream already rejected after {position} framed bytes")]
    StreamRejected {
        /// Bytes framed before the rejection.
        position: u64,
    },
    /// The frame's grammar is malformed (counter, primitive, version string).
    #[error(transparent)]
    Malformed(ParseError),
}

impl From<ParseError> for FrameRejectReason {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::LimitExceeded {
                kind,
                limit,
                actual,
            } => Self::LimitExceeded {
                kind,
                limit,
                actual,
            },
            ParseError::UnknownColdStart { byte } => Self::InvalidColdStart { byte },
            other => Self::Malformed(other),
        }
    }
}

/// One step of an open-stream scan.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum StreamStep<T> {
    /// A frame is complete; drop `consumed` bytes from the front of the
    /// buffer before the next scan.
    Complete {
        /// The frame's layout.
        frame: T,
        /// Bytes the frame occupies at the front of the buffer.
        consumed: NonZeroUsize,
    },
    /// The frame needs at least `min_additional_bytes` more bytes; scanning
    /// a shorter extension returns this again without re-examining input.
    Incomplete {
        /// Lower bound on the bytes still needed.
        min_additional_bytes: NonZeroUsize,
    },
    /// The stream is malformed or over a limit.
    Malformed(FrameRejectReason),
}

/// One step of an end-of-input scan.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum FinalStep<T> {
    /// A frame is complete; drop `consumed` bytes before the next scan.
    Complete {
        /// The frame's layout.
        frame: T,
        /// Bytes the frame occupies at the front of the buffer.
        consumed: NonZeroUsize,
    },
    /// The buffer is empty: every frame has been returned.
    Exhausted,
    /// The stream is malformed, over a limit, or ends inside a frame.
    Malformed(FrameRejectReason),
}

/// Incremental CESR stream framer, typed by whether the stream is still open.
///
/// The caller owns the buffer: it appends arriving bytes and, after each
/// complete frame, removes exactly `consumed` bytes from the front. Between
/// those two operations the already-scanned prefix must not change. After a
/// rejection every later scan returns [`FrameRejectReason::StreamRejected`].
pub struct CesrStreamScanner<Mode> {
    engine: Engine,
    _mode: PhantomData<fn(Mode) -> Mode>,
}

impl CesrStreamScanner<OpenStream> {
    /// A scanner at the start of an open stream.
    #[must_use]
    pub fn new(limits: FrameWorkLimits) -> Self {
        Self {
            engine: Engine::new(limits),
            _mode: PhantomData,
        }
    }

    /// Scans the buffer for the next frame.
    pub fn scan(&mut self, input: &[u8]) -> StreamStep<RawFrameOffsets> {
        match self.engine.step(input, Boundary::Open) {
            Ok(Advance::Frame(frame, consumed)) => StreamStep::Complete { frame, consumed },
            Ok(Advance::Pending(min_additional_bytes)) => StreamStep::Incomplete {
                min_additional_bytes,
            },
            Ok(Advance::Exhausted) => StreamStep::Incomplete {
                min_additional_bytes: NonZeroUsize::MIN,
            },
            Err(reason) => StreamStep::Malformed(reason),
        }
    }

    /// Declares the end of the stream: no byte will follow the buffer.
    #[must_use]
    pub fn into_eof(self) -> CesrStreamScanner<EndOfInput> {
        CesrStreamScanner {
            engine: self.engine,
            _mode: PhantomData,
        }
    }
}

impl CesrStreamScanner<EndOfInput> {
    /// Scans the final buffer for the next frame.
    pub fn scan(&mut self, input: &[u8]) -> FinalStep<RawFrameOffsets> {
        match self.engine.step(input, Boundary::EndOfInput) {
            Ok(Advance::Frame(frame, consumed)) => FinalStep::Complete { frame, consumed },
            Ok(Advance::Exhausted) => FinalStep::Exhausted,
            Ok(Advance::Pending(missing)) => {
                FinalStep::Malformed(FrameRejectReason::TruncatedAtEof { missing })
            }
            Err(reason) => FinalStep::Malformed(reason),
        }
    }
}

impl<Mode> CesrStreamScanner<Mode> {
    /// Total bytes of every frame returned so far.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.engine.position
    }

    /// The limits this scanner enforces.
    #[must_use]
    pub const fn limits(&self) -> FrameWorkLimits {
        self.engine.work
    }
}

impl<Mode> fmt::Debug for CesrStreamScanner<Mode> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CesrStreamScanner")
            .field("position", &self.engine.position)
            .field("limits", &self.engine.work)
            .finish_non_exhaustive()
    }
}

/// Whether bytes may still follow the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boundary {
    Open,
    EndOfInput,
}

impl Boundary {
    /// Outcome at the end of the buffer where a new frame would start.
    const fn at_empty(self) -> Result<Option<RawFrameOffsets>, Halt> {
        match self {
            Self::Open => Err(Halt::Need(1)),
            Self::EndOfInput => Ok(None),
        }
    }

    /// Outcome at the end of the buffer after a body's last complete group:
    /// another group may still arrive on an open stream.
    const fn after_groups(self) -> Result<(), Halt> {
        match self {
            Self::Open => Err(Halt::Need(1)),
            Self::EndOfInput => Ok(()),
        }
    }

    const fn pending(self, missing: NonZeroUsize) -> Result<Advance, FrameRejectReason> {
        match self {
            Self::Open => Ok(Advance::Pending(missing)),
            Self::EndOfInput => Err(FrameRejectReason::TruncatedAtEof { missing }),
        }
    }
}

enum Advance {
    Frame(RawFrameOffsets, NonZeroUsize),
    Pending(NonZeroUsize),
    Exhausted,
}

/// Internal outcome of a framing pass that did not complete a frame.
enum Halt {
    Need(usize),
    Reject(FrameRejectReason),
}

impl From<ParseError> for Halt {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::NeedBytes(missing) => Self::Need(missing),
            other => Self::Reject(other.into()),
        }
    }
}

const fn overflow(kind: SpanKind) -> Halt {
    Halt::Reject(FrameRejectReason::Malformed(ParseError::Overflow(kind)))
}

fn checked_sum(left: usize, right: usize) -> Result<usize, Halt> {
    left.checked_add(right).ok_or(overflow(SpanKind::GroupSpan))
}

const fn limit(kind: LimitKind, limit: usize, actual: usize) -> Halt {
    Halt::Reject(FrameRejectReason::LimitExceeded {
        kind,
        limit,
        actual,
    })
}

struct Engine {
    work: FrameWorkLimits,
    limits: FrameLimits,
    frame: Option<FrameProgress>,
    json_head: JsonVersionHead,
    seen: usize,
    wait_until: usize,
    position: u64,
    rejected: bool,
}

impl Engine {
    fn new(work: FrameWorkLimits) -> Self {
        Self {
            work,
            limits: work.frame_limits(),
            frame: None,
            json_head: JsonVersionHead::new(),
            seen: 0,
            wait_until: 0,
            position: 0,
            rejected: false,
        }
    }

    fn step(&mut self, input: &[u8], boundary: Boundary) -> Result<Advance, FrameRejectReason> {
        if self.rejected {
            return Err(FrameRejectReason::StreamRejected {
                position: self.position,
            });
        }
        let outcome = self.guarded(input, boundary);
        self.rejected = outcome.is_err();
        outcome
    }

    fn guarded(&mut self, input: &[u8], boundary: Boundary) -> Result<Advance, FrameRejectReason> {
        let available = input.len();
        if available < self.seen {
            return Err(FrameRejectReason::InputRewound {
                seen: self.seen,
                now: available,
            });
        }
        // A frame boundary at the end of the buffer is a need only while the
        // stream is open, so the recorded bound does not carry into EOF.
        if boundary == Boundary::Open
            && let Some(missing) = self
                .wait_until
                .checked_sub(available)
                .and_then(NonZeroUsize::new)
        {
            return Ok(Advance::Pending(missing));
        }
        self.seen = available;
        let halt = match self.advance(input, boundary) {
            Ok(Some(frame)) => return self.complete(frame, available),
            Ok(None) => return Ok(Advance::Exhausted),
            Err(halt) => halt,
        };
        let Halt::Need(missing) = halt else {
            return Err(Self::reason(halt));
        };
        let Some(needed) = NonZeroUsize::new(missing) else {
            return Err(FrameRejectReason::Malformed(ParseError::NeedBytes(0)));
        };
        self.wait_until =
            available
                .checked_add(needed.get())
                .ok_or(FrameRejectReason::Malformed(ParseError::Overflow(
                    SpanKind::CursorPosition,
                )))?;
        boundary.pending(needed)
    }

    fn reason(halt: Halt) -> FrameRejectReason {
        match halt {
            Halt::Reject(reason) => reason,
            Halt::Need(missing) => FrameRejectReason::Malformed(ParseError::NeedBytes(missing)),
        }
    }

    fn advance(
        &mut self,
        input: &[u8],
        boundary: Boundary,
    ) -> Result<Option<RawFrameOffsets>, Halt> {
        if self.frame.is_none() {
            let Some(&first) = input.first() else {
                return boundary.at_empty();
            };
            self.frame = Some(self.start(input, first)?);
        }
        let limits = self.limits;
        let Some(frame) = self.frame.as_mut() else {
            return boundary.at_empty();
        };
        frame.advance(input, boundary, limits).map(Some)
    }

    fn start(&mut self, input: &[u8], first: u8) -> Result<FrameProgress, Halt> {
        match ColdCode::detect(first)? {
            cold @ (ColdCode::Json | ColdCode::Cbor | ColdCode::MessagePack) => {
                Ok(FrameProgress::new(Some(self.body_size(input, cold)?)))
            }
            ColdCode::CesrBase64 => FrameProgress::standalone(FrameDomain::Text, self.limits),
            ColdCode::CesrBinary => FrameProgress::standalone(FrameDomain::Binary, self.limits),
        }
    }

    fn body_size(&mut self, input: &[u8], cold: ColdCode) -> Result<usize, Halt> {
        let max = self.limits.max_body_bytes;
        let head = input.get(..max).unwrap_or(input);
        let declared = if cold == ColdCode::Json {
            self.json_head
                .advance(head)
                .and_then(|offset| JsonVersionHead::event_size_at(head, offset, cold))
        } else {
            JsonVersionHead::event_size(head, cold)
        };
        match declared {
            Ok(size) if size > max => Err(limit(LimitKind::BodyBytes, max, size)),
            Ok(size) => Ok(size),
            Err(ParseError::NeedBytes(missing)) if head.len() == max => {
                Err(limit(LimitKind::BodyBytes, max, checked_sum(max, missing)?))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn complete(
        &mut self,
        frame: RawFrameOffsets,
        available: usize,
    ) -> Result<Advance, FrameRejectReason> {
        let cursor_overflow =
            || FrameRejectReason::Malformed(ParseError::Overflow(SpanKind::CursorPosition));
        let consumed = NonZeroUsize::new(frame.len()).ok_or_else(cursor_overflow)?;
        self.position = self
            .position
            .checked_add(stream_bytes(consumed.get()))
            .ok_or_else(cursor_overflow)?;
        self.seen = available
            .checked_sub(consumed.get())
            .ok_or_else(cursor_overflow)?;
        self.wait_until = 0;
        self.frame = None;
        self.json_head = JsonVersionHead::new();
        Ok(Advance::Frame(frame, consumed))
    }
}

/// Progress through one frame: an optional body and the groups after it.
struct FrameProgress {
    body: Option<usize>,
    cursor: usize,
    groups: usize,
    signatures: usize,
    domain: Option<FrameDomain>,
    group: Option<GroupScan>,
}

/// A completed attachment group.
#[derive(Clone, Copy)]
struct GroupEnd {
    len: usize,
    signatures: usize,
    envelope: bool,
}

/// What one group may still consume, in its own domain's units.
#[derive(Clone, Copy)]
struct Budget {
    remaining: usize,
    used: usize,
    prior_signatures: usize,
}

impl FrameProgress {
    const fn new(body: Option<usize>) -> Self {
        let cursor = match body {
            Some(len) => len,
            None => 0,
        };
        Self {
            body,
            cursor,
            groups: 0,
            signatures: 0,
            domain: None,
            group: None,
        }
    }

    fn standalone(domain: FrameDomain, limits: FrameLimits) -> Result<Self, Halt> {
        let mut frame = Self::new(None);
        frame.begin(domain, limits)?;
        Ok(frame)
    }

    fn advance(
        &mut self,
        input: &[u8],
        boundary: Boundary,
        limits: FrameLimits,
    ) -> Result<RawFrameOffsets, Halt> {
        if let Some(missing) = self.cursor.checked_sub(input.len()).filter(|m| *m > 0) {
            return Err(Halt::Need(missing));
        }
        loop {
            if self.group.is_some() {
                let envelope = self.finish_group(input, limits)?;
                if envelope || self.body.is_none() {
                    return Ok(self.offsets());
                }
                continue;
            }
            let Some(&next) = input.get(self.cursor) else {
                return boundary.after_groups().map(|()| self.offsets());
            };
            let domain = match ColdCode::detect(next)? {
                ColdCode::Json | ColdCode::Cbor | ColdCode::MessagePack => {
                    return Ok(self.offsets());
                }
                ColdCode::CesrBase64 => FrameDomain::Text,
                ColdCode::CesrBinary => FrameDomain::Binary,
            };
            self.begin(domain, limits)?;
        }
    }

    fn offsets(&self) -> RawFrameOffsets {
        let start = self.body.unwrap_or_default();
        RawFrameOffsets {
            body: self.body.map(|len| 0..len),
            attachments: start..self.cursor,
            attachment_domain: self.domain,
        }
    }

    fn begin(&mut self, domain: FrameDomain, limits: FrameLimits) -> Result<(), Halt> {
        if self.groups >= limits.max_attachment_groups {
            return Err(limit(
                LimitKind::AttachmentGroups,
                limits.max_attachment_groups,
                checked_sum(self.groups, 1)?,
            ));
        }
        if let Some(expected) = self.domain
            && expected != domain
        {
            return Err(Halt::Reject(FrameRejectReason::MixedAttachmentDomains {
                expected,
                found: domain,
            }));
        }
        self.group = Some(match domain {
            FrameDomain::Text => GroupScan::Text(None),
            FrameDomain::Binary => GroupScan::Binary(BinaryGroup::default()),
        });
        self.domain = Some(domain);
        Ok(())
    }

    /// Advances the active group; `true` when it was the attachment envelope
    /// that closes the frame.
    fn finish_group(&mut self, input: &[u8], limits: FrameLimits) -> Result<bool, Halt> {
        let used = self
            .cursor
            .checked_sub(self.body.unwrap_or_default())
            .ok_or(overflow(SpanKind::GroupStart))?;
        let budget = Budget {
            remaining: limits
                .max_attachment_bytes
                .checked_sub(used)
                .ok_or_else(|| {
                    limit(
                        LimitKind::AttachmentBytes,
                        limits.max_attachment_bytes,
                        used,
                    )
                })?,
            used,
            prior_signatures: self.signatures,
        };
        let tail = input
            .get(self.cursor..)
            .ok_or(overflow(SpanKind::GroupStart))?;
        let Some(group) = self.group.as_mut() else {
            return Ok(false);
        };
        let end = group.scan(tail, budget, limits)?;
        self.signatures = checked_sum(self.signatures, end.signatures)?;
        self.cursor = checked_sum(self.cursor, end.len)?;
        self.groups = checked_sum(self.groups, 1)?;
        self.group = None;
        Ok(end.envelope)
    }
}

enum GroupScan {
    Text(Option<GroupFrameCursor>),
    Binary(BinaryGroup),
}

impl GroupScan {
    fn scan(&mut self, tail: &[u8], budget: Budget, limits: FrameLimits) -> Result<GroupEnd, Halt> {
        match self {
            Self::Text(cursor) => walk(cursor, tail, budget, limits),
            Self::Binary(group) => group.scan(tail, budget, limits),
        }
    }
}

/// Walks one text-domain group (`text` starts at its counter) to its end.
fn walk(
    slot: &mut Option<GroupFrameCursor>,
    text: &[u8],
    budget: Budget,
    limits: FrameLimits,
) -> Result<GroupEnd, Halt> {
    let cursor = match slot {
        Some(cursor) => cursor,
        None => slot.insert(open_group(text, budget, limits)?),
    };
    let signature_room = limits
        .max_signatures
        .checked_sub(budget.prior_signatures)
        .ok_or_else(|| {
            limit(
                LimitKind::Signatures,
                limits.max_signatures,
                budget.prior_signatures,
            )
        })?;
    let len = cursor
        .advance_limited(
            text,
            budget.remaining,
            limits.max_group_elements,
            signature_room,
        )
        .map_err(|error| frame_relative(error, budget, limits))?;
    let direct = cursor.signature_count();
    let prior = checked_sum(budget.prior_signatures, direct)?;
    let nested = match cursor.enclosing_payload(text)? {
        Some(payload) => limits.scan_enclosure(payload, prior, CesrVersion::V1)?,
        None => 0,
    };
    Ok(GroupEnd {
        len,
        signatures: checked_sum(direct, nested)?,
        envelope: cursor.is_attachment_envelope(),
    })
}

/// Restates a group-relative limit rejection against the frame's totals.
fn frame_relative(error: ParseError, budget: Budget, limits: FrameLimits) -> Halt {
    let (bound, base) = match &error {
        ParseError::LimitExceeded {
            kind: LimitKind::Signatures,
            ..
        } => (limits.max_signatures, budget.prior_signatures),
        ParseError::LimitExceeded {
            kind: LimitKind::AttachmentBytes,
            ..
        } => (limits.max_attachment_bytes, budget.used),
        _ => return error.into(),
    };
    let ParseError::LimitExceeded { kind, actual, .. } = error else {
        return error.into();
    };
    base.checked_add(actual).map_or_else(
        || overflow(SpanKind::GroupSpan),
        |total| limit(kind, bound, total),
    )
}

/// Reads a group's counter from the bytes within budget only, so a rejection
/// does not depend on how much input happens to be buffered.
fn open_group(text: &[u8], budget: Budget, limits: FrameLimits) -> Result<GroupFrameCursor, Halt> {
    let counter = text.get(..budget.remaining).unwrap_or(text);
    let cursor = match GroupFrameCursor::new_v1(counter) {
        Err(ParseError::NeedBytes(missing)) => {
            limits.check_pending_attachment(budget.used, counter.len(), missing)?;
            return Err(Halt::Need(missing));
        }
        other => other?,
    };
    limits.check_elements(&cursor)?;
    Ok(cursor)
}

/// A binary-domain group, framed over its text transcoding. The text window
/// holds the transcoding of exactly the triplets the group grammar has asked
/// for, never more than the attachment budget.
#[derive(Default)]
struct BinaryGroup {
    text: Vec<u8>,
    cursor: Option<GroupFrameCursor>,
}

impl BinaryGroup {
    fn scan(&mut self, tail: &[u8], budget: Budget, limits: FrameLimits) -> Result<GroupEnd, Halt> {
        let text_budget = Budget {
            remaining: Self::text_units(budget.remaining)?,
            used: Self::text_units(budget.used)?,
            prior_signatures: budget.prior_signatures,
        };
        let text_limits = FrameLimits {
            max_attachment_bytes: checked_sum(text_budget.used, text_budget.remaining)?,
            ..limits
        };
        loop {
            match walk(&mut self.cursor, &self.text, text_budget, text_limits) {
                Ok(end) => return Self::binary_end(end),
                Err(Halt::Need(missing)) => self.extend(tail, missing, budget, limits)?,
                Err(Halt::Reject(reason)) => return Err(Self::rebase(reason, limits)),
            }
        }
    }

    /// Text characters of the whole triplets within `binary` bytes.
    fn text_units(binary: usize) -> Result<usize, Halt> {
        (binary / 3)
            .checked_mul(4)
            .ok_or(overflow(SpanKind::QuadletSpan))
    }

    /// Transcodes the triplets covering the next `missing` text characters.
    fn extend(
        &mut self,
        tail: &[u8],
        missing: usize,
        budget: Budget,
        limits: FrameLimits,
    ) -> Result<(), Halt> {
        let start = self.text.len() / 4 * 3;
        let wanted = missing
            .div_ceil(4)
            .checked_mul(3)
            .and_then(|span| span.checked_add(start))
            .ok_or(overflow(SpanKind::QuadletSpan))?;
        let end = wanted.min(budget.remaining / 3 * 3);
        if end <= start {
            return Err(limit(
                LimitKind::AttachmentBytes,
                limits.max_attachment_bytes,
                checked_sum(budget.used, wanted)?,
            ));
        }
        let Some(fresh) = tail.get(start..end) else {
            return Err(end
                .checked_sub(tail.len())
                .map_or(overflow(SpanKind::GroupSpan), Halt::Need));
        };
        Qb2(fresh)
            .encode_into(&mut self.text)
            .map_err(|error| ParseError::from(error).into())
    }

    const fn binary_end(end: GroupEnd) -> Result<GroupEnd, Halt> {
        if !end.len.is_multiple_of(4) {
            return Err(Halt::Reject(FrameRejectReason::Malformed(
                ParseError::Misaligned {
                    len: end.len,
                    unit: 4,
                },
            )));
        }
        Ok(GroupEnd {
            len: end.len / 4 * 3,
            ..end
        })
    }

    /// Restates a text-window attachment-size rejection in binary bytes.
    fn rebase(reason: FrameRejectReason, limits: FrameLimits) -> Halt {
        let FrameRejectReason::LimitExceeded {
            kind: LimitKind::AttachmentBytes,
            actual,
            ..
        } = reason
        else {
            return Halt::Reject(reason);
        };
        actual
            .div_ceil(4)
            .checked_mul(3)
            .map_or(overflow(SpanKind::QuadletSpan), |binary| {
                limit(
                    LimitKind::AttachmentBytes,
                    limits.max_attachment_bytes,
                    binary,
                )
            })
    }
}
