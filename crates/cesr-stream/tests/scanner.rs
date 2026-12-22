//! Integration tests for the typestate stream scanner: chunking independence,
//! adversarial rejection with exact reasons, and T↔B transcoding.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test binary — fixture construction and assertions"
)]

use core::num::NonZeroUsize;
use core::ops::Range;

use cesr::b64::Qb64;
use cesr::b64::error::Error as Base64Error;
use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::indexer::error::IndexerParseError;
use cesr_stream::scanner::{
    AttachmentContent, CesrStreamScanner, EndOfInput, FinalStep, FrameDomain, FrameRejectReason,
    FrameWorkLimits, OpenStream, RawFrameOffsets, StreamStep, TranscodeError,
};
use cesr_stream::{ColdCode, EnclosureKind, LimitKind, ParseError};
use proptest::prelude::*;

const LIMITS: FrameWorkLimits = FrameWorkLimits {
    max_body_bytes: 4096,
    max_attachment_bytes: 4096,
    max_attachment_groups: 8,
    max_signatures: 16,
    max_nesting_depth: 3,
};

type Layout = (Option<Range<usize>>, Range<usize>, Option<FrameDomain>);
type Frames = Vec<(Layout, Vec<u8>)>;

fn layout(frame: &RawFrameOffsets) -> Layout {
    (frame.body(), frame.attachments(), frame.attachment_domain())
}

fn body(tag: &str) -> Vec<u8> {
    let mut bytes = format!("{{\"v\":\"KERI10JSON000000_\",\"t\":\"{tag}\"}}").into_bytes();
    let size = format!("{:06x}", bytes.len());
    bytes[16..22].copy_from_slice(size.as_bytes());
    bytes
}

fn counter(code: CounterCodeV1, count: usize) -> Vec<u8> {
    let soft = cesr::b64::encode_int(
        u32::try_from(count).unwrap(),
        NonZeroUsize::new(code.soft_size()).unwrap(),
    );
    format!("{}{soft}", code.as_str()).into_bytes()
}

fn signatures(count: usize) -> Vec<u8> {
    let mut group = counter(CounterCodeV1::ControllerIdxSigs, count);
    for index in 0..count {
        let signature = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(u32::try_from(index).unwrap())
            .unwrap()
            .with_raw(&[0; 64])
            .unwrap()
            .to_qb64();
        group.extend_from_slice(signature.as_bytes());
    }
    group
}

fn envelope(payload: &[u8]) -> Vec<u8> {
    assert_eq!(payload.len() % 4, 0);
    let mut group = counter(CounterCodeV1::AttachmentGroup, payload.len() / 4);
    group.extend_from_slice(payload);
    group
}

fn binary(text: &[u8]) -> Vec<u8> {
    Qb64(text).decode().unwrap()
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Drives one scanner over `stream` delivered in chunks of the given sizes,
/// then declares end of input. Every `Incomplete { min_additional_bytes }`
/// is checked to be a true lower bound: until that many bytes arrive, every
/// scan must stay `Incomplete`.
struct Driver {
    scanner: CesrStreamScanner<OpenStream>,
    buffer: Vec<u8>,
    frames: Frames,
    floor: usize,
}

impl Driver {
    fn new(limits: FrameWorkLimits) -> Self {
        Self {
            scanner: CesrStreamScanner::new(limits),
            buffer: Vec::new(),
            frames: Vec::new(),
            floor: 0,
        }
    }

    fn take(buffer: &mut Vec<u8>, frames: &mut Frames, frame: &RawFrameOffsets, consumed: usize) {
        assert_eq!(consumed, frame.len());
        let bytes: Vec<u8> = buffer.drain(..consumed).collect();
        frames.push((layout(frame), bytes));
    }

    fn drain_open(&mut self) -> Result<(), FrameRejectReason> {
        loop {
            let step = self.scanner.scan(&self.buffer);
            if self.buffer.len() < self.floor {
                assert!(
                    matches!(step, StreamStep::Incomplete { .. }),
                    "lower bound violated: {step:?}"
                );
            }
            match step {
                StreamStep::Complete { frame, consumed } => {
                    Self::take(&mut self.buffer, &mut self.frames, &frame, consumed.get());
                    self.floor = 0;
                }
                StreamStep::Incomplete {
                    min_additional_bytes,
                } => {
                    self.floor = self.buffer.len() + min_additional_bytes.get();
                    return Ok(());
                }
                StreamStep::Malformed(reason) => return Err(reason),
            }
        }
    }

    fn finish(self) -> Result<Frames, FrameRejectReason> {
        let Self {
            scanner,
            mut buffer,
            mut frames,
            ..
        } = self;
        let mut final_scanner: CesrStreamScanner<EndOfInput> = scanner.into_eof();
        loop {
            match final_scanner.scan(&buffer) {
                FinalStep::Complete { frame, consumed } => {
                    Self::take(&mut buffer, &mut frames, &frame, consumed.get());
                }
                FinalStep::Exhausted => {
                    let total: usize = frames.iter().map(|(_, bytes)| bytes.len()).sum();
                    assert_eq!(final_scanner.position(), u64::try_from(total).unwrap());
                    return Ok(frames);
                }
                FinalStep::Malformed(reason) => return Err(reason),
            }
        }
    }
}

fn scan_chunked(
    stream: &[u8],
    cuts: impl IntoIterator<Item = usize>,
    limits: FrameWorkLimits,
) -> Result<Frames, FrameRejectReason> {
    let mut driver = Driver::new(limits);
    let mut rest = stream;
    for size in cuts {
        if rest.is_empty() {
            break;
        }
        let (chunk, tail) = rest.split_at(size.min(rest.len()));
        rest = tail;
        driver.buffer.extend_from_slice(chunk);
        driver.drain_open()?;
    }
    driver.buffer.extend_from_slice(rest);
    driver.drain_open()?;
    driver.finish()
}

fn scan_whole(stream: &[u8], limits: FrameWorkLimits) -> Result<Frames, FrameRejectReason> {
    scan_chunked(stream, [stream.len()], limits)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    BodyOnly,
    Unenclosed(usize),
    Enveloped,
    Standalone,
}

impl Shape {
    const fn open_ended(self) -> bool {
        matches!(self, Self::BodyOnly | Self::Unenclosed(_))
    }
}

#[derive(Debug, Clone, Copy)]
struct Spec {
    shape: Shape,
    domain: FrameDomain,
    signatures: usize,
}

/// Builds one frame from its spec, returning its bytes and the layout the
/// construction itself determines.
fn frame(spec: Spec, ordinal: usize) -> (Layout, Vec<u8>) {
    let groups = match spec.shape {
        Shape::BodyOnly => Vec::new(),
        Shape::Unenclosed(count) => signatures(spec.signatures).repeat(count),
        Shape::Enveloped => envelope(&signatures(spec.signatures)),
        Shape::Standalone => signatures(spec.signatures),
    };
    let attachments = match spec.domain {
        FrameDomain::Text => groups,
        FrameDomain::Binary => binary(&groups),
    };
    let head = match spec.shape {
        Shape::Standalone => Vec::new(),
        _ => body(&format!("e{ordinal}")),
    };
    let end = head.len() + attachments.len();
    let layout = (
        (spec.shape != Shape::Standalone).then_some(0..head.len()),
        head.len()..end,
        (!attachments.is_empty()).then_some(spec.domain),
    );
    (layout, concat(&[&head, &attachments]))
}

/// A standalone group directly after an open-ended frame would extend that
/// frame, so the builder replaces it with an enveloped body frame.
fn compose(specs: &[Spec]) -> (Vec<u8>, Frames) {
    let mut previous: Option<Shape> = None;
    let frames: Frames = specs
        .iter()
        .enumerate()
        .map(|(ordinal, spec)| {
            let shape = match (previous, spec.shape) {
                (Some(prior), Shape::Standalone) if prior.open_ended() => Shape::Enveloped,
                (_, shape) => shape,
            };
            previous = Some(shape);
            frame(Spec { shape, ..*spec }, ordinal)
        })
        .collect();
    let stream = frames.iter().flat_map(|(_, bytes)| bytes.clone()).collect();
    (stream, frames)
}

fn every_shape() -> Vec<Spec> {
    let shapes = [
        Shape::Standalone,
        Shape::Enveloped,
        Shape::Unenclosed(2),
        Shape::BodyOnly,
        Shape::Enveloped,
        Shape::Standalone,
        Shape::Unenclosed(1),
    ];
    [FrameDomain::Text, FrameDomain::Binary]
        .into_iter()
        .flat_map(|domain| {
            shapes.into_iter().map(move |shape| Spec {
                shape,
                domain,
                signatures: 2,
            })
        })
        .collect()
}

fn spec_strategy() -> impl Strategy<Value = Spec> {
    (
        prop_oneof![
            Just(Shape::BodyOnly),
            (1usize..=3).prop_map(Shape::Unenclosed),
            Just(Shape::Enveloped),
            Just(Shape::Standalone),
        ],
        prop_oneof![Just(FrameDomain::Text), Just(FrameDomain::Binary)],
        1usize..=3,
    )
        .prop_map(|(shape, domain, signatures)| Spec {
            shape,
            domain,
            signatures,
        })
}

fn transcode_stream(frames: &Frames, domain: FrameDomain) -> Vec<u8> {
    let mut out = Vec::new();
    for (layout, bytes) in frames {
        let offsets = scan_whole(bytes, LIMITS).unwrap();
        assert_eq!(offsets.len(), 1);
        assert_eq!(&offsets[0].0, layout);
        rebuild(bytes)
            .transcode_into(bytes, domain, &mut out)
            .unwrap();
    }
    out
}

/// The scanner's own offsets for a buffer holding exactly one frame.
fn rebuild(bytes: &[u8]) -> RawFrameOffsets {
    let mut scanner = CesrStreamScanner::new(LIMITS).into_eof();
    let FinalStep::Complete { frame, consumed } = scanner.scan(bytes) else {
        panic!("single frame did not scan");
    };
    assert_eq!(consumed.get(), bytes.len());
    frame
}

fn with_domain(specs: &[Spec], domain: FrameDomain) -> Vec<Spec> {
    specs.iter().map(|spec| Spec { domain, ..*spec }).collect()
}

#[test]
fn chunk_sizes_1_2_3_7_match_whole_buffer_and_construction() {
    let (stream, expected) = compose(&every_shape());
    assert_eq!(scan_whole(&stream, LIMITS).unwrap(), expected);
    for size in [1, 2, 3, 7] {
        let chunked = scan_chunked(&stream, core::iter::repeat_n(size, stream.len()), LIMITS);
        assert_eq!(chunked.unwrap(), expected, "chunk size {size}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn random_splits_match_construction(
        specs in prop::collection::vec(spec_strategy(), 1..8),
        cuts in prop::collection::vec(1usize..=48, 0..256),
    ) {
        let (stream, expected) = compose(&specs);
        let chunked = scan_chunked(&stream, cuts, LIMITS).unwrap();
        prop_assert_eq!(chunked.as_slice(), expected.as_slice());
    }

    #[test]
    fn text_binary_text_is_identity_and_composes(
        specs in prop::collection::vec(spec_strategy(), 1..8),
    ) {
        let (text, text_frames) = compose(&with_domain(&specs, FrameDomain::Text));
        let (binary_stream, binary_frames) = compose(&with_domain(&specs, FrameDomain::Binary));
        let (_, mixed_frames) = compose(&specs);

        let to_binary = transcode_stream(&text_frames, FrameDomain::Binary);
        prop_assert_eq!(to_binary.as_slice(), binary_stream.as_slice());
        let back = transcode_stream(&binary_frames, FrameDomain::Text);
        prop_assert_eq!(back.as_slice(), text.as_slice());
        let mixed_to_text = transcode_stream(&mixed_frames, FrameDomain::Text);
        prop_assert_eq!(mixed_to_text.as_slice(), text.as_slice());
    }
}

/// The rejection for `stream`, which must not depend on how it is chunked.
fn reject(stream: &[u8], limits: FrameWorkLimits) -> FrameRejectReason {
    let whole = scan_whole(stream, limits).unwrap_err();
    for size in [1, 3, 7] {
        let chunked = scan_chunked(stream, core::iter::repeat_n(size, stream.len()), limits);
        assert_eq!(chunked.unwrap_err(), whole, "chunk size {size}");
    }
    whole
}

const fn exceeded(kind: LimitKind, limit: usize, actual: usize) -> FrameRejectReason {
    FrameRejectReason::LimitExceeded {
        kind,
        limit,
        actual,
    }
}

const fn truncated(missing: usize) -> FrameRejectReason {
    FrameRejectReason::TruncatedAtEof {
        missing: NonZeroUsize::new(missing).unwrap(),
    }
}

#[test]
fn body_limit_accepts_exact_size_and_rejects_one_over() {
    let head = body("icp");
    let stream = concat(&[&head, &envelope(&signatures(1))]);
    let size = u32::try_from(head.len()).unwrap();
    let exact = FrameWorkLimits {
        max_body_bytes: size,
        ..LIMITS
    };
    assert_eq!(scan_whole(&stream, exact).unwrap().len(), 1);
    let under = FrameWorkLimits {
        max_body_bytes: size - 1,
        ..LIMITS
    };
    assert_eq!(
        reject(&stream, under),
        exceeded(LimitKind::BodyBytes, head.len() - 1, head.len())
    );
}

#[test]
fn version_head_beyond_body_limit_is_rejected_independent_of_buffering() {
    let stream = concat(&[&body("icp"), &envelope(&signatures(1))]);
    let tight = FrameWorkLimits {
        max_body_bytes: 10,
        ..LIMITS
    };
    assert_eq!(
        reject(&stream, tight),
        exceeded(LimitKind::BodyBytes, 10, 23)
    );
}

#[test]
fn counter_beyond_attachment_budget_is_rejected_independent_of_buffering() {
    let enveloped = envelope(&signatures(1));
    for (attachments, counter_width) in [(enveloped.clone(), 4), (binary(&enveloped), 3)] {
        let stream = concat(&[&body("icp"), &attachments]);
        let tight = FrameWorkLimits {
            max_attachment_bytes: 2,
            ..LIMITS
        };
        assert_eq!(
            reject(&stream, tight),
            exceeded(LimitKind::AttachmentBytes, 2, counter_width)
        );
    }
}

#[test]
fn attachment_byte_limit_accepts_exact_size_and_rejects_one_over() {
    let enveloped = envelope(&signatures(1));
    let unenclosed = signatures(1);
    let cases = [
        enveloped.clone(),
        binary(&enveloped),
        unenclosed.clone(),
        binary(&unenclosed),
    ];
    for attachments in cases {
        let stream = concat(&[&body("icp"), &attachments]);
        let size = u32::try_from(attachments.len()).unwrap();
        let exact = FrameWorkLimits {
            max_attachment_bytes: size,
            ..LIMITS
        };
        assert_eq!(scan_whole(&stream, exact).unwrap().len(), 1);
        let under = FrameWorkLimits {
            max_attachment_bytes: size - 1,
            ..LIMITS
        };
        assert_eq!(
            reject(&stream, under),
            exceeded(
                LimitKind::AttachmentBytes,
                attachments.len() - 1,
                attachments.len()
            ),
            "attachments of {} bytes",
            attachments.len()
        );
    }
}

#[test]
fn attachment_group_limit_accepts_exact_count_and_rejects_one_over() {
    for domain in [FrameDomain::Text, FrameDomain::Binary] {
        let (_, stream) = frame(
            Spec {
                shape: Shape::Unenclosed(3),
                domain,
                signatures: 1,
            },
            0,
        );
        let exact = FrameWorkLimits {
            max_attachment_groups: 3,
            ..LIMITS
        };
        assert_eq!(scan_whole(&stream, exact).unwrap().len(), 1);
        let under = FrameWorkLimits {
            max_attachment_groups: 2,
            ..LIMITS
        };
        assert_eq!(
            reject(&stream, under),
            exceeded(LimitKind::AttachmentGroups, 2, 3)
        );
    }
    let none = FrameWorkLimits {
        max_attachment_groups: 0,
        ..LIMITS
    };
    assert_eq!(
        reject(&signatures(1), none),
        exceeded(LimitKind::AttachmentGroups, 0, 1)
    );
}

#[test]
fn signature_limit_counts_across_groups_and_envelopes() {
    let enveloped = concat(&[&body("icp"), &envelope(&signatures(3))]);
    let unenclosed = concat(&[&body("icp"), &signatures(2), &signatures(2)]);
    let cases = [
        (enveloped, 3),
        (
            concat(&[&body("icp"), &binary(&envelope(&signatures(3)))]),
            3,
        ),
        (unenclosed, 4),
        (
            concat(&[
                &body("icp"),
                &binary(&concat(&[&signatures(2), &signatures(2)])),
            ]),
            4,
        ),
    ];
    for (stream, total) in cases {
        let exact = FrameWorkLimits {
            max_signatures: u16::try_from(total).unwrap(),
            ..LIMITS
        };
        assert_eq!(scan_whole(&stream, exact).unwrap().len(), 1);
        let under = FrameWorkLimits {
            max_signatures: u16::try_from(total - 1).unwrap(),
            ..LIMITS
        };
        assert_eq!(
            reject(&stream, under),
            exceeded(LimitKind::Signatures, total - 1, total)
        );
    }
}

#[test]
fn nesting_depth_accepts_exact_depth_and_rejects_one_over() {
    let nested = envelope(&envelope(&signatures(1)));
    for attachments in [nested.clone(), binary(&nested)] {
        let stream = concat(&[&body("icp"), &attachments]);
        let exact = FrameWorkLimits {
            max_nesting_depth: 2,
            ..LIMITS
        };
        assert_eq!(scan_whole(&stream, exact).unwrap().len(), 1);
        let under = FrameWorkLimits {
            max_nesting_depth: 1,
            ..LIMITS
        };
        assert_eq!(
            reject(&stream, under),
            exceeded(LimitKind::NestingDepth, 1, 2)
        );
    }
    let flat = FrameWorkLimits {
        max_nesting_depth: 0,
        ..LIMITS
    };
    assert_eq!(
        reject(&concat(&[&body("icp"), &envelope(&signatures(1))]), flat),
        exceeded(LimitKind::NestingDepth, 0, 1)
    );
}

#[test]
fn truncation_at_end_of_input_reports_missing_bytes() {
    let head = body("icp");
    let enveloped = envelope(&signatures(1));
    let cases = [
        (head[..head.len() - 5].to_vec(), 5),
        (concat(&[&head, &enveloped[..enveloped.len() - 10]]), 10),
        (concat(&[&head, &binary(&enveloped)[..72 - 9]]), 9),
        (signatures(1)[..91].to_vec(), 1),
        (binary(&signatures(1))[..68].to_vec(), 1),
    ];
    for (stream, missing) in cases {
        assert_eq!(reject(&stream, LIMITS), truncated(missing));
    }
}

#[test]
fn invalid_cold_start_is_rejected_at_frame_start_and_after_a_body() {
    assert_eq!(
        reject(b"#AAA", LIMITS),
        FrameRejectReason::InvalidColdStart { byte: b'#' }
    );
    assert_eq!(
        reject(&concat(&[&body("icp"), b"\0"]), LIMITS),
        FrameRejectReason::InvalidColdStart { byte: 0 }
    );
}

#[test]
fn corrupted_envelope_count_is_malformed() {
    let payload = signatures(1);
    let mut short = counter(CounterCodeV1::AttachmentGroup, payload.len() / 4 - 1);
    short.extend_from_slice(&payload);
    let stream = concat(&[&body("icp"), &short]);
    assert_eq!(
        reject(&stream, LIMITS),
        FrameRejectReason::Malformed(ParseError::Truncated { missing: 4 })
    );
}

#[test]
fn corrupted_signature_count_runs_into_the_next_body() {
    let mut overcounted = counter(CounterCodeV1::ControllerIdxSigs, 2);
    overcounted.extend_from_slice(&signatures(1)[4..]);
    let stream = concat(&[&body("icp"), &overcounted, &body("rot")]);
    assert_eq!(
        reject(&stream, LIMITS),
        FrameRejectReason::Malformed(ParseError::Indexer(IndexerParseError::UnknownCode(
            "{".to_owned()
        )))
    );
}

#[test]
fn one_frame_cannot_mix_attachment_domains() {
    let stream = concat(&[&body("icp"), &signatures(1), &binary(&signatures(1))]);
    assert_eq!(
        reject(&stream, LIMITS),
        FrameRejectReason::MixedAttachmentDomains {
            expected: FrameDomain::Text,
            found: FrameDomain::Binary,
        }
    );
}

#[test]
fn unenclosed_frame_waits_for_the_next_cold_start_on_an_open_stream() {
    let first = concat(&[&body("icp"), &signatures(1)]);
    let mut scanner = CesrStreamScanner::new(LIMITS);
    assert_eq!(
        scanner.scan(&first),
        StreamStep::Incomplete {
            min_additional_bytes: NonZeroUsize::MIN
        }
    );
    let stream = concat(&[&first, &body("rot")]);
    let StreamStep::Complete { frame, consumed } = scanner.scan(&stream) else {
        panic!("frame did not complete at the next body");
    };
    assert_eq!(consumed.get(), first.len());
    assert_eq!(
        layout(&frame),
        (
            Some(0..first.len() - 92),
            first.len() - 92..first.len(),
            Some(FrameDomain::Text)
        )
    );
    assert_eq!(scanner.position(), u64::try_from(first.len()).unwrap());
}

#[test]
fn shrinking_the_buffer_is_rejected_and_rejection_is_sticky() {
    let stream = concat(&[&body("icp"), &envelope(&signatures(1))]);
    let mut scanner = CesrStreamScanner::new(LIMITS);
    assert!(matches!(
        scanner.scan(&stream[..60]),
        StreamStep::Incomplete { .. }
    ));
    assert_eq!(
        scanner.scan(&stream[..59]),
        StreamStep::Malformed(FrameRejectReason::InputRewound { seen: 60, now: 59 })
    );
    assert_eq!(
        scanner.scan(&stream),
        StreamStep::Malformed(FrameRejectReason::StreamRejected { position: 0 })
    );
}

#[test]
fn transcode_rejects_bytes_of_another_length() {
    let stream = concat(&[&body("icp"), &envelope(&signatures(1))]);
    let offsets = rebuild(&stream);
    let mut out = vec![7];
    assert_eq!(
        offsets.transcode_into(&stream[1..], FrameDomain::Binary, &mut out),
        Err(TranscodeError::FrameLength {
            expected: stream.len(),
            actual: stream.len() - 1,
        })
    );
    assert_eq!(out, vec![7]);
}

#[test]
fn empty_input_is_exhausted_at_end_of_input() {
    let mut scanner = CesrStreamScanner::new(LIMITS);
    assert_eq!(
        scanner.scan(&[]),
        StreamStep::Incomplete {
            min_additional_bytes: NonZeroUsize::MIN
        }
    );
    assert_eq!(scanner.into_eof().scan(&[]), FinalStep::Exhausted);
}

#[test]
fn every_two_chunk_split_matches_construction() {
    let (stream, expected) = compose(&every_shape());
    for split in 1..stream.len() {
        let chunked = scan_chunked(&stream, [split], LIMITS);
        assert_eq!(chunked.unwrap(), expected, "split at {split}");
    }
}

/// A lone first byte: a counter's first sextet waits for the rest of the
/// counter, a body's cold start is judged by the body grammar, and every
/// other byte is rejected as a cold start.
fn assert_cold_start(byte: u8, step: &StreamStep<RawFrameOffsets>) {
    let body_start = matches!(
        ColdCode::detect(byte),
        Ok(ColdCode::Json | ColdCode::Cbor | ColdCode::MessagePack)
    );
    if byte == b'-' || (0xf8..=0xfb).contains(&byte) {
        assert!(
            matches!(step, StreamStep::Incomplete { .. }),
            "{byte:#04x}: {step:?}"
        );
    } else if body_start {
        assert!(
            !matches!(
                step,
                StreamStep::Complete { .. }
                    | StreamStep::Malformed(FrameRejectReason::InvalidColdStart { .. })
            ),
            "{byte:#04x}: {step:?}"
        );
    } else {
        assert_eq!(
            step,
            &StreamStep::Malformed(FrameRejectReason::InvalidColdStart { byte }),
            "{byte:#04x}"
        );
    }
}

/// Exhaustive over every byte, at a frame start and after each frame shape
/// whose end depends on the next byte: a counter of the frame's domain
/// extends it, a counter of the other domain is a mixed frame, and any other
/// byte ends the frame intact and is judged as the next cold start.
#[test]
fn every_byte_at_a_frame_start_and_after_an_open_frame() {
    let body_only = body("icp");
    let with_text = concat(&[&body_only, &signatures(1)]);
    let with_binary = concat(&[&body_only, &binary(&signatures(1))]);
    let contexts = [
        (&body_only, None),
        (&with_text, Some(FrameDomain::Text)),
        (&with_binary, Some(FrameDomain::Binary)),
    ];
    for byte in 0u8..=255 {
        assert_cold_start(byte, &CesrStreamScanner::new(LIMITS).scan(&[byte]));
        let lead = match byte {
            b'-' => Some(FrameDomain::Text),
            0xf8..=0xfb => Some(FrameDomain::Binary),
            _ => None,
        };
        for (context, domain) in contexts {
            let stream = concat(&[context, &[byte]]);
            let mut scanner = CesrStreamScanner::new(LIMITS);
            let step = scanner.scan(&stream);
            match (domain, lead) {
                (_, None) => {
                    let StreamStep::Complete { frame, consumed } = step else {
                        panic!("{byte:#04x} after {domain:?}: {step:?}");
                    };
                    assert_eq!(consumed.get(), context.len());
                    assert_eq!(frame.body(), Some(0..body_only.len()));
                    assert_eq!(frame.attachment_domain(), domain);
                    assert_cold_start(byte, &scanner.scan(&[byte]));
                }
                (Some(expected), Some(found)) if expected != found => assert_eq!(
                    step,
                    StreamStep::Malformed(FrameRejectReason::MixedAttachmentDomains {
                        expected,
                        found
                    }),
                    "{byte:#04x}"
                ),
                (_, Some(_)) => assert!(
                    matches!(step, StreamStep::Incomplete { .. }),
                    "{byte:#04x} after {domain:?}: {step:?}"
                ),
            }
        }
    }
}

/// A non-map `MessagePack` head after a complete body is not an attachment:
/// the body frame is returned, then the byte is rejected as a cold start.
#[test]
fn non_frame_byte_after_a_body_returns_the_body_then_rejects() {
    for byte in [0x90, 0xc0, 0xe0, 0xfc, b'A'] {
        let head = body("icp");
        let stream = concat(&[&head, &[byte, 0, 0]]);
        let mut scanner = CesrStreamScanner::new(LIMITS);
        let StreamStep::Complete { frame, consumed } = scanner.scan(&stream) else {
            panic!("{byte:#04x}: body frame was not returned");
        };
        assert_eq!(consumed.get(), head.len());
        assert_eq!(
            layout(&frame),
            (Some(0..head.len()), head.len()..head.len(), None)
        );
        assert_eq!(
            scanner.scan(&stream[head.len()..]),
            StreamStep::Malformed(FrameRejectReason::InvalidColdStart { byte })
        );
    }
}

fn pathed(signature_count: usize) -> Vec<u8> {
    let material = concat(&[b"4AACA-e-acdc", &signatures(signature_count)]);
    concat(&[
        &counter(CounterCodeV1::PathedMaterialCouples, material.len() / 4),
        &material,
    ])
}

/// Signatures inside a pathed-material (`-L`) payload count against the
/// frame's signature budget, and the payload counts as one nesting level.
#[test]
fn pathed_material_counts_signatures_and_depth() {
    let unenclosed = concat(&[&signatures(1), &pathed(3)]);
    let enveloped = envelope(&pathed(3));
    for (attachments, total, depth) in [
        (unenclosed.clone(), 4, 1),
        (binary(&unenclosed), 4, 1),
        (enveloped.clone(), 3, 2),
        (binary(&enveloped), 3, 2),
    ] {
        let stream = concat(&[&body("exn"), &attachments]);
        let exact = FrameWorkLimits {
            max_signatures: u16::try_from(total).unwrap(),
            max_nesting_depth: depth,
            ..LIMITS
        };
        assert_eq!(scan_whole(&stream, exact).unwrap().len(), 1);
        let fewer_signatures = FrameWorkLimits {
            max_signatures: u16::try_from(total - 1).unwrap(),
            ..exact
        };
        assert_eq!(
            reject(&stream, fewer_signatures),
            exceeded(LimitKind::Signatures, total - 1, total)
        );
        let shallower = FrameWorkLimits {
            max_nesting_depth: depth - 1,
            ..exact
        };
        assert_eq!(
            reject(&stream, shallower),
            exceeded(
                LimitKind::NestingDepth,
                usize::from(depth - 1),
                usize::from(depth)
            )
        );
    }
}

fn body_with_attachments() -> Vec<u8> {
    let embedded = concat(&[&body("icpx"), &counter(CounterCodeV1::ControllerIdxSigs, 0)]);
    assert_eq!(embedded.len() % 4, 0);
    concat(&[
        &counter(CounterCodeV1::BodyWithAttachmentGroup, embedded.len() / 4),
        &embedded,
    ])
}

fn generic_primitive() -> Vec<u8> {
    let primitive = concat(&[b"D", &[b'A'; 43]]);
    concat(&[&counter(CounterCodeV1::GenericGroup, 11), &primitive])
}

/// A body enclosure frames in the text domain, copies unchanged into it, and
/// refuses re-encoding into binary with `out` untouched.
#[test]
fn text_body_enclosures_frame_but_never_transcode_to_binary() {
    for group in [body_with_attachments(), generic_primitive()] {
        let frames = scan_whole(&group, LIMITS).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, (None, 0..group.len(), Some(FrameDomain::Text)));
        let offsets = rebuild(&group);
        assert_eq!(
            offsets.attachment_content(),
            AttachmentContent::BodyEnclosures
        );
        let mut out = vec![1, 2];
        assert_eq!(
            offsets.transcode_into(&group, FrameDomain::Binary, &mut out),
            Err(TranscodeError::BodyEnclosure)
        );
        assert_eq!(out, vec![1, 2]);
        offsets
            .transcode_into(&group, FrameDomain::Text, &mut out)
            .unwrap();
        assert_eq!(out, concat(&[&[1, 2], &group]));
    }
    let plain = rebuild(&signatures(1));
    assert_eq!(plain.attachment_content(), AttachmentContent::Primitives);
}

/// Body-enclosing groups, top-level or nested, are rejected in binary.
#[test]
fn binary_body_enclosures_are_rejected() {
    let native_body = body("icpx");
    assert_eq!(native_body.len() % 3, 0);
    let binary_message = concat(&[
        &binary(&counter(
            CounterCodeV1::BodyWithAttachmentGroup,
            native_body.len() / 3,
        )),
        &native_body,
    ]);
    for group in [
        binary_message,
        binary(&generic_primitive()),
        binary(&envelope(&generic_primitive())),
    ] {
        assert_eq!(
            reject(&group, LIMITS),
            FrameRejectReason::Malformed(ParseError::BinaryBodyEnclosure)
        );
        let after_body = concat(&[&body("icp"), &group]);
        assert_eq!(
            reject(&after_body, LIMITS),
            FrameRejectReason::Malformed(ParseError::BinaryBodyEnclosure)
        );
    }
}

/// A corrupt attachment character fails the transcode with the Base64
/// error and rolls `out` back to its prior contents.
#[test]
fn transcode_base64_failure_rolls_back_out() {
    let stream = concat(&[&body("icp"), &envelope(&signatures(1))]);
    let offsets = rebuild(&stream);
    let mut corrupt = stream;
    *corrupt.last_mut().unwrap() = b'*';
    let mut out = vec![7, 8];
    assert_eq!(
        offsets.transcode_into(&corrupt, FrameDomain::Binary, &mut out),
        Err(TranscodeError::Base64(Base64Error::InvalidBase64Char('*')))
    );
    assert_eq!(out, vec![7, 8]);
}

/// A hostile declaration is rejected from its header alone: the scanner
/// never waits for the declared payload before applying its limits.
#[test]
fn header_only_declarations_are_rejected_immediately() {
    let huge_envelope = b"--V_____".to_vec();
    let huge_signatures = b"-A__".to_vec();
    let cases = [
        (
            b"{\"v\":\"KERI10JSONffffff_\"".to_vec(),
            exceeded(LimitKind::BodyBytes, 4096, 0xff_ffff),
        ),
        (
            huge_envelope.clone(),
            exceeded(LimitKind::AttachmentBytes, 4096, 8 + 4 * 1_073_741_823),
        ),
        (
            binary(&huge_envelope),
            exceeded(LimitKind::AttachmentBytes, 4096, 6 + 3 * 1_073_741_823),
        ),
        (
            huge_signatures.clone(),
            exceeded(LimitKind::GroupElements, 1365, 4095),
        ),
        (
            binary(&huge_signatures),
            exceeded(LimitKind::GroupElements, 1365, 4095),
        ),
        (
            concat(&[&body("icp"), &huge_envelope]),
            exceeded(LimitKind::AttachmentBytes, 4096, 8 + 4 * 1_073_741_823),
        ),
        (
            concat(&[&body("icp"), &binary(&huge_envelope)]),
            exceeded(LimitKind::AttachmentBytes, 4096, 6 + 3 * 1_073_741_823),
        ),
    ];
    for (header, expected) in cases {
        let mut scanner = CesrStreamScanner::new(LIMITS);
        assert_eq!(
            scanner.scan(&header),
            StreamStep::Malformed(expected),
            "{:?}",
            String::from_utf8_lossy(&header)
        );
    }
}

fn enclose(code: CounterCodeV1, payload: &[u8]) -> Vec<u8> {
    assert_eq!(payload.len() % 4, 0);
    concat(&[&counter(code, payload.len() / 4), payload])
}

/// Asserts the first open-stream scan of `stream` rejects with `expected`,
/// and that the rejection does not depend on chunking.
fn assert_rejected_at_once(stream: &[u8], expected: impl Fn() -> FrameRejectReason) {
    let mut scanner = CesrStreamScanner::new(LIMITS);
    assert_eq!(
        scanner.scan(stream),
        StreamStep::Malformed(expected()),
        "{:?}",
        String::from_utf8_lossy(stream)
    );
    assert_eq!(reject(stream, LIMITS), expected());
}

/// An enclosure's payload length is fixed by its outer counter, so a
/// truncated primitive or version head inside it is malformed at once, even
/// with later frames already buffered: the scanner never waits for bytes the
/// enclosure cannot hold, so the attachment budget cannot be bypassed.
#[test]
fn truncated_atom_inside_a_complete_enclosure_is_malformed_immediately() {
    let partial_primitive = b"DAAA";
    let partial_head = b"{\"v\"";
    let pathed = enclose(CounterCodeV1::PathedMaterialCouples, partial_primitive);
    assert_eq!(pathed, b"-LABDAAA");
    let trailing = concat(&[&body("icp"), &envelope(&signatures(1))]);
    let truncated_inside =
        |missing| FrameRejectReason::Malformed(ParseError::Truncated { missing });
    let text_cases = [
        (pathed.clone(), 40),
        (enclose(CounterCodeV1::AttachmentGroup, &pathed), 40),
        (enclose(CounterCodeV1::GenericGroup, partial_primitive), 40),
        (enclose(CounterCodeV1::GenericGroup, partial_head), 1),
        (
            enclose(CounterCodeV1::BodyWithAttachmentGroup, partial_head),
            1,
        ),
        (enclose(CounterCodeV1::GenericGroup, b"-_AA"), 4),
    ];
    for (group, missing) in text_cases {
        let expected = || truncated_inside(missing);
        assert_rejected_at_once(&concat(&[&group, &trailing]), expected);
        assert_rejected_at_once(&concat(&[&body("ixn"), &group, &trailing]), expected);
    }
    let binary_trailing = binary(&envelope(&signatures(1)));
    for group in [
        binary(&pathed),
        binary(&enclose(CounterCodeV1::AttachmentGroup, &pathed)),
    ] {
        let expected = || truncated_inside(30);
        assert_rejected_at_once(&concat(&[&group, &binary_trailing]), expected);
        assert_rejected_at_once(&concat(&[&body("ixn"), &group]), expected);
    }
}

/// Serialized bodies are admitted only inside body enclosures (`-T`, `-U`);
/// pathed material (`-L`) admits primitives and groups, and an attachment
/// envelope (`-V`) admits nested groups only.
#[test]
fn enclosures_admit_only_their_grammar() {
    let json = body("icpx");
    let cbor = [0xa1, b'a', b'b', b'c'];
    let msgpack = [0x81, b'a', b'b', b'c'];
    let primitive = concat(&[b"D", &[b'A'; 43]]);
    let rejected = |enclosure, found| {
        FrameRejectReason::Malformed(ParseError::EnclosedContent { enclosure, found })
    };
    let cases = [
        (
            CounterCodeV1::AttachmentGroup,
            &json[..],
            EnclosureKind::AttachmentEnvelope,
            ColdCode::Json,
        ),
        (
            CounterCodeV1::AttachmentGroup,
            &cbor[..],
            EnclosureKind::AttachmentEnvelope,
            ColdCode::Cbor,
        ),
        (
            CounterCodeV1::AttachmentGroup,
            &msgpack[..],
            EnclosureKind::AttachmentEnvelope,
            ColdCode::MessagePack,
        ),
        (
            CounterCodeV1::AttachmentGroup,
            &primitive[..],
            EnclosureKind::AttachmentEnvelope,
            ColdCode::CesrBase64,
        ),
        (
            CounterCodeV1::PathedMaterialCouples,
            &json[..],
            EnclosureKind::PathedMaterial,
            ColdCode::Json,
        ),
        (
            CounterCodeV1::PathedMaterialCouples,
            &cbor[..],
            EnclosureKind::PathedMaterial,
            ColdCode::Cbor,
        ),
        (
            CounterCodeV1::PathedMaterialCouples,
            &msgpack[..],
            EnclosureKind::PathedMaterial,
            ColdCode::MessagePack,
        ),
    ];
    for (code, payload, enclosure, found) in cases {
        let group = enclose(code, payload);
        let expected = || rejected(enclosure, found);
        assert_rejected_at_once(&group, expected);
        assert_rejected_at_once(&concat(&[&body("exn"), &group]), expected);
    }
    let binary_envelope = binary(&enclose(CounterCodeV1::AttachmentGroup, &primitive));
    assert_rejected_at_once(&binary_envelope, || {
        rejected(EnclosureKind::AttachmentEnvelope, ColdCode::CesrBase64)
    });
    for admitted in [
        enclose(CounterCodeV1::PathedMaterialCouples, &primitive),
        enclose(CounterCodeV1::GenericGroup, &json),
        enclose(CounterCodeV1::BodyWithAttachmentGroup, &json),
        enclose(CounterCodeV1::AttachmentGroup, &signatures(1)),
    ] {
        assert_eq!(scan_whole(&admitted, LIMITS).unwrap().len(), 1);
    }
}
