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
use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::indexer::error::IndexerParseError;
use cesr_stream::scanner::{
    CesrStreamScanner, EndOfInput, FinalStep, FrameDomain, FrameRejectReason, FrameWorkLimits,
    OpenStream, RawFrameOffsets, StreamStep, TranscodeError,
};
use cesr_stream::{LimitKind, ParseError};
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
