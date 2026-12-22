//! Shared fuzz-target bodies for the `cesr` parse surface.
//!
//! Each `pub fn` takes raw bytes and drives one CESR decoder/parser. A panic is
//! a finding (a parser must never panic on untrusted input). These functions are
//! the single source of truth for both engines: the bolero crate (`fuzz/`) calls
//! them from `check!().for_each(...)`, and the afl.rs crate (`fuzz-afl/`) calls
//! them from `afl::fuzz!(...)`.

use cesr::core::indexer::IndexerBuilder;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::DigestCode;
use cesr::core::version::{VersionString, VersionStringV2};
use cesr_stream::qb2::{Qb2, Qb64};
use cesr_stream::scanner::{
    AttachmentContent, CesrStreamScanner, FinalStep, FrameDomain, FrameWorkLimits,
    RawFrameOffsets, StreamStep, TranscodeError,
};
use cesr_stream::{CesrGroup, FrameLimits, Groups, MessageFramer, V1, V2};
use keri_codec::{Deserialize, Exn, ExnMessage, JsonLimits, MessageLimits, SadCodes, Serialize};
use keri_events::KeriEvent;

const JSON_LIMITS: JsonLimits = JsonLimits::new(4096, 64);

/// A parsed Matter re-encodes to exactly the qb64 it consumed, and that
/// qb64 transcodes to qb2 that parses back to the same primitive.
pub fn matter_from_qb64(data: &[u8]) {
    let Ok(matter) = MatterBuilder::new().from_qualified_base64(data) else {
        return;
    };
    let qb64 = matter.to_qb64b();
    assert!(data.starts_with(&qb64), "a parsed Matter must re-encode to its input");
    let Ok(qb2) = Qb64(&qb64).decode() else {
        panic!("a parsed Matter's qb64 must transcode to qb2");
    };
    let Ok(binary) = MatterBuilder::new().from_qualified_base2(&qb2) else {
        panic!("a parsed Matter's qb2 must parse");
    };
    assert_eq!(binary.code(), matter.code());
    assert_eq!(binary.raw(), matter.raw());
    assert_eq!(binary.to_qb64b(), qb64);
}

/// A Matter parsed from qb2 re-encodes to qb64 that transcodes back to the
/// qb2 it consumed.
pub fn matter_from_qb2(data: &[u8]) {
    let Ok(matter) = MatterBuilder::new().from_qualified_base2(data) else {
        return;
    };
    let qb64 = matter.to_qb64b();
    let Ok(qb2) = Qb64(&qb64).decode() else {
        panic!("a parsed Matter's qb64 must transcode to qb2");
    };
    assert!(data.starts_with(&qb2), "a parsed Matter must re-encode to its input");
}

/// A parsed indexed signature re-encodes to exactly the qb64 it consumed,
/// and its qb2 parses back to the same signature.
pub fn indexer_from_qb64(data: &[u8]) {
    let Ok((indexer, used)) = IndexerBuilder::new().from_qb64(data) else {
        return;
    };
    assert_eq!(Some(indexer.to_qb64().as_bytes()), data.get(..used));
    let qb2 = indexer.to_qb2();
    let Ok((binary, binary_used)) = IndexerBuilder::new().from_qb2(&qb2) else {
        panic!("a parsed indexed signature's qb2 must parse");
    };
    assert_eq!(binary_used, qb2.len());
    assert_eq!(binary, indexer);
}

/// An indexed signature parsed from qb2 re-encodes to exactly the qb2 it
/// consumed.
pub fn indexer_from_qb2(data: &[u8]) {
    let Ok((indexer, used)) = IndexerBuilder::new().from_qb2(data) else {
        return;
    };
    assert_eq!(Some(indexer.to_qb2().as_slice()), data.get(..used));
}

const SCAN_LIMITS: FrameWorkLimits = FrameWorkLimits {
    max_body_bytes: 1 << 20,
    max_attachment_bytes: 1 << 20,
    max_attachment_groups: 64,
    max_signatures: 4096,
    max_nesting_depth: 8,
};

/// Drives the typestate scanner over the buffer as an open stream, then at
/// end of input. A panic is a finding; every frame it returns must cover
/// exactly the bytes it consumed and, when its attachments transcode to the
/// other domain, must rescan there as one frame and transcode back to the
/// original bytes.
pub fn stream_scan(data: &[u8]) {
    let mut scanner = CesrStreamScanner::new(SCAN_LIMITS);
    let mut rest = data;
    while let StreamStep::Complete { frame, consumed } = scanner.scan(rest) {
        let (bytes, tail) = rest.split_at(consumed.get());
        check_frame(&frame, bytes);
        rest = tail;
    }
    let mut scanner = scanner.into_eof();
    while let FinalStep::Complete { frame, consumed } = scanner.scan(rest) {
        let (bytes, tail) = rest.split_at(consumed.get());
        check_frame(&frame, bytes);
        rest = tail;
    }
}

fn check_frame(frame: &RawFrameOffsets, bytes: &[u8]) {
    assert_eq!(frame.len(), bytes.len(), "a frame covers its consumed bytes");
    let Some(domain) = frame.attachment_domain() else {
        return;
    };
    let other = match domain {
        FrameDomain::Text => FrameDomain::Binary,
        FrameDomain::Binary => FrameDomain::Text,
    };
    let mut there = Vec::new();
    match frame.transcode_into(bytes, other, &mut there) {
        Ok(()) => {}
        Err(TranscodeError::BodyEnclosure) => {
            assert_eq!(frame.attachment_content(), AttachmentContent::BodyEnclosures);
            return;
        }
        Err(_) => {
            assert!(there.is_empty(), "a failed transcode leaves out unchanged");
            return;
        }
    }
    let rescan_limits = FrameWorkLimits {
        max_attachment_bytes: u32::MAX,
        ..SCAN_LIMITS
    };
    let FinalStep::Complete { frame: rescanned, consumed } =
        CesrStreamScanner::with_genus(rescan_limits, frame.genus()).into_eof().scan(&there)
    else {
        panic!("a transcoded frame must rescan in its new domain");
    };
    assert_eq!(consumed.get(), there.len(), "a transcoded frame rescans whole");
    assert_eq!(
        (rescanned.kind(), rescanned.genus()),
        (frame.kind(), frame.genus()),
        "a transcoded frame keeps its kind and counter table"
    );
    let mut back = Vec::new();
    let Ok(()) = rescanned.transcode_into(&there, domain, &mut back) else {
        panic!("a rescanned frame must transcode back");
    };
    assert_eq!(back, bytes, "T->B->T and B->T->B are identities");
}

pub fn stream_parse_group(data: &[u8]) {
    let _ = CesrGroup::parse(data);
}

pub fn stream_parse_group_v2(data: &[u8]) {
    let _ = CesrGroup::parse_v2(data);
}

pub fn stream_groups(data: &[u8]) {
    for item in Groups::<V1>::over(data) {
        let _ = item;
    }
}

pub fn stream_groups_v2(data: &[u8]) {
    for item in Groups::<V2>::over(data) {
        let _ = item;
    }
}

pub fn stream_parse_message(data: &[u8]) {
    let limits = FrameLimits {
        max_body_bytes: 1024 * 1024,
        max_attachment_bytes: 1024 * 1024,
        max_attachment_groups: 4096,
        max_group_elements: 4096,
        max_signatures: 4096,
        max_nested_groups: 4096,
        max_nesting_depth: 64,
    };
    let _ = MessageFramer::new(limits).advance(data, true);
}

pub fn stream_parse_version_string(data: &[u8]) {
    let _ = VersionString::parse(data);
}

pub fn stream_parse_version_string_v2(data: &[u8]) {
    let _ = VersionStringV2::parse(data);
}

/// Idempotence oracle for the strict canonical KERI event deserializer: if
/// `data` parses, its re-serialization must also parse.
///
/// Deliberately does NOT assert byte-identity between `data` and the
/// re-serialized bytes. keripy-native integers (e.g. `"bt":0`) legally
/// re-render as hex strings (`"bt":"0"`) on serialize, per keripy's
/// intive/hex number rendering — so accepted-input bytes and re-serialized
/// bytes may differ even though both are valid encodings of the same event.
/// The invariant that must hold is parse -> serialize -> parse succeeding,
/// not byte-for-byte stability.
pub fn serder_deserialize_event(data: &[u8]) {
    if let Ok(event) = KeriEvent::deserialize(data, JSON_LIMITS) {
        let Ok(reser) = event.serialize() else {
            panic!("a strictly-parsed event must re-serialize");
        };
        if KeriEvent::deserialize(reser.as_bytes(), JSON_LIMITS).is_err() {
            panic!("a re-serialized event must re-parse");
        }
    }
}

/// Fuzz body for the public generic SAD SAID path (`SadCodes`,
/// `SadCodes::saidify`, `SadCodes::verify`). A panic is a finding: the generic paths
/// must never panic on untrusted bytes, a saidified document must verify
/// under the same configuration, and saidify must be idempotent.
pub fn sad_saidify_verify(data: &[u8]) {
    let Ok(codes) = SadCodes::from_pairs(&[("d", DigestCode::Blake3_256)]) else {
        return; // unreachable: a one-entry configuration is always valid
    };
    let mut saidified = data.to_vec();
    let Ok(parsed) = codes.saidify(&mut saidified) else {
        return; // non-canonical or missing-label input is lawfully rejected
    };
    if codes.verify(parsed.as_bytes()).is_err() {
        panic!("a saidified SAD must verify under the same configuration");
    }
    // Idempotence: saidifying dummies the slot before digesting, so a second
    // pass over already-saidified bytes is a fixed point.
    let mut again = parsed.as_bytes().to_vec();
    let Ok(reparsed) = codes.saidify(&mut again) else {
        panic!("saidify of a saidified SAD must succeed");
    };
    if reparsed.as_bytes() != parsed.as_bytes() {
        panic!("saidify must be idempotent");
    }
}

/// Fuzz body for the public TEL event path (`TelEvent::deserialize` over the
/// six registry ilks). A panic is a finding: a strictly-parsed TEL event must
/// re-serialize and the re-serialization must re-parse to the same bytes —
/// canonical output is a fixed point of the read path.
pub fn tel_deserialize_event(data: &[u8]) {
    if let Ok(event) = keri_events::TelEvent::deserialize(data, JSON_LIMITS) {
        let Ok(reser) = event.serialize() else {
            panic!("a strictly-parsed TEL event must re-serialize");
        };
        let Ok(reparsed) = keri_events::TelEvent::deserialize(reser.as_bytes(), JSON_LIMITS) else {
            panic!("a re-serialized TEL event must re-parse");
        };
        let Ok(reser_again) = reparsed.serialize() else {
            panic!("a re-parsed TEL event must re-serialize");
        };
        if reser_again.as_bytes() != reser.as_bytes() {
            panic!("re-serialized TEL event must be a serialization fixed point");
        }
    }
}

/// Fuzz body for the public ACDC read path ([`keri_events::Acdc::deserialize`]
/// over the compact and expanded credential forms). A panic is a finding: a
/// strictly-parsed credential must re-serialize and the re-serialization must
/// re-parse — canonical output is a fixed point of the read path (the same law
/// the TEL and KEL event fuzz bodies enforce).
pub fn acdc_deserialize_event(data: &[u8]) {
    if let Ok(acdc) = keri_events::Acdc::deserialize(data, JSON_LIMITS) {
        let Ok(reser) = acdc.serialize() else {
            panic!("a strictly-parsed ACDC must re-serialize");
        };
        let Ok(reparsed) = keri_events::Acdc::deserialize(reser.as_bytes(), JSON_LIMITS) else {
            panic!("a re-serialized ACDC must re-parse");
        };
        let Ok(reser_again) = reparsed.serialize() else {
            panic!("a re-parsed ACDC must re-serialize");
        };
        if reser_again.as_bytes() != reser.as_bytes() {
            panic!("re-serialized ACDC must be a serialization fixed point");
        }
    }
}

/// Fuzz body for the public exn read path ([`keri_codec::Exn::deserialize`] —
/// the six IPEX routes' envelope grammar). A panic is a finding: SAID
/// verification is part of the read contract, so accepted input has verified
/// outer and embeds SAIDs, and the re-serialization must re-parse to a
/// serialization fixed point.
pub fn exn_deserialize_event(data: &[u8]) {
    if let Ok(exn) = Exn::deserialize(data, JSON_LIMITS) {
        let Ok(reser) = exn.serialize() else {
            panic!("a strictly-parsed exn must re-serialize");
        };
        let Ok(reparsed) = Exn::deserialize(reser.as_bytes(), JSON_LIMITS) else {
            panic!("a re-serialized exn must re-parse");
        };
        let Ok(reser_again) = reparsed.serialize() else {
            panic!("a re-parsed exn must re-serialize");
        };
        if reser_again.as_bytes() != reser.as_bytes() {
            panic!("re-serialized exn must be a serialization fixed point");
        }
    }
}

/// Drives the selected IPEX envelope and pathed-attachment parser under tight
/// byte, group, element and total-signature budgets. A panic is a finding;
/// malformed and over-budget inputs may return typed errors.
pub fn exn_parse_message(data: &[u8]) {
    let frame = FrameLimits {
        max_body_bytes: 4096,
        max_attachment_bytes: 4096,
        max_attachment_groups: 64,
        max_group_elements: 64,
        max_signatures: 2,
        max_nested_groups: 32,
        max_nesting_depth: 8,
    };
    let _ = ExnMessage::parse(data, MessageLimits::new(frame, JSON_LIMITS));
}

pub fn qb64_qb2_roundtrip(data: &[u8]) {
    let Ok(qb2) = Qb64(data).decode() else {
        return;
    };
    let Ok(qb64) = Qb2(&qb2).encode() else {
        panic!("qb2 from a valid qb64 must convert back to qb64");
    };
    let Ok(qb2_again) = Qb64(&qb64).decode() else {
        panic!("re-encoded qb64 must convert back to qb2");
    };
    assert_eq!(qb2, qb2_again, "qb2->qb64->qb2 must be stable");
}

#[cfg(test)]
mod tests {
    use super::*;

    // Proves every shared body is wired to a real cesr decoder (not a stub) and
    // returns without panic on empty input — the boundary case both engines hit
    // first. Each call would fail the build if the underlying cesr symbol were
    // renamed or removed.
    #[test]
    fn all_targets_accept_empty_without_panic() {
        matter_from_qb64(&[]);
        matter_from_qb2(&[]);
        indexer_from_qb64(&[]);
        indexer_from_qb2(&[]);
        stream_scan(&[]);
        stream_parse_group(&[]);
        stream_parse_group_v2(&[]);
        stream_groups(&[]);
        stream_groups_v2(&[]);
        stream_parse_message(&[]);
        stream_parse_version_string(&[]);
        stream_parse_version_string_v2(&[]);
        qb64_qb2_roundtrip(&[]);
        serder_deserialize_event(&[]);
        tel_deserialize_event(&[]);
        acdc_deserialize_event(&[]);
        exn_deserialize_event(&[]);
        exn_parse_message(&[]);
    }
}
