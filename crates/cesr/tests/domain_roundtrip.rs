//! Text (qb64) ↔ binary (qb2) ↔ raw agreement for every fixed-size Matter code
//! and every indexed-signature code, through the public parse/encode APIs.
//!
//! Covers classical 1- and 2-char codes, 4-char codes, and the post-quantum
//! codes with 0, 1 and 2 lead bytes, plus keripy-generated ML-DSA vectors and
//! the non-malleability of pad bits and lead bytes in both domains.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test binary — unwrap and panic document the failing invariant"
)]

use cesr::b64::{Qb2, Qb64};
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::indexer::error::IndexerParseError;
use cesr::core::indexer::{Indexer, IndexerBuilder};
use cesr::core::layout::{Layout, PayloadError};
use cesr::core::matter::MatterPart;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::MatterCode;
use cesr::core::matter::error::{MatterBuildError, ParsingError, ValidationError};
use proptest::prelude::*;
use proptest::sample::Index;
use serde::Deserialize;
use strum::VariantArray;

fn fixed_matter_codes() -> Vec<(MatterCode, Layout)> {
    MatterCode::VARIANTS
        .iter()
        .filter_map(|code| {
            let sizage = code.get_sizage();
            let layout = sizage.fixed_layout()?.unwrap();
            (sizage.ss() == 0 && layout.raw_bytes() > 0).then_some((*code, layout))
        })
        .collect()
}

fn raw_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn indexer(code: IndexedSigCode, index: u32, ondex: u32, raw: &[u8]) -> Indexer<'_> {
    let builder = IndexerBuilder::new().with_code(code);
    let built = match (code.max_ondex(), code.get_xizage().os()) {
        (Some(_), 1..) => builder.with_indices(index, ondex),
        _ => builder.with_index(index),
    };
    built.unwrap().with_raw(raw).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(384))]

    #[test]
    fn matter_text_binary_raw_agree(pick in any::<Index>(), seed in any::<u64>()) {
        let codes = fixed_matter_codes();
        let (code, layout) = codes[pick.index(codes.len())];
        let raw = raw_bytes(layout.raw_bytes(), seed);

        let matter = MatterBuilder::new().with_code(code).with_raw(&raw[..]).unwrap().build().unwrap();
        let text = matter.to_qb64b();
        prop_assert_eq!(text.len(), layout.qb64_chars());
        let binary = Qb64(&text).decode().unwrap();
        prop_assert_eq!(binary.len(), layout.qb2_bytes());
        prop_assert_eq!(Qb2(&binary).encode().unwrap(), text.as_slice());

        let from_text = MatterBuilder::new().from_qualified_base64(&text[..]).unwrap();
        prop_assert_eq!(*from_text.code(), code);
        prop_assert_eq!(from_text.raw(), &raw[..]);
        let from_binary = MatterBuilder::new().from_qualified_base2(&binary).unwrap();
        prop_assert_eq!(*from_binary.code(), code);
        prop_assert_eq!(from_binary.raw(), &raw[..]);
        prop_assert_eq!(from_binary.to_qb64b(), text);
    }

    #[test]
    fn indexed_text_binary_raw_agree(
        pick in any::<Index>(),
        seed in any::<u64>(),
        index_pick in any::<Index>(),
        ondex_pick in any::<Index>(),
    ) {
        let code = IndexedSigCode::ALL[pick.index(IndexedSigCode::ALL.len())];
        let layout = code.layout();
        let raw = raw_bytes(layout.raw_bytes(), seed);
        let max = usize::try_from(code.max_index()).unwrap() + 1;
        let index = u32::try_from(index_pick.index(max)).unwrap();
        let ondex = code.max_ondex().map_or(index, |m| {
            u32::try_from(ondex_pick.index(usize::try_from(m).unwrap() + 1)).unwrap()
        });
        let signature = indexer(code, index, ondex, &raw);

        let text = signature.to_qb64().into_bytes();
        prop_assert_eq!(text.len(), layout.qb64_chars());
        let binary = signature.to_qb2();
        prop_assert_eq!(binary.len(), layout.qb2_bytes());
        prop_assert_eq!(Qb64(&text).decode().unwrap(), binary.as_slice());
        prop_assert_eq!(Qb2(&binary).encode().unwrap(), text.as_slice());

        let (from_text, text_used) = IndexerBuilder::new().from_qb64(&text).unwrap();
        prop_assert_eq!(text_used, layout.qb64_chars());
        prop_assert_eq!(&from_text, &signature);
        let (from_binary, binary_used) = IndexerBuilder::new().from_qb2(&binary).unwrap();
        prop_assert_eq!(binary_used, layout.qb2_bytes());
        prop_assert_eq!(&from_binary, &signature);
    }

    /// Each pad bit and each lead byte is load-bearing: setting any one of
    /// them makes the indexed signature unparseable in both domains.
    #[test]
    fn indexed_pad_and_lead_bits_are_not_malleable(
        pick in any::<Index>(),
        seed in any::<u64>(),
        bit in any::<Index>(),
    ) {
        let code = IndexedSigCode::ALL[pick.index(IndexedSigCode::ALL.len())];
        let layout = code.layout();
        let raw = raw_bytes(layout.raw_bytes(), seed);
        let binary = indexer(code, 0, 0, &raw).to_qb2();

        let pad_bits = 2 * layout.pad_size();
        let lead_bits = 8 * layout.lead_bytes();
        prop_assume!(pad_bits + lead_bits > 0);
        let flip = bit.index(pad_bits + lead_bits);
        let (byte, mask, expected) = if flip < pad_bits {
            (layout.code_bytes() - 1, 1u8 << flip, PayloadError::NonZeroPadBits)
        } else {
            let lead_bit = flip - pad_bits;
            (layout.code_bytes() + lead_bit / 8, 1u8 << (lead_bit % 8), PayloadError::NonZeroLeadBytes)
        };
        let mut forged = binary;
        forged[byte] ^= mask;
        prop_assert_eq!(
            IndexerBuilder::new().from_qb2(&forged).unwrap_err(),
            IndexerParseError::Payload(expected)
        );
        let forged_text = Qb2(&forged).encode().unwrap();
        prop_assert_eq!(
            IndexerBuilder::new().from_qb64(&forged_text).unwrap_err(),
            IndexerParseError::Payload(expected)
        );
    }

    /// The same property for the post-quantum Matter codes, whose lead and
    /// pad layouts span every class.
    #[test]
    fn matter_pad_and_lead_bits_are_not_malleable(
        pick in any::<Index>(),
        seed in any::<u64>(),
        bit in any::<Index>(),
    ) {
        let codes: Vec<_> = fixed_matter_codes()
            .into_iter()
            .filter(|(_, layout)| layout.pad_size() + layout.lead_bytes() > 0)
            .collect();
        let (code, layout) = codes[pick.index(codes.len())];
        let raw = raw_bytes(layout.raw_bytes(), seed);
        let text = MatterBuilder::new().with_code(code).with_raw(&raw[..]).unwrap().build().unwrap().to_qb64b();
        let binary = Qb64(&text).decode().unwrap();

        let pad_bits = 2 * layout.pad_size();
        let flip = bit.index(pad_bits + 8 * layout.lead_bytes());
        let (byte, mask, part) = if flip < pad_bits {
            (layout.code_bytes() - 1, 1u8 << flip, MatterPart::PadBits)
        } else {
            let lead_bit = flip - pad_bits;
            (layout.code_bytes() + lead_bit / 8, 1u8 << (lead_bit % 8), MatterPart::LeadBytes)
        };
        let mut forged = binary;
        forged[byte] ^= mask;
        let forged_text = Qb2(&forged).encode().unwrap();
        let Err(MatterBuildError::Validation(ValidationError::NonCanonicalEncoding(found))) =
            MatterBuilder::new().from_qualified_base64(&forged_text[..])
        else {
            panic!("{code:?}: forged qb64 parsed or failed for another reason");
        };
        prop_assert_eq!(found, part);
        let Err(MatterBuildError::Validation(ValidationError::NonCanonicalEncoding(found_qb2))) =
            MatterBuilder::new().from_qualified_base2(&forged)
        else {
            panic!("{code:?}: forged qb2 parsed or failed for another reason");
        };
        prop_assert_eq!(found_qb2, part);
    }
}

#[derive(Deserialize)]
struct KeripyVector {
    kind: String,
    code: String,
    index: Option<u32>,
    ondex: Option<u32>,
    seed: u8,
    raw_len: usize,
    qb64: String,
}

fn keripy_raw(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((usize::from(seed) + 31 * i) % 256).unwrap())
        .collect()
}

/// keripy (81712fba) encodes the ML-DSA Matter and indexed codes; parsing its
/// qb64 and qb2 yields the generator's raw value and index, and re-encoding
/// reproduces keripy's bytes exactly.
#[test]
fn keripy_ml_dsa_vectors_round_trip_byte_exact() {
    let vectors: Vec<KeripyVector> =
        serde_json::from_str(include_str!("fixtures/keripy_mldsa_vectors.json")).unwrap();
    assert_eq!(vectors.len(), 11);
    for vector in vectors {
        let raw = keripy_raw(vector.seed, vector.raw_len);
        let text = vector.qb64.as_bytes();
        let binary = Qb64(text).decode().unwrap();
        match vector.kind.as_str() {
            "indexer" => {
                let (parsed, used) = IndexerBuilder::new().from_qb64(text).unwrap();
                assert_eq!(used, text.len(), "{}", vector.code);
                assert_eq!(parsed.code().as_str(), vector.code);
                assert_eq!(Some(parsed.index()), vector.index);
                if vector.ondex.is_some() {
                    assert_eq!(parsed.ondex(), vector.ondex, "{}", vector.code);
                }
                assert_eq!(parsed.raw(), &raw[..]);
                assert_eq!(parsed.to_qb64().as_bytes(), text);
                let (from_binary, _) = IndexerBuilder::new().from_qb2(&binary).unwrap();
                assert_eq!(from_binary, parsed);
                assert_eq!(from_binary.to_qb2(), binary);
            }
            "matter" => {
                let parsed = MatterBuilder::new().from_qualified_base64(text).unwrap();
                assert_eq!(<&str>::from(parsed.code()), vector.code);
                assert_eq!(parsed.raw(), &raw[..]);
                assert_eq!(parsed.to_qb64b(), text);
                let from_binary = MatterBuilder::new().from_qualified_base2(&binary).unwrap();
                assert_eq!(from_binary.raw(), &raw[..]);
            }
            other => panic!("unknown vector kind {other}"),
        }
    }
}

/// Concatenated primitives transcode as a unit: B(T(a)‖T(b)) = B(T(a))‖B(T(b)).
#[test]
fn transcoding_composes_over_concatenation() {
    let pieces: Vec<Vec<u8>> = IndexedSigCode::ALL
        .iter()
        .enumerate()
        .map(|(i, code)| {
            let raw = raw_bytes(code.layout().raw_bytes(), u64::try_from(i).unwrap());
            indexer(*code, 1, 1, &raw).to_qb64().into_bytes()
        })
        .collect();
    let joined = pieces.concat();
    let binary = Qb64(&joined).decode().unwrap();
    let piecewise: Vec<u8> = pieces
        .iter()
        .flat_map(|piece| Qb64(piece).decode().unwrap())
        .collect();
    assert_eq!(binary, piecewise);
    assert_eq!(Qb2(&binary).encode().unwrap(), joined);
}

/// Every way to splice RFC 4648 `=` padding into a qb64 payload body: at the
/// end of the pad-absorbing head chunk and at the end of the body, as one and
/// as two characters. `=` is outside the CESR alphabet in every position.
fn padding_forgeries(body: &[u8], pad: usize) -> Vec<Vec<u8>> {
    let head = (4 - pad) % 4;
    let ends = [head, body.len()];
    ends.into_iter()
        .filter(|&end| end > 0)
        .flat_map(|end| {
            (1..=end.min(2)).map(move |count| {
                let mut forged = body.to_vec();
                forged[end - count..end].fill(b'=');
                forged
            })
        })
        .collect()
}

fn every_layout() -> Vec<Layout> {
    fixed_matter_codes()
        .into_iter()
        .map(|(_, layout)| layout)
        .chain(IndexedSigCode::ALL.iter().map(IndexedSigCode::layout))
        .collect()
}

/// `=` padding in the head or tail of a payload body is rejected as invalid
/// Base64 for every table layout — never decoded short and never indexed out
/// of bounds.
#[test]
fn layout_body_rejects_base64_padding() {
    let probes = [
        Layout::new(1, 1, 1, 4).unwrap(),
        Layout::new(2, 1, 0, 4).unwrap(),
    ];
    for layout in probes.into_iter().chain(every_layout()) {
        let body = vec![b'A'; layout.qb64_chars() - layout.code_chars()];
        for forged in padding_forgeries(&body, layout.pad_size()) {
            assert_eq!(
                layout.decode_qb64_body(&forged),
                Err(PayloadError::InvalidBase64),
                "{layout:?} accepted {:?}",
                String::from_utf8_lossy(&forged)
            );
        }
    }
}

/// `MatterBuilder::from_qualified_base64` rejects `=` in any padding position
/// of every fixed-size code with the typed Base64 error.
#[test]
fn matter_qb64_rejects_base64_padding() {
    for (code, layout) in fixed_matter_codes() {
        let raw = raw_bytes(layout.raw_bytes(), 7);
        let text = MatterBuilder::new()
            .with_code(code)
            .with_raw(&raw[..])
            .unwrap()
            .build()
            .unwrap()
            .to_qb64b();
        let (code_text, body) = text.split_at(layout.code_chars());
        for forged_body in padding_forgeries(body, layout.pad_size()) {
            let forged = [code_text, &forged_body].concat();
            let result = MatterBuilder::new().from_qualified_base64(&forged[..]);
            assert!(
                matches!(
                    result,
                    Err(MatterBuildError::Parsing(ParsingError::Base64(_)))
                ),
                "{code:?}: {result:?}"
            );
        }
    }
    for forged in [
        &b"MA=="[..],
        &[b"D".as_slice(), &[b'A'; 41], b"=="].concat(),
    ] {
        let result = MatterBuilder::new().from_qualified_base64(forged);
        assert!(
            matches!(
                result,
                Err(MatterBuildError::Parsing(ParsingError::Base64(_)))
            ),
            "{result:?}"
        );
    }
}

/// `IndexerBuilder::from_qb64` rejects `=` in any padding position of every
/// indexed-signature code with the typed payload error.
#[test]
fn indexer_qb64_rejects_base64_padding() {
    for code in IndexedSigCode::ALL {
        let layout = code.layout();
        let raw = raw_bytes(layout.raw_bytes(), 11);
        let text = indexer(*code, 0, 0, &raw).to_qb64().into_bytes();
        let (code_text, body) = text.split_at(layout.code_chars());
        for forged_body in padding_forgeries(body, layout.pad_size()) {
            let forged = [code_text, &forged_body].concat();
            assert_eq!(
                IndexerBuilder::new().from_qb64(&forged),
                Err(IndexerParseError::Payload(PayloadError::InvalidBase64)),
                "{code:?}"
            );
        }
    }
    let mut ed25519 = b"AA==".to_vec();
    ed25519.extend_from_slice(&[b'A'; 82]);
    ed25519.extend_from_slice(b"==");
    assert_eq!(
        IndexerBuilder::new().from_qb64(&ed25519),
        Err(IndexerParseError::Payload(PayloadError::InvalidBase64))
    );
}

/// Exhaustive over every post-quantum indexed code: each pad bit and each
/// lead bit is load-bearing through both public parse entry points.
#[test]
fn post_quantum_indexed_pad_and_lead_bits_are_rejected_exhaustively() {
    let post_quantum: Vec<_> = IndexedSigCode::ALL
        .iter()
        .filter(|code| code.layout().raw_bytes() > 114)
        .collect();
    let leads: Vec<usize> = post_quantum
        .iter()
        .map(|code| code.layout().lead_bytes())
        .collect();
    assert!(leads.contains(&0) && leads.contains(&1), "{leads:?}");
    for code in post_quantum {
        let layout = code.layout();
        let binary = indexer(*code, 0, 0, &raw_bytes(layout.raw_bytes(), 3)).to_qb2();
        let pad_bits = 2 * layout.pad_size();
        let flips = (0..pad_bits)
            .map(|bit| {
                (
                    layout.code_bytes() - 1,
                    1u8 << bit,
                    PayloadError::NonZeroPadBits,
                )
            })
            .chain((0..8 * layout.lead_bytes()).map(|bit| {
                (
                    layout.code_bytes() + bit / 8,
                    1u8 << (bit % 8),
                    PayloadError::NonZeroLeadBytes,
                )
            }));
        for (byte, mask, expected) in flips {
            let mut forged = binary.clone();
            forged[byte] ^= mask;
            assert_eq!(
                IndexerBuilder::new().from_qb2(&forged),
                Err(IndexerParseError::Payload(expected)),
                "{code:?} qb2"
            );
            let forged_text = Qb2(&forged).encode().unwrap();
            assert_eq!(
                IndexerBuilder::new().from_qb64(&forged_text),
                Err(IndexerParseError::Payload(expected)),
                "{code:?} qb64"
            );
        }
    }
}

/// A soft field outside the Base64 alphabet is rejected, so every parsed
/// Matter re-encodes to valid qb64 (bolero `matter_from_qb64` finding:
/// `Tag3` with soft `\x065g`).
#[test]
fn matter_qb64_rejects_non_base64_soft() {
    for (forged, code) in [
        (&b"X\x065g"[..], "X"),
        (&b"X5g="[..], "X"),
        (&b"0J_*"[..], "0J"),
    ] {
        let result = MatterBuilder::new().from_qualified_base64(forged);
        let Err(MatterBuildError::Validation(ValidationError::InvalidSoftFormat { code: found })) =
            result
        else {
            panic!("{forged:?}: {result:?}");
        };
        assert_eq!(found, code);
    }
}
