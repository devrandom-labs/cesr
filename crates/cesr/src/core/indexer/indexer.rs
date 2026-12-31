use alloc::borrow::Cow;
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{string::String, vec, vec::Vec};

use base64::{Engine, engine::general_purpose as b64};

use super::code::IndexedSigCode;
use crate::b64::alphabet::B64_ALPHABET;
use crate::b64::binary::ZeroLead;

/// An indexed CESR primitive container.
///
/// Holds the decoded form of an indexed signature: the code, the signer's
/// index in the key list, an optional "other index" (ondex), and the raw
/// signature bytes.
///
/// Construct via [`IndexerBuilder`](super::builder::IndexerBuilder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indexer<'a> {
    code: IndexedSigCode,
    index: u32,
    ondex: Option<u32>, // None for CurrentOnly codes
    raw: Cow<'a, [u8]>,
}

impl<'a> Indexer<'a> {
    /// Creates a new `Indexer`. This is `pub(crate)` -- external callers must use `IndexerBuilder`.
    pub(crate) const fn new(
        code: IndexedSigCode,
        index: u32,
        ondex: Option<u32>,
        raw: Cow<'a, [u8]>,
    ) -> Self {
        Self {
            code,
            index,
            ondex,
            raw,
        }
    }

    /// Returns the indexed signature code.
    #[must_use]
    pub const fn code(&self) -> IndexedSigCode {
        self.code
    }

    /// Returns the signer's key-list index.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Returns the "other index" (prior-next key index), or `None` for `CurrentOnly` codes.
    #[must_use]
    pub const fn ondex(&self) -> Option<u32> {
        self.ondex
    }

    /// Returns the raw signature bytes.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Returns the full CESR-encoded size in characters.
    #[must_use]
    pub const fn full_size(&self) -> usize {
        self.code.layout().qb64_chars()
    }

    /// Encodes this Indexer into its qualified Base64 (qb64) CESR wire format.
    ///
    /// The qb64 string consists of a header (code + base64-encoded index and
    /// ondex) followed by the base64-encoded raw signature bytes.
    ///
    /// # Panics
    ///
    /// Panics if the resulting string length does not match the expected full
    /// size. This indicates a bug in the sizage table or encoding logic.
    #[must_use]
    pub fn to_qb64(&self) -> String {
        let layout = self.code.layout();
        let xizage = self.code.get_xizage();
        let mut out = String::with_capacity(layout.qb64_chars());
        out.push_str(self.code.as_str());
        Self::push_index_chars(self.index, xizage.ss() - xizage.os(), &mut out);
        Self::push_index_chars(self.ondex.unwrap_or(0), xizage.os(), &mut out);
        assert_eq!(
            self.raw.len(),
            layout.raw_bytes(),
            "Indexer raw length mismatch for code {:?}: expected {}, got {}",
            self.code,
            layout.raw_bytes(),
            self.raw.len()
        );
        ZeroLead {
            raw: &self.raw,
            bytes: layout.pad_size() + layout.lead_bytes(),
        }
        .push_str_after(layout.pad_size(), &mut out);
        assert_eq!(out.len(), layout.qb64_chars());
        out
    }

    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "masked sextet is at most 63 and indexes the 64-byte alphabet"
    )]
    fn push_index_chars(value: u32, width: usize, out: &mut String) {
        for position in 0..width {
            let shift = (width - position - 1) * 6;
            out.push(char::from(B64_ALPHABET[((value >> shift) & 63) as usize]));
        }
    }

    /// Append this indexed primitive's canonical qb64 bytes to an existing
    /// buffer without allocating intermediate index strings or padded raw data.
    #[allow(
        clippy::unreachable,
        reason = "Indexer raw length is fixed by its code's layout at construction"
    )]
    pub fn append_qb64(&self, out: &mut Vec<u8>) {
        let layout = self.code.layout();
        let xizage = self.code.get_xizage();
        let start = out.len();
        out.extend(core::iter::repeat_n(0, layout.qb64_chars()));
        let text = &mut out[start..];
        let (hard, soft) = text[..layout.code_chars()].split_at_mut(xizage.hs());
        hard.copy_from_slice(self.code.as_str().as_bytes());
        let (main, other) = soft.split_at_mut(xizage.ss() - xizage.os());
        Self::write_index(self.index, main);
        Self::write_index(self.ondex.unwrap_or(0), other);
        let Ok(()) = layout.write_qb64_body(&self.raw, text) else {
            unreachable!("Indexer raw length is fixed by its code's layout at construction")
        };
    }

    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "masked sextet is at most 63 and indexes the 64-byte alphabet"
    )]
    fn write_index(value: u32, out: &mut [u8]) {
        let width = out.len();
        for (position, byte) in out.iter_mut().enumerate() {
            let shift = (width - position - 1) * 6;
            *byte = B64_ALPHABET[((value >> shift) & 63) as usize];
        }
    }

    /// Encodes this Indexer into its qualified binary (qb2) CESR wire format.
    ///
    /// This is the binary counterpart of [`to_qb64`](Self::to_qb64). It
    /// produces the compact binary encoding by base64-decoding the qb64 form.
    #[must_use]
    #[allow(
        clippy::unreachable,
        reason = "append_qb64 writes whole quadlets of the URL-safe alphabet"
    )]
    pub fn to_qb2(&self) -> Vec<u8> {
        let mut qb64 = Vec::with_capacity(self.full_size());
        self.append_qb64(&mut qb64);
        let Ok(qb2) = b64::URL_SAFE_NO_PAD.decode(qb64) else {
            unreachable!("append_qb64 writes whole quadlets of the URL-safe alphabet")
        };
        qb2
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::Cow;

    use rstest::rstest;

    use super::*;
    use crate::core::indexer::builder::IndexerBuilder;

    #[test]
    fn accessors() {
        let raw = vec![0u8; 64];
        let indexer = Indexer::new(IndexedSigCode::Ed25519, 3, Some(3), Cow::Borrowed(&raw));
        assert_eq!(indexer.code(), IndexedSigCode::Ed25519);
        assert_eq!(indexer.index(), 3);
        assert_eq!(indexer.ondex(), Some(3));
        assert_eq!(indexer.raw().len(), 64);
    }

    #[test]
    fn ondex_none_for_current_only() {
        let raw = vec![0u8; 64];
        let indexer = Indexer::new(IndexedSigCode::Ed25519Crt, 5, None, Cow::Borrowed(&raw));
        assert_eq!(indexer.ondex(), None);
    }

    #[rstest]
    #[case(IndexedSigCode::Ed25519, 88)]
    #[case(IndexedSigCode::Ed25519Crt, 88)]
    #[case(IndexedSigCode::Ed448, 156)]
    #[case(IndexedSigCode::Ed25519Big, 92)]
    #[case(IndexedSigCode::Ed448Big, 160)]
    fn full_size(#[case] code: IndexedSigCode, #[case] expected: usize) {
        let raw = vec![0u8; code.raw_size()];
        let indexer = Indexer::new(code, 0, Some(0), Cow::Owned(raw));
        assert_eq!(indexer.full_size(), expected);
    }

    #[test]
    fn owned_indexer_is_static() {
        // Passing a Vec (owned data) gives Indexer<'static> naturally via Cow
        let indexer: Indexer<'static> = Indexer::new(
            IndexedSigCode::Ed25519,
            0,
            Some(0),
            Cow::Owned(vec![0u8; 64]),
        );
        assert_eq!(indexer.code(), IndexedSigCode::Ed25519);
    }

    #[test]
    fn clone_and_eq() {
        let raw = vec![0u8; 64];
        let a = Indexer::new(IndexedSigCode::Ed25519, 0, Some(0), Cow::Owned(raw));
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ── to_qb64 / to_qb2 encoding tests ─────────────────────────────────

    #[test]
    fn to_qb64_cesride_vector() {
        // Known cesride test vector: Ed25519, index=0
        // Header: "AA" (code "A" + index "A"=0), followed by 86 chars of b64-encoded raw.
        let qb64 = "AACdI8OSQkMJ9r-xigjEByEjIua7LHH3AOJ22PQKqljMhuhcgh9nGRcKnsz5KvKd7K_H9-1298F4Id1DxvIoEmCQ";

        // Decode to binary to extract the raw signature bytes.
        let qb2 = b64::URL_SAFE_NO_PAD.decode(qb64).unwrap();
        // qb2 is 66 bytes: 2 bytes code+index header, then 64 bytes raw.
        assert_eq!(qb2.len(), 66);
        let raw = &qb2[2..];
        assert_eq!(raw.len(), 64);

        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(0)
            .unwrap()
            .with_raw(raw)
            .unwrap();
        assert_eq!(indexer.to_qb64(), qb64);
    }

    #[test]
    fn to_qb64_with_nonzero_index() {
        // Ed25519 with index=5
        // header = "A" (code) + "F" (index 5 in 1-char b64) = "AF"
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(5)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap();
        let qb64 = indexer.to_qb64();
        assert_eq!(qb64.len(), 88);
        assert!(qb64.starts_with("AF")); // code "A" + index "F"(=5)
    }

    #[test]
    fn to_qb64_big_code() {
        // Ed25519Big with index=100
        // code "2A", hs=2, ss=4, os=2, ms=2
        // header = "2A" + encode_int(100, 2) + encode_int(100, 2)
        // encode_int(100, 2) = "Bk" (100 = 1*64+36, 'B'=1, 'k'=36)
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519Big)
            .with_index(100)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap();
        let qb64 = indexer.to_qb64();
        assert_eq!(qb64.len(), 92); // fs=92 for big
        assert!(qb64.starts_with("2A")); // code
    }

    #[test]
    fn to_qb2_roundtrips_with_qb64() {
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(0)
            .unwrap()
            .with_raw(&[0xAB; 64])
            .unwrap();
        let qb64 = indexer.to_qb64();
        let qb2 = indexer.to_qb2();
        // qb2 should be the base64 decode of qb64
        let decoded = b64::URL_SAFE_NO_PAD.decode(&qb64).unwrap();
        assert_eq!(qb2, decoded);
    }

    #[rstest]
    #[case(IndexedSigCode::Ed25519)]
    #[case(IndexedSigCode::Ed25519Crt)]
    #[case(IndexedSigCode::ECDSA256k1)]
    #[case(IndexedSigCode::ECDSA256k1Crt)]
    #[case(IndexedSigCode::ECDSA256r1)]
    #[case(IndexedSigCode::ECDSA256r1Crt)]
    #[case(IndexedSigCode::Ed448)]
    #[case(IndexedSigCode::Ed448Crt)]
    #[case(IndexedSigCode::Ed25519Big)]
    #[case(IndexedSigCode::Ed25519BigCrt)]
    #[case(IndexedSigCode::ECDSA256k1Big)]
    #[case(IndexedSigCode::ECDSA256k1BigCrt)]
    #[case(IndexedSigCode::ECDSA256r1Big)]
    #[case(IndexedSigCode::ECDSA256r1BigCrt)]
    #[case(IndexedSigCode::Ed448Big)]
    #[case(IndexedSigCode::Ed448BigCrt)]
    fn full_size_matches_qb64_len(#[case] code: IndexedSigCode) {
        let raw = vec![0u8; code.raw_size()];
        let indexer = IndexerBuilder::new()
            .with_code(code)
            .with_index(0)
            .unwrap()
            .with_raw(&raw)
            .unwrap();
        assert_eq!(
            indexer.to_qb64().len(),
            indexer.full_size(),
            "qb64 length mismatch for code {code:?}",
        );
    }

    #[test]
    fn to_qb64_current_only_produces_valid_output() {
        // Ed25519Crt (CurrentOnly, os=0): header = "B" + index_b64
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519Crt)
            .with_index(3)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap();
        let qb64 = indexer.to_qb64();
        assert_eq!(qb64.len(), 88);
        assert!(qb64.starts_with("BD")); // code "B" + index 3 = "D"
    }

    #[test]
    fn to_qb64_ed448_has_ondex_field() {
        // Ed448 (Both): hs=2, ss=2, os=1, ms=1
        // header = "0A" + encode_int(index, 1) + encode_int(ondex, 1)
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed448)
            .with_index(7)
            .unwrap()
            .with_raw(&[0u8; 114])
            .unwrap();
        let qb64 = indexer.to_qb64();
        assert_eq!(qb64.len(), 156);
        // header = "0A" + "H" (7) + "H" (7, ondex=index for Both)
        assert!(qb64.starts_with("0AHH"));
    }

    #[test]
    fn to_qb64_ed448_with_different_ondex() {
        // Ed448 (Both) with index=2, ondex=5
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed448)
            .with_indices(2, 5)
            .unwrap()
            .with_raw(&[0u8; 114])
            .unwrap();
        let qb64 = indexer.to_qb64();
        assert_eq!(qb64.len(), 156);
        // header = "0A" + "C" (2) + "F" (5)
        assert!(qb64.starts_with("0ACF"));
    }

    #[test]
    fn to_qb64_big_with_different_indices() {
        // Ed25519Big (Both) with index=10, ondex=20
        // hs=2, ss=4, os=2, ms=2
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519Big)
            .with_indices(10, 20)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap();
        let qb64 = indexer.to_qb64();
        assert_eq!(qb64.len(), 92);
        // header = "2A" + encode_int(10, 2) + encode_int(20, 2)
        // encode_int(10, 2) = "AK", encode_int(20, 2) = "AU"
        assert!(qb64.starts_with("2AAKAU"));
    }

    #[test]
    fn to_qb2_len_is_three_quarters_of_qb64() {
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(0)
            .unwrap()
            .with_raw(&[0u8; 64])
            .unwrap();
        let qb64_len = indexer.to_qb64().len();
        let qb2_len = indexer.to_qb2().len();
        // base64 decoding: qb2_len = qb64_len * 3 / 4
        assert_eq!(qb2_len * 4, qb64_len * 3);
    }

    #[test]
    fn to_qb64_ed448_big_code() {
        // Ed448Big: hs=2, ss=6, os=3, fs=160
        // index=1000, ondex=500
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed448Big)
            .with_indices(1000, 500)
            .unwrap()
            .with_raw(&[0xFF; 114])
            .unwrap();
        let qb64 = indexer.to_qb64();
        assert_eq!(qb64.len(), 160);
        assert!(qb64.starts_with("3A"));
    }
}
