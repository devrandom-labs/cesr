//! Bit-exact layout of one CESR primitive across its three domains.
//!
//! A CESR primitive is `code_chars` Base64 characters of code (hard + soft),
//! then `lead_bytes` zero bytes and `raw_bytes` payload bytes, all packed into
//! `qb64_chars` Base64 characters (text domain, T) or `qb2_bytes` bytes (binary
//! domain, B). The two domains are interchangeable only when every bit is
//! accounted for:
//!
//! ```text
//! 6·code_chars + 2·pad + 8·(lead_bytes + raw_bytes) = 6·qb64_chars
//! pad = (3 − ((raw_bytes + lead_bytes) mod 3)) mod 3 = code_chars mod 4
//! 3·qb64_chars = 4·qb2_bytes
//! ```
//!
//! (CESR spec §"Code table design": the code's pad characters `ps = cs mod 4`
//! absorb the `2·ps` pad bits that make the raw payload a whole number of
//! Base64 sextets.) [`Layout::new`] is the single validator of these rules.
//! The Matter [`Sizage`](crate::core::matter::sizage::Sizage) and indexer
//! [`Xizage`](crate::core::indexer::xizage::Xizage) rows derive their layouts
//! through it; every fixed-size row of both tables is proven at compile time,
//! and [`PrimitiveCodeSpec`] cross-checks the sizes the external primitive
//! specifications (FIPS 204/205, RFC 8032, SEC 1) declare against those rows.
//!
//! [`Layout`] is also the payload codec: [`Layout::write_qb64_body`],
//! [`Layout::decode_qb64_body`] and [`Layout::qb2_raw`] convert between raw
//! bytes and either domain for any valid layout — 0, 1 or 2 lead bytes, with
//! or without code pad characters — and reject a non-zero pad bit or lead byte
//! so no second encoding of the same raw value parses.
//!
//! [`Layout`]: crate::core::layout::Layout
//! [`Layout::new`]: crate::core::layout::Layout::new
//! [`Layout::write_qb64_body`]: crate::core::layout::Layout::write_qb64_body
//! [`Layout::decode_qb64_body`]: crate::core::layout::Layout::decode_qb64_body
//! [`Layout::qb2_raw`]: crate::core::layout::Layout::qb2_raw
//! [`PrimitiveCodeSpec`]: crate::core::layout::PrimitiveCodeSpec

#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{vec, vec::Vec};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_NO_PAD;
use thiserror::Error as ThisError;

use crate::b64::binary::ZeroLead;
use crate::core::indexer::code::IndexedSigCode;
use crate::core::matter::code::MatterCode;

/// Why a set of sizes cannot describe a bijective CESR primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ThisError)]
pub enum LayoutError {
    /// A primitive needs at least one code character.
    #[error("a CESR primitive needs at least one code character")]
    EmptyCode,
    /// At most two zero lead bytes are ever needed to align a payload.
    #[error("lead size {0} exceeds the maximum of 2 bytes")]
    LeadTooLarge(usize),
    /// The code's residue mod 4 must equal the payload's pad character count.
    #[error("code size {code_chars} leaves {residue} pad chars but the payload needs {pad}")]
    PadMismatch {
        /// Code characters (hard + soft).
        code_chars: usize,
        /// `code_chars mod 4`.
        residue: usize,
        /// Pad characters required by the lead + raw payload.
        pad: usize,
    },
    /// The text domain must be a whole number of 4-character quadlets.
    #[error("qb64 size {0} is not a whole number of quadlets")]
    PartialQuadlet(usize),
    /// Code, pad, lead and raw bits do not add up to the qb64 bits.
    #[error(
        "bits not conserved: code {code_chars} chars, lead {lead_bytes} B, raw {raw_bytes} B, qb64 {qb64_chars} chars"
    )]
    BitsNotConserved {
        /// Code characters (hard + soft).
        code_chars: usize,
        /// Zero lead bytes.
        lead_bytes: usize,
        /// Raw payload bytes.
        raw_bytes: usize,
        /// Total qb64 characters.
        qb64_chars: usize,
    },
    /// Size arithmetic overflowed `usize`.
    #[error("layout size arithmetic overflowed")]
    Overflow,
}

/// Why bytes cannot be converted through a [`Layout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ThisError)]
pub enum PayloadError {
    /// The raw value is not the layout's raw size.
    #[error("raw value is {actual} bytes, layout requires {expected}")]
    RawLength {
        /// Raw bytes the layout requires.
        expected: usize,
        /// Raw bytes supplied.
        actual: usize,
    },
    /// The qb64 buffer or body is not the layout's size.
    #[error("qb64 span is {actual} chars, layout requires {expected}")]
    TextLength {
        /// Characters the layout requires.
        expected: usize,
        /// Characters supplied.
        actual: usize,
    },
    /// The qb2 span is not the layout's size.
    #[error("qb2 span is {actual} bytes, layout requires {expected}")]
    BinaryLength {
        /// Bytes the layout requires.
        expected: usize,
        /// Bytes supplied.
        actual: usize,
    },
    /// The body is not URL-safe Base64.
    #[error("qb64 body is not URL-safe Base64")]
    InvalidBase64,
    /// A pad bit between the code and the payload is set; the same raw value
    /// would otherwise have more than one encoding.
    #[error("non-canonical encoding: a pad bit is set")]
    NonZeroPadBits,
    /// A lead byte is non-zero; the same raw value would otherwise have more
    /// than one encoding.
    #[error("non-canonical encoding: a lead byte is non-zero")]
    NonZeroLeadBytes,
}

/// A validated, bit-conserving size layout of one CESR primitive.
///
/// Every value of this type satisfies the conservation rules in the
/// [module docs](self), so qb64 ↔ qb2 ↔ raw conversions over it are bijective.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    code_chars: usize,
    lead_bytes: usize,
    raw_bytes: usize,
    qb64_chars: usize,
    pad: usize,
    code_bytes: usize,
    qb2_bytes: usize,
}

impl Layout {
    /// Validates a layout from its four defining sizes.
    ///
    /// # Errors
    ///
    /// Returns the first [`LayoutError`] rule the sizes violate.
    pub const fn new(
        code_chars: usize,
        lead_bytes: usize,
        raw_bytes: usize,
        qb64_chars: usize,
    ) -> Result<Self, LayoutError> {
        if code_chars == 0 {
            return Err(LayoutError::EmptyCode);
        }
        if lead_bytes > 2 {
            return Err(LayoutError::LeadTooLarge(lead_bytes));
        }
        let Some(payload) = raw_bytes.checked_add(lead_bytes) else {
            return Err(LayoutError::Overflow);
        };
        let pad = (3 - payload % 3) % 3;
        let residue = code_chars % 4;
        if residue != pad {
            return Err(LayoutError::PadMismatch {
                code_chars,
                residue,
                pad,
            });
        }
        if !qb64_chars.is_multiple_of(4) {
            return Err(LayoutError::PartialQuadlet(qb64_chars));
        }
        let Some(left) = Self::bit_sum(code_chars, pad, payload) else {
            return Err(LayoutError::Overflow);
        };
        let Some(right) = qb64_chars.checked_mul(6) else {
            return Err(LayoutError::Overflow);
        };
        if left != right {
            return Err(LayoutError::BitsNotConserved {
                code_chars,
                lead_bytes,
                raw_bytes,
                qb64_chars,
            });
        }
        let Some(code_bits) = code_chars.checked_mul(6) else {
            return Err(LayoutError::Overflow);
        };
        Ok(Self {
            code_chars,
            lead_bytes,
            raw_bytes,
            qb64_chars,
            pad,
            code_bytes: code_bits.div_ceil(8),
            qb2_bytes: (qb64_chars / 4) * 3,
        })
    }

    /// Validates the layout a fixed-size table row implies: the raw size is
    /// whatever the `qb64_chars − code_chars` characters hold after the lead.
    ///
    /// # Errors
    ///
    /// Returns [`LayoutError`] when the implied sizes are not bit-conserving
    /// (including a row too short to hold its own lead bytes).
    pub const fn implied(
        code_chars: usize,
        lead_bytes: usize,
        qb64_chars: usize,
    ) -> Result<Self, LayoutError> {
        let short = LayoutError::BitsNotConserved {
            code_chars,
            lead_bytes,
            raw_bytes: 0,
            qb64_chars,
        };
        let Some(body_chars) = qb64_chars.checked_sub(code_chars) else {
            return Err(short);
        };
        let Some(body_bits) = body_chars.checked_mul(6) else {
            return Err(LayoutError::Overflow);
        };
        let Some(raw_bytes) = (body_bits / 8).checked_sub(lead_bytes) else {
            return Err(short);
        };
        Self::new(code_chars, lead_bytes, raw_bytes, qb64_chars)
    }

    /// The layout of a compile-time code-table row.
    ///
    /// Only ever evaluated inside a `const { }` block, so an invalid row is a
    /// compile error, never a runtime panic.
    #[allow(
        clippy::panic,
        reason = "evaluated only in const blocks: a bad table row fails compilation"
    )]
    pub(crate) const fn table_row(code_chars: usize, lead_bytes: usize, qb64_chars: usize) -> Self {
        match Self::implied(code_chars, lead_bytes, qb64_chars) {
            Ok(layout) => layout,
            Err(_) => panic!("code table row does not conserve bits"),
        }
    }

    const fn bit_sum(code_chars: usize, pad: usize, payload: usize) -> Option<usize> {
        let Some(code_bits) = code_chars.checked_mul(6) else {
            return None;
        };
        let Some(payload_bits) = payload.checked_mul(8) else {
            return None;
        };
        let Some(sum) = code_bits.checked_add(pad * 2) else {
            return None;
        };
        sum.checked_add(payload_bits)
    }

    /// Code characters (hard + soft, including any index characters).
    #[must_use]
    pub const fn code_chars(&self) -> usize {
        self.code_chars
    }

    /// Zero lead bytes prepended to the raw payload before conversion.
    #[must_use]
    pub const fn lead_bytes(&self) -> usize {
        self.lead_bytes
    }

    /// Raw payload bytes.
    #[must_use]
    pub const fn raw_bytes(&self) -> usize {
        self.raw_bytes
    }

    /// Total qb64 (text-domain) characters.
    #[must_use]
    pub const fn qb64_chars(&self) -> usize {
        self.qb64_chars
    }

    /// Pad characters (`code_chars mod 4`): the code characters that also
    /// carry `2·pad` zero pad bits of the payload.
    #[must_use]
    pub const fn pad_size(&self) -> usize {
        self.pad
    }

    /// Bytes of the qb2 form that hold the code (`⌈6·code_chars / 8⌉`); the
    /// last of them also carries the `2·pad` pad bits.
    #[must_use]
    pub const fn code_bytes(&self) -> usize {
        self.code_bytes
    }

    /// Total qb2 (binary-domain) bytes (`¾·qb64_chars`).
    #[must_use]
    pub const fn qb2_bytes(&self) -> usize {
        self.qb2_bytes
    }

    /// Zero bytes logically prepended to the raw value before Base64: the
    /// `pad` bytes whose top sextets the code overwrites, then the lead.
    const fn zero_prefix(&self) -> usize {
        self.pad + self.lead_bytes
    }

    /// Writes the text payload of `raw` into `qb64[code_chars..]`, leaving
    /// the code characters `qb64[..code_chars]` exactly as they were.
    ///
    /// # Errors
    ///
    /// [`PayloadError::RawLength`] / [`PayloadError::TextLength`] when `raw`
    /// or `qb64` is not this layout's size.
    pub fn write_qb64_body(&self, raw: &[u8], qb64: &mut [u8]) -> Result<(), PayloadError> {
        self.check_raw(raw)?;
        if qb64.len() != self.qb64_chars {
            return Err(PayloadError::TextLength {
                expected: self.qb64_chars,
                actual: qb64.len(),
            });
        }
        let start = self.code_chars - self.pad;
        let mut code_tail = [0u8; 2];
        code_tail[..self.pad].copy_from_slice(&qb64[start..self.code_chars]);
        ZeroLead {
            raw,
            bytes: self.zero_prefix(),
        }
        .encode_into(&mut qb64[start..]);
        qb64[start..self.code_chars].copy_from_slice(&code_tail[..self.pad]);
        Ok(())
    }

    /// Decodes the text payload `body` (the `qb64_chars − code_chars`
    /// characters after the code) back to its raw value.
    ///
    /// # Errors
    ///
    /// [`PayloadError::TextLength`] for a body of the wrong size,
    /// [`PayloadError::InvalidBase64`] for non-Base64 characters, and
    /// [`PayloadError::NonZeroPadBits`] / [`PayloadError::NonZeroLeadBytes`]
    /// for a non-canonical encoding.
    pub fn decode_qb64_body(&self, body: &[u8]) -> Result<Vec<u8>, PayloadError> {
        let expected = self.qb64_chars - self.code_chars;
        if body.len() != expected {
            return Err(PayloadError::TextLength {
                expected,
                actual: body.len(),
            });
        }
        let (head, tail) = body.split_at((4 - self.pad) % 4);
        let mut quad = [b'A'; 4];
        let first = match self.pad {
            0 => &[][..],
            pad => {
                quad[pad..].copy_from_slice(head);
                &quad[..]
            }
        };
        let mut decoded = Vec::with_capacity(self.zero_prefix() + self.raw_bytes);
        for chunk in [first, tail] {
            B64_NO_PAD
                .decode_vec(chunk, &mut decoded)
                .map_err(|_err| PayloadError::InvalidBase64)?;
        }
        let total = self
            .zero_prefix()
            .checked_add(self.raw_bytes)
            .ok_or(PayloadError::InvalidBase64)?;
        if decoded.len() != total {
            return Err(PayloadError::InvalidBase64);
        }
        let prefix = decoded
            .get(..self.zero_prefix())
            .ok_or(PayloadError::InvalidBase64)?;
        self.check_zero_prefix(prefix)?;
        decoded.drain(..self.zero_prefix());
        Ok(decoded)
    }

    /// Borrows the raw value out of a complete qb2 primitive, zero-copy.
    ///
    /// # Errors
    ///
    /// [`PayloadError::BinaryLength`] for a span of the wrong size and
    /// [`PayloadError::NonZeroPadBits`] / [`PayloadError::NonZeroLeadBytes`]
    /// for a non-canonical encoding.
    pub fn qb2_raw<'a>(&self, qb2: &'a [u8]) -> Result<&'a [u8], PayloadError> {
        if qb2.len() != self.qb2_bytes {
            return Err(PayloadError::BinaryLength {
                expected: self.qb2_bytes,
                actual: qb2.len(),
            });
        }
        let pad_mask = (1u8 << (2 * self.pad)) - 1;
        if qb2[self.code_bytes - 1] & pad_mask != 0 {
            return Err(PayloadError::NonZeroPadBits);
        }
        let raw_start = self.code_bytes + self.lead_bytes;
        if qb2[self.code_bytes..raw_start].iter().any(|&b| b != 0) {
            return Err(PayloadError::NonZeroLeadBytes);
        }
        Ok(&qb2[raw_start..])
    }

    const fn check_raw(&self, raw: &[u8]) -> Result<(), PayloadError> {
        if raw.len() == self.raw_bytes {
            Ok(())
        } else {
            Err(PayloadError::RawLength {
                expected: self.raw_bytes,
                actual: raw.len(),
            })
        }
    }

    fn check_zero_prefix(&self, prefix: &[u8]) -> Result<(), PayloadError> {
        let (pad, lead) = prefix.split_at(self.pad);
        if pad.iter().any(|&b| b != 0) {
            return Err(PayloadError::NonZeroPadBits);
        }
        if lead.iter().any(|&b| b != 0) {
            return Err(PayloadError::NonZeroLeadBytes);
        }
        Ok(())
    }
}

mod private {
    pub trait Sealed {}
}

/// Compile-time size specification of one CESR primitive code.
///
/// Every size is declared from the primitive's own specification (FIPS 204
/// Table 2 for ML-DSA, FIPS 205 Table 2 for SLH-DSA, RFC 8032 §5.1.5–5.1.6
/// for Ed25519, SEC 1 §2.3.3 for compressed ECDSA keys) and the code tables
/// (keripy `coring.py` `Matter.Sizes` / `indexing.py` `Indexer.Sizes` at
/// 81712fba; SLH-DSA from kswg-cesr-specification PR #191, still open).
/// `VALID_ALIGNMENT` fails compilation unless the declared sizes conserve bits
/// and match the live Rust code-table row (`TABLE_ROW`) exactly, so a
/// mistyped table row cannot ship. Sealed: only this module implements it.
///
/// `CODE_CHARS` is declared rather than derived from `CODE_STR.len()`: an
/// indexed code's hard part (`0G`) is shorter than its full code (`0G##`).
pub trait PrimitiveCodeSpec: private::Sealed {
    /// The hard code.
    const CODE_STR: &'static str;
    /// Code characters, hard plus soft.
    const CODE_CHARS: usize;
    /// Raw bytes, from the primitive's specification.
    const RAW_BYTES: usize;
    /// Zero lead bytes.
    const LEAD_BYTES: usize;
    /// Text-domain characters.
    const QB64_CHARS: usize;
    /// Binary-domain bytes.
    const QB2_BYTES: usize;
    /// The live code-table row this specification must match.
    const TABLE_ROW: Option<Result<Layout, LayoutError>>;
    /// Pad characters the payload needs.
    const PAD_SIZE: usize = (3 - ((Self::RAW_BYTES + Self::LEAD_BYTES) % 3)) % 3;
    /// Compile-time proof of CESR bit conservation for this code.
    #[allow(
        clippy::panic,
        reason = "const evaluation only: a failed proof is a compile error"
    )]
    const VALID_ALIGNMENT: () = {
        assert!(Self::LEAD_BYTES < 3, "lead size must be 0, 1 or 2");
        assert!(
            Self::CODE_CHARS % 4 == Self::PAD_SIZE,
            "code residue must equal the payload pad"
        );
        assert!(Self::QB64_CHARS % 4 == 0, "qb64 must be whole quadlets");
        assert!(
            6 * Self::CODE_CHARS + 2 * Self::PAD_SIZE + 8 * (Self::LEAD_BYTES + Self::RAW_BYTES)
                == 6 * Self::QB64_CHARS,
            "code, pad, lead and raw bits must fill qb64 exactly"
        );
        assert!(
            Self::QB64_CHARS * 3 == Self::QB2_BYTES * 4,
            "qb64 and qb2 must hold the same bits"
        );
        assert!(
            Self::CODE_STR.len() <= Self::CODE_CHARS,
            "hard code must fit in the code characters"
        );
        let Ok(spec) = Layout::new(
            Self::CODE_CHARS,
            Self::LEAD_BYTES,
            Self::RAW_BYTES,
            Self::QB64_CHARS,
        ) else {
            panic!("declared sizes must form a valid layout")
        };
        let Some(Ok(table)) = Self::TABLE_ROW else {
            panic!("table row must be fixed-size and valid")
        };
        assert!(spec.code_chars == table.code_chars, "table code size");
        assert!(spec.lead_bytes == table.lead_bytes, "table lead size");
        assert!(spec.raw_bytes == table.raw_bytes, "table raw size");
        assert!(spec.qb64_chars == table.qb64_chars, "table full size");
        assert!(spec.qb2_bytes == Self::QB2_BYTES, "declared qb2 size");
        assert!(spec.pad == Self::PAD_SIZE, "declared pad size");
    };
}

/// Every fixed-size Matter row conserves bits (compile-time).
const _: () = {
    let codes = <MatterCode as strum::VariantArray>::VARIANTS;
    let mut i = 0;
    while i < codes.len() {
        assert!(
            !matches!(codes[i].get_sizage().fixed_layout(), Some(Err(_))),
            "a fixed-size Matter code-table row does not conserve bits"
        );
        i += 1;
    }
};

macro_rules! code_specs {
    ($($(#[$doc:meta])* $marker:ident = $table:expr, $code_str:literal:
        cs $cs:literal, lead $ls:literal, raw $rs:literal, qb64 $fs:literal, qb2 $bs:literal;)*) => {
        $(
            $(#[$doc])*
            #[derive(Debug)]
            pub enum $marker {}

            impl private::Sealed for $marker {}

            impl PrimitiveCodeSpec for $marker {
                const CODE_STR: &'static str = $code_str;
                const CODE_CHARS: usize = $cs;
                const RAW_BYTES: usize = $rs;
                const LEAD_BYTES: usize = $ls;
                const QB64_CHARS: usize = $fs;
                const QB2_BYTES: usize = $bs;
                const TABLE_ROW: Option<Result<Layout, LayoutError>> = $table;
            }

            const _: () = <$marker as PrimitiveCodeSpec>::VALID_ALIGNMENT;
        )*

        /// `(marker, CODE_STR, RAW_BYTES, QB64_CHARS)` for every declared spec.
        #[cfg(test)]
        fn declared_specs() -> Vec<(&'static str, &'static str, usize, usize)> {
            vec![$((
                stringify!($marker),
                <$marker as PrimitiveCodeSpec>::CODE_STR,
                <$marker as PrimitiveCodeSpec>::RAW_BYTES,
                <$marker as PrimitiveCodeSpec>::QB64_CHARS,
            )),*]
        }
    };
}

const fn matter_row(code: MatterCode) -> Option<Result<Layout, LayoutError>> {
    code.get_sizage().fixed_layout()
}

code_specs! {
    /// Ed25519 public key (RFC 8032 §5.1.5), `D`.
    Ed25519KeySpec = matter_row(MatterCode::Ed25519), "D":
        cs 1, lead 0, raw 32, qb64 44, qb2 33;
    /// Ed25519 signature (RFC 8032 §5.1.6), `0B`.
    Ed25519SigSpec = matter_row(MatterCode::Ed25519Sig), "0B":
        cs 2, lead 0, raw 64, qb64 88, qb2 66;
    /// secp256k1 compressed public key (SEC 1 §2.3.3), `1AAB`.
    Secp256k1KeySpec = matter_row(MatterCode::ECDSA256k1), "1AAB":
        cs 4, lead 0, raw 33, qb64 48, qb2 36;
    /// secp256k1 ECDSA signature `r‖s`, `0C`.
    Secp256k1SigSpec = matter_row(MatterCode::ECDSA256k1Sig), "0C":
        cs 2, lead 0, raw 64, qb64 88, qb2 66;
    /// secp256r1 compressed public key (SEC 1 §2.3.3), `1AAJ`.
    Secp256r1KeySpec = matter_row(MatterCode::ECDSA256r1), "1AAJ":
        cs 4, lead 0, raw 33, qb64 48, qb2 36;
    /// secp256r1 ECDSA signature `r‖s`, `0I`.
    Secp256r1SigSpec = matter_row(MatterCode::ECDSA256r1Sig), "0I":
        cs 2, lead 0, raw 64, qb64 88, qb2 66;
    /// Blake3-256 digest, `E`.
    Blake3_256Spec = matter_row(MatterCode::Blake3_256), "E":
        cs 1, lead 0, raw 32, qb64 44, qb2 33;
    /// Blake3-512 digest, `0D`.
    Blake3_512Spec = matter_row(MatterCode::Blake3_512), "0D":
        cs 2, lead 0, raw 64, qb64 88, qb2 66;
    /// ML-DSA-44 seed ξ (FIPS 204 Algorithm 1), `2AAA`.
    MlDsa44SeedSpec = matter_row(MatterCode::MlDsa44Seed), "2AAA":
        cs 4, lead 1, raw 32, qb64 48, qb2 36;
    /// ML-DSA-44 public key (FIPS 204 Table 2), `3AAB`.
    MlDsa44KeySpec = matter_row(MatterCode::MlDsa44), "3AAB":
        cs 4, lead 2, raw 1312, qb64 1756, qb2 1317;
    /// ML-DSA-44 signature (FIPS 204 Table 2), `2AAB`.
    MlDsa44SigSpec = matter_row(MatterCode::MlDsa44Sig), "2AAB":
        cs 4, lead 1, raw 2420, qb64 3232, qb2 2424;
    /// ML-DSA-65 seed ξ (FIPS 204 Algorithm 1), `2AAC`.
    MlDsa65SeedSpec = matter_row(MatterCode::MlDsa65Seed), "2AAC":
        cs 4, lead 1, raw 32, qb64 48, qb2 36;
    /// ML-DSA-65 public key (FIPS 204 Table 2), `2AAE`.
    MlDsa65KeySpec = matter_row(MatterCode::MlDsa65), "2AAE":
        cs 4, lead 1, raw 1952, qb64 2608, qb2 1956;
    /// ML-DSA-65 signature (FIPS 204 Table 2), `1AAV`.
    MlDsa65SigSpec = matter_row(MatterCode::MlDsa65Sig), "1AAV":
        cs 4, lead 0, raw 3309, qb64 4416, qb2 3312;
    /// ML-DSA-87 seed ξ (FIPS 204 Algorithm 1), `2AAF`.
    MlDsa87SeedSpec = matter_row(MatterCode::MlDsa87Seed), "2AAF":
        cs 4, lead 1, raw 32, qb64 48, qb2 36;
    /// ML-DSA-87 public key (FIPS 204 Table 2), `1AAX`.
    MlDsa87KeySpec = matter_row(MatterCode::MlDsa87), "1AAX":
        cs 4, lead 0, raw 2592, qb64 3460, qb2 2595;
    /// ML-DSA-87 signature (FIPS 204 Table 2), `3AAC`.
    MlDsa87SigSpec = matter_row(MatterCode::MlDsa87Sig), "3AAC":
        cs 4, lead 2, raw 4627, qb64 6176, qb2 4632;
    /// SLH-DSA-SHAKE-128s seed (FIPS 205 Table 2, 3n), `1AAZ`.
    SlhDsaShake128sSeedSpec = matter_row(MatterCode::SlhDsaShake128sSeed), "1AAZ":
        cs 4, lead 0, raw 48, qb64 68, qb2 51;
    /// SLH-DSA-SHAKE-128s public key (FIPS 205 Table 2, 2n), `2AAJ`.
    SlhDsaShake128sKeySpec = matter_row(MatterCode::SlhDsaShake128s), "2AAJ":
        cs 4, lead 1, raw 32, qb64 48, qb2 36;
    /// SLH-DSA-SHAKE-128s signature (FIPS 205 Table 2), `2AAP`.
    SlhDsaShake128sSigSpec = matter_row(MatterCode::SlhDsaShake128sSig), "2AAP":
        cs 4, lead 1, raw 7856, qb64 10480, qb2 7860;
    /// SLH-DSA-SHAKE-192s seed (FIPS 205 Table 2, 3n), `1AAd`.
    SlhDsaShake192sSeedSpec = matter_row(MatterCode::SlhDsaShake192sSeed), "1AAd":
        cs 4, lead 0, raw 72, qb64 100, qb2 75;
    /// SLH-DSA-SHAKE-192s public key (FIPS 205 Table 2, 2n), `1AAn`.
    SlhDsaShake192sKeySpec = matter_row(MatterCode::SlhDsaShake192s), "1AAn":
        cs 4, lead 0, raw 48, qb64 68, qb2 51;
    /// SLH-DSA-SHAKE-192s signature (FIPS 205 Table 2), `1AAv`.
    SlhDsaShake192sSigSpec = matter_row(MatterCode::SlhDsaShake192sSig), "1AAv":
        cs 4, lead 0, raw 16224, qb64 21636, qb2 16227;
    /// SLH-DSA-SHAKE-256s seed (FIPS 205 Table 2, 3n), `1AAh`.
    SlhDsaShake256sSeedSpec = matter_row(MatterCode::SlhDsaShake256sSeed), "1AAh":
        cs 4, lead 0, raw 96, qb64 132, qb2 99;
    /// SLH-DSA-SHAKE-256s public key (FIPS 205 Table 2, 2n), `3AAG`.
    SlhDsaShake256sKeySpec = matter_row(MatterCode::SlhDsaShake256s), "3AAG":
        cs 4, lead 2, raw 64, qb64 92, qb2 69;
    /// SLH-DSA-SHAKE-256s signature (FIPS 205 Table 2), `2AAR`.
    SlhDsaShake256sSigSpec = matter_row(MatterCode::SlhDsaShake256sSig), "2AAR":
        cs 4, lead 1, raw 29792, qb64 39728, qb2 29796;
    /// Ed25519 indexed signature, `A#`.
    IndexedEd25519Spec = Some(Ok(IndexedSigCode::Ed25519.layout())), "A":
        cs 2, lead 0, raw 64, qb64 88, qb2 66;
    /// ML-DSA-87 indexed signature, 0 lead bytes (`4627 ≡ 1 mod 3`), `G#`.
    IndexedMlDsa87Spec = Some(Ok(IndexedSigCode::MlDsa87.layout())), "G":
        cs 2, lead 0, raw 4627, qb64 6172, qb2 4629;
    /// ML-DSA-65 indexed signature, 0 lead bytes (`3309 ≡ 0 mod 3`), `0G##`.
    IndexedMlDsa65Spec = Some(Ok(IndexedSigCode::MlDsa65.layout())), "0G":
        cs 4, lead 0, raw 3309, qb64 4416, qb2 3312;
    /// ML-DSA-44 indexed signature, 1 lead byte (`2420 ≡ 2 mod 3`), `1A##`.
    IndexedMlDsa44Spec = Some(Ok(IndexedSigCode::MlDsa44.layout())), "1A":
        cs 4, lead 1, raw 2420, qb64 3232, qb2 2424;
    /// SLH-DSA-SHAKE-192s indexed signature, 0 lead bytes, `0O##`.
    IndexedSlhDsaShake192sSpec = Some(Ok(IndexedSigCode::SlhDsaShake192s.layout())), "0O":
        cs 4, lead 0, raw 16224, qb64 21636, qb2 16227;
    /// SLH-DSA-SHAKE-128s indexed signature, 1 lead byte (`7856 ≡ 2 mod 3`), `1E##`.
    IndexedSlhDsaShake128sSpec = Some(Ok(IndexedSigCode::SlhDsaShake128s.layout())), "1E":
        cs 4, lead 1, raw 7856, qb64 10480, qb2 7860;
    /// SLH-DSA-SHAKE-256s indexed signature, 1 lead byte (`29792 ≡ 2 mod 3`), `1I##`.
    IndexedSlhDsaShake256sSpec = Some(Ok(IndexedSigCode::SlhDsaShake256s.layout())), "1I":
        cs 4, lead 1, raw 29792, qb64 39728, qb2 29796;
    /// ML-DSA-87 big indexed signature, `2G####`.
    IndexedMlDsa87BigSpec = Some(Ok(IndexedSigCode::MlDsa87Big.layout())), "2G":
        cs 6, lead 0, raw 4627, qb64 6176, qb2 4632;
    /// ML-DSA-65 big indexed signature, `3G######`.
    IndexedMlDsa65BigSpec = Some(Ok(IndexedSigCode::MlDsa65Big.layout())), "3G":
        cs 8, lead 0, raw 3309, qb64 4420, qb2 3315;
    /// ML-DSA-44 big indexed signature, `4A######`.
    IndexedMlDsa44BigSpec = Some(Ok(IndexedSigCode::MlDsa44Big.layout())), "4A":
        cs 8, lead 1, raw 2420, qb64 3236, qb2 2427;
    /// SLH-DSA-SHAKE-192s big indexed signature, `3O######`.
    IndexedSlhDsaShake192sBigSpec = Some(Ok(IndexedSigCode::SlhDsaShake192sBig.layout())), "3O":
        cs 8, lead 0, raw 16224, qb64 21640, qb2 16230;
    /// SLH-DSA-SHAKE-128s big indexed signature, `4E######`.
    IndexedSlhDsaShake128sBigSpec = Some(Ok(IndexedSigCode::SlhDsaShake128sBig.layout())), "4E":
        cs 8, lead 1, raw 7856, qb64 10484, qb2 7863;
    /// SLH-DSA-SHAKE-256s big indexed signature, `4I######`.
    IndexedSlhDsaShake256sBigSpec = Some(Ok(IndexedSigCode::SlhDsaShake256sBig.layout())), "4I":
        cs 8, lead 1, raw 29792, qb64 39732, qb2 29799;
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::disallowed_methods,
    reason = "test assertions use unwrap and panic for clarity"
)]
mod tests {
    use core::str::FromStr;

    use proptest::prelude::*;
    use strum::VariantArray;

    use super::*;

    /// Every fixed layout either code table defines, tagged for diagnostics.
    fn every_table_layout() -> Vec<(&'static str, Layout)> {
        let matter = MatterCode::VARIANTS.iter().filter_map(|code| {
            code.get_sizage()
                .fixed_layout()
                .map(|row| (<&'static str>::from(code), row.unwrap()))
        });
        let indexed = IndexedSigCode::ALL
            .iter()
            .map(|code| (code.as_str(), code.layout()));
        matter.chain(indexed).collect()
    }

    /// Deterministic filler so multi-kilobyte raw values stay cheap to draw.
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

    fn encode_qb64(layout: &Layout, raw: &[u8]) -> Vec<u8> {
        let mut text = vec![b'_'; layout.qb64_chars()];
        layout.write_qb64_body(raw, &mut text).unwrap();
        text
    }

    #[test]
    fn declared_specs_name_their_own_table_rows() {
        for (marker, code_str, raw, qb64) in declared_specs() {
            let layout = if marker.starts_with("Indexed") {
                IndexedSigCode::from_hard(code_str).unwrap().layout()
            } else {
                MatterCode::from_str(code_str)
                    .unwrap()
                    .get_sizage()
                    .fixed_layout()
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(
                (layout.raw_bytes(), layout.qb64_chars()),
                (raw, qb64),
                "{marker} declares {code_str} with sizes its table row does not have"
            );
        }
    }

    #[test]
    fn new_rejects_each_conservation_rule() {
        assert_eq!(Layout::new(0, 0, 32, 44), Err(LayoutError::EmptyCode));
        assert_eq!(Layout::new(4, 3, 32, 48), Err(LayoutError::LeadTooLarge(3)));
        assert_eq!(
            Layout::new(2, 0, 32, 44),
            Err(LayoutError::PadMismatch {
                code_chars: 2,
                residue: 2,
                pad: 1
            })
        );
        assert_eq!(
            Layout::new(1, 0, 32, 45),
            Err(LayoutError::PartialQuadlet(45))
        );
        assert_eq!(
            Layout::new(1, 0, 32, 48),
            Err(LayoutError::BitsNotConserved {
                code_chars: 1,
                lead_bytes: 0,
                raw_bytes: 32,
                qb64_chars: 48
            })
        );
        assert_eq!(Layout::new(4, 1, usize::MAX, 4), Err(LayoutError::Overflow));
        assert_eq!(
            Layout::new(4, 0, usize::MAX - 3, 4),
            Err(LayoutError::Overflow)
        );
    }

    #[test]
    fn implied_recovers_the_raw_size_of_each_lead_class() {
        for (cs, ls, fs, raw) in [
            (1, 0, 44, 32),
            (4, 1, 48, 32),
            (4, 2, 92, 64),
            (2, 0, 6172, 4627),
        ] {
            let layout = Layout::implied(cs, ls, fs).unwrap();
            assert_eq!(layout.raw_bytes(), raw);
            assert_eq!(Layout::new(cs, ls, raw, fs), Ok(layout));
        }
        assert!(matches!(
            Layout::implied(8, 0, 4),
            Err(LayoutError::BitsNotConserved { .. })
        ));
    }

    #[test]
    fn table_covers_every_lead_and_pad_class() {
        let classes: Vec<(usize, usize)> = every_table_layout()
            .iter()
            .map(|(_, layout)| (layout.lead_bytes(), layout.pad_size()))
            .collect();
        for class in [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (2, 0), (2, 2)] {
            assert!(
                classes.contains(&class),
                "no table row has (lead, pad) = {class:?}"
            );
        }
    }

    #[test]
    fn codecs_reject_wrong_span_sizes() {
        let layout = Layout::new(1, 0, 32, 44).unwrap();
        assert_eq!(
            layout.write_qb64_body(&[0; 31], &mut [b'A'; 44]),
            Err(PayloadError::RawLength {
                expected: 32,
                actual: 31
            })
        );
        assert_eq!(
            layout.write_qb64_body(&[0; 32], &mut [b'A'; 43]),
            Err(PayloadError::TextLength {
                expected: 44,
                actual: 43
            })
        );
        assert_eq!(
            layout.decode_qb64_body(&[b'A'; 44]),
            Err(PayloadError::TextLength {
                expected: 43,
                actual: 44
            })
        );
        assert_eq!(
            layout.qb2_raw(&[0; 34]),
            Err(PayloadError::BinaryLength {
                expected: 33,
                actual: 34
            })
        );
        assert_eq!(
            layout.decode_qb64_body(&[b'*'; 43]),
            Err(PayloadError::InvalidBase64)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// T → R, T → B, B → R and B → T agree for every table layout, and
        /// each pad bit and each lead byte is load-bearing in both domains.
        #[test]
        fn every_layout_is_a_canonical_bijection(pick in any::<prop::sample::Index>(), seed in any::<u64>(), flip in any::<prop::sample::Index>()) {
            let layouts = every_table_layout();
            let (name, layout) = layouts[pick.index(layouts.len())];
            let raw = raw_bytes(layout.raw_bytes(), seed);

            let text = encode_qb64(&layout, &raw);
            prop_assert!(text[..layout.code_chars()].iter().all(|&c| c == b'_'), "{name}: code clobbered");
            let body = &text[layout.code_chars()..];
            prop_assert_eq!(layout.decode_qb64_body(body).unwrap(), raw.as_slice());

            let qb2 = B64_NO_PAD.decode(&text).unwrap();
            prop_assert_eq!(qb2.len(), layout.qb2_bytes());
            prop_assert_eq!(layout.qb2_raw(&qb2).unwrap(), &raw[..]);
            prop_assert_eq!(B64_NO_PAD.encode(&qb2).into_bytes(), text.as_slice());

            let pad_bits = 2 * layout.pad_size();
            if pad_bits > 0 {
                let mut forged = qb2.clone();
                forged[layout.code_bytes() - 1] ^= 1 << flip.index(pad_bits);
                prop_assert_eq!(layout.qb2_raw(&forged), Err(PayloadError::NonZeroPadBits));
                let forged_text = B64_NO_PAD.encode(&forged).into_bytes();
                prop_assert_eq!(
                    layout.decode_qb64_body(&forged_text[layout.code_chars()..]),
                    Err(PayloadError::NonZeroPadBits)
                );
            }
            if layout.lead_bytes() > 0 {
                let mut forged = qb2;
                forged[layout.code_bytes() + flip.index(layout.lead_bytes())] ^= 1 << (seed % 8);
                prop_assert_eq!(layout.qb2_raw(&forged), Err(PayloadError::NonZeroLeadBytes));
                let forged_text = B64_NO_PAD.encode(&forged).into_bytes();
                prop_assert_eq!(
                    layout.decode_qb64_body(&forged_text[layout.code_chars()..]),
                    Err(PayloadError::NonZeroLeadBytes)
                );
            }
        }
    }
}
