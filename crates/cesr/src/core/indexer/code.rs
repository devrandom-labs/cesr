use super::xizage::Xizage;
use crate::core::layout::Layout;
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{borrow::ToOwned, string::String};
use thiserror::Error as ThisError;

/// Whether the indexed signature carries both current and prior-next indices.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum IndexMode {
    /// Index appears in both current signing and prior-next key lists.
    Both,
    /// Index for current signing key list only.
    CurrentOnly,
}

/// Error returned when a hard code string is not a recognized indexed signature
/// code.
#[derive(Debug, ThisError, PartialEq, Eq)]
pub enum CodeError {
    /// The hard code string does not match any known indexed signature code.
    #[error("unknown indexed sig code: '{0}'")]
    UnknownCode(String),
}

/// Declares the indexed-signature code table once: the enum, its wire codes,
/// its `Xizage` rows, its index mode, and its small → big promotion. Every
/// row's bit layout is evaluated in a `const` block, so a row that does not
/// conserve bits fails compilation; the raw size is derived from that layout
/// rather than entered by hand.
macro_rules! indexed_sig_codes {
    ($($(#[$doc:meta])* $variant:ident = $hard:literal,
        xizage($hs:literal, $ss:literal, $os:literal, $fs:literal, $ls:literal),
        $mode:ident, $width:tt;)*) => {
        /// The CESR indexed signature codes.
        ///
        /// "Crt" (current-only) variants carry only the signer's index in the
        /// current key list; the others carry a current index and a prior-next
        /// "ondex". "Big" variants use a wider soft field for larger indices.
        ///
        /// ML-DSA rows follow keripy `indexing.py` `IdrDex` at 81712fba
        /// (kswg-cesr-specification PR #190, open). SLH-DSA rows follow
        /// kswg-cesr-specification PR #191 (open) and are provisional.
        #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
        pub enum IndexedSigCode {
            $($(#[$doc])* $variant,)*
        }

        impl IndexedSigCode {
            /// Every indexed signature code, in table order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),*];

            /// Returns the CESR wire code string for this variant.
            #[must_use]
            pub const fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $hard,)*
                }
            }

            /// Parses a hard code string back to the corresponding enum variant.
            ///
            /// # Errors
            ///
            /// Returns [`CodeError::UnknownCode`] if `hard` does not match any
            /// known indexed signature code.
            pub fn from_hard(hard: &str) -> Result<Self, CodeError> {
                match hard {
                    $($hard => Ok(Self::$variant),)*
                    _ => Err(CodeError::UnknownCode(hard.to_owned())),
                }
            }

            /// Returns the [`Xizage`] sizage entry for this code.
            #[must_use]
            pub const fn get_xizage(&self) -> Xizage {
                match self {
                    $(Self::$variant => Xizage::new($hs, $ss, $os, $fs, $ls),)*
                }
            }

            /// The validated bit layout of this code (compile-time evaluated).
            #[must_use]
            pub const fn layout(&self) -> Layout {
                match self {
                    $(Self::$variant => const { Layout::table_row($hs + $ss, $ls, $fs) },)*
                }
            }

            /// Returns the [`IndexMode`] for this code.
            #[must_use]
            pub const fn mode(&self) -> IndexMode {
                match self {
                    $(Self::$variant => IndexMode::$mode,)*
                }
            }

            /// Returns `true` if this is a "big" variant with a wider index field.
            #[must_use]
            pub const fn is_big(&self) -> bool {
                match self {
                    $(Self::$variant => indexed_sig_codes!(@is_big $width),)*
                }
            }

            /// The big variant a small code promotes to, or `self` when big.
            const fn big_twin(self) -> Self {
                match self {
                    $(Self::$variant => indexed_sig_codes!(@twin $variant $width),)*
                }
            }
        }
    };
    (@is_big Big) => { true };
    (@is_big ($big:ident)) => { false };
    (@twin $variant:ident Big) => { Self::$variant };
    (@twin $variant:ident ($big:ident)) => { Self::$big };
}

indexed_sig_codes! {
    /// Ed25519 indexed signature — `"A"`
    Ed25519 = "A", xizage(1, 1, 0, 88, 0), Both, (Ed25519Big);
    /// Ed25519 current-only indexed signature — `"B"`
    Ed25519Crt = "B", xizage(1, 1, 0, 88, 0), CurrentOnly, (Ed25519BigCrt);
    /// ECDSA secp256k1 indexed signature — `"C"`
    ECDSA256k1 = "C", xizage(1, 1, 0, 88, 0), Both, (ECDSA256k1Big);
    /// ECDSA secp256k1 current-only indexed signature — `"D"`
    ECDSA256k1Crt = "D", xizage(1, 1, 0, 88, 0), CurrentOnly, (ECDSA256k1BigCrt);
    /// ECDSA P-256 indexed signature — `"E"`
    ECDSA256r1 = "E", xizage(1, 1, 0, 88, 0), Both, (ECDSA256r1Big);
    /// ECDSA P-256 current-only indexed signature — `"F"`
    ECDSA256r1Crt = "F", xizage(1, 1, 0, 88, 0), CurrentOnly, (ECDSA256r1BigCrt);
    /// ML-DSA-87 indexed signature — `"G"` (4627 B, 0 lead bytes)
    MlDsa87 = "G", xizage(1, 1, 0, 6172, 0), Both, (MlDsa87Big);
    /// ML-DSA-87 current-only indexed signature — `"H"`
    MlDsa87Crt = "H", xizage(1, 1, 0, 6172, 0), CurrentOnly, (MlDsa87BigCrt);
    /// Ed448 indexed signature — `"0A"`
    Ed448 = "0A", xizage(2, 2, 1, 156, 0), Both, (Ed448Big);
    /// Ed448 current-only indexed signature — `"0B"`
    Ed448Crt = "0B", xizage(2, 2, 1, 156, 0), CurrentOnly, (Ed448BigCrt);
    /// ML-DSA-65 indexed signature — `"0G"` (3309 B, 0 lead bytes)
    MlDsa65 = "0G", xizage(2, 2, 1, 4416, 0), Both, (MlDsa65Big);
    /// ML-DSA-65 current-only indexed signature — `"0H"`
    MlDsa65Crt = "0H", xizage(2, 2, 1, 4416, 0), CurrentOnly, (MlDsa65BigCrt);
    /// SLH-DSA-SHAKE-192s indexed signature — `"0O"` (16224 B, 0 lead bytes)
    SlhDsaShake192s = "0O", xizage(2, 2, 1, 21636, 0), Both, (SlhDsaShake192sBig);
    /// SLH-DSA-SHAKE-192s current-only indexed signature — `"0P"`
    SlhDsaShake192sCrt = "0P", xizage(2, 2, 1, 21636, 0), CurrentOnly, (SlhDsaShake192sBigCrt);
    /// ML-DSA-44 indexed signature — `"1A"` (2420 B, 1 lead byte)
    MlDsa44 = "1A", xizage(2, 2, 1, 3232, 1), Both, (MlDsa44Big);
    /// ML-DSA-44 current-only indexed signature — `"1B"`
    MlDsa44Crt = "1B", xizage(2, 2, 1, 3232, 1), CurrentOnly, (MlDsa44BigCrt);
    /// SLH-DSA-SHAKE-128s indexed signature — `"1E"` (7856 B, 1 lead byte)
    SlhDsaShake128s = "1E", xizage(2, 2, 1, 10480, 1), Both, (SlhDsaShake128sBig);
    /// SLH-DSA-SHAKE-128s current-only indexed signature — `"1F"`
    SlhDsaShake128sCrt = "1F", xizage(2, 2, 1, 10480, 1), CurrentOnly, (SlhDsaShake128sBigCrt);
    /// SLH-DSA-SHAKE-256s indexed signature — `"1I"` (29792 B, 1 lead byte)
    SlhDsaShake256s = "1I", xizage(2, 2, 1, 39728, 1), Both, (SlhDsaShake256sBig);
    /// SLH-DSA-SHAKE-256s current-only indexed signature — `"1J"`
    SlhDsaShake256sCrt = "1J", xizage(2, 2, 1, 39728, 1), CurrentOnly, (SlhDsaShake256sBigCrt);
    /// Ed25519 big indexed signature — `"2A"`
    Ed25519Big = "2A", xizage(2, 4, 2, 92, 0), Both, Big;
    /// Ed25519 big current-only indexed signature — `"2B"`
    Ed25519BigCrt = "2B", xizage(2, 4, 2, 92, 0), CurrentOnly, Big;
    /// ECDSA secp256k1 big indexed signature — `"2C"`
    ECDSA256k1Big = "2C", xizage(2, 4, 2, 92, 0), Both, Big;
    /// ECDSA secp256k1 big current-only indexed signature — `"2D"`
    ECDSA256k1BigCrt = "2D", xizage(2, 4, 2, 92, 0), CurrentOnly, Big;
    /// ECDSA P-256 big indexed signature — `"2E"`
    ECDSA256r1Big = "2E", xizage(2, 4, 2, 92, 0), Both, Big;
    /// ECDSA P-256 big current-only indexed signature — `"2F"`
    ECDSA256r1BigCrt = "2F", xizage(2, 4, 2, 92, 0), CurrentOnly, Big;
    /// ML-DSA-87 big indexed signature — `"2G"`
    MlDsa87Big = "2G", xizage(2, 4, 2, 6176, 0), Both, Big;
    /// ML-DSA-87 big current-only indexed signature — `"2H"`
    MlDsa87BigCrt = "2H", xizage(2, 4, 2, 6176, 0), CurrentOnly, Big;
    /// Ed448 big indexed signature — `"3A"`
    Ed448Big = "3A", xizage(2, 6, 3, 160, 0), Both, Big;
    /// Ed448 big current-only indexed signature — `"3B"`
    Ed448BigCrt = "3B", xizage(2, 6, 3, 160, 0), CurrentOnly, Big;
    /// ML-DSA-65 big indexed signature — `"3G"`
    MlDsa65Big = "3G", xizage(2, 6, 3, 4420, 0), Both, Big;
    /// ML-DSA-65 big current-only indexed signature — `"3H"`
    MlDsa65BigCrt = "3H", xizage(2, 6, 3, 4420, 0), CurrentOnly, Big;
    /// SLH-DSA-SHAKE-192s big indexed signature — `"3O"`
    SlhDsaShake192sBig = "3O", xizage(2, 6, 3, 21640, 0), Both, Big;
    /// SLH-DSA-SHAKE-192s big current-only indexed signature — `"3P"`
    SlhDsaShake192sBigCrt = "3P", xizage(2, 6, 3, 21640, 0), CurrentOnly, Big;
    /// ML-DSA-44 big indexed signature — `"4A"`
    MlDsa44Big = "4A", xizage(2, 6, 3, 3236, 1), Both, Big;
    /// ML-DSA-44 big current-only indexed signature — `"4B"`
    MlDsa44BigCrt = "4B", xizage(2, 6, 3, 3236, 1), CurrentOnly, Big;
    /// SLH-DSA-SHAKE-128s big indexed signature — `"4E"`
    SlhDsaShake128sBig = "4E", xizage(2, 6, 3, 10484, 1), Both, Big;
    /// SLH-DSA-SHAKE-128s big current-only indexed signature — `"4F"`
    SlhDsaShake128sBigCrt = "4F", xizage(2, 6, 3, 10484, 1), CurrentOnly, Big;
    /// SLH-DSA-SHAKE-256s big indexed signature — `"4I"`
    SlhDsaShake256sBig = "4I", xizage(2, 6, 3, 39732, 1), Both, Big;
    /// SLH-DSA-SHAKE-256s big current-only indexed signature — `"4J"`
    SlhDsaShake256sBigCrt = "4J", xizage(2, 6, 3, 39732, 1), CurrentOnly, Big;
}

impl IndexedSigCode {
    /// Returns the raw signature size in bytes, derived from the code's
    /// validated [`Layout`] (the same for small and big variants).
    #[must_use]
    pub const fn raw_size(&self) -> usize {
        self.layout().raw_bytes()
    }

    /// Returns the maximum index value this code can encode.
    ///
    /// Formula: `64^(ss - os) - 1` where `ss` is the soft size and `os` is the
    /// ondex size from the sizage table.
    #[must_use]
    #[allow(clippy::as_conversions, reason = "From::from() is not const-stable")]
    pub const fn max_index(&self) -> u32 {
        let xizage = self.get_xizage();
        let exp = (xizage.ss - xizage.os) as u32;
        64u32.pow(exp) - 1
    }

    /// Returns the maximum ondex (other-index) value, or `None` for
    /// current-only codes.
    ///
    /// For `Both`-mode codes with `os > 0`: `64^os - 1`.
    /// For `Both`-mode codes with `os == 0` (small codes): the ondex must equal
    /// the index, so the max ondex equals `max_index()`.
    #[must_use]
    #[allow(clippy::as_conversions, reason = "From::from() is not const-stable")]
    pub const fn max_ondex(&self) -> Option<u32> {
        match self.mode() {
            IndexMode::CurrentOnly => None,
            IndexMode::Both => {
                let os = self.get_xizage().os as u32;
                if os == 0 {
                    Some(self.max_index())
                } else {
                    Some(64u32.pow(os) - 1)
                }
            }
        }
    }

    /// Auto-upgrades a small code to its big counterpart if `index` exceeds the
    /// small code's maximum index capacity.
    ///
    /// If the code is already big, or if `index` fits in the small code, returns
    /// `self` unchanged.
    #[must_use]
    pub const fn for_index(self, index: u32) -> Self {
        if index <= self.max_index() {
            return self;
        }
        self.big_twin()
    }
}

/// Forces const evaluation of every row's layout, so a row that does not
/// conserve bits cannot hide in a match arm no caller takes.
const _: () = {
    let mut i = 0;
    while i < IndexedSigCode::ALL.len() {
        assert!(IndexedSigCode::ALL[i].layout().qb64_chars() > 0);
        i += 1;
    }
};

/// Maps the first character of a CESR code to the hard (stable) size in
/// characters.
///
/// Returns `None` if the character is not a valid CESR code lead.
#[must_use]
pub const fn hardage(c: char) -> Option<usize> {
    match c {
        'A'..='Z' | 'a'..='z' => Some(1),
        '0'..='4' => Some(2),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    // ── as_str / from_hard roundtrip ─────────────────────────────────────

    #[rstest]
    #[case(IndexedSigCode::Ed25519, "A")]
    #[case(IndexedSigCode::Ed25519Crt, "B")]
    #[case(IndexedSigCode::ECDSA256k1, "C")]
    #[case(IndexedSigCode::ECDSA256k1Crt, "D")]
    #[case(IndexedSigCode::ECDSA256r1, "E")]
    #[case(IndexedSigCode::ECDSA256r1Crt, "F")]
    #[case(IndexedSigCode::Ed448, "0A")]
    #[case(IndexedSigCode::Ed448Crt, "0B")]
    #[case(IndexedSigCode::Ed25519Big, "2A")]
    #[case(IndexedSigCode::Ed25519BigCrt, "2B")]
    #[case(IndexedSigCode::ECDSA256k1Big, "2C")]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, "2D")]
    #[case(IndexedSigCode::ECDSA256r1Big, "2E")]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, "2F")]
    #[case(IndexedSigCode::Ed448Big, "3A")]
    #[case(IndexedSigCode::Ed448BigCrt, "3B")]
    fn as_str_values(#[case] code: IndexedSigCode, #[case] expected: &str) {
        assert_eq!(code.as_str(), expected);
    }

    #[rstest]
    #[case(IndexedSigCode::Ed25519, "A")]
    #[case(IndexedSigCode::Ed25519Crt, "B")]
    #[case(IndexedSigCode::ECDSA256k1, "C")]
    #[case(IndexedSigCode::ECDSA256k1Crt, "D")]
    #[case(IndexedSigCode::ECDSA256r1, "E")]
    #[case(IndexedSigCode::ECDSA256r1Crt, "F")]
    #[case(IndexedSigCode::Ed448, "0A")]
    #[case(IndexedSigCode::Ed448Crt, "0B")]
    #[case(IndexedSigCode::Ed25519Big, "2A")]
    #[case(IndexedSigCode::Ed25519BigCrt, "2B")]
    #[case(IndexedSigCode::ECDSA256k1Big, "2C")]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, "2D")]
    #[case(IndexedSigCode::ECDSA256r1Big, "2E")]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, "2F")]
    #[case(IndexedSigCode::Ed448Big, "3A")]
    #[case(IndexedSigCode::Ed448BigCrt, "3B")]
    fn from_hard_roundtrip(#[case] code: IndexedSigCode, #[case] wire: &str) {
        assert_eq!(IndexedSigCode::from_hard(wire).unwrap(), code);
        assert_eq!(IndexedSigCode::from_hard(code.as_str()).unwrap(), code);
    }

    #[rstest]
    #[case("Z")]
    #[case("0Z")]
    #[case("XX")]
    #[case("")]
    fn from_hard_unknown(#[case] bad: &str) {
        assert!(IndexedSigCode::from_hard(bad).is_err());
        let err = IndexedSigCode::from_hard(bad).unwrap_err();
        assert_eq!(err, CodeError::UnknownCode(bad.to_owned()));
    }

    // ── get_xizage ──────────────────────────────────────────────────────

    #[rstest]
    #[case(IndexedSigCode::Ed25519, Xizage::new(1, 1, 0, 88, 0))]
    #[case(IndexedSigCode::Ed25519Crt, Xizage::new(1, 1, 0, 88, 0))]
    #[case(IndexedSigCode::ECDSA256k1, Xizage::new(1, 1, 0, 88, 0))]
    #[case(IndexedSigCode::ECDSA256k1Crt, Xizage::new(1, 1, 0, 88, 0))]
    #[case(IndexedSigCode::ECDSA256r1, Xizage::new(1, 1, 0, 88, 0))]
    #[case(IndexedSigCode::ECDSA256r1Crt, Xizage::new(1, 1, 0, 88, 0))]
    #[case(IndexedSigCode::Ed448, Xizage::new(2, 2, 1, 156, 0))]
    #[case(IndexedSigCode::Ed448Crt, Xizage::new(2, 2, 1, 156, 0))]
    #[case(IndexedSigCode::Ed25519Big, Xizage::new(2, 4, 2, 92, 0))]
    #[case(IndexedSigCode::Ed25519BigCrt, Xizage::new(2, 4, 2, 92, 0))]
    #[case(IndexedSigCode::ECDSA256k1Big, Xizage::new(2, 4, 2, 92, 0))]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, Xizage::new(2, 4, 2, 92, 0))]
    #[case(IndexedSigCode::ECDSA256r1Big, Xizage::new(2, 4, 2, 92, 0))]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, Xizage::new(2, 4, 2, 92, 0))]
    #[case(IndexedSigCode::Ed448Big, Xizage::new(2, 6, 3, 160, 0))]
    #[case(IndexedSigCode::Ed448BigCrt, Xizage::new(2, 6, 3, 160, 0))]
    fn xizage_values(#[case] code: IndexedSigCode, #[case] expected: Xizage) {
        assert_eq!(code.get_xizage(), expected);
    }

    // ── mode ────────────────────────────────────────────────────────────

    #[rstest]
    #[case(IndexedSigCode::Ed25519, IndexMode::Both)]
    #[case(IndexedSigCode::Ed25519Crt, IndexMode::CurrentOnly)]
    #[case(IndexedSigCode::ECDSA256k1, IndexMode::Both)]
    #[case(IndexedSigCode::ECDSA256k1Crt, IndexMode::CurrentOnly)]
    #[case(IndexedSigCode::ECDSA256r1, IndexMode::Both)]
    #[case(IndexedSigCode::ECDSA256r1Crt, IndexMode::CurrentOnly)]
    #[case(IndexedSigCode::Ed448, IndexMode::Both)]
    #[case(IndexedSigCode::Ed448Crt, IndexMode::CurrentOnly)]
    #[case(IndexedSigCode::Ed25519Big, IndexMode::Both)]
    #[case(IndexedSigCode::Ed25519BigCrt, IndexMode::CurrentOnly)]
    #[case(IndexedSigCode::ECDSA256k1Big, IndexMode::Both)]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, IndexMode::CurrentOnly)]
    #[case(IndexedSigCode::ECDSA256r1Big, IndexMode::Both)]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, IndexMode::CurrentOnly)]
    #[case(IndexedSigCode::Ed448Big, IndexMode::Both)]
    #[case(IndexedSigCode::Ed448BigCrt, IndexMode::CurrentOnly)]
    fn mode_values(#[case] code: IndexedSigCode, #[case] expected: IndexMode) {
        assert_eq!(code.mode(), expected);
    }

    // ── is_big ──────────────────────────────────────────────────────────

    #[rstest]
    #[case(IndexedSigCode::Ed25519, false)]
    #[case(IndexedSigCode::Ed25519Crt, false)]
    #[case(IndexedSigCode::ECDSA256k1, false)]
    #[case(IndexedSigCode::ECDSA256k1Crt, false)]
    #[case(IndexedSigCode::ECDSA256r1, false)]
    #[case(IndexedSigCode::ECDSA256r1Crt, false)]
    #[case(IndexedSigCode::Ed448, false)]
    #[case(IndexedSigCode::Ed448Crt, false)]
    #[case(IndexedSigCode::Ed25519Big, true)]
    #[case(IndexedSigCode::Ed25519BigCrt, true)]
    #[case(IndexedSigCode::ECDSA256k1Big, true)]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, true)]
    #[case(IndexedSigCode::ECDSA256r1Big, true)]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, true)]
    #[case(IndexedSigCode::Ed448Big, true)]
    #[case(IndexedSigCode::Ed448BigCrt, true)]
    fn is_big_values(#[case] code: IndexedSigCode, #[case] expected: bool) {
        assert_eq!(code.is_big(), expected);
    }

    // ── raw_size ────────────────────────────────────────────────────────

    #[rstest]
    #[case(IndexedSigCode::Ed25519, 64)]
    #[case(IndexedSigCode::Ed25519Crt, 64)]
    #[case(IndexedSigCode::ECDSA256k1, 64)]
    #[case(IndexedSigCode::ECDSA256k1Crt, 64)]
    #[case(IndexedSigCode::ECDSA256r1, 64)]
    #[case(IndexedSigCode::ECDSA256r1Crt, 64)]
    #[case(IndexedSigCode::Ed448, 114)]
    #[case(IndexedSigCode::Ed448Crt, 114)]
    #[case(IndexedSigCode::Ed25519Big, 64)]
    #[case(IndexedSigCode::Ed25519BigCrt, 64)]
    #[case(IndexedSigCode::ECDSA256k1Big, 64)]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, 64)]
    #[case(IndexedSigCode::ECDSA256r1Big, 64)]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, 64)]
    #[case(IndexedSigCode::Ed448Big, 114)]
    #[case(IndexedSigCode::Ed448BigCrt, 114)]
    fn raw_size_values(#[case] code: IndexedSigCode, #[case] expected: usize) {
        assert_eq!(code.raw_size(), expected);
    }

    // ── max_index ───────────────────────────────────────────────────────

    #[rstest]
    // Small codes: ss=1, os=0 => 64^1 - 1 = 63
    #[case(IndexedSigCode::Ed25519, 63)]
    #[case(IndexedSigCode::Ed25519Crt, 63)]
    #[case(IndexedSigCode::ECDSA256k1, 63)]
    #[case(IndexedSigCode::ECDSA256k1Crt, 63)]
    #[case(IndexedSigCode::ECDSA256r1, 63)]
    #[case(IndexedSigCode::ECDSA256r1Crt, 63)]
    // Small Ed448: ss=2, os=1 => 64^1 - 1 = 63
    #[case(IndexedSigCode::Ed448, 63)]
    #[case(IndexedSigCode::Ed448Crt, 63)]
    // Big Ed25519/ECDSA: ss=4, os=2 => 64^2 - 1 = 4095
    #[case(IndexedSigCode::Ed25519Big, 4095)]
    #[case(IndexedSigCode::Ed25519BigCrt, 4095)]
    #[case(IndexedSigCode::ECDSA256k1Big, 4095)]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, 4095)]
    #[case(IndexedSigCode::ECDSA256r1Big, 4095)]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, 4095)]
    // Big Ed448: ss=6, os=3 => 64^3 - 1 = 262_143
    #[case(IndexedSigCode::Ed448Big, 262_143)]
    #[case(IndexedSigCode::Ed448BigCrt, 262_143)]
    fn max_index_values(#[case] code: IndexedSigCode, #[case] expected: u32) {
        assert_eq!(code.max_index(), expected);
    }

    // ── max_ondex ───────────────────────────────────────────────────────

    #[rstest]
    // Small Both (os=0): ondex must equal index, so max_ondex = max_index = 63
    #[case(IndexedSigCode::Ed25519, Some(63))]
    #[case(IndexedSigCode::ECDSA256k1, Some(63))]
    #[case(IndexedSigCode::ECDSA256r1, Some(63))]
    // Small CurrentOnly: None
    #[case(IndexedSigCode::Ed25519Crt, None)]
    #[case(IndexedSigCode::ECDSA256k1Crt, None)]
    #[case(IndexedSigCode::ECDSA256r1Crt, None)]
    // Small Ed448 Both (os=1): 64^1 - 1 = 63
    #[case(IndexedSigCode::Ed448, Some(63))]
    #[case(IndexedSigCode::Ed448Crt, None)]
    // Big Both Ed25519/ECDSA (os=2): 64^2 - 1 = 4095
    #[case(IndexedSigCode::Ed25519Big, Some(4095))]
    #[case(IndexedSigCode::Ed25519BigCrt, None)]
    #[case(IndexedSigCode::ECDSA256k1Big, Some(4095))]
    #[case(IndexedSigCode::ECDSA256k1BigCrt, None)]
    #[case(IndexedSigCode::ECDSA256r1Big, Some(4095))]
    #[case(IndexedSigCode::ECDSA256r1BigCrt, None)]
    // Big Ed448 Both (os=3): 64^3 - 1 = 262_143
    #[case(IndexedSigCode::Ed448Big, Some(262_143))]
    #[case(IndexedSigCode::Ed448BigCrt, None)]
    fn max_ondex_values(#[case] code: IndexedSigCode, #[case] expected: Option<u32>) {
        assert_eq!(code.max_ondex(), expected);
    }

    // ── for_index ───────────────────────────────────────────────────────

    #[rstest]
    // Index fits in small code: no upgrade
    #[case(IndexedSigCode::Ed25519, 0, IndexedSigCode::Ed25519)]
    #[case(IndexedSigCode::Ed25519, 63, IndexedSigCode::Ed25519)]
    #[case(IndexedSigCode::Ed25519Crt, 63, IndexedSigCode::Ed25519Crt)]
    #[case(IndexedSigCode::ECDSA256k1, 0, IndexedSigCode::ECDSA256k1)]
    #[case(IndexedSigCode::ECDSA256r1, 63, IndexedSigCode::ECDSA256r1)]
    #[case(IndexedSigCode::Ed448, 63, IndexedSigCode::Ed448)]
    // Index exceeds small max: auto-upgrade
    #[case(IndexedSigCode::Ed25519, 64, IndexedSigCode::Ed25519Big)]
    #[case(IndexedSigCode::Ed25519Crt, 64, IndexedSigCode::Ed25519BigCrt)]
    #[case(IndexedSigCode::ECDSA256k1, 100, IndexedSigCode::ECDSA256k1Big)]
    #[case(IndexedSigCode::ECDSA256k1Crt, 100, IndexedSigCode::ECDSA256k1BigCrt)]
    #[case(IndexedSigCode::ECDSA256r1, 200, IndexedSigCode::ECDSA256r1Big)]
    #[case(IndexedSigCode::ECDSA256r1Crt, 200, IndexedSigCode::ECDSA256r1BigCrt)]
    #[case(IndexedSigCode::Ed448, 64, IndexedSigCode::Ed448Big)]
    #[case(IndexedSigCode::Ed448Crt, 64, IndexedSigCode::Ed448BigCrt)]
    // Already big: no change
    #[case(IndexedSigCode::Ed25519Big, 0, IndexedSigCode::Ed25519Big)]
    #[case(IndexedSigCode::Ed25519Big, 4095, IndexedSigCode::Ed25519Big)]
    #[case(IndexedSigCode::Ed448Big, 262_143, IndexedSigCode::Ed448Big)]
    fn for_index_values(
        #[case] code: IndexedSigCode,
        #[case] index: u32,
        #[case] expected: IndexedSigCode,
    ) {
        assert_eq!(code.for_index(index), expected);
    }

    // ── hardage ─────────────────────────────────────────────────────────

    #[rstest]
    #[case('A', Some(1))]
    #[case('Z', Some(1))]
    #[case('a', Some(1))]
    #[case('z', Some(1))]
    #[case('M', Some(1))]
    #[case('0', Some(2))]
    #[case('1', Some(2))]
    #[case('2', Some(2))]
    #[case('3', Some(2))]
    #[case('4', Some(2))]
    #[case('5', None)]
    #[case('9', None)]
    #[case('-', None)]
    #[case('_', None)]
    #[case(' ', None)]
    fn hardage_values(#[case] c: char, #[case] expected: Option<usize>) {
        assert_eq!(hardage(c), expected);
    }

    // ── for_index preserves mode ────────────────────────────────────────

    #[test]
    fn for_index_preserves_mode() {
        // Both stays Both
        assert_eq!(
            IndexedSigCode::Ed25519.for_index(64).mode(),
            IndexMode::Both
        );
        // CurrentOnly stays CurrentOnly
        assert_eq!(
            IndexedSigCode::Ed25519Crt.for_index(64).mode(),
            IndexMode::CurrentOnly,
        );
    }

    // ── for_index preserves raw_size ────────────────────────────────────

    #[test]
    fn for_index_preserves_raw_size() {
        assert_eq!(
            IndexedSigCode::Ed25519.for_index(64).raw_size(),
            IndexedSigCode::Ed25519.raw_size(),
        );
        assert_eq!(
            IndexedSigCode::Ed448.for_index(64).raw_size(),
            IndexedSigCode::Ed448.raw_size(),
        );
    }
}
