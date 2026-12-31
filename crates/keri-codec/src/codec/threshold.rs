//! The threshold wire grammar — `kt`/`nt` (signing threshold) and `bt`
//! (witness count), both directions.
//!
//! The wire form of a threshold is (value, [`ThresholdForm`]): keripy's
//! `intive=True` emits bare integers, the default emits quoted lowercase
//! hex, and weighted thresholds are always arrays. The form is carried by
//! the der-style context wrappers [`ThresholdField`]/[`CountField`] on the
//! encode side and recovered structurally on the decode side
//! ([`ParsedTholder`]/[`ParsedCount`] preserve which spelling was read).

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{format, string::String, vec, vec::Vec};

use cesr::core::matter::error::ValidationError;

use crate::codec::field::{Field, FromWire};
use crate::codec::scanner::Scanner;
use crate::codec::{Decode, Encode, JsonWriter};
use crate::error::{BuilderError, CodecError, DeserializeError};
use keri_events::{SigningThreshold, ThresholdForm, Toad, Weight, WeightedThreshold};

/// Public codec for standalone `kt`/`nt` signing thresholds and `bt` witness
/// thresholds (`Toad`) in both hex-string and integer wire forms.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThresholdCodec;

impl ThresholdCodec {
    /// Encode a [`SigningThreshold`] in `form` (`HexString` or `Integer`).
    ///
    /// # Errors
    ///
    /// Returns [`BuilderError::IntegerFormOverflow`] when `threshold` is a
    /// simple threshold exceeding `u32::MAX` under [`ThresholdForm::Integer`].
    pub fn encode_signing(
        threshold: &SigningThreshold,
        form: ThresholdForm,
    ) -> Result<Vec<u8>, CodecError> {
        if let (SigningThreshold::Simple(value), ThresholdForm::Integer) = (threshold, form)
            && u32::try_from(*value).is_err()
        {
            return Err(BuilderError::IntegerFormOverflow { value: *value }.into());
        }
        let mut out = Vec::new();
        ThresholdField { threshold, form }.encode(&mut out);
        Ok(out)
    }

    /// Decode a [`SigningThreshold`] from its exact canonical JSON wire bytes,
    /// rejecting any trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] on non-canonical JSON, trailing bytes, malformed
    /// hex/decimal numbers, or out-of-range weight fractions.
    pub fn decode_signing(raw: &[u8]) -> Result<SigningThreshold, CodecError> {
        let mut sc = Scanner::new(raw);
        let parsed = ParsedTholder::decode(&mut sc)?;
        sc.finish()?;
        Ok(Field::new("kt", &parsed).decode()?)
    }

    /// Encode a witness threshold ([`Toad`]) in `form` (`HexString` or `Integer`).
    #[must_use]
    pub fn encode_toad(toad: Toad, form: ThresholdForm) -> Vec<u8> {
        let mut out = Vec::new();
        CountField { toad, form }.encode(&mut out);
        out
    }

    /// Decode a witness threshold ([`Toad`]) from its exact canonical JSON wire
    /// bytes, rejecting values above `u32::MAX` or trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] on non-canonical JSON, trailing bytes, or values
    /// outside `0..=u32::MAX`.
    pub fn decode_toad(raw: &[u8]) -> Result<Toad, CodecError> {
        let mut sc = Scanner::new(raw);
        let parsed = ParsedCount::decode(&mut sc)?;
        sc.finish()?;
        let count: u32 = Field::new("bt", &parsed).decode()?;
        Ok(Toad::from_wire(count))
    }
}

/// A `kt`/`nt` threshold value as it appears on the wire.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) enum ParsedTholder<'a> {
    /// Hex string form, e.g. `"1"`, `"a"`.
    Hex(&'a str),
    /// keripy `intive=True` integer form, e.g. `1`.
    Number(&'a str),
    /// Weighted clauses; a flat array is normalized to a single clause.
    Weighted(Vec<Vec<&'a str>>),
}

/// A `bt` witness-threshold value as it appears on the wire.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) enum ParsedCount<'a> {
    /// Hex string form.
    Hex(&'a str),
    /// keripy `intive=True` integer form.
    Number(&'a str),
}

/// The wire form of a `kt`/`nt` field: a threshold plus its rendered form.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct ThresholdField<'a> {
    /// The threshold value.
    pub(crate) threshold: &'a SigningThreshold,
    /// Hex-string or bare-integer spelling.
    pub(crate) form: ThresholdForm,
}

impl Encode for ThresholdField<'_> {
    /// A simple threshold renders as a quoted hex string under
    /// [`ThresholdForm::HexString`] or as bare ASCII decimal (no quotes)
    /// under [`ThresholdForm::Integer`]; single weighted clauses are
    /// flattened and multiple clauses nested, always as an array regardless
    /// of form. An integer-form value is guaranteed `<= u32::MAX` by the
    /// parse/build validation
    /// ([`crate::error::BuilderError::MixedThresholdForms`]/[`crate::error::BuilderError::IntegerFormOverflow`]);
    /// the `debug_assert` documents that invariant without silently capping.
    fn encode(&self, out: &mut Vec<u8>) {
        match self.threshold {
            SigningThreshold::Simple(n) => match self.form {
                ThresholdForm::HexString => JsonWriter::write_str(out, &format!("{n:x}")),
                ThresholdForm::Integer => {
                    debug_assert!(
                        u32::try_from(*n).is_ok(),
                        "integer-form threshold exceeds keripy MaxIntThold"
                    );
                    out.extend_from_slice(format!("{n}").as_bytes());
                }
            },
            SigningThreshold::Weighted(w) => {
                let mut clauses = w.clauses();
                match (clauses.next(), clauses.next()) {
                    (Some(single), None) => Self::weight_clause(out, single),
                    (Some(first), Some(second)) => {
                        out.push(b'[');
                        Self::weight_clause(out, first);
                        out.push(b',');
                        Self::weight_clause(out, second);
                        for clause in clauses {
                            out.push(b',');
                            Self::weight_clause(out, clause);
                        }
                        out.push(b']');
                    }
                    (None, _) => out.extend_from_slice(b"[]"),
                }
            }
        }
    }
}

/// The wire form of a `bt` field: the witness threshold plus its form.
#[allow(
    clippy::redundant_pub_crate,
    reason = "pub(crate) is intentional — the enclosing module is crate-internal and `unreachable_pub` denies plain `pub`"
)]
pub(crate) struct CountField {
    /// The witness threshold.
    pub(crate) toad: Toad,
    /// Hex-string or bare-integer spelling.
    pub(crate) form: ThresholdForm,
}

impl Encode for CountField {
    /// A quoted lowercase-hex string under [`ThresholdForm::HexString`],
    /// bare ASCII decimal (no quotes) under [`ThresholdForm::Integer`].
    /// `Toad` is a `u32`, so the integer always fits.
    fn encode(&self, out: &mut Vec<u8>) {
        match self.form {
            ThresholdForm::HexString => {
                JsonWriter::write_str(out, &format!("{:x}", self.toad.value()));
            }
            ThresholdForm::Integer => {
                out.extend_from_slice(format!("{}", self.toad.value()).as_bytes());
            }
        }
    }
}

impl ThresholdField<'_> {
    /// Render one weight fraction the way keripy's `Tholder.sith` does: whole
    /// values collapse to their integer string (`0`, `1`), everything else stays
    /// `num/den` unreduced, so the wire spelling survives a round trip.
    fn weight_to_string(weight: Weight) -> String {
        let (num, den) = (weight.numerator(), weight.denominator().get());
        if num == 0 {
            String::from("0")
        } else if num == den {
            String::from("1")
        } else {
            format!("{num}/{den}")
        }
    }

    fn weight_clause(buf: &mut Vec<u8>, clause: &[Weight]) {
        buf.push(b'[');
        for (idx, weight) in clause.iter().enumerate() {
            if idx > 0 {
                buf.push(b',');
            }
            JsonWriter::write_str(buf, &Self::weight_to_string(*weight));
        }
        buf.push(b']');
    }
}

impl<'a> Decode<'a> for ParsedTholder<'a> {
    fn decode(sc: &mut Scanner<'a>) -> Result<Self, CodecError> {
        match sc.peek() {
            Some(b'"') => Ok(ParsedTholder::Hex(sc.string()?.value)),
            Some(b'0'..=b'9') => Ok(ParsedTholder::Number(sc.integer()?)),
            Some(b'[') => Self::weighted(sc),
            _ => Err(sc
                .err("threshold (hex string, integer, or weighted array)")
                .into()),
        }
    }
}

impl<'a> ParsedTholder<'a> {
    fn weighted(sc: &mut Scanner<'a>) -> Result<Self, CodecError> {
        sc.expect("[")?;
        if sc.take_lit("]")? {
            return Ok(ParsedTholder::Weighted(Vec::new()));
        }
        match sc.peek() {
            Some(b'"') => {
                let clause = sc.tail_list(|s| s.string().map(|sp| sp.value))?;
                Ok(ParsedTholder::Weighted(vec![clause]))
            }
            Some(b'[') => {
                let clauses = sc.tail_list(Scanner::string_array)?;
                Ok(ParsedTholder::Weighted(clauses))
            }
            _ => Err(sc.err("weight fraction string or clause array").into()),
        }
    }
}

impl<'a> Decode<'a> for ParsedCount<'a> {
    fn decode(sc: &mut Scanner<'a>) -> Result<Self, CodecError> {
        match sc.peek() {
            Some(b'"') => Ok(ParsedCount::Hex(sc.string()?.value)),
            Some(b'0'..=b'9') => Ok(ParsedCount::Number(sc.integer()?)),
            _ => Err(sc.err("count (hex string or integer)").into()),
        }
    }
}

// The kt/nt lift (was `tholder_from_parsed` + `parse_weight`); weighted
// clauses reuse `WeightedThreshold::from_nested`'s own well-formedness check
// (weight count <= u32::MAX), so only the per-weight parse is done here.
impl<'a> FromWire<&'a ParsedTholder<'a>> for SigningThreshold {
    fn from_wire(field: &'static str, t: &'a ParsedTholder<'a>) -> Result<Self, DeserializeError> {
        match t {
            ParsedTholder::Hex(s) => Ok(Self::Simple(
                u64::from_str_radix(s, 16).map_err(|_err| threshold_num_err(field, s))?,
            )),
            ParsedTholder::Number(s) => Ok(Self::Simple(
                s.parse::<u64>()
                    .map_err(|_err| threshold_num_err(field, s))?,
            )),
            ParsedTholder::Weighted(clauses) => {
                let nested: Vec<Vec<Weight>> = clauses
                    .iter()
                    .map(|clause| clause.iter().map(|w| parse_weight(field, w)).collect())
                    .collect::<Result<_, DeserializeError>>()?;
                WeightedThreshold::from_nested(nested)
                    .map(Self::Weighted)
                    .map_err(|source| DeserializeError::ThresholdOutOfRange { field, source })
            }
        }
    }
}

// The bt lift (was `witness_threshold_wire`): bare u32, no witness-count
// context — `build_*` wraps the result with `Toad::exact`/`Toad::from_wire`.
impl<'a> FromWire<&'a ParsedCount<'a>> for u32 {
    fn from_wire(field: &'static str, c: &'a ParsedCount<'a>) -> Result<Self, DeserializeError> {
        let n: u128 = match c {
            ParsedCount::Hex(s) => {
                u128::from_str_radix(s, 16).map_err(|_err| count_err(field, s))?
            }
            ParsedCount::Number(s) => s.parse::<u128>().map_err(|_err| count_err(field, s))?,
        };
        Self::try_from(n).map_err(|_err| count_err(field, &format!("{n} exceeds u32::MAX")))
    }
}

fn threshold_num_err(field: &'static str, s: &str) -> DeserializeError {
    DeserializeError::InvalidPrimitive {
        field,
        source: ValidationError::UnknownMatterCode(format!("invalid threshold: {s}")),
    }
}

fn count_err(field: &'static str, s: &str) -> DeserializeError {
    DeserializeError::InvalidPrimitive {
        field,
        source: ValidationError::UnknownMatterCode(format!("invalid count: {s}")),
    }
}

/// Parse one weight fraction (`"1/2"` or a whole `"0"`/`"1"`) into a
/// [`Weight`]: a non-decimal component is a primitive error, a zero
/// denominator or a value above one is [`DeserializeError::InvalidWeight`]
/// (keripy `Tholder.weight` requires `0 <= w <= 1`).
fn parse_weight(field: &'static str, s: &str) -> Result<Weight, DeserializeError> {
    let decimal = |part: &str| {
        part.parse::<u64>()
            .map_err(|_err| threshold_num_err(field, s))
    };
    let (num, den) = match s.split_once('/') {
        Some((num, den)) => (decimal(num)?, decimal(den)?),
        None => (decimal(s)?, 1),
    };
    Weight::new(num, den).map_err(|source| DeserializeError::InvalidWeight { field, source })
}

#[cfg(test)]
#[allow(
    clippy::unreachable,
    reason = "test code: variant destructuring assertions"
)]
mod tests {
    use super::*;
    use crate::codec::field::Field;
    use keri_events::WeightError;

    #[test]
    fn tholder_shapes() {
        assert!(matches!(
            ParsedTholder::decode(&mut Scanner::new(b"\"a\"")).unwrap(),
            ParsedTholder::Hex("a")
        ));
        assert!(matches!(
            ParsedTholder::decode(&mut Scanner::new(b"2,")).unwrap(),
            ParsedTholder::Number("2")
        ));
        let ParsedTholder::Weighted(flat) =
            ParsedTholder::decode(&mut Scanner::new(b"[\"1/2\",\"1/2\"]")).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(flat, vec![vec!["1/2", "1/2"]]);
        let ParsedTholder::Weighted(nested) =
            ParsedTholder::decode(&mut Scanner::new(b"[[\"1/2\",\"1/2\"],[\"1\"]]")).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(nested, vec![vec!["1/2", "1/2"], vec!["1"]]);
        let ParsedTholder::Weighted(empty) =
            ParsedTholder::decode(&mut Scanner::new(b"[]")).unwrap()
        else {
            unreachable!()
        };
        assert!(empty.is_empty());
        assert!(ParsedTholder::decode(&mut Scanner::new(b"true")).is_err());
    }

    #[test]
    fn count_shapes() {
        assert!(matches!(
            ParsedCount::decode(&mut Scanner::new(b"\"0\"")).unwrap(),
            ParsedCount::Hex("0")
        ));
        assert!(matches!(
            ParsedCount::decode(&mut Scanner::new(b"3,")).unwrap(),
            ParsedCount::Number("3")
        ));
        assert!(ParsedCount::decode(&mut Scanner::new(b"[]")).is_err());
    }

    #[test]
    fn weighted_rejects_non_string_non_array_element() {
        let mut sc = Scanner::new(b"[true]");
        assert!(matches!(
            ParsedTholder::weighted(&mut sc),
            Err(CodecError::Deserialize(DeserializeError::NonCanonical {
                offset: 1,
                ..
            }))
        ));
    }

    fn weight(num: u64, den: u64) -> Weight {
        Weight::new(num, den).unwrap()
    }

    fn weighted_threshold(clauses: Vec<Vec<(u64, u64)>>) -> SigningThreshold {
        let nested = clauses
            .into_iter()
            .map(|clause| clause.into_iter().map(|(n, d)| weight(n, d)).collect())
            .collect();
        SigningThreshold::Weighted(WeightedThreshold::from_nested(nested).unwrap())
    }

    // write_tholder — canonical location for flatten/nest/empty rendering.

    #[test]
    fn write_tholder_empty_weighted_shapes() {
        // Boundary shapes the strategies under-sample: an empty clause list
        // and a single empty clause both flatten to "[]"; two empty clauses
        // stay nested.
        for (kt, expected) in [
            (weighted_threshold(vec![]), "[]"),
            (weighted_threshold(vec![vec![]]), "[]"),
            (weighted_threshold(vec![vec![], vec![]]), "[[],[]]"),
        ] {
            let mut buf = Vec::new();
            ThresholdField {
                threshold: &kt,
                form: ThresholdForm::HexString,
            }
            .encode(&mut buf);
            assert_eq!(core::str::from_utf8(&buf).unwrap(), expected);
        }
    }

    #[test]
    fn write_tholder_single_clause_flattens_and_multi_nests() {
        let single = weighted_threshold(vec![vec![(1, 2), (1, 2)]]);
        let mut buf = Vec::new();
        ThresholdField {
            threshold: &single,
            form: ThresholdForm::HexString,
        }
        .encode(&mut buf);
        assert_eq!(core::str::from_utf8(&buf).unwrap(), r#"["1/2","1/2"]"#);

        let multi = weighted_threshold(vec![vec![(1, 2)], vec![(1, 1)]]);
        buf.clear();
        ThresholdField {
            threshold: &multi,
            form: ThresholdForm::HexString,
        }
        .encode(&mut buf);
        assert_eq!(core::str::from_utf8(&buf).unwrap(), r#"[["1/2"],["1"]]"#);
    }

    // weight_to_string — exact mapping table.

    // FromWire lift — SigningThreshold (kt/nt) and u32 count (bt).

    #[test]
    fn signing_threshold_lift_simple_hex() {
        let pt = ParsedTholder::decode(&mut Scanner::new(b"\"2\"")).unwrap();
        let t: SigningThreshold = Field::new("kt", &pt).decode().unwrap();
        assert_eq!(t, SigningThreshold::Simple(2));
    }

    #[test]
    fn count_lift_u32_hex() {
        let pc = ParsedCount::decode(&mut Scanner::new(b"\"a\"")).unwrap();
        let n: u32 = Field::new("bt", &pc).decode().unwrap();
        assert_eq!(n, 10);
    }

    // Weighted-clause weight parsing — boundary values. Moved from the
    // deleted `deserialize.rs` free-fn tests of the same name; re-expressed
    // against the `SigningThreshold` `FromWire` lift (the new SUT).

    #[test]
    fn signing_threshold_lift_weighted_fraction() {
        let pt = ParsedTholder::Weighted(vec![vec!["1/3"]]);
        let t: SigningThreshold = Field::new("kt", &pt).decode().unwrap();
        assert_eq!(t, weighted_threshold(vec![vec![(1, 3)]]));
    }

    #[test]
    fn signing_threshold_lift_weighted_zero() {
        let pt = ParsedTholder::Weighted(vec![vec!["0"]]);
        let t: SigningThreshold = Field::new("kt", &pt).decode().unwrap();
        assert_eq!(t, weighted_threshold(vec![vec![(0, 1)]]));
    }

    #[test]
    fn signing_threshold_lift_weighted_one() {
        let pt = ParsedTholder::Weighted(vec![vec!["1"]]);
        let t: SigningThreshold = Field::new("kt", &pt).decode().unwrap();
        assert_eq!(t, weighted_threshold(vec![vec![(1, 1)]]));
    }

    #[test]
    fn signing_threshold_lift_rejects_weights_outside_zero_to_one() {
        // Bug probe: "0/0" and "1/0" once parsed and later divided by zero
        // on re-render; "3/2" parsed although keripy `Tholder.weight`
        // rejects any weight above one, so decode(encode(x)) diverged from
        // keripy. All three must be InvalidWeight with the exact rule.
        for (wire, expected) in [
            ("0/0", WeightError::ZeroDenominator { numerator: 0 }),
            ("1/0", WeightError::ZeroDenominator { numerator: 1 }),
            (
                "3/2",
                WeightError::ExceedsOne {
                    numerator: 3,
                    denominator: 2,
                },
            ),
            (
                "2",
                WeightError::ExceedsOne {
                    numerator: 2,
                    denominator: 1,
                },
            ),
        ] {
            let pt = ParsedTholder::Weighted(vec![vec![wire]]);
            let rejected = match Field::new("nt", &pt).decode::<SigningThreshold>() {
                Err(DeserializeError::InvalidWeight { field, source }) => Some((field, source)),
                _ => None,
            };
            assert_eq!(rejected, Some(("nt", expected)), "{wire}");
        }
    }

    // Overflow boundaries: the conversion layer between parsed decimal/hex
    // text and fixed-width integers must reject overflow as a typed error,
    // never wrap or saturate. Moved from the deleted `deserialize.rs`
    // free-fn tests `tholder_number_overflow_is_invalid_primitive` /
    // `witness_threshold_overflow_is_invalid_primitive`.

    #[test]
    fn signing_threshold_lift_number_overflow_is_invalid_primitive() {
        let over_u64 = "18446744073709551616"; // u64::MAX + 1
        assert!(matches!(
            Field::new("kt", &ParsedTholder::Number(over_u64)).decode::<SigningThreshold>(),
            Err(DeserializeError::InvalidPrimitive { field: "kt", .. })
        ));
        let max_u64 = "18446744073709551615";
        assert!(matches!(
            Field::new("kt", &ParsedTholder::Number(max_u64)).decode::<SigningThreshold>(),
            Ok(SigningThreshold::Simple(u64::MAX))
        ));
    }

    #[test]
    fn count_lift_overflow_is_invalid_primitive() {
        assert!(matches!(
            Field::new("bt", &ParsedCount::Number("4294967296")).decode::<u32>(), // u32::MAX + 1
            Err(DeserializeError::InvalidPrimitive { field: "bt", .. })
        ));
        assert_eq!(
            Field::new("bt", &ParsedCount::Number("4294967295"))
                .decode::<u32>()
                .unwrap(),
            u32::MAX
        );
        assert!(matches!(
            Field::new(
                "bt",
                &ParsedCount::Number("340282366920938463463374607431768211456") // u128::MAX + 1
            )
            .decode::<u32>(),
            Err(DeserializeError::InvalidPrimitive { field: "bt", .. })
        ));
        assert!(matches!(
            Field::new("bt", &ParsedCount::Hex("100000000")).decode::<u32>(), // > u32::MAX in hex
            Err(DeserializeError::InvalidPrimitive { field: "bt", .. })
        ));
    }

    #[test]
    fn weight_to_string_exact_mapping() {
        // Whole values collapse to their integer string; proper fractions
        // stay num/den verbatim and unreduced, so the wire spelling a SAID
        // commits to survives a round trip.
        for ((num, den), expected) in [
            ((0, 1), "0"),
            ((0, u64::MAX), "0"),
            ((1, 1), "1"),
            ((2, 2), "1"),
            ((u64::MAX, u64::MAX), "1"),
            ((1, 2), "1/2"),
            ((2, 4), "2/4"),
            (
                (u64::MAX - 1, u64::MAX),
                "18446744073709551614/18446744073709551615",
            ),
        ] {
            assert_eq!(ThresholdField::weight_to_string(weight(num, den)), expected);
        }
    }
}
