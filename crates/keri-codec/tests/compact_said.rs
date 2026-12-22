//! The ACDC most-compact SAID algorithm against keripy.
//!
//! The vectors are keripy-generated (`scripts/keripy_compact_said_gen.py`,
//! pin `de59bc7d`): `Compactor.compact` over nested field maps (every leaf
//! SAID by keripy path, the map SAID, the compact rendering) and
//! `SerderACDC(makify=True)` messages with nested `a`, `e` and `r` blocks
//! (expanded raw, most compact raw, SAID). Every leaf, rendering and SAID
//! recomputes byte-exactly; expanded and compact forms share one SAID; and
//! every rejection is its exact typed variant.
//!
//! Test names contain `keripy` where they consume keripy fixtures so the
//! nightly differential filter picks them up.
#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test binary — unwrap/panic documents the failing invariant"
)]

use std::collections::BTreeMap;
use std::num::NonZeroUsize;

use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::Saider;
use cesr::core::version::Protocol;
use keri_codec::error::{
    CodecError, CompactSaidError, DeserializeError, SaidError, VersionGrammarError,
};
use keri_codec::{JsonLimits, MostCompactForm};
use proptest::prelude::*;

const FIXTURE: &str = include_str!("fixtures/keripy_compact_said.json");
const LIMITS: JsonLimits = JsonLimits::new(512, 8);
const DUMMY: &str = "############################################";

#[derive(Debug, serde::Deserialize)]
struct Fixture {
    acdcs: BTreeMap<String, AcdcVector>,
    maps: BTreeMap<String, MapVector>,
}

#[derive(Debug, serde::Deserialize)]
struct AcdcVector {
    expanded: String,
    compact: String,
    said: String,
    sections: BTreeMap<String, String>,
}

#[derive(Debug, serde::Deserialize)]
struct MapVector {
    map: String,
    leaves: BTreeMap<String, String>,
    said: Option<String>,
    compact: String,
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).unwrap()
}

fn acdc(name: &str) -> AcdcVector {
    fixture().acdcs.remove(name).unwrap()
}

fn leaves(form: &MostCompactForm) -> BTreeMap<String, String> {
    form.leaves()
        .iter()
        .map(|leaf| (leaf.path().to_owned(), leaf.said().to_qb64()))
        .collect()
}

/// `expanded` with its SAID dummied and its version size zeroed, ready for
/// [`MostCompactForm::saidify_acdc`].
fn unsaidified(expanded: &str, said: &str) -> Vec<u8> {
    let (head, sized) = expanded.split_once("JSON").unwrap();
    let tail = sized.get(4..).unwrap();
    format!("{head}JSONAAAA{tail}")
        .replacen(
            &format!("\"d\":\"{said}\""),
            &format!("\"d\":\"{DUMMY}\""),
            1,
        )
        .into_bytes()
}

/// Saidify an expanded message that has been edited.
fn resaidified(edited: &str, said: &str) -> Vec<u8> {
    let mut raw = unsaidified(edited, said);
    MostCompactForm::saidify_acdc(&mut raw, LIMITS).unwrap();
    raw
}

/// The path, claimed value and computed value of a nested SAID mismatch.
fn nested_mismatch(result: Result<MostCompactForm, CodecError>) -> (String, String, String) {
    let CompactSaidError::NestedSaidMismatch {
        path,
        claimed,
        computed,
    } = compact_error(result)
    else {
        panic!("expected NestedSaidMismatch");
    };
    (path, claimed, computed)
}

fn compact_error(result: Result<MostCompactForm, CodecError>) -> CompactSaidError {
    let Err(CodecError::Compact(error)) = result else {
        panic!("expected a CompactSaidError, got {result:?}");
    };
    error
}

#[test]
fn keripy_compact_maps_match_leaves_said_and_bytes() {
    let fixture = fixture();
    assert_eq!(fixture.maps.len(), 8);
    for (name, vector) in fixture.maps {
        let form = MostCompactForm::of_map(vector.map.as_bytes(), LIMITS).unwrap();
        assert_eq!(leaves(&form), vector.leaves, "{name}");
        assert_eq!(
            form.said().map(|said| said.to_qb64()),
            vector.said,
            "{name}"
        );
        assert_eq!(form.as_bytes(), vector.compact.as_bytes(), "{name}");
    }
}

#[test]
fn keripy_compact_acdc_verify_yields_the_compact_form() {
    for name in ["nested_sections", "deep_edges", "section_without_said"] {
        let vector = acdc(name);
        let expanded = MostCompactForm::verify_acdc(vector.expanded.as_bytes(), LIMITS).unwrap();
        assert_eq!(expanded.as_bytes(), vector.compact.as_bytes(), "{name}");
        assert_eq!(expanded.said().unwrap().to_qb64(), vector.said, "{name}");
        let found = leaves(&expanded);
        for (label, said) in vector.sections.iter().filter(|(label, _)| *label != "s") {
            assert_eq!(
                found.get(&format!(".{label}")),
                Some(said),
                "{name}.{label}"
            );
        }
    }
}

#[test]
fn keripy_compact_acdc_compact_form_is_a_fixed_point_with_the_same_said() {
    for (name, vector) in fixture().acdcs {
        let compact = MostCompactForm::verify_acdc(vector.compact.as_bytes(), LIMITS).unwrap();
        assert_eq!(compact.as_bytes(), vector.compact.as_bytes(), "{name}");
        assert_eq!(compact.said().unwrap().to_qb64(), vector.said, "{name}");
        let inline: BTreeMap<String, String> = if name == "section_without_said" {
            BTreeMap::from([(
                ".a.inner".to_owned(),
                "EA8xVXkGaKUPoS4WurliDw4sBRWRkbHp9CWFua4FLDL5".to_owned(),
            )])
        } else {
            BTreeMap::new()
        };
        assert_eq!(leaves(&compact), inline, "{name}");
    }
}

#[test]
fn keripy_compact_acdc_saidify_reproduces_expanded_and_compact() {
    for (name, vector) in fixture().acdcs {
        let mut raw = unsaidified(&vector.expanded, &vector.said);
        let form = MostCompactForm::saidify_acdc(&mut raw, LIMITS).unwrap();
        assert_eq!(raw, vector.expanded.as_bytes(), "{name}");
        assert_eq!(form.as_bytes(), vector.compact.as_bytes(), "{name}");
        assert_eq!(form.said().unwrap().to_qb64(), vector.said, "{name}");
    }
}

#[test]
fn keripy_compact_section_without_said_stays_expanded() {
    let vector = acdc("section_without_said");
    let form = MostCompactForm::verify_acdc(vector.expanded.as_bytes(), LIMITS).unwrap();
    assert!(vector.compact.contains(
        r#""a":{"i":"EIkK95FWBAaBD_JkybsFFn5seJUPEo3ooOP5ZjoqK1-L","inner":{"d":"","v":"1"}}"#
    ));
    assert_eq!(
        leaves(&form),
        BTreeMap::from([(
            ".a.inner".to_owned(),
            "EA8xVXkGaKUPoS4WurliDw4sBRWRkbHp9CWFua4FLDL5".to_owned()
        )])
    );
}

#[test]
fn keripy_compact_filled_nested_said_keeps_the_message_said() {
    let vector = acdc("nested_sections");
    let addr = "ENxBK7e0yGjpLVhXrZWVHzha6RUbAnqqMyerJb_pM8fx";
    let filled =
        vector
            .expanded
            .replacen(r#""addr":{"d":"""#, &format!(r#""addr":{{"d":"{addr}""#), 1);
    let raw = resaidified(&filled, &vector.said);
    let form = MostCompactForm::verify_acdc(&raw, LIMITS).unwrap();
    assert_eq!(form.said().unwrap().to_qb64(), vector.said);
    assert_eq!(form.as_bytes(), vector.compact.as_bytes());
}

#[test]
fn keripy_compact_mismatched_nested_said_is_rejected() {
    let vector = acdc("nested_sections");
    let geo = "ECK0MnEeiPYaaGy42Ih54nAmMaL7azJWpGlqmsqCLnzT";
    let filled =
        vector
            .expanded
            .replacen(r#""addr":{"d":"""#, &format!(r#""addr":{{"d":"{geo}""#), 1);
    let raw = resaidified(&filled, &vector.said);
    let CompactSaidError::NestedSaidMismatch {
        path,
        claimed,
        computed,
    } = compact_error(MostCompactForm::verify_acdc(&raw, LIMITS))
    else {
        panic!("expected NestedSaidMismatch");
    };
    assert_eq!(path, ".a.addr");
    assert_eq!(claimed, geo);
    assert_eq!(computed, "ENxBK7e0yGjpLVhXrZWVHzha6RUbAnqqMyerJb_pM8fx");
}

#[test]
fn keripy_compact_mismatched_rule_said_is_rejected() {
    let vector = acdc("nested_sections");
    let wrong = "ECK0MnEeiPYaaGy42Ih54nAmMaL7azJWpGlqmsqCLnzT";
    let filled = vector
        .expanded
        .replacen(r#""r":{"d":"""#, &format!(r#""r":{{"d":"{wrong}""#), 1);
    let raw = resaidified(&filled, &vector.said);
    let CompactSaidError::NestedSaidMismatch { path, computed, .. } =
        compact_error(MostCompactForm::verify_acdc(&raw, LIMITS))
    else {
        panic!("expected NestedSaidMismatch");
    };
    assert_eq!(path, ".r");
    assert_eq!(computed, vector.sections["r"]);
}

/// keripy uses a filled nested `d` only for its digest code and never checks
/// it; the expanded `preset_code` message carries a stale Blake2b value. The
/// strict verifier rejects it, while saidify honours its code.
#[test]
fn keripy_compact_preset_code_is_kept_and_its_stale_value_rejected() {
    let vector = acdc("preset_code");
    let CompactSaidError::NestedSaidMismatch {
        path,
        claimed,
        computed,
    } = compact_error(MostCompactForm::verify_acdc(
        vector.expanded.as_bytes(),
        LIMITS,
    ))
    else {
        panic!("expected NestedSaidMismatch");
    };
    assert_eq!(path, ".a.blob");
    assert_eq!(claimed, "FLOnCEjGoK758x13NQlFvQVwCs2xTU5yuZPw6nQgv3v8");
    assert_eq!(computed, "FFfnS240y2_YWKA1EUlYz1IxKPLfAPF55GHruj7WB_SJ");
}

#[test]
fn keripy_compact_tampered_content_is_a_message_said_mismatch() {
    let vector = acdc("nested_sections");
    let tampered = vector
        .expanded
        .replacen(r#""city":"goa""#, r#""city":"gob""#, 1);
    let computed = MostCompactForm::saidify_acdc(&mut unsaidified(&tampered, &vector.said), LIMITS)
        .unwrap()
        .said()
        .unwrap()
        .to_qb64();
    let Err(CodecError::Said(SaidError::SaidMismatch {
        expected,
        computed: found,
    })) = MostCompactForm::verify_acdc(tampered.as_bytes(), LIMITS)
    else {
        panic!("expected SaidMismatch");
    };
    assert_eq!(expected, vector.said);
    assert_eq!(found, computed);
    assert_ne!(found, vector.said);
}

#[test]
fn keripy_compact_non_digest_said_code_is_rejected() {
    let vector = acdc("nested_sections");
    let basic = "DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let filled =
        vector
            .expanded
            .replacen(r#""geo":{"d":"""#, &format!(r#""geo":{{"d":"{basic}""#), 1);
    let mut raw = unsaidified(&filled, &vector.said);
    let CompactSaidError::NonDigestiveSaid { path, .. } =
        compact_error(MostCompactForm::saidify_acdc(&mut raw, LIMITS))
    else {
        panic!("expected NonDigestiveSaid");
    };
    assert_eq!(path, ".a.addr.geo");
}

#[test]
fn keripy_compact_rejects_unsupported_shapes() {
    let vector = acdc("section_without_said");
    let section = vector.expanded.rfind(r#","a":{"#).unwrap();
    let aggregate = format!(
        r#"{},"A":["x"]{}"#,
        &vector.expanded[..section],
        &vector.expanded[section..]
    );
    assert!(matches!(
        compact_error(MostCompactForm::saidify_acdc(
            &mut unsaidified(&aggregate, &vector.said),
            LIMITS
        )),
        CompactSaidError::UnsupportedAggregate
    ));

    let schema_ilk = vector.expanded.replacen(r#""t":"acm""#, r#""t":"sch""#, 1);
    let CompactSaidError::NotCompactable { ilk } =
        compact_error(MostCompactForm::verify_acdc(schema_ilk.as_bytes(), LIMITS))
    else {
        panic!("expected NotCompactable");
    };
    assert_eq!(ilk, "sch");

    let numeric = vector
        .expanded
        .replacen(r#""inner":{"d":"""#, r#""inner":{"d":7"#, 1);
    let CompactSaidError::NonStringSaid { path } =
        compact_error(MostCompactForm::verify_acdc(numeric.as_bytes(), LIMITS))
    else {
        panic!("expected NonStringSaid");
    };
    assert_eq!(path, ".a.inner");

    let unsaid = vector
        .expanded
        .replacen(&format!(r#""d":"{}","#, vector.said), "", 1);
    assert!(matches!(
        compact_error(MostCompactForm::verify_acdc(unsaid.as_bytes(), LIMITS)),
        CompactSaidError::MissingField { label: "d" }
    ));
}

#[test]
fn keripy_compact_rejects_wrong_frames_and_sizes() {
    let vector = acdc("nested_sections");
    let kel = vector.expanded.replacen("ACDCCAACAA", "KERICAACAA", 1);
    assert!(matches!(
        MostCompactForm::verify_acdc(kel.as_bytes(), LIMITS),
        Err(CodecError::Version(
            VersionGrammarError::UnsupportedProtocolVersion {
                protocol: Protocol::Keri,
                major: 2,
                minor: 0
            }
        ))
    ));

    let zero_size = unsaidified(&vector.expanded, &vector.said);
    let Err(CodecError::Version(VersionGrammarError::InvalidVersionString(message))) =
        MostCompactForm::verify_acdc(&zero_size, LIMITS)
    else {
        panic!("expected InvalidVersionString");
    };
    assert_eq!(
        message,
        format!(
            "version string size 0 does not match actual size {}",
            zero_size.len()
        )
    );

    let mut empty_said = unsaidified(&vector.expanded, &vector.said);
    let mut narrowed = String::from_utf8(empty_said.clone())
        .unwrap()
        .replacen(&format!(r#""d":"{DUMMY}""#), r#""d":"""#, 1)
        .into_bytes();
    assert!(matches!(
        MostCompactForm::saidify_acdc(&mut narrowed, LIMITS),
        Err(CodecError::Said(SaidError::InvalidSlotWidth {
            expected: 44,
            found: 0,
            ..
        }))
    ));
    MostCompactForm::saidify_acdc(&mut empty_said, LIMITS).unwrap();
    assert_eq!(empty_said, vector.expanded.as_bytes());
}

/// The offset of the first container opening deeper than `limit`: where the
/// depth budget is breached. An independent bracket count; the fixtures'
/// strings hold no brackets or escaped quotes.
fn depth_breach(raw: &[u8], limit: usize) -> usize {
    let mut depth = 0_usize;
    let mut in_string = false;
    for (offset, byte) in raw.iter().enumerate() {
        match byte {
            b'"' => in_string = !in_string,
            b'{' | b'[' if !in_string => {
                depth += 1;
                if depth > limit {
                    return offset;
                }
            }
            b'}' | b']' if !in_string => depth -= 1,
            _ => {}
        }
    }
    panic!("input never nests deeper than {limit}");
}

/// The offset of the opening quote of the first object key past `limit`
/// keys: where the field budget is breached.
fn field_breach(raw: &[u8], limit: usize) -> usize {
    let quotes: Vec<usize> = raw
        .iter()
        .enumerate()
        .filter_map(|(offset, byte)| (*byte == b'"').then_some(offset))
        .collect();
    quotes
        .chunks_exact(2)
        .filter(|pair| raw.get(pair[1] + 1) == Some(&b':'))
        .nth(limit)
        .map_or_else(
            || panic!("input never holds more than {limit} fields"),
            |pair| pair[0],
        )
}

/// The exact depth or field rejection of `result`.
fn limit_error(result: Result<MostCompactForm, CodecError>) -> DeserializeError {
    let Err(CodecError::Deserialize(error)) = result else {
        panic!("expected a DeserializeError, got {result:?}");
    };
    error
}

/// Every entry point validates under the caller's limits before it walks:
/// the depth and field budgets reject at the exact breaching byte.
#[test]
fn keripy_compact_respects_json_limits_at_every_entry_point() {
    let fixture = fixture();
    let vector = &fixture.acdcs["nested_sections"];
    let map = fixture.maps["nested_sections.a"].map.as_bytes();
    let expanded = vector.expanded.as_bytes();
    let mut blank = unsaidified(&vector.expanded, &vector.said);
    assert_eq!(blank.len(), expanded.len());

    let shallow = JsonLimits::new(512, 2);
    let depth_at = |raw: &[u8]| DeserializeError::JsonDepthLimit {
        offset: depth_breach(raw, 2),
        limit: 2,
    };
    let geo = fixture.maps["nested_sections.a"]
        .map
        .find(r#""geo":{"#)
        .unwrap();
    assert_eq!(depth_breach(map, 2), geo + r#""geo":"#.len());
    for (result, expected) in [
        (MostCompactForm::of_map(map, shallow), depth_at(map)),
        (
            MostCompactForm::verify_acdc(expanded, shallow),
            depth_at(expanded),
        ),
        (
            MostCompactForm::saidify_acdc(&mut blank.clone(), shallow),
            depth_at(expanded),
        ),
    ] {
        let error = limit_error(result);
        assert!(
            matches!(
                (&error, &expected),
                (
                    DeserializeError::JsonDepthLimit { offset, limit },
                    DeserializeError::JsonDepthLimit { offset: at, limit: max },
                ) if offset == at && limit == max
            ),
            "{error:?} != {expected:?}"
        );
    }

    let narrow = JsonLimits::new(3, 8);
    for (result, raw) in [
        (MostCompactForm::of_map(map, narrow), map),
        (MostCompactForm::verify_acdc(expanded, narrow), expanded),
        (MostCompactForm::saidify_acdc(&mut blank, narrow), expanded),
    ] {
        let at = field_breach(raw, 3);
        let error = limit_error(result);
        assert!(
            matches!(
                error,
                DeserializeError::JsonFieldLimit { offset, limit: 3 } if offset == at
            ),
            "{error:?} is not a field limit at {at}"
        );
    }

    let exact = JsonLimits::new(field_breach_count(map), 3);
    MostCompactForm::of_map(map, exact).unwrap();
}

/// The number of object keys in `raw`.
fn field_breach_count(raw: &[u8]) -> usize {
    raw.windows(2).filter(|pair| pair == b"\":").count()
}

/// `depth` nested maps, each a block with an empty `d`, chained under `a`.
fn chain(depth: usize) -> String {
    let outer = depth - 1;
    format!(
        "{}{}{}",
        r#"{"d":"","a":"#.repeat(outer),
        r#"{"d":""}"#,
        "}".repeat(outer)
    )
}

/// An ACDC message whose `a` section is `section`, its `d` a placeholder
/// and its size unset, ready for `saidify_acdc`.
fn message_with_attributes(section: &str) -> Vec<u8> {
    format!(r#"{{"v":"ACDCCAACAAJSONAAAA.","t":"acm","d":"{DUMMY}","a":{section}}}"#).into_bytes()
}

const GENEROUS: JsonLimits = JsonLimits::new(usize::MAX, usize::MAX);
const CHAIN_LINK: usize = r#"{"d":"","a":"#.len();

/// Compaction nests no deeper than `MostCompactForm::MAX_DEPTH` whatever
/// the caller's limits allow, at every entry point: the deepest admitted
/// body compacts with every leaf, and one level more is a typed depth
/// rejection at the breaching bracket.
#[test]
fn nesting_is_bounded_at_every_entry_point_under_generous_limits() {
    let max = MostCompactForm::MAX_DEPTH;
    assert_eq!(max, 128);

    let deepest = chain(max);
    let form = MostCompactForm::of_map(deepest.as_bytes(), GENEROUS).unwrap();
    assert_eq!(form.leaves().len(), max);
    assert_eq!(form.leaves()[0].path(), ".a".repeat(max - 1));
    assert_eq!(form.leaves()[max - 1].path(), "");
    assert_eq!(form.leaves()[max - 1].said(), form.said().unwrap());
    assert_eq!(
        form.as_bytes(),
        format!(
            r#"{{"d":"{}","a":"{}"}}"#,
            form.said().unwrap().to_qb64(),
            form.leaves()[max - 2].said().to_qb64()
        )
        .as_bytes()
    );

    let too_deep = chain(max + 1);
    let map_error = limit_error(MostCompactForm::of_map(too_deep.as_bytes(), GENEROUS));
    assert!(
        matches!(
            map_error,
            DeserializeError::JsonDepthLimit { offset, limit: 128 } if offset == CHAIN_LINK * max
        ),
        "{map_error:?}"
    );

    let mut admitted = message_with_attributes(&chain(max - 1));
    let filled = MostCompactForm::saidify_acdc(&mut admitted, GENEROUS).unwrap();
    assert_eq!(filled.leaves().len(), max - 1);
    let verified = MostCompactForm::verify_acdc(&admitted, GENEROUS).unwrap();
    assert_eq!(verified, filled);

    let prefix = message_with_attributes("").len() - 1;
    let breach = prefix + CHAIN_LINK * (max - 1);
    let mut rejected = message_with_attributes(&chain(max));
    for result in [
        MostCompactForm::verify_acdc(&rejected.clone(), GENEROUS),
        MostCompactForm::saidify_acdc(&mut rejected, GENEROUS),
    ] {
        let error = limit_error(result);
        assert!(
            matches!(
                error,
                DeserializeError::JsonDepthLimit { offset, limit: 128 } if offset == breach
            ),
            "{error:?}"
        );
    }
}

/// A hostile body nested a hundred thousand maps deep is rejected by the
/// same typed error at every entry point. Compaction never recurses on the
/// call stack, so no depth can overflow it.
#[test]
fn hostile_nesting_is_a_typed_rejection_not_a_stack_overflow() {
    let hostile = chain(100_000);
    let depth_limit = |result: Result<MostCompactForm, CodecError>| {
        let DeserializeError::JsonDepthLimit { offset, limit } = limit_error(result) else {
            panic!("expected a depth limit");
        };
        (offset, limit)
    };
    assert_eq!(
        depth_limit(MostCompactForm::of_map(hostile.as_bytes(), GENEROUS)),
        (CHAIN_LINK * 128, 128)
    );
    let prefix = message_with_attributes("").len() - 1;
    let mut message = message_with_attributes(&hostile);
    assert_eq!(
        depth_limit(MostCompactForm::verify_acdc(&message.clone(), GENEROUS)),
        (prefix + CHAIN_LINK * 127, 128)
    );
    assert_eq!(
        depth_limit(MostCompactForm::saidify_acdc(&mut message, GENEROUS)),
        (prefix + CHAIN_LINK * 127, 128)
    );
}

/// The depth bound counts arrays too, which compaction copies as written:
/// a list nested past the ceiling is rejected at its breaching bracket.
#[test]
fn nested_lists_count_toward_the_depth_bound() {
    let max = MostCompactForm::MAX_DEPTH;
    let head = r#"{"d":"","x":"#;
    let listed = |lists: usize| format!("{head}{}{}}}", "[".repeat(lists), "]".repeat(lists));
    let admitted = listed(max - 1);
    let form = MostCompactForm::of_map(admitted.as_bytes(), GENEROUS).unwrap();
    let said = form.said().unwrap().to_qb64();
    assert_eq!(
        form.as_bytes(),
        format!(
            r#"{{"d":"{said}","x":{}{}}}"#,
            "[".repeat(max - 1),
            "]".repeat(max - 1)
        )
        .as_bytes()
    );
    let error = limit_error(MostCompactForm::of_map(listed(max).as_bytes(), GENEROUS));
    let breach = head.len() + max - 1;
    assert!(
        matches!(
            error,
            DeserializeError::JsonDepthLimit { offset, limit: 128 } if offset == breach
        ),
        "{error:?}"
    );
}

/// A wide body of many sibling blocks compacts in one pass: every block is
/// a leaf at its own path, in source order.
#[test]
fn wide_maps_compact_every_sibling_block() {
    let siblings = 2_000;
    let members: Vec<String> = (0..siblings)
        .map(|index| format!(r#""b{index}":{{"d":"","n":"{index}"}}"#))
        .collect();
    let map = format!(r#"{{"d":"",{}}}"#, members.join(","));
    let form = MostCompactForm::of_map(map.as_bytes(), GENEROUS).unwrap();
    assert_eq!(form.leaves().len(), siblings + 1);
    for (index, leaf) in form.leaves().iter().take(siblings).enumerate() {
        assert_eq!(leaf.path(), format!(".b{index}"));
        let alone =
            MostCompactForm::of_map(format!(r#"{{"d":"","n":"{index}"}}"#).as_bytes(), GENEROUS)
                .unwrap();
        assert_eq!(Some(leaf.said()), alone.said());
    }
    assert_eq!(form.leaves()[siblings].path(), "");
}

/// The Blake3-256 SAID of a rendering whose said slot is dummied.
fn blake3_said(dummied: &str) -> String {
    Saider::digest(DigestCode::Blake3_256, dummied.as_bytes())
        .unwrap()
        .to_qb64()
}

/// Canonical JSON keys may carry the writer's escapes (`\"`, `\\`, `\n`).
/// They compact like any other key and are rendered as written: the SAIDs
/// are those of the dummied renderings, digested here directly.
#[test]
fn escaped_object_keys_compact_as_written() {
    let inner = blake3_said(&format!(r#"{{"d":"{DUMMY}","x\\y":"1"}}"#));
    let outer = blake3_said(&format!(r#"{{"d":"{DUMMY}","a\"b":"{inner}","n\n":"2"}}"#));
    let map = r#"{"d":"","a\"b":{"d":"","x\\y":"1"},"n\n":"2"}"#;
    let form = MostCompactForm::of_map(map.as_bytes(), LIMITS).unwrap();
    assert_eq!(
        form.as_bytes(),
        format!(r#"{{"d":"{outer}","a\"b":"{inner}","n\n":"2"}}"#).as_bytes()
    );
    assert_eq!(
        leaves(&form),
        BTreeMap::from([
            (r#".a\"b"#.to_owned(), inner.clone()),
            (String::new(), outer),
        ])
    );

    let section = r#"{"d":"","q\"k":{"d":"","x\\y":"1"}}"#;
    let mut message = message_with_attributes(section);
    let filled = MostCompactForm::saidify_acdc(&mut message, LIMITS).unwrap();
    assert_eq!(
        leaves(&filled).get(r#".a.q\"k"#),
        Some(&inner),
        "the nested block digests to the same SAID under an escaped key"
    );
    assert_eq!(
        MostCompactForm::verify_acdc(&message, LIMITS).unwrap(),
        filled
    );

    let schema = message_with_attributes("{}")
        .strip_suffix(b"}")
        .map(|head| [head, br#","s":{"$id":"","t\"q":{"x\\y":"1"}}}"#.as_slice()].concat())
        .unwrap();
    let mut with_schema = schema;
    let schema_form = MostCompactForm::saidify_acdc(&mut with_schema, LIMITS).unwrap();
    let id = blake3_said(&format!(r#"{{"$id":"{DUMMY}","t\"q":{{"x\\y":"1"}}}}"#));
    assert!(
        String::from_utf8(schema_form.as_bytes().to_vec())
            .unwrap()
            .ends_with(&format!(r#","a":{{}},"s":"{id}"}}"#)),
        "{}",
        String::from_utf8_lossy(schema_form.as_bytes())
    );
}

/// The version string frames a CESR body, so `v` must be the first field:
/// a message carrying it anywhere else is rejected by name.
#[test]
fn keripy_compact_version_must_lead_the_message() {
    let vector = acdc("nested_sections");
    let (version, rest) = vector.expanded[1..].split_once(',').unwrap();
    assert!(version.starts_with(r#""v":"ACDCCAACAAJSON"#));
    let trailing = format!("{{{},{version}}}", &rest[..rest.len() - 1]);
    assert_eq!(trailing.len(), vector.expanded.len());
    for result in [
        MostCompactForm::verify_acdc(trailing.as_bytes(), LIMITS),
        MostCompactForm::saidify_acdc(&mut trailing.clone().into_bytes(), LIMITS),
    ] {
        let CompactSaidError::VersionNotLeading { found } = compact_error(result) else {
            panic!("expected VersionNotLeading");
        };
        assert_eq!(found, "t");
    }

    let second = format!(r#"{{"d":"{DUMMY}","v":"ACDCCAACAAJSONAAAA."}}"#);
    let CompactSaidError::VersionNotLeading { found } = compact_error(
        MostCompactForm::saidify_acdc(&mut second.into_bytes(), LIMITS),
    ) else {
        panic!("expected VersionNotLeading");
    };
    assert_eq!(found, "d");

    assert!(matches!(
        compact_error(MostCompactForm::verify_acdc(b"{}", LIMITS)),
        CompactSaidError::MissingField { label: "v" }
    ));
}

/// An ACDC v2 frame this codec has no contract for is classified as the
/// KERI head reader classifies it: protocol version, then genus, then
/// serialization kind.
#[test]
fn keripy_compact_classifies_unsupported_acdc_frames() {
    let vector = acdc("nested_sections");
    let frame = |from: &str, to: &str| {
        let forged = vector.expanded.replacen(from, to, 1);
        assert_ne!(forged, vector.expanded);
        let Err(CodecError::Version(error)) =
            MostCompactForm::verify_acdc(forged.as_bytes(), LIMITS)
        else {
            panic!("expected a version rejection for {to}");
        };
        error
    };
    assert!(matches!(
        frame("ACDCCAACAA", "ACDCCABCAA"),
        VersionGrammarError::UnsupportedProtocolVersion {
            protocol: Protocol::Acdc,
            major: 2,
            minor: 1,
        }
    ));
    assert!(matches!(
        frame("ACDCCAACAA", "ACDCCAACAB"),
        VersionGrammarError::UnsupportedGenusVersion { major: 2, minor: 1 }
    ));
    let VersionGrammarError::InvalidVersionString(message) = frame("CAAJSON", "CAACBOR") else {
        panic!("expected InvalidVersionString");
    };
    assert_eq!(message, "expected JSON, got CBOR");
}

/// The expanded text of each compactable section of `expanded`, by label,
/// and the head they follow.
struct Disclosure<'a> {
    head: &'a str,
    sections: [(&'static str, &'a str); 4],
}

impl<'a> Disclosure<'a> {
    fn of(expanded: &'a str) -> Self {
        let schema = expanded.find(r#""s":{"$id""#).unwrap();
        let attributes = expanded.find(r#","a":{"d""#).unwrap() + 1;
        let edges = expanded.find(r#","e":{"d""#).unwrap() + 1;
        let rules = expanded.find(r#","r":{"d""#).unwrap() + 1;
        Self {
            head: &expanded[..schema],
            sections: [
                ("s", &expanded[schema..attributes - 1]),
                ("a", &expanded[attributes..edges - 1]),
                ("e", &expanded[edges..rules - 1]),
                ("r", &expanded[rules..expanded.len() - 1]),
            ],
        }
    }

    /// The message with each section expanded when `expand` selects its
    /// label and given by its SAID otherwise, sized to its own length.
    fn present(&self, saids: &BTreeMap<String, String>, expand: impl Fn(&str) -> bool) -> Vec<u8> {
        let sections: Vec<String> = self
            .sections
            .iter()
            .map(|(label, text)| {
                if expand(label) {
                    (*text).to_owned()
                } else {
                    format!(r#""{label}":"{}""#, saids[*label])
                }
            })
            .collect();
        resized(&format!("{}{}}}", self.head, sections.join(",")))
    }
}

/// `message` with its version size set to its own length.
fn resized(message: &str) -> Vec<u8> {
    let mut raw = message.as_bytes().to_vec();
    let size = cesr::b64::encode_int(
        u32::try_from(raw.len()).unwrap(),
        NonZeroUsize::new(4).unwrap(),
    );
    raw[20..24].copy_from_slice(size.as_bytes());
    raw
}

/// A selectively expanded presentation discloses some sections and gives
/// the rest by SAID. Every one of the sixteen disclosures of keripy's
/// message verifies against the same message SAID, compacts to keripy's
/// compact bytes, and reports exactly the blocks it disclosed.
#[test]
fn keripy_compact_selective_expansion_keeps_the_message_said() {
    let fixture = fixture();
    for name in ["nested_sections", "deep_edges"] {
        let vector = &fixture.acdcs[name];
        let disclosure = Disclosure::of(&vector.expanded);
        for selected in 0_u8..16 {
            let expand = |label: &str| {
                let bit = ["s", "a", "e", "r"]
                    .iter()
                    .position(|known| *known == label)
                    .unwrap();
                selected >> bit & 1 == 1
            };
            let presented = disclosure.present(&vector.sections, expand);
            let form = MostCompactForm::verify_acdc(&presented, LIMITS).unwrap();
            assert_eq!(
                form.as_bytes(),
                vector.compact.as_bytes(),
                "{name} {selected:04b}"
            );
            assert_eq!(form.said().unwrap().to_qb64(), vector.said);
            let disclosed: BTreeMap<String, String> = ["a", "e", "r"]
                .into_iter()
                .filter(|label| expand(label))
                .flat_map(|label| {
                    fixture.maps[&format!("{name}.{label}")]
                        .leaves
                        .iter()
                        .map(move |(path, said)| (format!(".{label}{path}"), said.clone()))
                })
                .collect();
            assert_eq!(leaves(&form), disclosed, "{name} {selected:04b}");
        }
        assert_eq!(
            disclosure.present(&vector.sections, |_| true),
            vector.expanded.as_bytes()
        );
        assert_eq!(
            disclosure.present(&vector.sections, |_| false),
            vector.compact.as_bytes()
        );
    }
}

/// Disclosure is selective below a section too: a nested block given by its
/// keripy leaf SAID inside an expanded parent keeps the message SAID.
#[test]
fn keripy_compact_nested_blocks_may_stay_compact_inside_an_expanded_parent() {
    let fixture = fixture();
    let vector = &fixture.acdcs["nested_sections"];
    let attribute_leaves = &fixture.maps["nested_sections.a"].leaves;
    let rule_leaves = &fixture.maps["nested_sections.r"].leaves;
    let cases = [
        (
            r#""addr":{"d":"","city":"goa","geo":{"d":"","lat":"15"}}"#,
            format!(r#""addr":"{}""#, attribute_leaves[".addr"]),
            vec![".a", ".e", ".r", ".r.usage"],
        ),
        (
            r#""geo":{"d":"","lat":"15"}"#,
            format!(r#""geo":"{}""#, attribute_leaves[".addr.geo"]),
            vec![".a", ".a.addr", ".e", ".r", ".r.usage"],
        ),
        (
            r#""usage":{"d":"","l":"ok"}"#,
            format!(r#""usage":"{}""#, rule_leaves[".usage"]),
            vec![".a", ".a.addr", ".a.addr.geo", ".e", ".r"],
        ),
    ];
    for (expanded_block, compact_block, disclosed) in cases {
        let partial = vector.expanded.replacen(expanded_block, &compact_block, 1);
        assert_ne!(partial, vector.expanded);
        let form = MostCompactForm::verify_acdc(&resized(&partial), LIMITS).unwrap();
        assert_eq!(
            form.as_bytes(),
            vector.compact.as_bytes(),
            "{compact_block}"
        );
        assert_eq!(form.said().unwrap().to_qb64(), vector.said);
        assert_eq!(
            leaves(&form).keys().map(String::as_str).collect::<Vec<_>>(),
            disclosed,
            "{compact_block}"
        );
    }
}

/// A section given by the wrong SAID changes the compact form, so the
/// message SAID no longer matches.
#[test]
fn keripy_compact_selective_expansion_rejects_a_substituted_section_said() {
    let vector = acdc("nested_sections");
    let disclosure = Disclosure::of(&vector.expanded);
    let mut swapped = vector.sections.clone();
    swapped.insert("e".to_owned(), vector.sections["r"].clone());
    let presented = disclosure.present(&swapped, |label| label == "a");
    let mut blank = String::from_utf8(presented.clone())
        .unwrap()
        .replacen(&vector.said, DUMMY, 1)
        .into_bytes();
    let recomputed = MostCompactForm::saidify_acdc(&mut blank, LIMITS)
        .unwrap()
        .said()
        .unwrap()
        .to_qb64();
    let Err(CodecError::Said(SaidError::SaidMismatch { expected, computed })) =
        MostCompactForm::verify_acdc(&presented, LIMITS)
    else {
        panic!("expected SaidMismatch");
    };
    assert_eq!(expected, vector.said);
    assert_eq!(computed, recomputed);
    assert_ne!(computed, vector.said);
}

/// A schema section's `$id` is its own SAID: a filled `$id` that is not the
/// digest of the schema, or a schema edited under its `$id`, is rejected at
/// `.s` with the claimed and computed values.
#[test]
fn keripy_compact_tampered_schema_id_is_rejected() {
    let vector = acdc("nested_sections");
    let schema_said = &vector.sections["s"];
    let other = &vector.sections["a"];

    let wrong_id = vector.expanded.replacen(
        &format!(r#""$id":"{schema_said}""#),
        &format!(r#""$id":"{other}""#),
        1,
    );
    assert_ne!(wrong_id, vector.expanded);
    assert_eq!(
        nested_mismatch(MostCompactForm::verify_acdc(wrong_id.as_bytes(), LIMITS)),
        (".s".to_owned(), other.clone(), schema_said.clone())
    );

    let edited = vector
        .expanded
        .replacen("ACM Default Schema", "ACM Edited. Schema", 1);
    assert_ne!(edited, vector.expanded);
    let disclosure = Disclosure::of(&edited);
    let schema_block = disclosure.sections[0].1.strip_prefix(r#""s":"#).unwrap();
    let recomputed = blake3_said(&schema_block.replacen(schema_said.as_str(), DUMMY, 1));
    assert_ne!(&recomputed, schema_said);
    assert_eq!(
        nested_mismatch(MostCompactForm::verify_acdc(edited.as_bytes(), LIMITS)),
        (".s".to_owned(), schema_said.clone(), recomputed)
    );
}

/// A filled SAID in the edge section or in an edge block nested under it
/// must be its block's own: the deepest mismatch is reported at its path.
#[test]
fn keripy_compact_tampered_edge_saids_are_rejected() {
    let fixture = fixture();
    let vector = &fixture.acdcs["deep_edges"];
    let edge_leaves = &fixture.maps["deep_edges.e"].leaves;
    let wrong = &vector.sections["r"];
    let cases = [
        (r#""e":{"d":"""#, ".e", &vector.sections["e"]),
        (r#""chain":{"d":"""#, ".e.chain", &edge_leaves[".chain"]),
        (
            r#""inner":{"d":"""#,
            ".e.chain.inner",
            &edge_leaves[".chain.inner"],
        ),
    ];
    for (empty, at, honest) in cases {
        let filled = |said: &str| {
            let opened = empty.strip_suffix('"').unwrap();
            vector
                .expanded
                .replacen(empty, &format!(r#"{opened}{said}""#), 1)
        };
        let accepted = resized(&filled(honest));
        let form = MostCompactForm::verify_acdc(&accepted, LIMITS).unwrap();
        assert_eq!(form.as_bytes(), vector.compact.as_bytes(), "{at}");

        let rejected = resized(&filled(wrong));
        let CompactSaidError::NestedSaidMismatch {
            path,
            claimed,
            computed,
        } = compact_error(MostCompactForm::verify_acdc(&rejected, LIMITS))
        else {
            panic!("expected NestedSaidMismatch at {at}");
        };
        assert_eq!(path, at);
        assert_eq!(&claimed, wrong);
        assert_eq!(&computed, honest);
    }
}

/// An edge's operator (`I2I`, `NI2I`, `DI2I`) is committed by its block's
/// SAID: each operator gives the block a distinct SAID, keripy's among
/// them, and swapping the operator under a filled SAID is a mismatch at
/// that edge, or at the message when the edge's SAID was left empty.
#[test]
fn keripy_compact_edge_operators_are_committed_by_the_edge_said() {
    let fixture = fixture();
    let vector = &fixture.acdcs["deep_edges"];
    let edge_leaves = &fixture.maps["deep_edges.e"].leaves;
    let node = "EGFf_NlB9g_yQ5rqHr_jTOJSZo3nMBVzpRRmo9g3Qj6A";
    let edge_said = |operator: &str| {
        MostCompactForm::of_map(
            format!(r#"{{"d":"","n":"{node}","o":"{operator}"}}"#).as_bytes(),
            LIMITS,
        )
        .unwrap()
        .said()
        .unwrap()
        .to_qb64()
    };
    let (i2i, ni2i, di2i) = (edge_said("I2I"), edge_said("NI2I"), edge_said("DI2I"));
    assert_eq!(di2i, edge_leaves[".chain.inner"]);
    assert_ne!(i2i, ni2i);
    assert_ne!(i2i, di2i);
    assert_ne!(ni2i, di2i);

    let inner = &edge_leaves[".chain.inner"];
    let committed = vector.expanded.replacen(
        r#""inner":{"d":"""#,
        &format!(r#""inner":{{"d":"{inner}""#),
        1,
    );
    MostCompactForm::verify_acdc(&resized(&committed), LIMITS).unwrap();
    for (operator, recomputed) in [("I2I", &i2i), ("NI2I", &ni2i)] {
        let swapped = committed.replacen(r#""o":"DI2I""#, &format!(r#""o":"{operator}""#), 1);
        assert_ne!(swapped, committed);
        let CompactSaidError::NestedSaidMismatch {
            path,
            claimed,
            computed,
        } = compact_error(MostCompactForm::verify_acdc(&resized(&swapped), LIMITS))
        else {
            panic!("expected NestedSaidMismatch for {operator}");
        };
        assert_eq!(path, ".e.chain.inner");
        assert_eq!(&claimed, inner);
        assert_eq!(&computed, recomputed);
    }

    let uncommitted = vector.expanded.replacen(r#""o":"NI2I""#, r#""o":"I2I""#, 1);
    assert_ne!(uncommitted, vector.expanded);
    let Err(CodecError::Said(SaidError::SaidMismatch { expected, computed })) =
        MostCompactForm::verify_acdc(&resized(&uncommitted), LIMITS)
    else {
        panic!("expected SaidMismatch");
    };
    assert_eq!(expected, vector.said);
    assert_ne!(computed, vector.said);
}

/// A nested field map: up to three levels, each block with or without a
/// `d`, scalar values including the empty string.
fn block(depth: u32) -> BoxedStrategy<String> {
    let scalars = proptest::collection::vec("[a-z0-9]{0,8}", 0..=3);
    let leaf =
        (any::<bool>(), scalars.clone()).prop_map(|(said, values)| render(said, &values, &[]));
    if depth == 0 {
        return leaf.boxed();
    }
    (
        any::<bool>(),
        scalars,
        proptest::collection::vec(block(depth - 1), 0..=2),
    )
        .prop_map(|(said, values, children)| render(said, &values, &children))
        .boxed()
}

fn render(said: bool, values: &[String], children: &[String]) -> String {
    let fields = said
        .then(|| r#""d":"""#.to_owned())
        .into_iter()
        .chain(
            values
                .iter()
                .enumerate()
                .map(|(i, v)| format!(r#""v{i}":"{v}""#)),
        )
        .chain(
            children
                .iter()
                .enumerate()
                .map(|(i, c)| format!(r#""c{i}":{c}"#)),
        );
    format!("{{{}}}", fields.collect::<Vec<_>>().join(","))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Compaction is idempotent and filling every nested `d` with its
    /// computed leaf SAID leaves the map SAID and compact form unchanged.
    #[test]
    fn compaction_is_a_fixed_point_and_said_invariant(map in block(3)) {
        let form = MostCompactForm::of_map(map.as_bytes(), LIMITS).unwrap();
        let again = MostCompactForm::of_map(form.as_bytes(), LIMITS).unwrap();
        prop_assert_eq!(again.as_bytes(), form.as_bytes());
        prop_assert_eq!(again.said(), form.said());

        let emptied = form.said().map(|said| {
            let compact = String::from_utf8(form.as_bytes().to_vec()).unwrap();
            compact.replacen(&said.to_qb64(), "", 1)
        });
        if let Some(blank) = emptied {
            let refilled = MostCompactForm::of_map(blank.as_bytes(), LIMITS).unwrap();
            prop_assert_eq!(refilled.said(), form.said());
        }
    }
}
