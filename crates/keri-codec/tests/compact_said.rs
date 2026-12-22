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
        .map(|(path, said)| (path.clone(), said.to_qb64()))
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

#[test]
fn keripy_compact_respects_json_limits() {
    let vector = acdc("nested_sections");
    assert!(matches!(
        MostCompactForm::verify_acdc(vector.expanded.as_bytes(), JsonLimits::new(512, 2)),
        Err(CodecError::Deserialize(DeserializeError::JsonDepthLimit {
            limit: 2,
            ..
        }))
    ));
    assert!(matches!(
        MostCompactForm::verify_acdc(vector.expanded.as_bytes(), JsonLimits::new(8, 8)),
        Err(CodecError::Deserialize(DeserializeError::JsonFieldLimit {
            limit: 8,
            ..
        }))
    ));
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
