//! Red-team suite for `W0-2`: the `CaveatSet` meet semilattice, its wire
//! form, resource-path screening, attenuation boundaries, and the multi-hop
//! `VerifiedCredentialGraph::effective_caveats` fold.
//!
//! The `World` reference model shares no code with `keri::caveat`. A world
//! caveat is plain `BTreeSet`/`BTreeMap` data, a resource is a list of
//! segment indices (so "covers" is list-prefix, never string-prefix), and
//! authority is the set of requests a caveat permits.
#![cfg(feature = "wire")]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::Saider;
use cesr::crypto::{Ed25519, KeyPair};
use keri::{
    AttenuationViolation, AudienceScope, AudienceSet, CaveatCore, CaveatDenial, CaveatError,
    CaveatRequest, CaveatSet, CaveatVerdict, CeilingSet, CeilingSpend, ChainCredential,
    CredentialEvidence, CredentialProfile, CredentialVerificationError,
    CredentialVerificationLimits, CredentialVerifier, EdgeAuthority, EvaluatedCaveatAuthority,
    GrantRoot, KeyState, KeyStateSnapshot, MAX_CAVEAT_AUDIENCES, MAX_CAVEAT_CEILINGS,
    MAX_CAVEAT_PREFIXES, NumericCeiling, OpBitmask, PrefixRelation, PrefixSet, RegistryRequirement,
    ResourcePrefix, ResourceScope, VerifiedCredentialGraph,
};
use keri_codec::{
    AcdcBuilder, AcdcDisclosure, Deserialize, EdgeOperator, EdgeRule, InceptionBuilder, JsonLimits,
    JsonObjectView, SaidPinnedSchema, SectionDisclosure, SerializedAcdc,
};
use keri_events::{
    BasicPrefix, Digest, Identifier, KeriEvent, Said, SigningThreshold, VerifyingKey,
};
use proptest::prelude::*;

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);

/// A failing case must never be persisted to a regression file on disk.
fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(256)
    }
}

// ── World reference model ──────────────────────────────────────────────────

const AUDIENCE_SEEDS: [u8; 3] = [0xA1, 0xA2, 0xA3];
/// One segment holds a quote so every wire trip crosses the JSON escaper.
const SEGMENTS: [&str; 3] = ["a", "ab", "q\"z"];
/// Dimension names holding a quote and a backslash for the same reason.
const DIMENSIONS: [&str; 3] = ["usd", "q\"\\z", "~"];

/// A resource as segment indices into [`SEGMENTS`].
type WorldPath = Vec<usize>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct WorldCaveat {
    /// `None` admits every audience.
    audiences: Option<BTreeSet<usize>>,
    /// `None` admits every resource.
    prefixes: Option<BTreeSet<WorldPath>>,
    ceilings: BTreeMap<usize, u64>,
    ops: u64,
    not_before: u64,
    expires: u64,
    depth: u8,
}

#[derive(Clone, Debug)]
struct WorldRequest {
    audience: usize,
    path: WorldPath,
    ops: u64,
    time: u64,
    spend: Option<(usize, u64)>,
}

impl WorldCaveat {
    fn inhabited(&self) -> bool {
        self.audiences.as_ref().is_none_or(|set| !set.is_empty())
            && self.prefixes.as_ref().is_none_or(|set| !set.is_empty())
            && self.ops != 0
            && self.not_before < self.expires
    }

    fn permits(&self, request: &WorldRequest) -> bool {
        let audience = self
            .audiences
            .as_ref()
            .is_none_or(|set| set.contains(&request.audience));
        let resource = self.prefixes.as_ref().is_none_or(|set| {
            set.iter()
                .any(|prefix| request.path.starts_with(prefix.as_slice()))
        });
        let operation = request.ops != 0 && request.ops & !self.ops == 0;
        let window = self.not_before <= request.time && request.time < self.expires;
        let spend = request.spend.is_none_or(|(dimension, amount)| {
            self.ceilings
                .get(&dimension)
                .is_none_or(|max| amount <= *max)
        });
        audience && resource && operation && window && spend
    }

    fn meet(&self, other: &Self) -> Self {
        let mut ceilings = self.ceilings.clone();
        for (dimension, max) in &other.ceilings {
            let bound = ceilings.get(dimension).map_or(*max, |held| *held.min(max));
            ceilings.insert(*dimension, bound);
        }
        Self {
            audiences: meet_audiences(self.audiences.as_ref(), other.audiences.as_ref()),
            prefixes: meet_prefixes(self.prefixes.as_ref(), other.prefixes.as_ref()),
            ceilings,
            ops: self.ops & other.ops,
            not_before: self.not_before.max(other.not_before),
            expires: self.expires.min(other.expires),
            depth: self.depth.min(other.depth),
        }
    }

    /// Whether `self` restates nothing wider than `parent` (depth aside).
    fn narrows(&self, parent: &Self) -> bool {
        let audiences = match (&parent.audiences, &self.audiences) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(allowed), Some(stated)) => stated.is_subset(allowed),
        };
        let prefixes = match (&parent.prefixes, &self.prefixes) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(allowed), Some(stated)) => stated.iter().all(|path| covered(allowed, path)),
        };
        let ceilings = parent.ceilings.iter().all(|(dimension, max)| {
            self.ceilings
                .get(dimension)
                .is_some_and(|stated| stated <= max)
        });
        audiences
            && prefixes
            && ceilings
            && self.ops & !parent.ops == 0
            && self.not_before >= parent.not_before
            && self.expires <= parent.expires
    }
}

fn covered(prefixes: &BTreeSet<WorldPath>, path: &[usize]) -> bool {
    prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix.as_slice()))
}

fn meet_audiences(
    left: Option<&BTreeSet<usize>>,
    right: Option<&BTreeSet<usize>>,
) -> Option<BTreeSet<usize>> {
    match (left, right) {
        (None, scope) | (scope, None) => scope.cloned(),
        (Some(a), Some(b)) => Some(a.intersection(b).copied().collect()),
    }
}

fn meet_prefixes(
    left: Option<&BTreeSet<WorldPath>>,
    right: Option<&BTreeSet<WorldPath>>,
) -> Option<BTreeSet<WorldPath>> {
    match (left, right) {
        (None, scope) | (scope, None) => scope.cloned(),
        (Some(a), Some(b)) => Some(
            a.iter()
                .filter(|path| covered(b, path))
                .chain(b.iter().filter(|path| covered(a, path)))
                .cloned()
                .collect(),
        ),
    }
}

// ── World → production ─────────────────────────────────────────────────────

fn identifier(seed: u8, code: VerKeyCode) -> Fallible<Identifier<'static>> {
    Ok(Identifier::Basic(BasicPrefix::from_matter(
        MatterBuilder::new()
            .with_code(code)
            .with_raw(vec![seed; 32])?
            .build()?
            .into_static(),
    )))
}

fn audience_identifiers() -> Fallible<Vec<Identifier<'static>>> {
    AUDIENCE_SEEDS
        .iter()
        .map(|seed| identifier(*seed, VerKeyCode::Ed25519))
        .collect()
}

fn path_text(path: &[usize]) -> String {
    let mut text = String::new();
    for index in path {
        text.push('/');
        text.push_str(SEGMENTS[*index]);
    }
    text
}

fn mint(world: &WorldCaveat, audiences: &[Identifier<'static>]) -> Fallible<CaveatSet> {
    let audience_scope = match &world.audiences {
        None => AudienceScope::Any,
        Some(set) => AudienceScope::Restricted(AudienceSet::new(
            set.iter().map(|index| audiences[*index].clone()).collect(),
        )?),
    };
    let resource_scope = match &world.prefixes {
        None => ResourceScope::Unrestricted,
        Some(set) => {
            let items = set
                .iter()
                .map(|path| ResourcePrefix::parse(&path_text(path)))
                .collect::<Result<Vec<_>, _>>()?;
            ResourceScope::Prefixes(PrefixSet::new(items)?)
        }
    };
    let ceilings = world
        .ceilings
        .iter()
        .map(|(dimension, max)| NumericCeiling::new(DIMENSIONS[*dimension], *max))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CaveatSet::new(
        audience_scope,
        resource_scope,
        CeilingSet::new(ceilings)?,
        CaveatCore {
            allowed_ops: OpBitmask::new(world.ops),
            not_before_unix_s: world.not_before,
            expires_at_unix_s: world.expires,
            remaining_delegation_depth: world.depth,
        },
    )?)
}

fn production_permits(
    set: &CaveatSet,
    request: &WorldRequest,
    audiences: &[Identifier<'static>],
) -> Fallible<bool> {
    let spends = match request.spend {
        Some((dimension, amount)) => vec![CeilingSpend::new(DIMENSIONS[dimension], amount)?],
        None => Vec::new(),
    };
    let path = path_text(&request.path);
    let verdict = set.permits(&CaveatRequest {
        target_audience: &audiences[request.audience],
        target_resource_path: &path,
        required_ops: OpBitmask::new(request.ops),
        requested_spends: &spends,
        eval_unix_s: request.time,
    });
    Ok(verdict == CaveatVerdict::Permitted)
}

fn checked<T>(outcome: Fallible<T>) -> Result<T, TestCaseError> {
    outcome.map_err(|error| TestCaseError::fail(error.to_string()))
}

fn decode_wire(encoded: &str) -> Fallible<Result<Option<CaveatSet>, CaveatError>> {
    let wrapped = format!("{{\"caveats\":{encoded}}}");
    let view = JsonObjectView::parse(wrapped.as_bytes(), JSON)?;
    Ok(CaveatSet::from_attributes_view(&view))
}

// ── Strategies ─────────────────────────────────────────────────────────────

fn world_path(max_len: usize) -> impl Strategy<Value = WorldPath> {
    proptest::collection::vec(0..SEGMENTS.len(), 1..=max_len)
}

fn world_scopes() -> impl Strategy<Value = (Option<BTreeSet<usize>>, Option<BTreeSet<WorldPath>>)> {
    (
        proptest::option::of(proptest::collection::btree_set(
            0..AUDIENCE_SEEDS.len(),
            1..=AUDIENCE_SEEDS.len(),
        )),
        proptest::option::of(proptest::collection::btree_set(world_path(2), 1..=3)),
    )
}

/// Caveats whose every scalar sits inside the sampled request universe.
fn small_world() -> impl Strategy<Value = WorldCaveat> {
    (
        world_scopes(),
        proptest::collection::btree_map(0..DIMENSIONS.len(), 0_u64..=3, 0..=DIMENSIONS.len()),
        1_u64..8,
        0_u64..=2,
        1_u64..=4,
        0_u8..=3,
    )
        .prop_map(
            |((audiences, prefixes), ceilings, ops, not_before, width, depth)| WorldCaveat {
                audiences,
                prefixes,
                ceilings,
                ops,
                not_before,
                expires: not_before + width,
                depth,
            },
        )
}

/// Caveats whose scalars sit on the `0`, `1`, `MAX - 1` and `MAX` boundaries.
fn boundary_world() -> impl Strategy<Value = WorldCaveat> {
    let bound = prop_oneof![
        Just(0_u64),
        Just(1_u64),
        Just(u64::MAX - 1),
        Just(u64::MAX),
        0_u64..100,
    ];
    (
        world_scopes(),
        proptest::collection::btree_map(0..DIMENSIONS.len(), bound, 0..=DIMENSIONS.len()),
        prop_oneof![Just(1_u64), Just(u64::MAX - 1), Just(u64::MAX), 1_u64..16],
        prop_oneof![Just(0_u64), Just(1_u64), 0_u64..8],
        prop_oneof![Just(u64::MAX - 1), Just(u64::MAX), 9_u64..16],
        prop_oneof![
            Just(0_u8),
            Just(1_u8),
            Just(u8::MAX - 1),
            Just(u8::MAX),
            any::<u8>()
        ],
    )
        .prop_map(
            |((audiences, prefixes), ceilings, ops, not_before, expires, depth)| WorldCaveat {
                audiences,
                prefixes,
                ceilings,
                ops,
                not_before,
                expires,
                depth,
            },
        )
}

fn world_request() -> impl Strategy<Value = WorldRequest> {
    (
        0..AUDIENCE_SEEDS.len(),
        world_path(3),
        0_u64..8,
        0_u64..=6,
        proptest::option::of((0..DIMENSIONS.len(), 0_u64..=4)),
    )
        .prop_map(|(audience, path, ops, time, spend)| WorldRequest {
            audience,
            path,
            ops,
            time,
            spend,
        })
}

// ── Semilattice laws against the World ─────────────────────────────────────

proptest! {
    #![proptest_config(config())]

    #[test]
    fn meet_permits_exactly_what_both_operands_permit(
        left in small_world(),
        right in small_world(),
        requests in proptest::collection::vec(world_request(), 96),
    ) {
        let audiences = checked(audience_identifiers())?;
        let met = checked(mint(&left, &audiences))?.meet(&checked(mint(&right, &audiences))?);
        for request in &requests {
            let expected = left.permits(request) && right.permits(request);
            let found = checked(production_permits(&met, request, &audiences))?;
            prop_assert_eq!(found, expected, "{:?}", request);
        }
    }

    #[test]
    fn meet_is_a_bounded_semilattice_and_matches_the_world_meet(
        first in boundary_world(),
        second in boundary_world(),
        third in boundary_world(),
    ) {
        let audiences = checked(audience_identifiers())?;
        let left = checked(mint(&first, &audiences))?;
        let middle = checked(mint(&second, &audiences))?;
        let right = checked(mint(&third, &audiences))?;

        prop_assert_eq!(left.meet(&middle), middle.meet(&left));
        prop_assert_eq!(left.meet(&middle).meet(&right), left.meet(&middle.meet(&right)));
        prop_assert_eq!(&left.meet(&left), &left);
        prop_assert_eq!(&left.meet(&CaveatSet::unrestricted()), &left);
        prop_assert_eq!(&CaveatSet::unrestricted().meet(&left), &left);
        prop_assert_eq!(left.meet(&CaveatSet::nothing()), CaveatSet::nothing());
        prop_assert_eq!(CaveatSet::nothing().meet(&left), CaveatSet::nothing());

        let world_met = first.meet(&second);
        let expected = if world_met.inhabited() {
            checked(mint(&world_met, &audiences))?
        } else {
            CaveatSet::nothing()
        };
        prop_assert_eq!(left.meet(&middle), expected);
    }

    #[test]
    fn wire_form_round_trips_every_mintable_caveat(world in boundary_world()) {
        let audiences = checked(audience_identifiers())?;
        let minted = checked(mint(&world, &audiences))?;
        let encoded = checked(minted.encode_json_value().map_err(Into::into))?;
        prop_assert_eq!(checked(decode_wire(&encoded))?, Ok(Some(minted)));
    }

    #[test]
    fn attenuation_accepts_exactly_the_strict_narrowings(
        parent in small_world(),
        raw_child in small_world(),
        honest in any::<bool>(),
    ) {
        let child = if honest {
            WorldCaveat {
                depth: parent.depth.saturating_sub(1).min(raw_child.depth),
                ..parent.meet(&raw_child)
            }
        } else {
            raw_child
        };
        prop_assume!(child.inhabited());
        let audiences = checked(audience_identifiers())?;
        let minted_parent = checked(mint(&parent, &audiences))?;
        let minted_child = checked(mint(&child, &audiences))?;
        let expected = if parent.depth == 0 {
            Err(AttenuationViolation::DepthExhausted)
        } else if child.depth >= parent.depth {
            Err(AttenuationViolation::DepthNotDecreased)
        } else if child.narrows(&parent) {
            Ok(minted_child.clone())
        } else {
            Err(AttenuationViolation::AuthorityWidened)
        };
        prop_assert_eq!(minted_parent.verify_attenuation(&minted_child), expected);
    }

    #[test]
    fn decoded_resource_text_agrees_with_the_prefix_parser(
        raw in prop_oneof![
            any::<String>(),
            "[/a-c.%\\\\\"]{0,12}",
            "/[a-c]{1,3}(/[a-c.]{1,3}){0,3}",
        ],
        dimension in "[!-~]{1,16}",
    ) {
        let quoted = checked(serde_json::to_string(&raw).map_err(Into::into))?;
        let quoted_dimension = checked(serde_json::to_string(&dimension).map_err(Into::into))?;
        let wire = format!(
            "{{\"resources\":[{quoted}],\"ceilings\":[{{\"dimension\":{quoted_dimension},\
             \"max_value\":7}}],\"allowed_ops\":1,\"not_before_unix_s\":0,\
             \"expires_at_unix_s\":1,\"remaining_delegation_depth\":0}}"
        );
        let decoded = checked(decode_wire(&wire))?;
        match ResourcePrefix::parse(&raw) {
            Err(error) => prop_assert_eq!(decoded, Err(error)),
            Ok(prefix) => {
                let Ok(Some(set)) = decoded else {
                    return Err(TestCaseError::fail(format!("{raw:?} refused: {decoded:?}")));
                };
                prop_assert_eq!(
                    set.resources(),
                    &ResourceScope::Prefixes(PrefixSet::from_prefixes([prefix]))
                );
                prop_assert_eq!(
                    set.ceilings().as_slice().first().and_then(NumericCeiling::dimension_name),
                    Some(dimension.as_str())
                );
                let encoded = checked(set.encode_json_value().map_err(Into::into))?;
                prop_assert_eq!(checked(decode_wire(&encoded))?, Ok(Some(set)));
            }
        }
    }
}

// ── Sixteen-entry budgets under meet ───────────────────────────────────────

const fn core(ops: u64, not_before: u64, expires: u64, depth: u8) -> CaveatCore {
    CaveatCore {
        allowed_ops: OpBitmask::new(ops),
        not_before_unix_s: not_before,
        expires_at_unix_s: expires,
        remaining_delegation_depth: depth,
    }
}

const fn open_core() -> CaveatCore {
    core(0b1, 0, 1_000, 4)
}

fn ceiling_block(tag: &str, max: u64) -> Fallible<CeilingSet> {
    let entries = (0..MAX_CAVEAT_CEILINGS)
        .map(|index| NumericCeiling::new(&format!("{tag}{index:02}"), max))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CeilingSet::new(entries)?)
}

fn prefix_block(broad: &str, narrow_under: &str) -> Fallible<PrefixSet> {
    let mut items = vec![ResourcePrefix::parse(&format!("/{broad}"))?];
    for index in 1..MAX_CAVEAT_PREFIXES {
        items.push(ResourcePrefix::parse(&format!(
            "/{narrow_under}/n{index:02}"
        ))?);
    }
    Ok(PrefixSet::new(items)?)
}

const fn request_on<'a>(
    audience: &'a Identifier<'a>,
    path: &'a str,
    spends: &'a [CeilingSpend],
) -> CaveatRequest<'a> {
    CaveatRequest {
        target_audience: audience,
        target_resource_path: path,
        required_ops: OpBitmask::new(0b1),
        requested_spends: spends,
        eval_unix_s: 500,
    }
}

fn two_full_ceiling_sets() -> Fallible<CaveatSet> {
    let left = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        ceiling_block("l", 7)?,
        open_core(),
    )?;
    let right = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        ceiling_block("r", 9)?,
        open_core(),
    )?;
    Ok(left.meet(&right))
}

fn two_full_prefix_sets() -> Fallible<CaveatSet> {
    let left = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Prefixes(prefix_block("A", "B")?),
        CeilingSet::empty(),
        open_core(),
    )?;
    let right = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Prefixes(prefix_block("B", "A")?),
        CeilingSet::empty(),
        open_core(),
    )?;
    Ok(left.meet(&right))
}

#[test]
fn full_budget_ceiling_meet_enforces_all_thirty_two_dimensions() -> TestResult {
    let met = two_full_ceiling_sets()?;
    let audience = identifier(0xB0, VerKeyCode::Ed25519)?;
    for (tag, max) in [("l", 7_u64), ("r", 9_u64)] {
        for index in 0..MAX_CAVEAT_CEILINGS {
            let dimension = format!("{tag}{index:02}");
            let at_bound = [CeilingSpend::new(&dimension, max)?];
            let past_bound = [CeilingSpend::new(&dimension, max + 1)?];
            assert_eq!(
                met.permits(&request_on(&audience, "/x", &at_bound)),
                CaveatVerdict::Permitted,
                "{dimension}"
            );
            assert_eq!(
                met.permits(&request_on(&audience, "/x", &past_bound)),
                CaveatVerdict::Denied(CaveatDenial::CeilingExceeded),
                "{dimension}"
            );
        }
    }
    Ok(())
}

/// The sixteen-entry budget bounds one wire statement; `meet` is total and
/// keeps every restriction of both operands, so its result can exceed that
/// budget. Dropping entries to fit would widen authority, so an over-budget
/// meet must say it cannot be minted, and must never be encoded.
fn assert_unmintable(met: &CaveatSet) {
    assert_eq!(met.validate_for_mint(), Err(CaveatError::BudgetExceeded));
    assert_eq!(met.encode_json_value(), Err(CaveatError::BudgetExceeded));
}

fn assert_round_trips(set: &CaveatSet) -> TestResult {
    assert_eq!(set.validate_for_mint(), Ok(()));
    assert_eq!(
        decode_wire(&set.encode_json_value()?)?.as_ref(),
        Ok(&Some(set.clone()))
    );
    Ok(())
}

#[test]
fn full_budget_ceiling_meet_is_refused_at_mint_until_it_fits_the_wire_budget() -> TestResult {
    let over = two_full_ceiling_sets()?;
    assert_eq!(over.ceilings().as_slice().len(), 32);
    assert_unmintable(&over);

    let with_ceilings = |count: usize| -> Fallible<CaveatSet> {
        let kept = over.ceilings().as_slice()[..count].to_vec();
        Ok(CaveatSet::unrestricted().meet(&CaveatSet::new(
            AudienceScope::Any,
            ResourceScope::Unrestricted,
            CeilingSet::new(kept)?,
            open_core(),
        )?))
    };
    let full = with_ceilings(MAX_CAVEAT_CEILINGS)?;
    assert_round_trips(&full)?;

    let extra = CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::new(vec![NumericCeiling::new("zz", 1)?])?,
        open_core(),
    )?;
    let one_over = full.meet(&extra);
    assert_eq!(one_over.ceilings().as_slice().len(), 17);
    assert_unmintable(&one_over);
    let refilled = with_ceilings(MAX_CAVEAT_CEILINGS - 1)?.meet(&extra);
    assert_eq!(refilled.ceilings().as_slice().len(), MAX_CAVEAT_CEILINGS);
    assert_round_trips(&refilled)
}

#[test]
fn full_budget_prefix_meet_keeps_only_the_shared_resources() -> TestResult {
    let met = two_full_prefix_sets()?;
    let audience = identifier(0xB1, VerKeyCode::Ed25519)?;
    for (path, expected) in [
        ("/A/n01/doc", CaveatVerdict::Permitted),
        ("/B/n15", CaveatVerdict::Permitted),
        ("/A", CaveatVerdict::Denied(CaveatDenial::ResourceDenied)),
        (
            "/A/other",
            CaveatVerdict::Denied(CaveatDenial::ResourceDenied),
        ),
        (
            "/B/n16",
            CaveatVerdict::Denied(CaveatDenial::ResourceDenied),
        ),
        (
            "/A/n011",
            CaveatVerdict::Denied(CaveatDenial::ResourceDenied),
        ),
    ] {
        assert_eq!(
            met.permits(&request_on(&audience, path, &[])),
            expected,
            "{path}"
        );
    }
    Ok(())
}

/// The same boundary on resource prefixes, where a further meet narrows an
/// over-budget set back to one that fits.
#[test]
fn full_budget_prefix_meet_is_refused_at_mint_until_it_is_narrowed() -> TestResult {
    let over = two_full_prefix_sets()?;
    let held = |set: &CaveatSet| match set.resources() {
        ResourceScope::Prefixes(prefixes) => prefixes.as_slice().len(),
        ResourceScope::Unrestricted => usize::MAX,
    };
    assert_eq!(held(&over), 30);
    assert_unmintable(&over);

    let scoped = |items: &[&str]| -> Fallible<CaveatSet> {
        Ok(CaveatSet::new(
            AudienceScope::Any,
            prefix_scope(items)?,
            CeilingSet::empty(),
            open_core(),
        )?)
    };
    let half = over.meet(&scoped(&["/A"])?);
    assert_eq!(held(&half), 15);
    assert_round_trips(&half)?;
    let full = over.meet(&scoped(&["/A", "/B/n01"])?);
    assert_eq!(held(&full), MAX_CAVEAT_PREFIXES);
    assert_round_trips(&full)?;
    let one_over = over.meet(&scoped(&["/A", "/B/n01", "/B/n02"])?);
    assert_eq!(held(&one_over), 17);
    assert_unmintable(&one_over);
    Ok(())
}

#[test]
fn full_budget_audience_meet_is_the_exact_intersection_and_round_trips() -> TestResult {
    let all = (0_u8..24)
        .map(|seed| identifier(seed, VerKeyCode::Ed25519))
        .collect::<Fallible<Vec<_>>>()?;
    let scoped = |members: &[Identifier<'static>]| -> Fallible<CaveatSet> {
        Ok(CaveatSet::new(
            AudienceScope::Restricted(AudienceSet::new(members.to_vec())?),
            ResourceScope::Unrestricted,
            CeilingSet::empty(),
            open_core(),
        )?)
    };
    let met = scoped(&all[..MAX_CAVEAT_AUDIENCES])?.meet(&scoped(&all[8..])?);
    for (index, audience) in all.iter().enumerate() {
        let expected = if (8..MAX_CAVEAT_AUDIENCES).contains(&index) {
            CaveatVerdict::Permitted
        } else {
            CaveatVerdict::Denied(CaveatDenial::AudienceDenied)
        };
        assert_eq!(
            met.permits(&request_on(audience, "/x", &[])),
            expected,
            "{index}"
        );
    }
    assert_eq!(decode_wire(&met.encode_json_value()?)?, Ok(Some(met)));
    assert_eq!(
        scoped(&all[..8])?.meet(&scoped(&all[8..])?),
        CaveatSet::nothing()
    );
    Ok(())
}

#[test]
fn seventeen_entries_are_refused_at_every_mint_and_decode_boundary() -> TestResult {
    let audiences = (0_u8..17)
        .map(|seed| identifier(seed, VerKeyCode::Ed25519))
        .collect::<Fallible<Vec<_>>>()?;
    assert_eq!(
        AudienceSet::new(audiences.clone()),
        Err(CaveatError::BudgetExceeded)
    );
    let prefixes = (0..17)
        .map(|index| ResourcePrefix::parse(&format!("/p{index:02}")))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        PrefixSet::new(prefixes.clone()),
        Err(CaveatError::BudgetExceeded)
    );
    let ceilings = (0..17)
        .map(|index| NumericCeiling::new(&format!("d{index:02}"), 1))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(CeilingSet::new(ceilings), Err(CaveatError::BudgetExceeded));

    let tail = "\"allowed_ops\":1,\"not_before_unix_s\":0,\"expires_at_unix_s\":1,\
                \"remaining_delegation_depth\":0";
    let audience_items: Vec<String> = audiences
        .iter()
        .map(|id| match id {
            Identifier::Basic(prefix) => format!("\"{}\"", prefix.to_qb64()),
            Identifier::SelfAddressing(said) => format!("\"{}\"", said.to_qb64()),
        })
        .collect();
    let prefix_items: Vec<String> = prefixes
        .iter()
        .map(|prefix| format!("\"{}\"", prefix.as_str()))
        .collect();
    let ceiling_items: Vec<String> = (0..17)
        .map(|index| format!("{{\"dimension\":\"d{index:02}\",\"max_value\":1}}"))
        .collect();
    for member in [
        format!("\"audiences\":[{}]", audience_items.join(",")),
        format!("\"resources\":[{}]", prefix_items.join(",")),
        format!("\"ceilings\":[{}]", ceiling_items.join(",")),
    ] {
        assert_eq!(
            decode_wire(&format!("{{{member},{tail}}}"))?,
            Err(CaveatError::BudgetExceeded),
            "{member}"
        );
    }
    Ok(())
}

// ── Wire decoding attacks ──────────────────────────────────────────────────

const CORE_TAIL: &str = "\"allowed_ops\":1,\"not_before_unix_s\":0,\"expires_at_unix_s\":9,\
                         \"remaining_delegation_depth\":0";

fn assert_refused(cases: &[(String, CaveatError)]) -> TestResult {
    for (wire, expected) in cases {
        assert_eq!(decode_wire(wire)?, Err(*expected), "{wire}");
    }
    Ok(())
}

#[test]
fn unknown_duplicate_and_empty_wire_members_are_refused() -> TestResult {
    assert_refused(&[
        (
            format!("{{\"extra\":1,{CORE_TAIL}}}"),
            CaveatError::UnknownField,
        ),
        (
            format!(
                "{{\"ceilings\":[{{\"dimension\":\"usd\",\"max_value\":1,\"x\":1}}],{CORE_TAIL}}}"
            ),
            CaveatError::UnknownField,
        ),
        (
            format!(
                "{{\"ceilings\":[{{\"dimension\":\"usd\",\"max_value\":1}},{{\"dimension\":\"usd\",\"max_value\":2}}],{CORE_TAIL}}}"
            ),
            CaveatError::DuplicateCeilingDimension,
        ),
        (
            format!("{{\"audiences\":[],{CORE_TAIL}}}"),
            CaveatError::EmptyOrInvertedOnMint,
        ),
        (
            format!("{{\"resources\":[],{CORE_TAIL}}}"),
            CaveatError::EmptyOrInvertedOnMint,
        ),
    ])?;
    for not_an_object in ["[]", "\"x\"", "1", "null", "true"] {
        assert_eq!(
            decode_wire(not_an_object)?,
            Err(CaveatError::MalformedField),
            "{not_an_object}"
        );
    }
    Ok(())
}

#[test]
fn ill_typed_or_out_of_range_wire_core_fields_are_refused() -> TestResult {
    assert_refused(&[
        (
            String::from(
                "{\"allowed_ops\":0,\"not_before_unix_s\":0,\"expires_at_unix_s\":9,\"remaining_delegation_depth\":0}",
            ),
            CaveatError::EmptyOrInvertedOnMint,
        ),
        (
            String::from(
                "{\"allowed_ops\":1,\"not_before_unix_s\":9,\"expires_at_unix_s\":9,\"remaining_delegation_depth\":0}",
            ),
            CaveatError::EmptyOrInvertedOnMint,
        ),
        (
            String::from(
                "{\"allowed_ops\":1,\"not_before_unix_s\":0,\"expires_at_unix_s\":9,\"remaining_delegation_depth\":256}",
            ),
            CaveatError::MalformedField,
        ),
        (
            String::from(
                "{\"allowed_ops\":1,\"not_before_unix_s\":0,\"expires_at_unix_s\":9,\"remaining_delegation_depth\":-1}",
            ),
            CaveatError::MalformedField,
        ),
        (
            String::from(
                "{\"allowed_ops\":1.0,\"not_before_unix_s\":0,\"expires_at_unix_s\":9,\"remaining_delegation_depth\":0}",
            ),
            CaveatError::MalformedField,
        ),
        (
            String::from(
                "{\"allowed_ops\":\"1\",\"not_before_unix_s\":0,\"expires_at_unix_s\":9,\"remaining_delegation_depth\":0}",
            ),
            CaveatError::MalformedField,
        ),
        (
            String::from(
                "{\"allowed_ops\":18446744073709551616,\"not_before_unix_s\":0,\"expires_at_unix_s\":9,\"remaining_delegation_depth\":0}",
            ),
            CaveatError::MalformedField,
        ),
        (
            String::from("{\"allowed_ops\":1,\"not_before_unix_s\":0,\"expires_at_unix_s\":9}"),
            CaveatError::MalformedField,
        ),
    ])
}

#[test]
fn malformed_wire_scopes_are_refused_with_their_own_error() -> TestResult {
    let audience = "BKGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGh";
    assert_refused(&[
        (
            format!("{{\"audiences\":[\"{audience}A\"],{CORE_TAIL}}}"),
            CaveatError::MalformedField,
        ),
        (
            format!("{{\"audiences\":[\"not-an-aid\"],{CORE_TAIL}}}"),
            CaveatError::MalformedField,
        ),
        (
            format!("{{\"audiences\":\"{audience}\",{CORE_TAIL}}}"),
            CaveatError::MalformedField,
        ),
        (
            format!("{{\"resources\":[\"/a/../b\"],{CORE_TAIL}}}"),
            CaveatError::InvalidResourcePrefix,
        ),
        (
            format!("{{\"resources\":[\"/a/\\u002e\\u002e/b\"],{CORE_TAIL}}}"),
            CaveatError::InvalidResourcePrefix,
        ),
        (
            format!("{{\"resources\":[\"/a\\u0000b\"],{CORE_TAIL}}}"),
            CaveatError::InvalidResourcePrefix,
        ),
        (
            format!(
                "{{\"ceilings\":[{{\"dimension\":\"seventeen-bytes-x\",\"max_value\":1}}],{CORE_TAIL}}}"
            ),
            CaveatError::InvalidDimensionKey,
        ),
        (
            format!("{{\"ceilings\":[{{\"dimension\":\"a b\",\"max_value\":1}}],{CORE_TAIL}}}"),
            CaveatError::InvalidDimensionKey,
        ),
    ])
}

#[test]
fn duplicate_or_escaped_duplicate_caveat_members_never_parse() {
    for wire in [
        format!("{{\"caveats\":{{{CORE_TAIL}}},\"caveats\":{{{CORE_TAIL}}}}}"),
        format!("{{\"caveats\":{{{CORE_TAIL}}},\"\\u0063aveats\":{{{CORE_TAIL}}}}}"),
        format!("{{\"caveats\":{{\"allowed_ops\":1,\"\\u0061llowed_ops\":255,{CORE_TAIL}}}}}"),
    ] {
        assert!(
            JsonObjectView::parse(wire.as_bytes(), JSON).is_err(),
            "{wire}"
        );
    }
}

// ── Resource path screening and segment boundaries ─────────────────────────

const FORBIDDEN_PATHS: [&str; 21] = [
    "",
    ".",
    "..",
    "/vault/../etc",
    "/vault/./keys",
    "/vault//keys",
    "/vault/..",
    "/vault/%2e%2e/etc",
    "/vault/%2E%2e/etc",
    "/vault/.%2E/etc",
    "/vault/..%2fetc",
    "/vault/..%2Fetc",
    "/vault\\..\\etc",
    "/vault/%5c..%5cetc",
    "/vault/%00",
    "/vault/%",
    "/vault/%2",
    "/vault/%zz",
    "/vault/\u{0}",
    "/vault/\n",
    "/vault/\u{7f}",
];

#[test]
fn traversal_tokens_are_refused_as_prefixes_and_as_targets() -> TestResult {
    let audience = identifier(0xB2, VerKeyCode::Ed25519)?;
    for path in FORBIDDEN_PATHS {
        assert_eq!(
            ResourcePrefix::parse(path),
            Err(CaveatError::InvalidResourcePrefix),
            "{path:?}"
        );
        assert_eq!(
            CaveatSet::unrestricted().permits(&request_on(&audience, path, &[])),
            CaveatVerdict::Denied(CaveatDenial::MalformedTargetResource),
            "{path:?}"
        );
    }
    Ok(())
}

#[test]
fn prefixes_dominate_only_on_segment_boundaries() -> TestResult {
    let audience = identifier(0xB3, VerKeyCode::Ed25519)?;
    let denied = CaveatVerdict::Denied(CaveatDenial::ResourceDenied);
    let cases: [(&str, &str, CaveatVerdict); 17] = [
        ("/foo", "/foo", CaveatVerdict::Permitted),
        ("/foo", "/foo/", CaveatVerdict::Permitted),
        ("/foo", "/foo/bar", CaveatVerdict::Permitted),
        ("/foo", "/foobar", denied),
        ("/foo", "/foo.bar", denied),
        ("/foo", "/foo-bar", denied),
        ("/foo", "/f", denied),
        ("/foo", "/Foo", denied),
        ("/foo", "foo", denied),
        ("/foo", "/bar/foo", denied),
        ("/foo", "/%66oo/bar", denied),
        ("/foo", "/foo\u{301}", denied),
        ("/foo/", "/foo", denied),
        ("/foo/", "/foo/", CaveatVerdict::Permitted),
        ("/foo/", "/foo/bar", CaveatVerdict::Permitted),
        ("/foo/", "/foobar", denied),
        ("/", "/anything/at/all", CaveatVerdict::Permitted),
    ];
    for (prefix, path, expected) in cases {
        let parsed = ResourcePrefix::parse(prefix)?;
        let relation = if expected == CaveatVerdict::Permitted {
            PrefixRelation::Dominates
        } else {
            PrefixRelation::Disjoint
        };
        assert_eq!(parsed.compare_prefix(path), relation, "{prefix} vs {path}");
        let scoped = CaveatSet::new(
            AudienceScope::Any,
            ResourceScope::Prefixes(PrefixSet::new(vec![parsed])?),
            CeilingSet::empty(),
            open_core(),
        )?;
        assert_eq!(
            scoped.permits(&request_on(&audience, path, &[])),
            expected,
            "{prefix} vs {path}"
        );
    }
    Ok(())
}

#[test]
fn sibling_prefixes_never_merge_and_nested_prefixes_collapse() -> TestResult {
    let set = PrefixSet::new(vec![
        ResourcePrefix::parse("/foo/bar")?,
        ResourcePrefix::parse("/foobar")?,
        ResourcePrefix::parse("/foo")?,
        ResourcePrefix::parse("/foo/")?,
    ])?;
    let kept: Vec<&str> = set.as_slice().iter().map(ResourcePrefix::as_str).collect();
    assert_eq!(kept, ["/foo", "/foobar"]);

    let narrow = PrefixSet::new(vec![ResourcePrefix::parse("/foobar/x")?])?;
    let only_foo = PrefixSet::new(vec![ResourcePrefix::parse("/foo")?])?;
    assert!(only_foo.intersect(&narrow).is_empty());
    assert_eq!(set.intersect(&narrow), narrow);
    Ok(())
}

// ── Exact permit and attenuation boundaries ────────────────────────────────

fn windowed(ceiling: u64) -> Fallible<CaveatSet> {
    Ok(CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Unrestricted,
        CeilingSet::new(vec![NumericCeiling::new("usd", ceiling)?])?,
        core(0b0110, 100, 200, 1),
    )?)
}

#[test]
fn permits_holds_the_half_open_window_and_inclusive_ceiling() -> TestResult {
    let set = windowed(50)?;
    let audience = identifier(0xB4, VerKeyCode::Ed25519)?;
    let at = |time: u64, ops: u64, spends: &[CeilingSpend]| {
        set.permits(&CaveatRequest {
            target_audience: &audience,
            target_resource_path: "/x",
            required_ops: OpBitmask::new(ops),
            requested_spends: spends,
            eval_unix_s: time,
        })
    };
    assert_eq!(
        at(99, 0b10, &[]),
        CaveatVerdict::Denied(CaveatDenial::NotYetValid)
    );
    assert_eq!(at(100, 0b10, &[]), CaveatVerdict::Permitted);
    assert_eq!(at(199, 0b10, &[]), CaveatVerdict::Permitted);
    assert_eq!(
        at(200, 0b10, &[]),
        CaveatVerdict::Denied(CaveatDenial::Expired)
    );
    assert_eq!(
        at(150, 0, &[]),
        CaveatVerdict::Denied(CaveatDenial::OperationDenied)
    );
    assert_eq!(at(150, 0b0110, &[]), CaveatVerdict::Permitted);
    assert_eq!(
        at(150, 0b0111, &[]),
        CaveatVerdict::Denied(CaveatDenial::OperationDenied)
    );

    let exact = [CeilingSpend::new("usd", 20)?, CeilingSpend::new("usd", 30)?];
    let over = [CeilingSpend::new("usd", 20)?, CeilingSpend::new("usd", 31)?];
    let wrapping = [
        CeilingSpend::new("usd", u64::MAX)?,
        CeilingSpend::new("usd", 1)?,
    ];
    let unbounded = [CeilingSpend::new("eur", u64::MAX)?];
    assert_eq!(at(150, 0b10, &exact), CaveatVerdict::Permitted);
    assert_eq!(
        at(150, 0b10, &over),
        CaveatVerdict::Denied(CaveatDenial::CeilingExceeded)
    );
    assert_eq!(
        at(150, 0b10, &wrapping),
        CaveatVerdict::Denied(CaveatDenial::CeilingExceeded)
    );
    assert_eq!(at(150, 0b10, &unbounded), CaveatVerdict::Permitted);
    Ok(())
}

/// `CaveatSet::unrestricted` is documented as the top element that "permits
/// all well-formed requests"; the last representable second is well formed.
#[test]
fn top_element_permits_the_last_representable_second() -> TestResult {
    let audience = identifier(0xB5, VerKeyCode::Ed25519)?;
    let verdict = CaveatSet::unrestricted().permits(&CaveatRequest {
        target_audience: &audience,
        target_resource_path: "/x",
        required_ops: OpBitmask::new(u64::MAX),
        requested_spends: &[],
        eval_unix_s: u64::MAX,
    });
    assert_eq!(verdict, CaveatVerdict::Permitted);
    Ok(())
}

/// `expires_at_unix_s == u64::MAX` is an open horizon. The World reads a
/// window as the seconds it admits, so an open window holds every sample and
/// a closed one stops short of its end.
#[test]
fn open_horizon_keeps_the_window_laws_at_the_last_seconds() -> TestResult {
    const SAMPLES: [u64; 6] = [0, 1, 99, u64::MAX - 2, u64::MAX - 1, u64::MAX];
    const WINDOWS: [(u64, u64); 7] = [
        (0, u64::MAX),
        (0, u64::MAX - 1),
        (0, 1),
        (99, u64::MAX),
        (u64::MAX - 2, u64::MAX - 1),
        (u64::MAX - 1, u64::MAX),
        (u64::MAX - 2, u64::MAX),
    ];
    let world = |(start, end): (u64, u64)| -> BTreeSet<u64> {
        SAMPLES
            .into_iter()
            .filter(|at| *at >= start && (end == u64::MAX || *at < end))
            .collect()
    };
    let audience = identifier(0xB3, VerKeyCode::Ed25519)?;
    let admitted = |set: &CaveatSet| -> BTreeSet<u64> {
        SAMPLES
            .into_iter()
            .filter(|at| {
                let request = CaveatRequest {
                    eval_unix_s: *at,
                    ..request_on(&audience, "/x", &[])
                };
                set.permits(&request) == CaveatVerdict::Permitted
            })
            .collect()
    };
    let minted = |(start, end): (u64, u64), depth: u8| -> Fallible<CaveatSet> {
        Ok(CaveatSet::new(
            AudienceScope::Any,
            ResourceScope::Unrestricted,
            CeilingSet::empty(),
            core(1, start, end, depth),
        )?)
    };
    for left in WINDOWS {
        let parent = minted(left, 2)?;
        assert_eq!(admitted(&parent), world(left), "{left:?}");
        assert_eq!(parent.meet(&CaveatSet::unrestricted()), parent, "{left:?}");
        assert_round_trips(&parent)?;
        for right in WINDOWS {
            let child = minted(right, 1)?;
            let shared: BTreeSet<u64> = world(left).intersection(&world(right)).copied().collect();
            assert_eq!(admitted(&parent.meet(&child)), shared, "{left:?} {right:?}");
            assert_eq!(parent.meet(&child), child.meet(&parent));
            let expected = if right.0 >= left.0 && right.1 <= left.1 {
                Ok(child.clone())
            } else {
                Err(AttenuationViolation::AuthorityWidened)
            };
            assert_eq!(
                parent.verify_attenuation(&child),
                expected,
                "{left:?} {right:?}"
            );
        }
    }
    Ok(())
}

fn scoped_parent() -> Fallible<CaveatSet> {
    Ok(CaveatSet::new(
        AudienceScope::Restricted(AudienceSet::new(vec![
            identifier(1, VerKeyCode::Ed25519)?,
            identifier(2, VerKeyCode::Ed25519)?,
        ])?),
        ResourceScope::Prefixes(PrefixSet::new(vec![ResourcePrefix::parse("/foo")?])?),
        CeilingSet::new(vec![NumericCeiling::new("usd", 50)?])?,
        core(0b0110, 100, 200, 2),
    )?)
}

/// `parent` with one field replaced; `None` keeps the parent's value.
struct Restated {
    audiences: Option<AudienceScope>,
    resources: Option<ResourceScope>,
    ceilings: Option<CeilingSet>,
    core: CaveatCore,
}

impl Restated {
    const fn core(core: CaveatCore) -> Self {
        Self {
            audiences: None,
            resources: None,
            ceilings: None,
            core,
        }
    }

    fn mint(self, parent: &CaveatSet) -> Fallible<CaveatSet> {
        Ok(CaveatSet::new(
            self.audiences.unwrap_or_else(|| parent.audiences().clone()),
            self.resources.unwrap_or_else(|| parent.resources().clone()),
            self.ceilings.unwrap_or_else(|| parent.ceilings().clone()),
            self.core,
        )?)
    }
}

#[test]
fn attenuation_scalar_boundaries_are_exact() -> TestResult {
    let parent = scoped_parent()?;
    let cases = [
        (core(0b0110, 100, 200, 1), None),
        (core(0b0110, 100, 200, 0), None),
        (core(0b0010, 150, 151, 1), None),
        (
            core(0b0110, 100, 200, 2),
            Some(AttenuationViolation::DepthNotDecreased),
        ),
        (
            core(0b0110, 100, 200, 3),
            Some(AttenuationViolation::DepthNotDecreased),
        ),
        (
            core(0b0111, 100, 200, 1),
            Some(AttenuationViolation::AuthorityWidened),
        ),
        (
            core(0b1000, 100, 200, 1),
            Some(AttenuationViolation::AuthorityWidened),
        ),
        (
            core(0b0110, 99, 200, 1),
            Some(AttenuationViolation::AuthorityWidened),
        ),
        (
            core(0b0110, 100, 201, 1),
            Some(AttenuationViolation::AuthorityWidened),
        ),
    ];
    for (stated, violation) in cases {
        let child = Restated::core(stated).mint(&parent)?;
        let expected = violation.map_or_else(|| Ok(child.clone()), Err);
        assert_eq!(parent.verify_attenuation(&child), expected, "{stated:?}");
    }

    let exhausted = Restated::core(core(0b0110, 100, 200, 0)).mint(&parent)?;
    let leaf = Restated::core(core(0b0010, 150, 160, 0)).mint(&parent)?;
    assert_eq!(
        exhausted.verify_attenuation(&leaf),
        Err(AttenuationViolation::DepthExhausted)
    );
    assert_eq!(
        CaveatSet::nothing().verify_attenuation(&leaf),
        Err(AttenuationViolation::DepthExhausted)
    );
    assert_eq!(
        parent.verify_attenuation(&CaveatSet::unrestricted()),
        Err(AttenuationViolation::DepthNotDecreased)
    );
    assert_eq!(
        parent.verify_attenuation(&CaveatSet::nothing()),
        Ok(CaveatSet::nothing())
    );
    Ok(())
}

const LOWERED: CaveatCore = core(0b0110, 100, 200, 1);

fn prefix_scope(items: &[&str]) -> Fallible<ResourceScope> {
    let parsed = items
        .iter()
        .map(|item| ResourcePrefix::parse(item))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ResourceScope::Prefixes(PrefixSet::new(parsed)?))
}

fn ceiling_set(items: &[(&str, u64)]) -> Fallible<CeilingSet> {
    let parsed = items
        .iter()
        .map(|(dimension, max)| NumericCeiling::new(dimension, *max))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CeilingSet::new(parsed)?)
}

fn audience_scope(seeds: &[u8]) -> Fallible<AudienceScope> {
    let members = seeds
        .iter()
        .map(|seed| identifier(*seed, VerKeyCode::Ed25519))
        .collect::<Fallible<Vec<_>>>()?;
    Ok(AudienceScope::Restricted(AudienceSet::new(members)?))
}

/// Each restatement lowers depth by one, so only its widened field decides.
fn assert_restatements(cases: Vec<(Restated, bool)>) -> TestResult {
    let parent = scoped_parent()?;
    for (index, (restated, accepted)) in cases.into_iter().enumerate() {
        let child = restated.mint(&parent)?;
        let expected = if accepted {
            Ok(child.clone())
        } else {
            Err(AttenuationViolation::AuthorityWidened)
        };
        assert_eq!(parent.verify_attenuation(&child), expected, "case {index}");
    }
    Ok(())
}

#[test]
fn attenuation_audience_boundaries_are_exact() -> TestResult {
    let restate = |scope: AudienceScope| Restated {
        audiences: Some(scope),
        ..Restated::core(LOWERED)
    };
    assert_restatements(vec![
        (restate(audience_scope(&[2])?), true),
        (restate(audience_scope(&[1, 2])?), true),
        (restate(audience_scope(&[3])?), false),
        (restate(audience_scope(&[1, 2, 3])?), false),
        (restate(AudienceScope::Any), false),
    ])
}

#[test]
fn attenuation_resource_boundaries_are_exact() -> TestResult {
    let restate = |scope: ResourceScope| Restated {
        resources: Some(scope),
        ..Restated::core(LOWERED)
    };
    assert_restatements(vec![
        (restate(prefix_scope(&["/foo"])?), true),
        (restate(prefix_scope(&["/foo/bar"])?), true),
        (restate(prefix_scope(&["/foo/"])?), true),
        (restate(prefix_scope(&["/foobar"])?), false),
        (restate(prefix_scope(&["/f"])?), false),
        (restate(prefix_scope(&["/"])?), false),
        (restate(prefix_scope(&["/foo", "/other"])?), false),
        (restate(ResourceScope::Unrestricted), false),
    ])
}

#[test]
fn attenuation_ceiling_boundaries_are_exact() -> TestResult {
    let restate = |set: CeilingSet| Restated {
        ceilings: Some(set),
        ..Restated::core(LOWERED)
    };
    assert_restatements(vec![
        (restate(ceiling_set(&[("usd", 50)])?), true),
        (restate(ceiling_set(&[("usd", 49)])?), true),
        (restate(ceiling_set(&[("usd", 0)])?), true),
        (restate(ceiling_set(&[("usd", 50), ("eur", 5)])?), true),
        (restate(ceiling_set(&[("usd", 51)])?), false),
        (restate(ceiling_set(&[("usd", u64::MAX)])?), false),
        (restate(ceiling_set(&[("eur", 1)])?), false),
        (restate(CeilingSet::empty()), false),
    ])
}

// ── Credential forests for the multi-hop fold ──────────────────────────────

struct Party {
    aid: Identifier<'static>,
    snapshot: KeyStateSnapshot,
}

impl Party {
    fn incept(seed: u8) -> Fallible<Self> {
        let pair = KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]);
        let next = KeyPair::<Ed25519>::from_seed_bytes(&[seed.wrapping_add(100); 32]);
        let key = VerifyingKey::from_matter(pair.verfer(VerKeyCode::Ed25519)?.into_static());
        let commitment = Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            next.verfer(VerKeyCode::Ed25519)?.to_qb64().as_bytes(),
        )?);
        let built = InceptionBuilder::new()
            .keys(vec![key])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![commitment])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let KeriEvent::Inception(icp) = KeriEvent::deserialize(built.as_bytes(), JSON)? else {
            return Err("expected an inception".into());
        };
        let snapshot = KeyStateSnapshot::genesis(&icp);
        let aid = snapshot.view().prefix().clone().into_static();
        Ok(Self { aid, snapshot })
    }
}

#[derive(Clone, Copy)]
struct Link {
    label: &'static str,
    target: usize,
    operator: Option<EdgeOperator>,
}

const fn delegating(label: &'static str, target: usize) -> Link {
    Link {
        label,
        target,
        operator: None,
    }
}

const fn evidence(label: &'static str, target: usize) -> Link {
    Link {
        label,
        target,
        operator: Some(EdgeOperator::Ni2I),
    }
}

struct Draft<'a> {
    issuer: usize,
    issuee: usize,
    caveats: Option<&'a CaveatSet>,
    links: &'a [Link],
    disclosure: AcdcDisclosure,
}

impl<'a> Draft<'a> {
    const fn new(from: usize, to: usize, caveats: Option<&'a CaveatSet>) -> Self {
        Self {
            issuer: from,
            issuee: to,
            caveats,
            links: &[],
            disclosure: AcdcDisclosure::Full,
        }
    }

    const fn linked(mut self, links: &'a [Link]) -> Self {
        self.links = links;
        self
    }

    const fn compact_attributes(mut self) -> Self {
        self.disclosure = AcdcDisclosure::Selective {
            attributes: SectionDisclosure::CompactSaid,
            edges: SectionDisclosure::Expanded,
            rules: SectionDisclosure::Expanded,
        };
        self
    }
}

struct Forest {
    schema: Said<'static>,
    parties: Vec<Party>,
    credentials: Vec<(SerializedAcdc, usize)>,
}

const fn forest_limits() -> CredentialVerificationLimits {
    CredentialVerificationLimits {
        json: JSON,
        max_document_bytes: 16_384,
        max_nodes: 16,
        max_chain_depth: 8,
    }
}

impl Forest {
    fn new(parties: u8) -> Fallible<Self> {
        let schema = Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(vec![0x5C; 32])?
                .build()?
                .into_static(),
        );
        let members = (1..=parties)
            .map(Party::incept)
            .collect::<Fallible<Vec<_>>>()?;
        Ok(Self {
            schema,
            parties: members,
            credentials: Vec::new(),
        })
    }

    fn issue(&mut self, draft: &Draft<'_>) -> Fallible<usize> {
        let serial = self.credentials.len();
        let extra = match draft.caveats {
            Some(caveats) => format!(
                "{{\"serial\":\"{serial}\",\"caveats\":{}}}",
                caveats.encode_json_value()?
            ),
            None => format!("{{\"serial\":\"{serial}\"}}"),
        };
        let rules: Vec<EdgeRule<'_>> = draft
            .links
            .iter()
            .map(|link| {
                let rule =
                    EdgeRule::new(link.label, self.credentials[link.target].0.said().clone());
                match link.operator {
                    Some(operator) => rule.with_operator(operator),
                    None => rule,
                }
            })
            .collect();
        let attributed = AcdcBuilder::with_schema_said(
            self.parties[draft.issuer].aid.clone(),
            self.schema.clone(),
        )
        .targeted_attributes(self.parties[draft.issuee].aid.clone(), Some(&extra))?;
        let edged = if rules.is_empty() {
            attributed
        } else {
            attributed.edges(None, &rules)?
        };
        let body = edged.disclosure(draft.disclosure).build()?;
        self.credentials.push((body, draft.issuer));
        Ok(self.credentials.len() - 1)
    }

    fn graph(&self, root: usize) -> Result<VerifiedCredentialGraph, CredentialVerificationError> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let states: Vec<KeyState<'_>> = self
            .parties
            .iter()
            .map(|party| party.snapshot.view())
            .collect();
        let saids: Vec<String> = self
            .credentials
            .iter()
            .map(|(body, _)| body.said().to_qb64())
            .collect();
        let held = |index: usize| {
            let (body, issuer) = &self.credentials[index];
            CredentialEvidence::from_host_accepted(
                body.as_bytes(),
                Some(&schema),
                None,
                None,
                Some(&states[*issuer]),
            )
        };
        let chain: Vec<ChainCredential<'_, '_>> = (0..self.credentials.len())
            .filter(|index| *index != root)
            .map(|index| ChainCredential {
                said: &saids[index],
                evidence: held(index),
            })
            .collect();
        CredentialVerifier::verify_graph_with_profile(
            &held(root),
            &chain,
            &CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional),
            forest_limits(),
        )
    }

    fn effective(&self, root: usize) -> Fallible<Result<CaveatSet, CaveatError>> {
        Ok(self.graph(root)?.effective_caveats(JSON))
    }
}

fn grant(prefix: &str, ops: u64, depth: u8) -> Fallible<CaveatSet> {
    Ok(CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Prefixes(PrefixSet::new(vec![ResourcePrefix::parse(prefix)?])?),
        CeilingSet::new(vec![NumericCeiling::new("usd", 100)?])?,
        core(ops, 10, 900, depth),
    )?)
}

fn stepped(set: &CaveatSet, depth: u8) -> Fallible<CaveatSet> {
    Ok(CaveatSet::new(
        set.audiences().clone(),
        set.resources().clone(),
        set.ceilings().clone(),
        CaveatCore {
            remaining_delegation_depth: depth,
            ..set.core()
        },
    )?)
}

const fn grants_no_authority(outcome: &Result<CaveatSet, CaveatError>) -> bool {
    match outcome {
        Ok(set) => {
            set.allowed_ops().bits() == 0 || set.not_before_unix_s() >= set.expires_at_unix_s()
        }
        Err(_) => true,
    }
}

// ── Multi-hop fold attacks ─────────────────────────────────────────────────

/// `W0-2`: "Fold `meet` from the root grant along `Delegating` edges only."
/// Party 1 issues party 2 a credential that grants nothing. Party 2 then
/// issues a credential over an `I2I` edge to it and states the widest caveat
/// that mints. A node that holds its authority by delegation is not a root,
/// so it has no root grant of its own to mint from.
#[test]
fn self_minted_caveats_under_a_caveatless_delegating_parent_grant_nothing() -> TestResult {
    let mut forest = Forest::new(3)?;
    let identity = forest.issue(&Draft::new(0, 1, None))?;
    let broad = CaveatSet::unrestricted();
    let minted =
        forest.issue(&Draft::new(1, 2, Some(&broad)).linked(&[delegating("auth", identity)]))?;

    let graph = forest.graph(minted)?;
    let root = graph.nodes().last().ok_or("missing root node")?;
    assert_eq!(root.edges()[0].authority(), EdgeAuthority::Delegating);

    let outcome = graph.effective_caveats(JSON);
    assert!(
        grants_no_authority(&outcome),
        "a delegate minted authority its delegating parent never granted: {outcome:?}"
    );
    Ok(())
}

/// The escalation the self-mint enables. An owner grants party 2 `/a` with no
/// further delegation. Party 2 references that grant as evidence only, hangs
/// its credential off a caveat-less identity credential instead, and states
/// `/` with every operation.
#[test]
fn narrow_grant_holder_cannot_escalate_through_a_caveatless_identity_credential() -> TestResult {
    let mut forest = Forest::new(4)?;
    let narrow = grant("/a", 0b01, 0)?;
    let owner_grant = forest.issue(&Draft::new(0, 1, Some(&narrow)))?;
    let identity = forest.issue(&Draft::new(3, 1, None))?;
    let broad = grant("/", u64::MAX, 9)?;
    let escalated = forest.issue(
        &Draft::new(1, 2, Some(&broad))
            .linked(&[delegating("id", identity), evidence("grant", owner_grant)]),
    )?;

    let outcome = forest.effective(escalated)?;
    assert!(
        grants_no_authority(&outcome),
        "holder of {narrow:?} walked away with {outcome:?}"
    );
    Ok(())
}

#[test]
fn caveatless_intermediate_cannot_launder_a_wider_child() -> TestResult {
    let mut forest = Forest::new(4)?;
    let root_grant = grant("/a", 0b01, 3)?;
    let top = forest.issue(&Draft::new(0, 1, Some(&root_grant)))?;
    let silent = forest.issue(&Draft::new(1, 2, None).linked(&[delegating("up", top)]))?;

    let wider_resource = grant("/", 0b01, 0)?;
    let wider_ops = grant("/a", 0b11, 0)?;
    let same_depth = grant("/a", 0b01, 2)?;
    for (stated, violation) in [
        (&wider_resource, AttenuationViolation::AuthorityWidened),
        (&wider_ops, AttenuationViolation::AuthorityWidened),
        (&same_depth, AttenuationViolation::DepthNotDecreased),
    ] {
        let child =
            forest.issue(&Draft::new(2, 3, Some(stated)).linked(&[delegating("up", silent)]))?;
        assert_eq!(
            forest.effective(child)?,
            Err(CaveatError::Attenuation(violation)),
            "{stated:?}"
        );
    }

    let honest = grant("/a/b", 0b01, 1)?;
    let child =
        forest.issue(&Draft::new(2, 3, Some(&honest)).linked(&[delegating("up", silent)]))?;
    assert_eq!(forest.effective(child)?, Ok(honest));
    Ok(())
}

#[test]
fn every_delegating_hop_spends_depth_even_without_stated_caveats() -> TestResult {
    let mut forest = Forest::new(4)?;
    let root_grant = grant("/a", 0b01, 1)?;
    let top = forest.issue(&Draft::new(0, 1, Some(&root_grant)))?;
    let first = forest.issue(&Draft::new(1, 2, None).linked(&[delegating("up", top)]))?;
    assert_eq!(forest.effective(first)?, Ok(stepped(&root_grant, 0)?));

    let second = forest.issue(&Draft::new(2, 3, None).linked(&[delegating("up", first)]))?;
    assert_eq!(
        forest.effective(second)?,
        Err(CaveatError::Attenuation(
            AttenuationViolation::DepthExhausted
        ))
    );
    Ok(())
}

#[test]
fn diamond_with_a_caveatless_delegating_parent_stays_under_the_granting_parent() -> TestResult {
    let mut forest = Forest::new(4)?;
    let narrow = grant("/a", 0b01, 2)?;
    let granting = forest.issue(&Draft::new(0, 1, Some(&narrow)))?;
    let silent = forest.issue(&Draft::new(3, 1, None))?;
    let both = [
        delegating("granting", granting),
        delegating("silent", silent),
    ];

    let inheriting = forest.issue(&Draft::new(1, 2, None).linked(&both))?;
    assert_eq!(forest.effective(inheriting)?, Ok(stepped(&narrow, 1)?));

    let wider = grant("/", 0b11, 1)?;
    let widening = forest.issue(&Draft::new(1, 2, Some(&wider)).linked(&both))?;
    assert_eq!(
        forest.effective(widening)?,
        Err(CaveatError::Attenuation(
            AttenuationViolation::AuthorityWidened
        ))
    );
    Ok(())
}

/// Party 1 holds `narrow` and issues party 2 a credential that restates
/// nothing, so `narrow` flows through it. Party 3 grants party 2 `broad`.
/// The child draws on exactly the grants its delegating edges name.
#[test]
fn an_inherited_narrow_grant_binds_only_the_children_that_draw_on_it() -> TestResult {
    let mut forest = Forest::new(5)?;
    let narrow = grant("/a", 0b01, 3)?;
    let broad = grant("/", 0b11, 5)?;
    let first = forest.issue(&Draft::new(0, 1, Some(&narrow)))?;
    let silent = forest.issue(&Draft::new(1, 2, None).linked(&[delegating("up", first)]))?;
    let second = forest.issue(&Draft::new(3, 2, Some(&broad)))?;
    for links in [
        [delegating("silent", silent), delegating("broad", second)],
        [delegating("broad", second), delegating("silent", silent)],
    ] {
        let both = forest.issue(&Draft::new(2, 4, None).linked(&links))?;
        assert_eq!(forest.effective(both)?, Ok(stepped(&narrow, 1)?));
        let claiming = grant("/", 0b11, 0)?;
        let widened = forest.issue(&Draft::new(2, 4, Some(&claiming)).linked(&links))?;
        assert_eq!(
            forest.effective(widened)?,
            Err(CaveatError::Attenuation(
                AttenuationViolation::AuthorityWidened
            ))
        );
    }
    let only_broad = forest.issue(&Draft::new(2, 4, None).linked(&[delegating("up", second)]))?;
    assert_eq!(forest.effective(only_broad)?, Ok(stepped(&broad, 4)?));
    let only_narrow = forest.issue(&Draft::new(2, 4, None).linked(&[delegating("up", silent)]))?;
    assert_eq!(forest.effective(only_narrow)?, Ok(stepped(&narrow, 1)?));
    Ok(())
}

/// A caveat-less subtree of any shape holds nothing, so no depth or fan-out
/// of it lets the node below it speak for itself.
#[test]
fn a_caveatless_diamond_grants_nothing_at_any_depth() -> TestResult {
    let mut forest = Forest::new(5)?;
    let top = forest.issue(&Draft::new(0, 1, None))?;
    let left = forest.issue(&Draft::new(1, 2, None).linked(&[delegating("up", top)]))?;
    let right = forest.issue(&Draft::new(1, 2, None).linked(&[delegating("up", top)]))?;
    let arms = [delegating("left", left), delegating("right", right)];
    let broad = CaveatSet::unrestricted();
    let claimed = forest.issue(&Draft::new(2, 3, Some(&broad)).linked(&arms))?;
    assert_eq!(
        forest.effective(claimed)?,
        Err(CaveatError::MissingAuthorityGrant)
    );
    let below = forest.issue(&Draft::new(3, 4, None).linked(&[delegating("up", claimed)]))?;
    assert_eq!(
        forest.effective(below)?,
        Err(CaveatError::MissingAuthorityGrant)
    );
    Ok(())
}

#[test]
fn evidence_parent_grant_never_reaches_the_child() -> TestResult {
    let mut forest = Forest::new(4)?;
    let narrow = grant("/a", 0b01, 2)?;
    let broad = grant("/", u64::MAX, 9)?;
    let granting = forest.issue(&Draft::new(0, 1, Some(&narrow)))?;
    let reference = forest.issue(&Draft::new(3, 1, Some(&broad)))?;
    let both = [delegating("auth", granting), evidence("ref", reference)];

    let inheriting = forest.issue(&Draft::new(1, 2, None).linked(&both))?;
    assert_eq!(forest.effective(inheriting)?, Ok(stepped(&narrow, 1)?));

    let claiming = grant("/", u64::MAX, 1)?;
    let widening = forest.issue(&Draft::new(1, 2, Some(&claiming)).linked(&both))?;
    assert_eq!(
        forest.effective(widening)?,
        Err(CaveatError::Attenuation(
            AttenuationViolation::AuthorityWidened
        ))
    );

    let evidence_only =
        forest.issue(&Draft::new(1, 2, None).linked(&[evidence("ref", reference)]))?;
    assert_eq!(forest.effective(evidence_only)?, Ok(CaveatSet::nothing()));
    Ok(())
}

#[test]
fn evidence_hop_between_delegating_nodes_stops_the_grant() -> TestResult {
    let mut forest = Forest::new(4)?;
    let far = grant("/", u64::MAX, 9)?;
    let top = forest.issue(&Draft::new(0, 1, Some(&far)))?;

    let silent_middle = forest.issue(&Draft::new(1, 2, None).linked(&[evidence("ref", top)]))?;
    let silent_leaf =
        forest.issue(&Draft::new(2, 3, None).linked(&[delegating("up", silent_middle)]))?;
    assert_eq!(
        forest.effective(silent_leaf)?,
        Err(CaveatError::MissingAuthorityGrant)
    );

    let own = grant("/a", 0b01, 2)?;
    let granting_middle =
        forest.issue(&Draft::new(1, 2, Some(&own)).linked(&[evidence("ref", top)]))?;
    let leaf =
        forest.issue(&Draft::new(2, 3, None).linked(&[delegating("up", granting_middle)]))?;
    assert_eq!(forest.effective(leaf)?, Ok(stepped(&own, 1)?));
    Ok(())
}

#[test]
fn two_granting_parents_meet_and_each_must_cover_the_child() -> TestResult {
    let mut forest = Forest::new(4)?;
    let wide = grant("/a", 0b11, 3)?;
    let deep = grant("/a/b", 0b01, 5)?;
    let first = forest.issue(&Draft::new(0, 1, Some(&wide)))?;
    let second = forest.issue(&Draft::new(3, 1, Some(&deep)))?;
    let both = [delegating("first", first), delegating("second", second)];

    let inheriting = forest.issue(&Draft::new(1, 2, None).linked(&both))?;
    assert_eq!(forest.effective(inheriting)?, Ok(grant("/a/b", 0b01, 2)?));

    let over_second = grant("/a/b", 0b11, 1)?;
    let widening = forest.issue(&Draft::new(1, 2, Some(&over_second)).linked(&both))?;
    assert_eq!(
        forest.effective(widening)?,
        Err(CaveatError::Attenuation(
            AttenuationViolation::AuthorityWidened
        ))
    );
    Ok(())
}

#[test]
fn evidence_shortcut_to_a_grandparent_never_refunds_depth() -> TestResult {
    let mut forest = Forest::new(3)?;
    let root_grant = grant("/a", 0b01, 5)?;
    let top = forest.issue(&Draft::new(0, 1, Some(&root_grant)))?;
    let middle = forest.issue(&Draft::new(1, 1, None).linked(&[delegating("up", top)]))?;

    let shortcut = forest
        .issue(&Draft::new(1, 2, None).linked(&[delegating("up", middle), evidence("ref", top)]))?;
    assert_eq!(forest.effective(shortcut)?, Ok(stepped(&root_grant, 3)?));

    let doubled = forest.issue(
        &Draft::new(1, 2, None).linked(&[delegating("direct", top), delegating("up", middle)]),
    )?;
    assert_eq!(forest.effective(doubled)?, Ok(stepped(&root_grant, 3)?));

    let twice = forest
        .issue(&Draft::new(1, 2, None).linked(&[delegating("one", top), delegating("two", top)]))?;
    assert_eq!(forest.effective(twice)?, Ok(stepped(&root_grant, 4)?));
    Ok(())
}

#[test]
fn compacted_attributes_fail_closed_on_the_delegating_path_only() -> TestResult {
    let mut forest = Forest::new(4)?;
    let root_grant = grant("/a", 0b01, 3)?;
    let top = forest.issue(&Draft::new(0, 1, Some(&root_grant)))?;

    let hidden_root = forest.issue(
        &Draft::new(1, 2, Some(&grant("/a", 0b01, 1)?))
            .linked(&[delegating("up", top)])
            .compact_attributes(),
    )?;
    assert_eq!(
        forest.effective(hidden_root)?,
        Err(CaveatError::UndisclosedAttributes)
    );

    let hidden_reference =
        forest.issue(&Draft::new(3, 1, Some(&grant("/", u64::MAX, 9)?)).compact_attributes())?;
    let leaf = forest.issue(
        &Draft::new(1, 2, None).linked(&[delegating("up", top), evidence("ref", hidden_reference)]),
    )?;
    assert_eq!(forest.effective(leaf)?, Ok(stepped(&root_grant, 2)?));

    let over_hidden =
        forest.issue(&Draft::new(1, 2, None).linked(&[delegating("up", hidden_root)]));
    let child = over_hidden?;
    assert!(matches!(
        forest.graph(child),
        Err(CredentialVerificationError::UndisclosedIssuee)
    ));
    Ok(())
}

#[test]
fn aggregate_attributes_on_the_root_fail_closed() -> TestResult {
    let mut forest = Forest::new(2)?;
    let top = forest.issue(&Draft::new(0, 1, Some(&grant("/a", 0b01, 3)?)))?;
    let agid = Digest::from_matter(forest.schema.as_matter().clone());
    let body = AcdcBuilder::with_schema_said(forest.parties[1].aid.clone(), forest.schema.clone())
        .aggregate_attributes(agid)
        .edges(
            None,
            &[EdgeRule::new(
                "up",
                forest.credentials[top].0.said().clone(),
            )],
        )?
        .build()?;
    forest.credentials.push((body, 1));
    let root = forest.credentials.len() - 1;
    assert_eq!(
        forest.effective(root)?,
        Err(CaveatError::UndisclosedAttributes)
    );
    Ok(())
}

// ── World fold over random forests ─────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorldEdge {
    Absent,
    Delegating,
    Evidence,
}

#[derive(Clone, Copy, Debug)]
enum Stance {
    /// States nothing and inherits.
    Silent,
    /// States the meet of what it inherits and its raw caveat.
    Honest,
    /// States its raw caveat whatever it inherits.
    Greedy,
}

const FOREST_NODES: usize = 4;

type WorldEdges = [[WorldEdge; FOREST_NODES]; FOREST_NODES];
/// What each already-folded node holds: `None` is "no authority".
type WorldMemo = BTreeMap<usize, Option<WorldCaveat>>;

/// Node `index` may only point at higher-numbered nodes, so the forest is
/// acyclic by construction.
fn delegating_parents(index: usize, edges: &WorldEdges) -> impl Iterator<Item = usize> + '_ {
    edges[index]
        .iter()
        .enumerate()
        .skip(index + 1)
        .filter(|(_, edge)| **edge == WorldEdge::Delegating)
        .map(|(parent, _)| parent)
}

fn meet_onto(inherited: Option<WorldCaveat>, spent: WorldCaveat) -> WorldCaveat {
    match inherited {
        Some(so_far) => so_far.meet(&spent),
        None => spent,
    }
}

/// The meet of every delegating parent's holding after one hop of depth.
/// `None` when any delegating parent holds nothing or has no depth left.
fn inherited_meet(index: usize, edges: &WorldEdges, memo: &WorldMemo) -> Option<WorldCaveat> {
    let mut inherited: Option<WorldCaveat> = None;
    for parent in delegating_parents(index, edges) {
        let held = memo.get(&parent)?.as_ref()?;
        let spent = WorldCaveat {
            depth: held.depth.checked_sub(1)?,
            ..held.clone()
        };
        inherited = Some(meet_onto(inherited, spent));
    }
    inherited
}

/// Whether `own` is a strict attenuation of every delegating parent.
fn attenuates_every_parent(
    index: usize,
    own: &WorldCaveat,
    edges: &WorldEdges,
    memo: &WorldMemo,
) -> bool {
    delegating_parents(index, edges).all(|parent| {
        memo.get(&parent)
            .and_then(Option::as_ref)
            .is_some_and(|held| own.narrows(held) && own.depth < held.depth)
    })
}

/// What the World says node `index` holds.
fn world_effective(
    index: usize,
    edges: &WorldEdges,
    own: Option<&WorldCaveat>,
    memo: &WorldMemo,
) -> Option<WorldCaveat> {
    if delegating_parents(index, edges).next().is_none() {
        return own.cloned();
    }
    let inherited = inherited_meet(index, edges, memo)?;
    let folded = match own {
        Some(caveat) if attenuates_every_parent(index, caveat, edges, memo) => {
            inherited.meet(caveat)
        }
        Some(_) => return None,
        None => inherited,
    };
    folded.inhabited().then_some(folded)
}

/// The caveat node `index` writes on the wire, given its stance.
fn world_statement(
    index: usize,
    stance: Stance,
    raw: &WorldCaveat,
    edges: &WorldEdges,
    memo: &WorldMemo,
) -> Option<WorldCaveat> {
    if delegating_parents(index, edges).next().is_none() {
        return Some(raw.clone());
    }
    match stance {
        Stance::Silent => None,
        Stance::Greedy => Some(raw.clone()),
        Stance::Honest => inherited_meet(index, edges, memo)
            .map(|inherited| inherited.meet(raw))
            .filter(WorldCaveat::inhabited),
    }
}

fn world_edges() -> impl Strategy<Value = WorldEdges> {
    let edge = prop_oneof![
        2 => Just(WorldEdge::Absent),
        3 => Just(WorldEdge::Delegating),
        2 => Just(WorldEdge::Evidence),
    ];
    proptest::array::uniform4(proptest::array::uniform4(edge))
}

fn stance() -> impl Strategy<Value = Stance> {
    prop_oneof![
        Just(Stance::Silent),
        Just(Stance::Honest),
        Just(Stance::Greedy)
    ]
}

/// Build the forest leaf-last and return the root index (world node `0`).
fn plant(
    edges: &WorldEdges,
    stated: &[Option<WorldCaveat>],
    audiences: &[Identifier<'static>],
) -> Fallible<(Forest, usize)> {
    let mut forest = Forest::new(1)?;
    let mut slots = [0_usize; FOREST_NODES];
    for index in (0..FOREST_NODES).rev() {
        let links: Vec<Link> = edges[index]
            .iter()
            .enumerate()
            .skip(index + 1)
            .filter_map(|(parent, edge)| match edge {
                WorldEdge::Absent => None,
                WorldEdge::Delegating => Some(delegating(LABELS[parent], slots[parent])),
                WorldEdge::Evidence => Some(evidence(LABELS[parent], slots[parent])),
            })
            .collect();
        let minted = stated[index]
            .as_ref()
            .map(|world| mint(world, audiences))
            .transpose()?;
        slots[index] = forest.issue(&Draft::new(0, 0, minted.as_ref()).linked(&links))?;
    }
    Ok((forest, slots[0]))
}

const LABELS: [&str; FOREST_NODES] = ["n0", "n1", "n2", "n3"];

proptest! {
    #![proptest_config(config())]

    #[test]
    fn effective_caveats_grant_exactly_the_world_fold(
        edges in world_edges(),
        raws in proptest::collection::vec(small_world(), FOREST_NODES),
        stances in proptest::collection::vec(stance(), FOREST_NODES),
        requests in proptest::collection::vec(world_request(), 48),
    ) {
        let audiences = checked(audience_identifiers())?;
        let mut stated: Vec<Option<WorldCaveat>> = vec![None; FOREST_NODES];
        let mut memo = WorldMemo::new();
        for index in (0..FOREST_NODES).rev() {
            stated[index] = world_statement(index, stances[index], &raws[index], &edges, &memo);
            let held = world_effective(index, &edges, stated[index].as_ref(), &memo);
            memo.insert(index, held);
        }
        let expected = memo.get(&0).cloned().flatten();

        let (forest, root) = checked(plant(&edges, &stated, &audiences))?;
        let found = checked(forest.effective(root))?;
        match (&expected, &found) {
            (Some(world), Ok(set)) => {
                prop_assert_eq!(set.remaining_delegation_depth(), world.depth);
                for request in &requests {
                    prop_assert_eq!(
                        checked(production_permits(set, request, &audiences))?,
                        world.permits(request),
                        "{:?}",
                        request
                    );
                }
            }
            (Some(world), Err(error)) => {
                return Err(TestCaseError::fail(format!("world holds {world:?}, fold said {error}")));
            }
            (None, outcome) => prop_assert!(
                grants_no_authority(outcome),
                "world holds nothing, fold said {:?}",
                outcome
            ),
        }
    }
}

// ── Loop 3: the roots a fold answers to ────────────────────────────────────
//
// `effective_caveats_with_roots` names every credential whose own grant
// anchored the fold, so a host can hold each root's issuer to its trust
// anchor. The World below shares no code with `keri::caveat`: a node with no
// delegating edge is a root when it states a grant, and any other node
// answers to the roots of the delegating parents that hold something.

type Rooted = Result<EvaluatedCaveatAuthority, CaveatError>;

impl Forest {
    fn rooted(&self, root: usize) -> Fallible<Rooted> {
        Ok(self.graph(root)?.effective_caveats_with_roots(JSON))
    }

    /// The roots the World names for `grants`, in the order of their SAID text.
    fn roots(&self, grants: &[usize]) -> Vec<GrantRoot> {
        let mut named: Vec<GrantRoot> = grants
            .iter()
            .map(|index| {
                let (body, issuer) = &self.credentials[*index];
                GrantRoot {
                    credential_said: body.said().clone().into_static(),
                    issuer: self.parties[*issuer].aid.clone(),
                }
            })
            .collect();
        named.sort_by_key(|root| root.credential_said.to_qb64());
        named.dedup();
        named
    }

    /// The fold must name exactly `grants` and hold exactly `caveats`, and
    /// the caveat-only entry point must agree with it.
    fn assert_rooted(&self, root: usize, caveats: &CaveatSet, grants: &[usize]) -> TestResult {
        let evaluated = self.rooted(root)??;
        assert_eq!(evaluated.grant_roots, self.roots(grants), "roots of {root}");
        assert_eq!(&evaluated.caveats, caveats, "caveats of {root}");
        assert_eq!(self.effective(root)?, Ok(evaluated.caveats));
        Ok(())
    }
}

/// Three anchors grant one holder. Two silent credentials each draw on two of
/// the grants, sharing the middle one, and the leaf draws on both. Every
/// anchor's grant narrows the leaf, so every one is a root, the shared one
/// once, whatever order the edges are written in.
#[test]
fn every_root_of_a_multi_root_diamond_is_named_once_in_said_order() -> TestResult {
    let mut forest = Forest::new(5)?;
    let (holder, leaf) = (3, 4);
    let first = forest.issue(&Draft::new(0, holder, Some(&grant("/a", 0b11, 5)?)))?;
    let shared = forest.issue(&Draft::new(1, holder, Some(&grant("/a", 0b01, 6)?)))?;
    let last = forest.issue(&Draft::new(2, holder, Some(&grant("/a/b", 0b11, 7)?)))?;
    let left = forest.issue(
        &Draft::new(holder, holder, None)
            .linked(&[delegating("first", first), delegating("shared", shared)]),
    )?;
    let right = forest.issue(
        &Draft::new(holder, holder, None)
            .linked(&[delegating("shared", shared), delegating("last", last)]),
    )?;
    let expected = grant("/a/b", 0b01, 3)?;
    for arms in [
        [delegating("left", left), delegating("right", right)],
        [delegating("right", right), delegating("left", left)],
    ] {
        let root = forest.issue(&Draft::new(holder, leaf, None).linked(&arms))?;
        forest.assert_rooted(root, &expected, &[first, shared, last])?;
        let evaluated = forest.rooted(root)??;
        let issuers: BTreeSet<String> = evaluated
            .grant_roots
            .iter()
            .map(|named| identifier_text(&named.issuer))
            .collect();
        let anchors: BTreeSet<String> = (0..3)
            .map(|party| identifier_text(&forest.parties[party].aid))
            .collect();
        assert_eq!(issuers, anchors);
        let saids: Vec<String> = evaluated
            .grant_roots
            .iter()
            .map(|named| named.credential_said.to_qb64())
            .collect();
        assert!(saids.windows(2).all(|pair| pair[0] < pair[1]), "{saids:?}");
    }
    forest.assert_rooted(left, &grant("/a", 0b01, 4)?, &[first, shared])?;
    forest.assert_rooted(right, &grant("/a/b", 0b01, 5)?, &[shared, last])?;
    Ok(())
}

fn identifier_text(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

/// An evidence edge carries no authority, so a grant reached only over one is
/// no root: not beside a delegating edge, not at the leaf, not one hop up.
#[test]
fn evidence_only_ancestors_are_never_named_as_roots() -> TestResult {
    let mut forest = Forest::new(4)?;
    let (holder, leaf) = (2, 3);
    let narrow = grant("/a", 0b01, 4)?;
    let broad = grant("/", u64::MAX, 9)?;
    let granting = forest.issue(&Draft::new(0, holder, Some(&narrow)))?;
    let foreign = forest.issue(&Draft::new(1, holder, Some(&broad)))?;
    let self_issued = forest.issue(&Draft::new(holder, holder, Some(&broad)))?;
    let middle = forest.issue(
        &Draft::new(holder, holder, None)
            .linked(&[delegating("auth", granting), evidence("ref", foreign)]),
    )?;
    let root = forest.issue(&Draft::new(holder, leaf, None).linked(&[
        evidence("self", self_issued),
        delegating("auth", middle),
        evidence("ref", foreign),
    ]))?;
    forest.assert_rooted(root, &stepped(&narrow, 2)?, &[granting])?;

    let referring = forest.issue(
        &Draft::new(holder, leaf, None)
            .linked(&[evidence("self", self_issued), evidence("ref", foreign)]),
    )?;
    assert_eq!(
        forest.rooted(referring)?,
        Ok(EvaluatedCaveatAuthority {
            caveats: CaveatSet::nothing(),
            grant_roots: Vec::new(),
        })
    );
    Ok(())
}

/// A credential that restates a narrowing under a parent that holds a grant
/// minted nothing: the grant it narrows is the root, at every hop.
#[test]
fn a_restating_credential_under_a_granting_parent_is_never_a_root() -> TestResult {
    let mut forest = Forest::new(3)?;
    let (holder, leaf) = (1, 2);
    let top = forest.issue(&Draft::new(0, holder, Some(&grant("/a", 0b11, 5)?)))?;
    let narrowed = grant("/a/b", 0b01, 3)?;
    let middle = forest
        .issue(&Draft::new(holder, holder, Some(&narrowed)).linked(&[delegating("up", top)]))?;
    let narrowest = grant("/a/b/c", 0b01, 1)?;
    let root = forest
        .issue(&Draft::new(holder, leaf, Some(&narrowest)).linked(&[delegating("up", middle)]))?;
    forest.assert_rooted(middle, &narrowed, &[top])?;
    forest.assert_rooted(root, &narrowest, &[top])?;
    Ok(())
}

/// A credential whose every edge is evidence holds its authority from nobody
/// above it. When it states a grant it is a root, in the middle of a chain as
/// much as at the top, and the grant it merely references is not.
#[test]
fn a_credential_with_only_evidence_edges_is_the_root_of_what_it_states() -> TestResult {
    let mut forest = Forest::new(4)?;
    let (holder, leaf) = (2, 3);
    let referenced = forest.issue(&Draft::new(0, holder, Some(&grant("/", u64::MAX, 9)?)))?;
    let own = grant("/a", 0b01, 4)?;
    let middle = forest
        .issue(&Draft::new(holder, holder, Some(&own)).linked(&[evidence("ref", referenced)]))?;
    forest.assert_rooted(middle, &own, &[middle])?;

    let root = forest.issue(&Draft::new(holder, leaf, None).linked(&[delegating("up", middle)]))?;
    forest.assert_rooted(root, &stepped(&own, 3)?, &[middle])?;
    let evaluated = forest.rooted(root)??;
    assert_eq!(
        evaluated.grant_roots,
        vec![GrantRoot {
            credential_said: forest.credentials[middle].0.said().clone().into_static(),
            issuer: forest.parties[holder].aid.clone(),
        }]
    );

    let anchored = forest.issue(&Draft::new(1, holder, Some(&grant("/a", 0b11, 6)?)))?;
    let both = forest.issue(
        &Draft::new(holder, leaf, None)
            .linked(&[delegating("anchored", anchored), delegating("up", middle)]),
    )?;
    forest.assert_rooted(both, &stepped(&own, 3)?, &[middle, anchored])?;
    Ok(())
}

/// Loop-2 finding `D1`. An anchor issues the holder an identity credential
/// that grants nothing. The holder mints a broad grant to itself and hangs a
/// leaf off both. The fold still returns the broad grant, so the roots are
/// the host's only way to see that the anchor granted none of it: every root
/// here is issued by the holder, directly or through a silent hop.
#[test]
fn a_self_issued_grant_beside_a_silent_identity_is_named_with_its_own_issuer() -> TestResult {
    let mut forest = Forest::new(3)?;
    let (anchor, holder, leaf) = (0, 1, 2);
    let anchored_by = |planted: &Forest, root: usize| -> Fallible<Vec<bool>> {
        Ok(planted
            .rooted(root)??
            .grant_roots
            .iter()
            .map(|named| named.issuer == planted.parties[anchor].aid)
            .collect())
    };
    let identity = forest.issue(&Draft::new(anchor, holder, None))?;
    let broad = grant("/", u64::MAX, 9)?;
    let minted = forest.issue(&Draft::new(holder, holder, Some(&broad)))?;

    let laundered = forest.issue(
        &Draft::new(holder, leaf, None)
            .linked(&[delegating("id", identity), delegating("grant", minted)]),
    )?;
    forest.assert_rooted(laundered, &stepped(&broad, 8)?, &[minted])?;
    assert_eq!(anchored_by(&forest, laundered)?, vec![false]);

    let relay =
        forest.issue(&Draft::new(holder, holder, None).linked(&[delegating("grant", minted)]))?;
    let relayed = forest.issue(
        &Draft::new(holder, leaf, None)
            .linked(&[delegating("id", identity), delegating("relay", relay)]),
    )?;
    forest.assert_rooted(relayed, &stepped(&broad, 7)?, &[minted])?;
    assert_eq!(anchored_by(&forest, relayed)?, vec![false]);

    let narrow = grant("/a", 0b01, 4)?;
    let granted = forest.issue(&Draft::new(anchor, holder, Some(&narrow)))?;
    let honest =
        forest.issue(&Draft::new(holder, leaf, None).linked(&[delegating("grant", granted)]))?;
    forest.assert_rooted(honest, &stepped(&narrow, 3)?, &[granted])?;
    assert_eq!(anchored_by(&forest, honest)?, vec![true]);

    let mixed = forest.issue(
        &Draft::new(holder, leaf, None)
            .linked(&[delegating("grant", granted), delegating("own", minted)]),
    )?;
    forest.assert_rooted(mixed, &stepped(&narrow, 3)?, &[granted, minted])?;
    let mut flags = anchored_by(&forest, mixed)?;
    flags.sort_unstable();
    assert_eq!(flags, vec![false, true]);
    Ok(())
}

/// A parent that holds nothing anchors nothing. Neither a silent credential
/// nor one that states a grant under a silent parent is ever named, and with
/// no other parent there is no fold to name roots for.
#[test]
fn a_parent_that_holds_nothing_is_never_named_as_a_root() -> TestResult {
    let mut forest = Forest::new(4)?;
    let (holder, leaf) = (1, 2);
    let silent = forest.issue(&Draft::new(0, holder, None))?;
    let void = forest.issue(
        &Draft::new(holder, holder, Some(&grant("/", u64::MAX, 9)?))
            .linked(&[delegating("id", silent)]),
    )?;
    let narrow = grant("/a", 0b01, 4)?;
    let granted = forest.issue(&Draft::new(3, holder, Some(&narrow)))?;

    let root = forest.issue(&Draft::new(holder, leaf, None).linked(&[
        delegating("id", silent),
        delegating("void", void),
        delegating("grant", granted),
    ]))?;
    forest.assert_rooted(root, &stepped(&narrow, 3)?, &[granted])?;

    let unheld = forest.issue(
        &Draft::new(holder, leaf, None)
            .linked(&[delegating("id", silent), delegating("void", void)]),
    )?;
    assert_eq!(
        forest.rooted(unheld)?,
        Err(CaveatError::MissingAuthorityGrant)
    );
    assert_eq!(
        forest.rooted(void)?,
        Err(CaveatError::MissingAuthorityGrant)
    );
    assert_eq!(
        forest.rooted(silent)?,
        Err(CaveatError::MissingAuthorityGrant)
    );
    Ok(())
}

/// A fold that fails names no roots: the two entry points refuse alike.
#[test]
fn a_refused_fold_is_refused_the_same_way_with_roots() -> TestResult {
    let mut forest = Forest::new(3)?;
    let (holder, leaf) = (1, 2);
    let top = forest.issue(&Draft::new(0, holder, Some(&grant("/a", 0b01, 1)?)))?;
    let alone = forest.issue(&Draft::new(0, holder, Some(&grant("/a", 0b01, 0)?)))?;
    forest.assert_rooted(alone, &grant("/a", 0b01, 0)?, &[alone])?;

    let widened = forest.issue(
        &Draft::new(holder, leaf, Some(&grant("/", 0b01, 0)?)).linked(&[delegating("up", top)]),
    )?;
    let spent = forest.issue(&Draft::new(holder, leaf, None).linked(&[delegating("up", alone)]))?;
    let hidden = forest.issue(
        &Draft::new(holder, leaf, None)
            .linked(&[delegating("up", top)])
            .compact_attributes(),
    )?;
    for (root, refusal) in [
        (
            widened,
            CaveatError::Attenuation(AttenuationViolation::AuthorityWidened),
        ),
        (
            spent,
            CaveatError::Attenuation(AttenuationViolation::DepthExhausted),
        ),
        (hidden, CaveatError::UndisclosedAttributes),
    ] {
        assert_eq!(forest.rooted(root)?, Err(refusal), "{root}");
        assert_eq!(forest.effective(root)?, Err(refusal), "{root}");
    }
    Ok(())
}

// ── World roots over random forests ────────────────────────────────────────

const ROOTED_NODES: usize = 6;
const ROOTED_LABELS: [&str; ROOTED_NODES] = ["r0", "r1", "r2", "r3", "r4", "r5"];
/// Depth every root grants. A restating node at delegating rank `r` states
/// `ROOT_DEPTH - RANK_STEP * r`, which is below anything it can inherit.
const ROOT_DEPTH: u8 = 250;
const RANK_STEP: u8 = 11;

type RootedEdges = [[WorldEdge; ROOTED_NODES]; ROOTED_NODES];

fn rooted_parents(index: usize, edges: &RootedEdges) -> Vec<usize> {
    edges[index]
        .iter()
        .enumerate()
        .skip(index + 1)
        .filter(|(_, edge)| **edge == WorldEdge::Delegating)
        .map(|(parent, _)| parent)
        .collect()
}

/// For each node, the roots it answers to; `None` when it holds nothing.
fn world_roots(edges: &RootedEdges, states: &[bool]) -> Vec<Option<BTreeSet<usize>>> {
    let mut held: Vec<Option<BTreeSet<usize>>> = vec![None; ROOTED_NODES];
    for index in (0..ROOTED_NODES).rev() {
        let parents = rooted_parents(index, edges);
        held[index] = if parents.is_empty() {
            states[index].then(|| BTreeSet::from([index]))
        } else {
            let drawn: BTreeSet<usize> = parents
                .iter()
                .filter_map(|parent| held[*parent].clone())
                .flatten()
                .collect();
            (!drawn.is_empty()).then_some(drawn)
        };
    }
    held
}

/// Longest delegating path from each node up to a node with no delegating edge.
fn world_ranks(edges: &RootedEdges) -> [u8; ROOTED_NODES] {
    let mut ranks = [0_u8; ROOTED_NODES];
    for index in (0..ROOTED_NODES).rev() {
        ranks[index] = rooted_parents(index, edges)
            .iter()
            .map(|parent| ranks[*parent] + 1)
            .max()
            .unwrap_or(0);
    }
    ranks
}

/// Plant the World: party `0` holds every credential and issues every one
/// that has a delegating edge; node `k` without one is issued by party `k+1`.
fn plant_rooted(edges: &RootedEdges, states: &[bool]) -> Fallible<(Forest, [usize; ROOTED_NODES])> {
    let mut forest = Forest::new(u8::try_from(ROOTED_NODES + 1)?)?;
    let ranks = world_ranks(edges);
    let mut slots = [0_usize; ROOTED_NODES];
    for index in (0..ROOTED_NODES).rev() {
        let links: Vec<Link> = edges[index]
            .iter()
            .enumerate()
            .skip(index + 1)
            .filter_map(|(parent, edge)| match edge {
                WorldEdge::Absent => None,
                WorldEdge::Delegating => Some(delegating(ROOTED_LABELS[parent], slots[parent])),
                WorldEdge::Evidence => Some(evidence(ROOTED_LABELS[parent], slots[parent])),
            })
            .collect();
        let delegated = !rooted_parents(index, edges).is_empty();
        let minted = states[index]
            .then(|| grant("/a", 0b01, ROOT_DEPTH - RANK_STEP * ranks[index]))
            .transpose()?;
        let issuer = if delegated { 0 } else { index + 1 };
        slots[index] = forest.issue(&Draft::new(issuer, 0, minted.as_ref()).linked(&links))?;
    }
    Ok((forest, slots))
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn grant_roots_are_exactly_the_world_roots(
        edges in proptest::array::uniform6(proptest::array::uniform6(prop_oneof![
            2 => Just(WorldEdge::Absent),
            3 => Just(WorldEdge::Delegating),
            2 => Just(WorldEdge::Evidence),
        ])),
        states in proptest::collection::vec(any::<bool>(), ROOTED_NODES),
    ) {
        let held = world_roots(&edges, &states);
        let (forest, slots) = checked(plant_rooted(&edges, &states))?;
        let found = checked(forest.rooted(slots[0]))?;
        let plain = checked(forest.effective(slots[0]))?;
        match (&held[0], found) {
            (Some(world), Ok(evaluated)) => {
                let named: Vec<usize> = world.iter().map(|node| slots[*node]).collect();
                prop_assert_eq!(&evaluated.grant_roots, &forest.roots(&named));
                for named_root in &evaluated.grant_roots {
                    let issuer = world
                        .iter()
                        .find(|node| {
                            forest.credentials[slots[**node]].0.said()
                                == &named_root.credential_said
                        })
                        .map(|source| &forest.parties[*source + 1].aid);
                    prop_assert_eq!(Some(&named_root.issuer), issuer);
                }
                prop_assert!(evaluated.caveats.allowed_ops().bits() == 0b01);
                prop_assert_eq!(plain, Ok(evaluated.caveats));
            }
            (None, outcome) => {
                let referring = rooted_parents(0, &edges).is_empty()
                    && edges[0].iter().skip(1).any(|edge| *edge == WorldEdge::Evidence);
                let expected = if referring {
                    Ok(EvaluatedCaveatAuthority {
                        caveats: CaveatSet::nothing(),
                        grant_roots: Vec::new(),
                    })
                } else {
                    Err(CaveatError::MissingAuthorityGrant)
                };
                prop_assert_eq!(&outcome, &expected);
                prop_assert_eq!(plain, expected.map(|evaluated| evaluated.caveats));
            }
            (Some(world), Err(error)) => {
                return Err(TestCaseError::fail(format!("world names {world:?}, fold said {error}")));
            }
        }
    }
}
