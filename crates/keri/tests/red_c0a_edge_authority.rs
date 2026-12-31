//! Red-team suite for `W0-1`: typed edge authority in the credential graph
//! verifier.
//!
//! Every credential body is rendered and sealed here by hand (Blake3-256 over
//! the placeholder form), so neither the ACDC builder nor the production SAID
//! routine can hide a verifier fault. Every party runs a real, signed KEL and
//! every delegation link comes from a real anchoring seal.
//!
//! The `World` is the `W0-1` law written as a `BTreeMap` from
//! `(how the far issuee relates to the near issuer, stated operator)` to a
//! verdict, plus a `BTreeSet` of `(delegate, delegator)` pairs walked by
//! frontier expansion.
#![cfg(feature = "wire")]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::{Saider, Siger};
use cesr::crypto::{Ed25519, KeyPair};
use keri::{
    AnchoredDelegation, AttenuationViolation, AudienceScope, CaveatCore, CaveatError, CaveatSet,
    CeilingSet, ChainCredential, CredentialEvidence, CredentialProfile,
    CredentialVerificationError, CredentialVerificationLimits, CredentialVerifier,
    DelegationEvidence, Di2iSupport, EdgeAuthority, KeyState, KeyStateSnapshot, OpBitmask,
    OperatorSource, PrefixSet, RegistryRequirement, ResolvedEdgeOperator, ResourcePrefix,
    ResourceScope, Signed, VerifiedCredentialGraph, VerifiedDelegation,
};
use keri_codec::{
    AcdcBuilder, BuilderError, CodecError, DelegatedInceptionBuilder, Deserialize, EdgeOperator,
    EdgeRule, InceptionBuilder, InteractionBuilder, JsonLimits, SaidPinnedSchema, SerializedEvent,
};
use keri_events::{Digest, Identifier, KeriEvent, Said, Seal, SigningThreshold, VerifyingKey};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;
type Outcome = Result<VerifiedCredentialGraph, CredentialVerificationError>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);
/// Same-width stand-in for a 44-character Blake3-256 SAID.
const PLACEHOLDER: &str = "############################################";

fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(256)
    }
}

fn checked<T>(outcome: Fallible<T>) -> Result<T, TestCaseError> {
    outcome.map_err(|error| TestCaseError::fail(error.to_string()))
}

// ── Hand sealing ───────────────────────────────────────────────────────────

fn blake3_qb64(bytes: &[u8]) -> Fallible<String> {
    Ok(Saider::digest(DigestCode::Blake3_256, bytes)?.to_qb64())
}

/// Seal a block whose own `d` is the first [`PLACEHOLDER`] in `template`.
fn seal(template: &str) -> Fallible<String> {
    Ok(template.replacen(PLACEHOLDER, &blake3_qb64(template.as_bytes())?, 1))
}

/// Size the version string of a whole ACDC body, then seal it.
fn seal_body(template: &str) -> Fallible<String> {
    let sized = template.replacen("000000_", &format!("{:06x}_", template.len()), 1);
    seal(&sized)
}

/// The SAID a sealed block carries in its leading `d` member.
fn said_of(block: &str) -> Fallible<&str> {
    block
        .strip_prefix("{\"d\":\"")
        .and_then(|rest| rest.get(..PLACEHOLDER.len()))
        .ok_or_else(|| "block does not lead with its SAID".into())
}

fn qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

// ── Real KELs ──────────────────────────────────────────────────────────────

struct Signer(KeyPair<Ed25519>);

impl Signer {
    fn new(seed: u8) -> Self {
        Self(KeyPair::<Ed25519>::from_seed_bytes(&[seed; 32]))
    }

    fn key(&self) -> Fallible<VerifyingKey<'static>> {
        Ok(VerifyingKey::from_matter(
            self.0.verfer(VerKeyCode::Ed25519)?.into_static(),
        ))
    }

    fn sign(&self, bytes: &[u8]) -> Fallible<Siger<'static>> {
        let signature = self.0.sign(bytes)?;
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(0)?
            .with_raw(signature.raw().to_vec())?;
        Ok(Siger::new(indexer))
    }
}

struct Event {
    parsed: KeriEvent<'static>,
    raw: Vec<u8>,
}

impl Event {
    fn read(built: &SerializedEvent) -> Fallible<Self> {
        Ok(Self {
            parsed: KeriEvent::deserialize(built.as_bytes(), JSON)?.into_static(),
            raw: built.as_bytes().to_vec(),
        })
    }

    fn signed(&self, signer: &Signer) -> Fallible<Signed<'_>> {
        Ok(Signed::from_host_asserted_parts(
            &self.parsed,
            &self.raw,
            vec![signer.sign(&self.raw)?],
            vec![],
        ))
    }
}

struct Party {
    signer: Signer,
    aid: Identifier<'static>,
    state: KeyStateSnapshot,
    head: Event,
}

impl Party {
    fn next_commitment(seed: u8) -> Fallible<Digest<'static>> {
        let next = Signer::new(seed.wrapping_add(100)).key()?;
        Ok(Digest::from_matter(Saider::digest(
            DigestCode::Blake3_256,
            next.to_qb64().as_bytes(),
        )?))
    }

    fn incept(seed: u8) -> Fallible<Self> {
        let signer = Signer::new(seed);
        let built = InceptionBuilder::new()
            .keys(vec![signer.key()?])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![Self::next_commitment(seed)?])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let icp = Event::read(&built)?;
        let state = KeyStateSnapshot::from(&KeyState::incept(&icp.signed(&signer)?)?);
        Ok(Self {
            signer,
            aid: icp.parsed.prefix().clone(),
            state,
            head: icp,
        })
    }

    /// Anchor `seal` in a new interaction that passes the validating fold.
    fn anchor(&mut self, seal: Seal<'static>) -> Fallible<()> {
        let next = self.head.parsed.sn().value().checked_add(1).ok_or("sn")?;
        let built = InteractionBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.head.parsed.said().clone())
            .sn(next)
            .anchors(vec![seal])
            .build()?;
        let ixn = Event::read(&built)?;
        let advanced = {
            let mut state = self.state.view();
            state.ingest_mut(&ixn.signed(&self.signer)?)?;
            KeyStateSnapshot::from(&state)
        };
        self.state = advanced;
        self.head = ixn;
        Ok(())
    }

    /// Incept a delegate of `self` through a real anchoring seal.
    fn delegate(&mut self, seed: u8) -> Fallible<(Self, VerifiedDelegation)> {
        let signer = Signer::new(seed);
        let built = DelegatedInceptionBuilder::new(self.aid.clone())
            .keys(vec![signer.key()?])
            .next_keys(vec![Self::next_commitment(seed)?])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let dip = Event::read(&built)?;
        let dip_said = dip.parsed.said().clone();
        self.anchor(Seal::Event {
            i: Identifier::SelfAddressing(dip_said.clone()),
            s: dip.parsed.sn(),
            d: dip_said,
        })?;
        let delegator_state = self.state.view();
        let (state, link) = {
            let accepted = KeyState::incept_delegated(
                &dip.signed(&signer)?,
                &DelegationEvidence::Anchored(AnchoredDelegation {
                    delegator: &delegator_state,
                    delegating_event: &self.head.parsed,
                }),
            )?;
            let link = VerifiedDelegation::from_anchored(
                &accepted,
                &AnchoredDelegation {
                    delegator: &delegator_state,
                    delegating_event: &self.head.parsed,
                },
            )?;
            (KeyStateSnapshot::from(&accepted), link)
        };
        let delegate = Self {
            aid: dip.parsed.prefix().clone(),
            signer,
            state,
            head: dip,
        };
        Ok((delegate, link))
    }
}

// ── Realm ──────────────────────────────────────────────────────────────────

/// Party indices. `B`, `C` and `D` form a delegation chain under `A`; `E` is a
/// second delegate of `A`; `T` is a delegate of the unrelated `S`.
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;
const S: usize = 4;
const T: usize = 5;
const E: usize = 6;
const PARTIES: usize = 7;

/// `(delegate, delegator)` behind each realm link, by link index.
const LINK_PAIRS: [(usize, usize); 5] = [(B, A), (C, B), (D, C), (T, S), (E, A)];

/// How a credential presents its issuee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Targeted(usize),
    Untargeted,
    /// A targeted `a` block disclosed only by its SAID.
    Compact(usize),
    /// A top-level `A` aggregate.
    Aggregate,
}

#[derive(Clone)]
struct Body {
    raw: String,
    said: String,
    issuer: usize,
}

struct Realm {
    schema: Said<'static>,
    parties: Vec<Party>,
    links: Vec<VerifiedDelegation>,
}

const fn limits(max_nodes: usize, max_chain_depth: usize) -> CredentialVerificationLimits {
    CredentialVerificationLimits {
        json: JSON,
        max_document_bytes: 16_384,
        max_nodes,
        max_chain_depth,
    }
}

const fn open(support: Di2iSupport<'_>) -> CredentialProfile<'_> {
    CredentialProfile::standard()
        .with_registry_requirement(RegistryRequirement::Optional)
        .with_di2i(support)
}

impl Realm {
    fn new() -> Fallible<Self> {
        let mut root = Party::incept(1)?;
        let (mut first, link_b) = root.delegate(2)?;
        let (mut second, link_c) = first.delegate(3)?;
        let (third, link_d) = second.delegate(4)?;
        let mut stranger = Party::incept(5)?;
        let (ward, link_t) = stranger.delegate(6)?;
        let (sibling, link_e) = root.delegate(7)?;
        let schema = Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(vec![0x5C; 32])?
                .build()?
                .into_static(),
        );
        Ok(Self {
            schema,
            parties: vec![root, first, second, third, stranger, ward, sibling],
            links: vec![link_b, link_c, link_d, link_t, link_e],
        })
    }

    fn aid(&self, party: usize) -> String {
        qb64(&self.parties[party].aid)
    }

    /// The `a`/`A` section for `shape`. `tag` keeps otherwise equal bodies
    /// apart; `extra` is appended inside the attribute block.
    fn section(&self, shape: Shape, tag: &str, extra: &str) -> Fallible<String> {
        let block = |issuee: Option<usize>| {
            let named = issuee.map_or_else(String::new, |party| {
                format!(",\"i\":\"{}\"", self.aid(party))
            });
            seal(&format!(
                "{{\"d\":\"{PLACEHOLDER}\"{named},\"tag\":\"{tag}\"{extra}}}"
            ))
        };
        match shape {
            Shape::Targeted(issuee) => Ok(format!(",\"a\":{}", block(Some(issuee))?)),
            Shape::Untargeted => Ok(format!(",\"a\":{}", block(None)?)),
            Shape::Compact(issuee) => {
                let hidden = block(Some(issuee))?;
                Ok(format!(",\"a\":\"{}\"", said_of(&hidden)?))
            }
            Shape::Aggregate => Ok(format!(",\"A\":\"{}\"", blake3_qb64(tag.as_bytes())?)),
        }
    }

    fn body(&self, issuer: usize, sections: &str) -> Fallible<Body> {
        let raw = seal_body(&format!(
            "{{\"v\":\"ACDC10JSON000000_\",\"d\":\"{PLACEHOLDER}\",\"i\":\"{}\",\"s\":\"{}\"{sections}}}",
            self.aid(issuer),
            self.schema.to_qb64(),
        ))?;
        let said = raw
            .split("\"d\":\"")
            .nth(1)
            .and_then(|rest| rest.get(..PLACEHOLDER.len()))
            .ok_or("body has no SAID")?
            .to_owned();
        Ok(Body { raw, said, issuer })
    }

    /// A credential that names `shape` and points at `parents`.
    fn credential(&self, issuer: usize, shape: Shape, tag: &str, edges: &str) -> Fallible<Body> {
        self.body(issuer, &format!("{}{edges}", self.section(shape, tag, "")?))
    }

    /// Verify the last body as the root; every other body is chain evidence.
    fn verify(
        &self,
        bodies: &[Body],
        profile: &CredentialProfile<'_>,
        bounds: CredentialVerificationLimits,
    ) -> Fallible<Outcome> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let states: Vec<KeyState<'_>> = self
            .parties
            .iter()
            .map(|party| party.state.view())
            .collect();
        let (root, rest) = bodies.split_last().ok_or("no root body")?;
        let chain: Vec<ChainCredential<'_, '_>> = rest
            .iter()
            .map(|body| ChainCredential {
                said: &body.said,
                evidence: held(body, &schema, &states),
            })
            .collect();
        Ok(CredentialVerifier::verify_graph_with_profile(
            &held(root, &schema, &states),
            &chain,
            profile,
            bounds,
        ))
    }
}

/// `body` with the key state its issuer holds and no registry evidence.
fn held<'a, 'k>(
    body: &'a Body,
    schema: &'a SaidPinnedSchema,
    states: &'a [KeyState<'k>],
) -> CredentialEvidence<'a, 'k> {
    CredentialEvidence::from_host_accepted(
        body.raw.as_bytes(),
        Some(schema),
        None,
        None,
        Some(&states[body.issuer]),
    )
}

/// One rendered edge: `label`, target SAID, then an optional `o` member.
fn edge(label: &str, target: &Body, operator: Option<&str>) -> String {
    let stated = operator.map_or_else(String::new, |text| format!(",\"o\":\"{text}\""));
    format!("\"{label}\":{{\"n\":\"{}\"{stated}}}", target.said)
}

/// A sealed `e` section over rendered `edges`, with an optional top-level `o`.
fn edge_section(top: Option<&str>, edges: &[String]) -> Fallible<String> {
    let stated = top.map_or_else(String::new, |text| format!(",\"o\":\"{text}\""));
    let block = seal(&format!(
        "{{\"d\":\"{PLACEHOLDER}\"{stated},{}}}",
        edges.join(",")
    ))?;
    Ok(format!(",\"e\":{block}"))
}

// ── Verdicts ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    UnsupportedOperator,
    UndisclosedIssuee,
    WrongIssuee,
    UnverifiedDelegation,
    UnsupportedForm,
    MalformedEdge,
    MalformedAttribute,
    ResourceLimit,
    ChainClaimMismatch,
    Schema,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Edge(ResolvedEdgeOperator, OperatorSource, EdgeAuthority),
    Refused(Refusal),
}

const DELEGATING_DEFAULT: Verdict = Verdict::Edge(
    ResolvedEdgeOperator::I2I,
    OperatorSource::DefaultedTargeted,
    EdgeAuthority::Delegating,
);
const DELEGATING_I2I: Verdict = Verdict::Edge(
    ResolvedEdgeOperator::I2I,
    OperatorSource::Stated,
    EdgeAuthority::Delegating,
);
const DELEGATING_DI2I: Verdict = Verdict::Edge(
    ResolvedEdgeOperator::Di2I,
    OperatorSource::Stated,
    EdgeAuthority::Delegating,
);
const EVIDENCE_STATED: Verdict = Verdict::Edge(
    ResolvedEdgeOperator::Ni2I,
    OperatorSource::Stated,
    EdgeAuthority::EvidenceOnly,
);
const EVIDENCE_DEFAULT: Verdict = Verdict::Edge(
    ResolvedEdgeOperator::Ni2I,
    OperatorSource::DefaultedUntargeted,
    EdgeAuthority::EvidenceOnly,
);

const fn refusal(error: &CredentialVerificationError) -> Refusal {
    match error {
        CredentialVerificationError::UnsupportedOperator => Refusal::UnsupportedOperator,
        CredentialVerificationError::UndisclosedIssuee => Refusal::UndisclosedIssuee,
        CredentialVerificationError::WrongIssuee => Refusal::WrongIssuee,
        CredentialVerificationError::UnverifiedDelegation => Refusal::UnverifiedDelegation,
        CredentialVerificationError::UnsupportedForm => Refusal::UnsupportedForm,
        CredentialVerificationError::MalformedEdge => Refusal::MalformedEdge,
        CredentialVerificationError::MalformedAttribute => Refusal::MalformedAttribute,
        CredentialVerificationError::ResourceLimit => Refusal::ResourceLimit,
        CredentialVerificationError::ChainClaimMismatch => Refusal::ChainClaimMismatch,
        CredentialVerificationError::Schema(_) => Refusal::Schema,
        _ => Refusal::Other,
    }
}

/// The verdict on the root's edge named `label`.
fn edge_verdict(outcome: &Outcome, label: &str) -> Fallible<Verdict> {
    match outcome {
        Err(error) => Ok(Verdict::Refused(refusal(error))),
        Ok(graph) => {
            let root = graph.nodes().last().ok_or("graph has no root node")?;
            let found = root
                .edges()
                .iter()
                .find(|candidate| candidate.label() == label)
                .ok_or("root has no such edge")?;
            Ok(Verdict::Edge(
                found.operator(),
                found.operator_source(),
                found.authority(),
            ))
        }
    }
}

// ── World ──────────────────────────────────────────────────────────────────

/// How the far node's issuee relates to the near node's issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Seen {
    /// The far issuee is the near issuer.
    Bound,
    /// The near issuer is a delegate, within the hop bound, of the far issuee.
    Delegated,
    /// The far issuee is someone else.
    Unbound,
    Untargeted,
    Hidden,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Stated {
    Nothing,
    I2I,
    Ni2I,
    Di2I,
}

const OPERATORS: [Stated; 4] = [Stated::Nothing, Stated::I2I, Stated::Ni2I, Stated::Di2I];

impl Stated {
    const fn wire(self) -> Option<&'static str> {
        match self {
            Self::Nothing => None,
            Self::I2I => Some("I2I"),
            Self::Ni2I => Some("NI2I"),
            Self::Di2I => Some("DI2I"),
        }
    }
}

/// The `W0-1` operator law, one row per cell.
fn law() -> BTreeMap<(Seen, Stated), Verdict> {
    let wrong = Verdict::Refused(Refusal::WrongIssuee);
    let hidden = Verdict::Refused(Refusal::UndisclosedIssuee);
    BTreeMap::from([
        ((Seen::Bound, Stated::Nothing), DELEGATING_DEFAULT),
        ((Seen::Bound, Stated::I2I), DELEGATING_I2I),
        ((Seen::Bound, Stated::Ni2I), EVIDENCE_STATED),
        ((Seen::Bound, Stated::Di2I), DELEGATING_DI2I),
        ((Seen::Delegated, Stated::Nothing), wrong),
        ((Seen::Delegated, Stated::I2I), wrong),
        ((Seen::Delegated, Stated::Ni2I), EVIDENCE_STATED),
        ((Seen::Delegated, Stated::Di2I), DELEGATING_DI2I),
        ((Seen::Unbound, Stated::Nothing), wrong),
        ((Seen::Unbound, Stated::I2I), wrong),
        ((Seen::Unbound, Stated::Ni2I), EVIDENCE_STATED),
        (
            (Seen::Unbound, Stated::Di2I),
            Verdict::Refused(Refusal::UnverifiedDelegation),
        ),
        ((Seen::Untargeted, Stated::Nothing), EVIDENCE_DEFAULT),
        ((Seen::Untargeted, Stated::I2I), wrong),
        ((Seen::Untargeted, Stated::Ni2I), EVIDENCE_STATED),
        ((Seen::Untargeted, Stated::Di2I), wrong),
        ((Seen::Hidden, Stated::Nothing), hidden),
        ((Seen::Hidden, Stated::I2I), hidden),
        ((Seen::Hidden, Stated::Ni2I), EVIDENCE_STATED),
        ((Seen::Hidden, Stated::Di2I), hidden),
    ])
}

#[derive(Clone, Debug)]
struct Case {
    shape: Shape,
    child_issuer: usize,
    top: Stated,
    edge: Stated,
    /// Indices into [`LINK_PAIRS`] handed to the verifier.
    supplied: BTreeSet<usize>,
    max_depth: usize,
    di2i_enabled: bool,
}

impl Case {
    /// The edge-level statement wins; the section-level one is the default.
    fn stated(&self) -> Stated {
        if self.edge == Stated::Nothing {
            self.top
        } else {
            self.edge
        }
    }
}

/// Whether `from` reaches `to` by at most `max_hops` delegate-to-delegator
/// steps over `links`.
fn world_reaches(
    from: usize,
    to: usize,
    links: &BTreeSet<(usize, usize)>,
    max_hops: usize,
) -> bool {
    let mut frontier = BTreeSet::from([from]);
    for _ in 0..max_hops.min(links.len()) {
        frontier = links
            .iter()
            .filter(|(delegate, _)| frontier.contains(delegate))
            .map(|(_, delegator)| *delegator)
            .collect();
        if frontier.contains(&to) {
            return true;
        }
    }
    false
}

fn world_seen(case: &Case) -> Seen {
    let links: BTreeSet<(usize, usize)> = case
        .supplied
        .iter()
        .map(|index| LINK_PAIRS[*index])
        .collect();
    match case.shape {
        Shape::Untargeted => Seen::Untargeted,
        Shape::Compact(_) | Shape::Aggregate => Seen::Hidden,
        Shape::Targeted(issuee) if issuee == case.child_issuer => Seen::Bound,
        Shape::Targeted(issuee)
            if world_reaches(case.child_issuer, issuee, &links, case.max_depth) =>
        {
            Seen::Delegated
        }
        Shape::Targeted(_) => Seen::Unbound,
    }
}

fn world_verdict(case: &Case) -> Fallible<Verdict> {
    let stated = case.stated();
    if stated == Stated::Di2I && !case.di2i_enabled {
        return Ok(Verdict::Refused(Refusal::UnsupportedOperator));
    }
    law()
        .get(&(world_seen(case), stated))
        .copied()
        .ok_or_else(|| "the law has no such cell".into())
}

/// Build the two-credential graph for `case` and report the edge verdict.
fn observe(realm: &Realm, case: &Case) -> Fallible<Verdict> {
    let parent = realm.credential(S, case.shape, "parent", "")?;
    let edges = edge_section(case.top.wire(), &[edge("up", &parent, case.edge.wire())])?;
    let child = realm.credential(case.child_issuer, Shape::Untargeted, "child", &edges)?;
    let links: Vec<VerifiedDelegation> = case
        .supplied
        .iter()
        .map(|index| realm.links[*index].clone())
        .collect();
    let support = if case.di2i_enabled {
        Di2iSupport::Verified {
            delegations: &links,
            max_delegation_depth: case.max_depth,
        }
    } else {
        Di2iSupport::Unsupported
    };
    let outcome = realm.verify(&[parent, child], &open(support), limits(4, 4))?;
    edge_verdict(&outcome, "up")
}

// ── The law, cell by cell ──────────────────────────────────────────────────

#[test]
fn every_presence_operator_cell_resolves_as_the_law_says() -> TestResult {
    let realm = Realm::new()?;
    let shapes = [
        Shape::Targeted(B),
        Shape::Targeted(A),
        Shape::Targeted(S),
        Shape::Untargeted,
        Shape::Compact(B),
        Shape::Aggregate,
    ];
    let cases = shapes.into_iter().flat_map(|shape| {
        OPERATORS.into_iter().flat_map(move |top| {
            OPERATORS.into_iter().flat_map(move |stated| {
                [false, true].into_iter().map(move |di2i_enabled| Case {
                    shape,
                    child_issuer: B,
                    top,
                    edge: stated,
                    supplied: BTreeSet::from([0]),
                    max_depth: 1,
                    di2i_enabled,
                })
            })
        })
    });
    let mut covered = BTreeSet::new();
    for case in cases {
        assert_eq!(observe(&realm, &case)?, world_verdict(&case)?, "{case:?}");
        covered.insert((world_seen(&case), case.stated()));
    }
    assert_eq!(covered.len(), law().len());
    Ok(())
}

/// The `W0-1` inversion cell: a defaulted edge to an untargeted parent is
/// evidence, never authority.
#[test]
fn defaulted_edge_to_an_untargeted_parent_is_evidence_only() -> TestResult {
    let realm = Realm::new()?;
    let case = Case {
        shape: Shape::Untargeted,
        child_issuer: A,
        top: Stated::Nothing,
        edge: Stated::Nothing,
        supplied: BTreeSet::new(),
        max_depth: 0,
        di2i_enabled: true,
    };
    assert_eq!(
        observe(&realm, &case)?,
        Verdict::Edge(
            ResolvedEdgeOperator::Ni2I,
            OperatorSource::DefaultedUntargeted,
            EdgeAuthority::EvidenceOnly,
        )
    );
    Ok(())
}

fn shape_strategy() -> impl Strategy<Value = Shape> {
    prop_oneof![
        5 => (0..PARTIES).prop_map(Shape::Targeted),
        1 => Just(Shape::Untargeted),
        1 => (0..PARTIES).prop_map(Shape::Compact),
        1 => Just(Shape::Aggregate),
    ]
}

fn stated_strategy() -> impl Strategy<Value = Stated> {
    prop_oneof![
        1 => Just(Stated::Nothing),
        1 => Just(Stated::I2I),
        1 => Just(Stated::Ni2I),
        3 => Just(Stated::Di2I),
    ]
}

fn case_strategy() -> impl Strategy<Value = Case> {
    let depth = prop_oneof![
        Just(0_usize),
        Just(1_usize),
        Just(2_usize),
        Just(3_usize),
        Just(usize::MAX - 1),
        Just(usize::MAX),
    ];
    (
        shape_strategy(),
        0..PARTIES,
        stated_strategy(),
        stated_strategy(),
        proptest::collection::btree_set(0..LINK_PAIRS.len(), 0..=LINK_PAIRS.len()),
        depth,
        proptest::bool::weighted(0.85),
    )
        .prop_map(
            |(shape, child_issuer, top, stated, supplied, max_depth, di2i_enabled)| Case {
                shape,
                child_issuer,
                top,
                edge: stated,
                supplied,
                max_depth,
                di2i_enabled,
            },
        )
}

#[test]
fn random_delegation_realms_resolve_every_edge_as_the_world_does() -> TestResult {
    let realm = Realm::new()?;
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 384,
        ..config()
    });
    runner.run(&case_strategy(), |case| {
        let expected = checked(world_verdict(&case))?;
        prop_assert_eq!(checked(observe(&realm, &case))?, expected, "{:?}", case);
        Ok(())
    })?;
    Ok(())
}

// ── DI2I: delegation against non-delegation ────────────────────────────────

fn di2i_case(child_issuer: usize, issuee: usize, supplied: &[usize], max_depth: usize) -> Case {
    Case {
        shape: Shape::Targeted(issuee),
        child_issuer,
        top: Stated::Nothing,
        edge: Stated::Di2I,
        supplied: supplied.iter().copied().collect(),
        max_depth,
        di2i_enabled: true,
    }
}

#[test]
fn di2i_binds_a_delegate_and_refuses_everyone_else() -> TestResult {
    let realm = Realm::new()?;
    let unverified = Verdict::Refused(Refusal::UnverifiedDelegation);
    let all = [0, 1, 2, 3, 4];
    let cases = [
        (
            "the direct delegate",
            di2i_case(B, A, &[0], 1),
            DELEGATING_DI2I,
        ),
        (
            "the issuee itself, no links",
            di2i_case(A, A, &[], 0),
            DELEGATING_DI2I,
        ),
        (
            "the delegator over its delegate",
            di2i_case(A, B, &all, 4),
            unverified,
        ),
        (
            "a delegate without its link",
            di2i_case(B, A, &[1, 2, 3, 4], 4),
            unverified,
        ),
        (
            "a delegate at depth zero",
            di2i_case(B, A, &all, 0),
            unverified,
        ),
        ("a stranger", di2i_case(S, A, &all, 4), unverified),
        (
            "a delegate of a stranger",
            di2i_case(T, A, &all, 4),
            unverified,
        ),
        ("a sibling delegate", di2i_case(E, B, &all, 4), unverified),
        ("a sibling's delegate", di2i_case(C, E, &all, 4), unverified),
    ];
    for (name, case, expected) in cases {
        assert_eq!(observe(&realm, &case)?, expected, "{name}");
    }
    Ok(())
}

#[test]
fn di2i_hop_bound_is_exact() -> TestResult {
    let realm = Realm::new()?;
    let unverified = Verdict::Refused(Refusal::UnverifiedDelegation);
    let chain = [0, 1, 2];
    let cases = [
        (di2i_case(D, C, &chain, 1), DELEGATING_DI2I),
        (di2i_case(D, B, &chain, 1), unverified),
        (di2i_case(D, B, &chain, 2), DELEGATING_DI2I),
        (di2i_case(D, A, &chain, 2), unverified),
        (di2i_case(D, A, &chain, 3), DELEGATING_DI2I),
        (di2i_case(D, A, &chain, usize::MAX), DELEGATING_DI2I),
        (di2i_case(D, A, &[0, 2], usize::MAX), unverified),
        (di2i_case(D, A, &[1, 2], usize::MAX), unverified),
    ];
    for (case, expected) in cases {
        assert_eq!(observe(&realm, &case)?, expected, "{case:?}");
    }
    Ok(())
}

#[test]
fn di2i_is_refused_wherever_the_profile_does_not_enable_it() -> TestResult {
    let realm = Realm::new()?;
    let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
    let stated = edge_section(None, &[edge("up", &parent, Some("DI2I"))])?;
    let child = realm.credential(A, Shape::Untargeted, "child", &stated)?;
    let bodies = [parent, child];
    let strict =
        CredentialProfile::strict_v1().with_registry_requirement(RegistryRequirement::Optional);
    for profile in [strict, open(Di2iSupport::Unsupported)] {
        let outcome = realm.verify(&bodies, &profile, limits(4, 4))?;
        assert_eq!(
            edge_verdict(&outcome, "up")?,
            Verdict::Refused(Refusal::UnsupportedOperator)
        );
    }
    let standard =
        CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional);
    let outcome = realm.verify(&bodies, &standard, limits(4, 4))?;
    assert_eq!(edge_verdict(&outcome, "up")?, DELEGATING_DI2I);
    Ok(())
}

fn grant(prefix: &str, depth: u8) -> Fallible<CaveatSet> {
    Ok(CaveatSet::new(
        AudienceScope::Any,
        ResourceScope::Prefixes(PrefixSet::new(vec![ResourcePrefix::parse(prefix)?])?),
        CeilingSet::empty(),
        CaveatCore {
            allowed_ops: OpBitmask::new(0b1),
            not_before_unix_s: 10,
            expires_at_unix_s: 900,
            remaining_delegation_depth: depth,
        },
    )?)
}

fn stating(caveats: &CaveatSet) -> Fallible<String> {
    Ok(format!(",\"caveats\":{}", caveats.encode_json_value()?))
}

#[test]
fn di2i_edge_delegates_caveats_and_still_enforces_attenuation() -> TestResult {
    let realm = Realm::new()?;
    let granted = grant("/a", 2)?;
    let parent = realm.body(
        S,
        &realm.section(Shape::Targeted(A), "parent", &stating(&granted)?)?,
    )?;
    let up = edge_section(None, &[edge("up", &parent, Some("DI2I"))])?;
    let support = Di2iSupport::Verified {
        delegations: &realm.links[..1],
        max_delegation_depth: 1,
    };
    let fold = |extra: &str| -> Fallible<Result<CaveatSet, CaveatError>> {
        let child = realm.body(
            B,
            &format!("{}{up}", realm.section(Shape::Untargeted, "child", extra)?),
        )?;
        let graph = realm.verify(&[parent.clone(), child], &open(support), limits(4, 4))??;
        Ok(graph.effective_caveats(JSON))
    };
    assert_eq!(fold("")?, Ok(grant("/a", 1)?));
    assert_eq!(fold(&stating(&grant("/a/b", 0)?)?)?, Ok(grant("/a/b", 0)?));
    assert_eq!(
        fold(&stating(&grant("/", 1)?)?)?,
        Err(CaveatError::Attenuation(
            AttenuationViolation::AuthorityWidened
        ))
    );
    assert_eq!(
        fold(&stating(&grant("/a", 2)?)?)?,
        Err(CaveatError::Attenuation(
            AttenuationViolation::DepthNotDecreased
        ))
    );
    Ok(())
}

// ── Mixed operators to one parent ──────────────────────────────────────────

#[test]
fn ni2i_and_i2i_edges_to_one_parent_keep_their_own_authority() -> TestResult {
    let realm = Realm::new()?;
    for labels in [["auth", "ref"], ["ref", "auth"], ["zz", "aa"], ["aa", "zz"]] {
        let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
        let both = edge_section(
            None,
            &[
                edge(labels[0], &parent, Some("I2I")),
                edge(labels[1], &parent, Some("NI2I")),
            ],
        )?;
        let child = realm.credential(A, Shape::Untargeted, "child", &both)?;
        let outcome = realm.verify(
            &[parent, child],
            &open(Di2iSupport::Unsupported),
            limits(2, 1),
        )?;
        assert_eq!(
            edge_verdict(&outcome, labels[0])?,
            DELEGATING_I2I,
            "{labels:?}"
        );
        assert_eq!(
            edge_verdict(&outcome, labels[1])?,
            EVIDENCE_STATED,
            "{labels:?}"
        );
        assert_eq!(outcome?.nodes().len(), 2, "{labels:?}");
    }
    Ok(())
}

/// A parent first reached over `NI2I` is memoized. The memo must not let a
/// later `I2I` edge from the same wrong issuer bind.
#[test]
fn memoized_evidence_parent_never_binds_a_wrong_issuer_over_i2i() -> TestResult {
    let realm = Realm::new()?;
    for labels in [["aa", "zz"], ["zz", "aa"]] {
        for binding in [None, Some("I2I")] {
            let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
            let both = edge_section(
                None,
                &[
                    edge(labels[0], &parent, Some("NI2I")),
                    edge(labels[1], &parent, binding),
                ],
            )?;
            let child = realm.credential(B, Shape::Untargeted, "child", &both)?;
            let outcome = realm.verify(
                &[parent, child],
                &open(Di2iSupport::Unsupported),
                limits(2, 1),
            )?;
            assert_eq!(
                edge_verdict(&outcome, labels[1])?,
                Verdict::Refused(Refusal::WrongIssuee),
                "{labels:?} {binding:?}"
            );
        }
    }
    Ok(())
}

/// The diamond's top is reached over a delegating path and an evidence path.
/// Only the delegating path carries its grant to the root.
#[test]
fn diamond_top_reached_by_both_edge_kinds_delegates_along_one_path_only() -> TestResult {
    let realm = Realm::new()?;
    let granted = grant("/a", 3)?;
    let top = realm.body(
        A,
        &realm.section(Shape::Targeted(A), "top", &stating(&granted)?)?,
    )?;
    let over = |tag: &str, operator: &str| {
        let up = edge_section(None, &[edge("up", &top, Some(operator))])?;
        realm.credential(A, Shape::Targeted(A), tag, &up)
    };
    let left = over("left", "I2I")?;
    let right = over("right", "NI2I")?;
    let fold = |operators: [&str; 2]| -> Fallible<Result<CaveatSet, CaveatError>> {
        let section = edge_section(
            None,
            &[
                edge("left", &left, Some(operators[0])),
                edge("right", &right, Some(operators[1])),
            ],
        )?;
        let root = realm.credential(A, Shape::Untargeted, "root", &section)?;
        let bodies = [top.clone(), left.clone(), right.clone(), root];
        let graph = realm.verify(&bodies, &open(Di2iSupport::Unsupported), limits(4, 2))??;
        assert_eq!(graph.nodes().len(), 4);
        Ok(graph.effective_caveats(JSON))
    };
    assert_eq!(fold(["I2I", "NI2I"])?, Ok(grant("/a", 1)?));
    assert_eq!(fold(["I2I", "I2I"])?, Ok(grant("/a", 1)?));
    assert_eq!(
        fold(["NI2I", "I2I"])?,
        Err(CaveatError::MissingAuthorityGrant)
    );
    assert_eq!(fold(["NI2I", "NI2I"])?, Ok(CaveatSet::nothing()));
    Ok(())
}

// ── Section-level `o` against edge-level `o` ───────────────────────────────

#[test]
fn edge_level_operator_overrides_the_section_operator() -> TestResult {
    let realm = Realm::new()?;
    let wrong = Verdict::Refused(Refusal::WrongIssuee);
    let cases = [
        (A, Some("NI2I"), None, EVIDENCE_STATED),
        (A, Some("NI2I"), Some("I2I"), DELEGATING_I2I),
        (A, Some("I2I"), Some("NI2I"), EVIDENCE_STATED),
        (A, Some("I2I"), None, DELEGATING_I2I),
        (B, Some("NI2I"), Some("I2I"), wrong),
        (B, Some("I2I"), Some("NI2I"), EVIDENCE_STATED),
        (B, Some("I2I"), None, wrong),
        (B, Some("NI2I"), None, EVIDENCE_STATED),
    ];
    for (child_issuer, top, stated, expected) in cases {
        let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
        let section = edge_section(top, &[edge("up", &parent, stated)])?;
        let child = realm.credential(child_issuer, Shape::Untargeted, "child", &section)?;
        let outcome = realm.verify(
            &[parent, child],
            &open(Di2iSupport::Unsupported),
            limits(2, 1),
        )?;
        assert_eq!(
            edge_verdict(&outcome, "up")?,
            expected,
            "{child_issuer} {top:?} {stated:?}"
        );
    }
    Ok(())
}

#[test]
fn strict_v1_refuses_any_section_operator_and_keeps_edge_operators() -> TestResult {
    let realm = Realm::new()?;
    let strict =
        CredentialProfile::strict_v1().with_registry_requirement(RegistryRequirement::Optional);
    let unsupported = Verdict::Refused(Refusal::UnsupportedForm);
    let cases = [
        (Some("I2I"), None, unsupported),
        (Some("NI2I"), None, unsupported),
        (Some("NI2I"), Some("I2I"), unsupported),
        (Some("DI2I"), Some("NI2I"), unsupported),
        (None, None, DELEGATING_DEFAULT),
        (None, Some("I2I"), DELEGATING_I2I),
        (None, Some("NI2I"), EVIDENCE_STATED),
        (
            None,
            Some("DI2I"),
            Verdict::Refused(Refusal::UnsupportedOperator),
        ),
    ];
    for (top, stated, expected) in cases {
        let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
        let section = edge_section(top, &[edge("up", &parent, stated)])?;
        let child = realm.credential(A, Shape::Untargeted, "child", &section)?;
        let outcome = realm.verify(&[parent, child], &strict, limits(2, 1))?;
        assert_eq!(
            edge_verdict(&outcome, "up")?,
            expected,
            "{top:?} {stated:?}"
        );
    }
    Ok(())
}

#[test]
fn unknown_or_ill_typed_operators_are_refused_at_both_levels() -> TestResult {
    let realm = Realm::new()?;
    let unknown = Verdict::Refused(Refusal::UnsupportedOperator);
    let malformed = Verdict::Refused(Refusal::MalformedEdge);
    let cases = [
        ("\"AND\"", unknown),
        ("\"NOT\"", unknown),
        ("\"i2i\"", unknown),
        ("\"I2I \"", unknown),
        ("\"\"", unknown),
        ("\"NI2I,I2I\"", unknown),
        ("[\"NI2I\"]", malformed),
        ("null", malformed),
        ("1", malformed),
        ("true", malformed),
        ("{\"n\":\"x\"}", malformed),
    ];
    for (operator, expected) in cases {
        let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
        let at_edge = seal(&format!(
            "{{\"d\":\"{PLACEHOLDER}\",\"up\":{{\"n\":\"{}\",\"o\":{operator}}}}}",
            parent.said
        ))?;
        let at_section = seal(&format!(
            "{{\"d\":\"{PLACEHOLDER}\",\"o\":{operator},\"up\":{{\"n\":\"{}\"}}}}",
            parent.said
        ))?;
        for block in [at_edge, at_section] {
            let child =
                realm.credential(A, Shape::Untargeted, "child", &format!(",\"e\":{block}"))?;
            let again = realm.credential(S, Shape::Targeted(A), "parent", "")?;
            let outcome = realm.verify(
                &[again, child],
                &open(Di2iSupport::Unsupported),
                limits(2, 1),
            )?;
            assert_eq!(
                edge_verdict(&outcome, "up")?,
                expected,
                "{operator} in {block}"
            );
        }
    }
    Ok(())
}

// ── Depth and node budgets ─────────────────────────────────────────────────

/// `root -long-> l1 -> l2 -> top` and `root -short-> top`, in both label
/// orders, so the top is memoized by whichever path is walked first.
fn long_and_short(realm: &Realm, labels: [&str; 2]) -> Fallible<Vec<Body>> {
    let top = realm.credential(A, Shape::Targeted(A), "top", "")?;
    let second = realm.credential(
        A,
        Shape::Targeted(A),
        "l2",
        &edge_section(None, &[edge("up", &top, None)])?,
    )?;
    let first = realm.credential(
        A,
        Shape::Targeted(A),
        "l1",
        &edge_section(None, &[edge("up", &second, None)])?,
    )?;
    let section = edge_section(
        None,
        &[
            edge(labels[0], &first, Some("I2I")),
            edge(labels[1], &top, Some("NI2I")),
        ],
    )?;
    let reversed = edge_section(
        None,
        &[
            edge(labels[1], &top, Some("NI2I")),
            edge(labels[0], &first, Some("I2I")),
        ],
    )?;
    let chosen = if labels[0] < labels[1] {
        section
    } else {
        reversed
    };
    let root = realm.credential(A, Shape::Untargeted, "root", &chosen)?;
    Ok(vec![top, second, first, root])
}

#[test]
fn delegating_path_past_the_depth_limit_is_refused_despite_a_short_evidence_path() -> TestResult {
    let realm = Realm::new()?;
    for labels in [["along", "zshort"], ["zlong", "ashort"]] {
        let bodies = long_and_short(&realm, labels)?;
        for depth in [0, 1, 2] {
            let outcome =
                realm.verify(&bodies, &open(Di2iSupport::Unsupported), limits(4, depth))?;
            assert!(
                matches!(outcome, Err(CredentialVerificationError::ResourceLimit)),
                "{labels:?} depth {depth}: {outcome:?}"
            );
        }
        let outcome = realm.verify(&bodies, &open(Di2iSupport::Unsupported), limits(4, 3))?;
        assert_eq!(edge_verdict(&outcome, labels[0])?, DELEGATING_I2I);
        assert_eq!(edge_verdict(&outcome, labels[1])?, EVIDENCE_STATED);
        assert_eq!(outcome?.nodes().len(), 4);
    }
    Ok(())
}

#[test]
fn node_budget_counts_each_distinct_credential_once() -> TestResult {
    let realm = Realm::new()?;
    let bodies = long_and_short(&realm, ["along", "zshort"])?;
    let profile = open(Di2iSupport::Unsupported);
    assert!(matches!(
        realm.verify(&bodies, &profile, limits(3, 3))?,
        Err(CredentialVerificationError::ResourceLimit)
    ));
    assert_eq!(
        realm
            .verify(&bodies, &profile, limits(4, 3))??
            .nodes()
            .len(),
        4
    );
    for (nodes, depth) in [(0, 3), (1025, 3), (4, 65)] {
        assert!(
            matches!(
                realm.verify(&bodies, &profile, limits(nodes, depth))?,
                Err(CredentialVerificationError::ResourceLimit)
            ),
            "{nodes} {depth}"
        );
    }
    Ok(())
}

// ── Duplicate and reserved edge labels ─────────────────────────────────────

#[test]
fn duplicate_edge_labels_never_verify() -> TestResult {
    let realm = Realm::new()?;
    for (first, second) in [
        ("auth", "auth"),
        ("auth", "\\u0061uth"),
        ("\\u0061uth", "auth"),
    ] {
        let bound = realm.credential(S, Shape::Targeted(A), "bound", "")?;
        let foreign = realm.credential(S, Shape::Targeted(B), "foreign", "")?;
        let section = edge_section(
            None,
            &[
                edge(first, &bound, Some("I2I")),
                edge(second, &foreign, Some("NI2I")),
            ],
        )?;
        let child = realm.credential(A, Shape::Untargeted, "child", &section)?;
        let outcome = realm.verify(
            &[bound, foreign, child],
            &open(Di2iSupport::Unsupported),
            limits(4, 2),
        )?;
        assert!(
            matches!(
                outcome,
                Err(CredentialVerificationError::Schema(_)
                    | CredentialVerificationError::MalformedEdge)
            ),
            "{first} / {second}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn builder_refuses_duplicate_and_reserved_edge_labels() -> TestResult {
    let realm = Realm::new()?;
    let target = Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![0x11; 32])?
            .build()?
            .into_static(),
    );
    let build = |labels: &[&str]| {
        let rules: Vec<EdgeRule<'_>> = labels
            .iter()
            .map(|label| EdgeRule::new(*label, target.clone()).with_operator(EdgeOperator::Ni2I))
            .collect();
        AcdcBuilder::with_schema_said(realm.parties[A].aid.clone(), realm.schema.clone())
            .edges(None, &rules)
            .map(|_| ())
    };
    assert!(matches!(
        build(&["auth", "auth"]),
        Err(CodecError::Builder(BuilderError::DuplicateSectionField {
            section: "e",
            ..
        }))
    ));
    for reserved in ["d", "o"] {
        assert!(
            matches!(
                build(&["auth", reserved]),
                Err(CodecError::Builder(BuilderError::ReservedSectionField {
                    section: "e",
                    ..
                }))
            ),
            "{reserved}"
        );
    }
    assert!(build(&["auth", "Auth"]).is_ok());
    Ok(())
}

#[test]
fn edge_blocks_with_unknown_members_or_nested_groups_are_malformed() -> TestResult {
    let realm = Realm::new()?;
    let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
    let said = parent.said;
    let members = [
        format!("\"up\":{{\"n\":\"{said}\",\"w\":1}}"),
        format!("\"up\":{{\"n\":\"{said}\",\"d\":\"{said}\"}}"),
        format!("\"up\":{{\"n\":\"{said}\",\"u\":\"0ABghijklmnopqrstuvwxyz\"}}"),
        format!("\"up\":{{\"inner\":{{\"n\":\"{said}\"}}}}"),
        format!("\"up\":\"{said}\""),
        format!("\"up\":[{{\"n\":\"{said}\"}}]"),
        String::from("\"up\":{}"),
        format!("\"up\":{{\"n\":\"{said}A\"}}"),
        format!(
            "\"up\":{{\"n\":\"{}\"}}",
            realm.parties[A].signer.key()?.to_qb64()
        ),
        format!("\"up\":{{\"n\":\"{said}\"}},\"u\":\"0ABghijklmnopqrstuvwxyz\""),
    ];
    for member in members {
        let block = seal(&format!("{{\"d\":\"{PLACEHOLDER}\",{member}}}"))?;
        let child = realm.credential(A, Shape::Untargeted, "child", &format!(",\"e\":{block}"))?;
        let again = realm.credential(S, Shape::Targeted(A), "parent", "")?;
        let outcome = realm.verify(
            &[again, child],
            &open(Di2iSupport::Unsupported),
            limits(2, 1),
        )?;
        assert!(
            matches!(outcome, Err(CredentialVerificationError::MalformedEdge)),
            "{member}: {outcome:?}"
        );
    }
    Ok(())
}

/// The `e` block's own `d` is a commitment. A block that states the SAID of
/// some other block must not verify, even under a correctly sealed body.
#[test]
fn edge_section_with_a_foreign_said_never_verifies() -> TestResult {
    let realm = Realm::new()?;
    let parent = realm.credential(S, Shape::Targeted(A), "parent", "")?;
    let honest = seal(&format!(
        "{{\"d\":\"{PLACEHOLDER}\",\"up\":{{\"n\":\"{}\",\"o\":\"NI2I\"}}}}",
        parent.said
    ))?;
    let forged = format!(
        "{{\"d\":\"{}\",\"up\":{{\"n\":\"{}\"}}}}",
        said_of(&honest)?,
        parent.said
    );
    let child = realm.credential(A, Shape::Untargeted, "child", &format!(",\"e\":{forged}"))?;
    let outcome = realm.verify(
        &[parent, child],
        &open(Di2iSupport::Unsupported),
        limits(2, 1),
    )?;
    assert!(outcome.is_err(), "a forged edge-section SAID verified");
    Ok(())
}

// ── Issuee forms and chain claims ──────────────────────────────────────────

#[test]
fn ill_formed_issuee_members_never_bind() -> TestResult {
    let realm = Realm::new()?;
    let aid = realm.aid(A);
    let signature = format!("0B{}", "A".repeat(86));
    let malformed = Refusal::MalformedAttribute;
    let members = [
        (String::from("\"i\":1"), malformed),
        (String::from("\"i\":null"), malformed),
        (String::from("\"i\":\"\""), malformed),
        (format!("\"i\":[\"{aid}\"]"), malformed),
        (format!("\"i\":\"{aid}A\""), malformed),
        (format!("\"i\":\" {aid}\""), malformed),
        (format!("\"i\":\"{signature}\""), malformed),
        (
            format!("\"i\":\"{aid}\",\"i\":\"{}\"", realm.aid(B)),
            Refusal::Schema,
        ),
        (
            format!("\"i\":\"{}\",\"\\u0069\":\"{aid}\"", realm.aid(B)),
            Refusal::Schema,
        ),
    ];
    for (member, expected) in members {
        let block = seal(&format!("{{\"d\":\"{PLACEHOLDER}\",{member}}}"))?;
        let parent = realm.body(S, &format!(",\"a\":{block}"))?;
        let section = edge_section(None, &[edge("up", &parent, None)])?;
        let child = realm.credential(A, Shape::Untargeted, "child", &section)?;
        let outcome = realm.verify(
            &[parent, child],
            &open(Di2iSupport::Unsupported),
            limits(2, 1),
        )?;
        assert_eq!(
            edge_verdict(&outcome, "up")?,
            Verdict::Refused(expected),
            "{member}: {outcome:?}"
        );
    }
    Ok(())
}

/// The chain entry is keyed by the SAID the edge names. A different, more
/// convenient credential filed under that key must not stand in for it.
#[test]
fn chain_claim_cannot_substitute_another_parent() -> TestResult {
    let realm = Realm::new()?;
    let named = realm.credential(S, Shape::Targeted(B), "named", "")?;
    let convenient = realm.credential(S, Shape::Targeted(A), "convenient", "")?;
    let section = edge_section(None, &[edge("up", &named, Some("I2I"))])?;
    let child = realm.credential(A, Shape::Untargeted, "child", &section)?;
    let swapped = Body {
        raw: convenient.raw,
        said: named.said,
        issuer: S,
    };
    let outcome = realm.verify(
        &[swapped, child],
        &open(Di2iSupport::Unsupported),
        limits(2, 1),
    )?;
    assert_eq!(
        edge_verdict(&outcome, "up")?,
        Verdict::Refused(Refusal::ChainClaimMismatch)
    );
    Ok(())
}

/// `C0-A` red-team surface: an untargeted parent with broad caveats under a
/// defaulted edge grants its child nothing.
#[test]
fn untargeted_parent_with_broad_caveats_under_a_defaulted_edge_grants_nothing() -> TestResult {
    let realm = Realm::new()?;
    let broad = stating(&CaveatSet::unrestricted())?;
    let parent = realm.body(S, &realm.section(Shape::Untargeted, "parent", &broad)?)?;
    let section = edge_section(None, &[edge("up", &parent, None)])?;
    let child = realm.credential(A, Shape::Untargeted, "child", &section)?;
    let graph = realm.verify(
        &[parent, child],
        &open(Di2iSupport::Unsupported),
        limits(2, 1),
    )??;
    assert_eq!(graph.effective_caveats(JSON), Ok(CaveatSet::nothing()));
    Ok(())
}
