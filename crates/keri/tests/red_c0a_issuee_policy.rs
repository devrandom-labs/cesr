//! Red-team suite for `W0-5a`: the `IssueePolicy` keyless-leaf rule under
//! `strict_v1()`, `standard()` and `gleif_vlei()`, and its survival through an
//! IPEX conversation that stores and rebuilds its profile.
//!
//! Credential bodies are sealed here by hand. The `World` is a `BTreeMap` of
//! nodes with a `BTreeSet` of evidence edges: a graph is refused under a
//! keyless-refusing policy exactly when a keyless issuee is reachable from
//! the root.
#![cfg(feature = "wire")]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use cesr::Pather;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::core::primitives::{Saider, Siger};
use cesr::crypto::{Ed25519, KeyPair};
use cesr_stream::FrameLimits;
use cesr_stream::group::ControllerIdxSigs;
use keri::{
    AnchoredDelegation, ChainCredential, CredentialEvidence, CredentialProfile,
    CredentialVerificationError, CredentialVerificationLimits, CredentialVerifier,
    DelegationEvidence, Di2iSupport, IpexConversation, IpexDecisionError, IpexEvidence, IpexLimits,
    IpexRecipientEvidence, IssueePolicy, KeyState, KeyStateSnapshot, RegistryRequirement, Signed,
    Transferability, VerifiedCredentialGraph, VerifiedDelegation,
};
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, Deserialize, Exn, ExnMessage,
    InceptionBuilder, InteractionBuilder, JsonLimits, MessageLimits, RotationBuilder,
    SaidPinnedSchema, Serialize, SerializedEvent,
};
use keri_events::acdc::SadBlock;
use keri_events::{
    BasicPrefix, Digest, Identifier, KeriEvent, Said, Seal, SigningThreshold, VerifyingKey,
};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

type Fallible<T> = Result<T, Box<dyn Error>>;
type TestResult = Fallible<()>;
type Outcome = Result<VerifiedCredentialGraph, CredentialVerificationError>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);
const DT: &str = "2026-10-01T00:00:00.000000+00:00";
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

fn leading_said(block: &str) -> Fallible<&str> {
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

// ── Issuee kinds ───────────────────────────────────────────────────────────

/// Every issuee form the suite presents, by what its prefix says of its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holder {
    /// A basic prefix under a non-transferable key code.
    Keyless(VerKeyCode),
    /// A basic prefix under a transferable key code.
    Rotatable(VerKeyCode),
    /// A self-addressing prefix.
    Addressed(DigestCode),
    /// No issuee at all.
    Nobody,
}

const HOLDERS: [Holder; 13] = [
    Holder::Keyless(VerKeyCode::Ed25519N),
    Holder::Keyless(VerKeyCode::ECDSA256k1N),
    Holder::Keyless(VerKeyCode::ECDSA256r1N),
    Holder::Keyless(VerKeyCode::Ed448N),
    Holder::Rotatable(VerKeyCode::Ed25519),
    Holder::Rotatable(VerKeyCode::ECDSA256k1),
    Holder::Rotatable(VerKeyCode::ECDSA256r1),
    Holder::Rotatable(VerKeyCode::Ed448),
    Holder::Addressed(DigestCode::Blake3_256),
    Holder::Addressed(DigestCode::Blake2b_256),
    Holder::Addressed(DigestCode::SHA3_256),
    Holder::Addressed(DigestCode::SHA2_256),
    Holder::Nobody,
];

const fn key_bytes(code: VerKeyCode) -> usize {
    match code {
        VerKeyCode::Ed25519 | VerKeyCode::Ed25519N => 32,
        VerKeyCode::Ed448 | VerKeyCode::Ed448N => 57,
        _ => 33,
    }
}

impl Holder {
    fn identifier(self) -> Fallible<Option<Identifier<'static>>> {
        match self {
            Self::Nobody => Ok(None),
            Self::Keyless(code) | Self::Rotatable(code) => {
                let matter = MatterBuilder::new()
                    .with_code(code)
                    .with_raw(vec![0x42; key_bytes(code)])?
                    .build()?
                    .into_static();
                Ok(Some(Identifier::Basic(BasicPrefix::from_matter(matter))))
            }
            Self::Addressed(code) => {
                let matter = MatterBuilder::new()
                    .with_code(code)
                    .with_raw(vec![0x42; 32])?
                    .build()?
                    .into_static();
                Ok(Some(Identifier::SelfAddressing(Said::from_matter(matter))))
            }
        }
    }
}

// ── World ──────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Policy {
    StrictV1,
    Standard,
    GleifVlei,
    /// `standard()` with the policy set by hand.
    StandardTransferableOnly,
    /// `gleif_vlei()` with the policy relaxed by hand.
    GleifBasicAllowed,
}

const POLICIES: [Policy; 5] = [
    Policy::StrictV1,
    Policy::Standard,
    Policy::GleifVlei,
    Policy::StandardTransferableOnly,
    Policy::GleifBasicAllowed,
];

impl Policy {
    const fn profile(self) -> CredentialProfile<'static> {
        let profile = match self {
            Self::StrictV1 => CredentialProfile::strict_v1(),
            Self::Standard => CredentialProfile::standard(),
            Self::GleifVlei => CredentialProfile::gleif_vlei(),
            Self::StandardTransferableOnly => {
                CredentialProfile::standard().with_issuee_policy(IssueePolicy::TransferableOnly)
            }
            Self::GleifBasicAllowed => {
                CredentialProfile::gleif_vlei().with_issuee_policy(IssueePolicy::BasicLeafAllowed)
            }
        };
        profile.with_registry_requirement(RegistryRequirement::Optional)
    }
}

/// The policies under which every issuee needs a transferable KEL.
fn keyless_refusing() -> BTreeSet<Policy> {
    BTreeSet::from([Policy::GleifVlei, Policy::StandardTransferableOnly])
}

/// The nodes reachable from node `0` over `edges` (`child -> parent`).
fn world_reached(edges: &BTreeSet<(usize, usize)>) -> BTreeSet<usize> {
    let mut reached = BTreeSet::from([0]);
    loop {
        let grown: BTreeSet<usize> = edges
            .iter()
            .filter(|(child, _)| reached.contains(child))
            .map(|(_, parent)| *parent)
            .chain(reached.iter().copied())
            .collect();
        if grown == reached {
            return reached;
        }
        reached = grown;
    }
}

/// Whether the World refuses the graph rooted at node `0`.
fn world_refuses(
    policy: Policy,
    nodes: &BTreeMap<usize, Holder>,
    edges: &BTreeSet<(usize, usize)>,
) -> bool {
    keyless_refusing().contains(&policy)
        && world_reached(edges)
            .iter()
            .filter_map(|index| nodes.get(index))
            .any(|holder| matches!(holder, Holder::Keyless(_)))
}

// ── Fixture ────────────────────────────────────────────────────────────────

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

    /// The V1 `-A` group text over `bytes`, as pathed attachment material.
    fn material(&self, bytes: &[u8]) -> Fallible<String> {
        Ok(format!("-AAB{}", self.sign(bytes)?.to_qb64()))
    }
}

struct Party {
    signer: Signer,
    aid: Identifier<'static>,
    state: KeyStateSnapshot,
}

impl Party {
    /// A single-key identifier. `rotatable` commits to a next key; without it
    /// the inception leaves `n` empty and the KEL can never rotate.
    fn incept(seed: u8, rotatable: bool) -> Fallible<Self> {
        let signer = Signer::new(seed);
        let next = Signer::new(seed.wrapping_add(100)).key()?;
        let commitments = if rotatable {
            vec![Digest::from_matter(Saider::digest(
                DigestCode::Blake3_256,
                next.to_qb64().as_bytes(),
            )?)]
        } else {
            Vec::new()
        };
        let built = InceptionBuilder::new()
            .keys(vec![signer.key()?])
            .threshold(SigningThreshold::Simple(1))
            .next_threshold(SigningThreshold::Simple(u64::from(rotatable)))
            .next_keys(commitments)
            .build()?;
        let (parsed, raw) = read_event(&built)?;
        let inception =
            Signed::from_host_asserted_parts(&parsed, &raw, vec![signer.sign(&raw)?], vec![]);
        let state = KeyStateSnapshot::from(&KeyState::incept(&inception)?);
        Ok(Self {
            signer,
            aid: parsed.prefix().clone(),
            state,
        })
    }
}

fn read_event(built: &SerializedEvent) -> Fallible<(KeriEvent<'static>, Vec<u8>)> {
    Ok((
        KeriEvent::deserialize(built.as_bytes(), JSON)?.into_static(),
        built.as_bytes().to_vec(),
    ))
}

#[derive(Clone)]
struct Body {
    raw: String,
    said: String,
}

/// How a body presents its `a` section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disclosure {
    Expanded,
    /// Only the SAID of the attribute block.
    Compact,
    /// A top-level `A` aggregate in place of `a`.
    Aggregate,
}

struct Realm {
    schema: Said<'static>,
    issuer: Party,
    holder: Party,
}

const fn limits(max_nodes: usize, max_chain_depth: usize) -> CredentialVerificationLimits {
    CredentialVerificationLimits {
        json: JSON,
        max_document_bytes: 16_384,
        max_nodes,
        max_chain_depth,
    }
}

impl Realm {
    fn new() -> Fallible<Self> {
        let schema = Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(vec![0x5C; 32])?
                .build()?
                .into_static(),
        );
        Ok(Self {
            schema,
            issuer: Party::incept(1, true)?,
            holder: Party::incept(2, true)?,
        })
    }

    /// A credential from the realm issuer to `issuee`, pointing at `parents`
    /// over stated `NI2I` edges. `tag` keeps equal bodies apart.
    fn credential(
        &self,
        issuee: Option<&Identifier<'_>>,
        disclosure: Disclosure,
        tag: &str,
        parents: &[&Body],
    ) -> Fallible<Body> {
        let named = issuee.map_or_else(String::new, |id| format!(",\"i\":\"{}\"", qb64(id)));
        let block = seal(&format!(
            "{{\"d\":\"{PLACEHOLDER}\"{named},\"tag\":\"{tag}\"}}"
        ))?;
        let attributes = match disclosure {
            Disclosure::Expanded => format!(",\"a\":{block}"),
            Disclosure::Compact => format!(",\"a\":\"{}\"", leading_said(&block)?),
            Disclosure::Aggregate => format!(",\"A\":\"{}\"", leading_said(&block)?),
        };
        let edges = if parents.is_empty() {
            String::new()
        } else {
            let members: Vec<String> = parents
                .iter()
                .enumerate()
                .map(|(index, parent)| {
                    format!("\"p{index}\":{{\"n\":\"{}\",\"o\":\"NI2I\"}}", parent.said)
                })
                .collect();
            format!(
                ",\"e\":{}",
                seal(&format!(
                    "{{\"d\":\"{PLACEHOLDER}\",{}}}",
                    members.join(",")
                ))?
            )
        };
        let raw = seal_body(&format!(
            "{{\"v\":\"ACDC10JSON000000_\",\"d\":\"{PLACEHOLDER}\",\"i\":\"{}\",\"s\":\"{}\"{attributes}{edges}}}",
            qb64(&self.issuer.aid),
            self.schema.to_qb64(),
        ))?;
        let said = raw
            .split("\"d\":\"")
            .nth(1)
            .and_then(|rest| rest.get(..PLACEHOLDER.len()))
            .ok_or("body has no SAID")?
            .to_owned();
        Ok(Body { raw, said })
    }

    /// Verify the last body as the root; every other body is chain evidence.
    fn verify(&self, bodies: &[Body], profile: &CredentialProfile<'_>) -> Fallible<Outcome> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let state = self.issuer.state.view();
        let (root, rest) = bodies.split_last().ok_or("no root body")?;
        let chain: Vec<ChainCredential<'_, '_>> = rest
            .iter()
            .map(|body| ChainCredential {
                said: &body.said,
                evidence: held(body, &schema, &state),
            })
            .collect();
        Ok(CredentialVerifier::verify_graph_with_profile(
            &held(root, &schema, &state),
            &chain,
            profile,
            limits(8, 4),
        ))
    }
}

fn held<'a, 'k>(
    body: &'a Body,
    schema: &'a SaidPinnedSchema,
    state: &'a KeyState<'k>,
) -> CredentialEvidence<'a, 'k> {
    CredentialEvidence::from_host_accepted(
        body.raw.as_bytes(),
        Some(schema),
        None,
        None,
        Some(state),
    )
}

/// `Some(true)` accepted, `Some(false)` refused for a non-transferable
/// issuee, `None` any other refusal.
const fn keyless_verdict(outcome: &Outcome) -> Option<bool> {
    match outcome {
        Ok(_) => Some(true),
        Err(CredentialVerificationError::NonTransferableIssuee) => Some(false),
        Err(_) => None,
    }
}

// ── Leaf and intermediate issuees ──────────────────────────────────────────

#[test]
fn leaf_issuee_verdicts_follow_the_policy_table() -> TestResult {
    let realm = Realm::new()?;
    for policy in POLICIES {
        for holder in HOLDERS {
            let issuee = holder.identifier()?;
            let leaf = realm.credential(issuee.as_ref(), Disclosure::Expanded, "leaf", &[])?;
            let outcome = realm.verify(&[leaf], &policy.profile())?;
            let nodes = BTreeMap::from([(0, holder)]);
            let expected = !world_refuses(policy, &nodes, &BTreeSet::new());
            assert_eq!(
                keyless_verdict(&outcome),
                Some(expected),
                "{policy:?} {holder:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn keyless_issuee_at_any_depth_is_refused_under_transferable_only() -> TestResult {
    let realm = Realm::new()?;
    let keyless = Holder::Keyless(VerKeyCode::Ed25519N).identifier()?;
    let rotatable = Holder::Rotatable(VerKeyCode::Ed25519).identifier()?;
    for depth in 0..3_usize {
        let mut bodies: Vec<Body> = Vec::new();
        for level in (0..3_usize).rev() {
            let issuee = if level == depth { &keyless } else { &rotatable };
            let parents: Vec<&Body> = bodies.last().into_iter().collect();
            let body = realm.credential(
                issuee.as_ref(),
                Disclosure::Expanded,
                &format!("level{level}"),
                &parents,
            )?;
            bodies.push(body);
        }
        for policy in POLICIES {
            let outcome = realm.verify(&bodies, &policy.profile())?;
            assert_eq!(
                keyless_verdict(&outcome),
                Some(!keyless_refusing().contains(&policy)),
                "depth {depth} {policy:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn keyless_issuee_outside_the_verified_graph_changes_nothing() -> TestResult {
    let realm = Realm::new()?;
    let keyless = Holder::Keyless(VerKeyCode::Ed25519N).identifier()?;
    let stray = realm.credential(keyless.as_ref(), Disclosure::Expanded, "stray", &[])?;
    let root = realm.credential(Some(&realm.holder.aid), Disclosure::Expanded, "root", &[])?;
    let outcome = realm.verify(&[stray, root], &Policy::GleifVlei.profile())?;
    assert_eq!(outcome?.nodes().len(), 1);
    Ok(())
}

fn holder_strategy() -> impl Strategy<Value = Holder> {
    proptest::sample::select(HOLDERS.to_vec())
}

const WORLD_NODES: usize = 4;

/// Edges only point at higher-numbered nodes, so the graph is acyclic.
fn edge_strategy() -> impl Strategy<Value = BTreeSet<(usize, usize)>> {
    proptest::collection::btree_set(
        (0..WORLD_NODES, 0..WORLD_NODES)
            .prop_filter("edges point upward", |(child, parent)| child < parent),
        0..=5,
    )
}

/// Render the World graph leaf-first and return it root-last.
fn plant(
    realm: &Realm,
    holders: &[Holder],
    edges: &BTreeSet<(usize, usize)>,
) -> Fallible<Vec<Body>> {
    let mut built: BTreeMap<usize, Body> = BTreeMap::new();
    for index in (0..WORLD_NODES).rev() {
        let parents: Vec<&Body> = edges
            .iter()
            .filter(|(child, _)| *child == index)
            .filter_map(|(_, parent)| built.get(parent))
            .collect();
        let issuee = holders[index].identifier()?;
        let body = realm.credential(
            issuee.as_ref(),
            Disclosure::Expanded,
            &format!("node{index}"),
            &parents,
        )?;
        built.insert(index, body);
    }
    Ok(built.into_values().rev().collect())
}

#[test]
fn random_graphs_are_refused_exactly_when_a_keyless_issuee_is_reachable() -> TestResult {
    let realm = Realm::new()?;
    let strategy = (
        proptest::sample::select(POLICIES.to_vec()),
        proptest::collection::vec(holder_strategy(), WORLD_NODES),
        edge_strategy(),
    );
    let mut runner = TestRunner::new(config());
    runner.run(&strategy, |(policy, holders, edges)| {
        let nodes: BTreeMap<usize, Holder> = holders.iter().copied().enumerate().collect();
        let expected = !world_refuses(policy, &nodes, &edges);
        let bodies = checked(plant(&realm, &holders, &edges))?;
        let outcome = checked(realm.verify(&bodies, &policy.profile()))?;
        prop_assert_eq!(
            keyless_verdict(&outcome),
            Some(expected),
            "{:?} {:?} {:?}: {:?}",
            policy,
            holders,
            edges,
            outcome
        );
        if let Ok(graph) = outcome {
            prop_assert_eq!(graph.nodes().len(), world_reached(&edges).len());
        }
        Ok(())
    })?;
    Ok(())
}

// ── Witnesses: what `TransferableOnly` lets through ────────────────────────

/// `W0-5`: under `TransferableOnly`, "every issuee needs a transferable KEL".
/// A credential that hides its issuee cannot show that, and the graph
/// verifier fails closed on a hidden issuee everywhere else (`W0-1` refuses
/// `I2I` over one). Here the hidden block names a keyless `B...` prefix.
#[test]
fn transferable_only_fails_closed_on_a_hidden_keyless_issuee() -> TestResult {
    let realm = Realm::new()?;
    let keyless = Holder::Keyless(VerKeyCode::Ed25519N).identifier()?;
    let profile = Policy::GleifVlei.profile();
    let expanded = realm.credential(keyless.as_ref(), Disclosure::Expanded, "leaf", &[])?;
    assert_eq!(
        keyless_verdict(&realm.verify(&[expanded], &profile)?),
        Some(false)
    );
    let mut accepted = Vec::new();
    for disclosure in [Disclosure::Compact, Disclosure::Aggregate] {
        let hidden = realm.credential(keyless.as_ref(), disclosure, "leaf", &[])?;
        if realm.verify(&[hidden], &profile)?.is_ok() {
            accepted.push(disclosure);
        }
    }
    assert_eq!(
        accepted,
        Vec::new(),
        "gleif_vlei() accepted credentials whose hidden issuee is keyless"
    );
    Ok(())
}

/// `W0-5`: "every issuee needs a transferable KEL". A self-addressing prefix
/// whose inception commits to no next key has a KEL that can never rotate.
/// The prefix does not say so; the issuee's accepted key state does.
#[test]
fn transferable_only_refuses_an_issuee_whose_kel_can_never_rotate() -> TestResult {
    let realm = Realm::new()?;
    let frozen = Party::incept(9, false)?;
    assert!(matches!(frozen.aid, Identifier::SelfAddressing(_)));
    assert!(!frozen.state.view().is_transferable());
    assert!(realm.holder.state.view().is_transferable());

    for policy in POLICIES {
        let refusing = keyless_refusing().contains(&policy);
        for (subject, refused) in [(&frozen, refusing), (&realm.holder, false)] {
            let leaf = Leaf::to(&realm, Some(&subject.aid), Disclosure::Expanded)?;
            let outcome = leaf.judged(&realm, policy, &subject.state);
            assert_eq!(
                keyless_verdict(&outcome),
                Some(!refused),
                "{policy:?} rotatable={}: {outcome:?}",
                subject.state.view().is_transferable()
            );
        }
    }
    Ok(())
}

/// Issuee key state is evidence about `a.i` and nothing else: whatever the
/// policy, state for another identifier, or for a credential that names no
/// issuee or hides it, is contradictory evidence.
#[test]
fn issuee_key_state_must_be_the_state_of_the_named_issuee() -> TestResult {
    let realm = Realm::new()?;
    let frozen = Party::incept(9, false)?;
    let named = Leaf::to(&realm, Some(&realm.holder.aid), Disclosure::Expanded)?;
    let unnamed = Leaf::to(&realm, None, Disclosure::Expanded)?;
    let hidden = Leaf::to(&realm, Some(&realm.holder.aid), Disclosure::Compact)?;
    let aggregated = Leaf::to(&realm, Some(&realm.holder.aid), Disclosure::Aggregate)?;
    for policy in POLICIES {
        for (leaf, state) in [
            (&named, &frozen.state),
            (&named, &realm.issuer.state),
            (&unnamed, &realm.holder.state),
            (&unnamed, &frozen.state),
        ] {
            let outcome = leaf.judged(&realm, policy, state);
            assert!(
                matches!(
                    outcome,
                    Err(CredentialVerificationError::IssueeStateMismatch)
                ),
                "{policy:?}: {outcome:?}"
            );
        }
        if policy != Policy::StrictV1 {
            for leaf in [&hidden, &aggregated] {
                let outcome = leaf.judged(&realm, policy, &realm.holder.state);
                assert!(
                    matches!(outcome, Err(CredentialVerificationError::UndisclosedIssuee)),
                    "{policy:?}: {outcome:?}"
                );
            }
        }
    }
    Ok(())
}

/// One credential presented alone with key state for its issuee.
struct Leaf(Body);

impl Leaf {
    fn to(
        realm: &Realm,
        issuee: Option<&Identifier<'_>>,
        disclosure: Disclosure,
    ) -> Fallible<Self> {
        Ok(Self(realm.credential(issuee, disclosure, "leaf", &[])?))
    }

    fn judged(&self, realm: &Realm, policy: Policy, issuee_state: &KeyStateSnapshot) -> Outcome {
        let schema = SaidPinnedSchema::from_said(realm.schema.clone());
        let (issued_by, granted_to) = (realm.issuer.state.view(), issuee_state.view());
        CredentialVerifier::verify_graph_with_profile(
            &held(&self.0, &schema, &issued_by).with_issuee_key_state(&granted_to),
            &[],
            &policy.profile(),
            limits(8, 4),
        )
    }
}

// ── Chains through a frozen intermediate ───────────────────────────────────

/// A chain body and the party that issued it.
struct Issued<'a> {
    body: Body,
    by: &'a Party,
    /// Key state supplied for the body's issuee, if the host has it.
    issuee: Option<&'a Party>,
}

impl Realm {
    /// A credential from `by` to `to`, with one edge per `(parent, operator)`.
    fn issued<'a>(
        &self,
        by: &'a Party,
        to: &Party,
        parents: &[(&Issued<'_>, Option<&str>)],
    ) -> Fallible<Issued<'a>> {
        let members: Vec<String> = parents
            .iter()
            .enumerate()
            .map(|(index, (parent, operator))| {
                let stated = operator.map_or_else(String::new, |name| format!(",\"o\":\"{name}\""));
                format!("\"p{index}\":{{\"n\":\"{}\"{stated}}}", parent.body.said)
            })
            .collect();
        let edges = if members.is_empty() {
            String::new()
        } else {
            let block = seal(&format!(
                "{{\"d\":\"{PLACEHOLDER}\",{}}}",
                members.join(",")
            ))?;
            format!(",\"e\":{block}")
        };
        let attributes = seal(&format!(
            "{{\"d\":\"{PLACEHOLDER}\",\"i\":\"{}\"}}",
            qb64(&to.aid)
        ))?;
        let raw = seal_body(&format!(
            "{{\"v\":\"ACDC10JSON000000_\",\"d\":\"{PLACEHOLDER}\",\"i\":\"{}\",\"s\":\"{}\",\
             \"a\":{attributes}{edges}}}",
            qb64(&by.aid),
            self.schema.to_qb64(),
        ))?;
        let said = raw
            .split("\"d\":\"")
            .nth(1)
            .and_then(|rest| rest.get(..PLACEHOLDER.len()))
            .ok_or("body has no SAID")?
            .to_owned();
        Ok(Issued {
            body: Body { raw, said },
            by,
            issuee: None,
        })
    }

    /// Verify the last body as the root over the others.
    fn judge(&self, bodies: &[&Issued<'_>], policy: Policy) -> Fallible<Outcome> {
        self.judge_under(bodies, &policy.profile())
    }

    /// Verify the last body as the root over the others under `profile`.
    fn judge_under(
        &self,
        bodies: &[&Issued<'_>],
        profile: &CredentialProfile<'_>,
    ) -> Fallible<Outcome> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let views: Vec<(KeyState<'_>, Option<KeyState<'_>>)> = bodies
            .iter()
            .map(|body| {
                (
                    body.by.state.view(),
                    body.issuee.map(|party| party.state.view()),
                )
            })
            .collect();
        let mut evidence: Vec<ChainCredential<'_, '_>> = bodies
            .iter()
            .zip(&views)
            .map(|(issued, (issuer, issuee))| {
                let base = held(&issued.body, &schema, issuer);
                ChainCredential {
                    said: &issued.body.said,
                    evidence: issuee
                        .as_ref()
                        .map_or(base, |state| base.with_issuee_key_state(state)),
                }
            })
            .collect();
        let root = evidence.pop().ok_or("no root body")?;
        Ok(CredentialVerifier::verify_graph_with_profile(
            &root.evidence,
            &evidence,
            profile,
            limits(8, 4),
        ))
    }
}

/// The issuer grants a frozen holder a credential, and the frozen holder
/// issues from it. The child's own issuer state is the parent's issuee state,
/// so an `I2I` edge proves the parent's issuee can never rotate.
#[test]
fn an_i2i_child_of_a_frozen_issuee_is_refused_under_transferable_only() -> TestResult {
    let realm = Realm::new()?;
    let frozen = Party::incept(9, false)?;
    for operator in [None, Some("I2I")] {
        for (middle, rotates) in [(&frozen, false), (&realm.holder, true)] {
            let parent = realm.issued(&realm.issuer, middle, &[])?;
            let child = realm.issued(middle, &realm.issuer, &[(&parent, operator)])?;
            for policy in POLICIES {
                let outcome = realm.judge(&[&parent, &child], policy)?;
                if policy == Policy::StrictV1 && operator.is_none() {
                    assert!(outcome.is_ok(), "{outcome:?}");
                }
                assert_eq!(
                    keyless_verdict(&outcome),
                    Some(rotates || !keyless_refusing().contains(&policy)),
                    "{operator:?} {policy:?}: {outcome:?}"
                );
            }
        }
    }
    Ok(())
}

/// `DI2I` accepts everything `I2I` does and more: with the parent's issuee
/// itself as the child's issuer, the two bind the same two parties. Stating
/// the wider operator must not make the policy forget what it already knows
/// about that issuee, since the frozen party writes the operator itself.
#[test]
fn a_frozen_issuee_cannot_restate_its_edge_as_di2i_to_pass_the_policy() -> TestResult {
    let realm = Realm::new()?;
    let frozen = Party::incept(9, false)?;
    let parent = realm.issued(&realm.issuer, &frozen, &[])?;
    let plain = realm.issued(&frozen, &realm.holder, &[(&parent, Some("I2I"))])?;
    let restated = realm.issued(&frozen, &realm.holder, &[(&parent, Some("DI2I"))])?;
    assert_eq!(
        keyless_verdict(&realm.judge(&[&parent, &restated], Policy::Standard)?),
        Some(true)
    );
    assert_eq!(
        keyless_verdict(&realm.judge(&[&parent, &plain], Policy::GleifVlei)?),
        Some(false)
    );
    let outcome = realm.judge(&[&parent, &restated], Policy::GleifVlei)?;
    assert!(
        matches!(
            outcome,
            Err(CredentialVerificationError::NonTransferableIssuee)
        ),
        "gleif_vlei() refused the edge as I2I and accepted it as DI2I: {:?}",
        outcome.map(|graph| graph.nodes().len())
    );
    Ok(())
}

/// A shared parent is verified once and remembered. Whichever edge reaches
/// it first, the policy still judges the edge from the frozen issuer, and
/// key state supplied for the shared parent's own issuee.
#[test]
fn a_remembered_parent_still_answers_to_the_issuee_policy() -> TestResult {
    let realm = Realm::new()?;
    let frozen = Party::incept(9, false)?;
    let shared = realm.issued(&realm.issuer, &frozen, &[])?;
    let known = Issued {
        body: shared.body.clone(),
        by: &realm.issuer,
        issuee: Some(&frozen),
    };
    let reference = realm.issued(&realm.issuer, &realm.holder, &[(&shared, Some("NI2I"))])?;
    let bound = realm.issued(&frozen, &realm.holder, &[(&shared, Some("I2I"))])?;
    let pairs = [[&reference, &bound], [&bound, &reference]];
    for arms in pairs {
        let edges = arms.map(|arm| (arm, Some("NI2I")));
        let root = realm.issued(&realm.issuer, &realm.holder, &edges)?;
        let bodies = [&shared, &reference, &bound, &root];
        let accepted = realm.judge(&bodies, Policy::Standard)??;
        assert_eq!(accepted.nodes().len(), 4);
        assert_eq!(
            keyless_verdict(&realm.judge(&bodies, Policy::GleifVlei)?),
            Some(false)
        );
    }
    let lone = realm.issued(&realm.issuer, &realm.holder, &[(&reference, Some("NI2I"))])?;
    assert_eq!(
        keyless_verdict(&realm.judge(&[&known, &reference, &lone], Policy::GleifVlei)?),
        Some(false)
    );
    Ok(())
}

// ── IPEX: the stored profile keeps the rule ────────────────────────────────

const fn message_limits() -> MessageLimits {
    MessageLimits::new(
        FrameLimits {
            max_body_bytes: 8192,
            max_attachment_bytes: 8192,
            max_attachment_groups: 16,
            max_group_elements: 16,
            max_signatures: 16,
            max_nested_groups: 16,
            max_nesting_depth: 4,
        },
        JSON,
    )
}

const fn decision_limits() -> IpexLimits {
    IpexLimits {
        json: JSON,
        credential: limits(8, 4),
    }
}

fn sad(raw: &str) -> SadBlock<'static> {
    SadBlock::verbatim(Cow::Owned(raw.to_owned()))
}

/// Sign `exn` with `sender`; `proof` is pathed material for `e.acdc`.
fn framed(exn: &Exn<'_>, sender: &Party, proof: Option<&str>) -> Fallible<Vec<u8>> {
    let body = exn.serialize()?;
    let signatures =
        ControllerIdxSigs::from_indexed_signatures(&[sender.signer.sign(body.as_bytes())?])?;
    let path = Pather::from_parts(&["e", "acdc"])?;
    let attachments: Vec<(&Pather, &[u8])> = proof
        .iter()
        .map(|material| (&path, material.as_bytes()))
        .collect();
    Ok(body.frame_v1_with_pathed(&signatures, &attachments)?)
}

fn read(wire: &[u8]) -> Fallible<ExnMessage<'_>> {
    let (message, rest) = ExnMessage::parse(wire, message_limits())?;
    if rest.is_empty() {
        Ok(message)
    } else {
        Err("EXN remainder".into())
    }
}

impl Realm {
    fn evidence<'a, 'k>(
        issuer: &'a KeyState<'k>,
        schema: &'a SaidPinnedSchema,
        chain: &'a [ChainCredential<'a, 'k>],
    ) -> IpexEvidence<'a, 'k> {
        IpexEvidence {
            sender_state: Some(issuer),
            schema: Some(schema),
            registry: None,
            credential_state: None,
            issuer_state: Some(issuer),
            anchor_state: None,
            chain,
        }
    }

    /// Run apply, offer and agree under `profile`, stopping before the grant.
    /// The profile is handed over once, here, and never again.
    fn agreed(
        &self,
        profile: &CredentialProfile<'_>,
        granted: &Body,
    ) -> Fallible<IpexConversation> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let (issuer, holder) = (self.issuer.state.view(), self.holder.state.view());
        let proof = self.issuer.signer.material(granted.raw.as_bytes())?;

        let apply = framed(
            &Exn::ipex_apply(
                &self.holder.aid,
                DT,
                "apply",
                &self.schema,
                &sad("{}"),
                &self.issuer.aid,
            )?,
            &self.holder,
            None,
        )?;
        let mut conversation =
            IpexConversation::begin_with_profile(&read(&apply)?, Some(&holder), profile, JSON)?;

        let offer = framed(
            &Exn::ipex_offer(
                &self.issuer.aid,
                DT,
                "offer",
                &sad(&granted.raw),
                Some(conversation.latest()),
                JSON,
            )?,
            &self.issuer,
            Some(&proof),
        )?;
        conversation.ingest_mut(
            &read(&offer)?,
            &Self::evidence(&issuer, &schema, &[]),
            decision_limits(),
        )?;

        let agree = framed(
            &Exn::ipex_agree(&self.holder.aid, DT, "agree", Some(conversation.latest()))?,
            &self.holder,
            None,
        )?;
        conversation.ingest_mut(
            &read(&agree)?,
            &IpexEvidence::sender(&holder),
            decision_limits(),
        )?;
        Ok(conversation)
    }

    /// Judge the grant of `granted`, with `reference` as its chain, against
    /// whatever profile `conversation` kept.
    fn judge_grant(
        &self,
        conversation: &mut IpexConversation,
        granted: &Body,
        reference: &Body,
    ) -> Fallible<Result<(), IpexDecisionError>> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let issuer = self.issuer.state.view();
        let chain = [ChainCredential {
            said: &reference.said,
            evidence: held(reference, &schema, &issuer),
        }];
        let grant = self.grant(granted, Some(conversation.latest()))?;
        Ok(conversation.ingest_mut(
            &read(&grant)?,
            &Self::evidence(&issuer, &schema, &chain),
            decision_limits(),
        ))
    }

    fn grant(&self, granted: &Body, prior: Option<&Said<'_>>) -> Fallible<Vec<u8>> {
        let proof = self.issuer.signer.material(granted.raw.as_bytes())?;
        framed(
            &Exn::ipex_grant(
                &self.issuer.aid,
                DT,
                "grant",
                &self.holder.aid,
                &sad(&granted.raw),
                None,
                None,
                prior,
                JSON,
            )?,
            &self.issuer,
            Some(&proof),
        )
    }

    /// A credential for the realm holder whose `NI2I` reference names
    /// `referee` as its issuee.
    fn referring(&self, referee: Holder) -> Fallible<(Body, Body)> {
        let named = referee.identifier()?;
        let reference = self.credential(named.as_ref(), Disclosure::Expanded, "reference", &[])?;
        let granted = self.credential(
            Some(&self.holder.aid),
            Disclosure::Expanded,
            "granted",
            &[&reference],
        )?;
        Ok((granted, reference))
    }
}

const fn refused_as_keyless<T>(outcome: &Result<T, IpexDecisionError>) -> bool {
    matches!(
        outcome,
        Err(IpexDecisionError::Credential(
            CredentialVerificationError::NonTransferableIssuee
        ))
    )
}

#[test]
fn negotiated_grant_keeps_the_issuee_policy_the_conversation_began_under() -> TestResult {
    let realm = Realm::new()?;
    let referees = [
        Holder::Keyless(VerKeyCode::Ed25519N),
        Holder::Rotatable(VerKeyCode::Ed25519),
    ];
    let cases = POLICIES
        .into_iter()
        .filter(|policy| *policy != Policy::StrictV1)
        .flat_map(|policy| referees.into_iter().map(move |referee| (policy, referee)));
    for (policy, referee) in cases {
        let (granted, reference) = realm.referring(referee)?;
        let mut conversation = realm.agreed(&policy.profile(), &granted)?;
        let nodes = BTreeMap::from([(0, Holder::Addressed(DigestCode::Blake3_256)), (1, referee)]);
        let refused = world_refuses(policy, &nodes, &BTreeSet::from([(0, 1)]));

        let judged = realm.judge_grant(&mut conversation, &granted, &reference)?;
        assert_eq!(
            refused_as_keyless(&judged),
            refused,
            "{policy:?} {referee:?}: {judged:?}"
        );
        assert_eq!(
            judged.is_ok(),
            !refused,
            "{policy:?} {referee:?}: {judged:?}"
        );
        let route = if refused {
            "/ipex/agree"
        } else {
            "/ipex/grant"
        };
        assert_eq!(
            conversation.route().route(),
            route,
            "{policy:?} {referee:?}"
        );
        if refused {
            let again = realm.judge_grant(&mut conversation, &granted, &reference)?;
            assert!(
                refused_as_keyless(&again),
                "{policy:?} {referee:?}: {again:?}"
            );
        }
    }
    Ok(())
}

/// The conversation authenticates the applicant's `apply` and `agree` against
/// that applicant's accepted key state, so it has seen that the issuee of the
/// grant can never rotate. The rule it began under still says every issuee
/// needs a transferable KEL.
#[test]
fn a_frozen_applicant_never_receives_a_grant_under_transferable_only() -> TestResult {
    let refused_somewhere = |realm: &Realm, policy: Policy| -> Fallible<bool> {
        let (granted, reference) = realm.referring(Holder::Rotatable(VerKeyCode::Ed25519))?;
        match realm.agreed(&policy.profile(), &granted) {
            Ok(mut conversation) => {
                let judged = realm.judge_grant(&mut conversation, &granted, &reference)?;
                assert_eq!(judged.is_ok(), !refused_as_keyless(&judged), "{judged:?}");
                Ok(refused_as_keyless(&judged))
            }
            Err(error) => {
                let refusal = *error.downcast::<IpexDecisionError>()?;
                Ok(refused_as_keyless::<()>(&Err(refusal)))
            }
        }
    };
    let rotating = Realm::new()?;
    let mut freezing = Realm::new()?;
    freezing.holder = Party::incept(9, false)?;
    assert!(!refused_somewhere(&rotating, Policy::GleifVlei)?);
    assert!(!refused_somewhere(&freezing, Policy::Standard)?);
    assert!(
        refused_somewhere(&freezing, Policy::GleifVlei)?,
        "gleif_vlei() conversation granted a credential to an applicant whose KEL is frozen"
    );
    Ok(())
}

#[test]
fn grant_accepted_under_a_permissive_stored_profile_closes_with_an_admit() -> TestResult {
    let realm = Realm::new()?;
    let (granted, reference) = realm.referring(Holder::Keyless(VerKeyCode::Ed25519N))?;
    let mut conversation = realm.agreed(&Policy::GleifBasicAllowed.profile(), &granted)?;
    realm.judge_grant(&mut conversation, &granted, &reference)??;
    assert_eq!(conversation.route().route(), "/ipex/grant");

    let admit = framed(
        &Exn::ipex_admit(&realm.holder.aid, DT, "admit", Some(conversation.latest()))?,
        &realm.holder,
        None,
    )?;
    let holder = realm.holder.state.view();
    conversation.ingest_mut(
        &read(&admit)?,
        &IpexEvidence::sender(&holder),
        decision_limits(),
    )?;
    assert!(conversation.is_terminal());
    Ok(())
}

#[test]
fn direct_openers_enforce_the_issuee_policy() -> TestResult {
    let realm = Realm::new()?;
    let schema = SaidPinnedSchema::from_said(realm.schema.clone());
    let issuer = realm.issuer.state.view();
    let (granted, reference) = realm.referring(Holder::Keyless(VerKeyCode::Ed25519N))?;
    let chain = [ChainCredential {
        said: &reference.said,
        evidence: held(&reference, &schema, &issuer),
    }];
    let grant = realm.grant(&granted, None)?;
    for policy in [
        Policy::Standard,
        Policy::GleifVlei,
        Policy::GleifBasicAllowed,
    ] {
        let outcome = IpexConversation::begin_direct(
            &read(&grant)?,
            &realm.holder.aid,
            &Realm::evidence(&issuer, &schema, &chain),
            &policy.profile(),
            decision_limits(),
        );
        assert_eq!(
            refused_as_keyless(&outcome),
            keyless_refusing().contains(&policy),
            "grant {policy:?}: {:?}",
            outcome.as_ref().err()
        );
    }

    let keyless = Holder::Keyless(VerKeyCode::Ed25519N)
        .identifier()?
        .ok_or("keyless identifier")?;
    let offered = realm.credential(Some(&keyless), Disclosure::Expanded, "offered", &[])?;
    let proof = realm.issuer.signer.material(offered.raw.as_bytes())?;
    let offer = framed(
        &Exn::ipex_offer(
            &realm.issuer.aid,
            DT,
            "offer",
            &sad(&offered.raw),
            None,
            JSON,
        )?,
        &realm.issuer,
        Some(&proof),
    )?;
    for policy in [
        Policy::Standard,
        Policy::GleifVlei,
        Policy::GleifBasicAllowed,
    ] {
        let outcome = IpexConversation::begin_direct(
            &read(&offer)?,
            &keyless,
            &Realm::evidence(&issuer, &schema, &[]),
            &policy.profile(),
            decision_limits(),
        );
        assert_eq!(
            refused_as_keyless(&outcome),
            keyless_refusing().contains(&policy),
            "offer {policy:?}: {:?}",
            outcome.as_ref().err()
        );
        assert_eq!(outcome.is_ok(), !keyless_refusing().contains(&policy));
    }
    Ok(())
}

// ── Loop 3: real KELs that abandon rotation ────────────────────────────────

/// A controller whose every event passed the validating fold. `signer` seeds
/// the current key and `heir` the one its next rotation reveals.
struct Kel {
    signer: u8,
    heir: u8,
    aid: Identifier<'static>,
    head: KeriEvent<'static>,
    state: KeyStateSnapshot,
}

fn commitment(heir: &Signer) -> Fallible<Digest<'static>> {
    Ok(Digest::from_matter(Saider::digest(
        DigestCode::Blake3_256,
        heir.key()?.to_qb64().as_bytes(),
    )?))
}

impl Kel {
    fn incept(seed: u8) -> Fallible<Self> {
        let signer = Signer::new(seed);
        let heir = seed.wrapping_add(100);
        let built = InceptionBuilder::new()
            .keys(vec![signer.key()?])
            .threshold(SigningThreshold::Simple(1))
            .next_keys(vec![commitment(&Signer::new(heir))?])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let (head, raw) = read_event(&built)?;
        let inception =
            Signed::from_host_asserted_parts(&head, &raw, vec![signer.sign(&raw)?], vec![]);
        let state = KeyStateSnapshot::from(&KeyState::incept(&inception)?);
        Ok(Self {
            signer: seed,
            heir,
            aid: head.prefix().clone(),
            head,
            state,
        })
    }

    /// Fold one more event signed by `signer` into the accepted state.
    fn accept(&mut self, built: &SerializedEvent, signer: &Signer) -> Fallible<()> {
        let (event, raw) = read_event(built)?;
        let advanced = {
            let mut state = self.state.view();
            state.ingest_mut(&Signed::from_host_asserted_parts(
                &event,
                &raw,
                vec![signer.sign(&raw)?],
                vec![],
            ))?;
            KeyStateSnapshot::from(&state)
        };
        self.state = advanced;
        self.head = event;
        Ok(())
    }

    fn next_sn(&self) -> Fallible<u128> {
        Ok(self.head.sn().value().checked_add(1).ok_or("sn")?)
    }

    /// Anchor `seal` in an interaction and return that interaction.
    fn anchor(&mut self, seal: Seal<'static>) -> Fallible<KeriEvent<'static>> {
        let built = InteractionBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.head.said().clone())
            .sn(self.next_sn()?)
            .anchors(vec![seal])
            .build()?;
        self.accept(&built, &Signer::new(self.signer))?;
        Ok(self.head.clone())
    }

    /// Rotate to the committed key and commit to no further key: the KEL can
    /// never rotate again.
    fn abandon(&mut self) -> Fallible<()> {
        let built = RotationBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.head.said().clone())
            .keys(vec![Signer::new(self.heir).key()?])
            .prior_witnesses(Vec::new())
            .sn(self.next_sn()?)
            .threshold(SigningThreshold::Simple(1))
            .next_keys(Vec::new())
            .next_threshold(SigningThreshold::Simple(0))
            .build()?;
        self.accept(&built, &Signer::new(self.heir))?;
        self.signer = self.heir;
        Ok(())
    }

    /// Incept a delegate of `self` through a real anchoring seal. Returns the
    /// delegate and the delegator's anchoring event.
    fn delegate(&mut self, seed: u8) -> Fallible<(Self, KeriEvent<'static>)> {
        let signer = Signer::new(seed);
        let heir = seed.wrapping_add(100);
        let built = DelegatedInceptionBuilder::new(self.aid.clone())
            .keys(vec![signer.key()?])
            .next_keys(vec![commitment(&Signer::new(heir))?])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let (head, raw) = read_event(&built)?;
        let anchoring = self.anchor(Seal::Event {
            i: Identifier::SelfAddressing(head.said().clone()),
            s: head.sn(),
            d: head.said().clone(),
        })?;
        let state = {
            let delegator = self.state.view();
            let accepted = KeyState::incept_delegated(
                &Signed::from_host_asserted_parts(&head, &raw, vec![signer.sign(&raw)?], vec![]),
                &DelegationEvidence::Anchored(AnchoredDelegation {
                    delegator: &delegator,
                    delegating_event: &anchoring,
                }),
            )?;
            KeyStateSnapshot::from(&accepted)
        };
        let delegate = Self {
            signer: seed,
            heir,
            aid: head.prefix().clone(),
            head,
            state,
        };
        Ok((delegate, anchoring))
    }

    /// [`Self::abandon`] for a delegate: `delegator` anchors the rotation.
    fn abandon_under(&mut self, delegator: &mut Self) -> Fallible<()> {
        let heir = Signer::new(self.heir);
        let built = DelegatedRotationBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(self.head.said().clone())
            .keys(vec![heir.key()?])
            .prior_witnesses(Vec::new())
            .sn(self.next_sn()?)
            .threshold(SigningThreshold::Simple(1))
            .next_keys(Vec::new())
            .next_threshold(SigningThreshold::Simple(0))
            .build()?;
        let (event, raw) = read_event(&built)?;
        let anchoring = delegator.anchor(Seal::Event {
            i: self.aid.clone(),
            s: event.sn(),
            d: event.said().clone(),
        })?;
        let advanced = {
            let above = delegator.state.view();
            let mut state = self.state.view();
            state.ingest_delegated_mut(
                &Signed::from_host_asserted_parts(&event, &raw, vec![heir.sign(&raw)?], vec![]),
                &DelegationEvidence::Anchored(AnchoredDelegation {
                    delegator: &above,
                    delegating_event: &anchoring,
                }),
            )?;
            KeyStateSnapshot::from(&state)
        };
        self.state = advanced;
        self.head = event;
        self.signer = self.heir;
        Ok(())
    }

    /// The link a host verifies from the delegator's state as it stands now.
    fn link(&self, delegator: &Self, anchoring: &KeriEvent<'_>) -> Fallible<VerifiedDelegation> {
        Ok(VerifiedDelegation::from_anchored(
            &self.state.view(),
            &AnchoredDelegation {
                delegator: &delegator.state.view(),
                delegating_event: anchoring,
            },
        )?)
    }

    /// This controller as a credential party under its state as it stands now.
    fn party(&self) -> Party {
        Party {
            signer: Signer::new(self.signer),
            aid: self.aid.clone(),
            state: self.state.clone(),
        }
    }
}

/// A delegator that abandoned rotation after delegating, its delegate, and
/// the link a host verified before the abandonment and the one after it.
struct Abandoned {
    delegator: Party,
    delegate: Party,
    before: VerifiedDelegation,
    after: VerifiedDelegation,
}

fn abandoned(seed: u8) -> Fallible<Abandoned> {
    let mut delegator = Kel::incept(seed)?;
    let (delegate, anchoring) = delegator.delegate(seed.wrapping_add(1))?;
    let before = delegate.link(&delegator, &anchoring)?;
    delegator.abandon()?;
    let after = delegate.link(&delegator, &anchoring)?;
    Ok(Abandoned {
        delegator: delegator.party(),
        delegate: delegate.party(),
        before,
        after,
    })
}

const fn delegated(links: &[VerifiedDelegation], hops: usize) -> Di2iSupport<'_> {
    Di2iSupport::Verified {
        delegations: links,
        max_delegation_depth: hops,
    }
}

/// The policies that run `DI2I` at all: `strict_v1()` leaves it unsupported.
const DELEGATING_POLICIES: [Policy; 4] = [
    Policy::Standard,
    Policy::GleifVlei,
    Policy::StandardTransferableOnly,
    Policy::GleifBasicAllowed,
];

// ── R1: `DI2I` through a delegator that can never rotate ───────────────────

/// The fixture is what it says: one delegation, seen twice. The delegator
/// could rotate when the first link was verified and cannot when the second
/// was, and a KEL that abandons rotation never regains it.
#[test]
fn an_abandoned_delegator_is_recorded_as_frozen_only_after_it_abandons() -> TestResult {
    let lineage = abandoned(0x60)?;
    assert!(!lineage.delegator.state.view().is_transferable());
    assert!(lineage.delegate.state.view().is_transferable());
    for link in [&lineage.before, &lineage.after] {
        assert_eq!(link.delegate(), &lineage.delegate.aid);
        assert_eq!(link.delegator(), &lineage.delegator.aid);
    }
    assert_eq!(
        lineage.before.delegator_transferability(),
        Transferability::Transferable
    );
    assert_eq!(
        lineage.after.delegator_transferability(),
        Transferability::NonTransferable
    );
    Ok(())
}

/// The issuer grants a delegator that then abandons rotation, and the
/// delegate issues from that credential over `DI2I`. The parent's issuee is
/// the delegator, and the one link the host holds says its KEL is frozen.
#[test]
fn a_di2i_edge_to_a_frozen_delegator_is_refused_under_transferable_only() -> TestResult {
    let realm = Realm::new()?;
    let lineage = abandoned(0x60)?;
    let parent = realm.issued(&realm.issuer, &lineage.delegator, &[])?;
    let child = realm.issued(&lineage.delegate, &realm.holder, &[(&parent, Some("DI2I"))])?;
    for policy in DELEGATING_POLICIES {
        let refusing = keyless_refusing().contains(&policy);
        for (links, refused) in [
            (std::slice::from_ref(&lineage.after), refusing),
            (std::slice::from_ref(&lineage.before), false),
        ] {
            let profile = policy.profile().with_di2i(delegated(links, 1));
            let outcome = realm.judge_under(&[&parent, &child], &profile)?;
            assert_eq!(
                keyless_verdict(&outcome),
                Some(!refused),
                "{policy:?} {:?}: {outcome:?}",
                links[0].delegator_transferability()
            );
        }
        let unlinked = policy.profile().with_di2i(delegated(&[], 1));
        assert!(matches!(
            realm.judge_under(&[&parent, &child], &unlinked)?,
            Err(CredentialVerificationError::UnverifiedDelegation)
        ));
    }
    Ok(())
}

/// A KEL that abandons rotation never regains it, so a link that records the
/// delegator as frozen is the later truth about that delegator. A host that
/// keeps every link it ever verified hands over both. The older link must not
/// undo what the newer one proves, in either order.
#[test]
fn a_frozen_delegator_stays_refused_beside_its_older_link() -> TestResult {
    let realm = Realm::new()?;
    let lineage = abandoned(0x60)?;
    let parent = realm.issued(&realm.issuer, &lineage.delegator, &[])?;
    let child = realm.issued(&lineage.delegate, &realm.holder, &[(&parent, Some("DI2I"))])?;
    let mut accepted = Vec::new();
    for (order, links) in [
        (
            "older first",
            [lineage.before.clone(), lineage.after.clone()],
        ),
        (
            "newer first",
            [lineage.after.clone(), lineage.before.clone()],
        ),
    ] {
        let permissive = Policy::Standard.profile().with_di2i(delegated(&links, 1));
        assert!(realm.judge_under(&[&parent, &child], &permissive)?.is_ok());
        let profile = Policy::GleifVlei.profile().with_di2i(delegated(&links, 1));
        let outcome = realm.judge_under(&[&parent, &child], &profile)?;
        match keyless_verdict(&outcome) {
            Some(false) => {}
            Some(true) => accepted.push(order),
            None => return Err(format!("{order}: {outcome:?}").into()),
        }
    }
    assert_eq!(
        accepted,
        Vec::<&str>::new(),
        "gleif_vlei() accepted DI2I to a delegator its own evidence shows frozen"
    );
    Ok(())
}

/// Two hops: the frozen delegator's delegate has a delegate of its own. The
/// policy answers to the far end of the chain, where the issuee sits, and
/// the hop bound still decides whether the chain is walked at all.
#[test]
fn a_frozen_delegator_two_hops_up_is_refused_under_transferable_only() -> TestResult {
    let realm = Realm::new()?;
    let mut top = Kel::incept(0x64)?;
    let (mut middle, top_anchor) = top.delegate(0x65)?;
    let (bottom, middle_anchor) = middle.delegate(0x66)?;
    let near = bottom.link(&middle, &middle_anchor)?;
    let far_before = middle.link(&top, &top_anchor)?;
    top.abandon()?;
    let far_after = middle.link(&top, &top_anchor)?;
    let (issuee, onward) = (top.party(), bottom.party());

    let parent = realm.issued(&realm.issuer, &issuee, &[])?;
    let child = realm.issued(&onward, &realm.holder, &[(&parent, Some("DI2I"))])?;
    for policy in DELEGATING_POLICIES {
        let refusing = keyless_refusing().contains(&policy);
        for (far, refused) in [(&far_after, refusing), (&far_before, false)] {
            for links in [[near.clone(), far.clone()], [far.clone(), near.clone()]] {
                let profile = policy.profile().with_di2i(delegated(&links, 2));
                let outcome = realm.judge_under(&[&parent, &child], &profile)?;
                assert_eq!(
                    keyless_verdict(&outcome),
                    Some(!refused),
                    "{policy:?}: {outcome:?}"
                );
                let short = policy.profile().with_di2i(delegated(&links, 1));
                assert!(matches!(
                    realm.judge_under(&[&parent, &child], &short)?,
                    Err(CredentialVerificationError::UnverifiedDelegation)
                ));
            }
        }
    }
    Ok(())
}

/// Loop-4 `W1`: the policy answers for the parent's issuee and nobody else.
/// A middle delegator that froze is not that issuee, so neither its frozen
/// link nor its stale one changes the verdict. A frozen link of the issuee
/// does, even when it hangs off a delegate the child's chain never visits,
/// and in every order. Such a link proves the state of the issuee, never a
/// path to it.
#[test]
fn only_the_issuees_own_links_decide_whether_it_is_frozen() -> TestResult {
    let realm = Realm::new()?;
    let mut top = Kel::incept(0x70)?;
    let (mut middle, top_anchor) = top.delegate(0x71)?;
    let (aside, aside_anchor) = top.delegate(0x72)?;
    let (bottom, middle_anchor) = middle.delegate(0x73)?;
    let far = middle.link(&top, &top_anchor)?;
    let near_stale = bottom.link(&middle, &middle_anchor)?;
    middle.abandon_under(&mut top)?;
    let near_frozen = bottom.link(&middle, &middle_anchor)?;
    let aside_stale = aside.link(&top, &aside_anchor)?;
    top.abandon()?;
    let aside_frozen = aside.link(&top, &aside_anchor)?;

    assert_eq!(
        [&far, &near_stale, &near_frozen, &aside_stale, &aside_frozen]
            .map(VerifiedDelegation::delegator_transferability),
        [
            Transferability::Transferable,
            Transferability::Transferable,
            Transferability::NonTransferable,
            Transferability::Transferable,
            Transferability::NonTransferable,
        ]
    );

    let (issuee, onward) = (top.party(), bottom.party());
    let parent = realm.issued(&realm.issuer, &issuee, &[])?;
    let child = realm.issued(&onward, &realm.holder, &[(&parent, Some("DI2I"))])?;
    for policy in DELEGATING_POLICIES {
        let refusing = keyless_refusing().contains(&policy);
        for (links, frozen) in [
            (vec![&near_frozen, &far], false),
            (vec![&near_stale, &near_frozen, &far], false),
            (vec![&near_stale, &near_frozen, &far, &aside_stale], false),
            (vec![&near_stale, &far, &aside_frozen], true),
            (vec![&near_frozen, &far, &aside_stale, &aside_frozen], true),
        ] {
            let forward: Vec<VerifiedDelegation> = links.into_iter().cloned().collect();
            let backward: Vec<VerifiedDelegation> = forward.iter().rev().cloned().collect();
            for ordered in [forward, backward] {
                let profile = policy.profile().with_di2i(delegated(&ordered, 2));
                let outcome = realm.judge_under(&[&parent, &child], &profile)?;
                assert_eq!(
                    keyless_verdict(&outcome),
                    Some(!(frozen && refusing)),
                    "{policy:?} {ordered:?}: {outcome:?}"
                );
            }
        }
        for unreached in [
            vec![aside_frozen.clone(), aside_stale.clone()],
            vec![near_stale.clone(), aside_stale.clone()],
            vec![far.clone(), aside_frozen.clone()],
        ] {
            let profile = policy.profile().with_di2i(delegated(&unreached, 2));
            assert!(matches!(
                realm.judge_under(&[&parent, &child], &profile)?,
                Err(CredentialVerificationError::UnverifiedDelegation)
            ));
        }
    }
    Ok(())
}

/// The frozen party is the parent's issuee and issues the child itself, as
/// in Loop-2 `R1`, but froze by rotation and not at inception. Every way of
/// writing a delegating edge answers to the policy: no operator, `I2I`,
/// `DI2I`, and `DI2I` with a delegation link the edge does not need.
#[test]
fn an_issuee_that_abandoned_rotation_cannot_issue_onward_under_any_operator() -> TestResult {
    let realm = Realm::new()?;
    let lineage = abandoned(0x60)?;
    let links = [lineage.before, lineage.after];
    let mut walker = Kel::incept(0x68)?;
    let rotating = walker.party();
    walker.abandon()?;
    let frozen = walker.party();
    assert_eq!(rotating.aid, frozen.aid);

    let parent = realm.issued(&realm.issuer, &frozen, &[])?;
    for operator in [None, Some("I2I"), Some("DI2I")] {
        for (middle, rotates) in [(&frozen, false), (&rotating, true)] {
            let child = realm.issued(middle, &realm.holder, &[(&parent, operator)])?;
            for policy in DELEGATING_POLICIES {
                let profile = policy.profile().with_di2i(delegated(&links, 2));
                let outcome = realm.judge_under(&[&parent, &child], &profile)?;
                assert_eq!(
                    keyless_verdict(&outcome),
                    Some(rotates || !keyless_refusing().contains(&policy)),
                    "{operator:?} {policy:?} rotates={rotates}: {outcome:?}"
                );
            }
        }
    }
    let evidence_only = realm.issued(&frozen, &realm.holder, &[(&parent, Some("NI2I"))])?;
    assert!(
        realm
            .judge(&[&parent, &evidence_only], Policy::GleifVlei)?
            .is_ok()
    );
    Ok(())
}

// ── R2: direct openers given the recipient's key state ─────────────────────

/// How the host hands the opener what it knows of the recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handed {
    /// `IpexEvidence::with_recipient_state`.
    Paired,
    /// `IpexRecipientEvidence` built by hand around the same state.
    ByHand,
}

impl Realm {
    /// The credential the realm issuer grants or offers the realm holder.
    fn for_holder(&self, tag: &str) -> Fallible<Body> {
        self.credential(Some(&self.holder.aid), Disclosure::Expanded, tag, &[])
    }

    /// The realm issuer's direct offer of `offered`.
    fn offer(&self, offered: &Body) -> Fallible<Vec<u8>> {
        let proof = self.issuer.signer.material(offered.raw.as_bytes())?;
        framed(
            &Exn::ipex_offer(
                &self.issuer.aid,
                DT,
                "offer",
                &sad(&offered.raw),
                None,
                JSON,
            )?,
            &self.issuer,
            Some(&proof),
        )
    }

    /// Open a conversation to the realm holder from the issuer's direct
    /// `wire`, handing the opener `recipient` as the holder's key state.
    fn opened_to(
        &self,
        wire: &[u8],
        recipient: &KeyStateSnapshot,
        handed: Handed,
        policy: Policy,
    ) -> Fallible<Result<IpexConversation, IpexDecisionError>> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let (issuer, known) = (self.issuer.state.view(), recipient.view());
        let evidence = match handed {
            Handed::Paired => Self::evidence(&issuer, &schema, &[]).with_recipient_state(&known),
            Handed::ByHand => IpexRecipientEvidence {
                evidence: Self::evidence(&issuer, &schema, &[]),
                recipient_state: Some(&known),
            },
        };
        assert_eq!(
            evidence.recipient_state().map(KeyState::prefix),
            Some(known.prefix())
        );
        Ok(IpexConversation::begin_direct_to_recipient(
            &read(wire)?,
            &self.holder.aid,
            &evidence,
            None,
            &policy.profile(),
            decision_limits(),
        ))
    }

    /// Open a conversation the way a host with no recipient state does.
    fn opened(
        &self,
        wire: &[u8],
        policy: Policy,
    ) -> Fallible<Result<IpexConversation, IpexDecisionError>> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let issuer = self.issuer.state.view();
        Ok(IpexConversation::begin_direct(
            &read(wire)?,
            &self.holder.aid,
            &Self::evidence(&issuer, &schema, &[]),
            &policy.profile(),
            decision_limits(),
        ))
    }

    /// Hand `conversation` the holder's `agree` or `admit`, signed by `sender`
    /// and authenticated against that sender's key state.
    fn answered(
        conversation: &mut IpexConversation,
        sender: &Party,
        admit: bool,
    ) -> Fallible<Result<(), IpexDecisionError>> {
        let prior = Some(conversation.latest());
        let exn = if admit {
            Exn::ipex_admit(&sender.aid, DT, "admit", prior)?
        } else {
            Exn::ipex_agree(&sender.aid, DT, "agree", prior)?
        };
        let wire = framed(&exn, sender, None)?;
        let state = sender.state.view();
        Ok(conversation.ingest_mut(
            &read(&wire)?,
            &IpexEvidence::sender(&state),
            decision_limits(),
        ))
    }

    /// Hand `conversation` the issuer's grant of `granted`.
    fn granted_into(
        &self,
        conversation: &mut IpexConversation,
        granted: &Body,
    ) -> Fallible<Result<(), IpexDecisionError>> {
        let schema = SaidPinnedSchema::from_said(self.schema.clone());
        let issuer = self.issuer.state.view();
        let wire = self.grant(granted, Some(conversation.latest()))?;
        Ok(conversation.ingest_mut(
            &read(&wire)?,
            &Self::evidence(&issuer, &schema, &[]),
            decision_limits(),
        ))
    }
}

/// A realm whose holder is `holder`.
fn realm_of(holder: Party) -> Fallible<Realm> {
    let mut realm = Realm::new()?;
    realm.holder = holder;
    Ok(realm)
}

/// A holder whose KEL rotated once and committed to no further key.
fn abandoned_holder(seed: u8) -> Fallible<Party> {
    let mut kel = Kel::incept(seed)?;
    kel.abandon()?;
    Ok(kel.party())
}

const fn refused_as_mismatched<T>(outcome: &Result<T, IpexDecisionError>) -> bool {
    matches!(
        outcome,
        Err(IpexDecisionError::Credential(
            CredentialVerificationError::IssueeStateMismatch
        ))
    )
}

/// Loop-2 `R2`: an issuer-opened conversation has never heard from the
/// recipient, so the host hands the opener the recipient's key state. A
/// direct grant or offer to a recipient whose KEL can never rotate, by birth
/// or by abandonment, is refused exactly under the transferable-only rule.
#[test]
fn a_direct_opener_holds_the_recipient_state_it_is_given_to_the_policy() -> TestResult {
    let realms = [
        (realm_of(Party::incept(2, true)?)?, true),
        (realm_of(Party::incept(9, false)?)?, false),
        (realm_of(abandoned_holder(0x70)?)?, false),
    ];
    for (realm, rotates) in &realms {
        assert_eq!(realm.holder.state.view().is_transferable(), *rotates);
        assert!(realm.holder.aid.is_transferable());
        let body = realm.for_holder("direct")?;
        for (route, wire) in [
            ("/ipex/grant", realm.grant(&body, None)?),
            ("/ipex/offer", realm.offer(&body)?),
        ] {
            for policy in DELEGATING_POLICIES {
                let refused = !rotates && keyless_refusing().contains(&policy);
                for handed in [Handed::Paired, Handed::ByHand] {
                    let outcome = realm.opened_to(&wire, &realm.holder.state, handed, policy)?;
                    assert_eq!(
                        refused_as_keyless(&outcome),
                        refused,
                        "{route} {policy:?} {handed:?} rotates={rotates}: {:?}",
                        outcome.as_ref().err()
                    );
                    assert_eq!(outcome.is_ok(), !refused, "{route} {policy:?} {handed:?}");
                    if let Ok(conversation) = outcome {
                        assert_eq!(conversation.route().route(), route);
                        assert_eq!(conversation.applicant(), &realm.holder.aid);
                        assert_eq!(conversation.issuer(), &realm.issuer.aid);
                        assert_eq!(conversation.last_sender(), &realm.issuer.aid);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Recipient state is evidence about the intended holder and nobody else.
/// Key state for the issuer, or for any third party, is contradictory
/// evidence under every policy, whether or not that party could rotate.
#[test]
fn recipient_state_for_anyone_but_the_intended_holder_is_refused() -> TestResult {
    let realm = Realm::new()?;
    let strangers = [
        Party::incept(1, true)?,
        Party::incept(7, true)?,
        Party::incept(9, false)?,
        abandoned_holder(0x70)?,
    ];
    assert_eq!(strangers[0].aid, realm.issuer.aid);
    let body = realm.for_holder("direct")?;
    for wire in [realm.grant(&body, None)?, realm.offer(&body)?] {
        for policy in DELEGATING_POLICIES {
            for stranger in &strangers {
                for handed in [Handed::Paired, Handed::ByHand] {
                    let outcome = realm.opened_to(&wire, &stranger.state, handed, policy)?;
                    assert!(
                        refused_as_mismatched(&outcome),
                        "{policy:?} {handed:?}: {:?}",
                        outcome.as_ref().err()
                    );
                }
            }
        }
    }
    Ok(())
}

/// With no recipient state the opener cannot see a frozen KEL. Whatever it
/// decides then, the frozen recipient's own `admit` is authenticated against
/// its frozen state, so under the transferable-only rule the conversation
/// never closes with that recipient holding the grant.
#[test]
fn a_frozen_recipient_never_closes_a_direct_grant_with_an_admit() -> TestResult {
    for holder in [Party::incept(9, false)?, abandoned_holder(0x70)?] {
        let realm = realm_of(holder)?;
        let body = realm.for_holder("direct")?;
        let wire = realm.grant(&body, None)?;
        for policy in DELEGATING_POLICIES {
            let refusing = keyless_refusing().contains(&policy);
            let mut conversation = match realm.opened(&wire, policy)? {
                Ok(conversation) => conversation,
                Err(refusal) => {
                    assert!(refusing, "{policy:?}: {refusal:?}");
                    assert!(refused_as_keyless::<()>(&Err(refusal)), "{policy:?}");
                    continue;
                }
            };
            let admitted = Realm::answered(&mut conversation, &realm.holder, true)?;
            assert_eq!(refused_as_keyless(&admitted), refusing, "{policy:?}");
            assert_eq!(admitted.is_ok(), !refusing, "{policy:?}: {admitted:?}");
            assert_eq!(conversation.is_terminal(), !refusing, "{policy:?}");
            let route = if refusing {
                "/ipex/grant"
            } else {
                "/ipex/admit"
            };
            assert_eq!(conversation.route().route(), route, "{policy:?}");
        }
    }
    Ok(())
}

/// A recipient that could rotate when the offer was opened and abandons
/// rotation before it answers. Its `agree` is signed by the key its last
/// rotation revealed and authenticated against the frozen state, so the
/// conversation stops at the offer. The issuer spoke last, so a grant now is
/// the issuer speaking twice.
#[test]
fn a_recipient_that_abandons_rotation_after_the_offer_cannot_agree() -> TestResult {
    for policy in DELEGATING_POLICIES {
        let refusing = keyless_refusing().contains(&policy);
        let mut kel = Kel::incept(0x72)?;
        let realm = realm_of(kel.party())?;
        let body = realm.for_holder("direct")?;
        let mut conversation = realm.opened_to(
            &realm.offer(&body)?,
            &realm.holder.state,
            Handed::Paired,
            policy,
        )??;
        kel.abandon()?;
        let frozen = kel.party();
        assert_eq!(frozen.aid, realm.holder.aid);

        let agreed = Realm::answered(&mut conversation, &frozen, false)?;
        assert_eq!(refused_as_keyless(&agreed), refusing, "{policy:?}");
        assert_eq!(agreed.is_ok(), !refusing, "{policy:?}: {agreed:?}");
        let granted = realm.granted_into(&mut conversation, &body)?;
        if refusing {
            assert_eq!(conversation.route().route(), "/ipex/offer");
            assert!(
                matches!(granted, Err(IpexDecisionError::WrongParticipant)),
                "{policy:?}: {granted:?}"
            );
            assert_eq!(conversation.route().route(), "/ipex/offer");
            assert!(!conversation.is_terminal());
        } else {
            granted?;
            Realm::answered(&mut conversation, &frozen, true)??;
            assert!(conversation.is_terminal());
        }
    }
    Ok(())
}

/// The honest run of the same route: a recipient that can rotate, known to
/// the opener, agrees, is granted, and admits under every policy.
#[test]
fn a_direct_offer_to_a_rotating_recipient_runs_to_its_admit() -> TestResult {
    let realm = Realm::new()?;
    let body = realm.for_holder("direct")?;
    for policy in DELEGATING_POLICIES {
        for handed in [Handed::Paired, Handed::ByHand] {
            let mut conversation =
                realm.opened_to(&realm.offer(&body)?, &realm.holder.state, handed, policy)??;
            Realm::answered(&mut conversation, &realm.holder, false)??;
            assert_eq!(conversation.route().route(), "/ipex/agree");
            realm.granted_into(&mut conversation, &body)??;
            assert_eq!(conversation.route().route(), "/ipex/grant");
            Realm::answered(&mut conversation, &realm.holder, true)??;
            assert!(conversation.is_terminal());

            let again = Realm::answered(&mut conversation, &realm.holder, true)?;
            assert!(matches!(again, Err(IpexDecisionError::Closed)), "{again:?}");
        }
    }
    Ok(())
}

/// `IpexEvidence::with_recipient_state` documents the recipient as the
/// credential's `a.i`, and issuee key state "is evidence about `a.i` and
/// nothing else". A credential that names no issuee has nobody for that state
/// to speak of, so the opener refuses it as contradictory under every policy,
/// while the same grant opens when no recipient state is handed over.
#[test]
fn recipient_state_contradicts_a_direct_grant_that_names_no_issuee() -> TestResult {
    let realm = Realm::new()?;
    let bearer = realm.credential(None, Disclosure::Expanded, "bearer", &[])?;
    let wire = realm.grant(&bearer, None)?;
    for policy in DELEGATING_POLICIES {
        let unaided = realm.opened(&wire, policy)??;
        assert_eq!(unaided.route().route(), "/ipex/grant", "{policy:?}");
        for handed in [Handed::Paired, Handed::ByHand] {
            let outcome = realm.opened_to(&wire, &realm.holder.state, handed, policy)?;
            assert!(
                refused_as_mismatched(&outcome),
                "{policy:?} {handed:?}: {:?}",
                outcome.as_ref().err()
            );
        }
    }
    Ok(())
}
