//! U2b authority contract: partial signature verdicts, three-way issuee
//! presence, the profiled credential verifier, direct IPEX openers, and
//! blindable-registry grants.
//!
//! Every party runs a real KEL: each event is signed with Ed25519 and passes
//! the validating fold before its state is used as evidence. Credential
//! bodies are rendered here by hand and sealed with [`SadCodes`], so a fault
//! in the ACDC builder cannot hide a fault in the verifier.
#![cfg(feature = "credential-verification")]

use std::borrow::Cow;
use std::error::Error;

use cesr::Pather;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode, VerKeyCode};
use cesr::core::primitives::{Noncer, Number, Saider, Siger};
use cesr::core::version::CesrVersion;
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::FrameLimits;
use cesr_stream::group::ControllerIdxSigs;
use cesr_stream::scanner::FrameWorkLimits;
use keri::credential_wire::IssueePresence;
use keri::{
    AnchoredDelegation, Authority, BlindableGrantEvidence, BlindableRegistryState, ChainCredential,
    CredentialError, CredentialEvidence, CredentialProfile, CredentialState,
    CredentialVerificationError, CredentialVerificationLimits, CredentialVerifier, DelegationError,
    DelegationEvidence, Di2iSupport, Disposition, EdgeAuthority, EdgePolicy, EvidenceKind,
    IpexConversation, IpexDecisionError, IpexEvidence, IpexLimits, KeyState, KeyStateSnapshot,
    OperatorSource, PartialVerification, RegistryRequirement, RegistryState, ResolvedEdgeOperator,
    RulePolicy, Signed, SignedTel, TelAnchorCoordinate, TelEvidence, VerifiedCredentialGraph,
    VerifiedDelegation, VerifiedGraphEdge, VerifiedGraphNode,
};
use keri_codec::{
    BlidCommitment, BlindableRegistryInceptionBuilder, BlindedStateUpdateBuilder,
    BoundStateUpdateBuilder, CesrFrameLimits, CredentialSchema, DelegatedInceptionBuilder,
    Deserialize, Exn, ExnDraft, ExnMessage, ExnRevision, InceptionBuilder, InteractionBuilder,
    IssueBuilder, JsonLimits, MessageLimits, RegistryInceptionBuilder, SadCodes, SaidPinnedSchema,
    SchemaDisclosure, SchemaError, Serialize, SerializedEvent, VerifiedSchema,
};
use keri_events::acdc::{Acdc, SadBlock};
use keri_events::threshold::{Weight, WeightedThreshold};
use keri_events::{
    BlidAttributeBlock, BlindableTelEvent, ConfigTrait, Digest, Identifier, KeriEvent,
    ProtocolGenusVersion, Said, Seal, SigningThreshold, TelEvent, ThresholdVerdict,
    TransactionDisclosure, TransactionState, VerifyingKey,
};

type Fallible<T> = Result<T, Box<dyn Error>>;
type Verdict = Result<Acdc<'static>, CredentialVerificationError>;

const JSON: JsonLimits = JsonLimits::new(4096, 64);
const DT: &str = "2026-10-01T00:00:00.000000+00:00";
/// Same-width stand-in for a 44-character Blake3-256 SAID.
const PLACEHOLDER: &str = "############################################";

// ── Fixture world ──────────────────────────────────────────────────────────

/// Seal `template`, whose own `label` slot holds [`PLACEHOLDER`].
fn sealed(label: &'static str, template: &str) -> Fallible<String> {
    let mut raw = template.as_bytes().to_vec();
    SadCodes::from_pairs(&[(label, DigestCode::Blake3_256)])?.saidify(&mut raw)?;
    Ok(String::from_utf8(raw)?)
}

/// The value a sealed document carries under `label`.
fn slot(document: &str, label: &str) -> Fallible<String> {
    let value: serde_json::Value = serde_json::from_str(document)?;
    Ok(value[label].as_str().ok_or("missing SAID slot")?.to_owned())
}

fn said_of(qb64: &str) -> Fallible<Said<'static>> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())?
        .narrow::<DigestCode>()?
        .into_static();
    Ok(Said::from_matter(matter))
}

fn digest_said(byte: u8) -> Fallible<Said<'static>> {
    let matter = MatterBuilder::new()
        .with_code(DigestCode::Blake3_256)
        .with_raw(vec![byte; 32])?
        .build()?
        .into_static();
    Ok(Said::from_matter(matter))
}

/// A deterministic 128-bit salty blinder, distinct for each `seed`.
fn salty_blinder(seed: u8) -> Fallible<Noncer<'static>> {
    let derived = Saider::digest(DigestCode::Blake3_256, &[seed])?;
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt_128)
        .with_raw(derived.raw()[..16].to_vec())?
        .build()?
        .into_static())
}

fn qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

/// The event seal `{i: target, s: sn, d: said}`.
fn event_seal(target: &Said<'_>, sn: Number, said: &Said<'_>) -> Seal<'static> {
    Seal::Event {
        i: Identifier::SelfAddressing(target.clone().into_static()),
        s: sn,
        d: said.clone().into_static(),
    }
}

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

    fn sign(&self, bytes: &[u8], index: u32) -> Fallible<Siger<'static>> {
        let signature = self.0.sign(bytes)?;
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)?
            .with_raw(signature.raw().to_vec())?;
        Ok(Siger::new(indexer))
    }

    /// The V1 `-A` group text over `bytes`, as pathed attachment material.
    fn material(&self, bytes: &[u8]) -> Fallible<String> {
        Ok(format!("-AAB{}", self.sign(bytes, 0)?.to_qb64()))
    }

    /// The genus 2.00 `-K` group text, which counts 22 quadlets (`W`).
    fn material_v2(&self, bytes: &[u8]) -> Fallible<String> {
        Ok(format!("-KAW{}", self.sign(bytes, 0)?.to_qb64()))
    }
}

/// One accepted KEL event and the exact bytes its signatures cover.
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
            vec![signer.sign(&self.raw, 0)?],
            vec![],
        ))
    }
}

/// A single-key identifier with its accepted KEL head and one registry.
struct Party {
    signer: Signer,
    aid: Identifier<'static>,
    state: KeyStateSnapshot,
    kel: Vec<Event>,
    registry: Option<RegistryState>,
}

impl Party {
    fn next_commitment(seed: u8) -> Fallible<Digest<'static>> {
        let next = Signer::new(seed.wrapping_add(100)).key()?;
        Ok(Digest::from_matter(digest(
            DigestCode::Blake3_256,
            &next.to_qb64b(),
        )?))
    }

    fn incept(seed: u8) -> Fallible<Self> {
        Self::incept_with(seed, vec![])
    }

    fn incept_with(seed: u8, config: Vec<ConfigTrait>) -> Fallible<Self> {
        let signer = Signer::new(seed);
        let built = InceptionBuilder::new()
            .keys(vec![signer.key()?])
            .config(config)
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
            kel: vec![icp],
            registry: None,
        })
    }

    /// Anchor `target`'s event `(sn, said)` in a new, validated interaction.
    fn anchor(&mut self, target: &Said<'_>, sn: Number, said: &Said<'_>) -> Fallible<()> {
        self.anchor_all(vec![event_seal(target, sn, said)])
    }

    /// Anchor `seals` together in one new, validated interaction.
    fn anchor_all(&mut self, seals: Vec<Seal<'static>>) -> Fallible<()> {
        let head = self.kel.last().ok_or("empty KEL")?;
        let next = head.parsed.sn().value().checked_add(1).ok_or("sn")?;
        let built = InteractionBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(head.parsed.said().clone())
            .sn(next)
            .anchors(seals)
            .build()?;
        let ixn = Event::read(&built)?;
        let advanced = {
            let mut state = self.state.view();
            state.ingest_mut(&ixn.signed(&self.signer)?)?;
            KeyStateSnapshot::from(&state)
        };
        self.state = advanced;
        self.kel.push(ixn);
        Ok(())
    }

    /// Swap the KEL head for a rival the accepted state never saw.
    ///
    /// Only the prior-event SAID, and so the rival's own SAID, differs. A V1
    /// grant anchor must hold exactly one seal, so a rival with an extra seal
    /// would be refused for its shape instead of its SAID.
    fn fork_head(&mut self) -> Fallible<()> {
        let accepted = self.kel.pop().ok_or("empty KEL")?.parsed;
        let built = InteractionBuilder::new()
            .prefix(self.aid.clone())
            .prior_event_said(digest_said(0x7d)?)
            .sn(accepted.sn().value())
            .anchors(accepted.anchors().to_vec())
            .build()?;
        let rival = Event::read(&built)?;
        let state = self.state.view();
        assert_eq!(rival.parsed.prefix(), state.prefix());
        assert_eq!(rival.parsed.sn(), state.sn());
        assert_eq!(rival.parsed.anchors(), accepted.anchors());
        assert_eq!(accepted.said(), state.latest_said());
        assert_ne!(rival.parsed.said(), state.latest_said());
        self.kel.push(rival);
        Ok(())
    }

    fn head(&self) -> Fallible<&Event> {
        self.kel.last().ok_or_else(|| "empty KEL".into())
    }

    /// The accepted TEL input sealed by the current KEL head.
    fn tel_input<'a>(&'a self, event: &'a TelEvent<'a>, raw: &'a [u8]) -> Fallible<SignedTel<'a>> {
        let anchor = &self.head()?.parsed;
        Ok(SignedTel::from_host_asserted_parts(event, raw, vec![])
            .with_source(TelAnchorCoordinate::new(anchor.sn(), anchor.said().clone()))
            .with_host_accepted_anchor(anchor))
    }

    fn open_registry(&mut self) -> Fallible<()> {
        let built = RegistryInceptionBuilder::new(self.aid.clone(), salty_blinder(0x05)?)
            .config(vec![ConfigTrait::NoBackers])
            .build()?;
        let vcp = TelEvent::deserialize(built.as_bytes(), JSON)?.into_static();
        self.anchor(vcp.said(), vcp.sn(), vcp.said())?;
        let registry =
            RegistryState::incept(&self.tel_input(&vcp, built.as_bytes())?, &self.state.view())?;
        self.registry = Some(registry);
        Ok(())
    }

    fn registry(&self) -> Fallible<&RegistryState> {
        self.registry.as_ref().ok_or_else(|| "no registry".into())
    }

    /// Issue `credential`, returning its accepted status and exact `iss` bytes.
    fn issue(&mut self, credential: &Said<'static>) -> Fallible<(CredentialState, Vec<u8>)> {
        let registry = self.registry()?.id().clone();
        let built = IssueBuilder::new(credential.clone(), registry, DT).build()?;
        let iss = TelEvent::deserialize(built.as_bytes(), JSON)?.into_static();
        self.anchor(credential, iss.sn(), iss.said())?;
        let status = CredentialState::incept(
            self.registry()?,
            &self.tel_input(&iss, built.as_bytes())?,
            &TelEvidence::Issuer {
                state: &self.state.view(),
                anchor: None,
            },
        )?;
        Ok((status, built.as_bytes().to_vec()))
    }
}

/// One credential body with the accepted evidence held for it.
struct Node {
    raw: String,
    said: String,
    issuer: usize,
    schema: usize,
    status: Option<CredentialState>,
    iss: Vec<u8>,
    blindable: Option<(BlindableRegistryState, Option<BlidAttributeBlock<'static>>)>,
}

/// Two schemas that differ only by title, so only their SAIDs tell them apart.
struct Graph {
    schemas: [(VerifiedSchema, String); 2],
    parties: Vec<Party>,
    nodes: Vec<Node>,
}

fn open_schema(title: &str) -> Fallible<(VerifiedSchema, String)> {
    let raw = sealed(
        "$id",
        &format!(
            r#"{{"$id":"{PLACEHOLDER}","$schema":"http://json-schema.org/draft-07/schema#","title":"{title}","type":"object","required":["v","d","i","s"],"properties":{{"a":{{"oneOf":[{{"type":"string"}},{{"type":"object"}}]}}}}}}"#
        ),
    )?;
    Ok((
        VerifiedSchema::from_bytes(raw.as_bytes(), JSON)?,
        slot(&raw, "$id")?,
    ))
}

impl Graph {
    fn new(parties: u8) -> Fallible<Self> {
        let mut graph = Self {
            schemas: [open_schema("first")?, open_schema("second")?],
            parties: Vec::new(),
            nodes: Vec::new(),
        };
        for seed in 1..=parties {
            let mut party = Party::incept(seed)?;
            party.open_registry()?;
            graph.parties.push(party);
        }
        Ok(graph)
    }

    fn aid(&self, party: usize) -> &Identifier<'static> {
        &self.parties[party].aid
    }

    fn body(
        &self,
        issuer: usize,
        schema: usize,
        registry: Option<&Said<'_>>,
        sections: &str,
    ) -> Fallible<String> {
        let governed =
            registry.map_or_else(String::new, |said| format!(r#","ri":"{}""#, said.to_qb64()));
        sealed(
            "d",
            &format!(
                r#"{{"v":"ACDC10JSON000000_","d":"{PLACEHOLDER}","i":"{}"{governed},"s":"{}"{sections}}}"#,
                qb64(self.aid(issuer)),
                self.schemas[schema].1,
            ),
        )
    }

    /// Issue a registry-backed credential and return its node index.
    fn issue(&mut self, issuer: usize, schema: usize, sections: &str) -> Fallible<usize> {
        let registry = self.parties[issuer].registry()?.id().clone();
        let raw = self.body(issuer, schema, Some(&registry), sections)?;
        self.issue_body(issuer, schema, raw)
    }

    /// Issue the finished body `raw` in the registry of `issuer`.
    fn issue_body(&mut self, issuer: usize, schema: usize, raw: String) -> Fallible<usize> {
        let said = slot(&raw, "d")?;
        let (status, iss) = self.parties[issuer].issue(&said_of(&said)?)?;
        self.nodes.push(Node {
            raw,
            said,
            issuer,
            schema,
            status: Some(status),
            iss,
            blindable: None,
        });
        Ok(self.nodes.len() - 1)
    }

    /// Add a credential that names no registry at all.
    fn unregistered(&mut self, issuer: usize, sections: &str) -> Fallible<usize> {
        let raw = self.body(issuer, 0, None, sections)?;
        self.nodes.push(Node {
            said: slot(&raw, "d")?,
            raw,
            issuer,
            schema: 0,
            status: None,
            iss: Vec::new(),
            blindable: None,
        });
        Ok(self.nodes.len() - 1)
    }

    /// Incept a party delegated by `delegator` through a real anchoring seal.
    fn delegate(&mut self, delegator: usize, seed: u8) -> Fallible<(usize, VerifiedDelegation)> {
        let signer = Signer::new(seed);
        let built = DelegatedInceptionBuilder::new(self.aid(delegator).clone())
            .keys(vec![signer.key()?])
            .next_keys(vec![Party::next_commitment(seed)?])
            .next_threshold(SigningThreshold::Simple(1))
            .build()?;
        let dip = Event::read(&built)?;
        let dip_said = dip.parsed.said().clone();
        self.parties[delegator].anchor(&dip_said, dip.parsed.sn(), &dip_said)?;
        let parent = &self.parties[delegator];
        let parent_state = parent.state.view();
        let ixn = &parent.head()?.parsed;
        let (state, link) = {
            let accepted = KeyState::incept_delegated(
                &dip.signed(&signer)?,
                &DelegationEvidence::Anchored(AnchoredDelegation {
                    delegator: &parent_state,
                    delegating_event: ixn,
                }),
            )?;
            let link = VerifiedDelegation::from_anchored(
                &accepted,
                &AnchoredDelegation {
                    delegator: &parent_state,
                    delegating_event: ixn,
                },
            )?;
            (KeyStateSnapshot::from(&accepted), link)
        };
        let mut party = Party {
            aid: dip.parsed.prefix().clone(),
            signer,
            state,
            kel: vec![dip],
            registry: None,
        };
        party.open_registry()?;
        self.parties.push(party);
        Ok((self.parties.len() - 1, link))
    }

    fn evidence<'a, 'k>(
        &'a self,
        node: &'a Node,
        states: &'a [KeyState<'k>],
    ) -> CredentialEvidence<'a, 'k> {
        let evidence = CredentialEvidence::from_host_accepted(
            node.raw.as_bytes(),
            Some(&self.schemas[node.schema].0),
            node.status
                .as_ref()
                .and(self.parties[node.issuer].registry.as_ref()),
            node.status.as_ref(),
            Some(&states[node.issuer]),
        );
        match &node.blindable {
            Some((registry, block)) => evidence.with_blindable_registry(registry, block.as_ref()),
            None => evidence,
        }
    }

    /// Verify `root` against every other node as its supplied chain.
    fn verify(
        &self,
        root: usize,
        profile: &CredentialProfile<'_>,
        limits: CredentialVerificationLimits,
    ) -> Verdict {
        let states: Vec<_> = self
            .parties
            .iter()
            .map(|party| party.state.view())
            .collect();
        let chain: Vec<_> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != root)
            .map(|(_, node)| ChainCredential {
                said: &node.said,
                evidence: self.evidence(node, &states),
            })
            .collect();
        let evidence = self.evidence(&self.nodes[root], &states);
        CredentialVerifier::verify_with_profile(&evidence, &chain, profile, limits)
    }

    fn standard(&self, root: usize) -> Verdict {
        self.verify(root, &CredentialProfile::standard(), limits(8, 6))
    }
}

const fn limits(max_nodes: usize, max_chain_depth: usize) -> CredentialVerificationLimits {
    CredentialVerificationLimits {
        json: JSON,
        max_document_bytes: 4096,
        max_nodes,
        max_chain_depth,
    }
}

const fn registry_optional() -> CredentialProfile<'static> {
    CredentialProfile::standard().with_registry_requirement(RegistryRequirement::Optional)
}

const fn delegated(
    delegations: &[VerifiedDelegation],
    max_delegation_depth: usize,
) -> CredentialProfile<'_> {
    CredentialProfile::standard().with_di2i(Di2iSupport::Verified {
        delegations,
        max_delegation_depth,
    })
}

/// An inline, saidified `a` block issued to `issuee`.
fn targeted(issuee: &Identifier<'_>) -> Fallible<String> {
    let block = sealed(
        "d",
        &format!(
            r#"{{"d":"{PLACEHOLDER}","i":"{}","LEI":"5493001KJTIIGC8Y1R12"}}"#,
            qb64(issuee)
        ),
    )?;
    Ok(format!(r#","a":{block}"#))
}

/// The same block as [`targeted`], disclosed only by its SAID.
fn compacted(issuee: &Identifier<'_>) -> Fallible<String> {
    let section = targeted(issuee)?;
    let block = section.strip_prefix(r#","a":"#).ok_or("section shape")?;
    Ok(format!(r#","a":"{}""#, slot(block, "d")?))
}

/// One rendered edge: `label`, target SAID, then optional `s` and `o` members.
fn edge(label: &str, target: &Node, schema: Option<&str>, operator: Option<&str>) -> String {
    let member = |key: &str, value: Option<&str>| {
        value.map_or_else(String::new, |text| format!(r#","{key}":"{text}""#))
    };
    format!(
        r#""{label}":{{"n":"{}"{}{}}}"#,
        target.said,
        member("s", schema),
        member("o", operator),
    )
}

/// A saidified `e` block over rendered `edges`, with an optional top-level `o`.
fn edges(operator: Option<&str>, edges: &[String]) -> Fallible<String> {
    let top = operator.map_or_else(String::new, |text| format!(r#","o":"{text}""#));
    let block = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}"{top},{}}}"#, edges.join(",")),
    )?;
    Ok(format!(r#","e":{block}"#))
}

// ── 1. Partial authority ───────────────────────────────────────────────────

const MESSAGE: &[u8] = b"exact message bytes";

fn signers() -> [Signer; 3] {
    [Signer::new(1), Signer::new(2), Signer::new(3)]
}

fn keys() -> Fallible<Vec<VerifyingKey<'static>>> {
    signers().iter().map(Signer::key).collect()
}

fn thresholds() -> Fallible<[SigningThreshold; 2]> {
    let half = Weight::new(1, 2)?;
    let clause = vec![half, half, Weight::ONE];
    Ok([
        SigningThreshold::Simple(2),
        SigningThreshold::Weighted(WeightedThreshold::from_nested(vec![clause])?),
    ])
}

fn positions(partial: &PartialVerification<'_>) -> Vec<u32> {
    partial.verified_indices().positions().collect()
}

#[test]
fn partial_verdict_counts_only_distinct_valid_signatures() -> Fallible<()> {
    let [first, second, _] = signers();
    let hostile = vec![
        first.sign(MESSAGE, 0)?,
        second.sign(b"another message", 1)?,
        first.sign(MESSAGE, 9)?,
        first.sign(MESSAGE, 0)?,
    ];
    let mut completed = hostile.clone();
    completed.push(second.sign(MESSAGE, 1)?);
    for threshold in thresholds()? {
        let controlling = keys()?;
        let authority = Authority::new(&controlling, &threshold);

        let short = authority.verify_partial(MESSAGE, &hostile)?;
        assert_eq!(short.sigs().len(), 1);
        assert_eq!(short.sigs()[0].index(), 0);
        assert_eq!(positions(&short), [0]);
        assert_eq!(short.verdict(), ThresholdVerdict::Unsatisfied);
        assert!(authority.verify(MESSAGE, &hostile).is_err());

        let enough = authority.verify_partial(MESSAGE, &completed)?;
        assert_eq!(enough.sigs().len(), 2);
        assert_eq!(positions(&enough), [0, 1]);
        assert_eq!(enough.verdict(), ThresholdVerdict::Satisfied);
        assert_eq!(authority.verify(MESSAGE, &completed)?.sigs().len(), 2);
    }
    Ok(())
}

#[test]
fn valid_signature_under_another_index_proves_nothing() -> Fallible<()> {
    let [first, _, third] = signers();
    let misplaced = [first.sign(MESSAGE, 1)?, third.sign(MESSAGE, 0)?];
    let controlling = keys()?;
    for threshold in thresholds()? {
        let partial =
            Authority::new(&controlling, &threshold).verify_partial(MESSAGE, &misplaced)?;
        assert!(partial.sigs().is_empty());
        assert!(positions(&partial).is_empty());
        assert_eq!(partial.verdict(), ThresholdVerdict::Unsatisfied);
    }
    Ok(())
}

#[test]
fn partial_verdict_agrees_with_full_verification_on_every_subset() -> Fallible<()> {
    let holders = signers();
    let controlling = keys()?;
    let [simple, weighted] = thresholds()?;
    // Subsets of {0, 1, 2} that satisfy each threshold, written out by hand.
    let cases: [(&[u32], bool, bool); 8] = [
        (&[], false, false),
        (&[0], false, false),
        (&[1], false, false),
        (&[2], false, true),
        (&[0, 1], true, true),
        (&[0, 2], true, true),
        (&[1, 2], true, true),
        (&[0, 1, 2], true, true),
    ];
    for (subset, simple_met, weighted_met) in cases {
        let signatures = subset
            .iter()
            .map(|index| holders[usize::try_from(*index)?].sign(MESSAGE, *index))
            .collect::<Fallible<Vec<_>>>()?;
        for (threshold, met) in [(&simple, simple_met), (&weighted, weighted_met)] {
            let authority = Authority::new(&controlling, threshold);
            let partial = authority.verify_partial(MESSAGE, &signatures)?;
            assert_eq!(positions(&partial), subset);
            assert_eq!(
                partial.verdict() == ThresholdVerdict::Satisfied,
                met,
                "{subset:?}"
            );
            assert_eq!(
                authority.verify(MESSAGE, &signatures).is_ok(),
                met,
                "{subset:?}"
            );
        }
    }
    Ok(())
}

// ── 2. Issuee presence ─────────────────────────────────────────────────────

fn presence(sections: &str) -> Fallible<Result<IssueePresence, CredentialVerificationError>> {
    let raw = sealed(
        "d",
        &format!(
            r#"{{"v":"ACDC10JSON000000_","d":"{PLACEHOLDER}","i":"{issuer}","s":"{schema}"{sections}}}"#,
            issuer = digest_said(0x11)?.to_qb64(),
            schema = digest_said(0x33)?.to_qb64(),
        ),
    )?;
    let credential = Acdc::deserialize(raw.as_bytes(), JSON)?;
    Ok(IssueePresence::extract(&credential))
}

/// A saidified `a` block whose `i` member is the raw JSON `value`.
fn attributes_naming(value: &str) -> Fallible<String> {
    let block = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","i":{value},"LEI":"1"}}"#),
    )?;
    Ok(format!(r#","a":{block}"#))
}

#[test]
fn inline_issuee_is_targeted_for_both_identifier_forms() -> Fallible<()> {
    let digest_aid = Identifier::SelfAddressing(digest_said(0x12)?);
    let key_aid = Identifier::Basic(keri_events::BasicPrefix::from_matter(
        Signer::new(7).key()?.as_matter().clone(),
    ));
    for expected in [digest_aid, key_aid] {
        let found = presence(&targeted(&expected)?)??;
        assert!(
            matches!(&found, keri::IssueePresence::Targeted(aid) if *aid == expected),
            "{}",
            qb64(&expected)
        );
    }
    Ok(())
}

#[test]
fn malformed_issuee_is_never_read_as_untargeted() -> Fallible<()> {
    let trailing = format!(r#""{}AAAA""#, digest_said(0x12)?.to_qb64());
    let salt = format!(r#""{}""#, salty_blinder(0x12)?.to_qb64());
    for hostile in [
        r#""not-an-aid""#,
        "42",
        "null",
        "[]",
        "{}",
        r#""""#,
        trailing.as_str(),
        salt.as_str(),
    ] {
        assert!(
            matches!(
                presence(&attributes_naming(hostile)?)?,
                Err(CredentialVerificationError::MalformedAttribute)
            ),
            "i={hostile}"
        );
    }
    Ok(())
}

#[test]
fn absent_issuee_and_hidden_issuee_stay_distinct() -> Fallible<()> {
    let block = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","role":"dossier"}}"#))?;
    let nested = sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","subject":{{"i":"not-the-issuee"}}}}"#),
    )?;
    for untargeted in [
        String::new(),
        format!(r#","a":{block}"#),
        format!(r#","a":{nested}"#),
    ] {
        assert!(
            matches!(presence(&untargeted)??, IssueePresence::Untargeted),
            "{untargeted}"
        );
    }
    let hidden = digest_said(0x55)?.to_qb64();
    for undisclosed in [format!(r#","a":"{hidden}""#), format!(r#","A":"{hidden}""#)] {
        assert!(
            matches!(presence(&undisclosed)??, IssueePresence::Undisclosed),
            "{undisclosed}"
        );
    }
    Ok(())
}

// ── 3. Profiled credential verification ────────────────────────────────────

/// Party 0 issues the parent, party 1 the child; `parent` and `child` render
/// their sections. Returns the graph and the child's node index.
fn pair(
    parent: impl Fn(&Graph) -> Fallible<String>,
    child: impl Fn(&Graph, &Node) -> Fallible<String>,
) -> Fallible<(Graph, usize)> {
    let mut graph = Graph::new(3)?;
    let parent_sections = parent(&graph)?;
    let qvi = graph.issue(0, 0, &parent_sections)?;
    let child_sections = format!(
        "{}{}",
        targeted(graph.aid(2))?,
        child(&graph, &graph.nodes[qvi])?
    );
    let root = graph.issue(1, 1, &child_sections)?;
    Ok((graph, root))
}

#[test]
fn saidified_i2i_edge_with_schema_constraint_verifies() -> Fallible<()> {
    let (graph, root) = pair(
        |graph| targeted(graph.aid(1)),
        |graph, qvi| {
            let schema = graph.schemas[0].1.as_str();
            edges(Some("I2I"), &[edge("qvi", qvi, Some(schema), None)])
        },
    )?;
    let accepted = graph.standard(root)?;
    assert_eq!(accepted.said().to_qb64(), graph.nodes[root].said);
    Ok(())
}

#[test]
fn edge_schema_constraint_rejects_a_parent_under_another_schema() -> Fallible<()> {
    for operator in [None, Some("I2I"), Some("NI2I")] {
        let (graph, root) = pair(
            |graph| targeted(graph.aid(1)),
            |graph, qvi| {
                let schema = graph.schemas[1].1.as_str();
                edges(None, &[edge("qvi", qvi, Some(schema), operator)])
            },
        )?;
        let outcome = graph.standard(root);
        assert!(
            matches!(
                outcome,
                Err(CredentialVerificationError::EdgeSchemaMismatch)
            ),
            "{operator:?}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn i2i_edge_rejects_a_parent_issued_to_someone_else() -> Fallible<()> {
    for (top, operator) in [(Some("I2I"), None), (None, None), (None, Some("I2I"))] {
        let (graph, root) = pair(
            |graph| targeted(graph.aid(2)),
            |_, qvi| edges(top, &[edge("qvi", qvi, None, operator)]),
        )?;
        let outcome = graph.standard(root);
        assert!(
            matches!(outcome, Err(CredentialVerificationError::WrongIssuee)),
            "{top:?}/{operator:?}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn unknown_edge_operators_are_unsupported() -> Fallible<()> {
    for operator in ["i2i", "UNKNOWN", ""] {
        let (graph, root) = pair(
            |graph| targeted(graph.aid(1)),
            |_, qvi| edges(None, &[edge("qvi", qvi, None, Some(operator))]),
        )?;
        assert!(
            matches!(
                graph.standard(root),
                Err(CredentialVerificationError::UnsupportedOperator)
            ),
            "{operator:?}"
        );
    }
    Ok(())
}

#[test]
fn compact_parent_attributes_fail_closed_unless_explicitly_ni2i() -> Fallible<()> {
    // The hidden block really does name party 1, so an implementation that
    // guesses "untargeted" from the missing `i` would accept the first case.
    for operator in [None, Some("I2I"), Some("DI2I"), Some("NI2I")] {
        let (graph, root) = pair(
            |graph| compacted(graph.aid(1)),
            |_, qvi| edges(None, &[edge("qvi", qvi, None, operator)]),
        )?;
        let outcome = graph.standard(root);
        if operator == Some("NI2I") {
            assert_eq!(outcome?.said().to_qb64(), graph.nodes[root].said);
        } else {
            assert!(
                matches!(outcome, Err(CredentialVerificationError::UndisclosedIssuee)),
                "{operator:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn unprofiled_verify_still_refuses_compact_attributes() -> Fallible<()> {
    let mut graph = Graph::new(2)?;
    let sections = compacted(graph.aid(1))?;
    let root = graph.issue(0, 0, &sections)?;
    let states: Vec<_> = graph
        .parties
        .iter()
        .map(|party| party.state.view())
        .collect();
    let evidence = graph.evidence(&graph.nodes[root], &states);
    assert!(matches!(
        CredentialVerifier::verify(&evidence, &[], limits(8, 6)),
        Err(CredentialVerificationError::Schema(
            SchemaError::UnsupportedDisclosure
        ))
    ));
    graph.standard(root)?;
    Ok(())
}

#[test]
fn malformed_parent_issuee_never_defaults_to_ni2i() -> Fallible<()> {
    for hostile in [r#""not-an-aid""#, "42"] {
        let (graph, root) = pair(
            |_| attributes_naming(hostile),
            |_, qvi| edges(None, &[edge("qvi", qvi, None, None)]),
        )?;
        assert!(graph.standard(root).is_err(), "i={hostile}");
    }
    Ok(())
}

#[test]
fn dossier_parent_defaults_to_ni2i_and_refuses_issuee_operators() -> Fallible<()> {
    for operator in [None, Some("NI2I"), Some("I2I"), Some("DI2I")] {
        let mut graph = Graph::new(2)?;
        let dossier = graph.unregistered(0, "")?;
        let sections = format!(
            "{}{}",
            targeted(graph.aid(0))?,
            edges(None, &[edge("doc", &graph.nodes[dossier], None, operator)])?
        );
        let root = graph.issue(1, 0, &sections)?;
        let outcome = graph.verify(root, &registry_optional(), limits(8, 6));
        if matches!(operator, None | Some("NI2I")) {
            assert_eq!(outcome?.said().to_qb64(), graph.nodes[root].said);
        } else {
            assert!(
                matches!(outcome, Err(CredentialVerificationError::WrongIssuee)),
                "{operator:?}: {outcome:?}"
            );
        }
        assert!(matches!(
            graph.standard(root),
            Err(CredentialVerificationError::Status(_))
        ));
    }
    Ok(())
}

#[test]
fn optional_registry_never_excuses_withheld_registry_evidence() -> Fallible<()> {
    let mut graph = Graph::new(2)?;
    let sections = targeted(graph.aid(1))?;
    let root = graph.issue(0, 0, &sections)?;
    graph.verify(root, &registry_optional(), limits(8, 6))?;

    graph.nodes[root].status = None;
    let outcome = graph.verify(root, &registry_optional(), limits(8, 6));
    let Err(error) = outcome else {
        return Err("a named registry needs its evidence".into());
    };
    assert!(matches!(
        error,
        CredentialVerificationError::Status(CredentialError::MissingRegistry)
    ));
    assert_eq!(
        error.disposition(),
        Disposition::Awaiting(EvidenceKind::RegistryState)
    );
    Ok(())
}

#[test]
fn each_profile_names_its_edge_policy() {
    assert_eq!(
        CredentialProfile::standard().edge_policy(),
        EdgePolicy::Standard
    );
    assert_eq!(
        CredentialProfile::strict_v1().edge_policy(),
        EdgePolicy::StrictV1
    );
    // Neither policy follows the other when a caller overrides the rules.
    assert_eq!(
        CredentialProfile::standard()
            .with_rule_policy(RulePolicy::EmptyOnly)
            .edge_policy(),
        EdgePolicy::Standard
    );
    assert_eq!(
        CredentialProfile::strict_v1()
            .with_rule_policy(RulePolicy::Saidified)
            .edge_policy(),
        EdgePolicy::StrictV1
    );
}

#[test]
fn standard_profile_rejects_an_unsealed_edge_block() -> Fallible<()> {
    let (graph, root) = pair(
        |graph| targeted(graph.aid(1)),
        |_, qvi| {
            let parent = edge("qvi", qvi, None, Some("I2I"));
            Ok(format!(r#","e":{{"d":"",{parent}}}"#))
        },
    )?;
    let outcome = graph.standard(root);
    assert!(
        matches!(outcome, Err(CredentialVerificationError::UnsupportedForm)),
        "{outcome:?}"
    );
    Ok(())
}

/// A child without rules whose sealed `e` uses top-level `o` and a per-edge `s`.
fn constrained_pair() -> Fallible<(Graph, usize)> {
    pair(
        |graph| targeted(graph.aid(1)),
        |graph, parent| {
            let schema = graph.schemas[0].1.as_str();
            edges(Some("I2I"), &[edge("parent", parent, Some(schema), None)])
        },
    )
}

#[test]
fn rule_policy_does_not_govern_edges() -> Fallible<()> {
    let (graph, root) = constrained_pair()?;
    let ruleless = CredentialProfile::standard().with_rule_policy(RulePolicy::EmptyOnly);
    let accepted = graph.verify(root, &ruleless, limits(8, 6))?;
    assert_eq!(accepted.said().to_qb64(), graph.nodes[root].said);

    let strict = CredentialProfile::strict_v1();
    for profile in [strict, strict.with_rule_policy(RulePolicy::Saidified)] {
        let outcome = graph.verify(root, &profile, limits(8, 6));
        assert!(
            matches!(outcome, Err(CredentialVerificationError::UnsupportedForm)),
            "{:?}: {outcome:?}",
            profile.rule_policy()
        );
    }
    Ok(())
}

// ── 3b. DI2I delegation ────────────────────────────────────────────────────

/// `issuer` issues a child whose `DI2I` parent was issued to party 0.
fn di2i_child(graph: &mut Graph, issuer: usize) -> Fallible<usize> {
    let parent_sections = targeted(graph.aid(0))?;
    let parent = graph.issue(1, 0, &parent_sections)?;
    let sections = format!(
        "{}{}",
        targeted(graph.aid(1))?,
        edges(
            None,
            &[edge("auth", &graph.nodes[parent], None, Some("DI2I"))]
        )?
    );
    graph.issue(issuer, 0, &sections)
}

#[test]
fn di2i_accepts_a_directly_delegated_issuer() -> Fallible<()> {
    let mut graph = Graph::new(2)?;
    let (delegate, link) = graph.delegate(0, 40)?;
    let root = di2i_child(&mut graph, delegate)?;
    let accepted = graph.verify(root, &delegated(&[link], 1), limits(8, 6))?;
    assert_eq!(accepted.issuer(), graph.aid(delegate));
    Ok(())
}

#[test]
fn di2i_without_a_linking_delegation_is_unverified() -> Fallible<()> {
    let mut graph = Graph::new(2)?;
    // Delegated for real, but by party 1 rather than the parent's issuee.
    let (stranger, foreign_link) = graph.delegate(1, 41)?;
    let (_, unrelated_link) = graph.delegate(0, 42)?;
    let root = di2i_child(&mut graph, stranger)?;
    let links = [foreign_link, unrelated_link];
    for supplied in [&links[..0], &links[..1], &links[1..], &links[..]] {
        let outcome = graph.verify(root, &delegated(supplied, 4), limits(8, 6));
        assert!(
            matches!(
                outcome,
                Err(CredentialVerificationError::UnverifiedDelegation)
            ),
            "{} links: {outcome:?}",
            supplied.len()
        );
    }
    Ok(())
}

#[test]
fn di2i_two_hop_delegation_respects_the_depth_limit() -> Fallible<()> {
    let mut graph = Graph::new(2)?;
    let (middle, upper) = graph.delegate(0, 43)?;
    let (leaf, lower) = graph.delegate(middle, 44)?;
    let root = di2i_child(&mut graph, leaf)?;
    // Link order carries no meaning.
    for links in [
        [upper.clone(), lower.clone()],
        [lower.clone(), upper.clone()],
    ] {
        for depth in [2, 3] {
            graph.verify(root, &delegated(&links, depth), limits(8, 6))?;
        }
        for depth in [0, 1] {
            assert!(
                matches!(
                    graph.verify(root, &delegated(&links, depth), limits(8, 6)),
                    Err(CredentialVerificationError::UnverifiedDelegation)
                ),
                "depth {depth}"
            );
        }
    }
    for broken in [[upper], [lower]] {
        assert!(matches!(
            graph.verify(root, &delegated(&broken, 4), limits(8, 6)),
            Err(CredentialVerificationError::UnverifiedDelegation)
        ));
    }
    Ok(())
}

#[test]
fn delegation_does_not_satisfy_a_plain_i2i_edge() -> Fallible<()> {
    let mut graph = Graph::new(2)?;
    let (delegate, link) = graph.delegate(0, 45)?;
    let parent_sections = targeted(graph.aid(0))?;
    let parent = graph.issue(1, 0, &parent_sections)?;
    let sections = edges(
        None,
        &[edge("auth", &graph.nodes[parent], None, Some("I2I"))],
    )?;
    let root = graph.issue(delegate, 0, &sections)?;
    assert!(matches!(
        graph.verify(root, &delegated(&[link], 4), limits(8, 6)),
        Err(CredentialVerificationError::WrongIssuee)
    ));
    Ok(())
}

#[test]
fn delegation_proof_needs_the_sealing_event_of_the_true_delegator() -> Fallible<()> {
    let mut graph = Graph::new(2)?;
    let (delegate, _) = graph.delegate(0, 46)?;
    // Refold the bare `dip`, before the delegate anchored its own registry.
    let party = &graph.parties[delegate];
    let dip = &party.kel[0];
    let accepted = KeyState::incept_delegated(
        &dip.signed(&party.signer)?,
        &DelegationEvidence::HostAccepted,
    )?;
    let (delegator, stranger) = (&graph.parties[0], &graph.parties[1]);
    let (delegator_state, stranger_state) = (delegator.state.view(), stranger.state.view());
    let sealing = &delegator.head()?.parsed;
    for (case, state, event, proven) in [
        ("sealing event", &delegator_state, sealing, true),
        (
            "own inception",
            &delegator_state,
            &delegator.kel[0].parsed,
            false,
        ),
        (
            "foreign event",
            &delegator_state,
            &stranger.head()?.parsed,
            false,
        ),
        ("foreign state", &stranger_state, sealing, false),
    ] {
        let link = VerifiedDelegation::from_anchored(
            &accepted,
            &AnchoredDelegation {
                delegator: state,
                delegating_event: event,
            },
        );
        assert_eq!(link.is_ok(), proven, "{case}");
    }

    let undelegated = VerifiedDelegation::from_anchored(
        &stranger_state,
        &AnchoredDelegation {
            delegator: &delegator_state,
            delegating_event: sealing,
        },
    );
    assert!(undelegated.is_err());
    Ok(())
}

/// A delegate's accepted state, sealed by the new KEL head of `delegator`.
fn sealed_delegate(delegator: &mut Party, seed: u8) -> Fallible<KeyStateSnapshot> {
    let signer = Signer::new(seed);
    let built = DelegatedInceptionBuilder::new(delegator.aid.clone())
        .keys(vec![signer.key()?])
        .next_keys(vec![Party::next_commitment(seed)?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let dip = Event::read(&built)?;
    delegator.anchor(dip.parsed.said(), dip.parsed.sn(), dip.parsed.said())?;
    // The host vouches for the `dip`, so only the link itself is on trial.
    let accepted =
        KeyState::incept_delegated(&dip.signed(&signer)?, &DelegationEvidence::HostAccepted)?;
    Ok(KeyStateSnapshot::from(&accepted))
}

#[test]
fn delegation_proof_is_denied_by_a_do_not_delegate_delegator() -> Fallible<()> {
    for (config, allowed) in [(vec![], true), (vec![ConfigTrait::DoNotDelegate], false)] {
        let mut delegator = Party::incept_with(60, config)?;
        let delegate = sealed_delegate(&mut delegator, 61)?;
        let link = VerifiedDelegation::from_anchored(
            &delegate.view(),
            &AnchoredDelegation {
                delegator: &delegator.state.view(),
                delegating_event: &delegator.head()?.parsed,
            },
        );
        if allowed {
            assert_eq!(link?.delegator(), &delegator.aid);
        } else {
            assert!(matches!(link, Err(DelegationError::Denied)), "{link:?}");
        }
    }
    Ok(())
}

#[test]
fn delegation_proof_needs_an_anchor_inside_the_accepted_horizon() -> Fallible<()> {
    let mut delegator = Party::incept(62)?;
    let behind = delegator.state.clone();
    let delegate = sealed_delegate(&mut delegator, 63)?;
    // The same KEL, forked at the sealing sequence number.
    let mut fork = Party::incept(62)?;
    let unrelated = digest_said(0x6f)?;
    fork.anchor(&unrelated, Number::new(0), &unrelated)?;
    assert_eq!(fork.state.view().sn(), delegator.state.view().sn());

    for (case, horizon, proven) in [
        ("sealing head", &delegator.state, true),
        ("one event behind", &behind, false),
        ("forked head", &fork.state, false),
    ] {
        let link = VerifiedDelegation::from_anchored(
            &delegate.view(),
            &AnchoredDelegation {
                delegator: &horizon.view(),
                delegating_event: &delegator.head()?.parsed,
            },
        );
        if proven {
            assert_eq!(link?.delegate(), delegate.view().prefix(), "{case}");
        } else {
            assert!(
                matches!(link, Err(DelegationError::SealNotFound)),
                "{case}: {link:?}"
            );
        }
    }
    Ok(())
}

// ── 3c. Rules ──────────────────────────────────────────────────────────────

fn ruled(rules: &str) -> Fallible<Verdict> {
    let mut graph = Graph::new(2)?;
    let sections = format!(r#"{},"r":{rules}"#, targeted(graph.aid(1))?);
    let root = graph.issue(0, 0, &sections)?;
    Ok(graph.standard(root))
}

fn rule_block(clause: &str) -> Fallible<String> {
    sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","usageDisclaimer":{clause}}}"#),
    )
}

#[test]
fn saidified_rules_with_valid_nested_clauses_verify() -> Fallible<()> {
    let clause = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","l":"Valid vLEI"}}"#))?;
    ruled(&rule_block(&clause)?)??;
    ruled(&rule_block(r#"{"l":"Valid vLEI"}"#)?)??;
    Ok(())
}

#[test]
fn unsaidified_or_tampered_rules_are_rejected() -> Fallible<()> {
    let clause = sealed("d", &format!(r#"{{"d":"{PLACEHOLDER}","l":"Valid vLEI"}}"#))?;
    let edited = clause.replace("Valid vLEI", "Voids vLEI");
    let foreign = clause.replace(&slot(&clause, "d")?, &digest_said(0x7f)?.to_qb64());
    // Each outer block is resealed, so only the nested clause is at fault.
    let nested_deeper = format!(r#"{{"l":"outer","inner":{edited}}}"#);
    for rules in [
        r#"{"d":"","usageDisclaimer":{"l":"Valid vLEI"}}"#.to_owned(),
        r#"{"usageDisclaimer":{"l":"Valid vLEI"}}"#.to_owned(),
        rule_block(&edited)?,
        rule_block(&foreign)?,
        rule_block(&nested_deeper)?,
        rule_block(r#"{"d":"not-a-digest","l":"Valid vLEI"}"#)?,
        rule_block(r#"{"d":7,"l":"Valid vLEI"}"#)?,
    ] {
        assert!(ruled(&rules)?.is_err(), "{rules}");
    }
    Ok(())
}

/// A sealed rule map holding `member` under `label`.
fn sealed_around(label: &str, member: &str) -> Fallible<String> {
    sealed(
        "d",
        &format!(r#"{{"d":"{PLACEHOLDER}","{label}":{member}}}"#),
    )
}

#[test]
fn three_level_rules_verify_and_expose_every_stale_said() -> Fallible<()> {
    let clause = sealed_around("l", r#""Valid vLEI""#)?;
    let group = sealed_around("clause", &clause)?;
    ruled(&sealed_around("group", &group)?)??;

    let edited = clause.replace("Valid vLEI", "Voids vLEI");
    let resealed = sealed_around("l", r#""Voids vLEI""#)?;
    // Every honest reseal of the edited text is a different, valid document.
    ruled(&sealed_around(
        "group",
        &sealed_around("clause", &resealed)?,
    )?)??;
    // `r.d` and the credential's own `d` are always resealed.
    for (case, stale) in [
        ("clause and group stale", group.replace(&clause, &edited)),
        ("clause stale", sealed_around("clause", &edited)?),
        ("group stale", group.replace(&clause, &resealed)),
    ] {
        assert_ne!(stale, group, "{case}");
        let outcome = ruled(&sealed_around("group", &stale)?)?;
        assert!(
            matches!(outcome, Err(CredentialVerificationError::UnsupportedForm)),
            "{case}: {outcome:?}"
        );
    }
    Ok(())
}

// ── 3d. Blindable registry status ──────────────────────────────────────────

/// A credential governed by a blindable registry, and that registry's head.
struct Blinded {
    graph: Graph,
    root: usize,
    registry: BlindableRegistryState,
    /// The exact bytes of the registry's head event.
    latest: Vec<u8>,
}

impl Blinded {
    fn new() -> Fallible<Self> {
        let mut graph = Graph::new(2)?;
        let rip =
            BlindableRegistryInceptionBuilder::new(graph.aid(0).clone(), salty_blinder(0x31)?, DT)
                .build()?;
        let event = BlindableTelEvent::deserialize(rip.as_bytes(), JSON)?;
        let issuer = &mut graph.parties[0];
        issuer.anchor(event.registry(), event.sn(), event.said())?;
        let registry = BlindableRegistryState::incept(&event, Some(&issuer.head()?.parsed))?;
        let raw = graph.body(0, 0, Some(registry.id()), &targeted(graph.aid(1))?)?;
        graph.nodes.push(Node {
            said: slot(&raw, "d")?,
            raw,
            issuer: 0,
            schema: 0,
            status: None,
            iss: Vec::new(),
            blindable: None,
        });
        Ok(Self {
            graph,
            root: 0,
            registry,
            latest: rip.as_bytes().to_vec(),
        })
    }

    fn credential(&self) -> Fallible<Said<'static>> {
        said_of(&self.graph.nodes[self.root].said)
    }

    fn accept(&mut self, raw: &[u8]) -> Fallible<()> {
        let event = BlindableTelEvent::deserialize(raw, JSON)?;
        let issuer = &mut self.graph.parties[0];
        let unrelated = digest_said(0x7a)?;
        // An issuer may seal other business in the same interaction.
        issuer.anchor_all(vec![
            Seal::Digest {
                d: unrelated.clone(),
            },
            event_seal(&unrelated, Number::new(0), &unrelated),
            event_seal(event.registry(), event.sn(), event.said()),
        ])?;
        self.registry = self.registry.ingest(&event, Some(&issuer.head()?.parsed))?;
        self.latest = raw.to_vec();
        Ok(())
    }

    fn next_sn(&self) -> Fallible<u128> {
        self.registry
            .sn()
            .value()
            .checked_add(1)
            .ok_or_else(|| "sn".into())
    }

    /// Advance with a `bup` committing to `(acdc, state)`; return its opening.
    fn blind(&mut self, acdc: Said<'static>, state: &str) -> Fallible<BlidAttributeBlock<'static>> {
        let block = BlidAttributeBlock {
            uuid: salty_blinder(0x32)?,
            disclosure: TransactionDisclosure {
                acdc: Some(acdc),
                state: Some(TransactionState::new(Cow::Owned(state.to_owned()))?),
            },
            binding: None,
        };
        let bup = BlindedStateUpdateBuilder::new(
            self.registry.id().clone(),
            self.next_sn()?,
            self.registry.latest().clone(),
            DT,
            block.blid(DigestCode::Blake3_256)?,
        )
        .build()?;
        self.accept(bup.as_bytes())?;
        Ok(block)
    }

    /// Advance with an `upd` stating `(acdc, state)` in the clear.
    fn disclose(&mut self, acdc: Said<'static>, state: &str) -> Fallible<()> {
        let upd = BoundStateUpdateBuilder::new(
            self.registry.id().clone(),
            self.next_sn()?,
            self.registry.latest().clone(),
            DT,
        )
        .acdc(acdc)
        .state(TransactionState::new(Cow::Owned(state.to_owned()))?)
        .build()?;
        self.accept(upd.as_bytes())
    }

    fn verdict(&mut self, block: Option<&BlidAttributeBlock<'static>>) -> Verdict {
        self.graph.nodes[self.root].blindable = Some((self.registry.clone(), block.cloned()));
        self.graph.standard(self.root)
    }
}

const fn is_revoked(verdict: &Verdict) -> bool {
    matches!(
        verdict,
        Err(CredentialVerificationError::Status(
            CredentialError::Revoked
        ))
    )
}

#[test]
fn blindable_status_follows_the_registry_head() -> Fallible<()> {
    let mut world = Blinded::new()?;
    let credential = world.credential()?;
    let issued = world.blind(credential.clone(), "issued")?;
    assert_eq!(world.verdict(Some(&issued))?.said(), &credential);

    let revoked = world.blind(credential.clone(), "revoked")?;
    assert!(is_revoked(&world.verdict(Some(&revoked))));
    // The superseded opening must not resurrect the credential.
    assert!(world.verdict(Some(&issued)).is_err());
    Ok(())
}

#[test]
fn disclosed_update_revokes_a_blinded_issuance() -> Fallible<()> {
    let mut world = Blinded::new()?;
    let credential = world.credential()?;
    let issued = world.blind(credential.clone(), "issued")?;
    world.verdict(Some(&issued))?;
    world.disclose(credential, "revoked")?;
    assert!(is_revoked(&world.verdict(None)));
    assert!(world.verdict(Some(&issued)).is_err());
    Ok(())
}

#[test]
fn blindable_status_without_a_matching_opening_fails_closed() -> Fallible<()> {
    let mut world = Blinded::new()?;
    let credential = world.credential()?;
    assert!(world.verdict(None).is_err(), "bare inception");

    let issued = world.blind(credential, "issued")?;
    assert!(world.verdict(None).is_err(), "unrevealed head");
    let mut wrong_salt = issued.clone();
    wrong_salt.uuid = salty_blinder(0x33)?;
    assert!(world.verdict(Some(&wrong_salt)).is_err(), "wrong opening");
    world.verdict(Some(&issued))?;

    let other = world.blind(digest_said(0x7e)?, "issued")?;
    assert!(world.verdict(Some(&other)).is_err(), "another credential");
    let unknown = {
        let said = world.credential()?;
        world.blind(said, "suspended")?
    };
    assert!(world.verdict(Some(&unknown)).is_err(), "unknown state");
    Ok(())
}

#[test]
fn blindable_registry_must_be_the_one_the_credential_names() -> Fallible<()> {
    let mut world = Blinded::new()?;
    let credential = world.credential()?;
    let sections = targeted(world.graph.aid(1))?;
    let foreign = world
        .graph
        .body(0, 0, Some(&digest_said(0x7d)?), &sections)?;
    let foreign_said = slot(&foreign, "d")?;
    let issued = world.blind(credential, "issued")?;
    world.verdict(Some(&issued))?;

    let for_foreign = world.blind(said_of(&foreign_said)?, "issued")?;
    let node = &mut world.graph.nodes[world.root];
    node.raw = foreign;
    node.said = foreign_said;
    assert!(matches!(
        world.verdict(Some(&for_foreign)),
        Err(CredentialVerificationError::Status(
            CredentialError::RegistryMismatch
        ))
    ));
    Ok(())
}

// ── 3e. Diamond chains ─────────────────────────────────────────────────────

/// `Root -> {Left, Right} -> SharedMid [-> Leaf]`. Party 1 holds `SharedMid`
/// and issues `Left`; `right_issuer` issues `Right` over a `right_edge`.
fn diamond(
    with_leaf: bool,
    right_issuer: usize,
    right_edge: impl Fn(&Graph, &Node) -> String,
    right_first: bool,
) -> Fallible<(Graph, usize)> {
    let mut graph = Graph::new(3)?;
    let mut mid_sections = targeted(graph.aid(1))?;
    if with_leaf {
        let leaf_sections = targeted(graph.aid(0))?;
        let leaf = graph.issue(1, 0, &leaf_sections)?;
        mid_sections.push_str(&edges(
            None,
            &[edge("leaf", &graph.nodes[leaf], None, Some("I2I"))],
        )?);
    }
    let mid = graph.issue(0, 0, &mid_sections)?;
    let to_root = targeted(graph.aid(0))?;
    let left_edge = edge("mid", &graph.nodes[mid], None, Some("I2I"));
    let left_sections = format!("{to_root}{}", edges(None, &[left_edge])?);
    let left = graph.issue(1, 0, &left_sections)?;
    let right_sections = format!(
        "{to_root}{}",
        edges(None, &[right_edge(&graph, &graph.nodes[mid])])?
    );
    let right = graph.issue(right_issuer, 1, &right_sections)?;
    // Labels sort in document order, so the visit order is the same whether or
    // not the JSON map preserves insertion order.
    let (first, second) = if right_first {
        (right, left)
    } else {
        (left, right)
    };
    let root_sections = edges(
        None,
        &[
            edge("a", &graph.nodes[first], None, Some("I2I")),
            edge("b", &graph.nodes[second], None, Some("I2I")),
        ],
    )?;
    let root = graph.issue(0, 0, &root_sections)?;
    Ok((graph, root))
}

fn i2i_to_mid(_: &Graph, mid: &Node) -> String {
    edge("mid", mid, None, Some("I2I"))
}

#[test]
fn diamond_counts_each_distinct_node_once() -> Fallible<()> {
    for right_first in [false, true] {
        let (four, root) = diamond(false, 1, i2i_to_mid, right_first)?;
        assert_eq!(four.nodes.len(), 4);
        four.verify(root, &CredentialProfile::standard(), limits(4, 6))?;
        assert!(matches!(
            four.verify(root, &CredentialProfile::standard(), limits(3, 6)),
            Err(CredentialVerificationError::ResourceLimit)
        ));

        // A tree walk would count the shared pair twice and need seven.
        let (five, deeper_root) = diamond(true, 1, i2i_to_mid, right_first)?;
        assert_eq!(five.nodes.len(), 5);
        five.verify(deeper_root, &CredentialProfile::standard(), limits(5, 6))?;
    }
    Ok(())
}

#[test]
fn memoized_node_is_still_judged_against_each_child_issuer() -> Fallible<()> {
    for right_first in [false, true] {
        let (graph, root) = diamond(true, 2, i2i_to_mid, right_first)?;
        let outcome = graph.standard(root);
        assert!(
            matches!(outcome, Err(CredentialVerificationError::WrongIssuee)),
            "right first {right_first}: {outcome:?}"
        );
        let (control, control_root) = diamond(
            true,
            2,
            |_, mid| edge("mid", mid, None, Some("NI2I")),
            right_first,
        )?;
        control.standard(control_root)?;
    }
    Ok(())
}

#[test]
fn memoized_node_is_still_judged_against_each_edge_schema() -> Fallible<()> {
    for right_first in [false, true] {
        for (schema, accepted) in [(0, true), (1, false)] {
            let (graph, root) = diamond(
                true,
                1,
                |graph, mid| edge("mid", mid, Some(&graph.schemas[schema].1), Some("I2I")),
                right_first,
            )?;
            let outcome = graph.standard(root);
            if accepted {
                outcome?;
            } else {
                assert!(
                    matches!(
                        outcome,
                        Err(CredentialVerificationError::EdgeSchemaMismatch)
                    ),
                    "right first {right_first}: {outcome:?}"
                );
            }
        }
    }
    Ok(())
}

/// `Root -> SharedMid -> Leaf` beside `Root -> Hop1 -> Hop2 -> SharedMid`.
fn uneven_paths(short_first: bool) -> Fallible<(Graph, usize)> {
    let mut graph = Graph::new(2)?;
    let to = |world: &Graph, label: &str, node: usize| {
        edge(label, &world.nodes[node], None, Some("NI2I"))
    };
    let holder = targeted(graph.aid(1))?;
    let leaf = graph.issue(0, 0, &holder)?;
    let mut below = leaf;
    let mut chain = Vec::new();
    for _ in ["shared mid", "hop 2", "hop 1"] {
        let sections = format!("{holder}{}", edges(None, &[to(&graph, "next", below)])?);
        below = graph.issue(0, 0, &sections)?;
        chain.push(below);
    }
    let [shared_mid, _, hop1] = chain[..] else {
        return Err("three links expected".into());
    };
    let (first, second) = if short_first {
        (shared_mid, hop1)
    } else {
        (hop1, shared_mid)
    };
    let sections = edges(None, &[to(&graph, "a", first), to(&graph, "b", second)])?;
    let root = graph.issue(0, 0, &sections)?;
    Ok((graph, root))
}

#[test]
fn chain_depth_is_measured_along_the_longest_path() -> Fallible<()> {
    for short_first in [true, false] {
        let (graph, root) = uneven_paths(short_first)?;
        let profile = CredentialProfile::standard();
        graph.verify(root, &profile, limits(8, 4))?;
        let outcome = graph.verify(root, &profile, limits(8, 3));
        assert!(
            matches!(outcome, Err(CredentialVerificationError::ResourceLimit)),
            "short path first {short_first}: {outcome:?}"
        );
    }
    Ok(())
}

// ── 3f. Verified graph ─────────────────────────────────────────────────────

/// Pin both schemas of `graph` by SAID alone.
fn pinned_schemas(graph: &Graph) -> Fallible<[SaidPinnedSchema; 2]> {
    let [(_, first), (_, second)] = &graph.schemas;
    Ok([
        SaidPinnedSchema::from_said(said_of(first)?),
        SaidPinnedSchema::from_said(said_of(second)?),
    ])
}

/// [`Graph::evidence`] with the schema known only by its SAID.
fn pinned_evidence<'a, 'k>(
    graph: &'a Graph,
    node: &'a Node,
    pinned: &'a [SaidPinnedSchema; 2],
    states: &'a [KeyState<'k>],
) -> CredentialEvidence<'a, 'k> {
    let schema: &dyn CredentialSchema = &pinned[node.schema];
    CredentialEvidence::from_host_accepted(
        node.raw.as_bytes(),
        Some(schema),
        graph.parties[node.issuer].registry.as_ref(),
        node.status.as_ref(),
        Some(&states[node.issuer]),
    )
}

/// Verify `root` against every other node, judging each by a pinned schema.
fn pinned_graph(
    graph: &Graph,
    root: usize,
    pinned: &[SaidPinnedSchema; 2],
    profile: &CredentialProfile<'_>,
    limits: CredentialVerificationLimits,
) -> Result<VerifiedCredentialGraph, CredentialVerificationError> {
    let states: Vec<_> = graph
        .parties
        .iter()
        .map(|party| party.state.view())
        .collect();
    let chain: Vec<_> = graph
        .nodes
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != root)
        .map(|(_, node)| ChainCredential {
            said: &node.said,
            evidence: pinned_evidence(graph, node, pinned, &states),
        })
        .collect();
    CredentialVerifier::verify_graph_with_profile(
        &pinned_evidence(graph, &graph.nodes[root], pinned, &states),
        &chain,
        profile,
        limits,
    )
}

fn verified_node<'g>(
    verified: &'g VerifiedCredentialGraph,
    node: &Node,
) -> Fallible<&'g VerifiedGraphNode> {
    verified
        .nodes()
        .iter()
        .find(|candidate| candidate.said().to_qb64() == node.said)
        .ok_or_else(|| format!("graph misses {}", node.said).into())
}

/// `(label, target, expected schema, operator, source, authority)` of one edge.
type EdgeFacts = (
    String,
    String,
    Option<String>,
    ResolvedEdgeOperator,
    OperatorSource,
    EdgeAuthority,
);

fn edge_facts(edge: &VerifiedGraphEdge) -> EdgeFacts {
    (
        edge.label().to_owned(),
        edge.target_said().to_qb64(),
        edge.expected_schema().map(|said| said.to_qb64()),
        edge.operator(),
        edge.operator_source(),
        edge.authority(),
    )
}

fn expected_diamond_nodes(graph: &Graph) -> [(usize, IssueePresence, Vec<EdgeFacts>); 4] {
    let [mid, left, right, top] = [0, 1, 2, 3];
    let said = |node: usize| graph.nodes[node].said.clone();
    let stated_i2i = (
        ResolvedEdgeOperator::I2I,
        OperatorSource::Stated,
        EdgeAuthority::Delegating,
    );
    [
        (
            mid,
            IssueePresence::Targeted(graph.aid(1).clone()),
            Vec::new(),
        ),
        (
            left,
            IssueePresence::Targeted(graph.aid(0).clone()),
            vec![(
                "mid".to_owned(),
                said(mid),
                None,
                stated_i2i.0,
                stated_i2i.1,
                stated_i2i.2,
            )],
        ),
        (
            right,
            IssueePresence::Targeted(graph.aid(0).clone()),
            vec![(
                "mid".to_owned(),
                said(mid),
                Some(graph.schemas[0].1.clone()),
                ResolvedEdgeOperator::I2I,
                OperatorSource::DefaultedTargeted,
                EdgeAuthority::Delegating,
            )],
        ),
        (
            top,
            IssueePresence::Untargeted,
            vec![
                (
                    "a".to_owned(),
                    said(left),
                    None,
                    stated_i2i.0,
                    stated_i2i.1,
                    stated_i2i.2,
                ),
                (
                    "b".to_owned(),
                    said(right),
                    None,
                    stated_i2i.0,
                    stated_i2i.1,
                    stated_i2i.2,
                ),
            ],
        ),
    ]
}

#[test]
fn verified_graph_reports_each_diamond_node_once() -> Fallible<()> {
    let (graph, root) = diamond(
        false,
        1,
        |g, mid| edge("mid", mid, Some(&g.schemas[0].1), None),
        false,
    )?;
    assert_eq!(root, 3);
    let expected = expected_diamond_nodes(&graph);

    let pinned = pinned_schemas(&graph)?;
    let profile = CredentialProfile::standard();
    let verified = pinned_graph(&graph, root, &pinned, &profile, limits(4, 6))?;
    assert_eq!(
        verified.root().serialize()?.as_bytes(),
        graph.nodes[root].raw.as_bytes()
    );
    assert_eq!(verified.nodes().len(), 4);
    for (index, issuee, edges) in expected {
        let node = &graph.nodes[index];
        let found = verified_node(&verified, node)?;
        assert_eq!(
            found.credential().serialize()?.as_bytes(),
            node.raw.as_bytes()
        );
        assert_eq!(
            found.schema_said().to_qb64(),
            graph.schemas[node.schema].1,
            "node {index}"
        );
        assert_eq!(found.issuee(), &issuee, "node {index}");
        let mut facts: Vec<_> = found.edges().iter().map(edge_facts).collect();
        facts.sort_by(|one, other| one.0.cmp(&other.0));
        assert_eq!(facts, edges, "node {index}");
    }
    assert!(matches!(
        pinned_graph(&graph, root, &pinned, &profile, limits(3, 6)),
        Err(CredentialVerificationError::ResourceLimit)
    ));
    Ok(())
}

#[test]
fn verified_graph_refuses_a_node_under_another_pinned_schema() -> Fallible<()> {
    let (graph, root) = diamond(false, 1, i2i_to_mid, false)?;
    let [first, second] = pinned_schemas(&graph)?;
    let outcome = pinned_graph(
        &graph,
        root,
        &[second, first],
        &CredentialProfile::standard(),
        limits(8, 6),
    )
    .map(drop);
    assert!(
        matches!(
            outcome,
            Err(CredentialVerificationError::Schema(
                SchemaError::CredentialSchemaMismatch
            ))
        ),
        "{outcome:?}"
    );
    Ok(())
}

/// Party 0 issues to party 1 with `count` edges to one parent, which party 2
/// issued to party 0. The section operator is `I2I`; `p0` overrides it.
fn fan(count: usize) -> Fallible<(Graph, usize)> {
    let mut graph = Graph::new(3)?;
    let to_issuer = targeted(graph.aid(0))?;
    let parent = graph.issue(2, 0, &to_issuer)?;
    let spokes: Vec<_> = (0..count)
        .map(|index| {
            let operator = (index == 0).then_some("NI2I");
            edge(&format!("p{index}"), &graph.nodes[parent], None, operator)
        })
        .collect();
    let sections = format!(
        "{}{}",
        targeted(graph.aid(1))?,
        edges(Some("I2I"), &spokes)?
    );
    let root = graph.issue(0, 0, &sections)?;
    Ok((graph, root))
}

#[test]
fn edge_budget_bounds_each_credential() -> Fallible<()> {
    let bounded = CredentialProfile::standard().with_max_edges_per_credential(2);
    let (pair, pair_root) = fan(2)?;
    let pinned = pinned_schemas(&pair)?;
    let verified = pinned_graph(&pair, pair_root, &pinned, &bounded, limits(8, 6))?;
    let operators: Vec<_> = verified_node(&verified, &pair.nodes[pair_root])?
        .edges()
        .iter()
        .map(|edge| {
            (
                edge.label(),
                edge.operator(),
                edge.operator_source(),
                edge.authority(),
            )
        })
        .collect();
    assert_eq!(operators.len(), 2);
    assert!(operators.contains(&(
        "p0",
        keri::ResolvedEdgeOperator::Ni2I,
        keri::OperatorSource::Stated,
        keri::EdgeAuthority::EvidenceOnly,
    )));
    assert!(operators.contains(&(
        "p1",
        keri::ResolvedEdgeOperator::I2I,
        keri::OperatorSource::Stated,
        keri::EdgeAuthority::Delegating,
    )));
    pair.verify(pair_root, &bounded, limits(8, 6))?;

    // One shared parent: only the edge count can exceed a limit here.
    let (triple, triple_root) = fan(3)?;
    let triple_pinned = pinned_schemas(&triple)?;
    let standard = CredentialProfile::standard();
    pinned_graph(
        &triple,
        triple_root,
        &triple_pinned,
        &standard,
        limits(8, 6),
    )?;
    let graph_outcome =
        pinned_graph(&triple, triple_root, &triple_pinned, &bounded, limits(8, 6)).map(drop);
    let root_outcome = triple.verify(triple_root, &bounded, limits(8, 6)).map(drop);
    for outcome in [graph_outcome, root_outcome] {
        assert!(
            matches!(outcome, Err(CredentialVerificationError::ResourceLimit)),
            "{outcome:?}"
        );
    }
    Ok(())
}

// ── 4. Direct IPEX openers ─────────────────────────────────────────────────

const ISSUER: usize = 0;
const HOLDER: usize = 1;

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

fn text(raw: &[u8]) -> Fallible<String> {
    Ok(String::from_utf8(raw.to_vec())?)
}

/// Sign `exn` with `sender` and attach `(path tail, material)` pairs under `e`.
fn framed(exn: &Exn<'_>, sender: &Party, pathed: &[(&str, String)]) -> Fallible<Vec<u8>> {
    let body = exn.serialize()?;
    let signature = sender.signer.sign(body.as_bytes(), 0)?;
    let signatures = ControllerIdxSigs::from_indexed_signatures(&[signature])?;
    let paths = pathed
        .iter()
        .map(|(label, _)| Pather::from_parts(&["e", *label]))
        .collect::<Result<Vec<_>, _>>()?;
    let attachments: Vec<_> = paths
        .iter()
        .zip(pathed)
        .map(|(path, (_, material))| (path, material.as_bytes()))
        .collect();
    Ok(body.frame_v1_with_pathed(&signatures, &attachments)?)
}

fn read(wire: &[u8]) -> Fallible<ExnMessage<'_>> {
    let (message, rest) = ExnMessage::parse(wire, message_limits())?;
    if !rest.is_empty() {
        return Err("EXN remainder".into());
    }
    Ok(message)
}

/// [`framed`] under CESR genus 2.00.
fn framed_v2(exn: &Exn<'_>, sender: &Party, pathed: &[(&str, String)]) -> Fallible<Vec<u8>> {
    let body = exn.serialize()?;
    let signature = sender.signer.sign(body.as_bytes(), 0)?;
    let signatures = ControllerIdxSigs::from_indexed_signatures(&[signature])?;
    let paths = pathed
        .iter()
        .map(|(label, _)| Pather::from_parts(&["e", *label]))
        .collect::<Result<Vec<_>, _>>()?;
    let attachments: Vec<_> = paths
        .iter()
        .zip(pathed)
        .map(|(path, (_, material))| (path, material.as_bytes()))
        .collect();
    Ok(body.frame_v2(&signatures, &attachments)?)
}

fn read_v2(wire: &[u8]) -> Fallible<ExnMessage<'_>> {
    let limits = CesrFrameLimits::new(
        FrameWorkLimits {
            max_body_bytes: 8192,
            max_attachment_bytes: 8192,
            max_attachment_groups: 16,
            max_signatures: 16,
            max_nesting_depth: 4,
        },
        JSON,
    );
    let (message, rest) = ExnMessage::parse_with_genus(wire, limits, CesrVersion::V2)?;
    if !rest.is_empty() {
        return Err("EXN remainder".into());
    }
    Ok(message)
}

/// Issuer and holder states with one credential the issuer may offer or grant.
struct Exchange {
    graph: Graph,
    credential: usize,
}

impl Exchange {
    /// A registry-backed credential issued to the holder.
    fn registered() -> Fallible<Self> {
        let mut graph = Graph::new(3)?;
        let sections = targeted(graph.aid(HOLDER))?;
        let credential = graph.issue(ISSUER, 0, &sections)?;
        Ok(Self { graph, credential })
    }

    /// An untargeted dossier outside any registry.
    fn dossier() -> Fallible<Self> {
        let mut graph = Graph::new(3)?;
        let credential = graph.unregistered(ISSUER, "")?;
        Ok(Self { graph, credential })
    }

    fn node(&self) -> &Node {
        &self.graph.nodes[self.credential]
    }

    fn party(&self, index: usize) -> &Party {
        &self.graph.parties[index]
    }

    /// The honest signature material over the embedded credential.
    fn acdc_proof(&self) -> Fallible<(&'static str, String)> {
        let signer = &self.party(ISSUER).signer;
        Ok(("acdc", signer.material(self.node().raw.as_bytes())?))
    }

    fn iss_proof(&self) -> Fallible<(&'static str, String)> {
        let signer = &self.party(ISSUER).signer;
        Ok(("iss", signer.material(&self.node().iss)?))
    }

    fn offer(&self, pathed: &[(&str, String)]) -> Fallible<Vec<u8>> {
        let exn = Exn::ipex_offer(
            self.graph.aid(ISSUER),
            DT,
            "offer",
            &sad(&self.node().raw),
            None,
            JSON,
        )?;
        framed(&exn, self.party(ISSUER), pathed)
    }

    /// A grant; `embeds` attaches the issuance TEL event and its KEL anchor.
    fn grant(
        &self,
        embeds: bool,
        prior: Option<&Said<'_>>,
        pathed: &[(&str, String)],
    ) -> Fallible<Vec<u8>> {
        let issuer = self.party(ISSUER);
        let iss = sad(&text(&self.node().iss)?);
        let anc = sad(&text(&issuer.head()?.raw)?);
        let exn = Exn::ipex_grant(
            &issuer.aid,
            DT,
            "grant",
            self.graph.aid(HOLDER),
            &sad(&self.node().raw),
            embeds.then_some(&iss),
            embeds.then_some(&anc),
            prior,
            JSON,
        )?;
        framed(&exn, issuer, pathed)
    }

    /// A signed KERI 2.00 EXN from `sender`, framed in CESR genus 2.00.
    fn keri20(
        &self,
        sender: usize,
        route: &str,
        attributes: &str,
        prior: Option<&Said<'_>>,
    ) -> Fallible<Vec<u8>> {
        let party = self.party(sender);
        let exn = Exn::from_draft(
            &ExnDraft {
                sender: party.aid.clone(),
                receiver: None,
                prior: prior.cloned(),
                datetime: DT,
                route,
                modifiers: "{}",
                attributes,
                revision: ExnRevision::Keri20 { exchange: None },
            },
            JSON,
        )?;
        assert_eq!(exn.protocol(), ProtocolGenusVersion::Keri20);
        framed_v2(&exn, party, &[])
    }

    /// The holder's KERI 2.00 application for this credential's schema.
    fn apply_v2(&self) -> Fallible<Vec<u8>> {
        let attributes = format!(
            r#"{{"m":"please","s":"{}","a":{{}},"i":"{}"}}"#,
            self.graph.schemas[self.node().schema].1,
            qb64(self.graph.aid(ISSUER)),
        );
        self.keri20(HOLDER, "/ipex/apply", &attributes, None)
    }

    /// The issuer's offer. Only a KERI 1.0 body has embeds, and keripy refuses
    /// to build a KERI 2.00 offer or grant, so genus 2.00 frames a 1.0 body.
    fn offer_v2(&self, prior: &Said<'_>) -> Fallible<Vec<u8>> {
        let issuer = self.party(ISSUER);
        let exn = Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad(&self.node().raw),
            Some(prior),
            JSON,
        )?;
        framed_v2(&exn, issuer, &[self.acdc_proof_v2()?])
    }

    fn acdc_proof_v2(&self) -> Fallible<(&'static str, String)> {
        let signer = &self.party(ISSUER).signer;
        Ok(("acdc", signer.material_v2(self.node().raw.as_bytes())?))
    }

    /// Run apply, offer and agree under `profile`, stopping before the grant.
    fn agreed(&self, profile: &CredentialProfile<'_>) -> Fallible<IpexConversation> {
        let (issuer, holder) = (
            self.party(ISSUER).state.view(),
            self.party(HOLDER).state.view(),
        );
        let apply = self.apply_v2()?;
        let mut conversation =
            IpexConversation::begin_with_profile(&read_v2(&apply)?, Some(&holder), profile, JSON)?;
        assert_eq!(conversation.route().route(), "/ipex/apply");
        assert_eq!(conversation.root(), conversation.latest());

        let offer = self.offer_v2(conversation.latest())?;
        conversation.ingest_mut(
            &read_v2(&offer)?,
            &self.evidence(&issuer),
            decision_limits(),
        )?;
        assert_eq!(conversation.route().route(), "/ipex/offer");

        let agree = self.keri20(
            HOLDER,
            "/ipex/agree",
            r#"{"m":"agree"}"#,
            Some(conversation.latest()),
        )?;
        conversation.ingest_mut(
            &read_v2(&agree)?,
            &IpexEvidence::sender(&holder),
            decision_limits(),
        )?;
        assert_eq!(conversation.route().route(), "/ipex/agree");
        Ok(conversation)
    }

    /// Open directly with `wire`, holding every fact the host could accept.
    fn open(
        &self,
        wire: &[u8],
        holder: &Identifier<'_>,
        profile: &CredentialProfile<'_>,
    ) -> Fallible<Result<IpexConversation, IpexDecisionError>> {
        let state = self.party(ISSUER).state.view();
        Ok(IpexConversation::begin_direct(
            &read(wire)?,
            holder,
            &self.evidence(&state),
            profile,
            decision_limits(),
        ))
    }

    fn evidence<'a, 'k>(&'a self, issuer: &'a KeyState<'k>) -> IpexEvidence<'a, 'k> {
        let status = self.node().status.as_ref();
        IpexEvidence {
            sender_state: Some(issuer),
            schema: Some(&self.graph.schemas[self.node().schema].0),
            registry: status.and_then(|_| self.party(ISSUER).registry.as_ref()),
            credential_state: status,
            issuer_state: Some(issuer),
            anchor_state: status.and(Some(issuer)),
            chain: &[],
        }
    }

    /// Run `judge` on [`Self::evidence`] with every other node as its chain.
    fn with_chain<T>(&self, judge: impl FnOnce(&IpexEvidence<'_, '_>) -> T) -> T {
        let states: Vec<_> = self
            .graph
            .parties
            .iter()
            .map(|party| party.state.view())
            .collect();
        let chain: Vec<_> = self
            .graph
            .nodes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != self.credential)
            .map(|(_, node)| ChainCredential {
                said: &node.said,
                evidence: self.graph.evidence(node, &states),
            })
            .collect();
        judge(&IpexEvidence {
            chain: &chain,
            ..self.evidence(&states[ISSUER])
        })
    }

    fn open_standard(&self, wire: &[u8]) -> Fallible<Result<IpexConversation, IpexDecisionError>> {
        self.open(wire, self.graph.aid(HOLDER), &CredentialProfile::standard())
    }

    /// The holder's `admit`, which must close `conversation`.
    fn admit(&self, conversation: &mut IpexConversation) -> Fallible<()> {
        let holder = self.party(HOLDER);
        let state = holder.state.view();
        let evidence = IpexEvidence::sender(&state);
        let respond = |prior: &Said<'_>| -> Fallible<Vec<u8>> {
            let exn = Exn::ipex_admit(&holder.aid, DT, "admit", Some(prior))?;
            framed(&exn, holder, &[])
        };
        let stray = respond(&digest_said(0x7c)?)?;
        assert!(matches!(
            conversation.ingest_mut(&read(&stray)?, &evidence, decision_limits()),
            Err(IpexDecisionError::WrongPrior)
        ));
        let wire = respond(conversation.latest())?;
        conversation.ingest_mut(&read(&wire)?, &evidence, decision_limits())?;
        assert_eq!(conversation.route().route(), "/ipex/admit");
        assert!(conversation.is_terminal());
        let again = respond(conversation.latest())?;
        assert!(matches!(
            conversation.ingest_mut(&read(&again)?, &evidence, decision_limits()),
            Err(IpexDecisionError::Closed)
        ));
        Ok(())
    }
}

#[test]
fn direct_offer_runs_through_agree_grant_and_admit() -> Fallible<()> {
    let exchange = Exchange::registered()?;
    let offer = exchange.offer(&[exchange.acdc_proof()?])?;
    let mut conversation = exchange.open_standard(&offer)??;
    assert_eq!(conversation.route().route(), "/ipex/offer");
    assert_eq!(conversation.root(), conversation.latest());
    assert!(!conversation.is_terminal());

    let holder = exchange.party(HOLDER);
    let holder_state = holder.state.view();
    let agree = framed(
        &Exn::ipex_agree(&holder.aid, DT, "agree", Some(conversation.latest()))?,
        holder,
        &[],
    )?;
    conversation.ingest_mut(
        &read(&agree)?,
        &IpexEvidence::sender(&holder_state),
        decision_limits(),
    )?;
    assert_eq!(conversation.route().route(), "/ipex/agree");

    let issuer_state = exchange.party(ISSUER).state.view();
    let grant = exchange.grant(true, Some(conversation.latest()), &[exchange.acdc_proof()?])?;
    conversation.ingest_mut(
        &read(&grant)?,
        &exchange.evidence(&issuer_state),
        decision_limits(),
    )?;
    assert_eq!(conversation.route().route(), "/ipex/grant");
    exchange.admit(&mut conversation)
}

#[test]
fn direct_registry_grant_accepts_both_pathed_proofs() -> Fallible<()> {
    let exchange = Exchange::registered()?;
    let single = exchange.grant(true, None, &[exchange.acdc_proof()?])?;
    exchange.open_standard(&single)??;

    let grant = exchange.grant(true, None, &[exchange.acdc_proof()?, exchange.iss_proof()?])?;
    let mut conversation = exchange.open_standard(&grant)??;
    assert_eq!(conversation.route().route(), "/ipex/grant");
    exchange.admit(&mut conversation)
}

#[test]
fn direct_grant_rejects_forged_and_transplanted_pathed_proofs() -> Fallible<()> {
    let exchange = Exchange::registered()?;
    let node = exchange.node();
    let (issuer, holder) = (
        &exchange.party(ISSUER).signer,
        &exchange.party(HOLDER).signer,
    );
    let acdc_by_holder = ("acdc", holder.material(node.raw.as_bytes())?);
    let acdc_over_iss = ("acdc", issuer.material(&node.iss)?);
    let iss_by_holder = ("iss", holder.material(&node.iss)?);
    let iss_over_acdc = ("iss", issuer.material(node.raw.as_bytes())?);
    let (acdc, iss) = (exchange.acdc_proof()?, exchange.iss_proof()?);
    for (case, pathed) in [
        (
            "holder signed acdc",
            vec![acdc_by_holder.clone(), iss.clone()],
        ),
        (
            "acdc over iss bytes",
            vec![acdc_over_iss.clone(), iss.clone()],
        ),
        ("transplanted pair", vec![acdc_over_iss, iss_over_acdc]),
        ("holder signed iss", vec![acdc.clone(), iss_by_holder]),
        ("forged twin", vec![acdc, acdc_by_holder]),
    ] {
        let grant = exchange.grant(true, None, &pathed)?;
        let outcome = exchange.open_standard(&grant)?;
        assert!(
            matches!(outcome, Err(IpexDecisionError::InvalidPathedProof)),
            "{case}: {outcome:?}"
        );
    }
    for missing in [vec![], vec![iss]] {
        let grant = exchange.grant(true, None, &missing)?;
        assert!(
            exchange.open_standard(&grant)?.is_err(),
            "{} proofs without e/acdc",
            missing.len()
        );
    }
    Ok(())
}

#[test]
fn direct_dossier_grant_needs_the_optional_registry_profile() -> Fallible<()> {
    let exchange = Exchange::dossier()?;
    let grant = exchange.grant(false, None, &[exchange.acdc_proof()?])?;
    assert!(exchange.open_standard(&grant)?.is_err());

    let holder = exchange.graph.aid(HOLDER);
    let mut conversation = exchange.open(&grant, holder, &registry_optional())??;
    assert_eq!(conversation.route().route(), "/ipex/grant");
    exchange.admit(&mut conversation)
}

#[test]
fn optional_registry_does_not_excuse_missing_issuance_embeds() -> Fallible<()> {
    let exchange = Exchange::registered()?;
    let holder = exchange.graph.aid(HOLDER);
    let complete = exchange.grant(true, None, &[exchange.acdc_proof()?])?;
    exchange.open(&complete, holder, &registry_optional())??;
    let bare = exchange.grant(false, None, &[exchange.acdc_proof()?])?;
    assert!(exchange.open(&bare, holder, &registry_optional())?.is_err());
    Ok(())
}

#[test]
fn direct_opener_binds_the_intended_holder() -> Fallible<()> {
    let exchange = Exchange::registered()?;
    let profile = CredentialProfile::standard();
    let stranger = exchange.graph.aid(2);
    let grant = exchange.grant(true, None, &[exchange.acdc_proof()?])?;
    assert!(matches!(
        exchange.open(&grant, stranger, &profile)?,
        Err(IpexDecisionError::WrongRecipient)
    ));
    // An offer names no recipient, so only the credential's issuee can bind it.
    let offer = exchange.offer(&[exchange.acdc_proof()?])?;
    assert!(exchange.open(&offer, stranger, &profile)?.is_err());
    assert!(
        exchange
            .open(&offer, exchange.graph.aid(ISSUER), &profile)?
            .is_err()
    );
    exchange.open_standard(&offer)??;
    Ok(())
}

#[test]
fn direct_opener_refuses_responses_and_forged_senders() -> Fallible<()> {
    let exchange = Exchange::registered()?;
    let issuer = exchange.party(ISSUER);
    let agree = framed(
        &Exn::ipex_agree(&issuer.aid, DT, "agree", None)?,
        issuer,
        &[],
    )?;
    assert!(exchange.open_standard(&agree)?.is_err());

    let replied = exchange.grant(true, Some(&digest_said(0x7c)?), &[exchange.acdc_proof()?])?;
    assert!(exchange.open_standard(&replied)?.is_err());

    // The holder signs an envelope that names the issuer as its sender.
    let forged = framed(
        &Exn::ipex_offer(
            &issuer.aid,
            DT,
            "offer",
            &sad(&exchange.node().raw),
            None,
            JSON,
        )?,
        exchange.party(HOLDER),
        &[exchange.acdc_proof()?],
    )?;
    assert!(matches!(
        exchange.open_standard(&forged)?,
        Err(IpexDecisionError::Authentication(_))
    ));
    Ok(())
}

#[test]
fn direct_grant_binds_an_undisclosed_issuee_through_its_recipient() -> Fallible<()> {
    let mut graph = Graph::new(3)?;
    let sections = compacted(graph.aid(HOLDER))?;
    let credential = graph.issue(ISSUER, 0, &sections)?;
    let exchange = Exchange { graph, credential };
    let raw = exchange.node().raw.as_bytes();
    assert!(matches!(
        IssueePresence::extract(&Acdc::deserialize(raw, JSON)?)?,
        IssueePresence::Undisclosed
    ));

    let holder = exchange.graph.aid(HOLDER);
    let graduated = CredentialProfile::standard();
    assert_eq!(graduated.schema_disclosure(), SchemaDisclosure::Graduated);
    let grant = exchange.grant(true, None, &[exchange.acdc_proof()?])?;
    assert!(matches!(
        exchange.open(&grant, exchange.graph.aid(2), &graduated)?,
        Err(IpexDecisionError::WrongRecipient)
    ));
    let expanded_only = graduated.with_schema_disclosure(SchemaDisclosure::ExpandedOnly);
    assert!(matches!(
        exchange.open(&grant, holder, &expanded_only)?,
        Err(IpexDecisionError::Credential(
            CredentialVerificationError::Schema(SchemaError::UnsupportedDisclosure)
        ))
    ));
    // Without `u` this offer is no private commitment awaiting a reveal, and it
    // names no recipient, so nothing binds the hidden issuee.
    let offer = exchange.offer(&[exchange.acdc_proof()?])?;
    assert!(matches!(
        exchange.open(&offer, holder, &graduated)?,
        Err(IpexDecisionError::WrongRecipient)
    ));

    let mut conversation = exchange.open(&grant, holder, &graduated)??;
    assert_eq!(conversation.route().route(), "/ipex/grant");
    exchange.admit(&mut conversation)
}

// ── 5. KERI 2.00 and blindable IPEX ────────────────────────────────────────

#[test]
fn opening_profile_governs_the_later_grant() -> Fallible<()> {
    let mut graph = Graph::new(3)?;
    let parent_sections = targeted(graph.aid(ISSUER))?;
    let parent = graph.issue(2, 0, &parent_sections)?;
    let constrained = edge(
        "parent",
        &graph.nodes[parent],
        Some(&graph.schemas[0].1),
        None,
    );
    let sections = format!(
        "{}{}",
        targeted(graph.aid(HOLDER))?,
        edges(Some("I2I"), &[constrained])?
    );
    let credential = graph.issue(ISSUER, 1, &sections)?;
    let exchange = Exchange { graph, credential };
    let states: Vec<_> = exchange
        .graph
        .parties
        .iter()
        .map(|party| party.state.view())
        .collect();
    let node = &exchange.graph.nodes[parent];
    let chain = [ChainCredential {
        said: &node.said,
        evidence: exchange.graph.evidence(node, &states),
    }];
    let evidence = IpexEvidence {
        chain: &chain,
        ..exchange.evidence(&states[ISSUER])
    };

    let standard = CredentialProfile::standard();
    for (profile, accepted) in [
        (standard, true),
        (standard.with_rule_policy(RulePolicy::EmptyOnly), true),
        (CredentialProfile::strict_v1(), false),
    ] {
        let mut conversation = exchange.agreed(&profile)?;
        let grant = exchange.grant(true, Some(conversation.latest()), &[exchange.acdc_proof()?])?;
        let outcome = conversation.ingest_mut(&read(&grant)?, &evidence, decision_limits());
        if accepted {
            outcome?;
            assert_eq!(conversation.route().route(), "/ipex/grant");
        } else {
            assert!(
                matches!(
                    outcome,
                    Err(IpexDecisionError::Credential(
                        CredentialVerificationError::UnsupportedForm
                    ))
                ),
                "{outcome:?}"
            );
            assert_eq!(conversation.route().route(), "/ipex/agree");
        }
    }
    Ok(())
}

/// An exchange over a credential whose blindable registry head is a `bup`.
struct BlindExchange {
    exchange: Exchange,
    registry: BlindableRegistryState,
    opening: BlidAttributeBlock<'static>,
    update: Vec<u8>,
}

impl BlindExchange {
    fn new(state: &str) -> Fallible<Self> {
        let mut world = Blinded::new()?;
        let credential = world.credential()?;
        let opening = world.blind(credential, state)?;
        Ok(Self {
            exchange: Exchange {
                graph: world.graph,
                credential: world.root,
            },
            registry: world.registry,
            opening,
            update: world.latest,
        })
    }

    /// The accepted registry head with its opening, as the host holds them.
    const fn blindable(&self) -> BlindableGrantEvidence<'_> {
        BlindableGrantEvidence {
            registry: &self.registry,
            revealed_block: Some(&self.opening),
        }
    }

    /// Grant evidence naming no V1 registry or credential state.
    fn evidence<'a, 'k>(&'a self, issuer: &'a KeyState<'k>) -> IpexEvidence<'a, 'k> {
        let evidence = self.exchange.evidence(issuer);
        assert!(evidence.registry.is_none());
        assert!(evidence.credential_state.is_none());
        IpexEvidence {
            anchor_state: Some(issuer),
            ..evidence
        }
    }

    /// A grant embedding `update` as `iss` and `anchor` as `anc`, if given.
    fn grant_with(
        &self,
        update: Option<&[u8]>,
        anchor: Option<&[u8]>,
        prior: Option<&Said<'_>>,
    ) -> Fallible<Vec<u8>> {
        let issuer = self.exchange.party(ISSUER);
        let iss = update
            .map(|raw| text(raw).map(|body| sad(&body)))
            .transpose()?;
        let anc = anchor
            .map(|raw| text(raw).map(|body| sad(&body)))
            .transpose()?;
        let exn = Exn::ipex_grant_blindable(
            &issuer.aid,
            DT,
            "grant",
            self.exchange.graph.aid(HOLDER),
            &sad(&self.exchange.node().raw),
            iss.as_ref(),
            anc.as_ref(),
            prior,
            JSON,
        )?;
        framed_v2(&exn, issuer, &[self.exchange.acdc_proof_v2()?])
    }

    /// The grant of the registry head sealed by the issuer's KEL head.
    fn grant(&self, prior: Option<&Said<'_>>) -> Fallible<Vec<u8>> {
        let anchor = &self.exchange.party(ISSUER).head()?.raw;
        self.grant_with(Some(&self.update), Some(anchor), prior)
    }

    /// Open directly with `wire` for `holder`.
    fn open(
        &self,
        wire: &[u8],
        holder: usize,
        blindable: Option<BlindableGrantEvidence<'_>>,
    ) -> Fallible<Result<IpexConversation, IpexDecisionError>> {
        let state = self.exchange.party(ISSUER).state.view();
        Ok(IpexConversation::begin_direct_with_blindable(
            &read_v2(wire)?,
            self.exchange.graph.aid(holder),
            &self.evidence(&state),
            blindable,
            &CredentialProfile::standard(),
            decision_limits(),
        ))
    }
}

#[test]
fn keri20_conversation_carries_a_blindable_grant_to_admission() -> Fallible<()> {
    let world = BlindExchange::new("issued")?;
    let exchange = &world.exchange;
    let (issuer, holder) = (
        exchange.party(ISSUER).state.view(),
        exchange.party(HOLDER).state.view(),
    );
    let sealing = &exchange.party(ISSUER).head()?.parsed;
    assert_eq!(sealing.anchors().len(), 3);
    let evidence = world.evidence(&issuer);
    let mut conversation = exchange.agreed(&CredentialProfile::standard())?;
    let agreed = conversation.clone();

    // A KERI 2.00 body has no `e`, so it can never carry the credential.
    let bare = exchange.keri20(
        ISSUER,
        "/ipex/grant",
        &format!(
            r#"{{"m":"grant","i":"{}"}}"#,
            qb64(exchange.graph.aid(HOLDER))
        ),
        Some(conversation.latest()),
    )?;
    assert!(matches!(
        conversation.ingest_with_blindable_mut(
            &read_v2(&bare)?,
            &evidence,
            Some(world.blindable()),
            decision_limits(),
        ),
        Err(IpexDecisionError::MalformedRoute)
    ));

    let grant = world.grant(Some(conversation.latest()))?;
    let message = read_v2(&grant)?;
    let withheld =
        conversation.ingest_with_blindable_mut(&message, &evidence, None, decision_limits());
    let Err(error) = withheld else {
        return Err("a blindable grant needs its registry evidence".into());
    };
    assert!(
        matches!(error.disposition(), Disposition::Awaiting(_)),
        "{error:?}"
    );
    assert_eq!(conversation, agreed);

    conversation.ingest_with_blindable_mut(
        &message,
        &evidence,
        Some(world.blindable()),
        decision_limits(),
    )?;
    assert_eq!(conversation.route().route(), "/ipex/grant");
    assert_eq!(Some(conversation.latest()), message.exn().said());
    assert_eq!(conversation.root(), agreed.root());

    let admit = exchange.keri20(
        HOLDER,
        "/ipex/admit",
        r#"{"m":"admit"}"#,
        Some(conversation.latest()),
    )?;
    conversation.ingest_with_blindable_mut(
        &read_v2(&admit)?,
        &IpexEvidence::sender(&holder),
        None,
        decision_limits(),
    )?;
    assert_eq!(conversation.route().route(), "/ipex/admit");
    assert!(conversation.is_terminal());
    Ok(())
}

#[test]
fn direct_blindable_grant_opens_a_conversation() -> Fallible<()> {
    let world = BlindExchange::new("issued")?;
    let grant = world.grant(None)?;
    assert!(matches!(
        world.open(&grant, 0, Some(world.blindable()))?,
        Err(IpexDecisionError::WrongRecipient)
    ));
    let Err(withheld) = world.open(&grant, HOLDER, None)? else {
        return Err("a blindable grant needs its registry evidence".into());
    };
    assert!(
        matches!(withheld.disposition(), Disposition::Awaiting(_)),
        "{withheld:?}"
    );

    let mut conversation = world.open(&grant, HOLDER, Some(world.blindable()))??;
    assert_eq!(conversation.route().route(), "/ipex/grant");
    assert_eq!(conversation.root(), conversation.latest());
    world.exchange.admit(&mut conversation)
}

#[test]
fn blindable_grant_needs_an_anchor_sealing_its_own_update() -> Fallible<()> {
    let honest = BlindExchange::new("issued")?;
    let registry = honest.registry.id().clone();
    let (sn, said) = (honest.registry.sn(), honest.registry.latest().clone());
    let other = digest_said(0x7b)?;
    let credential = said_of(&honest.exchange.node().said)?;
    let next = Number::new(sn.value().checked_add(1).ok_or("sn")?);
    for (case, seals, sealed_update) in [
        (
            "honest reseal",
            vec![event_seal(&registry, sn, &said)],
            true,
        ),
        (
            "another update",
            vec![event_seal(&registry, sn, &other)],
            false,
        ),
        (
            "another registry",
            vec![event_seal(&other, sn, &said)],
            false,
        ),
        (
            "credential in place of registry",
            vec![event_seal(&credential, sn, &said)],
            false,
        ),
        (
            "another sequence number",
            vec![event_seal(&registry, next, &said)],
            false,
        ),
        ("bare digest", vec![Seal::Digest { d: said.clone() }], false),
        (
            "halves of a seal",
            vec![
                event_seal(&registry, sn, &other),
                event_seal(&other, sn, &said),
            ],
            false,
        ),
        ("no seal", vec![], false),
    ] {
        let mut world = BlindExchange::new("issued")?;
        world.exchange.graph.parties[ISSUER].anchor_all(seals)?;

        let direct = world.open(&world.grant(None)?, HOLDER, Some(world.blindable()))?;
        let mut conversation = world.exchange.agreed(&CredentialProfile::standard())?;
        let grant = world.grant(Some(conversation.latest()))?;
        let issuer = world.exchange.party(ISSUER).state.view();
        let answered = conversation.ingest_with_blindable_mut(
            &read_v2(&grant)?,
            &world.evidence(&issuer),
            Some(world.blindable()),
            decision_limits(),
        );
        if sealed_update {
            direct?;
            answered?;
        } else {
            assert!(
                matches!(direct, Err(IpexDecisionError::AnchorMismatch)),
                "{case}: {direct:?}"
            );
            assert!(
                matches!(answered, Err(IpexDecisionError::AnchorMismatch)),
                "{case}: {answered:?}"
            );
            assert_eq!(conversation.route().route(), "/ipex/agree", "{case}");
        }
    }
    Ok(())
}

#[test]
fn blindable_grant_anchor_must_be_the_accepted_issuer_event() -> Fallible<()> {
    let mut world = BlindExchange::new("issued")?;
    let sealing = world.exchange.party(ISSUER).head()?.raw.clone();
    let unrelated = digest_said(0x7a)?;
    world.exchange.graph.parties[ISSUER].anchor(&unrelated, Number::new(0), &unrelated)?;
    // `anc` does seal the update, but the host accepted another coordinate.
    let grant = world.grant_with(Some(&world.update), Some(&sealing), None)?;
    let outcome = world.open(&grant, HOLDER, Some(world.blindable()))?;
    assert!(
        matches!(outcome, Err(IpexDecisionError::AnchorMismatch)),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn grant_anchor_forked_at_the_accepted_sequence_number_is_refused() -> Fallible<()> {
    let mut registered = Exchange::registered()?;
    let honest = registered.grant(true, None, &[registered.acdc_proof()?])?;
    registered.open_standard(&honest)??;
    registered.graph.parties[ISSUER].fork_head()?;
    let forked = registered.grant(true, None, &[registered.acdc_proof()?])?;
    let registered_outcome = registered.open_standard(&forked)?;
    assert!(
        matches!(registered_outcome, Err(IpexDecisionError::AnchorMismatch)),
        "V1 registry: {registered_outcome:?}"
    );

    let mut blinded = BlindExchange::new("issued")?;
    blinded.open(&blinded.grant(None)?, HOLDER, Some(blinded.blindable()))??;
    blinded.exchange.graph.parties[ISSUER].fork_head()?;
    let blinded_outcome = blinded.open(&blinded.grant(None)?, HOLDER, Some(blinded.blindable()))?;
    assert!(
        matches!(blinded_outcome, Err(IpexDecisionError::AnchorMismatch)),
        "blindable registry: {blinded_outcome:?}"
    );
    Ok(())
}

#[test]
fn blindable_grant_needs_both_issuance_embeds() -> Fallible<()> {
    let world = BlindExchange::new("issued")?;
    let anchor = world.exchange.party(ISSUER).head()?.raw.as_slice();
    let update = world.update.as_slice();
    for (iss, anc) in [(None, None), (Some(update), None), (None, Some(anchor))] {
        let grant = world.grant_with(iss, anc, None)?;
        let outcome = world.open(&grant, HOLDER, Some(world.blindable()))?;
        assert!(
            matches!(outcome, Err(IpexDecisionError::IncompleteGrant)),
            "iss {}, anc {}: {outcome:?}",
            iss.is_some(),
            anc.is_some()
        );
    }
    Ok(())
}

#[test]
fn blindable_grant_must_embed_the_accepted_registry_head() -> Fallible<()> {
    let mut world = BlindExchange::new("issued")?;
    // A rival update at the head's own coordinate, sealed beside the real one.
    let rival = BlindedStateUpdateBuilder::new(
        world.registry.id().clone(),
        world.registry.sn().value(),
        world.registry.id().clone(),
        DT,
        digest_said(0x7e)?,
    )
    .build()?;
    let (id, sn) = (world.registry.id().clone(), world.registry.sn());
    let head = world.registry.latest().clone();
    let rival_said = rival.said().clone().into_static();
    world.exchange.graph.parties[ISSUER].anchor_all(vec![
        event_seal(&id, sn, &head),
        event_seal(&id, sn, &rival_said),
    ])?;
    world.open(&world.grant(None)?, HOLDER, Some(world.blindable()))??;
    let anchor = &world.exchange.party(ISSUER).head()?.raw;
    let grant = world.grant_with(Some(rival.as_bytes()), Some(anchor), None)?;
    let outcome = world.open(&grant, HOLDER, Some(world.blindable()))?;
    assert!(
        matches!(outcome, Err(IpexDecisionError::IssuanceMismatch)),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn blindable_grant_of_a_revoked_or_unopened_credential_is_refused() -> Fallible<()> {
    let revoked = BlindExchange::new("revoked")?;
    let outcome = revoked.open(&revoked.grant(None)?, HOLDER, Some(revoked.blindable()))?;
    assert!(
        matches!(
            outcome,
            Err(IpexDecisionError::Credential(
                CredentialVerificationError::Status(CredentialError::Revoked)
            ))
        ),
        "{outcome:?}"
    );

    let issued = BlindExchange::new("issued")?;
    let grant = issued.grant(None)?;
    let mut forged = issued.opening.clone();
    forged.uuid = salty_blinder(0x33)?;
    for revealed_block in [None, Some(&forged)] {
        let unopened = BlindableGrantEvidence {
            registry: &issued.registry,
            revealed_block,
        };
        let refused = issued.open(&grant, HOLDER, Some(unopened))?;
        assert!(
            matches!(
                refused,
                Err(IpexDecisionError::Credential(
                    CredentialVerificationError::Status(_)
                ))
            ),
            "{refused:?}"
        );
    }
    Ok(())
}

// ── 6. Graduated disclosure ────────────────────────────────────────────────

/// How a negotiation reaches its offer.
#[derive(Debug, Clone, Copy)]
enum Opening {
    Application,
    DirectOffer,
}

const OPENINGS: [Opening; 2] = [Opening::Application, Opening::DirectOffer];
const SECTIONS: [&str; 3] = ["a", "e", "r"];

/// The wording of one private credential, whose every field an offer commits to.
#[derive(Clone)]
struct Wording {
    /// Top-level `u` as spelled on the wire.
    blinder: String,
    /// `a.u` as spelled on the wire, or `None` to leave the member out.
    subject_blinder: Option<String>,
    issuee: usize,
    lei: &'static str,
    edge_label: &'static str,
    disclaimer: &'static str,
}

impl Wording {
    fn private() -> Fallible<Self> {
        Ok(Self {
            blinder: salty_blinder(0x61)?.to_qb64(),
            subject_blinder: Some(salty_blinder(0x62)?.to_qb64()),
            issuee: HOLDER,
            lei: "5493001KJTIIGC8Y1R12",
            edge_label: "parent",
            disclaimer: "Valid vLEI",
        })
    }

    /// The sealed `a`, `e` and `r` blocks, in that order.
    fn blocks(&self, graph: &Graph, parent: &Node) -> Fallible<[String; 3]> {
        let subject_blinder = self
            .subject_blinder
            .as_ref()
            .map_or_else(String::new, |text| format!(r#""u":"{text}","#));
        let attributes = format!(
            r#"{{"d":"{PLACEHOLDER}",{subject_blinder}"i":"{}","LEI":"{}"}}"#,
            qb64(graph.aid(self.issuee)),
            self.lei,
        );
        let parent_schema = Some(graph.schemas[parent.schema].1.as_str());
        let edges = format!(
            r#"{{"d":"{PLACEHOLDER}",{}}}"#,
            edge(self.edge_label, parent, parent_schema, Some("I2I")),
        );
        let rules = format!(
            r#"{{"d":"{PLACEHOLDER}","usageDisclaimer":{{"l":"{}"}}}}"#,
            self.disclaimer,
        );
        Ok([
            sealed("d", &attributes)?,
            sealed("d", &edges)?,
            sealed("d", &rules)?,
        ])
    }

    /// The whole body, with the sections named in `compact` reduced to SAIDs.
    fn body(&self, graph: &Graph, parent: &Node, compact: &[&str]) -> Fallible<String> {
        let sections = SECTIONS
            .iter()
            .zip(self.blocks(graph, parent)?)
            .map(|(label, block)| {
                Ok(if compact.contains(label) {
                    format!(r#","{label}":"{}""#, slot(&block, "d")?)
                } else {
                    format!(r#","{label}":{block}"#)
                })
            })
            .collect::<Fallible<String>>()?;
        sealed(
            "d",
            &format!(
                r#"{{"v":"ACDC10JSON000000_","d":"{PLACEHOLDER}","u":"{}","i":"{}","ri":"{}","s":"{}"{sections}}}"#,
                self.blinder,
                qb64(graph.aid(ISSUER)),
                graph.parties[ISSUER].registry()?.id().to_qb64(),
                graph.schemas[1].1,
            ),
        )
    }
}

/// A compact offer beside the credential its issuer really issued and grants.
struct Reveal {
    exchange: Exchange,
    offered: String,
}

impl Reveal {
    fn new(offered: &Wording, granted: &Wording, still_compact: &[&str]) -> Fallible<Self> {
        let mut graph = Graph::new(3)?;
        let to_issuer = targeted(graph.aid(ISSUER))?;
        let parent = graph.issue(2, 0, &to_issuer)?;
        let offer = offered.body(&graph, &graph.nodes[parent], &SECTIONS)?;
        let raw = granted.body(&graph, &graph.nodes[parent], still_compact)?;
        let credential = graph.issue_body(ISSUER, 1, raw)?;
        Ok(Self {
            exchange: Exchange { graph, credential },
            offered: offer,
        })
    }

    fn offered_said(&self) -> Fallible<Said<'static>> {
        said_of(&slot(&self.offered, "d")?)
    }

    fn assert_standing(
        &self,
        conversation: &IpexConversation,
        credential: Option<&Said<'static>>,
        last_sender: usize,
    ) {
        let graph = &self.exchange.graph;
        assert_eq!(conversation.applicant(), graph.aid(HOLDER));
        assert_eq!(conversation.issuer(), graph.aid(ISSUER));
        assert_eq!(conversation.schema().to_qb64(), graph.schemas[1].1);
        assert_eq!(conversation.offered_credential(), credential);
        assert_eq!(conversation.last_sender(), graph.aid(last_sender));
    }

    fn offer(&self, prior: Option<&Said<'_>>) -> Fallible<Vec<u8>> {
        let issuer = self.exchange.party(ISSUER);
        let exn = Exn::ipex_offer(&issuer.aid, DT, "offer", &sad(&self.offered), prior, JSON)?;
        let proof = issuer.signer.material(self.offered.as_bytes())?;
        framed(&exn, issuer, &[("acdc", proof)])
    }

    /// Negotiate the compact offer up to its accepted `agree`.
    fn agreed(&self, opening: Opening) -> Fallible<IpexConversation> {
        let holder = self.exchange.party(HOLDER);
        let holder_state = holder.state.view();
        let profile = CredentialProfile::standard();
        let mut conversation = match opening {
            Opening::Application => {
                let exn = Exn::ipex_apply(
                    &holder.aid,
                    DT,
                    "apply",
                    &said_of(&self.exchange.graph.schemas[1].1)?,
                    &sad("{}"),
                    self.exchange.graph.aid(ISSUER),
                )?;
                let apply = framed(&exn, holder, &[])?;
                let mut applied = IpexConversation::begin_with_profile(
                    &read(&apply)?,
                    Some(&holder_state),
                    &profile,
                    JSON,
                )?;
                self.assert_standing(&applied, None, HOLDER);
                let offer = self.offer(Some(applied.latest()))?;
                let message = read(&offer)?;
                self.exchange.with_chain(|evidence| {
                    applied.ingest_mut(&message, evidence, decision_limits())
                })?;
                applied
            }
            Opening::DirectOffer => {
                let offer = self.offer(None)?;
                let message = read(&offer)?;
                self.exchange.with_chain(|evidence| {
                    IpexConversation::begin_direct(
                        &message,
                        &holder.aid,
                        evidence,
                        &profile,
                        decision_limits(),
                    )
                })?
            }
        };
        let offered = self.offered_said()?;
        assert_eq!(conversation.route().route(), "/ipex/offer");
        self.assert_standing(&conversation, Some(&offered), ISSUER);

        let agree = framed(
            &Exn::ipex_agree(&holder.aid, DT, "agree", Some(conversation.latest()))?,
            holder,
            &[],
        )?;
        conversation.ingest_mut(
            &read(&agree)?,
            &IpexEvidence::sender(&holder_state),
            decision_limits(),
        )?;
        assert_eq!(conversation.route().route(), "/ipex/agree");
        self.assert_standing(&conversation, Some(&offered), HOLDER);
        Ok(conversation)
    }

    /// Answer `conversation` with the issued credential and all its evidence.
    fn grant(
        &self,
        conversation: &mut IpexConversation,
    ) -> Fallible<Result<(), IpexDecisionError>> {
        let proof = self.exchange.acdc_proof()?;
        let wire = self
            .exchange
            .grant(true, Some(conversation.latest()), &[proof])?;
        let message = read(&wire)?;
        Ok(self
            .exchange
            .with_chain(|evidence| conversation.ingest_mut(&message, evidence, decision_limits())))
    }

    /// Open with the same grant, where no earlier offer can contradict it.
    fn grant_directly(&self) -> Fallible<Result<IpexConversation, IpexDecisionError>> {
        let wire = self
            .exchange
            .grant(true, None, &[self.exchange.acdc_proof()?])?;
        let message = read(&wire)?;
        Ok(self.exchange.with_chain(|evidence| {
            IpexConversation::begin_direct(
                &message,
                self.exchange.graph.aid(HOLDER),
                evidence,
                &CredentialProfile::standard(),
                decision_limits(),
            )
        }))
    }

    /// The agreed offer must refuse this grant and keep its exact state.
    fn assert_grant_refused(&self, case: &str) -> Fallible<()> {
        for opening in OPENINGS {
            let mut conversation = self.agreed(opening)?;
            let agreed = conversation.clone();
            let outcome = self.grant(&mut conversation)?;
            assert!(
                matches!(outcome, Err(IpexDecisionError::WrongCredential)),
                "{case}, {opening:?}: {outcome:?}"
            );
            assert_eq!(conversation, agreed, "{case}, {opening:?}");
        }
        Ok(())
    }
}

/// `granted` stands on its own, so only the agreed offer can refuse it.
fn assert_contradicts_offer(case: &str, offered: &Wording, granted: &Wording) -> Fallible<()> {
    let reveal = Reveal::new(offered, granted, &[])?;
    let alone = reveal.grant_directly()?.map(drop);
    assert!(alone.is_ok(), "{case} on its own: {alone:?}");
    reveal.assert_grant_refused(case)
}

#[test]
fn honest_reveal_of_a_compact_offer_runs_to_admission() -> Fallible<()> {
    let private = Wording::private()?;
    for opening in OPENINGS {
        for still_compact in [&[][..], &["r"]] {
            let reveal = Reveal::new(&private, &private, still_compact)?;
            let offered = reveal.offered_said()?;
            // Each disclosure form has its own SAID, so equality cannot bind them.
            assert_ne!(reveal.exchange.node().said, offered.to_qb64());

            let mut conversation = reveal.agreed(opening)?;
            reveal.grant(&mut conversation)??;
            assert_eq!(conversation.route().route(), "/ipex/grant");
            reveal.assert_standing(&conversation, Some(&offered), ISSUER);
            reveal.exchange.admit(&mut conversation)?;
            reveal.assert_standing(&conversation, Some(&offered), HOLDER);
        }
    }
    Ok(())
}

#[test]
fn direct_grant_accessors_name_the_granted_credential() -> Fallible<()> {
    let private = Wording::private()?;
    let reveal = Reveal::new(&private, &private, &[])?;
    let conversation = reveal.grant_directly()??;
    let granted = said_of(&reveal.exchange.node().said)?;
    reveal.assert_standing(&conversation, Some(&granted), ISSUER);
    Ok(())
}

#[test]
fn bait_and_switch_reveal_is_refused() -> Fallible<()> {
    let private = Wording::private()?;
    for (case, swapped) in [
        (
            "attribute",
            Wording {
                lei: "5493001KJTIIGC8Y1R13",
                ..private.clone()
            },
        ),
        (
            "edge label",
            Wording {
                edge_label: "parenu",
                ..private.clone()
            },
        ),
        (
            "rule",
            Wording {
                disclaimer: "Valid vLEJ",
                ..private.clone()
            },
        ),
        (
            "top-level blinder",
            Wording {
                blinder: salty_blinder(0x63)?.to_qb64(),
                ..private.clone()
            },
        ),
        (
            "subject blinder",
            Wording {
                subject_blinder: Some(salty_blinder(0x64)?.to_qb64()),
                ..private.clone()
            },
        ),
    ] {
        assert_contradicts_offer(case, &private, &swapped)?;
    }
    Ok(())
}

#[test]
fn revealed_attributes_without_a_salty_blinder_are_refused() -> Fallible<()> {
    // The offer commits to this exact block, so every SAID still matches.
    for (case, subject_blinder) in [
        ("absent", None),
        ("empty", Some(String::new())),
        ("empty as qb64", Some("1AAP".to_owned())),
    ] {
        let guessable = Wording {
            subject_blinder,
            ..Wording::private()?
        };
        assert_contradicts_offer(case, &guessable, &guessable)?;
    }
    Ok(())
}

#[test]
fn metadata_offer_cannot_be_revealed_as_a_salty_credential() -> Fallible<()> {
    let private = Wording::private()?;
    let metadata = Wording {
        blinder: String::new(),
        ..private.clone()
    };
    assert_contradicts_offer("metadata", &metadata, &private)?;

    // A metadata credential previews an offer, so no grant may ever carry one.
    let regrant = |wording: &Wording, compact: &[&str]| -> Fallible<Reveal> {
        let reveal = Reveal::new(wording, wording, compact)?;
        Ok(Reveal {
            offered: reveal.exchange.node().raw.clone(),
            ..reveal
        })
    };
    // Each salty twin is granted, so only the empty blinder can refuse it.
    for (case, salty, blank) in [
        (
            "metadata expanded from its offer",
            Reveal::new(&private, &private, &[])?,
            Reveal::new(&metadata, &metadata, &[])?,
        ),
        (
            "metadata granted exactly as offered",
            regrant(&private, &["a", "r"])?,
            regrant(&metadata, &["a", "r"])?,
        ),
    ] {
        for opening in OPENINGS {
            salty.grant(&mut salty.agreed(opening)?)??;
        }
        salty.grant_directly()??;
        blank.assert_grant_refused(case)?;
        assert_metadata_refused_directly(case, &blank)?;
    }
    // Compact edges never verify, yet the empty blinder is still the reason.
    let unexpanded = regrant(&metadata, &SECTIONS)?;
    assert_eq!(
        unexpanded.offered_said()?.to_qb64(),
        unexpanded.exchange.node().said
    );
    unexpanded.assert_grant_refused("fully compact metadata")?;
    assert_metadata_refused_directly("fully compact metadata", &unexpanded)
}

fn assert_metadata_refused_directly(case: &str, blank: &Reveal) -> Fallible<()> {
    let direct = blank.grant_directly()?.map(drop);
    assert!(
        matches!(direct, Err(IpexDecisionError::WrongCredential)),
        "{case}, direct: {direct:?}"
    );
    Ok(())
}

#[test]
fn revealed_issuee_must_be_the_applicant() -> Fallible<()> {
    let misissued = Wording {
        issuee: 2,
        ..Wording::private()?
    };
    Reveal::new(&misissued, &misissued, &[])?.assert_grant_refused("issued to a stranger")
}

#[test]
fn opening_edge_budget_governs_the_later_grant() -> Fallible<()> {
    let (graph, credential) = fan(3)?;
    let exchange = Exchange { graph, credential };
    let standard = CredentialProfile::standard();
    for (budget, accepted) in [(3, true), (2, false)] {
        let mut conversation = exchange.agreed(&standard.with_max_edges_per_credential(budget))?;
        let grant = exchange.grant(true, Some(conversation.latest()), &[exchange.acdc_proof()?])?;
        let message = read(&grant)?;
        let outcome = exchange
            .with_chain(|evidence| conversation.ingest_mut(&message, evidence, decision_limits()));
        if accepted {
            outcome?;
        } else {
            assert!(
                matches!(
                    outcome,
                    Err(IpexDecisionError::Credential(
                        CredentialVerificationError::ResourceLimit
                    ))
                ),
                "{outcome:?}"
            );
        }
    }
    Ok(())
}
