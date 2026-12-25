//! Bounded `#![no_std]` + `alloc` V1 ACDC verification.
//!
//! Validates exact credential bytes against host-accepted KEL/TEL evidence.
//! Retrieval and durable acceptance belong to the host.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::DigestCode;
use keri_codec::{
    CredentialSchema, EdgeOperator, JsonLimits, JsonObjectView, JsonValueView, SadCodes,
    SchemaDisclosure, SchemaError,
};
use keri_events::acdc::{Acdc, AcdcField};
use keri_events::{BlidAttributeBlock, Identifier, Said, TransactionState};

use crate::blindable_registry::{BlindableRegistryState, RegistryHeadState};
use crate::credential::{CredentialError, CredentialVerifier};
use crate::delegation::VerifiedDelegation;
use crate::error::{Disposition, EvidenceKind};
use crate::registry::{CredentialState, RegistryState};
use crate::state::KeyState;

mod graph;
pub use graph::{IssueePresence, VerifiedCredentialGraph, VerifiedGraphEdge, VerifiedGraphNode};

/// Registry-backing policy for [`CredentialProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRequirement {
    /// Every credential in the graph must name a governing `ri` registry SAID
    /// and supply accepted TEL or blindable registry status.
    Required,
    /// Unregistered Dossiers (`ri` absent) require only accepted issuer KEL
    /// state; credentials that do name `ri` must still supply matching registry
    /// status.
    Optional,
}

/// `DI2I` delegated-issuer operator support for [`CredentialProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Di2iSupport<'a> {
    /// `DI2I` edges are rejected with
    /// [`CredentialVerificationError::UnsupportedOperator`].
    Unsupported,
    /// `DI2I` edges verify against host-supplied [`VerifiedDelegation`] links
    /// up to `max_delegation_depth` hops.
    Verified {
        /// Accepted single-hop `delegate -> delegator` links.
        delegations: &'a [VerifiedDelegation],
        /// Maximum number of delegation hops allowed (`1..=max_delegation_depth`).
        max_delegation_depth: usize,
    },
}

/// Edge-section (`e`) verification policy for [`CredentialProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgePolicy {
    /// Conservative V1 edge policy: accepts both legacy unsealed `"d": ""`
    /// and [`SadCodes`]-verified non-empty `"d"` on inline `e`, while
    /// forbidding top-level `e.o` and per-edge `e.*.s` schema constraints.
    StrictV1,
    /// Standard ACDC edge policy: requires inline `e.d` to carry a non-empty
    /// verified SAID (`"d": ""` is rejected as
    /// [`CredentialVerificationError::UnsupportedForm`]) and enables top-level
    /// `e.o` and per-edge `e.*.s` schema constraints.
    Standard,
}

/// Rule-section (`r`) verification policy for [`CredentialProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulePolicy {
    /// `r` must be absent or an empty `{}` inline map (`strict_v1`).
    EmptyOnly,
    /// `r` may be absent, compacted under graduated disclosure, or a `SAIDified`
    /// inline rule map whose own `d` and every nested clause `d` verify.
    Saidified,
}

/// Verification policy governing disclosure, registry requirement, `DI2I`
/// delegation evidence, `e` edges, per-credential edge fan-out, and `r` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialProfile<'a> {
    schema_disclosure: SchemaDisclosure,
    registry_requirement: RegistryRequirement,
    di2i: Di2iSupport<'a>,
    edge_policy: EdgePolicy,
    rule_policy: RulePolicy,
    max_edges_per_credential: usize,
}

impl<'a> CredentialProfile<'a> {
    /// Conservative V1 profile used by [`CredentialVerifier::verify`]: expanded
    /// inline attributes only, mandatory registry status, strict V1 edges,
    /// empty/absent rules, and no `DI2I` edges.
    #[must_use]
    pub const fn strict_v1() -> Self {
        Self {
            schema_disclosure: SchemaDisclosure::ExpandedOnly,
            registry_requirement: RegistryRequirement::Required,
            di2i: Di2iSupport::Unsupported,
            edge_policy: EdgePolicy::StrictV1,
            rule_policy: RulePolicy::EmptyOnly,
            max_edges_per_credential: usize::MAX,
        }
    }

    /// Standard ACDC verification profile.
    ///
    /// Enables graduated schema disclosure, mandatory registry status (V1 TEL
    /// or ACDC v2 blindable registry), `SAIDified` edges and rules, and `DI2I`
    /// evaluation (0 delegation links until configured with [`Self::with_di2i`]).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            schema_disclosure: SchemaDisclosure::Graduated,
            registry_requirement: RegistryRequirement::Required,
            di2i: Di2iSupport::Verified {
                delegations: &[],
                max_delegation_depth: 0,
            },
            edge_policy: EdgePolicy::Standard,
            rule_policy: RulePolicy::Saidified,
            max_edges_per_credential: usize::MAX,
        }
    }

    /// Override the schema disclosure policy.
    #[must_use]
    pub const fn with_schema_disclosure(mut self, disclosure: SchemaDisclosure) -> Self {
        self.schema_disclosure = disclosure;
        self
    }

    /// Override the registry requirement policy.
    #[must_use]
    pub const fn with_registry_requirement(mut self, requirement: RegistryRequirement) -> Self {
        self.registry_requirement = requirement;
        self
    }

    /// Override `DI2I` delegation support.
    #[must_use]
    pub const fn with_di2i(mut self, di2i: Di2iSupport<'a>) -> Self {
        self.di2i = di2i;
        self
    }

    /// Override the `e` edge verification policy.
    #[must_use]
    pub const fn with_edge_policy(mut self, edge_policy: EdgePolicy) -> Self {
        self.edge_policy = edge_policy;
        self
    }

    /// Override the `r` rule verification policy.
    #[must_use]
    pub const fn with_rule_policy(mut self, rule_policy: RulePolicy) -> Self {
        self.rule_policy = rule_policy;
        self
    }

    /// Bound the maximum number of outgoing edges allowed on any single
    /// credential in the verified graph.
    #[must_use]
    pub const fn with_max_edges_per_credential(mut self, max_edges: usize) -> Self {
        self.max_edges_per_credential = max_edges;
        self
    }

    /// Selected schema disclosure policy.
    #[must_use]
    pub const fn schema_disclosure(&self) -> SchemaDisclosure {
        self.schema_disclosure
    }

    /// Selected registry requirement.
    #[must_use]
    pub const fn registry_requirement(&self) -> RegistryRequirement {
        self.registry_requirement
    }

    /// Selected `DI2I` support.
    #[must_use]
    pub const fn di2i(&self) -> Di2iSupport<'a> {
        self.di2i
    }

    /// Selected edge verification policy.
    #[must_use]
    pub const fn edge_policy(&self) -> EdgePolicy {
        self.edge_policy
    }

    /// Selected rule verification policy.
    #[must_use]
    pub const fn rule_policy(&self) -> RulePolicy {
        self.rule_policy
    }

    /// Maximum outgoing edges allowed on any single credential.
    #[must_use]
    pub const fn max_edges_per_credential(&self) -> usize {
        self.max_edges_per_credential
    }
}

/// Accepted host evidence for one exact ACDC body. Each state must have been
/// produced by an authenticated KEL/TEL fold and retained with provenance.
#[derive(Clone, Copy)]
pub struct CredentialEvidence<'a, 'k> {
    raw: &'a [u8],
    schema: Option<&'a dyn CredentialSchema>,
    registry: Option<&'a RegistryState>,
    credential_state: Option<&'a CredentialState>,
    issuer_state: Option<&'a KeyState<'k>>,
    blindable_registry: Option<&'a BlindableRegistryState>,
    revealed_block: Option<&'a BlidAttributeBlock<'a>>,
}

impl<'a, 'k> CredentialEvidence<'a, 'k> {
    /// Bind exact bytes to supplied host-accepted evidence. Missing facts may
    /// be `None` and produce an awaiting verdict.
    #[must_use]
    pub const fn from_host_accepted(
        raw: &'a [u8],
        schema: Option<&'a dyn CredentialSchema>,
        registry: Option<&'a RegistryState>,
        credential_state: Option<&'a CredentialState>,
        issuer_state: Option<&'a KeyState<'k>>,
    ) -> Self {
        Self {
            raw,
            schema,
            registry,
            credential_state,
            issuer_state,
            blindable_registry: None,
            revealed_block: None,
        }
    }

    /// Attach accepted ACDC v2 blindable-registry state and an optional
    /// [`BlidAttributeBlock`] opening for a blinded (`bup`) head.
    #[must_use]
    pub const fn with_blindable_registry(
        mut self,
        registry: &'a BlindableRegistryState,
        revealed_block: Option<&'a BlidAttributeBlock<'a>>,
    ) -> Self {
        self.blindable_registry = Some(registry);
        self.revealed_block = revealed_block;
        self
    }
}

/// One supplied chain node under the SAID requested by an `e.*.n` edge.
pub struct ChainCredential<'a, 'k> {
    /// Lookup key used by the host. The verifier compares it with parsed `d`.
    pub said: &'a str,
    /// Exact body and accepted evidence for that node.
    pub evidence: CredentialEvidence<'a, 'k>,
}

/// Work limits for one bounded verification, including all chain nodes.
#[derive(Debug, Clone, Copy)]
pub struct CredentialVerificationLimits {
    /// Canonical JSON field and nesting limits per document.
    pub json: JsonLimits,
    /// Maximum bytes in any credential body or edge/rule block.
    pub max_document_bytes: usize,
    /// Maximum number of distinct credentials visited including the root.
    pub max_nodes: usize,
    /// Maximum chain edges along any path from root to leaf.
    pub max_chain_depth: usize,
}

/// A failed credential validity decision. Only missing host facts are retryable.
#[derive(Debug, thiserror::Error)]
pub enum CredentialVerificationError {
    /// No verified schema was supplied for a credential.
    #[error("credential schema evidence is missing")]
    MissingSchema,
    /// Schema compilation or instance validation failed.
    #[error(transparent)]
    Schema(#[from] SchemaError),
    /// Accepted issuer/registry/TEL evidence failed.
    #[error(transparent)]
    Status(#[from] CredentialError),
    /// A named chain credential has not yet arrived.
    #[error("credential chain node {0} is missing")]
    MissingChain(String),
    /// Host supplied an unrelated body under a requested chain SAID.
    #[error("supplied chain body has a different SAID")]
    ChainClaimMismatch,
    /// Multiple supplied bodies claim the same chain SAID.
    #[error("ambiguous chain evidence for one SAID")]
    AmbiguousChain,
    /// The edge or rule form has no selected verification semantics.
    #[error("unsupported credential edge or nonempty rule form")]
    UnsupportedForm,
    /// Inline attributes carry a malformed `i` issuee field.
    #[error("malformed credential attributes or issuee identifier")]
    MalformedAttribute,
    /// Edge JSON is malformed or names a non-SAID node.
    #[error("malformed credential edge")]
    MalformedEdge,
    /// An edge's `s` schema constraint does not match the target node's schema.
    #[error("chained credential schema SAID contradicts edge constraint")]
    EdgeSchemaMismatch,
    /// DI2I (when disabled) and unknown edge operators are outside the profile.
    #[error("unsupported credential edge operator")]
    UnsupportedOperator,
    /// An issuee-binding edge targets a node whose issuee is undisclosed.
    #[error("chained credential issuee is undisclosed for an issuee-binding edge")]
    UndisclosedIssuee,
    /// A `DI2I` edge lacks a verified delegation chain within the depth bound.
    #[error("DI2I edge lacks a verified delegation chain from the target issuee")]
    UnverifiedDelegation,
    /// An I2I edge does not bind the current issuer to the node's issuee.
    #[error("I2I chain node was not issued to the current issuer")]
    WrongIssuee,
    /// The chain revisits a credential on its current path.
    #[error("credential chain cycle")]
    Cycle,
    /// A caller-selected byte, node, edge, or depth limit was reached.
    #[error("credential verification resource limit exceeded")]
    ResourceLimit,
}

impl CredentialVerificationError {
    /// Host retry class for missing, rather than contradictory, evidence.
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        match self {
            Self::MissingSchema => Disposition::Awaiting(EvidenceKind::CredentialSchema),
            Self::MissingChain(_) => Disposition::Awaiting(EvidenceKind::CredentialChain),
            Self::Status(error) => error.disposition(),
            Self::Schema(_)
            | Self::ChainClaimMismatch
            | Self::AmbiguousChain
            | Self::UnsupportedForm
            | Self::MalformedAttribute
            | Self::MalformedEdge
            | Self::EdgeSchemaMismatch
            | Self::UnsupportedOperator
            | Self::UndisclosedIssuee
            | Self::UnverifiedDelegation
            | Self::WrongIssuee
            | Self::Cycle
            | Self::ResourceLimit => Disposition::Terminal,
        }
    }
}

impl CredentialVerifier {
    /// Validate schema fit, issuer/registry/TEL status and selected I2I/NI2I
    /// chains under [`CredentialProfile::strict_v1`].
    ///
    /// # Errors
    ///
    /// Missing host evidence awaits retry. Invalid or unsupported supplied
    /// evidence is terminal.
    pub fn verify<'a, 'k>(
        root: &CredentialEvidence<'a, 'k>,
        chain: &[ChainCredential<'a, 'k>],
        limits: CredentialVerificationLimits,
    ) -> Result<Acdc<'static>, CredentialVerificationError> {
        Self::verify_with_profile(root, chain, &CredentialProfile::strict_v1(), limits)
    }

    /// Validate schema fit, issuer/registry status, rule integrity, and
    /// DAG/diamond credential chains under `profile` and `limits`.
    ///
    /// # Errors
    ///
    /// Missing host evidence awaits retry; contradictory, malformed, cycle, or
    /// resource-limit violations are terminal.
    pub fn verify_with_profile<'a, 'k>(
        root: &CredentialEvidence<'a, 'k>,
        chain: &[ChainCredential<'a, 'k>],
        profile: &CredentialProfile<'_>,
        limits: CredentialVerificationLimits,
    ) -> Result<Acdc<'static>, CredentialVerificationError> {
        let verified = Self::verify_graph_with_profile(root, chain, profile, limits)?;
        Ok(verified.into_root())
    }

    /// Validate the credential graph rooted at `root` under `profile` and
    /// `limits` and return the materialized [`VerifiedCredentialGraph`] holding
    /// every distinct verified node (including the root) once.
    ///
    /// # Errors
    ///
    /// Missing host evidence awaits retry; contradictory, malformed, cycle, or
    /// resource-limit violations are terminal.
    pub fn verify_graph_with_profile<'a, 'k>(
        root: &CredentialEvidence<'a, 'k>,
        chain: &[ChainCredential<'a, 'k>],
        profile: &CredentialProfile<'_>,
        limits: CredentialVerificationLimits,
    ) -> Result<VerifiedCredentialGraph, CredentialVerificationError> {
        if limits.max_document_bytes > 1_048_576
            || limits.max_chain_depth > 64
            || limits.max_nodes == 0
            || limits.max_nodes > 1024
            || chain.len() > 1024
        {
            return Err(CredentialVerificationError::ResourceLimit);
        }
        let mut walk = VerificationWalk {
            chain,
            profile,
            limits,
            path: Vec::new(),
            visited: 0,
            memo: BTreeMap::new(),
            verified_nodes: Vec::new(),
        };
        let verified_root = walk.node(root, 0, None)?;
        Ok(VerifiedCredentialGraph {
            root: verified_root.credential,
            nodes: walk.verified_nodes,
        })
    }
}

#[derive(Clone)]
struct VerifiedNodeFacts {
    schema_said: Said<'static>,
    issuee: IssueePresence,
    max_subtree_depth: usize,
}

struct VerifiedNode {
    credential: Acdc<'static>,
    facts: VerifiedNodeFacts,
}

struct EdgesWalkOutcome {
    max_subtree_depth: usize,
    edges: Vec<VerifiedGraphEdge>,
}

struct VerificationWalk<'a, 'k, 'c, 'p> {
    chain: &'c [ChainCredential<'a, 'k>],
    profile: &'p CredentialProfile<'p>,
    limits: CredentialVerificationLimits,
    path: Vec<String>,
    visited: usize,
    memo: BTreeMap<String, VerifiedNodeFacts>,
    verified_nodes: Vec<VerifiedGraphNode>,
}

impl<'a, 'k> VerificationWalk<'a, 'k, '_, '_> {
    fn node(
        &mut self,
        evidence: &CredentialEvidence<'a, 'k>,
        depth: usize,
        claimed_said: Option<&str>,
    ) -> Result<VerifiedNode, CredentialVerificationError> {
        if depth > self.limits.max_chain_depth
            || self.visited >= self.limits.max_nodes
            || evidence.raw.len() > self.limits.max_document_bytes
        {
            return Err(CredentialVerificationError::ResourceLimit);
        }
        self.visited += 1;
        let schema = evidence
            .schema
            .ok_or(CredentialVerificationError::MissingSchema)?;
        let credential = schema.validate_credential_with_disclosure(
            evidence.raw,
            self.profile.schema_disclosure,
            self.limits.json,
        )?;
        let said_qb64 = credential.said().to_qb64();
        if claimed_said.is_some_and(|claim| claim != said_qb64) {
            return Err(CredentialVerificationError::ChainClaimMismatch);
        }
        if self.path.contains(&said_qb64) {
            return Err(CredentialVerificationError::Cycle);
        }
        let issuee = IssueePresence::extract(&credential)?;
        check_rules(&credential, self.profile, self.limits)?;
        check_status(&credential, evidence, self.profile.registry_requirement)?;
        let AcdcField::Said(schema_said) = credential.schema() else {
            return Err(CredentialVerificationError::Schema(
                SchemaError::UnsupportedSchemaForm,
            ));
        };
        let schema_said_owned = schema_said.clone().into_static();

        self.path.push(said_qb64.clone());
        let subtree_outcome = self.edges(&credential, depth);
        self.path.pop();
        let EdgesWalkOutcome {
            max_subtree_depth,
            edges,
        } = subtree_outcome?;

        let facts = VerifiedNodeFacts {
            schema_said: schema_said_owned.clone(),
            issuee: issuee.clone(),
            max_subtree_depth,
        };
        self.memo.insert(said_qb64, facts.clone());
        self.verified_nodes.push(VerifiedGraphNode {
            said: credential.said().clone().into_static(),
            credential: credential.clone(),
            schema_said: schema_said_owned,
            issuee,
            edges,
        });
        Ok(VerifiedNode { credential, facts })
    }

    fn edges(
        &mut self,
        credential: &Acdc<'_>,
        depth: usize,
    ) -> Result<EdgesWalkOutcome, CredentialVerificationError> {
        let Some(edges_field) = credential.edges() else {
            return Ok(EdgesWalkOutcome {
                max_subtree_depth: 0,
                edges: Vec::new(),
            });
        };
        let AcdcField::Block(block) = edges_field else {
            return Err(CredentialVerificationError::UnsupportedForm);
        };
        if block.payload().len() > self.limits.max_document_bytes {
            return Err(CredentialVerificationError::ResourceLimit);
        }
        let map = JsonObjectView::parse(block.payload().as_bytes(), self.limits.json)
            .map_err(|_| CredentialVerificationError::MalformedEdge)?;

        let Some(d_str) = map.get("d").and_then(JsonValueView::as_str) else {
            return Err(CredentialVerificationError::UnsupportedForm);
        };
        if self.profile.edge_policy == EdgePolicy::Standard && d_str.is_empty() {
            return Err(CredentialVerificationError::UnsupportedForm);
        }
        let top_operator = match map.get("o") {
            None => None,
            Some(op_val) => {
                let op_str = op_val
                    .as_str()
                    .ok_or(CredentialVerificationError::MalformedEdge)?;
                if self.profile.edge_policy == EdgePolicy::StrictV1 {
                    return Err(CredentialVerificationError::UnsupportedForm);
                }
                Some(
                    EdgeOperator::from_wire(op_str)
                        .ok_or(CredentialVerificationError::UnsupportedOperator)?,
                )
            }
        };

        let mut max_subtree: usize = 0;
        let mut edge_count: usize = 0;
        let mut collected_edges = Vec::new();

        for (label, node_value) in map.iter() {
            if label == "d" || label == "o" {
                continue;
            }
            edge_count = edge_count
                .checked_add(1)
                .ok_or(CredentialVerificationError::ResourceLimit)?;
            if edge_count > self.profile.max_edges_per_credential {
                return Err(CredentialVerificationError::ResourceLimit);
            }

            let parsed_edge = parse_edge_entry(node_value, top_operator, self.profile)?;
            let target_facts = self.resolve_edge_target(parsed_edge.target, depth)?;

            if let Some(expected_schema) = &parsed_edge.expected_schema
                && &target_facts.schema_said != expected_schema
            {
                return Err(CredentialVerificationError::EdgeSchemaMismatch);
            }

            check_operator_binding(
                &target_facts.issuee,
                credential.issuer(),
                parsed_edge.effective_operator,
                self.profile.di2i,
            )?;

            let branch_depth = target_facts
                .max_subtree_depth
                .checked_add(1)
                .ok_or(CredentialVerificationError::ResourceLimit)?;
            if branch_depth > max_subtree {
                max_subtree = branch_depth;
            }
            collected_edges.push(VerifiedGraphEdge {
                label: String::from(label),
                target_said: parsed_edge.target_said,
                expected_schema: parsed_edge.expected_schema,
                effective_operator: parsed_edge.effective_operator,
            });
        }
        Ok(EdgesWalkOutcome {
            max_subtree_depth: max_subtree,
            edges: collected_edges,
        })
    }

    fn resolve_edge_target(
        &mut self,
        target: &str,
        depth: usize,
    ) -> Result<VerifiedNodeFacts, CredentialVerificationError> {
        if self.path.iter().any(|said| said == target) {
            return Err(CredentialVerificationError::Cycle);
        }
        let next_depth = depth
            .checked_add(1)
            .ok_or(CredentialVerificationError::ResourceLimit)?;
        if let Some(cached) = self.memo.get(target).cloned() {
            let total_depth = next_depth
                .checked_add(cached.max_subtree_depth)
                .ok_or(CredentialVerificationError::ResourceLimit)?;
            if total_depth > self.limits.max_chain_depth {
                return Err(CredentialVerificationError::ResourceLimit);
            }
            return Ok(cached);
        }
        let mut matches = self
            .chain
            .iter()
            .filter(|candidate| candidate.said == target);
        let node_evidence = matches
            .next()
            .ok_or_else(|| CredentialVerificationError::MissingChain(String::from(target)))?;
        if matches.next().is_some() {
            return Err(CredentialVerificationError::AmbiguousChain);
        }
        let verified = self.node(&node_evidence.evidence, next_depth, Some(target))?;
        Ok(verified.facts)
    }
}

struct ParsedEdge<'a> {
    target: &'a str,
    target_said: Said<'static>,
    expected_schema: Option<Said<'static>>,
    effective_operator: Option<EdgeOperator>,
}

fn parse_edge_entry<'a>(
    node_value: &'a JsonValueView,
    top_operator: Option<EdgeOperator>,
    profile: &CredentialProfile<'_>,
) -> Result<ParsedEdge<'a>, CredentialVerificationError> {
    let node = node_value
        .as_object()
        .ok_or(CredentialVerificationError::MalformedEdge)?;
    if node.iter().any(|(key, _)| !matches!(key, "n" | "s" | "o")) {
        return Err(CredentialVerificationError::MalformedEdge);
    }
    let target = node
        .get_str("n")
        .ok_or(CredentialVerificationError::MalformedEdge)?;
    let target_matter = MatterBuilder::new()
        .from_qualified_base64(target.as_bytes())
        .map_err(|_| CredentialVerificationError::MalformedEdge)?;
    if target_matter.to_qb64().len() != target.len() {
        return Err(CredentialVerificationError::MalformedEdge);
    }
    let target_digest = target_matter
        .narrow::<DigestCode>()
        .map_err(|_| CredentialVerificationError::MalformedEdge)?
        .into_static();
    let target_said = Said::from_matter(target_digest);

    let expected_schema = match node.get("s") {
        None => None,
        Some(schema_val) => {
            let schema_str = schema_val
                .as_str()
                .ok_or(CredentialVerificationError::MalformedEdge)?;
            if profile.edge_policy == EdgePolicy::StrictV1 {
                return Err(CredentialVerificationError::UnsupportedForm);
            }
            let schema_matter = MatterBuilder::new()
                .from_qualified_base64(schema_str.as_bytes())
                .map_err(|_| CredentialVerificationError::MalformedEdge)?;
            if schema_matter.to_qb64().len() != schema_str.len() {
                return Err(CredentialVerificationError::MalformedEdge);
            }
            let digest = schema_matter
                .narrow::<DigestCode>()
                .map_err(|_| CredentialVerificationError::MalformedEdge)?
                .into_static();
            Some(Said::from_matter(digest))
        }
    };

    let edge_operator = match node.get("o") {
        None => None,
        Some(op_val) => {
            let op_str = op_val
                .as_str()
                .ok_or(CredentialVerificationError::MalformedEdge)?;
            Some(
                EdgeOperator::from_wire(op_str)
                    .ok_or(CredentialVerificationError::UnsupportedOperator)?,
            )
        }
    };
    let effective_operator = edge_operator.or(top_operator);
    if effective_operator == Some(EdgeOperator::Di2I)
        && matches!(profile.di2i, Di2iSupport::Unsupported)
    {
        return Err(CredentialVerificationError::UnsupportedOperator);
    }

    Ok(ParsedEdge {
        target,
        target_said,
        expected_schema,
        effective_operator,
    })
}

fn check_operator_binding(
    parent_issuee: &IssueePresence,
    child_issuer: &Identifier<'_>,
    operator: Option<EdgeOperator>,
    di2i: Di2iSupport<'_>,
) -> Result<(), CredentialVerificationError> {
    match (parent_issuee, operator) {
        (_, Some(EdgeOperator::Ni2I)) | (IssueePresence::Untargeted, None) => Ok(()),
        (IssueePresence::Undisclosed, None | Some(EdgeOperator::I2I | EdgeOperator::Di2I)) => {
            Err(CredentialVerificationError::UndisclosedIssuee)
        }
        (IssueePresence::Untargeted, Some(EdgeOperator::I2I | EdgeOperator::Di2I)) => {
            Err(CredentialVerificationError::WrongIssuee)
        }
        (IssueePresence::Targeted(issuee), None | Some(EdgeOperator::I2I)) => {
            if issuee == child_issuer {
                Ok(())
            } else {
                Err(CredentialVerificationError::WrongIssuee)
            }
        }
        (IssueePresence::Targeted(issuee), Some(EdgeOperator::Di2I)) => {
            let Di2iSupport::Verified {
                delegations,
                max_delegation_depth,
            } = di2i
            else {
                return Err(CredentialVerificationError::UnsupportedOperator);
            };
            if issuee == child_issuer {
                return Ok(());
            }
            if is_transitively_delegated(child_issuer, issuee, delegations, max_delegation_depth) {
                Ok(())
            } else {
                Err(CredentialVerificationError::UnverifiedDelegation)
            }
        }
    }
}

fn is_transitively_delegated(
    child_issuer: &Identifier<'_>,
    target_delegator: &Identifier<'_>,
    delegations: &[VerifiedDelegation],
    max_depth: usize,
) -> bool {
    if max_depth == 0 {
        return false;
    }
    let mut visited: Vec<&Identifier<'_>> = Vec::new();
    let mut queue: VecDeque<(&Identifier<'_>, usize)> = VecDeque::new();
    visited.push(child_issuer);
    queue.push_back((child_issuer, 0));

    while let Some((current, hops)) = queue.pop_front() {
        let next_hops = match hops.checked_add(1) {
            Some(n) if n <= max_depth => n,
            _ => continue,
        };
        for link in delegations {
            if link.delegate() != current {
                continue;
            }
            let parent = link.delegator();
            if parent == target_delegator {
                return true;
            }
            if next_hops < max_depth && !visited.contains(&parent) {
                visited.push(parent);
                queue.push_back((parent, next_hops));
            }
        }
    }
    false
}

fn check_rules(
    credential: &Acdc<'_>,
    profile: &CredentialProfile<'_>,
    limits: CredentialVerificationLimits,
) -> Result<(), CredentialVerificationError> {
    match (credential.rules(), profile.rule_policy) {
        (None, _) => Ok(()),
        (Some(AcdcField::Said(_)), RulePolicy::EmptyOnly) => {
            Err(CredentialVerificationError::UnsupportedForm)
        }
        (Some(AcdcField::Said(_)), RulePolicy::Saidified) => {
            if profile.schema_disclosure == SchemaDisclosure::Graduated {
                Ok(())
            } else {
                Err(CredentialVerificationError::UnsupportedForm)
            }
        }
        (Some(AcdcField::Block(block)), RulePolicy::EmptyOnly) => {
            if block.payload().len() > limits.max_document_bytes {
                return Err(CredentialVerificationError::ResourceLimit);
            }
            let map = JsonObjectView::parse(block.payload().as_bytes(), limits.json)
                .map_err(|_| CredentialVerificationError::UnsupportedForm)?;
            if map.is_empty() {
                Ok(())
            } else {
                Err(CredentialVerificationError::UnsupportedForm)
            }
        }
        (Some(AcdcField::Block(block)), RulePolicy::Saidified) => {
            if block.payload().len() > limits.max_document_bytes {
                return Err(CredentialVerificationError::ResourceLimit);
            }
            SadCodes::verify_saidified_map(block.payload().as_bytes(), limits.json)
                .map_err(|_| CredentialVerificationError::UnsupportedForm)
        }
    }
}

fn check_status(
    credential: &Acdc<'_>,
    evidence: &CredentialEvidence<'_, '_>,
    requirement: RegistryRequirement,
) -> Result<(), CredentialVerificationError> {
    if credential.registry().is_none() && requirement == RegistryRequirement::Optional {
        if evidence.registry.is_some()
            || evidence.credential_state.is_some()
            || evidence.blindable_registry.is_some()
            || evidence.revealed_block.is_some()
        {
            return Err(CredentialError::MissingRegistryReference.into());
        }
        let issuer = evidence
            .issuer_state
            .ok_or(CredentialError::MissingIssuerState)?;
        if issuer.prefix() != credential.issuer() {
            return Err(CredentialError::IssuerStateMismatch.into());
        }
        return Ok(());
    }

    if let Some(blindable_reg) = evidence.blindable_registry {
        if evidence.registry.is_some() || evidence.credential_state.is_some() {
            return Err(CredentialError::RegistryMismatch.into());
        }
        check_blindable_status(
            credential,
            blindable_reg,
            evidence.revealed_block,
            evidence.issuer_state,
        )?;
        return Ok(());
    }

    CredentialVerifier::status(
        credential,
        evidence.registry,
        evidence.credential_state,
        evidence.issuer_state,
    )?;
    Ok(())
}

fn check_blindable_status(
    credential: &Acdc<'_>,
    registry: &BlindableRegistryState,
    revealed_block: Option<&BlidAttributeBlock<'_>>,
    issuer_state: Option<&KeyState<'_>>,
) -> Result<(), CredentialError> {
    let issuer = issuer_state.ok_or(CredentialError::MissingIssuerState)?;
    let Some(AcdcField::Said(registry_said)) = credential.registry() else {
        return Err(CredentialError::MissingRegistryReference);
    };
    if registry_said != registry.id() {
        return Err(CredentialError::RegistryMismatch);
    }
    if credential.issuer() != registry.issuer() {
        return Err(CredentialError::IssuerMismatch);
    }
    if issuer.prefix() != credential.issuer() {
        return Err(CredentialError::IssuerStateMismatch);
    }

    match registry.head() {
        RegistryHeadState::Incepted => Err(CredentialError::MissingCredentialState),
        RegistryHeadState::Disclosed(disclosure) => {
            if disclosure.acdc.as_ref() != Some(credential.said()) {
                return Err(CredentialError::CredentialStateMismatch);
            }
            match disclosure.state.as_ref().map(TransactionState::as_str) {
                Some("revoked") => Err(CredentialError::Revoked),
                Some("issued") if revealed_block.is_none() => Ok(()),
                _ => Err(CredentialError::CredentialStateMismatch),
            }
        }
        RegistryHeadState::Blinded { .. } => {
            let block = revealed_block.ok_or(CredentialError::MissingCredentialState)?;
            let disclosure = registry
                .reveal(block)
                .map_err(|_| CredentialError::CredentialStateMismatch)?;
            if disclosure.acdc.as_ref() != Some(credential.said()) {
                return Err(CredentialError::CredentialStateMismatch);
            }
            match disclosure.state.as_ref().map(TransactionState::as_str) {
                Some("issued") => Ok(()),
                Some("revoked") => Err(CredentialError::Revoked),
                _ => Err(CredentialError::CredentialStateMismatch),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{boxed::Box, vec};
    use keri_codec::SaidPinnedSchema;

    use super::*;

    #[test]
    fn active_path_revisit_is_terminal_before_status_lookup()
    -> Result<(), Box<dyn core::error::Error>> {
        // Keep the selected pinned row inside this crate's published archive.
        let first = include_str!("../tests/fixtures/credential-issued.jsonl")
            .lines()
            .next()
            .ok_or("missing A27 corpus")?;
        let row = JsonObjectView::parse(first.as_bytes(), JsonLimits::new(4096, 64))?;
        let schema = SaidPinnedSchema::from_schema_bytes(
            row.get_str("schema").ok_or("schema")?.as_bytes(),
            JsonLimits::new(4096, 64),
        )?;
        let raw = row.get_str("credential").ok_or("credential")?;
        let evidence =
            CredentialEvidence::from_host_accepted(raw.as_bytes(), Some(&schema), None, None, None);
        let profile = CredentialProfile::strict_v1();
        let mut walk = VerificationWalk {
            chain: &[],
            profile: &profile,
            limits: CredentialVerificationLimits {
                json: JsonLimits::new(4096, 64),
                max_document_bytes: 4096,
                max_nodes: 8,
                max_chain_depth: 4,
            },
            path: vec![row.get_str("credential_said").ok_or("said")?.into()],
            visited: 0,
            memo: BTreeMap::new(),
            verified_nodes: Vec::new(),
        };
        assert!(matches!(
            walk.node(&evidence, 1, None),
            Err(CredentialVerificationError::Cycle)
        ));
        Ok(())
    }
}
