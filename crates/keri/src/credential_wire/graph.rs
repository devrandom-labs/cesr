//! Materialized DAG representation and edge-section binding for verified ACDC graphs.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use keri_codec::{EdgeOperator, JsonLimits, JsonObjectView, JsonValueView};
use keri_events::acdc::{Acdc, AcdcField};
use keri_events::{BasicPrefix, Identifier, Said};

use crate::delegation::VerifiedDelegation;

use super::{CredentialProfile, CredentialVerificationError, Di2iSupport, EdgePolicy};

/// JSON budget used when extracting `a.i` from an already-deserialized
/// `SadBlock`.
const ATTRIBUTE_EXTRACT_LIMITS: JsonLimits = JsonLimits::new(65_536, 128);

/// Three-way classification of a credential's subject issuee (`a.i`).
///
/// Keeps an untargeted Dossier (`a` absent, or inline `a` without `i`)
/// strictly distinct from an undisclosed issuee (`a` compacted to a SAID or
/// `A` aggregate attributes), preventing compacted attributes from silently
/// defaulting to `NI2I`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueePresence {
    /// Inline `a` block carrying a valid top-level `i` KERI identifier.
    Targeted(Identifier<'static>),
    /// `a` is absent, or inline `a` carries no top-level `i` field.
    Untargeted,
    /// `a` is compacted to a bare SAID string, or `A` aggregate attributes are
    /// present, so the issuee is hidden from this disclosure.
    Undisclosed,
}

impl IssueePresence {
    /// Extract the three-way issuee presence from a deserialized [`Acdc`].
    ///
    /// # Errors
    ///
    /// Returns [`CredentialVerificationError::MalformedAttribute`] if an inline
    /// `a` block is invalid JSON or carries a top-level `i` value that is not a
    /// valid, exact-width KERI [`Identifier`].
    pub fn extract(credential: &Acdc<'_>) -> Result<Self, CredentialVerificationError> {
        if credential.aggregate_attributes().is_some() {
            return Ok(Self::Undisclosed);
        }
        match credential.attributes() {
            None => Ok(Self::Untargeted),
            Some(AcdcField::Said(_)) => Ok(Self::Undisclosed),
            Some(AcdcField::Block(block)) => {
                let map =
                    JsonObjectView::parse(block.payload().as_bytes(), ATTRIBUTE_EXTRACT_LIMITS)
                        .map_err(|_err| CredentialVerificationError::MalformedAttribute)?;
                let Some(raw_i) = map.get("i") else {
                    return Ok(Self::Untargeted);
                };
                let text = raw_i
                    .as_str()
                    .ok_or(CredentialVerificationError::MalformedAttribute)?;
                let matter = MatterBuilder::new()
                    .from_qualified_base64(text.as_bytes())
                    .map_err(|_err| CredentialVerificationError::MalformedAttribute)?;
                if matter.to_qb64().len() != text.len() {
                    return Err(CredentialVerificationError::MalformedAttribute);
                }
                if let Ok(verkey) = matter.clone().narrow::<VerKeyCode>() {
                    return Ok(Self::Targeted(Identifier::Basic(BasicPrefix::from_matter(
                        verkey.into_static(),
                    ))));
                }
                if let Ok(digest) = matter.narrow::<DigestCode>() {
                    return Ok(Self::Targeted(Identifier::SelfAddressing(
                        Said::from_matter(digest.into_static()),
                    )));
                }
                Err(CredentialVerificationError::MalformedAttribute)
            }
        }
    }
}

/// The operator an edge is judged under, after any default rule is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResolvedEdgeOperator {
    /// Issuer-to-Issuee: child issuer equals target issuee.
    I2I,
    /// Delegated-Issuer-to-Issuee: child issuer equals or is transitively
    /// delegated from target issuee.
    Di2I,
    /// Not-Issuer-to-Issuee: reference/evidence edge with no issuee binding.
    Ni2I,
}

/// How an edge's [`ResolvedEdgeOperator`] was chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperatorSource {
    /// Explicitly stated on the edge (`e.<label>.o`) or edge block (`e.o`).
    Stated,
    /// Omitted on the wire and defaulted to `I2I` on a targeted parent (`a.i`).
    DefaultedTargeted,
    /// Omitted on the wire and defaulted to `Ni2I` on an untargeted parent.
    DefaultedUntargeted,
}

/// Whether authority and caveats flow across a verified credential edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EdgeAuthority {
    /// Near issuer is the far issuee (or delegated from it); caveats flow.
    Delegating,
    /// Reference/evidence edge only; zero authority or caveats flow.
    EvidenceOnly,
}

/// One verified outgoing edge from a [`VerifiedGraphNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGraphEdge {
    pub(super) label: String,
    pub(super) target_said: Said<'static>,
    pub(super) expected_schema: Option<Said<'static>>,
    pub(super) operator: ResolvedEdgeOperator,
    pub(super) operator_source: OperatorSource,
    pub(super) authority: EdgeAuthority,
}

impl VerifiedGraphEdge {
    /// Edge member label in `e`.
    #[must_use]
    pub const fn label(&self) -> &str {
        self.label.as_str()
    }

    /// Target credential SAID (`e.<label>.n`).
    #[must_use]
    pub const fn target_said(&self) -> &Said<'static> {
        &self.target_said
    }

    /// Optional target schema SAID constraint (`e.<label>.s`).
    #[must_use]
    pub const fn expected_schema(&self) -> Option<&Said<'static>> {
        self.expected_schema.as_ref()
    }

    /// Resolved operator under which this edge was verified.
    #[must_use]
    pub const fn operator(&self) -> ResolvedEdgeOperator {
        self.operator
    }

    /// Whether the operator was stated on the wire or defaulted from target
    /// issuee presence.
    #[must_use]
    pub const fn operator_source(&self) -> OperatorSource {
        self.operator_source
    }

    /// Whether authority and caveats flow across this edge.
    #[must_use]
    pub const fn authority(&self) -> EdgeAuthority {
        self.authority
    }
}

/// One distinct verified credential node in a [`VerifiedCredentialGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGraphNode {
    pub(super) said: Said<'static>,
    pub(super) credential: Acdc<'static>,
    pub(super) schema_said: Said<'static>,
    pub(super) issuee: IssueePresence,
    pub(super) edges: Vec<VerifiedGraphEdge>,
}

impl VerifiedGraphNode {
    /// Verified credential SAID (`d`).
    #[must_use]
    pub const fn said(&self) -> &Said<'static> {
        &self.said
    }

    /// Parsed and verified [`Acdc`] credential.
    #[must_use]
    pub const fn credential(&self) -> &Acdc<'static> {
        &self.credential
    }

    /// Verified governing schema SAID (`s`).
    #[must_use]
    pub const fn schema_said(&self) -> &Said<'static> {
        &self.schema_said
    }

    /// Three-way subject issuee presence (`a.i`).
    #[must_use]
    pub const fn issuee(&self) -> &IssueePresence {
        &self.issuee
    }

    /// Verified outgoing edges declared in `e`.
    #[must_use]
    pub const fn edges(&self) -> &[VerifiedGraphEdge] {
        self.edges.as_slice()
    }
}

/// Materialized DAG of distinct verified credentials rooted at [`Self::root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCredentialGraph {
    pub(super) root: Acdc<'static>,
    pub(super) nodes: Vec<VerifiedGraphNode>,
}

impl VerifiedCredentialGraph {
    /// Verified root credential.
    #[must_use]
    pub const fn root(&self) -> &Acdc<'static> {
        &self.root
    }

    /// Consume the graph and return its verified root credential.
    #[must_use]
    pub fn into_root(self) -> Acdc<'static> {
        self.root
    }

    /// Every distinct verified node in the graph (including the root) exactly
    /// once.
    #[must_use]
    pub const fn nodes(&self) -> &[VerifiedGraphNode] {
        self.nodes.as_slice()
    }
}

pub(super) struct ParsedEdge<'a> {
    pub(super) target: &'a str,
    pub(super) target_said: Said<'static>,
    pub(super) expected_schema: Option<Said<'static>>,
    pub(super) stated_operator: Option<EdgeOperator>,
}

pub(super) struct EdgeBinding {
    pub(super) operator: ResolvedEdgeOperator,
    pub(super) operator_source: OperatorSource,
    pub(super) authority: EdgeAuthority,
}

pub(super) struct EdgeSectionValidator;

impl EdgeSectionValidator {
    pub(super) fn parse_header(
        map: &JsonObjectView,
        edge_policy: EdgePolicy,
    ) -> Result<Option<EdgeOperator>, CredentialVerificationError> {
        let Some(d_str) = map.get("d").and_then(JsonValueView::as_str) else {
            return Err(CredentialVerificationError::UnsupportedForm);
        };
        if edge_policy == EdgePolicy::Standard && d_str.is_empty() {
            return Err(CredentialVerificationError::UnsupportedForm);
        }
        match map.get("o") {
            None => Ok(None),
            Some(op_val) => {
                let op_str = op_val
                    .as_str()
                    .ok_or(CredentialVerificationError::MalformedEdge)?;
                if edge_policy == EdgePolicy::StrictV1 {
                    return Err(CredentialVerificationError::UnsupportedForm);
                }
                EdgeOperator::from_wire(op_str)
                    .map(Some)
                    .ok_or(CredentialVerificationError::UnsupportedOperator)
            }
        }
    }

    pub(super) fn parse_entry<'a>(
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
        let target_said = parse_exact_said(target)?;

        let expected_schema = match node.get("s") {
            None => None,
            Some(schema_val) => {
                let schema_str = schema_val
                    .as_str()
                    .ok_or(CredentialVerificationError::MalformedEdge)?;
                if profile.edge_policy == EdgePolicy::StrictV1 {
                    return Err(CredentialVerificationError::UnsupportedForm);
                }
                Some(parse_exact_said(schema_str)?)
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
        let stated_operator = edge_operator.or(top_operator);
        if stated_operator == Some(EdgeOperator::Di2I)
            && matches!(profile.di2i, Di2iSupport::Unsupported)
        {
            return Err(CredentialVerificationError::UnsupportedOperator);
        }

        Ok(ParsedEdge {
            target,
            target_said,
            expected_schema,
            stated_operator,
        })
    }

    pub(super) fn check_operator_binding(
        parent_issuee: &IssueePresence,
        child_issuer: &Identifier<'_>,
        operator: Option<EdgeOperator>,
        di2i: Di2iSupport<'_>,
    ) -> Result<EdgeBinding, CredentialVerificationError> {
        match (parent_issuee, operator) {
            (_, Some(EdgeOperator::Ni2I)) => Ok(EdgeBinding {
                operator: ResolvedEdgeOperator::Ni2I,
                operator_source: OperatorSource::Stated,
                authority: EdgeAuthority::EvidenceOnly,
            }),
            (IssueePresence::Untargeted, None) => Ok(EdgeBinding {
                operator: ResolvedEdgeOperator::Ni2I,
                operator_source: OperatorSource::DefaultedUntargeted,
                authority: EdgeAuthority::EvidenceOnly,
            }),
            (IssueePresence::Undisclosed, None | Some(EdgeOperator::I2I | EdgeOperator::Di2I)) => {
                Err(CredentialVerificationError::UndisclosedIssuee)
            }
            (IssueePresence::Untargeted, Some(EdgeOperator::I2I | EdgeOperator::Di2I)) => {
                Err(CredentialVerificationError::WrongIssuee)
            }
            (IssueePresence::Targeted(issuee), None) => {
                bind_i2i(issuee, child_issuer, OperatorSource::DefaultedTargeted)
            }
            (IssueePresence::Targeted(issuee), Some(EdgeOperator::I2I)) => {
                bind_i2i(issuee, child_issuer, OperatorSource::Stated)
            }
            (IssueePresence::Targeted(issuee), Some(EdgeOperator::Di2I)) => {
                bind_di2i(issuee, child_issuer, di2i)
            }
        }
    }
}

fn parse_exact_said(text: &str) -> Result<Said<'static>, CredentialVerificationError> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(text.as_bytes())
        .map_err(|_err| CredentialVerificationError::MalformedEdge)?;
    if matter.to_qb64().len() != text.len() {
        return Err(CredentialVerificationError::MalformedEdge);
    }
    let digest = matter
        .narrow::<DigestCode>()
        .map_err(|_err| CredentialVerificationError::MalformedEdge)?
        .into_static();
    Ok(Said::from_matter(digest))
}

fn bind_i2i(
    issuee: &Identifier<'_>,
    child_issuer: &Identifier<'_>,
    operator_source: OperatorSource,
) -> Result<EdgeBinding, CredentialVerificationError> {
    if issuee == child_issuer {
        Ok(EdgeBinding {
            operator: ResolvedEdgeOperator::I2I,
            operator_source,
            authority: EdgeAuthority::Delegating,
        })
    } else {
        Err(CredentialVerificationError::WrongIssuee)
    }
}

fn bind_di2i(
    issuee: &Identifier<'_>,
    child_issuer: &Identifier<'_>,
    di2i: Di2iSupport<'_>,
) -> Result<EdgeBinding, CredentialVerificationError> {
    let Di2iSupport::Verified {
        delegations,
        max_delegation_depth,
    } = di2i
    else {
        return Err(CredentialVerificationError::UnsupportedOperator);
    };
    if issuee != child_issuer
        && !is_delegated_within_depth(child_issuer, issuee, delegations, max_delegation_depth)
    {
        return Err(CredentialVerificationError::UnverifiedDelegation);
    }
    Ok(EdgeBinding {
        operator: ResolvedEdgeOperator::Di2I,
        operator_source: OperatorSource::Stated,
        authority: EdgeAuthority::Delegating,
    })
}

fn is_delegated_within_depth(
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
        for link in delegations {
            if link.delegate() != current {
                continue;
            }
            let parent = link.delegator();
            if parent == target_delegator {
                return true;
            }
            if let Some(next_hops) = hops.checked_add(1)
                && next_hops < max_depth
                && !visited.contains(&parent)
            {
                visited.push(parent);
                queue.push_back((parent, next_hops));
            }
        }
    }
    false
}
