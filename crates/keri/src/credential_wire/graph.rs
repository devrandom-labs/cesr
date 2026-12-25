//! Materialized DAG representation of a verified ACDC credential graph.

use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use keri_codec::{EdgeOperator, JsonLimits, JsonObjectView};
use keri_events::acdc::{Acdc, AcdcField};
use keri_events::{BasicPrefix, Identifier, Said};

use super::CredentialVerificationError;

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
                        .map_err(|_| CredentialVerificationError::MalformedAttribute)?;
                let Some(raw_i) = map.get("i") else {
                    return Ok(Self::Untargeted);
                };
                let text = raw_i
                    .as_str()
                    .ok_or(CredentialVerificationError::MalformedAttribute)?;
                let matter = MatterBuilder::new()
                    .from_qualified_base64(text.as_bytes())
                    .map_err(|_| CredentialVerificationError::MalformedAttribute)?;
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

/// One verified outgoing edge from a [`VerifiedGraphNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGraphEdge {
    pub(super) label: String,
    pub(super) target_said: Said<'static>,
    pub(super) expected_schema: Option<Said<'static>>,
    pub(super) effective_operator: Option<EdgeOperator>,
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

    /// Effective operator (`e.<label>.o` overriding top-level `e.o`, or `None`
    /// when neither is declared).
    #[must_use]
    pub const fn effective_operator(&self) -> Option<EdgeOperator> {
        self.effective_operator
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
