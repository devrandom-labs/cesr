//! Delegating-subgraph post-order caveat evaluation over [`VerifiedCredentialGraph`].

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use keri_codec::JsonLimits;

use crate::credential_wire::{EdgeAuthority, VerifiedCredentialGraph, VerifiedGraphNode};

use super::{CaveatError, CaveatSet, EvaluatedCaveatAuthority, GrantRoot};

impl VerifiedCredentialGraph {
    /// Fold effective [`CaveatSet`] authority along [`EdgeAuthority::Delegating`] edges.
    ///
    /// Ignores [`EdgeAuthority::EvidenceOnly`] edges and evaluates diamond DAGs
    /// in `O(V + E)` via per-node memoization.
    ///
    /// Hosts enforcing an issuer trust anchor should call
    /// [`Self::effective_caveats_with_roots`] and verify every
    /// [`GrantRoot::issuer`] so a self-issued root grant cannot masquerade as
    /// authority delegated from a caveat-less identity credential.
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::UndisclosedAttributes`] if any visited delegating
    /// node has compacted attributes, [`CaveatError::Attenuation`] on depth or
    /// scope violations, [`CaveatError::MissingAuthorityGrant`] if no capability
    /// grant exists on a pure delegating/standalone chain, or decode errors.
    pub fn effective_caveats(&self, limits: JsonLimits) -> Result<CaveatSet, CaveatError> {
        self.effective_caveats_with_roots(limits)
            .map(|evaluated| evaluated.caveats)
    }

    /// Fold effective [`CaveatSet`] authority along [`EdgeAuthority::Delegating`]
    /// edges and return every contributing [`GrantRoot`] in canonical SAID order.
    ///
    /// # Errors
    ///
    /// Same error conditions as [`Self::effective_caveats`].
    pub fn effective_caveats_with_roots(
        &self,
        limits: JsonLimits,
    ) -> Result<EvaluatedCaveatAuthority, CaveatError> {
        let mut by_said: BTreeMap<String, &VerifiedGraphNode> = BTreeMap::new();
        for node in self.nodes() {
            by_said.insert(node.said().to_qb64(), node);
        }
        let root_key = self.root().said().to_qb64();
        let root_node = by_said
            .get(&root_key)
            .copied()
            .ok_or(CaveatError::MissingAuthorityGrant)?;

        let post_order = delegating_post_order(root_node, &by_said);
        let mut memo: BTreeMap<String, Option<CaveatSet>> = BTreeMap::new();
        let mut roots: BTreeMap<String, GrantRoot> = BTreeMap::new();
        for node in post_order {
            let key = node.said().to_qb64();
            let evaluated = evaluate_delegating_node(node, &memo, &mut roots, limits)?;
            memo.insert(key, evaluated);
        }

        memo.remove(&root_key).flatten().map_or_else(
            || {
                let has_delegating = root_node
                    .edges()
                    .iter()
                    .any(|edge| edge.authority() == EdgeAuthority::Delegating);
                if !has_delegating && !root_node.edges().is_empty() {
                    Ok(EvaluatedCaveatAuthority {
                        caveats: CaveatSet::nothing(),
                        grant_roots: Vec::new(),
                    })
                } else {
                    Err(CaveatError::MissingAuthorityGrant)
                }
            },
            |caveats| {
                Ok(EvaluatedCaveatAuthority {
                    caveats,
                    grant_roots: roots.into_values().collect(),
                })
            },
        )
    }
}

fn delegating_post_order<'a>(
    root: &'a VerifiedGraphNode,
    by_said: &BTreeMap<String, &'a VerifiedGraphNode>,
) -> Vec<&'a VerifiedGraphNode> {
    let mut stack: Vec<(&'a VerifiedGraphNode, bool)> = Vec::new();
    let mut visited: BTreeMap<String, bool> = BTreeMap::new();
    let mut order: Vec<&'a VerifiedGraphNode> = Vec::new();
    stack.push((root, false));

    while let Some((node, expanded)) = stack.pop() {
        let key = node.said().to_qb64();
        if expanded {
            order.push(node);
            continue;
        }
        if visited.contains_key(&key) {
            continue;
        }
        visited.insert(key, true);
        stack.push((node, true));
        for edge in node.edges() {
            if edge.authority() == EdgeAuthority::Delegating
                && let Some(&target) = by_said.get(&edge.target_said().to_qb64())
            {
                stack.push((target, false));
            }
        }
    }
    order
}

fn evaluate_delegating_node(
    node: &VerifiedGraphNode,
    memo: &BTreeMap<String, Option<CaveatSet>>,
    roots: &mut BTreeMap<String, GrantRoot>,
    limits: JsonLimits,
) -> Result<Option<CaveatSet>, CaveatError> {
    let own = CaveatSet::from_acdc(node.credential(), limits)?;
    let has_delegating = node
        .edges()
        .iter()
        .any(|edge| edge.authority() == EdgeAuthority::Delegating);
    let mut active_parents: Vec<&CaveatSet> = Vec::new();
    for edge in node.edges() {
        if edge.authority() == EdgeAuthority::Delegating
            && let Some(Some(parent_eff)) = memo.get(&edge.target_said().to_qb64())
        {
            active_parents.push(parent_eff);
        }
    }

    let Some((&first_parent, rest_parents)) = active_parents.split_first() else {
        if has_delegating {
            return Ok(None);
        }
        if own.is_some() {
            roots.insert(
                node.said().to_qb64(),
                GrantRoot {
                    credential_said: node.said().clone(),
                    issuer: node.credential().issuer().clone(),
                },
            );
        }
        return Ok(own);
    };

    let mut inherited = first_parent.step_delegation_depth()?;
    for &parent in rest_parents {
        let stepped = parent.step_delegation_depth()?;
        inherited = inherited.meet(&stepped);
    }

    let Some(child_stated) = own else {
        return Ok(Some(inherited));
    };
    for &parent in &active_parents {
        parent.verify_attenuation(&child_stated)?;
    }
    Ok(Some(inherited.meet(&child_stated)))
}
