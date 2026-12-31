//! Pure sans-IO `did:webs` equivalence verifier checking `did.json` against
//! [`KeyState`] and Designated Aliases evidence.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use keri_codec::{JsonLimits, JsonObjectView, JsonValueView, ThresholdCodec};
use keri_events::acdc::{Acdc, AcdcField};
use keri_events::{SigningThreshold, ThresholdForm};

use crate::caveat::IdentifierText;
use crate::state::KeyState;

use super::{
    DidLifecycleStatus, DidWebsError, DidWebsLimits, DidWebsProjector, DidWebsUri,
    VerifiedDidWebsDocument,
};

const VERIFICATION_RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];
const MANDATORY_ACTIVE_RELATIONSHIPS: [&str; 2] = ["authentication", "assertionMethod"];
const DOCUMENT_MEMBERS: [&str; 11] = [
    "@context",
    "id",
    "controller",
    "verificationMethod",
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
    "alsoKnownAs",
    "service",
];
const ENVELOPE_MEMBERS: [&str; 3] = [
    "didDocument",
    "didDocumentMetadata",
    "didResolutionMetadata",
];

/// Pure sans-IO equivalence verifier checking `did.json` against [`KeyState`]
/// and Designated Aliases evidence.
pub struct DidWebsResolver;

#[derive(Clone, Copy)]
enum AliasEvidence<'a> {
    Unprovided,
    Authorized(&'a [String]),
}

impl<'a> AliasEvidence<'a> {
    const fn authorized_slice(self) -> &'a [String] {
        match self {
            Self::Unprovided => &[],
            Self::Authorized(aliases) => aliases,
        }
    }
}

struct DocumentCheckContext<'a, 'k> {
    did: &'a DidWebsUri,
    state: &'a KeyState<'k>,
    lifecycle: DidLifecycleStatus,
    aliases: AliasEvidence<'a>,
    json_limits: JsonLimits,
}

impl DidWebsResolver {
    /// Verify `did_json` against `did`, accepted `state`, and optional `designated_aliases_acdc`.
    ///
    /// Accepts either a bare DID Document or a `didDocument` resolution envelope.
    /// When `designated_aliases_acdc` is `Some`, it must be issued by `did.aid()`
    /// and list `did.as_str()` in `a.ids`. When `None`, any `alsoKnownAs`,
    /// `equivalentId`, or `canonicalId` claim in `did_json` is rejected with
    /// [`DidWebsError::MissingOrInvalidDesignatedAliases`].
    ///
    /// # Errors
    ///
    /// Returns [`DidWebsError`] on byte/JSON limit failure, AID mismatch,
    /// invalid designated aliases, or document/metadata mismatch.
    #[allow(
        clippy::too_many_arguments,
        reason = "public entry point takes DID URI, accepted KeyState, optional DesignatedAliases ACDC, did.json bytes, byte cap, and JSON limits"
    )]
    pub fn verify_document(
        did: &DidWebsUri,
        state: &KeyState<'_>,
        designated_aliases_acdc: Option<&Acdc<'_>>,
        did_json: &[u8],
        max_body_bytes: usize,
        limits: JsonLimits,
    ) -> Result<VerifiedDidWebsDocument, DidWebsError> {
        let bounds = DidWebsLimits::new(max_body_bytes, limits);
        designated_aliases_acdc.map_or_else(
            || Self::verify_inner(did, state, AliasEvidence::Unprovided, did_json, bounds),
            |acdc| Self::verify_designated_document(did, state, acdc, did_json, bounds),
        )
    }

    /// Verify `did_json` requiring a standing `designated_aliases_acdc` issued
    /// by `did.aid()` whose `a.ids` array contains `did.as_str()`.
    ///
    /// # Errors
    ///
    /// Returns [`DidWebsError::MissingOrInvalidDesignatedAliases`] if the ACDC
    /// does not authorize `did`, or any [`Self::verify_document_with_aliases`] error.
    pub fn verify_designated_document(
        did: &DidWebsUri,
        state: &KeyState<'_>,
        designated_aliases_acdc: &Acdc<'_>,
        did_json: &[u8],
        limits: DidWebsLimits,
    ) -> Result<VerifiedDidWebsDocument, DidWebsError> {
        if state.prefix() != did.aid() {
            return Err(DidWebsError::AidMismatch);
        }
        let aliases = extract_designated_aliases(did, designated_aliases_acdc, limits.json)?;
        Self::verify_document_with_aliases(did, state, &aliases, did_json, limits)
    }

    /// Verify `did_json` against `did`, `state`, and pre-extracted `authorized_aliases`.
    ///
    /// # Errors
    ///
    /// Returns [`DidWebsError`] on byte/JSON limit failure, AID mismatch,
    /// malformed `did.json`, or any discrepancy with `state` or `authorized_aliases`.
    pub fn verify_document_with_aliases(
        did: &DidWebsUri,
        state: &KeyState<'_>,
        authorized_aliases: &[String],
        did_json: &[u8],
        limits: DidWebsLimits,
    ) -> Result<VerifiedDidWebsDocument, DidWebsError> {
        Self::verify_inner(
            did,
            state,
            AliasEvidence::Authorized(authorized_aliases),
            did_json,
            limits,
        )
    }

    fn verify_inner(
        did: &DidWebsUri,
        state: &KeyState<'_>,
        aliases: AliasEvidence<'_>,
        did_json: &[u8],
        limits: DidWebsLimits,
    ) -> Result<VerifiedDidWebsDocument, DidWebsError> {
        if state.prefix() != did.aid() {
            return Err(DidWebsError::AidMismatch);
        }
        if did_json.len() > limits.max_body_bytes {
            return Err(DidWebsError::MalformedDidJson);
        }
        let served = JsonObjectView::parse(did_json, limits.json)
            .map_err(|_err| DidWebsError::MalformedDidJson)?;
        let lifecycle = DidLifecycleStatus::from_key_state(state);
        let ctx = DocumentCheckContext {
            did,
            state,
            lifecycle,
            aliases,
            json_limits: limits.json,
        };
        let document = extract_document(&served, &ctx)?;
        check_document_body(document, &ctx)?;
        Ok(VerifiedDidWebsDocument {
            did: did.clone(),
            aid: did.aid().clone(),
            lifecycle,
            authorized_aliases: aliases.authorized_slice().to_vec(),
            version_sn: state.sn().value(),
        })
    }
}

fn extract_designated_aliases(
    did: &DidWebsUri,
    acdc: &Acdc<'_>,
    limits: JsonLimits,
) -> Result<Vec<String>, DidWebsError> {
    if acdc.issuer() != did.aid() {
        return Err(DidWebsError::MissingOrInvalidDesignatedAliases);
    }
    let Some(AcdcField::Block(block)) = acdc.attributes() else {
        return Err(DidWebsError::MissingOrInvalidDesignatedAliases);
    };
    let view = JsonObjectView::parse(block.payload().as_bytes(), limits)
        .map_err(|_err| DidWebsError::MissingOrInvalidDesignatedAliases)?;
    let ids = view
        .get_array("ids")
        .ok_or(DidWebsError::MissingOrInvalidDesignatedAliases)?;
    let mut aliases: Vec<String> = Vec::with_capacity(ids.len());
    for entry in ids {
        let text = entry
            .as_str()
            .filter(|val| !val.is_empty())
            .ok_or(DidWebsError::MissingOrInvalidDesignatedAliases)?;
        aliases.push(String::from(text));
    }
    if !aliases.iter().any(|alias| alias == did.as_str()) {
        return Err(DidWebsError::MissingOrInvalidDesignatedAliases);
    }
    Ok(aliases)
}

fn extract_document<'a>(
    served: &'a JsonObjectView,
    ctx: &DocumentCheckContext<'_, '_>,
) -> Result<&'a JsonObjectView, DidWebsError> {
    let Some(doc_val) = served.get("didDocument") else {
        return Ok(served);
    };
    if served
        .iter()
        .any(|(key, _)| !ENVELOPE_MEMBERS.contains(&key))
    {
        return Err(DidWebsError::MalformedDidJson);
    }
    if served
        .get("didResolutionMetadata")
        .is_some_and(|meta| meta.as_object().is_none())
    {
        return Err(DidWebsError::MalformedDidJson);
    }
    check_metadata(served, ctx)?;
    doc_val.as_object().ok_or(DidWebsError::MalformedDidJson)
}

fn check_document_body(
    document: &JsonObjectView,
    ctx: &DocumentCheckContext<'_, '_>,
) -> Result<(), DidWebsError> {
    let id = document
        .get_str("id")
        .ok_or(DidWebsError::MalformedDidJson)?;
    require_state_match(id == ctx.did.as_str())?;
    check_controller(ctx.did, document)?;
    let methods = document
        .get_array("verificationMethod")
        .ok_or(DidWebsError::MalformedDidJson)?;
    check_verification_methods(methods, ctx)?;
    check_relationships(document, methods, ctx)?;
    check_alias_member(document, "alsoKnownAs", ctx)?;
    check_service(document)?;
    require_state_match(
        document
            .iter()
            .all(|(key, _)| DOCUMENT_MEMBERS.contains(&key)),
    )
}

fn check_service(document: &JsonObjectView) -> Result<(), DidWebsError> {
    let Some(service_val) = document.get("service") else {
        return Ok(());
    };
    let entries = service_val
        .as_array()
        .ok_or(DidWebsError::MalformedDidJson)?;
    require_state_match(entries.is_empty())
}

const fn require_state_match(condition: bool) -> Result<(), DidWebsError> {
    if condition {
        Ok(())
    } else {
        Err(DidWebsError::DocumentStateMismatch)
    }
}

fn check_controller(did: &DidWebsUri, document: &JsonObjectView) -> Result<(), DidWebsError> {
    let Some(claim) = document.get("controller") else {
        return Ok(());
    };
    if let Some(single) = claim.as_str() {
        return require_state_match(single == did.as_str());
    }
    let list = string_slice(claim)?;
    require_state_match(!list.is_empty() && list.iter().all(|item| *item == did.as_str()))
}

fn string_slice(value: &JsonValueView) -> Result<Vec<&str>, DidWebsError> {
    value
        .as_array()
        .and_then(|arr| arr.iter().map(JsonValueView::as_str).collect())
        .ok_or(DidWebsError::MalformedDidJson)
}

fn check_alias_member(
    holder: &JsonObjectView,
    member: &str,
    ctx: &DocumentCheckContext<'_, '_>,
) -> Result<(), DidWebsError> {
    let Some(claim) = holder.get(member) else {
        return Ok(());
    };
    let claimed = string_slice(claim)?;
    let AliasEvidence::Authorized(authorized) = ctx.aliases else {
        return Err(DidWebsError::MissingOrInvalidDesignatedAliases);
    };
    let allowed: BTreeSet<&str> = authorized.iter().map(String::as_str).collect();
    require_state_match(claimed.iter().all(|alias| allowed.contains(alias)))
}

fn check_metadata(
    served: &JsonObjectView,
    ctx: &DocumentCheckContext<'_, '_>,
) -> Result<(), DidWebsError> {
    let Some(raw_meta) = served.get("didDocumentMetadata") else {
        return Ok(());
    };
    let metadata = raw_meta.as_object().ok_or(DidWebsError::MalformedDidJson)?;
    if let Some(deactivated_val) = metadata.get("deactivated") {
        let flag = deactivated_val
            .as_bool()
            .ok_or(DidWebsError::MalformedDidJson)?;
        require_state_match(flag == (ctx.lifecycle == DidLifecycleStatus::Deactivated))?;
    }
    if let Some(version_val) = metadata.get("versionId") {
        let version = version_val.as_str().ok_or(DidWebsError::MalformedDidJson)?;
        require_state_match(version == format!("{}", ctx.state.sn().value()))?;
    }
    if let Some(canonical_val) = metadata.get("canonicalId") {
        let canonical = canonical_val
            .as_str()
            .ok_or(DidWebsError::MalformedDidJson)?;
        let AliasEvidence::Authorized(authorized) = ctx.aliases else {
            return Err(DidWebsError::MissingOrInvalidDesignatedAliases);
        };
        require_state_match(authorized.iter().any(|alias| alias == canonical))?;
    }
    if let Some(thold_val) = metadata.get("keriThreshold") {
        check_keri_threshold(thold_val, ctx.state.threshold())?;
    }
    check_alias_member(metadata, "equivalentId", ctx)
}

fn check_keri_threshold(
    claim: &JsonValueView,
    expected: &SigningThreshold,
) -> Result<(), DidWebsError> {
    let wire = threshold_json_wire(claim)?;
    let expected_canonical = ThresholdCodec::encode_signing(expected, ThresholdForm::HexString)
        .map_err(|_err| DidWebsError::DocumentStateMismatch)?;
    let claimed_canonical = ThresholdCodec::decode_signing(wire.as_bytes())
        .ok()
        .and_then(|decoded| {
            ThresholdCodec::encode_signing(&decoded, ThresholdForm::HexString).ok()
        });
    require_state_match(claimed_canonical.as_ref() == Some(&expected_canonical))
}

fn threshold_json_wire(claim: &JsonValueView) -> Result<String, DidWebsError> {
    if let Some(text) = claim.as_str() {
        let valid = text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'/');
        require_state_match(valid)?;
        return Ok(format!("\"{text}\""));
    }
    if let Some(count) = claim.as_u64() {
        return Ok(format!("{count}"));
    }
    let items = claim
        .as_array()
        .ok_or(DidWebsError::MalformedDidJson)?
        .iter()
        .map(threshold_json_wire)
        .collect::<Result<Vec<String>, _>>()?;
    Ok(format!("[{}]", items.join(",")))
}

fn check_verification_methods(
    methods: &[JsonValueView],
    ctx: &DocumentCheckContext<'_, '_>,
) -> Result<(), DidWebsError> {
    let mut parsed_methods: Vec<&JsonObjectView> = Vec::with_capacity(methods.len());
    for method in methods {
        parsed_methods.push(method.as_object().ok_or(DidWebsError::MalformedDidJson)?);
    }
    if ctx.lifecycle == DidLifecycleStatus::Deactivated {
        return require_state_match(parsed_methods.is_empty());
    }
    let rendered = DidWebsProjector::render_verification_methods(ctx.did, ctx.state)
        .map_err(|_err| DidWebsError::DocumentStateMismatch)?;
    let mut unmatched: Vec<JsonObjectView> = Vec::with_capacity(rendered.len());
    for item in &rendered {
        let obj = JsonObjectView::parse(item.as_bytes(), ctx.json_limits)
            .map_err(|_err| DidWebsError::DocumentStateMismatch)?;
        unmatched.push(obj);
    }
    for actual in parsed_methods {
        let pos = unmatched
            .iter()
            .position(|expected| expected == actual)
            .ok_or(DidWebsError::DocumentStateMismatch)?;
        unmatched.swap_remove(pos);
    }
    require_state_match(unmatched.is_empty())
}

fn check_relationships(
    document: &JsonObjectView,
    methods: &[JsonValueView],
    ctx: &DocumentCheckContext<'_, '_>,
) -> Result<(), DidWebsError> {
    let listed_ids: Vec<&str> = methods
        .iter()
        .filter_map(|item| item.as_object()?.get_str("id"))
        .collect();
    let conditional_id = (ctx.lifecycle == DidLifecycleStatus::Active
        && DidWebsProjector::requires_conditional_proof(ctx.state.threshold()))
    .then(|| format!("#{}", IdentifierText::encode(ctx.did.aid())));
    let required_key_ids = required_active_key_fragments(ctx, conditional_id.is_some());

    for rel_name in VERIFICATION_RELATIONSHIPS {
        let mandatory = ctx.lifecycle == DidLifecycleStatus::Active
            && MANDATORY_ACTIVE_RELATIONSHIPS.contains(&rel_name);
        let Some(rel_val) = document.get(rel_name) else {
            require_state_match(!mandatory)?;
            continue;
        };
        let refs = string_slice(rel_val)?;
        let expected_keys = if mandatory {
            required_key_ids.as_slice()
        } else {
            &[]
        };
        let rule = RelationshipRule {
            listed_ids: &listed_ids,
            required_id: conditional_id.as_deref(),
            required_key_ids: expected_keys,
            mandatory,
        };
        require_state_match(valid_relationship_refs(ctx.did.as_str(), &refs, &rule))?;
    }
    Ok(())
}

struct RelationshipRule<'a> {
    listed_ids: &'a [&'a str],
    required_id: Option<&'a str>,
    required_key_ids: &'a [String],
    mandatory: bool,
}

fn required_active_key_fragments(
    ctx: &DocumentCheckContext<'_, '_>,
    has_conditional: bool,
) -> Vec<String> {
    if ctx.lifecycle != DidLifecycleStatus::Active || has_conditional {
        return Vec::new();
    }
    let mut fragments: Vec<String> = Vec::with_capacity(ctx.state.keys().len());
    for key in ctx.state.keys() {
        let fragment = format!("#{}", key.to_qb64());
        if !fragments.contains(&fragment) {
            fragments.push(fragment);
        }
    }
    fragments
}

fn valid_relationship_refs(did: &str, refs: &[&str], rule: &RelationshipRule<'_>) -> bool {
    if rule.mandatory && refs.is_empty() {
        return false;
    }
    let fragments: Vec<&str> = refs
        .iter()
        .map(|reference| reference.strip_prefix(did).unwrap_or(reference))
        .collect();
    let unique: BTreeSet<&str> = fragments.iter().copied().collect();
    if unique.len() != fragments.len() {
        return false;
    }
    let all_known = fragments.iter().all(|&fragment| {
        rule.listed_ids.contains(&fragment)
            && rule.required_id.is_none_or(|expected| fragment == expected)
    });
    let covers_keys = rule
        .required_key_ids
        .iter()
        .all(|key_id| unique.contains(key_id.as_str()));
    all_known && covers_keys
}
