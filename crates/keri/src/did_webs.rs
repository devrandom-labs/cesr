//! Pure sans-IO `did:webs` URI parser and DID Document projector.
//!
//! The web origin is untrusted transport: authority comes from the terminal
//! AID's [`KeyState`] and an optional Designated Aliases [`Acdc`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::num::NonZeroU64;

use cesr::crypto::{JwkError, PublicJwk};
use keri_codec::JsonLimits;
use keri_events::{Identifier, SigningThreshold, VerifyingKey, Weight};

use crate::caveat::IdentifierText;
use crate::state::KeyState;

mod resolver;
pub use resolver::DidWebsResolver;

const DID_WEBS_PREFIX: &str = "did:webs:";
const MAX_HOST_BYTES: usize = 253;
const MAX_HOST_LABEL_BYTES: usize = 63;

/// Path-segment policy for [`DidWebsUri::parse_with_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DidWebsPathPolicy {
    /// Require at least one path segment between the host/port authority and the terminal AID.
    PathRequired,
    /// Permit `did:webs:<host>[%3A<port>]:<aid>` with zero intermediate path segments.
    AllowOriginAidPath,
}

/// Validated `did:webs:<host>[%3A<port>][:<path>...]:<aid>` identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DidWebsUri {
    text: String,
    host: String,
    port: Option<u16>,
    path_segments: Vec<String>,
    aid: Identifier<'static>,
}

struct ParsedAuthority<'a> {
    host: &'a str,
    port: Option<u16>,
}

impl DidWebsUri {
    /// Parse `uri` enforcing [`DidWebsPathPolicy::PathRequired`].
    ///
    /// # Errors
    ///
    /// See [`Self::parse_with_policy`].
    pub fn parse(uri: &str) -> Result<Self, DidWebsError> {
        Self::parse_with_policy(uri, DidWebsPathPolicy::PathRequired)
    }

    /// Parse `uri` under `policy` and validate host, port, path, and terminal AID.
    ///
    /// Enforces RFC 1035 DNS host rules, WHATWG IPv4 numeric-tail host
    /// rejection, canonical non-zero-prefixed ports, and path-traversal screening.
    ///
    /// # Errors
    ///
    /// Returns [`DidWebsError::InvalidDidUri`] on malformed syntax, host, port,
    /// segment, or AID, or [`DidWebsError::MissingRequiredPath`] when `policy`
    /// requires a path segment and none is present.
    pub fn parse_with_policy(uri: &str, policy: DidWebsPathPolicy) -> Result<Self, DidWebsError> {
        let (authority_raw, rest) = uri
            .strip_prefix(DID_WEBS_PREFIX)
            .and_then(|tail| tail.split_once(':'))
            .ok_or(DidWebsError::InvalidDidUri)?;
        let authority = parse_authority(authority_raw).ok_or(DidWebsError::InvalidDidUri)?;
        let mut segments: Vec<String> = rest.split(':').map(String::from).collect();
        let aid_text = segments.pop().ok_or(DidWebsError::InvalidDidUri)?;
        let aid = IdentifierText::parse(&aid_text).ok_or(DidWebsError::InvalidDidUri)?;
        for segment in &segments {
            check_segment(segment).ok_or(DidWebsError::InvalidDidUri)?;
        }
        if segments.is_empty() && policy == DidWebsPathPolicy::PathRequired {
            return Err(DidWebsError::MissingRequiredPath);
        }
        Ok(Self {
            text: String::from(uri),
            host: String::from(authority.host),
            port: authority.port,
            path_segments: segments,
            aid,
        })
    }

    /// Exact `did:webs:...` string as parsed.
    #[must_use]
    pub const fn as_str(&self) -> &str {
        self.text.as_str()
    }

    /// Validated DNS hostname.
    #[must_use]
    pub const fn host(&self) -> &str {
        self.host.as_str()
    }

    /// Explicit non-default port decoded from `%3A<port>`, if present.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Intermediate path segments between authority and terminal AID.
    #[must_use]
    pub const fn path_segments(&self) -> &[String] {
        self.path_segments.as_slice()
    }

    /// Terminal KERI identifier (`<aid>`).
    #[must_use]
    pub const fn aid(&self) -> &Identifier<'static> {
        &self.aid
    }

    /// HTTPS URL serving `did.json` (`https://<host>[:<port>]/[<path>/...]<aid>/did.json`).
    #[must_use]
    pub fn did_json_https_url(&self) -> String {
        self.artifact_https_url("did.json")
    }

    /// HTTPS URL serving `keri.cesr` (`https://<host>[:<port>]/[<path>/...]<aid>/keri.cesr`).
    #[must_use]
    pub fn keri_cesr_https_url(&self) -> String {
        self.artifact_https_url("keri.cesr")
    }

    fn artifact_https_url(&self, artifact: &str) -> String {
        let port_part = self
            .port
            .map_or_else(String::new, |port| format!(":{port}"));
        let aid_text = IdentifierText::encode(&self.aid);
        let mut parts: Vec<&str> = Vec::with_capacity(self.path_segments.len().saturating_add(2));
        for seg in &self.path_segments {
            parts.push(seg.as_str());
        }
        parts.push(aid_text.as_str());
        parts.push(artifact);
        format!("https://{}{port_part}/{}", self.host, parts.join("/"))
    }
}

fn parse_authority(authority: &str) -> Option<ParsedAuthority<'_>> {
    let Some((host, encoded_port)) = authority.split_once('%') else {
        check_dns_host(authority)?;
        return Some(ParsedAuthority {
            host: authority,
            port: None,
        });
    };
    check_dns_host(host)?;
    let digits = encoded_port
        .strip_prefix("3A")
        .or_else(|| encoded_port.strip_prefix("3a"))
        .filter(|text| !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit()))?;
    let port: u16 = digits.parse().ok()?;
    Some(ParsedAuthority {
        host,
        port: Some(port),
    })
}

fn check_dns_host(host: &str) -> Option<()> {
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return None;
    }
    let mut last_label = "";
    for label in host.split('.') {
        let valid_len = (1..=MAX_HOST_LABEL_BYTES).contains(&label.len());
        let valid_edges = !label.starts_with('-') && !label.ends_with('-');
        let valid_chars = label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if !(valid_len && valid_edges && valid_chars) {
            return None;
        }
        last_label = label;
    }
    (!is_numeric_ipv4_last_label(last_label)).then_some(())
}

fn is_numeric_ipv4_last_label(label: &str) -> bool {
    let all_decimal = label.bytes().all(|byte| byte.is_ascii_digit());
    let hex_prefixed = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    all_decimal || hex_prefixed
}

fn check_segment(segment: &str) -> Option<()> {
    if matches!(segment, "" | "." | "..") {
        return None;
    }
    let mut rest = segment.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        rest = match byte {
            b'%' => decode_safe_percent(tail)?,
            b'.' | b'-' | b'_' => tail,
            ch if ch.is_ascii_alphanumeric() => tail,
            _ => return None,
        };
    }
    Some(())
}

fn decode_safe_percent(tail: &[u8]) -> Option<&[u8]> {
    let (digits, rest) = tail.split_first_chunk::<2>()?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let hex_str = core::str::from_utf8(digits).ok()?;
    let decoded = u8::from_str_radix(hex_str, 16).ok()?;
    let forbidden = decoded.is_ascii_control() || matches!(decoded, b'.' | b'/' | b'\\' | b'%');
    (!forbidden).then_some(rest)
}

/// Lifecycle state of a `did:webs` identifier derived from its [`KeyState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DidLifecycleStatus {
    /// Identifier has active signing authority (including inception-non-transferable AIDs).
    Active,
    /// Identifier rotated (`last_establishment.sn > 0`) to an empty next-key commitment.
    Deactivated,
}

impl DidLifecycleStatus {
    /// Derive [`DidLifecycleStatus`] from an accepted [`KeyState`].
    #[must_use]
    pub const fn from_key_state(state: &KeyState<'_>) -> Self {
        if state.last_establishment().sn.value() > 0 && state.next_keys().is_empty() {
            Self::Deactivated
        } else {
            Self::Active
        }
    }
}

/// Byte and JSON parser work bounds for [`DidWebsResolver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DidWebsLimits {
    /// Maximum byte length allowed for `did.json`.
    pub max_body_bytes: usize,
    /// JSON field and container-depth budget for `did.json` and `DesignatedAliases` `a`.
    pub json: JsonLimits,
}

impl DidWebsLimits {
    /// Construct [`DidWebsLimits`].
    #[must_use]
    pub const fn new(max_body_bytes: usize, json: JsonLimits) -> Self {
        Self {
            max_body_bytes,
            json,
        }
    }
}

/// Verified `did:webs` document summary bound to an accepted [`KeyState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDidWebsDocument {
    /// Resolved `did:webs` identifier.
    pub did: DidWebsUri,
    /// Controlling KERI AID (`did.aid()`).
    pub aid: Identifier<'static>,
    /// Derived DID lifecycle status (`Active` vs `Deactivated`).
    pub lifecycle: DidLifecycleStatus,
    /// Authorized aliases extracted from `DesignatedAliases` (or caller-supplied).
    pub authorized_aliases: Vec<String>,
    /// KEL sequence number (`state.sn().value()`) at verification time.
    pub version_sn: u128,
}

/// Errors parsing, projecting, or verifying `did:webs` identifiers and documents.
#[derive(Debug, thiserror::Error)]
pub enum DidWebsError {
    /// `did:webs` URI syntax, DNS host, port, path segment, or terminal AID is invalid.
    #[error("invalid did:webs URI syntax, host, port, traversal segment, or AID")]
    InvalidDidUri,
    /// `did:webs` URI has zero intermediate path segments under [`DidWebsPathPolicy::PathRequired`].
    #[error("did:webs path segment is required by DidWebsPathPolicy::PathRequired")]
    MissingRequiredPath,
    /// A current signing key in [`KeyState`] has no JWK representation.
    #[error("verifying key has no JWK form: {0}")]
    UnsupportedJwkAlgorithm(#[source] JwkError),
    /// Multi-clause or incompatible weighted signing threshold cannot project to one `ConditionalProof2022`.
    #[error("weighted signing threshold cannot be stated as one ConditionalProof2022")]
    UnsupportedWeightedThreshold,
    /// Supplied [`KeyState`] belongs to a different AID than `did.aid()`.
    #[error("supplied KeyState prefix does not match did:webs terminal AID")]
    AidMismatch,
    /// Designated Aliases ACDC is missing, compacted, foreign-issued, or omits `did.as_str()` in `a.ids`.
    #[error("missing or invalid DesignatedAliases ACDC authorizing this did:webs URI")]
    MissingOrInvalidDesignatedAliases,
    /// `did.json` exceeds `max_body_bytes` or is malformed JSON / DID Document structure.
    #[error("malformed did.json document or resolution envelope")]
    MalformedDidJson,
    /// `did.json` fields or metadata contradict [`KeyState`] or authorized aliases.
    #[error(
        "did.json id, controller, verificationMethod, threshold, alsoKnownAs, or metadata contradicts KeyState or DesignatedAliases"
    )]
    DocumentStateMismatch,
}

/// Pure deterministic projector from [`DidWebsUri`] + [`KeyState`] to DID Document JSON.
pub struct DidWebsProjector;

impl DidWebsProjector {
    pub(super) const fn requires_conditional_proof(threshold: &SigningThreshold) -> bool {
        match threshold {
            SigningThreshold::Simple(required) => *required > 1,
            SigningThreshold::Weighted(_) => true,
        }
    }

    /// Render each `verificationMethod` JSON object derived from `state` for `did`.
    ///
    /// Emits one `JsonWebKey` per current key in signing order, followed by a
    /// `ConditionalProof2022` entry whenever `state.threshold()` requires multiple
    /// keys or a weighted clause.
    ///
    /// # Errors
    ///
    /// Returns [`DidWebsError::AidMismatch`] if `state.prefix() != did.aid()`,
    /// [`DidWebsError::UnsupportedJwkAlgorithm`] if a key cannot convert to JWK, or
    /// [`DidWebsError::UnsupportedWeightedThreshold`] for multi-clause weighted thresholds.
    pub fn render_verification_methods(
        did: &DidWebsUri,
        state: &KeyState<'_>,
    ) -> Result<Vec<String>, DidWebsError> {
        if state.prefix() != did.aid() {
            return Err(DidWebsError::AidMismatch);
        }
        let key_ids: Vec<String> = state.keys().iter().map(|key| key.to_qb64()).collect();
        let mut methods: Vec<String> = Vec::with_capacity(key_ids.len().saturating_add(1));
        for (key, key_id) in state.keys().iter().zip(&key_ids) {
            methods.push(render_key_method(did, key, key_id)?);
        }
        if let Some(conditions) = render_threshold_conditions(state.threshold(), &key_ids)? {
            let mut out = String::from("{\"id\":");
            write_escaped_json_str(&mut out, &format!("#{}", IdentifierText::encode(did.aid())));
            out.push_str(",\"type\":\"ConditionalProof2022\",\"controller\":");
            write_escaped_json_str(&mut out, did.as_str());
            out.push(',');
            out.push_str(&conditions);
            out.push('}');
            methods.push(out);
        }
        Ok(methods)
    }

    /// Project a complete compact JSON `did.json` document from `did`, `state`,
    /// and `authorized_aliases`.
    ///
    /// When [`DidLifecycleStatus::from_key_state`] is [`DidLifecycleStatus::Deactivated`],
    /// `verificationMethod` is emitted empty (`[]`) and no verification
    /// relationships are emitted.
    ///
    /// # Errors
    ///
    /// Returns [`DidWebsError`] if `state.prefix() != did.aid()` or any active
    /// key/threshold has no `did:webs` verification-method projection.
    pub fn project_document(
        did: &DidWebsUri,
        state: &KeyState<'_>,
        authorized_aliases: &[String],
    ) -> Result<String, DidWebsError> {
        if state.prefix() != did.aid() {
            return Err(DidWebsError::AidMismatch);
        }
        let lifecycle = DidLifecycleStatus::from_key_state(state);
        let methods = match lifecycle {
            DidLifecycleStatus::Active => Self::render_verification_methods(did, state)?,
            DidLifecycleStatus::Deactivated => Vec::new(),
        };
        let mut doc = String::from("{\"id\":");
        write_escaped_json_str(&mut doc, did.as_str());
        doc.push_str(",\"verificationMethod\":[");
        doc.push_str(&methods.join(","));
        doc.push(']');
        if lifecycle == DidLifecycleStatus::Active {
            let auth_refs: Vec<String> = if Self::requires_conditional_proof(state.threshold()) {
                alloc::vec![format!("#{}", IdentifierText::encode(did.aid()))]
            } else {
                dedup_key_fragments(state)
            };
            write_string_array_member(&mut doc, "authentication", &auth_refs);
            write_string_array_member(&mut doc, "assertionMethod", &auth_refs);
        }
        if !authorized_aliases.is_empty() {
            write_string_array_member(&mut doc, "alsoKnownAs", authorized_aliases);
        }
        doc.push('}');
        Ok(doc)
    }
}

fn dedup_key_fragments(state: &KeyState<'_>) -> Vec<String> {
    let mut refs: Vec<String> = Vec::with_capacity(state.keys().len());
    for key in state.keys() {
        let fragment = format!("#{}", key.to_qb64());
        if !refs.contains(&fragment) {
            refs.push(fragment);
        }
    }
    refs
}

fn write_string_array_member(out: &mut String, name: &str, items: &[String]) {
    out.push_str(",\"");
    out.push_str(name);
    out.push_str("\":[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_json_str(out, item);
    }
    out.push(']');
}

fn render_key_method(
    did: &DidWebsUri,
    key: &VerifyingKey<'_>,
    key_id: &str,
) -> Result<String, DidWebsError> {
    let jwk_json = PublicJwk::from_verfer(key.as_matter())
        .map_err(DidWebsError::UnsupportedJwkAlgorithm)?
        .to_canonical_json();
    let inner = jwk_json.trim_start_matches('{').trim_end_matches('}');
    let mut out = String::from("{\"id\":");
    write_escaped_json_str(&mut out, &format!("#{key_id}"));
    out.push_str(",\"type\":\"JsonWebKey\",\"controller\":");
    write_escaped_json_str(&mut out, did.as_str());
    out.push_str(",\"publicKeyJwk\":{");
    out.push_str(inner);
    out.push_str(",\"kid\":");
    write_escaped_json_str(&mut out, key_id);
    out.push_str("}}");
    Ok(out)
}

fn render_threshold_conditions(
    threshold: &SigningThreshold,
    key_ids: &[String],
) -> Result<Option<String>, DidWebsError> {
    match threshold {
        SigningThreshold::Simple(required) if *required <= 1 => Ok(None),
        SigningThreshold::Simple(required) => {
            let refs: Vec<String> = key_ids.iter().map(|id| format!("\"#{id}\"")).collect();
            Ok(Some(format!(
                "\"threshold\":{required},\"conditionThreshold\":[{}]",
                refs.join(",")
            )))
        }
        SigningThreshold::Weighted(weighted) => {
            let mut clauses = weighted.clauses();
            match (clauses.next(), clauses.next()) {
                (Some(clause), None) => render_weighted_clause(clause, key_ids)
                    .map(Some)
                    .ok_or(DidWebsError::UnsupportedWeightedThreshold),
                _ => Err(DidWebsError::UnsupportedWeightedThreshold),
            }
        }
    }
}

fn render_weighted_clause(clause: &[Weight], key_ids: &[String]) -> Option<String> {
    if clause.len() != key_ids.len() {
        return None;
    }
    let scale = clause.iter().try_fold(NonZeroU64::MIN, |acc, weight| {
        lcm_nonzero(acc, weight.denominator())
    })?;
    let mut entries: Vec<String> = Vec::with_capacity(clause.len());
    for (weight, key_id) in clause.iter().zip(key_ids) {
        let scaled = scale
            .get()
            .checked_div(weight.denominator().get())
            .and_then(|factor| weight.numerator().checked_mul(factor))?;
        entries.push(format!(
            "{{\"condition\":\"#{key_id}\",\"weight\":{scaled}}}"
        ));
    }
    Some(format!(
        "\"threshold\":{scale},\"conditionWeightedThreshold\":[{}]",
        entries.join(",")
    ))
}

fn lcm_nonzero(left: NonZeroU64, right: NonZeroU64) -> Option<NonZeroU64> {
    left.get()
        .checked_div(gcd_nonzero(left, right).get())
        .and_then(|cofactor| cofactor.checked_mul(right.get()))
        .and_then(NonZeroU64::new)
}

const fn gcd_nonzero(left: NonZeroU64, right: NonZeroU64) -> NonZeroU64 {
    let mut divisor = left;
    let mut remainder = right.get();
    while let Some(next) = NonZeroU64::new(remainder) {
        remainder = divisor.get() % next.get();
        divisor = next;
    }
    divisor
}

fn write_escaped_json_str(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ctrl if ctrl <= '\u{1F}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(ctrl));
            }
            plain => out.push(plain),
        }
    }
    out.push('"');
}
