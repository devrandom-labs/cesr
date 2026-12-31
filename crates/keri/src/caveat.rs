//! Capability caveats as a bounded meet semilattice (`#![no_std]` + `alloc`).
//!
//! Collections stay in canonical normal form and uninhabited meets collapse to
//! [`CaveatSet::nothing`], making `==` semantic equality.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use keri_events::{Identifier, Said};

mod codec;
mod graph;

pub(crate) struct IdentifierText;

/// Maximum audiences one minted caveat may name.
pub const MAX_CAVEAT_AUDIENCES: usize = 16;

/// Maximum resource prefixes one minted caveat may name.
pub const MAX_CAVEAT_PREFIXES: usize = 16;

/// Maximum numeric ceilings one minted caveat may name.
pub const MAX_CAVEAT_CEILINGS: usize = 16;

const FORBIDDEN_ESCAPES: [&[u8]; 4] = [b"%2e", b"%2f", b"%5c", b"%00"];

/// Bitmask of permitted or required capability operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpBitmask {
    /// Raw operation bitmask.
    pub bits: u64,
}

impl OpBitmask {
    /// Construct an operation bitmask from `bits`.
    #[must_use]
    pub const fn new(bits: u64) -> Self {
        Self { bits }
    }

    /// Bitmask admitting all 64 operation bits.
    #[must_use]
    pub const fn all() -> Self {
        Self { bits: u64::MAX }
    }

    /// Empty operation bitmask admitting no operations.
    #[must_use]
    pub const fn none() -> Self {
        Self { bits: 0 }
    }

    /// Raw operation bits.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.bits
    }

    /// Bitwise intersection of two operation masks.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self {
            bits: self.bits & other.bits,
        }
    }
}

/// Segment-boundary relationship between a [`ResourcePrefix`] and a candidate path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrefixRelation {
    /// The prefix equals or covers the candidate path on a `/` segment boundary.
    Dominates,
    /// The prefix does not cover the candidate path.
    Disjoint,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathScreening {
    Clean,
    Forbidden,
}

fn has_forbidden_percent_escape(bytes: &[u8]) -> bool {
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'%' {
            let Some(window) = index.checked_add(3).and_then(|end| bytes.get(index..end)) else {
                return true;
            };
            if FORBIDDEN_ESCAPES
                .iter()
                .any(|escape| window.eq_ignore_ascii_case(escape))
            {
                return true;
            }
            let valid_hex = window
                .get(1..3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit));
            if !valid_hex {
                return true;
            }
        }
    }
    false
}

fn screen_resource_path(path: &str) -> PathScreening {
    let bad_char = path.chars().any(|ch| ch == '\\' || ch.is_control());
    let bad_segment = path.split('/').any(|segment| matches!(segment, "." | ".."));
    if path.is_empty()
        || path.contains("//")
        || bad_char
        || bad_segment
        || has_forbidden_percent_escape(path.as_bytes())
    {
        PathScreening::Forbidden
    } else {
        PathScreening::Clean
    }
}

/// Validated resource path prefix free of path-traversal tokens.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourcePrefix {
    prefix: String,
}

impl ResourcePrefix {
    /// Validate and construct a [`ResourcePrefix`].
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::InvalidResourcePrefix`] when `raw` is empty or
    /// contains `//`, `\`, control characters, `.` or `..` segments, malformed
    /// `%` escapes, or case-insensitive `%2e`, `%2f`, `%5c`, or `%00`.
    pub fn parse(raw: &str) -> Result<Self, CaveatError> {
        match screen_resource_path(raw) {
            PathScreening::Clean => Ok(Self {
                prefix: String::from(raw),
            }),
            PathScreening::Forbidden => Err(CaveatError::InvalidResourcePrefix),
        }
    }

    /// Borrow the validated prefix string.
    #[must_use]
    pub const fn as_str(&self) -> &str {
        self.prefix.as_str()
    }

    /// Compare `child` against this prefix on `/` segment boundaries.
    #[must_use]
    pub fn compare_prefix(&self, child: &str) -> PrefixRelation {
        match child.strip_prefix(self.as_str()) {
            Some(rest)
                if rest.is_empty() || rest.starts_with('/') || self.prefix.ends_with('/') =>
            {
                PrefixRelation::Dominates
            }
            _ => PrefixRelation::Disjoint,
        }
    }
}

/// Canonical minimal covering set of [`ResourcePrefix`]es (sorted, pairwise non-dominating).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixSet {
    prefixes: Vec<ResourcePrefix>,
}

impl PrefixSet {
    const fn empty() -> Self {
        Self {
            prefixes: Vec::new(),
        }
    }

    /// Normalize `items` into the canonical minimal covering set.
    #[must_use]
    pub fn from_prefixes(items: impl IntoIterator<Item = ResourcePrefix>) -> Self {
        let mut candidates: Vec<ResourcePrefix> = items.into_iter().collect();
        candidates.sort_unstable();
        let mut prefixes: Vec<ResourcePrefix> = Vec::new();
        for candidate in candidates {
            if !covers_path(&prefixes, candidate.as_str()) {
                prefixes.push(candidate);
            }
        }
        Self { prefixes }
    }

    /// Construct a mint-valid [`PrefixSet`] (non-empty and at most [`MAX_CAVEAT_PREFIXES`]).
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::EmptyOrInvertedOnMint`] if empty, or
    /// [`CaveatError::BudgetExceeded`] if more than [`MAX_CAVEAT_PREFIXES`] items are supplied.
    pub fn new(items: Vec<ResourcePrefix>) -> Result<Self, CaveatError> {
        if items.is_empty() {
            return Err(CaveatError::EmptyOrInvertedOnMint);
        }
        if items.len() > MAX_CAVEAT_PREFIXES {
            return Err(CaveatError::BudgetExceeded);
        }
        Ok(Self::from_prefixes(items))
    }

    /// Canonical minimal prefix slice.
    #[must_use]
    pub const fn as_slice(&self) -> &[ResourcePrefix] {
        self.prefixes.as_slice()
    }

    /// Whether this set admits zero resources.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    /// Greatest-lower-bound intersection of two prefix sets.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        let left_narrowed = other
            .prefixes
            .iter()
            .filter(|candidate| covers_path(&self.prefixes, candidate.as_str()))
            .cloned();
        let right_narrowed = self
            .prefixes
            .iter()
            .filter(|candidate| covers_path(&other.prefixes, candidate.as_str()))
            .cloned();
        Self::from_prefixes(left_narrowed.chain(right_narrowed))
    }

    /// Whether any prefix in this set dominates `path`.
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        covers_path(&self.prefixes, path)
    }
}

fn covers_path(prefixes: &[ResourcePrefix], path: &str) -> bool {
    prefixes
        .iter()
        .any(|prefix| prefix.compare_prefix(path) == PrefixRelation::Dominates)
}

/// Resource scope governed by a [`CaveatSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceScope {
    /// Any well-formed resource path is permitted.
    Unrestricted,
    /// Only resource paths dominated by the [`PrefixSet`] are permitted.
    Prefixes(PrefixSet),
}

impl ResourceScope {
    fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Unrestricted, scope) | (scope, Self::Unrestricted) => scope.clone(),
            (Self::Prefixes(left), Self::Prefixes(right)) => Self::Prefixes(left.intersect(right)),
        }
    }

    fn check(&self, path: &str) -> Result<(), CaveatDenial> {
        match self {
            Self::Unrestricted => Ok(()),
            Self::Prefixes(allowed) if allowed.covers(path) => Ok(()),
            Self::Prefixes(_) => Err(CaveatDenial::ResourceDenied),
        }
    }
}

/// Canonical sorted, deduplicated set of allowed audience [`Identifier`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudienceSet {
    members: Vec<Identifier<'static>>,
}

impl AudienceSet {
    const fn empty() -> Self {
        Self {
            members: Vec::new(),
        }
    }

    /// Normalize `items` into canonical qb64-sorted deduplicated order.
    #[must_use]
    pub fn from_identifiers(items: impl IntoIterator<Item = Identifier<'static>>) -> Self {
        let mut members: Vec<Identifier<'static>> = items.into_iter().collect();
        members.sort_by_cached_key(IdentifierText::encode);
        members.dedup();
        Self { members }
    }

    /// Construct a mint-valid [`AudienceSet`] (non-empty and at most [`MAX_CAVEAT_AUDIENCES`]).
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::EmptyOrInvertedOnMint`] if empty, or
    /// [`CaveatError::BudgetExceeded`] if more than [`MAX_CAVEAT_AUDIENCES`] items are supplied.
    pub fn new(items: Vec<Identifier<'static>>) -> Result<Self, CaveatError> {
        if items.is_empty() {
            return Err(CaveatError::EmptyOrInvertedOnMint);
        }
        if items.len() > MAX_CAVEAT_AUDIENCES {
            return Err(CaveatError::BudgetExceeded);
        }
        Ok(Self::from_identifiers(items))
    }

    /// Canonical sorted audience slice.
    #[must_use]
    pub const fn as_slice(&self) -> &[Identifier<'static>] {
        self.members.as_slice()
    }

    /// Whether this set admits zero audiences.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Intersection of two canonical audience sets.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            members: self
                .members
                .iter()
                .filter(|member| other.members.contains(member))
                .cloned()
                .collect(),
        }
    }

    /// Whether `audience` is in this set.
    #[must_use]
    pub fn contains(&self, audience: &Identifier<'_>) -> bool {
        self.members.iter().any(|member| member == audience)
    }
}

/// Audience scope governed by a [`CaveatSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AudienceScope {
    /// Any target audience is permitted.
    Any,
    /// Only audiences in [`AudienceSet`] are permitted.
    Restricted(AudienceSet),
}

impl AudienceScope {
    fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Any, scope) | (scope, Self::Any) => scope.clone(),
            (Self::Restricted(left), Self::Restricted(right)) => {
                Self::Restricted(left.intersect(right))
            }
        }
    }

    fn check(&self, audience: &Identifier<'_>) -> Result<(), CaveatDenial> {
        match self {
            Self::Any => Ok(()),
            Self::Restricted(allowed) if allowed.contains(audience) => Ok(()),
            Self::Restricted(_) => Err(CaveatDenial::AudienceDenied),
        }
    }
}

fn encode_dimension_key(dimension: &str) -> Result<[u8; 16], CaveatError> {
    if dimension.is_empty() || !dimension.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(CaveatError::InvalidDimensionKey);
    }
    let mut key = [0_u8; 16];
    key.get_mut(..dimension.len())
        .ok_or(CaveatError::InvalidDimensionKey)?
        .copy_from_slice(dimension.as_bytes());
    Ok(key)
}

fn decode_dimension_key(key: &[u8; 16]) -> Option<&str> {
    let end = key
        .iter()
        .rposition(|byte| *byte != 0)
        .and_then(|last| last.checked_add(1))?;
    let prefix = key.get(..end)?;
    if !prefix.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    core::str::from_utf8(prefix).ok()
}

/// Upper bound on cumulative spend in a single named dimension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NumericCeiling {
    /// Visible ASCII graphic dimension name (`1..=16` bytes), NUL-padded.
    pub dimension_key: [u8; 16],
    /// Maximum allowed value in this dimension.
    pub max_value: u64,
}

impl NumericCeiling {
    /// Construct a [`NumericCeiling`] for `dimension` (`1..=16` visible ASCII graphic bytes).
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::InvalidDimensionKey`] if `dimension` is empty,
    /// exceeds 16 bytes, or contains non-graphic bytes.
    pub fn new(dimension: &str, max_value: u64) -> Result<Self, CaveatError> {
        Ok(Self {
            dimension_key: encode_dimension_key(dimension)?,
            max_value,
        })
    }

    /// Borrow the unpadded dimension name if `dimension_key` is well-formed.
    #[must_use]
    pub fn dimension_name(&self) -> Option<&str> {
        decode_dimension_key(&self.dimension_key)
    }
}

/// Requested spend amount in one dimension for a [`CaveatRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CeilingSpend {
    /// Visible ASCII graphic dimension name (`1..=16` bytes), NUL-padded.
    pub dimension_key: [u8; 16],
    /// Amount requested in this dimension.
    pub requested_amount: u64,
}

impl CeilingSpend {
    /// Construct a [`CeilingSpend`] for `dimension` (`1..=16` visible ASCII graphic bytes).
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::InvalidDimensionKey`] if `dimension` is empty,
    /// exceeds 16 bytes, or contains non-graphic bytes.
    pub fn new(dimension: &str, requested_amount: u64) -> Result<Self, CaveatError> {
        Ok(Self {
            dimension_key: encode_dimension_key(dimension)?,
            requested_amount,
        })
    }

    /// Borrow the unpadded dimension name if `dimension_key` is well-formed.
    #[must_use]
    pub fn dimension_name(&self) -> Option<&str> {
        decode_dimension_key(&self.dimension_key)
    }
}

/// Canonical sorted set of unique-dimension [`NumericCeiling`] bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CeilingSet {
    entries: Vec<NumericCeiling>,
}

impl CeilingSet {
    /// Unconstrained ceiling set (zero dimension limits).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Sort `items` by `dimension_key` and reject duplicate dimensions.
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::DuplicateCeilingDimension`] if two entries share a dimension.
    pub fn try_from_ceilings(
        items: impl IntoIterator<Item = NumericCeiling>,
    ) -> Result<Self, CaveatError> {
        let mut entries: Vec<NumericCeiling> = items.into_iter().collect();
        entries.sort_unstable_by_key(|entry| entry.dimension_key);
        let duplicate = entries
            .iter()
            .zip(entries.iter().skip(1))
            .any(|(left, right)| left.dimension_key == right.dimension_key);
        if duplicate {
            return Err(CaveatError::DuplicateCeilingDimension);
        }
        Ok(Self { entries })
    }

    /// Construct a mint-valid [`CeilingSet`] enforcing [`MAX_CAVEAT_CEILINGS`] and unique dimensions.
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::BudgetExceeded`] above [`MAX_CAVEAT_CEILINGS`] or
    /// [`CaveatError::DuplicateCeilingDimension`] on duplicate dimension keys.
    pub fn new(items: Vec<NumericCeiling>) -> Result<Self, CaveatError> {
        if items.len() > MAX_CAVEAT_CEILINGS {
            return Err(CaveatError::BudgetExceeded);
        }
        Self::try_from_ceilings(items)
    }

    /// Canonical sorted slice of numeric ceilings.
    #[must_use]
    pub const fn as_slice(&self) -> &[NumericCeiling] {
        self.entries.as_slice()
    }

    /// Whether no numeric dimensions are bounded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Key-wise minimum over the union of constrained dimensions.
    #[must_use]
    pub fn meet(&self, other: &Self) -> Self {
        let mut left = self.entries.iter().copied().peekable();
        let mut right = other.entries.iter().copied().peekable();
        let mut entries = Vec::with_capacity(self.entries.len().max(other.entries.len()));
        loop {
            let order = match (left.peek(), right.peek()) {
                (Some(l), Some(r)) => Some(l.dimension_key.cmp(&r.dimension_key)),
                (Some(_), None) => Some(Ordering::Less),
                (None, Some(_)) => Some(Ordering::Greater),
                (None, None) => None,
            };
            let Some(cmp) = order else {
                break;
            };
            match cmp {
                Ordering::Less => entries.extend(left.next()),
                Ordering::Greater => entries.extend(right.next()),
                Ordering::Equal => {
                    if let (Some(l), Some(r)) = (left.next(), right.next()) {
                        entries.push(NumericCeiling {
                            dimension_key: l.dimension_key,
                            max_value: l.max_value.min(r.max_value),
                        });
                    }
                }
            }
        }
        Self { entries }
    }

    fn check(&self, spends: &[CeilingSpend]) -> Result<(), CaveatDenial> {
        let mut totals: BTreeMap<[u8; 16], u64> = BTreeMap::new();
        for spend in spends {
            let entry = totals.entry(spend.dimension_key).or_insert(0);
            *entry = entry
                .checked_add(spend.requested_amount)
                .ok_or(CaveatDenial::CeilingExceeded)?;
        }
        for ceiling in &self.entries {
            if let Some(&spent) = totals.get(&ceiling.dimension_key)
                && spent > ceiling.max_value
            {
                return Err(CaveatDenial::CeilingExceeded);
            }
        }
        Ok(())
    }
}

/// Scalar operation, validity-window, and delegation-depth core of a [`CaveatSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CaveatCore {
    /// Permitted operation bitmask.
    pub allowed_ops: OpBitmask,
    /// Inclusive validity start timestamp (Unix seconds).
    pub not_before_unix_s: u64,
    /// Exclusive validity expiration timestamp (Unix seconds), or `u64::MAX` for an open horizon.
    pub expires_at_unix_s: u64,
    /// Remaining sub-delegation hops allowed (`0` = leaf use only).
    pub remaining_delegation_depth: u8,
}

impl CaveatCore {
    /// Greatest lower bound of two scalar caveat cores.
    #[must_use]
    pub const fn meet(self, other: Self) -> Self {
        let not_before_unix_s = if self.not_before_unix_s >= other.not_before_unix_s {
            self.not_before_unix_s
        } else {
            other.not_before_unix_s
        };
        let expires_at_unix_s = if self.expires_at_unix_s <= other.expires_at_unix_s {
            self.expires_at_unix_s
        } else {
            other.expires_at_unix_s
        };
        let remaining_delegation_depth =
            if self.remaining_delegation_depth <= other.remaining_delegation_depth {
                self.remaining_delegation_depth
            } else {
                other.remaining_delegation_depth
            };
        Self {
            allowed_ops: self.allowed_ops.intersect(other.allowed_ops),
            not_before_unix_s,
            expires_at_unix_s,
            remaining_delegation_depth,
        }
    }

    /// Verify that `child` strictly decrements delegation depth and does not widen
    /// operations or the `[not_before_unix_s, expires_at_unix_s)` validity window.
    ///
    /// # Errors
    ///
    /// Returns [`AttenuationViolation`] on exhausted depth, non-decreasing depth,
    /// or widened operations/time window.
    pub const fn verify_attenuation(self, child: Self) -> Result<Self, AttenuationViolation> {
        if self.remaining_delegation_depth == 0 {
            return Err(AttenuationViolation::DepthExhausted);
        }
        if child.remaining_delegation_depth >= self.remaining_delegation_depth {
            return Err(AttenuationViolation::DepthNotDecreased);
        }
        if (child.allowed_ops.bits & !self.allowed_ops.bits) != 0
            || child.not_before_unix_s < self.not_before_unix_s
            || child.expires_at_unix_s > self.expires_at_unix_s
        {
            return Err(AttenuationViolation::AuthorityWidened);
        }
        Ok(child)
    }

    const fn check_time(self, eval_unix_s: u64) -> Result<(), CaveatDenial> {
        if eval_unix_s < self.not_before_unix_s {
            return Err(CaveatDenial::NotYetValid);
        }
        if self.expires_at_unix_s != u64::MAX && eval_unix_s >= self.expires_at_unix_s {
            return Err(CaveatDenial::Expired);
        }
        Ok(())
    }

    const fn check_ops(self, required: OpBitmask) -> Result<(), CaveatDenial> {
        if required.bits == 0 || (self.allowed_ops.bits & required.bits) != required.bits {
            Err(CaveatDenial::OperationDenied)
        } else {
            Ok(())
        }
    }
}

/// Request evaluated against a [`CaveatSet`] via [`CaveatSet::permits`].
#[derive(Clone, Copy, Debug)]
pub struct CaveatRequest<'a> {
    /// Audience toward which the capability is exercised.
    pub target_audience: &'a Identifier<'a>,
    /// Target resource path acted upon.
    pub target_resource_path: &'a str,
    /// Non-zero bitmask of required operations.
    pub required_ops: OpBitmask,
    /// Requested numeric spends (summed per dimension via `checked_add`).
    pub requested_spends: &'a [CeilingSpend],
    /// Evaluation timestamp in Unix seconds.
    pub eval_unix_s: u64,
}

/// Specific reason a [`CaveatRequest`] was denied by [`CaveatSet::permits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum CaveatDenial {
    /// Target resource path is empty or contains path-traversal tokens.
    #[error("target resource path is malformed or contains traversal tokens")]
    MalformedTargetResource,
    /// Evaluation timestamp precedes `not_before_unix_s`.
    #[error("caveat validity window is not yet active")]
    NotYetValid,
    /// Evaluation timestamp is at or past `expires_at_unix_s`.
    #[error("caveat validity window has expired")]
    Expired,
    /// Target audience is outside the restricted [`AudienceSet`].
    #[error("target audience is outside allowed audience scope")]
    AudienceDenied,
    /// Target resource path is not dominated by any allowed [`ResourcePrefix`].
    #[error("target resource path is outside allowed prefix scope")]
    ResourceDenied,
    /// Requested operations are empty or outside `allowed_ops`.
    #[error("requested operation bitmask is empty or outside allowed operations")]
    OperationDenied,
    /// Summed requested spend in a dimension exceeds its [`NumericCeiling`] or `u64::MAX`.
    #[error("requested numeric spend exceeds ceiling")]
    CeilingExceeded,
}

/// Authorization outcome returned by [`CaveatSet::permits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CaveatVerdict {
    /// Every caveat restriction is satisfied.
    Permitted,
    /// At least one restriction refused the request.
    Denied(CaveatDenial),
}

/// Violation of capability attenuation across a delegating edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum AttenuationViolation {
    /// Parent has `remaining_delegation_depth == 0` and cannot delegate further.
    #[error("parent delegation depth is exhausted (0)")]
    DepthExhausted,
    /// Child `remaining_delegation_depth` did not strictly decrease below parent.
    #[error("child delegation depth did not strictly decrease below parent")]
    DepthNotDecreased,
    /// Child widened audiences, resources, ceilings, operations, or validity window.
    #[error("child caveat widens parent authority along one or more dimensions")]
    AuthorityWidened,
}

/// Errors decoding, encoding, minting, or folding [`CaveatSet`]s across a graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CaveatError {
    /// A caveat JSON member is missing or has the wrong JSON type/primitive form.
    #[error("malformed caveat field or type")]
    MalformedField,
    /// An unrecognized field appeared in the `"caveats"` JSON object or ceiling entry.
    #[error("unknown caveat field")]
    UnknownField,
    /// Two ceiling entries name the same dimension key.
    #[error("duplicate ceiling dimension key")]
    DuplicateCeilingDimension,
    /// A resource prefix is empty or contains forbidden traversal characters.
    #[error("resource prefix is empty or contains forbidden traversal characters")]
    InvalidResourcePrefix,
    /// A ceiling dimension key is empty, longer than 16 bytes, or non-graphic ASCII.
    #[error("dimension key must be 1..=16 visible ASCII graphic bytes")]
    InvalidDimensionKey,
    /// A minted caveat has an empty audience/prefix set, zero ops, or inverted window.
    #[error("minted caveat has empty scope, zero operations, or inverted time window")]
    EmptyOrInvertedOnMint,
    /// An audience, prefix, or ceiling collection exceeds its 16-entry wire budget.
    #[error("caveat collection exceeds 16-entry wire budget")]
    BudgetExceeded,
    /// A credential in the delegating subgraph has compacted `a` or `A` attributes.
    #[error("credential attributes are compacted and cannot be inspected for caveats")]
    UndisclosedAttributes,
    /// No capability `"caveats"` grant exists along the delegating authority chain.
    #[error("no capability authority grant found in delegating credential chain")]
    MissingAuthorityGrant,
    /// Delegation depth or attenuation failed along a delegating edge.
    #[error(transparent)]
    Attenuation(#[from] AttenuationViolation),
}

/// Provenance of one root capability grant that anchored a delegating caveat fold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRoot {
    /// Verified ACDC SAID (`d`) of the root-grant credential.
    pub credential_said: Said<'static>,
    /// Issuer AID (`i`) that minted the root capability grant.
    pub issuer: Identifier<'static>,
}

/// Effective [`CaveatSet`] paired with every contributing [`GrantRoot`] in the
/// delegating subgraph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedCaveatAuthority {
    /// Effective caveat restrictions after folding along [`EdgeAuthority::Delegating`] edges.
    pub caveats: CaveatSet,
    /// Distinct delegating-subgraph roots (in canonical SAID order) whose own
    /// `"caveats"` anchored the fold.
    pub grant_roots: Vec<GrantRoot>,
}

/// Bounded meet semilattice of capability restrictions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaveatSet {
    audiences: AudienceScope,
    resources: ResourceScope,
    ceilings: CeilingSet,
    core: CaveatCore,
}

impl CaveatSet {
    /// Top element (`⊤`) of the caveat semilattice: permits all well-formed requests.
    #[must_use]
    pub const fn unrestricted() -> Self {
        Self {
            audiences: AudienceScope::Any,
            resources: ResourceScope::Unrestricted,
            ceilings: CeilingSet::empty(),
            core: CaveatCore {
                allowed_ops: OpBitmask::new(u64::MAX),
                not_before_unix_s: 0,
                expires_at_unix_s: u64::MAX,
                remaining_delegation_depth: u8::MAX,
            },
        }
    }

    /// Bottom element (`⊥`) of the caveat semilattice: denies every request.
    #[must_use]
    pub const fn nothing() -> Self {
        Self {
            audiences: AudienceScope::Restricted(AudienceSet::empty()),
            resources: ResourceScope::Prefixes(PrefixSet::empty()),
            ceilings: CeilingSet::empty(),
            core: CaveatCore {
                allowed_ops: OpBitmask::new(0),
                not_before_unix_s: u64::MAX,
                expires_at_unix_s: 0,
                remaining_delegation_depth: 0,
            },
        }
    }

    /// Construct a mint-validated [`CaveatSet`].
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::EmptyOrInvertedOnMint`] if any scope or time window is
    /// empty/inverted, or [`CaveatError::BudgetExceeded`] if any collection exceeds 16 entries.
    pub fn new(
        audiences: AudienceScope,
        resources: ResourceScope,
        ceilings: CeilingSet,
        core: CaveatCore,
    ) -> Result<Self, CaveatError> {
        let candidate = Self {
            audiences,
            resources,
            ceilings,
            core,
        };
        candidate.validate_for_mint()?;
        Ok(candidate)
    }

    /// Validate that this caveat set is inhabited and within the 16-entry wire budgets.
    ///
    /// # Errors
    ///
    /// Returns [`CaveatError::EmptyOrInvertedOnMint`] or [`CaveatError::BudgetExceeded`].
    pub const fn validate_for_mint(&self) -> Result<(), CaveatError> {
        if self.is_uninhabited() {
            return Err(CaveatError::EmptyOrInvertedOnMint);
        }
        let aud_over = matches!(
            &self.audiences,
            AudienceScope::Restricted(set) if set.as_slice().len() > MAX_CAVEAT_AUDIENCES
        );
        let res_over = matches!(
            &self.resources,
            ResourceScope::Prefixes(set) if set.as_slice().len() > MAX_CAVEAT_PREFIXES
        );
        if aud_over || res_over || self.ceilings.as_slice().len() > MAX_CAVEAT_CEILINGS {
            return Err(CaveatError::BudgetExceeded);
        }
        Ok(())
    }

    const fn is_uninhabited(&self) -> bool {
        let empty_aud = matches!(&self.audiences, AudienceScope::Restricted(set) if set.is_empty());
        let empty_res = matches!(&self.resources, ResourceScope::Prefixes(set) if set.is_empty());
        empty_aud
            || empty_res
            || self.core.allowed_ops.bits == 0
            || self.core.not_before_unix_s >= self.core.expires_at_unix_s
    }

    /// Allowed audience scope.
    #[must_use]
    pub const fn audiences(&self) -> &AudienceScope {
        &self.audiences
    }

    /// Allowed resource scope.
    #[must_use]
    pub const fn resources(&self) -> &ResourceScope {
        &self.resources
    }

    /// Numeric spend ceilings.
    #[must_use]
    pub const fn ceilings(&self) -> &CeilingSet {
        &self.ceilings
    }

    /// Scalar core fields.
    #[must_use]
    pub const fn core(&self) -> CaveatCore {
        self.core
    }

    /// Allowed operation bitmask.
    #[must_use]
    pub const fn allowed_ops(&self) -> OpBitmask {
        self.core.allowed_ops
    }

    /// Inclusive start of validity window (Unix seconds).
    #[must_use]
    pub const fn not_before_unix_s(&self) -> u64 {
        self.core.not_before_unix_s
    }

    /// Exclusive end of validity window (Unix seconds).
    #[must_use]
    pub const fn expires_at_unix_s(&self) -> u64 {
        self.core.expires_at_unix_s
    }

    /// Remaining delegation hops.
    #[must_use]
    pub const fn remaining_delegation_depth(&self) -> u8 {
        self.core.remaining_delegation_depth
    }

    /// Greatest lower bound (`self ∧ other`): total, commutative, associative, and idempotent.
    #[must_use]
    pub fn meet(&self, other: &Self) -> Self {
        let candidate = Self {
            audiences: self.audiences.meet(&other.audiences),
            resources: self.resources.meet(&other.resources),
            ceilings: self.ceilings.meet(&other.ceilings),
            core: self.core.meet(other.core),
        };
        if candidate.is_uninhabited() {
            Self::nothing()
        } else {
            candidate
        }
    }

    /// Evaluate `request` against all caveat dimensions in deterministic order.
    #[must_use]
    pub fn permits(&self, request: &CaveatRequest<'_>) -> CaveatVerdict {
        match self.evaluate_inner(request) {
            Ok(()) => CaveatVerdict::Permitted,
            Err(denial) => CaveatVerdict::Denied(denial),
        }
    }

    fn evaluate_inner(&self, request: &CaveatRequest<'_>) -> Result<(), CaveatDenial> {
        if screen_resource_path(request.target_resource_path) == PathScreening::Forbidden {
            return Err(CaveatDenial::MalformedTargetResource);
        }
        self.core.check_time(request.eval_unix_s)?;
        self.audiences.check(request.target_audience)?;
        self.resources.check(request.target_resource_path)?;
        self.core.check_ops(request.required_ops)?;
        self.ceilings.check(request.requested_spends)
    }

    /// Verify that `child` is a valid sub-delegation of `self` (strictly decreasing
    /// depth and widening zero authority dimensions) and return the attenuated set.
    ///
    /// # Errors
    ///
    /// Returns [`AttenuationViolation`] on exhausted depth, non-decreasing depth,
    /// or widened scope/ceilings/operations/window.
    pub fn verify_attenuation(&self, child: &Self) -> Result<Self, AttenuationViolation> {
        self.core.verify_attenuation(child.core)?;
        if self.meet(child) == *child {
            Ok(child.clone())
        } else {
            Err(AttenuationViolation::AuthorityWidened)
        }
    }

    pub(super) fn step_delegation_depth(&self) -> Result<Self, AttenuationViolation> {
        let next_depth = self
            .core
            .remaining_delegation_depth
            .checked_sub(1)
            .ok_or(AttenuationViolation::DepthExhausted)?;
        let mut stepped = self.clone();
        stepped.core.remaining_delegation_depth = next_depth;
        Ok(stepped)
    }
}
