//! Pure V1 discovery reply authentication and replay judgment.
//!
//! The host supplies accepted historical KEL state and the previously
//! accepted reply version. This module fetches and stores nothing.

#[cfg(feature = "wire")]
use alloc::string::String;
use cesr::core::primitives::{Cigar, Number, Siger};
use cesr::crypto::verify;
#[cfg(feature = "wire")]
use keri_codec::{DiscoveryClaim, RoutedMessage};
use keri_events::{BasicPrefix, Identifier, Said};

use crate::authority::Authority;
use crate::error::{Disposition, EvidenceKind};
use crate::state::KeyState;
use crate::timestamp::{TimestampError, UtcTimestamp};
#[cfg(feature = "wire")]
use crate::wire::DiscoveryJudge;

/// One unverified signer attachment for a routed reply.
#[derive(Debug, Clone, Copy)]
pub enum DiscoverySigner<'a> {
    /// The prefix itself is the nontransferable verification key.
    Nontransferable {
        /// Signer's basic prefix.
        prefix: &'a BasicPrefix<'a>,
        /// Non-indexed signature over the exact routed body.
        signature: &'a Cigar<'a>,
    },
    /// A transferable signer claims a historical establishment coordinate.
    Transferable {
        /// Signer's AID.
        identifier: &'a Identifier<'a>,
        /// Historical establishment sequence.
        sn: Number,
        /// Historical establishment SAID.
        said: &'a Said<'a>,
        /// Indexed signatures over the exact routed body.
        signatures: &'a [Siger<'a>],
    },
}

impl DiscoverySigner<'_> {
    /// Whether this attachment signs as `identifier`: a nontransferable
    /// signer's prefix is its basic identifier.
    fn signs_as(&self, identifier: &Identifier<'_>) -> bool {
        match self {
            Self::Nontransferable { prefix, .. } => {
                matches!(identifier, Identifier::Basic(basic) if basic == *prefix)
            }
            Self::Transferable {
                identifier: signer, ..
            } => *signer == identifier,
        }
    }
}

/// A host-asserted association between a parsed reply, route owner and exact
/// signed body. The optional wire adapter establishes this association from
/// one `RoutedMessage` without a host assertion.
#[derive(Debug, Clone, Copy)]
pub struct DiscoveryReply<'a> {
    /// Authorizing owner named by the validated route payload.
    pub owner: &'a Identifier<'a>,
    /// The sender a KERI 2.00 body names (`i`), bound by its SAID; KERI 1.0
    /// bodies name none. When present the signer must be this sender.
    pub sender: Option<&'a Identifier<'a>>,
    /// Exact parsed body bytes covered by the signer attachment.
    pub body: &'a [u8],
    /// Reply timestamp text covered by its verified SAID.
    pub datetime: &'a str,
    /// One attached signer, still unverified.
    pub signer: DiscoverySigner<'a>,
}

/// Version of a previously accepted reply, persisted by the host to make
/// replay decisions restart-safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyVersion {
    /// The accepted signer's establishment sequence (zero for a
    /// nontransferable signer).
    pub establishment_sn: u128,
    /// UTC nanoseconds of the accepted reply's timestamp.
    pub utc_nanos: i128,
}

/// The two outcomes of the selected V1 discovery route judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryVerdict {
    /// An in-band reply is authenticated and may update host state.
    Authenticated(ReplyVersion),
    /// An OOBI URL or unsigned OOBI reply is only a fetch hint.
    UntrustedHint,
}

/// A rejected discovery reply.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DiscoveryError {
    /// A known route's selector fields are missing or inconsistent.
    #[error("malformed discovery route or payload")]
    MalformedRoute,
    /// The route is outside the selected discovery profile.
    #[error("unsupported discovery route")]
    UnsupportedRoute,
    /// An in-band reply has no signer attachment.
    #[error("discovery reply needs a signer")]
    MissingSigner,
    /// Multiple signer groups make the claimed authorizer ambiguous.
    #[error("discovery reply has ambiguous signers")]
    AmbiguousSigner,
    /// The signer AID differs from the route's authorizing owner.
    #[error("discovery signer differs from route owner")]
    WrongSigner,
    /// The signer AID differs from the sender a KERI 2.00 body names.
    #[error("discovery signer differs from the body's sender")]
    SenderMismatch,
    /// The host has not supplied the accepted historical signer KEL state.
    #[error("historical signer state is required")]
    MissingSignerState,
    /// Supplied signer state contradicts the claimed historical coordinate.
    #[error("historical signer state contradicts the attachment seal")]
    SignerStateMismatch,
    /// No attached signature set meets the historical authority threshold.
    #[error("discovery signature threshold did not verify")]
    BadSignature,
    /// The reply timestamp is not a strict RFC-3339 `date-time`.
    #[error("invalid reply timestamp")]
    InvalidTimestamp(#[source] TimestampError),
    /// This reply is stale or a replay under the same signer establishment.
    #[error("stale or replayed discovery reply")]
    Stale,
    /// A key-state notice needs the host's accepted subject KEL state.
    #[error("accepted key-state notice subject is required")]
    MissingSubjectState,
    /// A key-state notice disagrees with the host's accepted KEL head.
    #[error("key-state notice contradicts accepted KEL state")]
    SubjectStateMismatch,
}

impl DiscoveryError {
    /// Classify a reply error for host escrow or terminal rejection.
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        match self {
            Self::MissingSigner => Disposition::Awaiting(EvidenceKind::Signatures),
            Self::MissingSignerState => Disposition::Awaiting(EvidenceKind::DiscoverySignerState),
            Self::MissingSubjectState => Disposition::Awaiting(EvidenceKind::DiscoverySubjectState),
            Self::MalformedRoute
            | Self::UnsupportedRoute
            | Self::AmbiguousSigner
            | Self::WrongSigner
            | Self::SenderMismatch
            | Self::SignerStateMismatch
            | Self::BadSignature
            | Self::InvalidTimestamp(_)
            | Self::Stale
            | Self::SubjectStateMismatch => Disposition::Terminal,
        }
    }
}

impl DiscoveryReply<'_> {
    /// Authenticate one reply against its route owner and accepted historical
    /// signer state, then reject stale versions. The returned version is the
    /// host's durable replay marker if it accepts the reply.
    ///
    /// # Errors
    ///
    /// Missing evidence is classified as awaiting; inconsistent evidence,
    /// invalid signatures and stale replies are terminal.
    pub fn judge(
        &self,
        historical: Option<&KeyState<'_>>,
        previous: Option<ReplyVersion>,
    ) -> Result<ReplyVersion, DiscoveryError> {
        let utc_nanos = UtcTimestamp::parse(self.datetime)
            .map_err(DiscoveryError::InvalidTimestamp)?
            .unix_nanos();
        if !self.signer.signs_as(self.owner) {
            return Err(DiscoveryError::WrongSigner);
        }
        if self
            .sender
            .is_some_and(|sender| !self.signer.signs_as(sender))
        {
            return Err(DiscoveryError::SenderMismatch);
        }
        let establishment_sn = match self.signer {
            DiscoverySigner::Nontransferable { prefix, signature } => {
                if prefix.as_matter().code().is_transferable() {
                    return Err(DiscoveryError::WrongSigner);
                }
                verify(prefix.as_matter(), self.body, signature)
                    .map_err(|_err| DiscoveryError::BadSignature)?;
                0
            }
            DiscoverySigner::Transferable {
                identifier,
                sn,
                said,
                signatures,
            } => {
                let state = historical.ok_or(DiscoveryError::MissingSignerState)?;
                let establishment = sn.value();
                if state.prefix() != identifier
                    || state.sn().value() != establishment
                    || state.last_establishment().sn.value() != establishment
                    || state.last_establishment().said != said
                {
                    return Err(DiscoveryError::SignerStateMismatch);
                }
                Authority::new(state.keys(), state.threshold())
                    .verify(self.body, signatures)
                    .map_err(|_err| DiscoveryError::BadSignature)?;
                establishment
            }
        };
        if let Some(old) = previous
            && (establishment_sn < old.establishment_sn
                || (establishment_sn == old.establishment_sn && utc_nanos <= old.utc_nanos))
        {
            return Err(DiscoveryError::Stale);
        }
        Ok(ReplyVersion {
            establishment_sn,
            utc_nanos,
        })
    }
}

/// Role, transport scheme, and freshness policy for [`EndpointAuthorizationJudge`].
#[cfg(feature = "wire")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointAuthorizationPolicy<'a> {
    /// Required endpoint role in `/end/role/add` (e.g. `"agent"`).
    pub role: &'a str,
    /// Required location scheme in `/loc/scheme` (e.g. `"selo-tls"` or `"https"`).
    pub scheme: &'a str,
    /// Maximum permitted age of the `/end/role/add` timestamp in nanoseconds (`>= 0`).
    pub max_age_nanos: i128,
}

/// Host-accepted KEL states, replay watermarks, and evaluation clock for
/// [`EndpointAuthorizationJudge`].
#[cfg(feature = "wire")]
#[derive(Clone, Copy, Debug)]
pub struct EndpointAuthorizationEvidence<'a, 'k> {
    /// Accepted historical KEL state of the authorizing controller (`None` for basic `B...` AIDs).
    pub authorizer_state: Option<&'a KeyState<'k>>,
    /// Accepted historical KEL state of the endpoint (`None` for basic `B...` AIDs).
    pub endpoint_state: Option<&'a KeyState<'k>>,
    /// Previously accepted BADA version for `(cid, role, eid)`, if any.
    pub previous_end_role: Option<ReplyVersion>,
    /// Previously accepted BADA version for `(eid, scheme)`, if any.
    pub previous_location: Option<ReplyVersion>,
    /// Evaluation timestamp in UTC nanoseconds since Unix epoch.
    pub now_utc_nanos: i128,
}

/// Verified two-record BADA endpoint authorization (`/end/role/add` + `/loc/scheme`).
#[cfg(feature = "wire")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEndpointAuthorization {
    /// Authorizing controller identifier (`cid`).
    pub authorizer: Identifier<'static>,
    /// Authorized endpoint identifier (`eid`).
    pub endpoint: Identifier<'static>,
    /// Authenticated location URL (`url`).
    pub location: String,
    /// Accepted BADA version of the `/end/role/add` reply.
    pub authorized: ReplyVersion,
    /// Accepted BADA version of the `/loc/scheme` reply.
    pub located: ReplyVersion,
}

/// Rejection from [`EndpointAuthorizationJudge::verify`].
#[cfg(feature = "wire")]
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum EndpointAuthorizationError {
    /// Underlying discovery reply authentication or BADA replay check failed.
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    /// First reply is `/end/role/cut` instead of `/end/role/add`.
    #[error("endpoint role reply is not /end/role/add")]
    NotAnAdd,
    /// `/end/role/add` names a different role than `policy.role`.
    #[error("endpoint role does not match policy")]
    WrongRole,
    /// `/loc/scheme` names a different scheme than `policy.scheme`.
    #[error("location scheme does not match policy")]
    WrongScheme,
    /// `/end/role/add` and `/loc/scheme` name different endpoint AIDs.
    #[error("endpoint role and location replies name different endpoints")]
    EndpointMismatch,
    /// `policy.max_age_nanos` is negative.
    #[error("endpoint authorization max_age_nanos must be non-negative")]
    InvalidPolicyAge,
    /// `/end/role/add` timestamp lies strictly after `evidence.now_utc_nanos`.
    #[error("endpoint authorization timestamp is in the future")]
    FutureTimestamp,
    /// `/end/role/add` age strictly exceeds `policy.max_age_nanos`.
    #[error("endpoint authorization reply exceeded max_age_nanos")]
    Expired,
}

#[cfg(feature = "wire")]
impl EndpointAuthorizationError {
    /// Classify missing evidence (`Awaiting`) versus terminal rejection.
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        match self {
            Self::Discovery(err) => err.disposition(),
            Self::NotAnAdd
            | Self::WrongRole
            | Self::WrongScheme
            | Self::EndpointMismatch
            | Self::InvalidPolicyAge
            | Self::FutureTimestamp
            | Self::Expired => Disposition::Terminal,
        }
    }
}

/// Pure BADA-RUN judge joining an authorizer-signed `/end/role/add` reply with
/// an endpoint-signed `/loc/scheme` reply.
#[cfg(feature = "wire")]
pub struct EndpointAuthorizationJudge;

#[cfg(feature = "wire")]
struct VerifiedEndRole<'a> {
    controller: Identifier<'a>,
    endpoint: Identifier<'a>,
    version: ReplyVersion,
}

#[cfg(feature = "wire")]
struct VerifiedLocation<'a> {
    url: &'a str,
    version: ReplyVersion,
}

#[cfg(feature = "wire")]
impl EndpointAuthorizationJudge {
    /// Verify a paired `/end/role/add` and `/loc/scheme` against `evidence` and `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointAuthorizationError`] if either reply is malformed,
    /// unauthenticated, stale, mismatched on `eid`/role/scheme, in the future,
    /// or older than `policy.max_age_nanos`.
    pub fn verify(
        end_role: &RoutedMessage<'_>,
        location: &RoutedMessage<'_>,
        evidence: &EndpointAuthorizationEvidence<'_, '_>,
        policy: &EndpointAuthorizationPolicy<'_>,
    ) -> Result<VerifiedEndpointAuthorization, EndpointAuthorizationError> {
        if policy.max_age_nanos < 0 {
            return Err(EndpointAuthorizationError::InvalidPolicyAge);
        }
        let role_auth = Self::verify_end_role(end_role, evidence, policy.role)?;
        let loc_auth =
            Self::verify_location(location, &role_auth.endpoint, evidence, policy.scheme)?;
        Self::check_freshness(
            role_auth.version.utc_nanos,
            evidence.now_utc_nanos,
            policy.max_age_nanos,
        )?;
        Ok(VerifiedEndpointAuthorization {
            authorizer: role_auth.controller.into_static(),
            endpoint: role_auth.endpoint.into_static(),
            location: String::from(loc_auth.url),
            authorized: role_auth.version,
            located: loc_auth.version,
        })
    }

    fn verify_end_role<'a>(
        end_role: &'a RoutedMessage<'a>,
        evidence: &EndpointAuthorizationEvidence<'_, '_>,
        expected_role: &str,
    ) -> Result<VerifiedEndRole<'a>, EndpointAuthorizationError> {
        let claim = end_role
            .routed()
            .discovery_claim()
            .map_err(|_err| DiscoveryError::MalformedRoute)?
            .ok_or(DiscoveryError::UnsupportedRoute)?;
        let DiscoveryClaim::EndpointRole {
            add,
            controller,
            endpoint,
            role,
        } = claim
        else {
            return Err(DiscoveryError::UnsupportedRoute.into());
        };
        if !add {
            return Err(EndpointAuthorizationError::NotAnAdd);
        }
        if role != expected_role {
            return Err(EndpointAuthorizationError::WrongRole);
        }
        let DiscoveryVerdict::Authenticated(version) = DiscoveryJudge::reply(
            end_role,
            evidence.authorizer_state,
            None,
            evidence.previous_end_role,
        )?
        else {
            return Err(DiscoveryError::UnsupportedRoute.into());
        };
        Ok(VerifiedEndRole {
            controller,
            endpoint,
            version,
        })
    }

    fn verify_location<'a>(
        location: &'a RoutedMessage<'a>,
        expected_endpoint: &Identifier<'_>,
        evidence: &EndpointAuthorizationEvidence<'_, '_>,
        expected_scheme: &str,
    ) -> Result<VerifiedLocation<'a>, EndpointAuthorizationError> {
        let claim = location
            .routed()
            .discovery_claim()
            .map_err(|_err| DiscoveryError::MalformedRoute)?
            .ok_or(DiscoveryError::UnsupportedRoute)?;
        let DiscoveryClaim::Location {
            endpoint,
            scheme,
            url,
        } = claim
        else {
            return Err(DiscoveryError::UnsupportedRoute.into());
        };
        if &endpoint != expected_endpoint {
            return Err(EndpointAuthorizationError::EndpointMismatch);
        }
        if scheme != expected_scheme {
            return Err(EndpointAuthorizationError::WrongScheme);
        }
        let DiscoveryVerdict::Authenticated(version) = DiscoveryJudge::reply(
            location,
            evidence.endpoint_state,
            None,
            evidence.previous_location,
        )?
        else {
            return Err(DiscoveryError::UnsupportedRoute.into());
        };
        Ok(VerifiedLocation { url, version })
    }

    const fn check_freshness(
        authorized_nanos: i128,
        now_nanos: i128,
        max_age_nanos: i128,
    ) -> Result<(), EndpointAuthorizationError> {
        if authorized_nanos > now_nanos {
            return Err(EndpointAuthorizationError::FutureTimestamp);
        }
        let Some(age) = now_nanos.checked_sub(authorized_nanos) else {
            return Err(EndpointAuthorizationError::Expired);
        };
        if age > max_age_nanos {
            return Err(EndpointAuthorizationError::Expired);
        }
        Ok(())
    }
}
