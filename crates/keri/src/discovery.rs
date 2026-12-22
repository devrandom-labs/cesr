//! Pure V1 discovery reply authentication and replay judgment.
//!
//! The host supplies accepted historical KEL state and the previously
//! accepted reply version. This module fetches and stores nothing.

use cesr::core::primitives::{Cigar, Number, Siger};
use cesr::crypto::verify;
use keri_events::{BasicPrefix, Identifier, Said};

use crate::authority::Authority;
use crate::error::{Disposition, EvidenceKind};
use crate::state::KeyState;
use crate::timestamp::{TimestampError, UtcTimestamp};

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
                verify(prefix.as_matter(), self.body, signature)
                    .map_err(|_| DiscoveryError::BadSignature)?;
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
                    .map_err(|_| DiscoveryError::BadSignature)?;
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
