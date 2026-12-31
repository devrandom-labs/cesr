//! Pure blindable-registry state: the monotonic fold over an ACDC protocol
//! v2 registry's `rip`, `bup` and `upd` events (keripy
//! `acdc/messaging.py`, pin `de59bc7d834955c5b0273c62f6b8b6a0df150dc3`).
//!
//! keripy builds these events but has no processor for them at the pin, so
//! the laws here are the chain laws of every KERI log: an update names the
//! registry, follows the head at exactly the next sequence number and names
//! the head's SAID as its prior. Every event is authenticated by an accepted
//! issuer KEL event carrying the event seal `{i: registry, s: sn, d: SAID}`
//! — the TEL anchoring rule of the V1 registry fold ([`crate::RegistryState`]).
//!
//! The host supplies the accepted anchor; the fold performs no retrieval.
//! A `bup` records only its BLID, so state built from blinded updates
//! discloses nothing; [`BlindableRegistryState::reveal`] checks a disclosed
//! [`BlidAttributeBlock`] against the recorded BLID.

use cesr::core::primitives::Number;
use keri_events::{BlindableTelEvent, Identifier, KeriEvent, Said, Seal, TransactionDisclosure};
use thiserror::Error;

use crate::error::{Disposition, EvidenceKind};

#[cfg(feature = "wire")]
use keri_codec::BlidCommitment;
#[cfg(feature = "wire")]
use keri_codec::error::BlidError;
#[cfg(feature = "wire")]
use keri_events::BlidAttributeBlock;

mod encoding;
pub use encoding::{StoredBlindableField, StoredBlindableRegistry, StoredStateError};

/// Why a blindable registry event or reveal was rejected.
#[derive(Debug, Error)]
pub enum BlindableRegistryRejection {
    /// [`BlindableRegistryState::incept`] was given an update.
    #[error("registry state begins at a registry inception")]
    NotInception,
    /// A registry inception arrived for a registry already incepted.
    #[error("duplicate registry inception")]
    DuplicateInception,
    /// The update names another registry.
    #[error("update names registry {}, not {}", .found.to_qb64(), .expected.to_qb64())]
    WrongRegistry {
        /// The registry this state governs.
        expected: Said<'static>,
        /// The registry the update names.
        found: Said<'static>,
    },
    /// The update's sequence number is at or below the head, where an
    /// accepted event already sits: a replay or a fork.
    #[error(
        "update at sequence number {} does not advance the head at {}",
        .found.value(),
        .head.value()
    )]
    Stale {
        /// The head's sequence number.
        head: Number,
        /// The update's sequence number.
        found: Number,
    },
    /// The update skips past the next sequence number.
    #[error(
        "update at sequence number {} skips the next sequence number {}",
        .found.value(),
        .expected.value()
    )]
    Gap {
        /// The next sequence number.
        expected: Number,
        /// The update's sequence number.
        found: Number,
    },
    /// The update's prior does not name the head.
    #[error("update prior {} does not name the head {}", .found.to_qb64(), .expected.to_qb64())]
    PriorMismatch {
        /// The head's SAID.
        expected: Said<'static>,
        /// The update's prior.
        found: Said<'static>,
    },
    /// No accepted issuer KEL anchor was supplied.
    #[error("issuer KEL anchor is missing")]
    MissingAnchor,
    /// The supplied KEL event belongs to another identifier than the issuer.
    #[error("anchoring KEL event belongs to {found:?}, not the issuer")]
    AnchorIssuerMismatch {
        /// The anchoring event's controller.
        found: Identifier<'static>,
    },
    /// The supplied KEL event carries no seal for this registry event.
    #[error("anchoring KEL event does not seal the registry event")]
    UnsealedEvent,
    /// [`BlindableRegistryState::reveal`] on a head that is not a blinded
    /// update.
    #[error("the registry head is not a blinded update")]
    NotBlinded,
    /// The revealed block does not hash to the recorded BLID.
    #[cfg(feature = "wire")]
    #[error(transparent)]
    Blid(#[from] BlidError),
}

impl BlindableRegistryRejection {
    /// Whether a contested (`DuplicateInception` or `Stale`) rejection is an
    /// exact idempotent replay of `state`'s accepted head event.
    #[must_use]
    pub fn is_replay_of_head(
        &self,
        state: &BlindableRegistryState,
        event: &BlindableTelEvent<'_>,
    ) -> bool {
        let same_slot = match self {
            Self::DuplicateInception => state.sn().value() == 0,
            Self::Stale { head, found } => {
                head.value() == state.sn().value() && found.value() == state.sn().value()
            }
            _ => false,
        };
        let registry_matches = event.registry() == state.id();
        let sn_matches = event.sn().value() == state.sn().value();
        let said_matches = event.said() == state.latest();
        if !(same_slot && registry_matches && sn_matches && said_matches) {
            return false;
        }
        match (event, state.head()) {
            (BlindableTelEvent::Inception(_), RegistryHeadState::Incepted) => true,
            (BlindableTelEvent::BlindedUpdate(bup), RegistryHeadState::Blinded { blid }) => {
                bup.blid() == blid
            }
            (BlindableTelEvent::Update(upd), RegistryHeadState::Disclosed(disclosed)) => {
                upd.disclosure() == disclosed
            }
            _ => false,
        }
    }

    /// Classify the rejection, as the key-event and V1 registry folds do.
    /// More evidence cures two verdicts: a missing anchor, and a gap, which
    /// waits for the updates before it. An event at a sequence number that
    /// is already occupied — a second inception, or an update at or below
    /// the head — is contested. Every other verdict is a function of the
    /// event and the accepted state, so it is terminal.
    #[must_use]
    pub const fn disposition(&self) -> Disposition {
        match self {
            Self::MissingAnchor => Disposition::Awaiting(EvidenceKind::KelAnchor),
            Self::Gap { expected, .. } => Disposition::Awaiting(EvidenceKind::PriorEvents {
                expected_sn: expected.value(),
            }),
            Self::DuplicateInception | Self::Stale { .. } => Disposition::Contested,
            Self::NotInception
            | Self::WrongRegistry { .. }
            | Self::PriorMismatch { .. }
            | Self::AnchorIssuerMismatch { .. }
            | Self::UnsealedEvent
            | Self::NotBlinded => Disposition::Terminal,
            #[cfg(feature = "wire")]
            Self::Blid(_) => Disposition::Terminal,
        }
    }
}

/// The transaction state the registry head records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryHeadState {
    /// The registry has no update yet.
    Incepted,
    /// The head is a blinded update: only its BLID is known.
    Blinded {
        /// The BLID the head commits to.
        blid: Said<'static>,
    },
    /// The head is an unblinded update.
    Disclosed(TransactionDisclosure<'static>),
}

/// A blindable registry's accepted state: its identity, issuer and head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindableRegistryState {
    id: Said<'static>,
    issuer: Identifier<'static>,
    sn: Number,
    latest: Said<'static>,
    head: RegistryHeadState,
}

impl BlindableRegistryState {
    /// Seed the state from a registry inception anchored by an accepted
    /// issuer KEL event.
    ///
    /// # Errors
    ///
    /// [`BlindableRegistryRejection::NotInception`] for an update, or an
    /// anchor rejection.
    pub fn incept(
        event: &BlindableTelEvent<'_>,
        anchor: Option<&KeriEvent<'_>>,
    ) -> Result<Self, BlindableRegistryRejection> {
        let BlindableTelEvent::Inception(rip) = event else {
            return Err(BlindableRegistryRejection::NotInception);
        };
        Self::check_anchor(rip.issuer(), event, anchor)?;
        Ok(Self {
            id: rip.said().clone().into_static(),
            issuer: rip.issuer().clone().into_static(),
            sn: event.sn(),
            latest: rip.said().clone().into_static(),
            head: RegistryHeadState::Incepted,
        })
    }

    /// Fold one update into a new state; `self` is unchanged.
    ///
    /// # Errors
    ///
    /// [`BlindableRegistryRejection`] naming the first violated law, checked
    /// in order: inception, registry, sequence, prior, anchor.
    pub fn ingest(
        &self,
        event: &BlindableTelEvent<'_>,
        anchor: Option<&KeriEvent<'_>>,
    ) -> Result<Self, BlindableRegistryRejection> {
        let (head, prior) = match event {
            BlindableTelEvent::Inception(_) => {
                return Err(BlindableRegistryRejection::DuplicateInception);
            }
            BlindableTelEvent::BlindedUpdate(bup) => (
                RegistryHeadState::Blinded {
                    blid: bup.blid().clone().into_static(),
                },
                &bup.header().prior,
            ),
            BlindableTelEvent::Update(upd) => (
                RegistryHeadState::Disclosed(upd.disclosure().clone().into_static()),
                &upd.header().prior,
            ),
        };
        if event.registry() != &self.id {
            return Err(BlindableRegistryRejection::WrongRegistry {
                expected: self.id.clone(),
                found: event.registry().clone().into_static(),
            });
        }
        let found = event.sn();
        let head_sn = self.sn.value();
        // At the largest sequence number there is no next one, and every
        // update is at or below the head.
        let expected = match head_sn.checked_add(1) {
            Some(next) if found.value() > head_sn => Number::new(next),
            _ => {
                return Err(BlindableRegistryRejection::Stale {
                    head: self.sn,
                    found,
                });
            }
        };
        if found.value() != expected.value() {
            return Err(BlindableRegistryRejection::Gap { expected, found });
        }
        if prior != &self.latest {
            return Err(BlindableRegistryRejection::PriorMismatch {
                expected: self.latest.clone(),
                found: prior.clone().into_static(),
            });
        }
        Self::check_anchor(&self.issuer, event, anchor)?;
        Ok(Self {
            id: self.id.clone(),
            issuer: self.issuer.clone(),
            sn: expected,
            latest: event.said().clone().into_static(),
            head,
        })
    }

    /// Check a disclosed attribute block against the head's BLID and return
    /// the disclosure it reveals.
    ///
    /// # Errors
    ///
    /// [`BlindableRegistryRejection::NotBlinded`] when the head is not a
    /// blinded update, or [`BlindableRegistryRejection::Blid`] when the block
    /// does not hash to the recorded BLID.
    #[cfg(feature = "wire")]
    pub fn reveal<'b>(
        &self,
        block: &'b BlidAttributeBlock<'b>,
    ) -> Result<&'b TransactionDisclosure<'b>, BlindableRegistryRejection> {
        let RegistryHeadState::Blinded { blid } = &self.head else {
            return Err(BlindableRegistryRejection::NotBlinded);
        };
        block.verify_blid(blid)?;
        Ok(&block.disclosure)
    }

    fn check_anchor(
        issuer: &Identifier<'_>,
        event: &BlindableTelEvent<'_>,
        anchor: Option<&KeriEvent<'_>>,
    ) -> Result<(), BlindableRegistryRejection> {
        let accepted = anchor.ok_or(BlindableRegistryRejection::MissingAnchor)?;
        if accepted.prefix() != issuer {
            return Err(BlindableRegistryRejection::AnchorIssuerMismatch {
                found: accepted.prefix().clone().into_static(),
            });
        }
        let sealed = accepted.anchors().iter().any(|seal| {
            matches!(
                seal,
                Seal::Event { i: Identifier::SelfAddressing(i), s, d }
                    if i == event.registry()
                        && s.value() == event.sn().value()
                        && d == event.said()
            )
        });
        if !sealed {
            return Err(BlindableRegistryRejection::UnsealedEvent);
        }
        Ok(())
    }

    /// The registry identifier: the inception's SAID.
    #[must_use]
    pub const fn id(&self) -> &Said<'static> {
        &self.id
    }

    /// The issuer whose KEL anchors the registry.
    #[must_use]
    pub const fn issuer(&self) -> &Identifier<'static> {
        &self.issuer
    }

    /// The head's sequence number.
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// The head's SAID.
    #[must_use]
    pub const fn latest(&self) -> &Said<'static> {
        &self.latest
    }

    /// The transaction state the head records.
    #[must_use]
    pub const fn head(&self) -> &RegistryHeadState {
        &self.head
    }
}
