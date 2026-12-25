//! Builders for ACDC protocol v2 blindable registry events (`rip`, `bup`, `upd`).
//!
//! Mirrors `keripy` `src/keri/acdc/messaging.py` (`regcept`, `blindate`,
//! `update`, pin `de59bc7d`), deriving SAIDs under `Blake3_256` and enforcing
//! the `sn >= 1` update sequence domain.

use alloc::borrow::Cow;

use cesr::core::matter::code::DigestCode;
use cesr::core::primitives::{Noncer, Number};
use keri_events::{
    BlindableRegistryInception, BlindableTelEvent, BlindedStateUpdate, Identifier,
    RegistryUpdateHeader, Said, StateUpdate, TransactionDisclosure, TransactionState,
};

use super::dummy_saider;
use crate::codec::blindable::SerializedBlindableEvent;
use crate::error::{BlindableCodecError, CodecError, SaidError};
use crate::traits::Serialize as _;

/// Default SAID code for blindable registry factories (`keripy` `Saider.saidify`).
const BLINDABLE_SAID_CODE: DigestCode = DigestCode::Blake3_256;

fn placeholder_said() -> Result<Said<'static>, SaidError> {
    Ok(Said::from_matter(dummy_saider(BLINDABLE_SAID_CODE)?))
}

/// Blindable registry inception (`rip`) builder — `keripy` `regcept`.
#[derive(Debug, Clone)]
#[must_use]
pub struct BlindableRegistryInceptionBuilder {
    issuer: Identifier<'static>,
    uuid: Noncer<'static>,
    datetime: Cow<'static, str>,
}

impl BlindableRegistryInceptionBuilder {
    /// Start a blindable registry inception for `issuer` with registry nonce
    /// `uuid` (`u`) and RFC-3339 timestamp `datetime` (`dt`).
    pub fn new(
        issuer: Identifier<'_>,
        uuid: Noncer<'_>,
        datetime: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            issuer: issuer.into_static(),
            uuid: uuid.into_static(),
            datetime: datetime.into(),
        }
    }

    /// Serialize the `rip` event and compute its SAID.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] on canonical JSON or digest failure.
    pub fn build(self) -> Result<SerializedBlindableEvent, CodecError> {
        let event = BlindableTelEvent::Inception(BlindableRegistryInception::new(
            placeholder_said()?,
            self.uuid,
            self.issuer,
            self.datetime,
        ));
        event.serialize()
    }
}

/// Blinded state update (`bup`) builder — `keripy` `blindate`.
#[derive(Debug, Clone)]
#[must_use]
pub struct BlindedStateUpdateBuilder {
    registry: Said<'static>,
    sn: u128,
    prior: Said<'static>,
    datetime: Cow<'static, str>,
    blid: Said<'static>,
}

impl BlindedStateUpdateBuilder {
    /// Start a blinded state update at `sn` (`>= 1`) chaining from `prior` and
    /// committing to `blid` (`b`).
    pub fn new(
        registry: Said<'_>,
        sn: u128,
        prior: Said<'_>,
        datetime: impl Into<Cow<'static, str>>,
        blid: Said<'_>,
    ) -> Self {
        Self {
            registry: registry.into_static(),
            sn,
            prior: prior.into_static(),
            datetime: datetime.into(),
            blid: blid.into_static(),
        }
    }

    /// Validate sequence-number bounds (`sn >= 1`) and serialize the `bup` event.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::Blindable`] when `sn == 0`, or any canonical JSON
    /// / digest failure.
    pub fn build(self) -> Result<SerializedBlindableEvent, CodecError> {
        let header = RegistryUpdateHeader {
            said: placeholder_said()?,
            registry: self.registry,
            sn: Number::new(self.sn),
            prior: self.prior,
            datetime: self.datetime,
        };
        let update =
            BlindedStateUpdate::new(header, self.blid).map_err(BlindableCodecError::from)?;
        BlindableTelEvent::BlindedUpdate(update).serialize()
    }
}

/// Unblinded / bound state update (`upd`) builder — `keripy` `update`.
#[derive(Debug, Clone)]
#[must_use]
pub struct BoundStateUpdateBuilder {
    registry: Said<'static>,
    sn: u128,
    prior: Said<'static>,
    datetime: Cow<'static, str>,
    acdc: Option<Said<'static>>,
    state: Option<TransactionState<'static>>,
}

impl BoundStateUpdateBuilder {
    /// Start an unblinded state update at `sn` (`>= 1`) chaining from `prior`.
    pub fn new(
        registry: Said<'_>,
        sn: u128,
        prior: Said<'_>,
        datetime: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            registry: registry.into_static(),
            sn,
            prior: prior.into_static(),
            datetime: datetime.into(),
            acdc: None,
            state: None,
        }
    }

    /// Disclose the governed credential's SAID (`td`).
    pub fn acdc(mut self, acdc: Said<'_>) -> Self {
        self.acdc = Some(acdc.into_static());
        self
    }

    /// Disclose the transaction state label (`ts`).
    pub fn state(mut self, state: TransactionState<'_>) -> Self {
        self.state = Some(state.into_static());
        self
    }

    /// Validate sequence-number bounds (`sn >= 1`) and serialize the `upd` event.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::Blindable`] when `sn == 0`, or any canonical JSON
    /// / digest failure.
    pub fn build(self) -> Result<SerializedBlindableEvent, CodecError> {
        let header = RegistryUpdateHeader {
            said: placeholder_said()?,
            registry: self.registry,
            sn: Number::new(self.sn),
            prior: self.prior,
            datetime: self.datetime,
        };
        let disclosure = TransactionDisclosure {
            acdc: self.acdc,
            state: self.state,
        };
        let update = StateUpdate::new(header, disclosure).map_err(BlindableCodecError::from)?;
        BlindableTelEvent::Update(update).serialize()
    }
}
