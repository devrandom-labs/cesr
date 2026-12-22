//! Blindable registry vocabulary: ACDC protocol v2 registries whose state
//! updates may be blinded.
//!
//! Sources: keripy `acdc/messaging.py` `regcept`/`blindate`/`update` and
//! `core/structing.py` `Blinder`, pin
//! `de59bc7d834955c5b0273c62f6b8b6a0df150dc3`.
//!
//! A registry begins with a registry inception (`rip`, wire fields
//! `v,t,d,u,i,n,dt`). Each later event names the registry (`rd`), its
//! sequence number (`n`) and its prior event's SAID (`p`), and either
//! discloses the transaction state (`upd`: `td` ACDC SAID, `ts` state text)
//! or commits to it blinded (`bup`: `b`, a BLID). A BLID is the SAID of a
//! [`BlidAttributeBlock`] — the salted uuid, the disclosure and an optional
//! issuee key-state binding — so an observer holding only the `bup` learns
//! nothing, while a verifier given the block recomputes the BLID.
//!
//! Like the KEL and TEL events these types are pure data. The `v` version
//! string, the SAIDs and the BLID digest belong to `keri-codec`; the
//! sequence, chain and anchor laws to the `keri-rs` registry fold.

use alloc::borrow::Cow;

use cesr::core::primitives::{Noncer, Number};
use thiserror::Error;

use crate::identifier::Identifier;
use crate::primitive::Said;

/// A transaction state text that is empty. keripy encodes an absent state as
/// the empty string; here absence is `None`, so `Some("")` cannot alias it.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("transaction state text is empty; an absent state is `None`")]
pub struct EmptyTransactionState;

/// A sequenced registry update placed at sequence number 0, which belongs to
/// the registry inception (keripy `regcept`: "sn for registry incept must
/// be 0").
#[derive(Debug, Error, PartialEq, Eq)]
#[error("registry update at sequence number 0, which belongs to the inception")]
pub struct InceptionSequenceError;

/// The state text of a transaction event (keripy `ts`, a `Labeler` text
/// value), never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionState<'a>(Cow<'a, str>);

impl<'a> TransactionState<'a> {
    /// Wraps a non-empty state text.
    ///
    /// # Errors
    ///
    /// [`EmptyTransactionState`] for the empty string.
    pub fn new(text: Cow<'a, str>) -> Result<Self, EmptyTransactionState> {
        if text.is_empty() {
            return Err(EmptyTransactionState);
        }
        Ok(Self(text))
    }

    /// The state text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Detach from the source buffer by owning the text.
    #[must_use]
    pub fn into_static(self) -> TransactionState<'static> {
        TransactionState(Cow::Owned(self.0.into_owned()))
    }
}

/// What a state update discloses: the transaction event ACDC's SAID (`td`)
/// and the state text (`ts`), each absent as a placeholder (keripy
/// `Blinder.blind`: "may be empty for placeholder").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionDisclosure<'a> {
    /// The transaction event ACDC's SAID.
    pub acdc: Option<Said<'a>>,
    /// The transaction state text.
    pub state: Option<TransactionState<'a>>,
}

impl TransactionDisclosure<'_> {
    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> TransactionDisclosure<'static> {
        TransactionDisclosure {
            acdc: self.acdc.map(Said::into_static),
            state: self.state.map(TransactionState::into_static),
        }
    }
}

/// The issuee key state a bound blinded state cross-anchors.
///
/// keripy `BoundState` `bn`/`bd`: the placeholder is `bn = 0` with an empty
/// `bd`; a non-zero `bn` without a `bd` has no meaning and no variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStateBinding<'a> {
    /// No key event bound yet (`bn = 0`, `bd` empty).
    Placeholder,
    /// The issuee's latest key event at the time of the update.
    Event {
        /// The key event's sequence number (`bn`).
        sn: Number,
        /// The key event's SAID (`bd`).
        said: Said<'a>,
    },
}

impl KeyStateBinding<'_> {
    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> KeyStateBinding<'static> {
        match self {
            Self::Placeholder => KeyStateBinding::Placeholder,
            Self::Event { sn, said } => KeyStateBinding::Event {
                sn,
                said: said.into_static(),
            },
        }
    }
}

/// The blinded attribute block whose SAID is a BLID — keripy `Blinder` over
/// `BlindState(d,u,td,ts)` or, with a binding, `BoundState(d,u,td,ts,bn,bd)`.
///
/// The block carries no SAID of its own: the BLID is derived by `keri-codec`
/// from these fields, so a block cannot claim a BLID it does not hash to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlidAttributeBlock<'a> {
    /// The blinding factor (`u`). keripy derives it as a `Salt_256` nonce
    /// from the shared salt stretched along the update's sequence number.
    pub uuid: Noncer<'a>,
    /// The disclosed transaction state (`td`, `ts`).
    pub disclosure: TransactionDisclosure<'a>,
    /// The issuee key-state binding (`bn`, `bd`), when the block is bound.
    pub binding: Option<KeyStateBinding<'a>>,
}

impl BlidAttributeBlock<'_> {
    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> BlidAttributeBlock<'static> {
        BlidAttributeBlock {
            uuid: self.uuid.into_static(),
            disclosure: self.disclosure.into_static(),
            binding: self.binding.map(KeyStateBinding::into_static),
        }
    }
}

/// The wire ilk (`t`) of a blindable registry event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlindableIlk {
    /// Registry inception (`rip`).
    Rip,
    /// Blinded state update (`bup`).
    Bup,
    /// Unblinded state update (`upd`).
    Upd,
}

impl BlindableIlk {
    /// The `t` field value.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Rip => "rip",
            Self::Bup => "bup",
            Self::Upd => "upd",
        }
    }
}

/// Registry inception (`rip`) — keripy `regcept`. The registry identifier is
/// the inception's SAID and its sequence number is 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindableRegistryInception<'a> {
    said: Said<'a>,
    uuid: Noncer<'a>,
    issuer: Identifier<'a>,
    datetime: Cow<'a, str>,
}

impl<'a> BlindableRegistryInception<'a> {
    /// Assembles a registry inception. It has no structural law of its own:
    /// the SAID is verified by `keri-codec` and the issuer anchor by the
    /// `keri-rs` fold.
    #[must_use]
    pub const fn new(
        said: Said<'a>,
        uuid: Noncer<'a>,
        issuer: Identifier<'a>,
        datetime: Cow<'a, str>,
    ) -> Self {
        Self {
            said,
            uuid,
            issuer,
            datetime,
        }
    }

    /// The inception SAID (`d`), which is the registry identifier.
    #[must_use]
    pub const fn said(&self) -> &Said<'a> {
        &self.said
    }

    /// The registry nonce (`u`).
    #[must_use]
    pub const fn uuid(&self) -> &Noncer<'a> {
        &self.uuid
    }

    /// The issuer whose KEL anchors the registry (`i`).
    #[must_use]
    pub const fn issuer(&self) -> &Identifier<'a> {
        &self.issuer
    }

    /// The creation datetime (`dt`), RFC-3339 text.
    #[must_use]
    pub fn datetime(&self) -> &str {
        &self.datetime
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> BlindableRegistryInception<'static> {
        BlindableRegistryInception {
            said: self.said.into_static(),
            uuid: self.uuid.into_static(),
            issuer: self.issuer.into_static(),
            datetime: Cow::Owned(self.datetime.into_owned()),
        }
    }
}

/// The fields every sequenced registry update shares (`d`, `rd`, `n`, `p`,
/// `dt`), named so the update constructors take one value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryUpdateHeader<'a> {
    /// The update's SAID (`d`).
    pub said: Said<'a>,
    /// The registry identifier — the inception's SAID (`rd`).
    pub registry: Said<'a>,
    /// The update's sequence number (`n`).
    pub sn: Number,
    /// The prior event's SAID (`p`).
    pub prior: Said<'a>,
    /// The update datetime (`dt`), RFC-3339 text.
    pub datetime: Cow<'a, str>,
}

impl RegistryUpdateHeader<'_> {
    const fn check(&self) -> Result<(), InceptionSequenceError> {
        if self.sn.value() == 0 {
            return Err(InceptionSequenceError);
        }
        Ok(())
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> RegistryUpdateHeader<'static> {
        RegistryUpdateHeader {
            said: self.said.into_static(),
            registry: self.registry.into_static(),
            sn: self.sn,
            prior: self.prior.into_static(),
            datetime: Cow::Owned(self.datetime.into_owned()),
        }
    }
}

/// Blinded state update (`bup`) — keripy `blindate`. Commits to the
/// transaction state through a BLID (`b`) without disclosing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindedStateUpdate<'a> {
    header: RegistryUpdateHeader<'a>,
    blid: Said<'a>,
}

impl<'a> BlindedStateUpdate<'a> {
    /// Creates a blinded update, enforcing that it is not at sequence
    /// number 0.
    ///
    /// # Errors
    ///
    /// [`InceptionSequenceError`] at sequence number 0.
    #[cfg_attr(
        not(feature = "test-utils"),
        doc = "",
        doc = " Without the `test-utils` feature the unchecked constructor does not exist:",
        doc = "",
        doc = " ```compile_fail,E0599",
        doc = " let _ = keri_events::BlindedStateUpdate::new_unchecked;",
        doc = " ```"
    )]
    pub fn new(
        header: RegistryUpdateHeader<'a>,
        blid: Said<'a>,
    ) -> Result<Self, InceptionSequenceError> {
        header.check()?;
        Ok(Self { header, blid })
    }

    /// Assembles a blinded update WITHOUT the sequence check — test-only,
    /// for forging updates that violate the law [`Self::new`] enforces.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn new_unchecked(header: RegistryUpdateHeader<'a>, blid: Said<'a>) -> Self {
        Self { header, blid }
    }

    /// The shared update fields.
    #[must_use]
    pub const fn header(&self) -> &RegistryUpdateHeader<'a> {
        &self.header
    }

    /// The BLID (`b`): the SAID of the blinded attribute block.
    #[must_use]
    pub const fn blid(&self) -> &Said<'a> {
        &self.blid
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> BlindedStateUpdate<'static> {
        BlindedStateUpdate {
            header: self.header.into_static(),
            blid: self.blid.into_static(),
        }
    }
}

/// Unblinded state update (`upd`) — keripy `update`. Discloses the
/// transaction state directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateUpdate<'a> {
    header: RegistryUpdateHeader<'a>,
    disclosure: TransactionDisclosure<'a>,
}

impl<'a> StateUpdate<'a> {
    /// Creates an unblinded update, enforcing that it is not at sequence
    /// number 0.
    ///
    /// # Errors
    ///
    /// [`InceptionSequenceError`] at sequence number 0.
    #[cfg_attr(
        not(feature = "test-utils"),
        doc = "",
        doc = " Without the `test-utils` feature the unchecked constructor does not exist:",
        doc = "",
        doc = " ```compile_fail,E0599",
        doc = " let _ = keri_events::StateUpdate::new_unchecked;",
        doc = " ```"
    )]
    pub fn new(
        header: RegistryUpdateHeader<'a>,
        disclosure: TransactionDisclosure<'a>,
    ) -> Result<Self, InceptionSequenceError> {
        header.check()?;
        Ok(Self { header, disclosure })
    }

    /// Assembles an unblinded update WITHOUT the sequence check — test-only,
    /// for forging updates that violate the law [`Self::new`] enforces.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn new_unchecked(
        header: RegistryUpdateHeader<'a>,
        disclosure: TransactionDisclosure<'a>,
    ) -> Self {
        Self { header, disclosure }
    }

    /// The shared update fields.
    #[must_use]
    pub const fn header(&self) -> &RegistryUpdateHeader<'a> {
        &self.header
    }

    /// The disclosed transaction state (`td`, `ts`).
    #[must_use]
    pub const fn disclosure(&self) -> &TransactionDisclosure<'a> {
        &self.disclosure
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> StateUpdate<'static> {
        StateUpdate {
            header: self.header.into_static(),
            disclosure: self.disclosure.into_static(),
        }
    }
}

/// A blindable registry event (`rip`, `bup`, `upd`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlindableTelEvent<'a> {
    /// Registry inception (`rip`).
    Inception(BlindableRegistryInception<'a>),
    /// Blinded state update (`bup`).
    BlindedUpdate(BlindedStateUpdate<'a>),
    /// Unblinded state update (`upd`).
    Update(StateUpdate<'a>),
}

impl<'a> BlindableTelEvent<'a> {
    /// The event's wire ilk.
    #[must_use]
    pub const fn ilk(&self) -> BlindableIlk {
        match self {
            Self::Inception(_) => BlindableIlk::Rip,
            Self::BlindedUpdate(_) => BlindableIlk::Bup,
            Self::Update(_) => BlindableIlk::Upd,
        }
    }

    /// The event's SAID (`d`).
    #[must_use]
    pub const fn said(&self) -> &Said<'a> {
        match self {
            Self::Inception(rip) => rip.said(),
            Self::BlindedUpdate(bup) => &bup.header.said,
            Self::Update(upd) => &upd.header.said,
        }
    }

    /// The registry the event belongs to: the inception's own SAID, or an
    /// update's `rd`.
    #[must_use]
    pub const fn registry(&self) -> &Said<'a> {
        match self {
            Self::Inception(rip) => rip.said(),
            Self::BlindedUpdate(bup) => &bup.header.registry,
            Self::Update(upd) => &upd.header.registry,
        }
    }

    /// The event's sequence number: 0 for the inception, `n` for an update.
    #[must_use]
    pub const fn sn(&self) -> Number {
        match self {
            Self::Inception(_) => Number::new(0),
            Self::BlindedUpdate(bup) => bup.header.sn,
            Self::Update(upd) => upd.header.sn,
        }
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> BlindableTelEvent<'static> {
        match self {
            Self::Inception(rip) => BlindableTelEvent::Inception(rip.into_static()),
            Self::BlindedUpdate(bup) => BlindableTelEvent::BlindedUpdate(bup.into_static()),
            Self::Update(upd) => BlindableTelEvent::Update(upd.into_static()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::DigestCode;

    fn said(byte: u8) -> Said<'static> {
        Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(vec![byte; 32])
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn header(sn: u128) -> RegistryUpdateHeader<'static> {
        RegistryUpdateHeader {
            said: said(1),
            registry: said(2),
            sn: Number::new(sn),
            prior: said(3),
            datetime: Cow::Borrowed("2026-10-01T00:00:01.000000+00:00"),
        }
    }

    #[test]
    fn updates_reject_the_inception_sequence_number() {
        assert_eq!(
            BlindedStateUpdate::new(header(0), said(4)),
            Err(InceptionSequenceError)
        );
        let disclosure = TransactionDisclosure {
            acdc: None,
            state: None,
        };
        assert_eq!(
            StateUpdate::new(header(0), disclosure.clone()),
            Err(InceptionSequenceError)
        );
        let bup = BlindedStateUpdate::new(header(1), said(4)).unwrap();
        assert_eq!(bup.header().sn, Number::new(1));
        let upd = StateUpdate::new(header(u128::MAX), disclosure).unwrap();
        assert_eq!(BlindableTelEvent::Update(upd).sn(), Number::new(u128::MAX));
    }

    #[test]
    fn transaction_state_rejects_empty_text() {
        assert_eq!(
            TransactionState::new(Cow::Borrowed("")),
            Err(EmptyTransactionState)
        );
        assert_eq!(
            TransactionState::new(Cow::Borrowed("issued"))
                .unwrap()
                .as_str(),
            "issued"
        );
    }

    #[test]
    fn event_accessors_route_by_variant() {
        let bup =
            BlindableTelEvent::BlindedUpdate(BlindedStateUpdate::new(header(7), said(4)).unwrap());
        assert_eq!(bup.ilk().code(), "bup");
        assert_eq!(bup.said(), &said(1));
        assert_eq!(bup.registry(), &said(2));
        assert_eq!(bup.sn(), Number::new(7));
        assert_eq!(BlindableIlk::Rip.code(), "rip");
        assert_eq!(BlindableIlk::Upd.code(), "upd");
    }
}
