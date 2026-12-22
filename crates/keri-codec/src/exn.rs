//! The exn exchange envelope model — codec-facing vocabulary for KERI's
//! `exn` ilk (keripy `SerderKERI`, protocol `KERI`, version 1.0).
//!
//! The envelope is data, not a conversation: it names a route ([`Exn::route`]),
//! a payload ([`Exn::attributes`]), and optionally embeds ([`Exn::embeds`]).
//! The six IPEX routes travel in it through [`crate::ipex`]'s typed builders
//! and parsers; nothing here carries exchange-protocol state.
//!
//! Wire laws pinned against keripy `de59bc7d` (`peer/exchanging.py:
//! `specialExchange`, `core/eventing.py: `exchange`):
//!
//! - Pinned V1 `SerderKERI` renders `v,t,d,i,rp,p,dt,r,q,a,e` for every
//!   IPEX route. `core.exchange` initially omits `e` but its field domain
//!   supplies an empty `{}` before saidifying.
//! - `specialExchange` also renders `e`: `{}` when there are no embeds,
//!   otherwise `{<label>:<SAD>...,"d":<SAID>}` — the embeds map's own `d`
//!   is appended **after** the labels (`e["d"] = ""` then
//!   `Saider.saidify`, which updates the existing key in place).
//! - `rp` and `p` are always present; keripy writes `""` when unset.
//! - `a` is a field map, or — only for the v1 ESSR form — a bare SAID
//!   string; it is never independently SAIDified.
//!
//! KERI 2.00 (`serdering.py` `Fields[Protocols.keri][Vrsn_2_0][Ilks.exn]`,
//! `eventing.py: exchange`) renders `v,t,d,i,ri,x,p,dt,r,q,a`: the receiver
//! moves from `rp` to `ri`, `x` names the exchange (the SAID of its `xip`
//! inception, `""` when none) and there is no `e`. [`ExnRevision`] carries
//! the version-specific fields, so a KERI 2.00 envelope cannot hold embeds.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use cesr::core::matter::code::DigestCode;
use keri_events::acdc::SadBlock;
use keri_events::primitive::Said;
use keri_events::{Identifier, ProtocolGenusVersion};

use crate::error::CodecError;
use crate::traits::{Deserialize, JsonLimits, Serialize};

/// An exn exchange envelope (keripy `SerderKERI`, ilk `exn`).
///
/// Constructed by the [`crate::ipex`] builders, from an [`ExnDraft`]
/// ([`Exn::from_draft`]) or deserialized from wire bytes
/// ([`crate::Deserialize`]). Every path establishes the envelope's invariants
/// (fixed field order, always-present receiver/`p`/`dt`/`q`) itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exn<'a> {
    /// Pending builders have only a digest code; deserialized envelopes
    /// carry a verified SAID. Serialization returns the computed SAID.
    said: ExnSaid<'a>,
    /// Sender identifier (`i`) — required.
    issuer: Identifier<'a>,
    /// Receiver identifier (`rp` in KERI 1.0, `ri` in KERI 2.00); `""` on
    /// the wire for the IPEX factories, so absent here.
    reply_to: Option<Identifier<'a>>,
    /// Prior exchange message SAID (`p`) — the conversation chain link;
    /// `""` on the wire when this route starts a conversation.
    prior: Option<Said<'a>>,
    /// Creation timestamp (`dt`) — RFC-3339 ISO-8601 text. Builders take it
    /// explicitly; nothing here reads a clock.
    datetime: Cow<'a, str>,
    /// Route (`r`) — the handler path, e.g. `/ipex/grant`. Stored verbatim;
    /// the IPEX layer types the six `/ipex/*` routes.
    route: Cow<'a, str>,
    /// Modifiers (`q`) — a generic canonical JSON object map; `{}` for every
    /// IPEX route at this pin.
    modifiers: SadBlock<'a>,
    /// Attributes (`a`) — the route's payload map, or the v1 ESSR SAID form.
    attributes: ExnAttributes<'a>,
    /// The protocol version's own fields: KERI 1.0 embeds (`e`) or the
    /// KERI 2.00 exchange identifier (`x`).
    revision: ExnRevision<'a>,
}

/// The protocol-version-specific fields of an exn envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExnRevision<'a> {
    /// KERI 1.0: `v,t,d,i,rp,p,dt,r,q,a,e`.
    Keri10 {
        /// Embeds (`e`) — absent, empty, or the SAIDified per-label map.
        embeds: ExnEmbeds<'a>,
    },
    /// KERI 2.00: `v,t,d,i,ri,x,p,dt,r,q,a`.
    Keri20 {
        /// The exchange identifier (`x`) — the SAID of the exchange's
        /// `xip` inception; `None` for the wire `""` form.
        exchange: Option<Said<'a>>,
    },
}

impl ExnRevision<'_> {
    /// The protocol version this revision's field domain belongs to.
    #[must_use]
    pub const fn protocol(&self) -> ProtocolGenusVersion {
        match self {
            Self::Keri10 { .. } => ProtocolGenusVersion::Keri10,
            Self::Keri20 { .. } => ProtocolGenusVersion::Keri20,
        }
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> ExnRevision<'static> {
        match self {
            Self::Keri10 { embeds } => ExnRevision::Keri10 {
                embeds: embeds.into_static(),
            },
            Self::Keri20 { exchange } => ExnRevision::Keri20 {
                exchange: exchange.map(Said::into_static),
            },
        }
    }
}

/// The field values of a new exn envelope — the arguments of keripy
/// `eventing.exchange`. The protocol version, and so the receiver label and
/// the presence of `x` or `e`, follows `revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExnDraft<'s> {
    /// Sender identifier (`i`).
    pub sender: Identifier<'s>,
    /// Receiver identifier (`rp` in KERI 1.0, `ri` in KERI 2.00); `None`
    /// writes the wire `""` form.
    pub receiver: Option<Identifier<'s>>,
    /// Prior exchange message SAID (`p`); `None` writes the wire `""` form.
    pub prior: Option<Said<'s>>,
    /// Timestamp text (`dt`).
    pub datetime: &'s str,
    /// Route path (`r`).
    pub route: &'s str,
    /// Canonical JSON object of modifiers (`q`).
    pub modifiers: &'s str,
    /// Canonical JSON object of attributes (`a`).
    pub attributes: &'s str,
    /// The protocol version's own fields: KERI 1.0 embeds or the KERI 2.00
    /// exchange identifier.
    pub revision: ExnRevision<'s>,
}

/// The embeds a KERI 2.00 envelope reports: it has no `e` field.
const NO_EMBEDS: ExnEmbeds<'static> = ExnEmbeds::Absent;

/// The EXN `d` field before and after SAID verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExnSaid<'a> {
    /// A builder has chosen the digest code but has not serialized the body.
    Pending(DigestCode),
    /// The wire body was parsed and its digest verified.
    Verified(Said<'a>),
}

impl<'a> Exn<'a> {
    /// The verified envelope SAID, if this value was deserialized from wire.
    /// A newly built envelope has no SAID until [`crate::Serialize::serialize`]
    /// computes one; use the returned [`crate::SerializedExn::said`].
    #[must_use]
    pub const fn said(&self) -> Option<&Said<'a>> {
        match &self.said {
            ExnSaid::Pending(_) => None,
            ExnSaid::Verified(said) => Some(said),
        }
    }

    /// The digest code to use when serializing this envelope.
    #[must_use]
    pub const fn said_code(&self) -> DigestCode {
        match &self.said {
            ExnSaid::Pending(code) => *code,
            ExnSaid::Verified(said) => *said.as_matter().code(),
        }
    }

    /// The sender identifier (`i`).
    #[must_use]
    pub const fn issuer(&self) -> &Identifier<'a> {
        &self.issuer
    }

    /// The receiver identifier (`rp` in KERI 1.0, `ri` in KERI 2.00) —
    /// `None` for the wire `""` form.
    #[must_use]
    pub const fn reply_to(&self) -> Option<&Identifier<'a>> {
        self.reply_to.as_ref()
    }

    /// The prior exchange message SAID (`p`) — `None` for the wire `""` form.
    #[must_use]
    pub const fn prior(&self) -> Option<&Said<'a>> {
        self.prior.as_ref()
    }

    /// The creation timestamp (`dt`) — RFC-3339 ISO-8601 text.
    #[must_use]
    pub fn datetime(&self) -> &str {
        &self.datetime
    }

    /// The route (`r`) — the handler path, e.g. `/ipex/grant`.
    #[must_use]
    pub fn route(&self) -> &str {
        &self.route
    }

    /// The modifiers map (`q`) — a generic canonical JSON object.
    #[must_use]
    pub const fn modifiers(&self) -> &SadBlock<'a> {
        &self.modifiers
    }

    /// The attributes (`a`) — the route's payload, block or SAID form.
    #[must_use]
    pub const fn attributes(&self) -> &ExnAttributes<'a> {
        &self.attributes
    }

    /// The embeds (`e`) — absent, empty, or the per-label map. A KERI 2.00
    /// envelope has no `e` and reports [`ExnEmbeds::Absent`].
    #[must_use]
    pub const fn embeds(&self) -> &ExnEmbeds<'a> {
        match &self.revision {
            ExnRevision::Keri10 { embeds } => embeds,
            ExnRevision::Keri20 { .. } => &NO_EMBEDS,
        }
    }

    /// The protocol version's own fields.
    #[must_use]
    pub const fn revision(&self) -> &ExnRevision<'a> {
        &self.revision
    }

    /// The protocol version the envelope speaks.
    #[must_use]
    pub const fn protocol(&self) -> ProtocolGenusVersion {
        self.revision.protocol()
    }

    /// The KERI 2.00 exchange identifier (`x`); KERI 1.0 has none.
    #[must_use]
    pub const fn exchange(&self) -> Option<&Said<'a>> {
        match &self.revision {
            ExnRevision::Keri10 { .. } => None,
            ExnRevision::Keri20 { exchange } => exchange.as_ref(),
        }
    }

    /// The embedded SAD carried under one `e` label, if the embeds map form
    /// carries it. The payload is the embedded message's canonical body,
    /// preserved verbatim.
    #[must_use]
    pub fn embed(&self, label: &str) -> Option<&SadBlock<'a>> {
        match self.embeds() {
            ExnEmbeds::Map { entries, .. } => entries
                .iter()
                .find(|(entry_label, _)| entry_label.as_ref() == label)
                .map(|(_, block)| block),
            _ => None,
        }
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> Exn<'static> {
        Exn {
            said: match self.said {
                ExnSaid::Pending(code) => ExnSaid::Pending(code),
                ExnSaid::Verified(said) => ExnSaid::Verified(said.into_static()),
            },
            issuer: self.issuer.into_static(),
            reply_to: self.reply_to.map(keri_events::Identifier::into_static),
            prior: self.prior.map(Said::into_static),
            datetime: Cow::Owned(self.datetime.into_owned()),
            route: Cow::Owned(self.route.into_owned()),
            modifiers: self.modifiers.into_static(),
            attributes: self.attributes.into_static(),
            revision: self.revision.into_static(),
        }
    }

    /// Build the envelope a draft describes, with its SAID computed under
    /// Blake3-256 (keripy `Saider.saidify`'s default).
    ///
    /// The draft is rendered and read back through
    /// [`Deserialize::deserialize`], so the returned envelope is exactly what
    /// a receiver of its serialization parses.
    ///
    /// # Errors
    ///
    /// Every rejection of the read path: a `q` or `a` that is not a
    /// canonical JSON object, a `dt` or `r` that needs JSON escaping, an
    /// embeds map whose SAIDs do not verify, or a body over `limits`.
    pub fn from_draft(
        draft: &ExnDraft<'_>,
        limits: JsonLimits,
    ) -> Result<Exn<'static>, CodecError> {
        let pending = Exn::new(
            ExnSaid::Pending(DigestCode::Blake3_256),
            draft.sender.clone(),
            draft.receiver.clone(),
            draft.prior.clone(),
            Cow::Borrowed(draft.datetime),
            Cow::Borrowed(draft.route),
            SadBlock::verbatim(Cow::Borrowed(draft.modifiers)),
            ExnAttributes::Block(SadBlock::verbatim(Cow::Borrowed(draft.attributes))),
            draft.revision.clone(),
        );
        Exn::deserialize(pending.serialize()?.as_bytes(), limits)
    }

    /// Crate-internal constructor — the single establishment point for the
    /// envelope's invariants. The [`crate::ipex`] builders, [`Self::from_draft`]
    /// and the parser's typed lift are the only callers.
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "one argument per wire field; the constructor is the crate's single establishment point for the envelope invariants"
    )]
    pub(crate) const fn new(
        said: ExnSaid<'a>,
        issuer: Identifier<'a>,
        reply_to: Option<Identifier<'a>>,
        prior: Option<Said<'a>>,
        datetime: Cow<'a, str>,
        route: Cow<'a, str>,
        modifiers: SadBlock<'a>,
        attributes: ExnAttributes<'a>,
        revision: ExnRevision<'a>,
    ) -> Self {
        Self {
            said,
            issuer,
            reply_to,
            prior,
            datetime,
            route,
            modifiers,
            attributes,
            revision,
        }
    }
}

/// The exn `a` (attributes) field: the route's payload map, or — only for
/// the v1 ESSR exchange form — the bare SAID of an encrypted attachment.
///
/// In keripy the SAID form appears in the `diger` branch of
/// `peer/exchanging.py:specialExchange`; it is never independently
/// SAIDified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExnAttributes<'a> {
    /// The payload as a bare SAID string (v1 ESSR form).
    Said(Said<'a>),
    /// The payload as a canonical JSON object, carried verbatim.
    Block(SadBlock<'a>),
}

impl ExnAttributes<'_> {
    /// Detach from the source buffer by owning the payload.
    #[must_use]
    pub fn into_static(self) -> ExnAttributes<'static> {
        match self {
            Self::Said(said) => ExnAttributes::Said(said.into_static()),
            Self::Block(block) => ExnAttributes::Block(block.into_static()),
        }
    }
}

/// The exn `e` (embeds) field in its three verified v1 forms.
///
/// Pinned V1 `SerderKERI` emits `e` for every IPEX route (empty `{}` when
/// there are no embeds). `Absent` remains a read-side representation for
/// legacy EXN bodies that omit the key; A09 will resolve strict acceptance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExnEmbeds<'a> {
    /// A legacy EXN body with no `e` key.
    Absent,
    /// No embeds — the wire `e` is `{}` with no
    /// inner `d`.
    Empty,
    /// `specialExchange` with embeds. Each entry's payload is the embedded
    /// message's canonical body, carried verbatim. The map's own SAID
    /// (`d`) covers the entries and is the map's **last** key on the wire —
    /// keripy appends `e["d"]` after the labels and `Saider.saidify`
    /// updates the existing key in place.
    Map {
        /// The embeds map's own SAID (`d`).
        said: Said<'a>,
        /// The embeds in wire order: label → embedded canonical body.
        entries: Vec<(Cow<'a, str>, SadBlock<'a>)>,
    },
}

impl ExnEmbeds<'_> {
    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> ExnEmbeds<'static> {
        match self {
            Self::Absent => ExnEmbeds::Absent,
            Self::Empty => ExnEmbeds::Empty,
            Self::Map { said, entries } => ExnEmbeds::Map {
                said: said.into_static(),
                entries: entries
                    .into_iter()
                    .map(|(label, block)| (Cow::Owned(label.into_owned()), block.into_static()))
                    .collect(),
            },
        }
    }
}
