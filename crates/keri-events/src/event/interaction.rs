#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::{vec, vec::Vec};
use cesr::core::primitives::Number;

use crate::identifier::Identifier;
use crate::message_type::MessageType;
use crate::primitive::Said;
use crate::protocol::ProtocolGenusVersion;
use crate::seal::Seal;

/// An interaction event that anchors data without changing keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InteractionEvent<'a> {
    prefix: Identifier<'a>,
    sn: Number,
    said: Said<'a>,
    prior_event_said: Said<'a>,
    anchors: Vec<Seal<'a>>,
    protocol: ProtocolGenusVersion,
}

impl<'a> InteractionEvent<'a> {
    /// Wire tag for the `t` field.
    pub const MESSAGE_TYPE: MessageType = MessageType::Ixn;

    /// Creates an interaction event from its constituent fields.
    ///
    /// An interaction event has no structural law that holds without key
    /// state or serialization, so there is nothing to reject here: the
    /// `said` is verified over the serialized body by `keri-codec`, and the
    /// sequence placement (`sn >= 1`, in order) and prior-digest chaining are
    /// key-state rules enforced by the `keri-rs` fold.
    #[must_use]
    pub const fn new(
        prefix: Identifier<'a>,
        sn: Number,
        said: Said<'a>,
        prior_event_said: Said<'a>,
        anchors: Vec<Seal<'a>>,
    ) -> Self {
        Self {
            prefix,
            sn,
            said,
            prior_event_said,
            anchors,
            protocol: ProtocolGenusVersion::Keri10,
        }
    }

    /// The same event serialized in `protocol` (KERI 1.0 by default). The
    /// version is part of the bytes the SAID commits to, so this changes
    /// which `said` is valid for the event.
    #[must_use]
    pub const fn with_protocol(mut self, protocol: ProtocolGenusVersion) -> Self {
        self.protocol = protocol;
        self
    }

    /// The protocol version the event serializes in.
    #[must_use]
    pub const fn protocol(&self) -> ProtocolGenusVersion {
        self.protocol
    }

    /// Autonomic identifier prefix.
    #[must_use]
    pub const fn prefix(&self) -> &Identifier<'a> {
        &self.prefix
    }

    /// Sequence number.
    #[must_use]
    pub const fn sn(&self) -> Number {
        self.sn
    }

    /// Self-addressing identifier digest.
    #[must_use]
    pub const fn said(&self) -> &Said<'a> {
        &self.said
    }

    /// Digest of the prior event.
    #[must_use]
    pub const fn prior_event_said(&self) -> &Said<'a> {
        &self.prior_event_said
    }

    /// Anchored seals binding external data.
    #[must_use]
    pub fn anchors(&self) -> &[Seal<'a>] {
        &self.anchors
    }

    /// Detach from the source buffer by owning every contained primitive.
    #[must_use]
    pub fn into_static(self) -> InteractionEvent<'static> {
        InteractionEvent {
            prefix: self.prefix.into_static(),
            sn: self.sn,
            said: self.said.into_static(),
            prior_event_said: self.prior_event_said.into_static(),
            anchors: self.anchors.into_iter().map(Seal::into_static).collect(),
            protocol: self.protocol,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitive::BasicPrefix;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};

    fn make_prefixer() -> BasicPrefix<'static> {
        BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_saider() -> Said<'static> {
        Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    #[test]
    fn construct_and_access_fields() {
        let event = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(2),
            make_saider(),
            make_saider(),
            vec![Seal::Digest { d: make_saider() }],
        );

        assert_eq!(
            *event.prefix().as_prefixer().unwrap().code(),
            VerKeyCode::Ed25519
        );
        assert_eq!(event.sn().value(), 2);
        assert_eq!(*event.said().code(), DigestCode::Blake3_256);
        assert_eq!(*event.prior_event_said().code(), DigestCode::Blake3_256);
        assert_eq!(event.anchors().len(), 1);
    }

    #[test]
    fn is_send_sync_static() {
        fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<InteractionEvent<'static>>();
    }

    /// Compile-time probe: covariance (see the rung-6 spec amendment).
    #[test]
    fn interaction_event_is_covariant() {
        fn coerce<'short>(
            e: &'short InteractionEvent<'static>,
        ) -> &'short InteractionEvent<'short> {
            e
        }
        let event = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(2),
            make_saider(),
            make_saider(),
            vec![],
        );
        let _ = coerce(&event);
    }
}
