use crate::error::DelegatedPrefixError;
use crate::event::inception::InceptionEvent;
use crate::event::rotation::RotationEvent;
use crate::identifier::Identifier;
use crate::message_type::MessageType;
#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::vec;

/// A delegated inception event — creates an identifier under a delegator's authority.
///
/// # Validation boundary
///
/// This type is pure vocabulary. Structural acceptance — seal binding in the
/// delegator's KEL, delegator identity, do-not-delegate — is the `keri`
/// crate's fold over caller-supplied evidence
/// (`KeyState::incept_delegated`). Evidence *acquisition* (walking a
/// delegator's KEL, OOBI resolution, escrow storage, the approval ceremony)
/// belongs to the hosting layer above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegatedInceptionEvent<'a> {
    inception: InceptionEvent<'a>,
    delegator: Identifier<'a>,
}

impl<'a> DelegatedInceptionEvent<'a> {
    /// Wire tag for the `t` field.
    pub const MESSAGE_TYPE: MessageType = MessageType::Dip;

    /// Wraps a structurally valid inception as a delegated inception.
    ///
    /// The inception's prefix must be self-addressing (keripy
    /// `SerderKERI._verify` requires a digestive delegatee prefix). The
    /// delegator's approval is not checked here: it is evidence the `keri-rs`
    /// fold judges (`KeyState::incept_delegated`).
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedPrefixError`] when the inception's prefix is basic.
    #[cfg_attr(
        not(feature = "test-utils"),
        doc = "",
        doc = " Without the `test-utils` feature the unchecked constructor does not exist:",
        doc = "",
        doc = " ```compile_fail,E0599",
        doc = " let _ = keri_events::DelegatedInceptionEvent::new_unchecked;",
        doc = " ```"
    )]
    pub fn new(
        inception: InceptionEvent<'a>,
        delegator: Identifier<'a>,
    ) -> Result<Self, DelegatedPrefixError> {
        if let Identifier::Basic(_) = inception.prefix() {
            return Err(DelegatedPrefixError);
        }
        Ok(Self {
            inception,
            delegator,
        })
    }

    /// Assembles a delegated inception WITHOUT any check — test-only, for
    /// forging events that violate the law [`Self::new`] enforces.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn new_unchecked(inception: InceptionEvent<'a>, delegator: Identifier<'a>) -> Self {
        Self {
            inception,
            delegator,
        }
    }

    /// The underlying inception event.
    #[must_use]
    pub const fn inception(&self) -> &InceptionEvent<'a> {
        &self.inception
    }

    /// Prefix of the delegating identifier.
    #[must_use]
    pub const fn delegator(&self) -> &Identifier<'a> {
        &self.delegator
    }

    /// Detach from the source buffer by owning every contained primitive.
    #[must_use]
    pub fn into_static(self) -> DelegatedInceptionEvent<'static> {
        DelegatedInceptionEvent {
            inception: self.inception.into_static(),
            delegator: self.delegator.into_static(),
        }
    }
}

/// A delegated rotation event — rotates keys under a delegator's authority.
///
/// Unlike `DelegatedInceptionEvent`, the delegator prefix is not stored here.
/// It is established at inception and carried in the key state.
///
/// # Validation boundary
///
/// This type is pure vocabulary. Structural acceptance — seal binding in the
/// delegator's KEL, delegator identity, do-not-delegate — is the `keri`
/// crate's fold over caller-supplied evidence
/// (`KeyState::ingest_delegated`). Evidence *acquisition* (walking a
/// delegator's KEL, OOBI resolution, escrow storage, the approval ceremony)
/// belongs to the hosting layer above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegatedRotationEvent<'a> {
    rotation: RotationEvent<'a>,
}

impl<'a> DelegatedRotationEvent<'a> {
    /// Wire tag for the `t` field.
    pub const MESSAGE_TYPE: MessageType = MessageType::Drt;

    /// Wraps a structurally valid rotation as a delegated rotation.
    ///
    /// The rotation's prefix must be self-addressing (keripy
    /// `SerderKERI._verify` requires a digestive delegatee prefix). The
    /// delegator's approval is not checked here: it is evidence the `keri-rs`
    /// fold judges (`KeyState::ingest_delegated`).
    ///
    /// # Errors
    ///
    /// Returns [`DelegatedPrefixError`] when the rotation's prefix is basic.
    #[cfg_attr(
        not(feature = "test-utils"),
        doc = "",
        doc = " Without the `test-utils` feature the unchecked constructor does not exist:",
        doc = "",
        doc = " ```compile_fail,E0599",
        doc = " let _ = keri_events::DelegatedRotationEvent::new_unchecked;",
        doc = " ```"
    )]
    pub fn new(rotation: RotationEvent<'a>) -> Result<Self, DelegatedPrefixError> {
        if let Identifier::Basic(_) = rotation.prefix() {
            return Err(DelegatedPrefixError);
        }
        Ok(Self { rotation })
    }

    /// Assembles a delegated rotation WITHOUT any check — test-only, for
    /// forging events that violate the law [`Self::new`] enforces.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn new_unchecked(rotation: RotationEvent<'a>) -> Self {
        Self { rotation }
    }

    /// The underlying rotation event.
    #[must_use]
    pub const fn rotation(&self) -> &RotationEvent<'a> {
        &self.rotation
    }

    /// Detach from the source buffer by owning every contained primitive.
    #[must_use]
    pub fn into_static(self) -> DelegatedRotationEvent<'static> {
        DelegatedRotationEvent {
            rotation: self.rotation.into_static(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningThreshold;
    use crate::event::inception::InceptionFields;
    use crate::event::rotation::RotationFields;
    use crate::primitive::{BasicPrefix, Digest, Said, VerifyingKey};
    use crate::threshold_form::ThresholdForm;
    use crate::toad::Toad;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::core::primitives::Number;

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

    fn make_verfer() -> VerifyingKey<'static> {
        VerifyingKey::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_diger() -> Digest<'static> {
        Digest::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![2u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_inception() -> InceptionEvent<'static> {
        InceptionEvent::new_unchecked(InceptionFields {
            prefix: make_prefixer().into(),
            sn: Number::new(0),
            said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witnesses: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            config: vec![],
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        })
    }

    fn make_rotation() -> RotationEvent<'static> {
        RotationEvent::new_unchecked(RotationFields {
            prefix: make_prefixer().into(),
            sn: Number::new(1),
            said: make_saider(),
            prior_event_said: make_saider(),
            keys: vec![make_verfer()],
            threshold: SigningThreshold::Simple(1),
            next_keys: vec![make_diger()],
            next_threshold: SigningThreshold::Simple(1),
            witness_additions: vec![],
            witness_removals: vec![],
            witness_threshold: Toad::exact(0, 0).unwrap(),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        })
    }

    #[test]
    fn construct_delegated_inception() {
        let event =
            DelegatedInceptionEvent::new_unchecked(make_inception(), make_prefixer().into());

        assert_eq!(event.inception().sn().value(), 0);
        assert_eq!(
            *event.delegator().as_prefixer().unwrap().code(),
            VerKeyCode::Ed25519
        );
    }

    #[test]
    fn construct_delegated_rotation() {
        let event = DelegatedRotationEvent::new_unchecked(make_rotation());

        assert_eq!(event.rotation().sn().value(), 1);
    }

    #[test]
    fn delegated_inception_accessor_methods() {
        let event =
            DelegatedInceptionEvent::new_unchecked(make_inception(), make_prefixer().into());

        assert_eq!(event.inception().sn().value(), 0);
        assert_eq!(
            *event.delegator().as_prefixer().unwrap().code(),
            VerKeyCode::Ed25519
        );
    }

    #[test]
    fn delegated_rotation_accessor_methods() {
        let event = DelegatedRotationEvent::new_unchecked(make_rotation());

        assert_eq!(event.rotation().sn().value(), 1);
    }

    #[test]
    fn is_send_sync_static() {
        fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<DelegatedInceptionEvent<'static>>();
        assert_send_sync_static::<DelegatedRotationEvent<'static>>();
    }

    /// Compile-time probe: covariance (see the rung-6 spec amendment).
    #[test]
    fn delegated_events_are_covariant() {
        fn coerce_dip<'short>(
            e: &'short DelegatedInceptionEvent<'static>,
        ) -> &'short DelegatedInceptionEvent<'short> {
            e
        }
        fn coerce_drt<'short>(
            e: &'short DelegatedRotationEvent<'static>,
        ) -> &'short DelegatedRotationEvent<'short> {
            e
        }
        let dip = DelegatedInceptionEvent::new_unchecked(make_inception(), make_prefixer().into());
        let _ = coerce_dip(&dip);
        let drt = DelegatedRotationEvent::new_unchecked(make_rotation());
        let _ = coerce_drt(&drt);
    }
}
