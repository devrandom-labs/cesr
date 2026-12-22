//! The (de)serialization traits: the sole serde surface for KERI events.
//!
//! [`Serialize`] and [`Deserialize`] are implemented for every KEL
//! event type and for the [`KeriEvent`](keri_events::KeriEvent) sum. The
//! write-path impls live in [`serialize`](crate::serialize) (over
//! the single canonical JSON writer) and the read-path impls in
//! [`deserialize`](crate::deserialize) (over the strict canonical
//! parser with in-place SAID verification).

#[cfg(feature = "alloc")]
#[allow(
    unused_imports,
    reason = "alloc prelude items; subset used per cfg/feature combination"
)]
use alloc::vec;

use crate::error::CodecError;

/// Caller-selected work limits for one canonical JSON body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonLimits {
    /// Maximum object members across the whole body, including nested maps.
    pub max_fields: usize,
    /// Maximum simultaneously open JSON objects and arrays.
    pub max_depth: usize,
}

impl JsonLimits {
    /// Construct the limits supplied to [`Deserialize::deserialize`].
    #[must_use]
    pub const fn new(max_fields: usize, max_depth: usize) -> Self {
        Self {
            max_fields,
            max_depth,
        }
    }
}

/// Serialize a KERI message body to canonical JSON.
pub trait Serialize: Sized {
    /// The serialized product:
    /// [`SerializedEvent`](crate::SerializedEvent) for key events (whose
    /// SAID is computed during serialization) or
    /// [`SerializedReceipt`](crate::SerializedReceipt) for receipts (whose
    /// `d` is the receipted event's SAID, carried as plain data).
    type Output;

    /// Serialize this body to canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] if CESR primitive encoding or digest
    /// computation fails.
    fn serialize(&self) -> Result<Self::Output, CodecError>;
}

/// Deserialize a KERI event from canonical JSON bytes with SAID verification.
///
/// Implemented for the `'static` event instantiations; parsing borrows
/// internally and detaches via `into_static` (near-free — decoded payloads
/// are already owned).
pub trait Deserialize: Sized {
    /// Deserialize from canonical JSON bytes, verifying the SAID under the
    /// caller's cumulative field and container-depth limits.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError`] if JSON parsing fails, required fields are
    /// missing, or the SAID does not verify.
    fn deserialize(raw: &[u8], limits: JsonLimits) -> Result<Self, CodecError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::Cow;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, VerKeyCode};
    use cesr::core::primitives::Number;
    use keri_events::MessageType;
    use keri_events::SigningThreshold;
    use keri_events::threshold_form::ThresholdForm;
    use keri_events::toad::Toad;
    use keri_events::{BasicPrefix, Digest, Said, VerifyingKey};
    use keri_events::{InceptionEvent, InteractionEvent, KeriEvent, RotationEvent};
    use keri_events::{InceptionFields, RotationFields};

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
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn make_verfer() -> VerifyingKey<'static> {
        VerifyingKey::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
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

    #[test]
    fn serialize_inception_trait() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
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
        });
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Icp);
    }

    #[test]
    fn deserialize_inception_trait() {
        let event = InceptionEvent::new_unchecked(InceptionFields {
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
        });
        let serialized = event.serialize().unwrap();
        let recovered =
            InceptionEvent::deserialize(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();
        assert_eq!(recovered.sn().value(), 0);
        assert_eq!(recovered.keys().len(), 1);
    }

    #[test]
    fn serialize_rotation_trait() {
        let event = RotationEvent::new_unchecked(RotationFields {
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
            witness_threshold: Toad::from_wire(0),
            anchors: vec![],
            threshold_form: ThresholdForm::HexString,
        });
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Rot);
    }

    #[test]
    fn serialize_interaction_trait() {
        let event = InteractionEvent::new(
            make_prefixer().into(),
            Number::new(1),
            make_saider(),
            make_saider(),
            vec![],
        );
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Ixn);
    }

    #[test]
    fn keri_event_serialize_trait() {
        let event = KeriEvent::Inception(InceptionEvent::new_unchecked(InceptionFields {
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
        }));
        let result = event.serialize().unwrap();
        assert_eq!(result.message_type(), MessageType::Icp);
    }

    #[test]
    fn keri_event_roundtrip() {
        let event = KeriEvent::Inception(InceptionEvent::new_unchecked(InceptionFields {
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
        }));
        let serialized = event.serialize().unwrap();
        let recovered =
            KeriEvent::deserialize(serialized.as_bytes(), crate::JsonLimits::new(4096, 64))
                .unwrap();
        assert_eq!(recovered.message_type(), MessageType::Icp);
    }
}
