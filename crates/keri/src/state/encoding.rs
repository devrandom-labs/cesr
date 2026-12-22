//! The versioned byte form of a [`KeyStateSnapshot`]: a qb64 stream of
//! CESR primitives, so every field frames itself and every value reuses the
//! primitive codecs. Counts, tags and integers are CESR `Number`s.
//!
//! Format 1, in order: format number, prefix, sn, latest SAID, latest
//! message type, current keys (count then keys), current threshold, next
//! key digests (count then digests), next threshold, witnesses (count then
//! prefixes), witness threshold, configuration traits (count then tags),
//! delegator (presence then identifier), transferability, last
//! establishment sn, last establishment SAID. A threshold is a tag then
//! either the simple count or the clause count, each clause's weight count,
//! and each weight's numerator and denominator.

use alloc::vec::Vec;
use core::num::TryFromIntError;

use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode, MatterCode, NumberCode, VerKeyCode};
use cesr::core::matter::error::{MatterBuildError, ValidationError};
use cesr::core::primitives::{Number, NumberError};
use keri_events::member_set::MemberSet;
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, Identifier, MemberSetError, MessageType, Said,
    SigningThreshold, SigningThresholdError, ThresholdBitmask, ThresholdBitmaskError, Toad,
    ToadError, VerifyingKey, Weight, WeightError, WeightedThreshold,
};

use super::{KeyStateSnapshot, Transferability};
use crate::duplicity::DelegationKind;

/// The only byte format this crate writes and reads.
const FORMAT: u128 = 1;
/// Every primitive is at least one quadlet.
const MIN_PRIMITIVE: usize = 4;

/// The snapshot field a decode failure is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotField {
    /// The leading format number.
    Format,
    /// The identifier prefix.
    Prefix,
    /// The latest sequence number.
    Sn,
    /// The latest event SAID.
    LatestSaid,
    /// The latest event's message type.
    MessageType,
    /// The current signing keys.
    Keys,
    /// The current signing threshold.
    Threshold,
    /// The next key digests.
    NextKeys,
    /// The next signing threshold.
    NextThreshold,
    /// The witness prefixes.
    Witnesses,
    /// The witness threshold.
    WitnessThreshold,
    /// The configuration traits.
    Config,
    /// The delegator.
    Delegator,
    /// The transferability.
    Transferability,
    /// The last establishment sequence number.
    LastEstablishmentSn,
    /// The last establishment SAID.
    LastEstablishmentSaid,
}

/// A snapshot did not encode.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotEncodeError {
    /// A number carries a code too small for its value.
    #[error("snapshot {field:?} number does not encode")]
    Number {
        /// The field.
        field: SnapshotField,
        /// Why the number did not encode.
        #[source]
        source: NumberError,
    },
    /// A collection length does not fit a CESR number.
    #[error("snapshot {field:?} count does not encode")]
    Count {
        /// The field.
        field: SnapshotField,
        /// The conversion failure.
        #[source]
        source: TryFromIntError,
    },
    /// A value has no tag in the format (a message type outside the KEL).
    #[error("snapshot {field:?} value has no format tag")]
    Untagged {
        /// The field.
        field: SnapshotField,
    },
}

/// Bytes that are not a format-1 [`KeyStateSnapshot`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotDecodeError {
    /// The leading format number is not one this crate reads.
    #[error("unsupported snapshot format {found}")]
    UnsupportedFormat {
        /// The format number found.
        found: u128,
    },
    /// The input ends inside a primitive.
    #[error("snapshot {field:?} needs {needed} bytes, {remaining} remain")]
    Truncated {
        /// The field.
        field: SnapshotField,
        /// The primitive's size.
        needed: usize,
        /// The bytes left.
        remaining: usize,
    },
    /// A primitive does not parse.
    #[error("snapshot {field:?} primitive does not parse")]
    Primitive {
        /// The field.
        field: SnapshotField,
        /// The parse failure.
        #[source]
        source: MatterBuildError,
    },
    /// A primitive's code is not of the field's family.
    #[error("snapshot {field:?} has the wrong primitive code")]
    Code {
        /// The field.
        field: SnapshotField,
        /// The narrowing failure.
        #[source]
        source: ValidationError,
    },
    /// A number primitive does not lift.
    #[error("snapshot {field:?} number does not lift")]
    Number {
        /// The field.
        field: SnapshotField,
        /// The lift failure.
        #[source]
        source: NumberError,
    },
    /// A number is not in the smallest code that holds its value, so the
    /// same snapshot would have more than one byte form.
    #[error("snapshot {field:?} number {value} is not in its smallest code")]
    NonMinimalNumber {
        /// The field.
        field: SnapshotField,
        /// The value found.
        value: u128,
    },
    /// A tag names no known variant.
    #[error("snapshot {field:?} has unknown tag {found}")]
    Tag {
        /// The field.
        field: SnapshotField,
        /// The tag found.
        found: u128,
    },
    /// An integer exceeds what the field's type holds.
    #[error("snapshot {field:?} value {value} is out of range")]
    OutOfRange {
        /// The field.
        field: SnapshotField,
        /// The value found.
        value: u128,
        /// The conversion failure.
        #[source]
        source: TryFromIntError,
    },
    /// A count exceeds the primitives the remaining input could hold.
    #[error("snapshot {field:?} count {count} exceeds the remaining input")]
    CountExceedsInput {
        /// The field.
        field: SnapshotField,
        /// The count found.
        count: usize,
    },
    /// A weight is not a fraction in `0..=1`.
    #[error("snapshot {field:?} weight is invalid")]
    Weight {
        /// The threshold field.
        field: SnapshotField,
        /// The weight failure.
        #[source]
        source: WeightError,
    },
    /// A threshold is not well-formed for its key list.
    #[error("snapshot {field:?} is not well-formed")]
    Threshold {
        /// The threshold field.
        field: SnapshotField,
        /// The threshold failure.
        #[source]
        source: SigningThresholdError,
    },
    /// A key, digest or witness list is longer than a signer set addresses.
    #[error("snapshot {field:?} exceeds the signer capacity")]
    Capacity {
        /// The list's field.
        field: SnapshotField,
        /// The capacity failure.
        #[source]
        source: ThresholdBitmaskError,
    },
    /// The witness set is not one an establishment event can declare.
    #[error("snapshot witness set is invalid")]
    WitnessSet(#[source] MemberSetError),
    /// The witness threshold does not fit the witness set.
    #[error(transparent)]
    WitnessThreshold(#[from] ToadError),
    /// Transferability disagrees with the next-key commitment.
    #[error("snapshot transferability disagrees with its next keys")]
    TransferabilityMismatch,
    /// The state is transferable under a prefix that can never rotate.
    #[error("snapshot is transferable under a non-transferable prefix")]
    NonTransferablePrefix,
    /// The latest event could not have produced the rest of the state.
    #[error(transparent)]
    Inconsistent(#[from] SnapshotConsistencyError),
    /// The last establishment event is after the latest event.
    #[error("snapshot last establishment {last_establishment} is after sn {sn}")]
    EstablishmentAfterLatest {
        /// The last establishment sn.
        last_establishment: u128,
        /// The latest sn.
        sn: u128,
    },
    /// Bytes follow the snapshot.
    #[error("{count} bytes follow the snapshot")]
    TrailingBytes {
        /// How many.
        count: usize,
    },
}

/// A snapshot whose latest event could not have produced the rest of it.
///
/// Each variant is a state no fold reaches, so a snapshot holding one was
/// not written from an accepted key state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotConsistencyError {
    /// A delegator on a basic prefix: a delegated identifier is
    /// self-addressing.
    #[error("a basic prefix cannot have a delegator")]
    DelegatedBasicPrefix,
    /// The latest message type belongs to the other kind of KEL: a `dip` or
    /// `drt` without a delegator, or an `icp` or `rot` with one.
    #[error("{message_type:?} cannot head a {kel:?} KEL")]
    MessageTypeOutsideKel {
        /// The latest message type.
        message_type: MessageType,
        /// The kind of KEL the delegator field makes this.
        kel: DelegationKind,
    },
    /// An inception anywhere but sn 0, or any other event at sn 0.
    #[error("{message_type:?} cannot be at sn {sn}")]
    MessageTypeAtSn {
        /// The latest message type.
        message_type: MessageType,
        /// The latest sn.
        sn: u128,
    },
    /// The latest event is an establishment event, yet the last
    /// establishment names another sn or SAID.
    #[error("the latest establishment event is not the last establishment")]
    EstablishmentNotLast,
    /// The latest event is an interaction, yet the last establishment
    /// names its sn.
    #[error("an interaction cannot be the last establishment")]
    InteractionAsEstablishment,
    /// An interaction heads an establishment-only KEL.
    #[error("an interaction cannot head an establishment-only KEL")]
    InteractionOnEstablishmentOnly,
    /// An interaction heads a KEL that accepts no further events.
    #[error("an interaction cannot head a non-transferable KEL")]
    InteractionOnNonTransferable,
}

const MESSAGE_TYPES: [MessageType; 5] = [
    MessageType::Icp,
    MessageType::Rot,
    MessageType::Ixn,
    MessageType::Dip,
    MessageType::Drt,
];

const CONFIG_TRAITS: [ConfigTrait; 6] = [
    ConfigTrait::EstOnly,
    ConfigTrait::DoNotDelegate,
    ConfigTrait::NoBackers,
    ConfigTrait::RegistrarBackers,
    ConfigTrait::NoRegistrarBackers,
    ConfigTrait::DelegateIsDelegator,
];

const TRANSFERABILITIES: [Transferability; 2] = [
    Transferability::Transferable,
    Transferability::NonTransferable,
];

/// Appends primitives to the qb64 stream.
struct Writer {
    out: Vec<u8>,
}

impl Writer {
    fn matter<C: CesrCode>(&mut self, matter: &Matter<'_, C>) {
        self.out.extend_from_slice(&matter.to_qb64b());
    }

    fn number(&mut self, field: SnapshotField, number: Number) -> Result<(), SnapshotEncodeError> {
        let matter = number
            .to_matter()
            .map_err(|source| SnapshotEncodeError::Number { field, source })?;
        self.matter(&matter);
        Ok(())
    }

    fn value(&mut self, field: SnapshotField, value: u128) -> Result<(), SnapshotEncodeError> {
        self.number(field, Number::new(value))
    }

    fn count(&mut self, field: SnapshotField, count: usize) -> Result<(), SnapshotEncodeError> {
        let value =
            u128::try_from(count).map_err(|source| SnapshotEncodeError::Count { field, source })?;
        self.value(field, value)
    }

    /// The position of `value` in `table`, written as a tag.
    fn tag<T: PartialEq>(
        &mut self,
        field: SnapshotField,
        table: &[T],
        value: &T,
    ) -> Result<(), SnapshotEncodeError> {
        let tag = table
            .iter()
            .position(|entry| entry == value)
            .ok_or(SnapshotEncodeError::Untagged { field })?;
        self.count(field, tag)
    }

    fn identifier(&mut self, identifier: &Identifier<'_>) {
        match identifier {
            Identifier::Basic(prefix) => self.matter(prefix.as_matter()),
            Identifier::SelfAddressing(said) => self.matter(said.as_matter()),
        }
    }

    fn threshold(
        &mut self,
        field: SnapshotField,
        threshold: &SigningThreshold,
    ) -> Result<(), SnapshotEncodeError> {
        match threshold {
            SigningThreshold::Simple(required) => {
                self.value(field, 0)?;
                self.value(field, u128::from(*required))
            }
            SigningThreshold::Weighted(weighted) => {
                self.value(field, 1)?;
                self.count(field, weighted.clauses().count())?;
                weighted.clauses().try_for_each(|clause| {
                    self.count(field, clause.len())?;
                    clause.iter().try_for_each(|weight| {
                        self.value(field, u128::from(weight.numerator()))?;
                        self.value(field, u128::from(weight.denominator().get()))
                    })
                })
            }
        }
    }
}

impl KeyStateSnapshot {
    /// The format-1 byte form: a qb64 stream of CESR primitives that
    /// [`Self::from_bytes`] reads back to an equal snapshot.
    ///
    /// # Errors
    ///
    /// [`SnapshotEncodeError`] when a sequence number carries a code too
    /// small for its value (a `Number::with_code` misuse).
    pub fn to_bytes(&self) -> Result<Vec<u8>, SnapshotEncodeError> {
        let mut w = Writer { out: Vec::new() };
        w.value(SnapshotField::Format, FORMAT)?;
        w.identifier(&self.prefix);
        w.number(SnapshotField::Sn, self.sn)?;
        w.matter(self.latest_said.as_matter());
        w.tag(
            SnapshotField::MessageType,
            &MESSAGE_TYPES,
            &self.latest_message_type,
        )?;
        w.count(SnapshotField::Keys, self.keys.len())?;
        self.keys.iter().for_each(|key| w.matter(key.as_matter()));
        w.threshold(SnapshotField::Threshold, &self.threshold)?;
        w.count(SnapshotField::NextKeys, self.next_keys.len())?;
        self.next_keys
            .iter()
            .for_each(|digest| w.matter(digest.as_matter()));
        w.threshold(SnapshotField::NextThreshold, &self.next_threshold)?;
        w.count(SnapshotField::Witnesses, self.witnesses.len())?;
        self.witnesses
            .iter()
            .for_each(|witness| w.matter(witness.as_matter()));
        w.value(
            SnapshotField::WitnessThreshold,
            u128::from(self.witness_threshold.value()),
        )?;
        w.count(SnapshotField::Config, self.config.len())?;
        self.config
            .iter()
            .try_for_each(|config| w.tag(SnapshotField::Config, &CONFIG_TRAITS, config))?;
        match &self.delegator {
            Some(delegator) => {
                w.value(SnapshotField::Delegator, 1)?;
                w.identifier(delegator);
            }
            None => w.value(SnapshotField::Delegator, 0)?,
        }
        w.tag(
            SnapshotField::Transferability,
            &TRANSFERABILITIES,
            &self.transferability,
        )?;
        w.number(SnapshotField::LastEstablishmentSn, self.last_est_sn)?;
        w.matter(self.last_est_said.as_matter());
        Ok(w.out)
    }

    /// Read a format-1 byte form, validating it as the boundary it is:
    /// every primitive's code family, every tag, every number in its
    /// smallest code, the key, digest and witness lists against the signer
    /// capacity, the thresholds against their key lists, the witness set and
    /// its threshold, transferability against the prefix and the next-key
    /// commitment, and the latest message type against the delegator, the
    /// sn, the last establishment and the config.
    ///
    /// # Errors
    ///
    /// The first violation, as its [`SnapshotDecodeError`] variant.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SnapshotDecodeError> {
        let mut r = Reader { rest: bytes };
        let format = r.value(SnapshotField::Format)?;
        if format != FORMAT {
            return Err(SnapshotDecodeError::UnsupportedFormat { found: format });
        }
        let snapshot = Self {
            prefix: r.identifier(SnapshotField::Prefix)?,
            sn: r.number(SnapshotField::Sn)?,
            latest_said: Said::from_matter(r.narrowed(SnapshotField::LatestSaid)?),
            latest_message_type: r.tagged(SnapshotField::MessageType, &MESSAGE_TYPES)?,
            keys: r.list(SnapshotField::Keys, |item| {
                Ok(VerifyingKey::from_matter(
                    item.narrowed(SnapshotField::Keys)?,
                ))
            })?,
            threshold: r.threshold(SnapshotField::Threshold)?,
            next_keys: r.list(SnapshotField::NextKeys, |item| {
                Ok(Digest::from_matter(item.narrowed(SnapshotField::NextKeys)?))
            })?,
            next_threshold: r.threshold(SnapshotField::NextThreshold)?,
            witnesses: r.list(SnapshotField::Witnesses, |item| {
                Ok(BasicPrefix::from_matter(
                    item.narrowed(SnapshotField::Witnesses)?,
                ))
            })?,
            witness_threshold: Toad::from_wire(r.bounded(SnapshotField::WitnessThreshold)?),
            config: r.list(SnapshotField::Config, |item| {
                item.tagged(SnapshotField::Config, &CONFIG_TRAITS)
            })?,
            delegator: match r.value(SnapshotField::Delegator)? {
                0 => None,
                1 => Some(r.identifier(SnapshotField::Delegator)?),
                found => {
                    return Err(SnapshotDecodeError::Tag {
                        field: SnapshotField::Delegator,
                        found,
                    });
                }
            },
            transferability: r.tagged(SnapshotField::Transferability, &TRANSFERABILITIES)?,
            last_est_sn: r.number(SnapshotField::LastEstablishmentSn)?,
            last_est_said: Said::from_matter(r.narrowed(SnapshotField::LastEstablishmentSaid)?),
        };
        if !r.rest.is_empty() {
            return Err(SnapshotDecodeError::TrailingBytes {
                count: r.rest.len(),
            });
        }
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// The invariants every accepted key state holds.
    ///
    /// Capacity comes first: a threshold's exact weight sum is quadratic in
    /// its clause length, so no list may reach it unbounded.
    fn validate(&self) -> Result<(), SnapshotDecodeError> {
        [
            (SnapshotField::Keys, self.keys.len()),
            (SnapshotField::NextKeys, self.next_keys.len()),
            (SnapshotField::Witnesses, self.witnesses.len()),
        ]
        .into_iter()
        .try_for_each(|(field, count)| {
            ThresholdBitmask::check_capacity(count)
                .map_err(|source| SnapshotDecodeError::Capacity { field, source })
        })?;
        self.threshold
            .check_well_formed(self.keys.len())
            .map_err(|source| SnapshotDecodeError::Threshold {
                field: SnapshotField::Threshold,
                source,
            })?;
        let transferable = matches!(self.transferability, Transferability::Transferable);
        if transferable && !self.prefix.is_transferable() {
            return Err(SnapshotDecodeError::NonTransferablePrefix);
        }
        if transferable == self.next_keys.is_empty() {
            return Err(SnapshotDecodeError::TransferabilityMismatch);
        }
        if transferable {
            self.next_threshold
                .check_well_formed(self.next_keys.len())
                .map_err(|source| SnapshotDecodeError::Threshold {
                    field: SnapshotField::NextThreshold,
                    source,
                })?;
        }
        MemberSet::check_witnesses(&self.witnesses, "witnesses")
            .map_err(SnapshotDecodeError::WitnessSet)?;
        Toad::exact(self.witness_threshold.value(), self.witnesses.len())?;
        if self.last_est_sn.value() > self.sn.value() {
            return Err(SnapshotDecodeError::EstablishmentAfterLatest {
                last_establishment: self.last_est_sn.value(),
                sn: self.sn.value(),
            });
        }
        self.check_latest()?;
        Ok(())
    }

    /// The latest message type agrees with everything it determines: which
    /// kind of KEL this is, where in it the event sits, and what the last
    /// establishment and the config allow.
    fn check_latest(&self) -> Result<(), SnapshotConsistencyError> {
        let message_type = self.latest_message_type;
        let sn = self.sn.value();
        let kel = if self.delegator.is_some() {
            DelegationKind::Delegated
        } else {
            DelegationKind::Direct
        };
        if kel == DelegationKind::Delegated && matches!(self.prefix, Identifier::Basic(_)) {
            return Err(SnapshotConsistencyError::DelegatedBasicPrefix);
        }
        let own_kel = match message_type {
            MessageType::Icp | MessageType::Rot => kel == DelegationKind::Direct,
            MessageType::Dip | MessageType::Drt => kel == DelegationKind::Delegated,
            _ => true,
        };
        if !own_kel {
            return Err(SnapshotConsistencyError::MessageTypeOutsideKel { message_type, kel });
        }
        let genesis = matches!(message_type, MessageType::Icp | MessageType::Dip);
        if genesis != (sn == 0) {
            return Err(SnapshotConsistencyError::MessageTypeAtSn { message_type, sn });
        }
        let names_latest = self.last_est_sn.value() == sn;
        if message_type != MessageType::Ixn {
            return if names_latest && self.last_est_said == self.latest_said {
                Ok(())
            } else {
                Err(SnapshotConsistencyError::EstablishmentNotLast)
            };
        }
        if names_latest {
            return Err(SnapshotConsistencyError::InteractionAsEstablishment);
        }
        if self.config.contains(&ConfigTrait::EstOnly) {
            return Err(SnapshotConsistencyError::InteractionOnEstablishmentOnly);
        }
        if matches!(self.transferability, Transferability::NonTransferable) {
            return Err(SnapshotConsistencyError::InteractionOnNonTransferable);
        }
        Ok(())
    }
}

/// Reads primitives off the front of the qb64 stream.
struct Reader<'b> {
    rest: &'b [u8],
}

impl Reader<'_> {
    fn matter(
        &mut self,
        field: SnapshotField,
    ) -> Result<Matter<'static, MatterCode>, SnapshotDecodeError> {
        let primitive = |source| SnapshotDecodeError::Primitive { field, source };
        let size = MatterCode::frame_size(self.rest).map_err(primitive)?;
        let (head, tail) =
            self.rest
                .split_at_checked(size)
                .ok_or(SnapshotDecodeError::Truncated {
                    field,
                    needed: size,
                    remaining: self.rest.len(),
                })?;
        let matter = MatterBuilder::new()
            .from_qualified_base64(head)
            .map_err(primitive)?
            .into_static();
        self.rest = tail;
        Ok(matter)
    }

    fn narrowed<C>(
        &mut self,
        field: SnapshotField,
    ) -> Result<Matter<'static, C>, SnapshotDecodeError>
    where
        C: CesrCode + TryFrom<MatterCode, Error = ValidationError>,
    {
        self.matter(field)?
            .narrow()
            .map_err(|source| SnapshotDecodeError::Code { field, source })
    }

    fn number(&mut self, field: SnapshotField) -> Result<Number, SnapshotDecodeError> {
        let matter: Matter<'static, NumberCode> = self.narrowed(field)?;
        let number = Number::try_from(&matter)
            .map_err(|source| SnapshotDecodeError::Number { field, source })?;
        let value = number.value();
        if *matter.code() != NumberCode::for_value(value) {
            return Err(SnapshotDecodeError::NonMinimalNumber { field, value });
        }
        Ok(number)
    }

    fn value(&mut self, field: SnapshotField) -> Result<u128, SnapshotDecodeError> {
        self.number(field).map(|number| number.value())
    }

    fn bounded<T: TryFrom<u128, Error = TryFromIntError>>(
        &mut self,
        field: SnapshotField,
    ) -> Result<T, SnapshotDecodeError> {
        let value = self.value(field)?;
        T::try_from(value).map_err(|source| SnapshotDecodeError::OutOfRange {
            field,
            value,
            source,
        })
    }

    fn tagged<T: Copy>(
        &mut self,
        field: SnapshotField,
        table: &[T],
    ) -> Result<T, SnapshotDecodeError> {
        let found = self.value(field)?;
        usize::try_from(found)
            .ok()
            .and_then(|index| table.get(index).copied())
            .ok_or(SnapshotDecodeError::Tag { field, found })
    }

    /// A count no larger than the primitives left in the input could hold.
    fn count(&mut self, field: SnapshotField) -> Result<usize, SnapshotDecodeError> {
        let count: usize = self.bounded(field)?;
        if count > self.rest.len() / MIN_PRIMITIVE {
            return Err(SnapshotDecodeError::CountExceedsInput { field, count });
        }
        Ok(count)
    }

    fn list<T>(
        &mut self,
        field: SnapshotField,
        mut element: impl FnMut(&mut Self) -> Result<T, SnapshotDecodeError>,
    ) -> Result<Vec<T>, SnapshotDecodeError> {
        let count = self.count(field)?;
        (0..count).map(|_| element(self)).collect()
    }

    fn identifier(
        &mut self,
        field: SnapshotField,
    ) -> Result<Identifier<'static>, SnapshotDecodeError> {
        let matter = self.matter(field)?;
        if DigestCode::try_from(*matter.code()).is_ok() {
            return matter
                .narrow::<DigestCode>()
                .map(|digest| Identifier::SelfAddressing(Said::from_matter(digest)))
                .map_err(|source| SnapshotDecodeError::Code { field, source });
        }
        matter
            .narrow::<VerKeyCode>()
            .map(|key| Identifier::Basic(BasicPrefix::from_matter(key)))
            .map_err(|source| SnapshotDecodeError::Code { field, source })
    }

    fn threshold(&mut self, field: SnapshotField) -> Result<SigningThreshold, SnapshotDecodeError> {
        match self.value(field)? {
            0 => Ok(SigningThreshold::Simple(self.bounded(field)?)),
            1 => {
                let clauses = self.list(field, |clause| {
                    clause.list(field, |weight| {
                        let numerator = weight.bounded(field)?;
                        let denominator = weight.bounded(field)?;
                        Weight::new(numerator, denominator)
                            .map_err(|source| SnapshotDecodeError::Weight { field, source })
                    })
                })?;
                WeightedThreshold::from_nested(clauses)
                    .map(SigningThreshold::Weighted)
                    .map_err(|source| SnapshotDecodeError::Threshold { field, source })
            }
            found => Err(SnapshotDecodeError::Tag { field, found }),
        }
    }
}
