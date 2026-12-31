//! Format-1 self-framing CESR qb64 encoding for [`BlindableRegistryState`].

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use cesr::core::matter::Matter;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{
    CesrCode, DigestCode, LabelerCode, MatterCode, NumberCode, VerKeyCode,
};
use cesr::core::matter::error::{MatterBuildError, ValidationError};
use cesr::core::primitives::{Labeler, LabelerTextError, Number, NumberError};
use keri_events::{BasicPrefix, Identifier, Said, TransactionDisclosure, TransactionState};

use super::{BlindableRegistryState, RegistryHeadState};

const FORMAT: u128 = 1;
const HEAD_INCEPTED: u128 = 0;
const HEAD_BLINDED: u128 = 1;
const HEAD_DISCLOSED: u128 = 2;
const MAX_LABEL_CHUNK_BYTES: usize = 16_777_215 * 3;

/// Stored self-framing CESR qb64 byte representation of an accepted
/// [`BlindableRegistryState`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StoredBlindableRegistry(Vec<u8>);

impl StoredBlindableRegistry {
    /// Wrap raw stored bytes for boundary validation via
    /// [`BlindableRegistryState::from_stored`].
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying stored qb64 byte stream.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Consume the carrier and return the owned byte vector.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl From<Vec<u8>> for StoredBlindableRegistry {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_bytes(bytes)
    }
}

impl AsRef<[u8]> for StoredBlindableRegistry {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Stored field position reported by [`StoredStateError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StoredBlindableField {
    /// Leading format version number.
    Format,
    /// Registry inception SAID (`id`).
    Id,
    /// Anchoring issuer identifier (`issuer`).
    Issuer,
    /// Head sequence number (`sn`).
    Sn,
    /// Head event SAID (`latest`).
    LatestSaid,
    /// Head state discriminant tag (`0` = `Incepted`, `1` = `Blinded`, `2` = `Disclosed`).
    HeadTag,
    /// Blinded head commitment (`blid`).
    Blid,
    /// Optional disclosed ACDC SAID (`td`).
    DisclosedAcdc,
    /// Optional disclosed transaction state text (`ts`).
    DisclosedState,
}

/// Validation failure decoding a [`StoredBlindableRegistry`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoredStateError {
    /// Format version is not `1`.
    #[error("unsupported stored blindable registry format {found}")]
    UnsupportedFormat {
        /// Format version found.
        found: u128,
    },
    /// Input ended inside a CESR primitive.
    #[error("stored blindable registry {field:?} needs {needed} bytes, {remaining} remain")]
    Truncated {
        /// Field being decoded.
        field: StoredBlindableField,
        /// Required frame length.
        needed: usize,
        /// Remaining input bytes.
        remaining: usize,
    },
    /// Bytes failed CESR primitive parsing.
    #[error("stored blindable registry {field:?} primitive does not parse")]
    Primitive {
        /// Field being decoded.
        field: StoredBlindableField,
        /// Underlying parse error.
        #[source]
        source: MatterBuildError,
    },
    /// Primitive code is outside the field's required family.
    #[error("stored blindable registry {field:?} has wrong primitive code")]
    Code {
        /// Field being decoded.
        field: StoredBlindableField,
        /// Underlying narrowing error.
        #[source]
        source: ValidationError,
    },
    /// Number primitive failed integer extraction.
    #[error("stored blindable registry {field:?} number does not lift")]
    Number {
        /// Field being decoded.
        field: StoredBlindableField,
        /// Underlying number error.
        #[source]
        source: NumberError,
    },
    /// Number or tag is not encoded in its smallest [`NumberCode`].
    #[error("stored blindable registry {field:?} number {value} is not in its smallest code")]
    NonMinimalNumber {
        /// Field being decoded.
        field: StoredBlindableField,
        /// Non-minimally encoded value.
        value: u128,
    },
    /// Variant or presence tag is outside its domain.
    #[error("stored blindable registry {field:?} has unknown tag {found}")]
    Tag {
        /// Field being decoded.
        field: StoredBlindableField,
        /// Unknown tag value.
        found: u128,
    },
    /// Disclosed state labeler primitive failed text decoding.
    #[error("stored blindable registry {field:?} label does not decode")]
    Label {
        /// Field being decoded.
        field: StoredBlindableField,
        /// Underlying labeler error.
        #[source]
        source: LabelerTextError,
    },
    /// Disclosed state text is empty or non-canonically encoded.
    #[error("stored blindable registry disclosed transaction state is empty or non-canonical")]
    InvalidTransactionState,
    /// `Incepted` head appears at `sn > 0`, or `Blinded`/`Disclosed` appears at `sn == 0`.
    #[error("stored blindable registry head state contradicts sequence number 0")]
    InconsistentHeadAtZero,
    /// At `sn == 0`, `latest` does not equal `id`.
    #[error("stored blindable registry latest SAID differs from id at sequence number 0")]
    InconsistentInceptionId,
    /// Unconsumed bytes follow the encoded state.
    #[error("{count} trailing bytes follow stored blindable registry")]
    TrailingBytes {
        /// Number of extra bytes.
        count: usize,
    },
}

struct Writer {
    out: Vec<u8>,
}

impl Writer {
    fn matter<C: CesrCode>(&mut self, matter: &Matter<'_, C>) {
        self.out.extend_from_slice(&matter.to_qb64b());
    }

    fn value(&mut self, value: u128) {
        if let Ok(matter) = Number::new(value).to_matter() {
            self.matter(&matter);
        }
    }

    fn identifier(&mut self, identifier: &Identifier<'_>) {
        match identifier {
            Identifier::Basic(prefix) => self.matter(prefix.as_matter()),
            Identifier::SelfAddressing(said) => self.matter(said.as_matter()),
        }
    }

    fn head(&mut self, head: &RegistryHeadState) {
        match head {
            RegistryHeadState::Incepted => self.value(HEAD_INCEPTED),
            RegistryHeadState::Blinded { blid } => {
                self.value(HEAD_BLINDED);
                self.matter(blid.as_matter());
            }
            RegistryHeadState::Disclosed(disclosure) => {
                self.value(HEAD_DISCLOSED);
                match &disclosure.acdc {
                    None => self.value(0),
                    Some(said) => {
                        self.value(1);
                        self.matter(said.as_matter());
                    }
                }
                self.disclosed_state(disclosure.state.as_ref());
            }
        }
    }

    fn disclosed_state(&mut self, state: Option<&TransactionState<'_>>) {
        let Some(present) = state else {
            self.value(0);
            return;
        };
        self.value(1);
        if let Ok(label) = Labeler::from_text(present.as_str()) {
            self.matter(&label);
            return;
        }
        let chunks = split_utf8_chunks(present.as_str());
        self.value(u128::try_from(chunks.len()).unwrap_or(0));
        for chunk in chunks {
            if let Ok(label) = Labeler::from_text(chunk) {
                self.matter(&label);
            }
        }
    }
}

fn split_utf8_chunks(text: &str) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.floor_char_boundary(MAX_LABEL_CHUNK_BYTES);
        let Some((chunk, tail)) = rest.get(..end).zip(rest.get(end..)) else {
            break;
        };
        chunks.push(chunk);
        rest = tail;
    }
    chunks
}

struct Reader<'b> {
    rest: &'b [u8],
}

impl Reader<'_> {
    fn matter(
        &mut self,
        field: StoredBlindableField,
    ) -> Result<Matter<'static, MatterCode>, StoredStateError> {
        let map_prim = |source| StoredStateError::Primitive { field, source };
        let size = MatterCode::frame_size(self.rest).map_err(map_prim)?;
        let (head, tail) = self
            .rest
            .split_at_checked(size)
            .ok_or(StoredStateError::Truncated {
                field,
                needed: size,
                remaining: self.rest.len(),
            })?;
        let matter = MatterBuilder::new()
            .from_qualified_base64(head)
            .map_err(map_prim)?
            .into_static();
        self.rest = tail;
        Ok(matter)
    }

    fn narrowed<C>(
        &mut self,
        field: StoredBlindableField,
    ) -> Result<Matter<'static, C>, StoredStateError>
    where
        C: CesrCode + TryFrom<MatterCode, Error = ValidationError>,
    {
        self.matter(field)?
            .narrow()
            .map_err(|source| StoredStateError::Code { field, source })
    }

    fn number(&mut self, field: StoredBlindableField) -> Result<Number, StoredStateError> {
        let matter: Matter<'static, NumberCode> = self.narrowed(field)?;
        let number = Number::try_from(&matter)
            .map_err(|source| StoredStateError::Number { field, source })?;
        let value = number.value();
        if *matter.code() != NumberCode::for_value(value) {
            return Err(StoredStateError::NonMinimalNumber { field, value });
        }
        Ok(number)
    }

    fn value(&mut self, field: StoredBlindableField) -> Result<u128, StoredStateError> {
        self.number(field).map(|number| number.value())
    }

    fn identifier(
        &mut self,
        field: StoredBlindableField,
    ) -> Result<Identifier<'static>, StoredStateError> {
        let matter = self.matter(field)?;
        if DigestCode::try_from(*matter.code()).is_ok() {
            return matter
                .narrow::<DigestCode>()
                .map(|digest| Identifier::SelfAddressing(Said::from_matter(digest)))
                .map_err(|source| StoredStateError::Code { field, source });
        }
        matter
            .narrow::<VerKeyCode>()
            .map(|key| Identifier::Basic(BasicPrefix::from_matter(key)))
            .map_err(|source| StoredStateError::Code { field, source })
    }

    fn optional_said(
        &mut self,
        field: StoredBlindableField,
    ) -> Result<Option<Said<'static>>, StoredStateError> {
        match self.value(field)? {
            0 => Ok(None),
            1 => Ok(Some(Said::from_matter(self.narrowed(field)?))),
            found => Err(StoredStateError::Tag { field, found }),
        }
    }

    fn optional_state(&mut self) -> Result<Option<TransactionState<'static>>, StoredStateError> {
        let field = StoredBlindableField::DisclosedState;
        match self.value(field)? {
            0 => Ok(None),
            1 => self.present_state().map(Some),
            found => Err(StoredStateError::Tag { field, found }),
        }
    }

    fn present_state(&mut self) -> Result<TransactionState<'static>, StoredStateError> {
        let field = StoredBlindableField::DisclosedState;
        let first = self.matter(field)?;
        if let Ok(count_matter) = first.clone().narrow::<NumberCode>() {
            return self.chunked_state(&count_matter);
        }
        let label = first
            .narrow::<LabelerCode>()
            .map_err(|source| StoredStateError::Code { field, source })?;
        let text = Self::canonical_label_text(&label)?;
        TransactionState::new(Cow::Owned(text))
            .map_err(|_err| StoredStateError::InvalidTransactionState)
    }

    fn chunked_state(
        &mut self,
        count_matter: &Matter<'static, NumberCode>,
    ) -> Result<TransactionState<'static>, StoredStateError> {
        let field = StoredBlindableField::DisclosedState;
        let number = Number::try_from(count_matter)
            .map_err(|source| StoredStateError::Number { field, source })?;
        let raw_count = number.value();
        if *count_matter.code() != NumberCode::for_value(raw_count) {
            return Err(StoredStateError::NonMinimalNumber {
                field,
                value: raw_count,
            });
        }
        if raw_count < 2 {
            return Err(StoredStateError::InvalidTransactionState);
        }
        let chunk_count =
            usize::try_from(raw_count).map_err(|_err| StoredStateError::InvalidTransactionState)?;

        let mut combined = String::new();
        let mut prev_len: Option<usize> = None;
        for _ in 0..chunk_count {
            let label: Matter<'static, LabelerCode> = self.narrowed(field)?;
            let chunk = Self::canonical_label_text(&label)?;
            if chunk.is_empty() {
                return Err(StoredStateError::InvalidTransactionState);
            }
            if let Some(prior_bytes) = prev_len {
                let first_char_bytes = chunk.chars().next().map_or(0, char::len_utf8);
                if prior_bytes.saturating_add(first_char_bytes) <= MAX_LABEL_CHUNK_BYTES {
                    return Err(StoredStateError::InvalidTransactionState);
                }
            }
            prev_len = Some(chunk.len());
            combined.push_str(&chunk);
        }
        if Labeler::from_text(&combined).is_ok() {
            return Err(StoredStateError::InvalidTransactionState);
        }
        TransactionState::new(Cow::Owned(combined))
            .map_err(|_err| StoredStateError::InvalidTransactionState)
    }

    fn canonical_label_text(
        label: &Matter<'static, LabelerCode>,
    ) -> Result<String, StoredStateError> {
        let field = StoredBlindableField::DisclosedState;
        let text = label
            .text()
            .map_err(|source| StoredStateError::Label { field, source })?;
        let canonical = Labeler::from_text(&text)
            .map_err(|source| StoredStateError::Label { field, source })?;
        if &canonical != label {
            return Err(StoredStateError::InvalidTransactionState);
        }
        Ok(String::from(text.as_ref()))
    }

    fn head(&mut self) -> Result<RegistryHeadState, StoredStateError> {
        let field = StoredBlindableField::HeadTag;
        match self.value(field)? {
            HEAD_INCEPTED => Ok(RegistryHeadState::Incepted),
            HEAD_BLINDED => {
                let blid = Said::from_matter(self.narrowed(StoredBlindableField::Blid)?);
                Ok(RegistryHeadState::Blinded { blid })
            }
            HEAD_DISCLOSED => Ok(RegistryHeadState::Disclosed(TransactionDisclosure {
                acdc: self.optional_said(StoredBlindableField::DisclosedAcdc)?,
                state: self.optional_state()?,
            })),
            found => Err(StoredStateError::Tag { field, found }),
        }
    }
}

impl BlindableRegistryState {
    /// Encode this accepted state into a canonical format-1 [`StoredBlindableRegistry`].
    #[must_use]
    pub fn to_stored(&self) -> StoredBlindableRegistry {
        let mut w = Writer { out: Vec::new() };
        w.value(FORMAT);
        w.matter(self.id.as_matter());
        w.identifier(&self.issuer);
        w.value(self.sn.value());
        w.matter(self.latest.as_matter());
        w.head(&self.head);
        StoredBlindableRegistry(w.out)
    }

    /// Decode and validate a format-1 [`StoredBlindableRegistry`], accepting
    /// only states reachable through the validating blindable-registry fold.
    ///
    /// # Errors
    ///
    /// Returns [`StoredStateError`] on malformed primitives, non-minimal
    /// numbers, trailing bytes, or unreachable sequence-number / head invariants.
    pub fn from_stored(stored: &StoredBlindableRegistry) -> Result<Self, StoredStateError> {
        let mut r = Reader {
            rest: stored.as_bytes(),
        };
        let format = r.value(StoredBlindableField::Format)?;
        if format != FORMAT {
            return Err(StoredStateError::UnsupportedFormat { found: format });
        }
        let id = Said::from_matter(r.narrowed(StoredBlindableField::Id)?);
        let issuer = r.identifier(StoredBlindableField::Issuer)?;
        let sn = r.number(StoredBlindableField::Sn)?;
        let latest = Said::from_matter(r.narrowed(StoredBlindableField::LatestSaid)?);
        let head = r.head()?;
        if !r.rest.is_empty() {
            return Err(StoredStateError::TrailingBytes {
                count: r.rest.len(),
            });
        }
        let is_zero = sn.value() == 0;
        if is_zero != matches!(head, RegistryHeadState::Incepted) {
            return Err(StoredStateError::InconsistentHeadAtZero);
        }
        if is_zero && latest != id {
            return Err(StoredStateError::InconsistentInceptionId);
        }
        Ok(Self {
            id,
            issuer,
            sn,
            latest,
            head,
        })
    }
}
