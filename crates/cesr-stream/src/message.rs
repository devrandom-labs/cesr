use cesr::core::version::{
    CesrVersion, SerializationKind, VERSION_STRING_LEN, VERSION_STRING_V2_LEN, VersionString,
    VersionStringV2,
};

use crate::cold::ColdCode;
use crate::error::ParseError;
use crate::error::SpanKind;

/// Match the first encoded map field without accepting a later `v` string.
/// A matching short prefix remains incomplete; a differing byte is malformed.
fn first_field_prefix(input: &[u8], start: usize, expected: &[u8]) -> Result<usize, ParseError> {
    let available = input.get(start..).ok_or(ParseError::NeedBytes(1))?;
    let compared = available.len().min(expected.len());
    if available[..compared] != expected[..compared] {
        return Err(ParseError::MissingVersionString);
    }
    if available.len() < expected.len() {
        return Err(ParseError::NeedBytes(expected.len() - available.len()));
    }
    start
        .checked_add(expected.len())
        .ok_or(ParseError::Overflow(SpanKind::EventSize))
}

fn binary_map_start(input: &[u8], cold: ColdCode) -> Result<usize, ParseError> {
    let first = *input.first().ok_or(ParseError::NeedBytes(1))?;
    let header = match (cold, first) {
        (ColdCode::Cbor, 0xa1..=0xb7 | 0xbf) | (ColdCode::MessagePack, 0x81..=0x8f) => 1,
        (ColdCode::Cbor, 0xb8) => 2,
        (ColdCode::Cbor, 0xb9) | (ColdCode::MessagePack, 0xde) => 3,
        (ColdCode::Cbor, 0xba) | (ColdCode::MessagePack, 0xdf) => 5,
        (ColdCode::Cbor, 0xbb) => 9,
        _ => return Err(ParseError::MissingVersionString),
    };
    let head = input
        .get(..header)
        .ok_or_else(|| ParseError::NeedBytes(header - input.len()))?;
    if header > 1 && head[1..].iter().all(|byte| *byte == 0) {
        return Err(ParseError::MissingVersionString);
    }
    Ok(header)
}

fn binary_version_offset(input: &[u8], cold: ColdCode) -> Result<usize, ParseError> {
    let start = binary_map_start(input, cold)?;
    let key_start = binary_text_start(input, start, cold, &[1])?;
    let value_start = first_field_prefix(input, key_start, b"v")?;
    binary_text_start(
        input,
        value_start,
        cold,
        &[VERSION_STRING_LEN, VERSION_STRING_V2_LEN],
    )
}

/// Size a CBOR or `MessagePack` text header without decoding the field value.
/// Both formats allow compact and extended length spellings for the same text,
/// whose length must be one of `expected`.
fn binary_text_start(
    input: &[u8],
    start: usize,
    cold: ColdCode,
    expected: &[usize],
) -> Result<usize, ParseError> {
    let first = *input.get(start).ok_or(ParseError::NeedBytes(1))?;
    let (short_len, width) = match (cold, first) {
        (ColdCode::Cbor, 0x60..=0x77) => (u64::from(first - 0x60), 0),
        (ColdCode::Cbor, 0x78) | (ColdCode::MessagePack, 0xd9) => (0, 1),
        (ColdCode::Cbor, 0x79) | (ColdCode::MessagePack, 0xda) => (0, 2),
        (ColdCode::Cbor, 0x7a) | (ColdCode::MessagePack, 0xdb) => (0, 4),
        (ColdCode::Cbor, 0x7b) => (0, 8),
        (ColdCode::MessagePack, 0xa0..=0xbf) => (u64::from(first - 0xa0), 0),
        _ => return Err(ParseError::MissingVersionString),
    };
    let end = start
        .checked_add(1 + width)
        .ok_or(ParseError::Overflow(SpanKind::EventSize))?;
    let length = if width == 0 {
        short_len
    } else {
        let header = input
            .get(start + 1..end)
            .ok_or_else(|| ParseError::NeedBytes(end - input.len()))?;
        header
            .iter()
            .fold(0_u64, |length, byte| (length << 8) | u64::from(*byte))
    };
    if !usize::try_from(length).is_ok_and(|declared| expected.contains(&declared)) {
        return Err(ParseError::MissingVersionString);
    }
    Ok(end)
}

/// The size and CESR version a body's version string declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeclaredBody {
    pub(crate) size: usize,
    pub(crate) version: CesrVersion,
}

impl DeclaredBody {
    /// The body size, refusing any version but V1 — the V1 message framer's
    /// contract.
    pub(crate) const fn v1_size(self) -> Result<usize, ParseError> {
        match self.version {
            CesrVersion::V1 => Ok(self.size),
            CesrVersion::V2 => Err(ParseError::UnsupportedVersion {
                version: CesrVersion::V2,
            }),
        }
    }
}

/// The version string at the head of `tail`: its kind, size, CESR version
/// and frame length. A V2 string that is still arriving is a need for bytes,
/// not a malformed V1 string.
struct VersionHead {
    kind: SerializationKind,
    size: u32,
    version: CesrVersion,
    len: usize,
}

impl VersionHead {
    fn parse(tail: &[u8]) -> Result<Self, ParseError> {
        let v1_error = match VersionString::parse(tail) {
            Ok((vs, _)) => {
                return Ok(Self {
                    kind: vs.kind(),
                    size: vs.size(),
                    version: CesrVersion::V1,
                    len: VERSION_STRING_LEN,
                });
            }
            Err(error) => error,
        };
        if let Ok((vs, _)) = VersionStringV2::parse(tail) {
            return Ok(Self {
                kind: vs.kind(),
                size: vs.size(),
                version: CesrVersion::V2,
                len: VERSION_STRING_V2_LEN,
            });
        }
        if tail.len() < VERSION_STRING_V2_LEN
            && tail.get(4) == Some(&b'C')
            && tail.get(7) == Some(&b'C')
            && tail.get(10..14).is_some_and(|kind| {
                [
                    SerializationKind::Json,
                    SerializationKind::Cbor,
                    SerializationKind::Mgpk,
                    SerializationKind::Cesr,
                ]
                .iter()
                .any(|candidate| kind == candidate.as_str().as_bytes())
            })
        {
            return Err(ParseError::NeedBytes(VERSION_STRING_V2_LEN - tail.len()));
        }
        Err(v1_error.into())
    }
}

/// Cursor over the first JSON field name and separator. Only `v` is valid.
/// A partially received whitespace run is scanned once across calls.
pub(crate) struct JsonVersionHead {
    offset: usize,
    state: JsonHeadState,
}

#[derive(Clone, Copy)]
enum JsonHeadState {
    BeforeKey,
    KeyV,
    KeyClose,
    BeforeColon,
    BeforeValue,
    Complete,
}

impl JsonVersionHead {
    pub(crate) const fn new() -> Self {
        Self {
            offset: 1,
            state: JsonHeadState::BeforeKey,
        }
    }

    pub(crate) fn advance(&mut self, input: &[u8]) -> Result<usize, ParseError> {
        if input.len() < self.offset {
            return Err(ParseError::Truncated {
                missing: self.offset - input.len(),
            });
        }
        loop {
            if matches!(self.state, JsonHeadState::Complete) {
                return Ok(self.offset);
            }
            let Some(byte) = input.get(self.offset).copied() else {
                return Err(ParseError::NeedBytes(1));
            };
            let whitespace = matches!(byte, b' ' | b'\t' | b'\n' | b'\r');
            self.state = match (self.state, byte) {
                (JsonHeadState::BeforeKey, b'"') => JsonHeadState::KeyV,
                (JsonHeadState::KeyV, b'v') => JsonHeadState::KeyClose,
                (JsonHeadState::KeyClose, b'"') => JsonHeadState::BeforeColon,
                (JsonHeadState::BeforeColon, b':') => JsonHeadState::BeforeValue,
                (JsonHeadState::BeforeValue, b'"') => JsonHeadState::Complete,
                (
                    JsonHeadState::BeforeKey
                    | JsonHeadState::BeforeColon
                    | JsonHeadState::BeforeValue,
                    _,
                ) if whitespace => self.state,
                _ => return Err(ParseError::MissingVersionString),
            };
            self.offset = self
                .offset
                .checked_add(1)
                .ok_or(ParseError::Overflow(SpanKind::EventSize))?;
        }
    }

    /// Read only the first-field length declaration; the body may still be
    /// incomplete. The framer uses this for JSON, CBOR and `MessagePack`.
    pub(crate) fn event_size(input: &[u8], cold: ColdCode) -> Result<DeclaredBody, ParseError> {
        let vs_offset = if matches!(cold, ColdCode::Json) {
            Self::new().advance(input)?
        } else {
            binary_version_offset(input, cold)?
        };
        Self::event_size_at(input, vs_offset, cold)
    }

    /// Check the declared size once the first field's value offset is known.
    pub(crate) fn event_size_at(
        input: &[u8],
        vs_offset: usize,
        cold: ColdCode,
    ) -> Result<DeclaredBody, ParseError> {
        let tail = input
            .get(vs_offset..)
            .ok_or_else(|| ParseError::Truncated {
                missing: vs_offset.saturating_sub(input.len()),
            })?;
        let head = VersionHead::parse(tail)?;
        if !matches!(
            (cold, head.kind),
            (ColdCode::Json, SerializationKind::Json)
                | (ColdCode::Cbor, SerializationKind::Cbor)
                | (ColdCode::MessagePack, SerializationKind::Mgpk)
        ) {
            return Err(ParseError::VersionKindMismatch {
                cold,
                kind: head.kind,
            });
        }
        let size =
            usize::try_from(head.size).map_err(|_err| ParseError::Overflow(SpanKind::EventSize))?;
        let minimum = vs_offset
            .checked_add(head.len)
            .ok_or(ParseError::Overflow(SpanKind::EventSize))?;
        if size < minimum {
            return Err(ParseError::InvalidEventSize {
                declared: size,
                minimum,
            });
        }
        Ok(DeclaredBody {
            size,
            version: head.version,
        })
    }
}
