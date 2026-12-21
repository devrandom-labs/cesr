//! ACDC — Authentic Chained Data Container v1.1 credential SADs (keripy
//! `SerderACDC`, `core/serdering.py:2509-2700` at pin
//! `de59bc7d834955c5b0273c62f6b8b6a0df150dc3`).
//!
//! A credential is a self-addressing field map: unlike a KEL/TEL event it
//! has no `t` ilk and no sequence number — its identity is its SAID (`d`).
//! Section fields (`s`, `a`, `e`, `r`, and the registry reference `ri`)
//! are **block-or-SAID polymorphic**: the wire either carries the full
//! block inline or a bare SAID reference to it ([`AcdcField`]). The
//! aggregate field `A` is the alternative to the attributes section.
//!
//! Deliberate scope boundaries, per the approved blueprint:
//!
//! - Edge/rule blocks are typed as the generic SAIDified block
//!   ([`SadBlock`]) only. The ACDC spec's typed edge-node forms
//!   (`sad`/`nest` embeddings) are absent from the pinned keripy
//!   `SerderACDC` (grep for `nest`: no hits) and are a
//!   needs-verification item — they land in a later, bounded pass
//!   rather than being guessed here.
//! - The registry reference (`ri`) accepts the TEL SAID (the verified
//!   keripy v1 wire shape) *and* a status block, per the blueprint;
//!   the codec lane validates which forms the wire may carry.
//! - The `v` version string belongs to the codec, as for the events.

use alloc::borrow::Cow;

use cesr::core::primitives::Noncer;

use crate::identifier::Identifier;
use crate::primitive::{Digest, Said};

/// The attributes of a credential: the attributes section (`a`) or its
/// aggregate digest (`A`), never both (keripy `SerderACDC` field domain
/// `alts=dict(a="A", A="a")`, `core/serdering.py`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcdcAttributes<'a> {
    /// Attributes section (`a`) — block or bare SAID; the block's `a.i`
    /// names the issuee (keripy `attrib`/`issuee`).
    Section(AcdcField<'a, SadBlock<'a>>),
    /// Aggregate attributes (`A`) — the digest form of the attributes
    /// section (keripy `aggreg`).
    Aggregate(Digest<'a>),
}

impl AcdcAttributes<'_> {
    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> AcdcAttributes<'static> {
        match self {
            Self::Section(section) => AcdcAttributes::Section(section.into_static()),
            Self::Aggregate(digest) => AcdcAttributes::Aggregate(digest.into_static()),
        }
    }
}

/// A SAIDified field map carried verbatim — the generic ACDC block.
///
/// Attributes, edges, rules, and status blocks are schema-defined or
/// spec-pending field maps: this crate preserves their compact canonical
/// JSON payload byte-for-byte and does not itself parse JSON (the same
/// doctrine as [`crate::OpaqueSeal`]); `keri-codec` enforces
/// well-formedness and SAID agreement at the boundary, and its generic
/// SAD spine parses the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SadBlock<'a>(Cow<'a, str>);

impl<'a> SadBlock<'a> {
    /// Wraps a SAD block payload verbatim.
    ///
    /// Contract: `payload` is exactly one well-formed *compact* JSON object.
    /// This crate does not parse JSON (validation was moved to the crate
    /// that owns JSON, #193 P3), so the contract is the caller's: every
    /// `keri-codec` call site constructs a block only from a span its strict
    /// scanner has already accepted. The payload's own SAID is not checked.
    #[must_use]
    pub const fn verbatim(payload: Cow<'a, str>) -> Self {
        Self(payload)
    }

    /// The block's verbatim payload — one well-formed *compact* JSON
    /// object (the form keripy's canonical `json.dumps(...,
    /// separators=(",", ":"))` emits).
    #[must_use]
    pub fn payload(&self) -> &str {
        &self.0
    }

    /// Detach from the source buffer by owning the payload.
    #[must_use]
    pub fn into_static(self) -> SadBlock<'static> {
        SadBlock(Cow::Owned(self.0.into_owned()))
    }
}

/// Block-or-SAID polymorphism for an ACDC section field.
///
/// The wire either references the section by its bare SAID
/// ([`AcdcField::Said`]) or carries the full block inline
/// ([`AcdcField::Block`]) — keripy's `schema`/`attrib`/`edge`/`rule`
/// properties each branch on exactly this shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcdcField<'a, B> {
    /// A bare SAID — the section's content lives elsewhere (in the
    /// schema cache, a chained credential, or the TEL).
    Said(Said<'a>),
    /// The section's full block, carried inline.
    Block(B),
}

impl<'a> AcdcField<'a, SadBlock<'a>> {
    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> AcdcField<'static, SadBlock<'static>> {
        match self {
            Self::Said(said) => AcdcField::Said(said.into_static()),
            Self::Block(block) => AcdcField::Block(block.into_static()),
        }
    }
}

/// The constituent fields of an [`Acdc`], named so its constructor takes
/// one value instead of positional arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcdcFields<'a> {
    /// The credential's SAID (`d`).
    pub said: Said<'a>,
    /// Salty uuid nonce (`u`).
    pub nonce: Option<Noncer<'a>>,
    /// Issuer identifier (`i`).
    pub issuer: Identifier<'a>,
    /// Registry reference (`ri`).
    pub registry: Option<AcdcField<'a, SadBlock<'a>>>,
    /// Schema (`s`).
    pub schema: AcdcField<'a, SadBlock<'a>>,
    /// Attributes (`a`) or aggregate attributes (`A`).
    pub attributes: Option<AcdcAttributes<'a>>,
    /// Edges (`e`).
    pub edges: Option<AcdcField<'a, SadBlock<'a>>>,
    /// Rules (`r`).
    pub rules: Option<AcdcField<'a, SadBlock<'a>>>,
}

/// An ACDC v1.1 credential SAD (keripy `SerderACDC`, protocol
/// `Protocols.acdc`).
///
/// Wire fields: `v,d,u?,i,ri?,s,a?,A?,e?,r?` — `d`, `i`, and `s`
/// are required. The credential's own SAID
/// (`d`) is its identity; there is no `t` ilk and no sequence number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acdc<'a> {
    /// The credential's SAID (`d`) — its identity as a self-addressing
    /// SAD.
    said: Said<'a>,
    /// Salty uuid nonce (`u`) — the privacy-preserving randomizer
    /// (keripy `uuid`, a CESR `Noncer`).
    nonce: Option<Noncer<'a>>,
    /// Issuer identifier (`i`) — required on the v1 wire.
    issuer: Identifier<'a>,
    /// Registry reference (`ri`) — the TEL SAID (verified keripy v1
    /// shape) or a status block, per the blueprint.
    registry: Option<AcdcField<'a, SadBlock<'a>>>,
    /// Schema (`s`) — required; block or bare SAID (keripy `schema`).
    schema: AcdcField<'a, SadBlock<'a>>,
    /// Attributes (`a`) or aggregate attributes (`A`) — alternates.
    attributes: Option<AcdcAttributes<'a>>,
    /// Edges (`e`) — block or bare SAID (keripy `edge`); typed as the
    /// generic SAIDified block pending the bounded edge-form pass.
    edges: Option<AcdcField<'a, SadBlock<'a>>>,
    /// Rules (`r`) — block or bare SAID (keripy `rule`).
    rules: Option<AcdcField<'a, SadBlock<'a>>>,
}

impl<'a> Acdc<'a> {
    /// Creates a credential from its constituent fields.
    ///
    /// The attribute alternates are exclusive by construction
    /// ([`AcdcAttributes`]), so no structural law is left to reject here: the
    /// `said` and every nested block's SAID are verified over the serialized
    /// body by `keri-codec`.
    #[must_use]
    pub fn new(fields: AcdcFields<'a>) -> Self {
        let AcdcFields {
            said,
            nonce,
            issuer,
            registry,
            schema,
            attributes,
            edges,
            rules,
        } = fields;
        Self {
            said,
            nonce,
            issuer,
            registry,
            schema,
            attributes,
            edges,
            rules,
        }
    }

    /// The credential's SAID (`d`).
    #[must_use]
    pub const fn said(&self) -> &Said<'a> {
        &self.said
    }

    /// Salty uuid nonce (`u`).
    #[must_use]
    pub const fn nonce(&self) -> Option<&Noncer<'a>> {
        self.nonce.as_ref()
    }

    /// Issuer identifier (`i`).
    #[must_use]
    pub const fn issuer(&self) -> &Identifier<'a> {
        &self.issuer
    }

    /// Registry reference (`ri`).
    #[must_use]
    pub const fn registry(&self) -> Option<&AcdcField<'a, SadBlock<'a>>> {
        self.registry.as_ref()
    }

    /// Schema (`s`).
    #[must_use]
    pub const fn schema(&self) -> &AcdcField<'a, SadBlock<'a>> {
        &self.schema
    }

    /// Attributes (`a`).
    #[must_use]
    pub const fn attributes(&self) -> Option<&AcdcField<'a, SadBlock<'a>>> {
        match &self.attributes {
            Some(AcdcAttributes::Section(section)) => Some(section),
            Some(AcdcAttributes::Aggregate(_)) | None => None,
        }
    }

    /// Aggregate attributes (`A`).
    #[must_use]
    pub const fn aggregate_attributes(&self) -> Option<&Digest<'a>> {
        match &self.attributes {
            Some(AcdcAttributes::Aggregate(digest)) => Some(digest),
            Some(AcdcAttributes::Section(_)) | None => None,
        }
    }

    /// Attributes section (`a`) or aggregate attributes (`A`), whichever
    /// the credential carries.
    #[must_use]
    pub const fn attribute_alternate(&self) -> Option<&AcdcAttributes<'a>> {
        self.attributes.as_ref()
    }

    /// Edges (`e`).
    #[must_use]
    pub const fn edges(&self) -> Option<&AcdcField<'a, SadBlock<'a>>> {
        self.edges.as_ref()
    }

    /// Rules (`r`).
    #[must_use]
    pub const fn rules(&self) -> Option<&AcdcField<'a, SadBlock<'a>>> {
        self.rules.as_ref()
    }

    /// Detach from the source buffer by owning every borrowed field.
    #[must_use]
    pub fn into_static(self) -> Acdc<'static> {
        Acdc {
            said: self.said.into_static(),
            nonce: self.nonce.map(Noncer::into_static),
            issuer: self.issuer.into_static(),
            registry: self.registry.map(AcdcField::into_static),
            schema: self.schema.into_static(),
            attributes: self.attributes.map(AcdcAttributes::into_static),
            edges: self.edges.map(AcdcField::into_static),
            rules: self.rules.map(AcdcField::into_static),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::ToOwned;
    use alloc::vec;
    use cesr::core::matter::builder::MatterBuilder;
    use cesr::core::matter::code::{DigestCode, NoncerCode, VerKeyCode};

    const SCHEMA_BLOCK: &str = r#"{"d":"Elk00 forms","v":"ACDC10"}"#;

    /// The block payload behind a block-carried field, for assertions.
    fn payload_of<'a>(field: &'a AcdcField<'a, SadBlock<'a>>) -> Option<&'a str> {
        match field {
            AcdcField::Block(block) => Some(block.payload()),
            AcdcField::Said(_) => None,
        }
    }

    fn saider() -> Said<'static> {
        Said::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn digester() -> Digest<'static> {
        Digest::from_matter(
            MatterBuilder::new()
                .with_code(DigestCode::Blake3_256)
                .with_raw(Cow::<[u8]>::Owned(vec![1u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    fn block() -> SadBlock<'static> {
        SadBlock::verbatim(Cow::<str>::Owned(SCHEMA_BLOCK.to_owned()))
    }

    fn nonce() -> Noncer<'static> {
        MatterBuilder::new()
            .with_code(NoncerCode::Salt128)
            .with_raw(Cow::<[u8]>::Owned(vec![0u8; 16]))
            .unwrap()
            .build()
            .unwrap()
    }

    fn issuer() -> Identifier<'static> {
        Identifier::Basic(crate::BasicPrefix::from_matter(
            MatterBuilder::new()
                .with_code(VerKeyCode::Ed25519)
                .with_raw(Cow::<[u8]>::Owned(vec![0u8; 32]))
                .unwrap()
                .build()
                .unwrap(),
        ))
    }

    #[test]
    fn construct_minimal_credential_with_schema_said() {
        let credential = Acdc::new(AcdcFields {
            said: saider(),
            nonce: None,
            issuer: issuer(),
            registry: None,
            schema: AcdcField::Said(saider()),
            attributes: None,
            edges: None,
            rules: None,
        });
        assert_eq!(credential.said(), &saider());
        assert!(credential.nonce().is_none());
        assert_eq!(credential.issuer(), &issuer());
        assert!(credential.registry().is_none());
        assert_eq!(credential.schema(), &AcdcField::Said(saider()));
        assert!(credential.attributes().is_none());
        assert!(credential.aggregate_attributes().is_none());
        assert!(credential.edges().is_none());
        assert!(credential.rules().is_none());
    }

    #[test]
    fn construct_full_credential_and_access_fields() {
        let credential = Acdc::new(AcdcFields {
            said: saider(),
            nonce: Some(nonce()),
            issuer: issuer(),
            registry: Some(AcdcField::Said(saider())),
            schema: AcdcField::Block(block()),
            attributes: Some(AcdcAttributes::Section(AcdcField::Block(block()))),
            edges: Some(AcdcField::Said(saider())),
            rules: Some(AcdcField::Block(block())),
        });
        assert_eq!(credential.said(), &saider());
        assert_eq!(credential.nonce(), Some(&nonce()));
        assert_eq!(credential.issuer(), &issuer());
        assert_eq!(credential.registry(), Some(&AcdcField::Said(saider())));
        assert_eq!(credential.schema(), &AcdcField::Block(block()));
        assert_eq!(credential.attributes(), Some(&AcdcField::Block(block())));
        assert_eq!(credential.aggregate_attributes(), None);
        assert_eq!(
            credential.attribute_alternate(),
            Some(&AcdcAttributes::Section(AcdcField::Block(block())))
        );
        assert_eq!(credential.edges(), Some(&AcdcField::Said(saider())));
        assert_eq!(credential.rules(), Some(&AcdcField::Block(block())));
    }

    #[test]
    fn aggregate_attributes_exclude_the_section() {
        let credential = Acdc::new(AcdcFields {
            said: saider(),
            nonce: None,
            issuer: issuer(),
            registry: None,
            schema: AcdcField::Said(saider()),
            attributes: Some(AcdcAttributes::Aggregate(digester())),
            edges: None,
            rules: None,
        });
        assert_eq!(credential.aggregate_attributes(), Some(&digester()));
        assert_eq!(credential.attributes(), None);
        assert_eq!(
            credential.into_static().attribute_alternate(),
            Some(&AcdcAttributes::Aggregate(digester()))
        );
    }

    #[test]
    fn said_and_block_variants_are_distinguishable() {
        let by_said: AcdcField<'static, SadBlock<'static>> = AcdcField::Said(saider());
        let by_block: AcdcField<'static, SadBlock<'static>> = AcdcField::Block(block());
        assert_ne!(by_said, by_block);
        assert!(matches!(by_said, AcdcField::Said(_)));
        assert!(matches!(by_block, AcdcField::Block(_)));
    }

    #[test]
    fn sad_block_preserves_payload_verbatim() {
        let payload = r#"{"d":"Ek00","n":"Eek00","s":"Esaid"}"#;
        let buffer = payload.to_owned();
        let section = SadBlock::verbatim(Cow::<str>::Borrowed(buffer.as_str()));
        assert_eq!(section.payload(), payload);
        let owned = section.into_static();
        assert_eq!(owned.payload(), payload);
    }

    #[test]
    fn into_static_detaches_all_borrowed_fields() {
        let buffer = SCHEMA_BLOCK.to_owned();
        let credential = Acdc::new(AcdcFields {
            said: saider(),
            nonce: Some(nonce()),
            issuer: issuer(),
            registry: Some(AcdcField::Said(saider())),
            schema: AcdcField::Block(SadBlock::verbatim(Cow::<str>::Borrowed(buffer.as_str()))),
            attributes: Some(AcdcAttributes::Section(AcdcField::Said(saider()))),
            edges: None,
            rules: None,
        });
        let owned = credential.into_static();
        assert_eq!(owned.said(), &saider());
        assert_eq!(payload_of(owned.schema()), Some(SCHEMA_BLOCK));
        assert_eq!(owned.registry(), Some(&AcdcField::Said(saider())));
        assert_eq!(owned.issuer(), &issuer());
        assert!(owned.edges().is_none());
    }
}
