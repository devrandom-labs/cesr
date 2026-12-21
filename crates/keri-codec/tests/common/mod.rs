//! Shared fixtures for the key-state transition tests.
//!
//! Every event here is a **genuine** CESR/serder artifact (built via the public
//! `serder` builders and round-tripped through `deserialize_event`) signed by
//! **real** Ed25519 keypairs. The transition verifies signatures cryptographically
//! inside the fold, so a fixture with placeholder signatures would be rejected —
//! the fold is exercised against the same wire bytes and signatures a real KEL
//! carries. Setup is fallible and flows through `?`; there is no `unwrap`/`expect`.
//!
//! keri-rs consumes only cesr's **public** API (`internals`/`test-utils` are
//! forbidden by `keri/Cargo.toml`), so these fixtures cannot fabricate a malformed
//! parsed event directly — they build valid events and let the fold reject the
//! ones that violate a state-level invariant. The one exception is
//! [`overlap_rotation`], which forges a wire-only event shape (a cut/add
//! overlap no builder emits) by patching a built event's bytes and re-sealing
//! its SAID — still entirely via the public API.
#![allow(
    dead_code,
    reason = "one shared harness feeds three test binaries; no single binary uses every fixture"
)]
#![allow(
    unreachable_pub,
    reason = "fixtures are `pub` for cross-binary reuse; the module itself is private per test binary"
)]

use std::error::Error;
use std::ops::Range;

use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexedSigCode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{CesrCode, DigestCode, VerKeyCode};
use cesr::core::primitives::{Number, Saider, Siger};
use cesr::crypto::{Ed25519, KeyPair, digest};
use keri_codec::{
    DelegatedInceptionBuilder, DelegatedRotationBuilder, Deserialize, InceptionBuilder,
    InteractionBuilder, RotationBuilder, Serialize, SerializedEvent,
};
use keri_events::SigningThreshold;
use keri_events::{
    BasicPrefix, ConfigTrait, Digest, Identifier, InceptionEvent, KeriEvent, Said, Seal,
    ThresholdForm, Toad, VerifyingKey,
};

use keri::{KeyState, Signed};
use keri_events::InceptionFields;

/// Explicit representative limits for public wire-path test fixtures.
pub const fn message_limits() -> keri_codec::MessageLimits {
    keri_codec::MessageLimits::new(
        cesr_stream::FrameLimits {
            max_body_bytes: 4 * 1024 * 1024,
            max_attachment_bytes: 4 * 1024 * 1024,
            max_attachment_groups: 4096,
            max_group_elements: 4096,
            max_signatures: 4096,
            max_nested_groups: 4096,
            max_nesting_depth: 64,
        },
        keri_codec::JsonLimits::new(4096, 64),
    )
}

/// A boxed-error result: fixture setup failures abort the test loudly via `?`.
pub type Fallible<T> = Result<T, Box<dyn Error>>;

/// An Ed25519 controller: a keypair plus its transferable verification key.
pub struct Key {
    kp: KeyPair<Ed25519>,
    /// The controller's transferable Ed25519 verification key.
    pub verfer: VerifyingKey<'static>,
}

impl Key {
    /// A deterministic controller for pinned cross-language corpus fixtures.
    pub fn from_seed_bytes(seed: &[u8; 32]) -> Fallible<Self> {
        let kp = KeyPair::<Ed25519>::from_seed_bytes(seed);
        let verfer = VerifyingKey::from_matter(kp.verfer(VerKeyCode::Ed25519)?.into_static());
        Ok(Self { kp, verfer })
    }

    /// A fresh random controller.
    pub fn new() -> Fallible<Self> {
        let kp = KeyPair::<Ed25519>::generate()?;
        let verfer = VerifyingKey::from_matter(kp.verfer(VerKeyCode::Ed25519)?.into_static());
        Ok(Self { kp, verfer })
    }

    /// A fresh random witness: KERI witness prefixes are NON-transferable
    /// (`Ed25519N`), so the prefix itself is the verification key a receipt
    /// verifies against (keripy derives `werfers` straight from the `wits`
    /// qb64 list, `eventing.py:2735` at the pin).
    pub fn witness() -> Fallible<Self> {
        let kp = KeyPair::<Ed25519>::generate()?;
        let verfer = VerifyingKey::from_matter(kp.verfer(VerKeyCode::Ed25519N)?.into_static());
        Ok(Self { kp, verfer })
    }

    /// A real indexed Ed25519 signature over `bytes` at `index`, carrying this
    /// key's verfer.
    pub fn sign(&self, bytes: &[u8], index: u32) -> Fallible<Siger<'static>> {
        let cigar = self.kp.sign(bytes)?;
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519)
            .with_index(index)?
            .with_raw(cigar.raw().to_vec())?;
        Ok(Siger::new(indexer).with_verfer(self.verfer.as_matter().clone()))
    }

    /// A real dual-indexed Ed25519 signature over `bytes`: `index` into the
    /// current key list, `ondex` into the prior next-key digest list. Uses the
    /// big dual code (`2A`) so the ondex is explicit on the wire.
    pub fn sign_dual(&self, bytes: &[u8], index: u32, ondex: u32) -> Fallible<Siger<'static>> {
        let cigar = self.kp.sign(bytes)?;
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519Big)
            .with_indices(index, ondex)?
            .with_raw(cigar.raw().to_vec())?;
        Ok(Siger::new(indexer).with_verfer(self.verfer.as_matter().clone()))
    }

    /// A real current-only Ed25519 signature over `bytes` at `index`.
    ///
    /// Current-only signatures carry no `ondex`, so they cannot expose a prior
    /// next key for rotation commitment verification.
    pub fn sign_current_only(&self, bytes: &[u8], index: u32) -> Fallible<Siger<'static>> {
        let cigar = self.kp.sign(bytes)?;
        let indexer = IndexerBuilder::new()
            .with_code(IndexedSigCode::Ed25519Crt)
            .with_index(index)?
            .with_raw(cigar.raw().to_vec())?;
        Ok(Siger::new(indexer).with_verfer(self.verfer.as_matter().clone()))
    }
}

/// The Blake3-256 pre-rotation commitment to `v`'s qualified-base64 form.
pub fn commit(v: &VerifyingKey<'static>) -> Fallible<Digest<'static>> {
    Ok(Digest::from_matter(digest(
        DigestCode::Blake3_256,
        &v.to_qb64b(),
    )?))
}

/// The commitments to a set of next keys, in order.
fn commitments(next: &[&Key]) -> Fallible<Vec<Digest<'static>>> {
    next.iter().map(|k| commit(&k.verfer)).collect()
}

/// The verfers of a set of keys, in order.
fn verfers(keys: &[&Key]) -> Vec<VerifyingKey<'static>> {
    keys.iter().map(|k| k.verfer.clone()).collect()
}

/// A key's verifying key reinterpreted as a witness prefix — same underlying
/// `Matter<VerKeyCode>`, different role.
pub fn prefix_of(k: &Key) -> BasicPrefix<'static> {
    BasicPrefix::from_matter(k.verfer.as_matter().clone())
}

/// A non-transferable (`Ed25519N`) basic prefix from this keypair's public key.
pub fn nontransferable_prefix_of(k: &Key) -> Fallible<BasicPrefix<'static>> {
    Ok(BasicPrefix::from_matter(
        k.kp.verfer(VerKeyCode::Ed25519N)?.into_static(),
    ))
}

/// The witness prefixes of a set of keys, in order.
fn prefixers(keys: &[&Key]) -> Vec<BasicPrefix<'static>> {
    keys.iter().map(|k| prefix_of(k)).collect()
}

/// An owned parsed event, the bytes it was signed over, its SAID, and the
/// identifier prefix it belongs to.
pub struct Event {
    /// The parsed event handed to the transition.
    pub parsed: KeriEvent<'static>,
    /// The serialized bytes the signatures are computed over.
    pub bytes: Vec<u8>,
    /// The event's self-addressing identifier / digest.
    pub said: Said<'static>,
    /// The identifier prefix the event belongs to.
    pub prefix: Identifier<'static>,
}

impl Event {
    /// Parses `bytes` and bundles them with the event's SAID and prefix.
    pub fn build(
        bytes: Vec<u8>,
        said: Said<'static>,
        prefix: Identifier<'static>,
    ) -> Fallible<Self> {
        let parsed = KeriEvent::deserialize(&bytes, keri_codec::JsonLimits::new(4096, 64))?;
        Ok(Self {
            parsed,
            bytes,
            said,
            prefix,
        })
    }

    /// Borrow this event and its signatures into a transition input (no receipts).
    pub fn signed<'a>(&'a self, sigs: Vec<Siger<'a>>) -> Signed<'a> {
        self.receipted(sigs, vec![])
    }

    /// Borrow this event, its controller signatures, and its witness receipts
    /// into a transition input.
    pub fn receipted<'a>(&'a self, sigs: Vec<Siger<'a>>, wigs: Vec<Siger<'a>>) -> Signed<'a> {
        Signed::from_host_asserted_parts(&self.parsed, &self.bytes, sigs, wigs)
    }

    /// Real witness receipts over this event's bytes: each witness signs at
    /// its list position in the event's governing witness set.
    pub fn receipts<'a>(&'a self, witnesses: &[&Key]) -> Fallible<Vec<Siger<'a>>> {
        witnesses
            .iter()
            .enumerate()
            .map(|(i, w)| w.sign(&self.bytes, u32::try_from(i)?))
            .collect()
    }

    /// Sign this event with `keys`, placing each signature at its list position.
    pub fn sign_all<'a>(&'a self, keys: &[&Key]) -> Fallible<Vec<Siger<'a>>> {
        keys.iter()
            .enumerate()
            .map(|(i, k)| k.sign(&self.bytes, u32::try_from(i)?))
            .collect()
    }
}

/// A rotation's witness delta: the claimed prior set, prefixes to cut,
/// prefixes to add, and the new TOAD.
pub struct WitnessChange {
    /// The prior witness set the delta claims to rotate. The builder
    /// validates cut/add relations against this claim; the fold checks the
    /// true key state, so a false claim yields a builder-valid event the
    /// fold rejects — exactly the shape the rejection tests need.
    pub prior: Vec<BasicPrefix<'static>>,
    /// Current witnesses to remove.
    pub removals: Vec<BasicPrefix<'static>>,
    /// New witnesses to add.
    pub additions: Vec<BasicPrefix<'static>>,
    /// The post-rotation witness threshold (TOAD).
    pub toad: u32,
}

impl WitnessChange {
    /// No witness change and a zero TOAD.
    pub const fn none() -> Self {
        Self {
            prior: Vec::new(),
            removals: Vec::new(),
            additions: Vec::new(),
            toad: 0,
        }
    }
}

/// The key material a rotation reveals: the new current keys, the keys committed
/// to next, the signing threshold over the revealed set, and the next threshold
/// over the committed next keys.
pub struct RotationKeys<'k> {
    /// The keys revealed as the new current signing set.
    pub reveal: &'k [&'k Key],
    /// The keys committed to for the following rotation.
    pub next: &'k [&'k Key],
    /// The signing threshold over `reveal`.
    pub threshold: SigningThreshold,
    /// The next threshold over `next`.
    pub next_threshold: SigningThreshold,
}

/// A parsed [`Event`] from a serialized event whose prefix comes from its own
/// self-addressing identifier (inception).
fn finish_inception(ser: &SerializedEvent) -> Fallible<Event> {
    let prefix = ser.identifier().ok_or("inception must yield a prefix")?;
    Event::build(
        ser.as_bytes().to_vec(),
        ser.said().clone().into_static(),
        prefix,
    )
}

/// A parsed [`Event`] carrying an explicit `prefix` (interaction / rotation, which
/// inherit the establishing identifier).
fn finish_chained(ser: &SerializedEvent, prefix: Identifier<'static>) -> Fallible<Event> {
    Event::build(
        ser.as_bytes().to_vec(),
        ser.said().clone().into_static(),
        prefix,
    )
}

// ── Inception fixtures ──────────────────────────────────────────────────────

/// The general inception fixture: an explicit signing key set and threshold, a set
/// of committed next keys (empty for a non-committing genesis), and a witness set
/// with an explicit TOAD. Always yields a self-addressing prefix (the only prefix
/// form the public builder produces).
#[allow(
    clippy::too_many_arguments,
    reason = "test fixture mirrors the serder builder's own parameter set"
)]
pub fn inception_full(
    keys: &[&Key],
    next: &[&Key],
    threshold: SigningThreshold,
    next_threshold: SigningThreshold,
    witnesses: &[&Key],
    toad: u32,
    config: Vec<ConfigTrait>,
) -> Fallible<Event> {
    let mut builder = InceptionBuilder::new()
        .keys(verfers(keys))
        .threshold(threshold)
        .next_keys(commitments(next)?)
        .witnesses(prefixers(witnesses))
        .witness_threshold(toad)
        .config(config);
    if !next.is_empty() {
        builder = builder.next_threshold(next_threshold);
    }
    finish_inception(&builder.build()?)
}

/// A single-signer genesis committing to `next`.
pub fn genesis(k0: &Key, next: &Key) -> Fallible<Event> {
    inception_full(
        &[k0],
        &[next],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[],
        0,
        vec![],
    )
}

/// A single-signer genesis committing to `next`, with explicit config traits.
pub fn genesis_config(k0: &Key, next: &Key, config: Vec<ConfigTrait>) -> Fallible<Event> {
    inception_full(
        &[k0],
        &[next],
        SigningThreshold::Simple(1),
        SigningThreshold::Simple(1),
        &[],
        0,
        config,
    )
}

/// A multi-signer genesis with an explicit signing threshold, committing to `next`.
pub fn inception_multi(keys: &[&Key], next: &Key, threshold: SigningThreshold) -> Fallible<Event> {
    inception_full(
        keys,
        &[next],
        threshold,
        SigningThreshold::Simple(1),
        &[],
        0,
        vec![],
    )
}

/// A basic-derivation (`Ed25519N`) inception with a single key and no next-key
/// commitment. The only way to obtain a non-transferable AID through the public
/// builders is to self-address, so this helper forges the prefix directly via
/// unchecked `keri-events` construction (still serializing through the public codec).
pub fn basic_inception(k0: &Key) -> Fallible<Event> {
    let prefix = nontransferable_prefix_of(k0)?;
    let placeholder = Said::from_matter(
        MatterBuilder::new()
            .with_code(DigestCode::Blake3_256)
            .with_raw(vec![0u8; 32])?
            .build()?,
    );
    let icp = InceptionEvent::new_unchecked(InceptionFields {
        prefix: Identifier::Basic(prefix.clone()),
        sn: Number::new(0),
        said: placeholder,
        keys: vec![VerifyingKey::from_matter(prefix.as_matter().clone())],
        threshold: SigningThreshold::Simple(1),
        next_keys: vec![],
        next_threshold: SigningThreshold::Simple(0),
        witnesses: vec![],
        witness_threshold: Toad::exact(0, 0)?,
        config: vec![],
        anchors: vec![],
        threshold_form: ThresholdForm::HexString,
    });
    let ser = icp.serialize()?;
    Event::build(
        ser.as_bytes().to_vec(),
        ser.said().clone().into_static(),
        Identifier::Basic(prefix),
    )
}

/// A wire-forged inception whose TOAD exceeds its witness count — the
/// builder rejects this shape at construction (`InceptionBuilder::build`),
/// but it can still arrive over the wire from another implementation.
/// Forged by building a valid witness-less genesis (`"bt":"0"`), patching
/// the TOAD to 1 (same length, offsets survive), and re-sealing the
/// double SAID: `d` and `i` carry the same digest, so both spans are
/// re-derived and the prefix is the fresh SAID.
///
/// Returns the forged wire bytes rather than a parsed [`Event`]: cesr's read
/// path validates TOAD against the wire witness count at parse time
/// (`Toad::exact`, #171), so this shape is now rejected by
/// `deserialize_event` itself and can never reach the fold — the caller
/// asserts on the parse error directly.
pub fn excess_toad_inception_bytes(k0: &Key, next: &Key) -> Fallible<Vec<u8>> {
    let ser = InceptionBuilder::new()
        .keys(vec![k0.verfer.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![commit(&next.verfer)?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let body = String::from_utf8(ser.as_bytes().to_vec())?;
    (body.matches("\"bt\":\"0\"").count() == 1)
        .then_some(())
        .ok_or("forge failed: expected exactly one \"bt\":\"0\" to patch")?;
    let patched = body.replace("\"bt\":\"0\"", "\"bt\":\"1\"");
    let (forged, _said) = reseal_icp(patched.into_bytes())?;
    Ok(forged)
}

/// A wire-forged inception whose signing threshold exceeds its key count —
/// the builder rejects this shape at construction
/// (`InceptionBuilder::build` -> `SigningThreshold::check_well_formed`), but
/// it can still arrive over the wire from another implementation. Forged by
/// building a valid single-key genesis (`"kt":"1"`), patching the threshold
/// to 2 (same length, offsets survive), and re-sealing the double SAID.
///
/// Returns the forged wire bytes rather than a parsed [`Event`]: cesr's read
/// path validates threshold well-formedness against the wire key count at
/// parse time (spine phase 3), so this shape is rejected by
/// `deserialize_event` itself and can never reach the fold — the caller
/// asserts on the parse error directly.
pub fn excess_threshold_inception_bytes(k0: &Key, next: &Key) -> Fallible<Vec<u8>> {
    let ser = InceptionBuilder::new()
        .keys(vec![k0.verfer.clone()])
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![commit(&next.verfer)?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let body = String::from_utf8(ser.as_bytes().to_vec())?;
    (body.matches("\"kt\":\"1\"").count() == 1)
        .then_some(())
        .ok_or("forge failed: expected exactly one \"kt\":\"1\" to patch")?;
    let patched = body.replace("\"kt\":\"1\"", "\"kt\":\"2\"");
    let (forged, _said) = reseal_icp(patched.into_bytes())?;
    Ok(forged)
}

// ── Interaction / rotation fixtures ─────────────────────────────────────────

/// An interaction at `sn` chaining onto `prior`.
pub fn interaction(prior: &Event, sn: u128) -> Fallible<Event> {
    let ser = InteractionBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .sn(sn)
        .build()?;
    finish_chained(&ser, prior.prefix.clone())
}

/// An interaction at `sn` chaining onto `prior`, anchoring `seals` (a
/// delegator approving a delegated event does this). Same shape as
/// [`interaction`], plus the `a` section.
pub fn interaction_anchoring(
    prior: &Event,
    sn: u128,
    seals: Vec<Seal<'static>>,
) -> Fallible<Event> {
    let ser = InteractionBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .sn(sn)
        .anchors(seals)
        .build()?;
    finish_chained(&ser, prior.prefix.clone())
}

/// A rotation at `sn` chaining onto `prior`, with explicit key material and a
/// witness change.
pub fn rotation(
    prior: &Event,
    sn: u128,
    keys: RotationKeys<'_>,
    witnesses: WitnessChange,
) -> Fallible<Event> {
    let ser = RotationBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .keys(verfers(keys.reveal))
        .prior_witnesses(witnesses.prior)
        .sn(sn)
        .threshold(keys.threshold)
        .next_keys(commitments(keys.next)?)
        .next_threshold(keys.next_threshold)
        .witness_removals(witnesses.removals)
        .witness_additions(witnesses.additions)
        .witness_threshold(witnesses.toad)
        .build()?;
    finish_chained(&ser, prior.prefix.clone())
}

/// A single-signer rotation committing to no next keys (abandonment).
pub fn abandoning_rotation(prior: &Event, sn: u128, reveal: &Key) -> Fallible<Event> {
    let ser = RotationBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .keys(verfers(&[reveal]))
        .prior_witnesses(vec![])
        .sn(sn)
        .threshold(SigningThreshold::Simple(1))
        .next_keys(vec![])
        .build()?;
    finish_chained(&ser, prior.prefix.clone())
}

/// A single-signer rotation with no witness change.
pub fn plain_rotation(prior: &Event, sn: u128, reveal: &Key, next: &Key) -> Fallible<Event> {
    rotation(
        prior,
        sn,
        RotationKeys {
            reveal: &[reveal],
            next: &[next],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        WitnessChange::none(),
    )
}

/// A single-signer rotation applying a witness change.
pub fn rotation_witnessed(
    prior: &Event,
    sn: u128,
    reveal: &Key,
    next: &Key,
    witnesses: WitnessChange,
) -> Fallible<Event> {
    rotation(
        prior,
        sn,
        RotationKeys {
            reveal: &[reveal],
            next: &[next],
            threshold: SigningThreshold::Simple(1),
            next_threshold: SigningThreshold::Simple(1),
        },
        witnesses,
    )
}

/// A rotation whose `br` and `ba` both contain `wit` — an event-level
/// contradiction no factory (ours or keripy's) will emit, but which can
/// arrive over the wire. Forged by building a valid swap (`cut wit, add
/// decoy`) and rewriting the decoy's qb64 to `wit`'s (same code, same
/// length, so offsets survive). `deserialize_event` recomputes and checks
/// the SAID on every read, so the `d` field is re-derived over the patched
/// body — only the witness delta is forged, not the digest.
pub fn overlap_rotation(
    prior: &Event,
    sn: u128,
    keys: RotationKeys<'_>,
    wit: &Key,
    decoy: &Key,
) -> Fallible<Vec<u8>> {
    let ser = RotationBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .keys(verfers(keys.reveal))
        .prior_witnesses(vec![prefix_of(wit)])
        .sn(sn)
        .threshold(keys.threshold)
        .next_keys(commitments(keys.next)?)
        .next_threshold(SigningThreshold::Simple(1))
        .witness_removals(vec![prefix_of(wit)])
        .witness_additions(vec![prefix_of(decoy)])
        .witness_threshold(1)
        .build()?;
    let wit_qb64 = wit.verfer.to_qb64();
    let swapped =
        String::from_utf8(ser.as_bytes().to_vec())?.replace(&decoy.verfer.to_qb64(), &wit_qb64);
    (swapped.matches(&wit_qb64).count() == 2)
        .then_some(())
        .ok_or("forge failed: wit must appear in both br and ba")?;
    let (forged, _) = reseal(swapped.into_bytes())?;
    Ok(forged)
}

/// Recompute a SAID-bearing event's `d` field over its current bytes: fill
/// the existing `d` value with placeholders, hash, and splice the fresh
/// digest back in. Used to re-derive a valid SAID after a fixture patches
/// an already-built event's body (the digest code and qb64 length are
/// fixed, so the field's byte span never moves).
fn reseal(raw: Vec<u8>) -> Fallible<(Vec<u8>, Said<'static>)> {
    reseal_spans(raw, &[b"\"d\":\""])
}

/// [`reseal`] for the double-SAID inception shape: a self-addressing `icp`
/// carries the same digest in `d` and `i`, and both the write path and
/// `deserialize_event` hash with BOTH value spans dummied, so both must be
/// re-derived together.
pub fn reseal_icp(raw: Vec<u8>) -> Fallible<(Vec<u8>, Said<'static>)> {
    let d_span = said_span(&raw, b"\"d\":\"")?;
    let i_span = said_span(&raw, b"\"i\":\"")?;
    (raw.get(d_span) == raw.get(i_span))
        .then_some(())
        .ok_or("reseal_icp expects a self-addressing inception (d == i)")?;
    reseal_spans(raw, &[b"\"d\":\"", b"\"i\":\""])
}

/// Fill every listed SAID field with placeholders, hash once, and splice the
/// fresh digest into each — the span-fill mirror of the write path's
/// placeholder render.
pub fn reseal_spans(mut raw: Vec<u8>, keys: &[&[u8]]) -> Fallible<(Vec<u8>, Said<'static>)> {
    let placeholder = DigestCode::Blake3_256.placeholder()?;
    let spans = keys
        .iter()
        .map(|key| said_span(&raw, key))
        .collect::<Fallible<Vec<_>>>()?;
    for span in &spans {
        raw.get_mut(span.clone())
            .ok_or("SAID field span out of bounds")?
            .copy_from_slice(placeholder.as_bytes());
    }
    let digest = Said::from_matter(Saider::digest(DigestCode::Blake3_256, &raw)?);
    for span in spans {
        raw.get_mut(span)
            .ok_or("SAID field span out of bounds")?
            .copy_from_slice(digest.to_qb64().as_bytes());
    }
    Ok((raw, digest))
}

/// The byte span of the qb64 value following `key` (e.g. `b"\"d\":\""`),
/// guarded on the value carrying the Blake3-256 code character — resealing
/// under a different code would silently override the event's declared
/// digest algorithm.
pub fn said_span(raw: &[u8], key: &[u8]) -> Fallible<Range<usize>> {
    let start = raw
        .windows(key.len())
        .position(|w| w == key)
        .ok_or("event is missing an expected SAID field")?
        + key.len();
    let code = DigestCode::Blake3_256.as_str().as_bytes();
    if raw.get(start..start + code.len()) != Some(code) {
        return Err("reseal supports only Blake3-256 SAIDs".into());
    }
    Ok(start..start + DigestCode::Blake3_256.placeholder()?.len())
}

// ── Delegated fixtures ──────────────────────────────────────────────────────

/// A delegated inception (`dip`) under `delegator`. The plain fold entries
/// park it as `Awaiting(DelegationEvidence)`; the delegated entries accept it
/// with evidence.
pub fn delegated_inception(
    k0: &Key,
    next: &Key,
    delegator: Identifier<'static>,
) -> Fallible<Event> {
    let ser = DelegatedInceptionBuilder::new(delegator)
        .keys(vec![k0.verfer.clone()])
        .next_keys(vec![commit(&next.verfer)?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    let prefix = ser
        .identifier()
        .ok_or("delegated inception must yield a prefix")?;
    Event::build(
        ser.as_bytes().to_vec(),
        ser.said().clone().into_static(),
        prefix,
    )
}

/// A delegated rotation (`drt`) at `sn` chaining onto `prior` — commits to no
/// next keys (an abandonment through the fold; fine for the judge).
pub fn delegated_rotation(prior: &Event, sn: u128, reveal: &Key) -> Fallible<Event> {
    let ser = DelegatedRotationBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .keys(vec![reveal.verfer.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .build()?;
    Event::build(
        ser.as_bytes().to_vec(),
        ser.said().clone().into_static(),
        prior.prefix.clone(),
    )
}

/// A delegated rotation (`drt`) at `sn` revealing `reveal` and committing to
/// `next` — foldable through `ingest_delegated` (the anchors-free shape).
pub fn delegated_rotation_full(
    prior: &Event,
    sn: u128,
    reveal: &Key,
    next: &Key,
) -> Fallible<Event> {
    let ser = DelegatedRotationBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .keys(vec![reveal.verfer.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .next_keys(vec![commit(&next.verfer)?])
        .next_threshold(SigningThreshold::Simple(1))
        .build()?;
    Event::build(
        ser.as_bytes().to_vec(),
        ser.said().clone().into_static(),
        prior.prefix.clone(),
    )
}

/// A delegated rotation (`drt`) at `sn` chaining onto `prior`, anchoring
/// `seals` — a delegated delegator approving a delegated event one level up.
pub fn delegated_rotation_anchoring(
    prior: &Event,
    sn: u128,
    reveal: &Key,
    seals: Vec<Seal<'static>>,
) -> Fallible<Event> {
    let ser = DelegatedRotationBuilder::new()
        .prefix(prior.prefix.clone())
        .prior_event_said(prior.said.clone())
        .keys(vec![reveal.verfer.clone()])
        .prior_witnesses(vec![])
        .sn(sn)
        .anchors(seals)
        .build()?;
    Event::build(
        ser.as_bytes().to_vec(),
        ser.said().clone().into_static(),
        prior.prefix.clone(),
    )
}

// ── Driving the transition ──────────────────────────────────────────────────

/// Seed the fold from a single-signer genesis, keeping `icp` alive in the caller.
pub fn seed<'e>(icp: &'e Event, k0: &Key) -> Fallible<KeyState<'e>> {
    Ok(KeyState::incept(
        &icp.signed(vec![k0.sign(&icp.bytes, 0)?]),
    )?)
}

/// Reconstruct an indexed signature from its qualified-base64 form (for replaying
/// externally-produced signatures, e.g. a keripy differential corpus).
pub fn siger_from_qb64(qb64: &str) -> Fallible<Siger<'static>> {
    let (indexer, _) = IndexerBuilder::new().from_qb64(qb64.as_bytes())?;
    Ok(Siger::new(indexer))
}
