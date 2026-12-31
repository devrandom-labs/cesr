# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.15.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.14.0...cesr-rs-v0.15.0) - 2026-12-31

### Added

- *(keri,keri-codec)* [**breaking**] Wave 0 typed edge authority, CaveatSet, IssueePolicy, stored blindable TEL, endpoint auth, AGID, and did:webs ([#321](https://github.com/devrandom-labs/cesr/pull/321))

## [0.14.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.13.0...cesr-rs-v0.14.0) - 2026-12-25

### Added

- [**breaking**] add Pather, V1/V2 Seqner wire projection, write-spine attachment groups, external ECDSA/JWK codecs, and Said URNs ([#317](https://github.com/devrandom-labs/cesr/pull/317))

### Changed (breaking)

- `MatterBuilder` builds variable-size codes from raw bytes: `build` derives
  the soft size field instead of failing with
  `ValidationError::InvalidSizingOperation`, and `with_raw` accepts empty
  bytes for the codes without lead bytes (`4BAA`). A code whose lead or size
  field does not fit the bytes is refused with the new
  `ValidationError::VariableCodeMismatch`.
- `Labeler::text` rejects a `StrB64` payload whose prepad is not zero with the
  new `LabelerTextError::NonZeroPrepad`; it dropped the prepad unread, so two
  payloads read as one text.

### Added

- `Pather` (`PatherCode`, `PathRoot`, `PathGrammar`, `PatherError`): SAD paths
  and message routes, matching keripy `Pather` (`core/coring.py`, pin
  `de59bc7d`). The relative path of no parts is `4AAA`.
- `crypto::PublicJwk`: the JSON Web Key form of Ed25519, P-256, secp256k1 and
  ML-DSA-44/65/87 verification keys (RFC 8037, RFC 7518, RFC 8812, RFC 9964),
  with RFC 7638 canonical JSON and SHA-256 thumbprints. `JwkError`.
- External ECDSA encodings on `Secp256r1` and `Secp256k1`:
  `signature_from_der_low_s`, `normalize_signature_low_s`,
  `compress_sec1_public_key`, `public_key_from_affine_coords` and
  `public_key_affine_coords` (`EcAffineCoords`).
- `SignatureAlgorithm::{cigar_from_raw, siger_from_raw, verfer_from_raw}` wrap
  material from an external signer; `KeyTransferability`.
- `Seqner::{to_v1_matter, to_v2_matter, from_matter}`: both wire forms of a
  sequence number. `NoncerCode::Salt_128` names the CESR 1.00 one.
- `Matter::to_qb2`, `Matter::to_wide` and
  `MatterBuilder::from_qualified_binary`.

### Fixed

- `Secp256r1` and `Secp256k1` verification rejects a key tagged `0x05`, the
  SEC 1 compact form. CESR keys are compressed points (`0x02`, `0x03`).
- A big variable-size code holds 16 777 215 quadlets (`64^4 - 1`), the most
  its size field can spell; promotion refused that size.
- The CESR 2.00 counter documentation says that every count is of quadlets,
  not of elements.

## [0.13.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.12.0...cesr-rs-v0.13.0) - 2026-12-22

### Added

- [**breaking**] CESR 2.00, post-quantum signatures, typestate stream scanner, zero-lifetime ParsedCesrFrame, blindable TEL & KRAM ([#313](https://github.com/devrandom-labs/cesr/pull/313))

### Other

- release

### Changed (breaking)

- `KeyPair::<Ed25519 | Secp256k1 | Secp256r1>::sign_indexed` returns a
  `Siger` with no attached verification key, as `SigningKeyMaterial::sign_indexed`
  and wire decoding do. It attached the key under the algorithm's
  transferable code whatever the identifier's key code was, so a signed
  `Siger` compared unequal to the same signature decoded from the wire. A
  caller that wants keripy's `siger.verfer` shape attaches the key it
  resolved with `Siger::with_verfer`.

### Added

- `Labeler::from_text` and `Labeler::text`: keripy `Labeler(text=...)` /
  `.text` (`core/coring.py:3409-3447`, pin `de59bc7d`). Empty text is
  `1AAP`, 1-11 Base64 characters a tag, longer Base64 text a `StrB64`
  value with keripy's `A` prepad and `-` escape, other text its UTF-8 bytes
  (`Label1`, `Label2`, `Bytes`), promoting to the big codes past 4095
  quadlets. `LabelerTextError` (`TooLong`, `ShortBase64Text`, `NotUtf8`,
  `Build`, `Code`, `Base64`).

- `Number::to_matter` encodes a number as its CESR primitive, matching
  keripy `Number.qb64` (`MAAA`, `MAAB`, `MAEA`,
  `UAD_____________________` for `u128::MAX`). `TryFrom<&Matter<NumberCode>>
  for Number` lifts one with checked accumulation. `NumberError`
  (`ValueExceedsCode`, `ExceedsU128`, `Code`, `Build`).

- `core::version::VersionField` (`V1(VersionString)` | `V2(VersionStringV2)`):
  the `v` field of a body in either frame, with `parse` (V1 first, reporting
  the V1 error when neither frame parses), `cesr_version`, `wire_len`,
  `proto`, `kind`, `size`, `with_size` and `to_str`. Downstream codecs
  backpatch sizes through it instead of re-deriving size-field offsets.
- `VersionStringV2::with_size`, the V2 twin of `VersionString::with_size`.

- `core::layout`: `Layout`, the single validator of CESR bit conservation
  (`6·cs + 2·pad + 8·(lead + raw) = 6·qb64`, `pad = cs mod 4`,
  `3·qb64 = 4·qb2`) and the payload codec for 0/1/2-lead-byte primitives
  (`write_qb64_body`, `decode_qb64_body`, `qb2_raw`), with typed
  `LayoutError` / `PayloadError`. Every fixed-size Matter and indexed code-table
  row is proven bit-conserving at compile time.
- Sealed `PrimitiveCodeSpec` and zero-variant marker types (`Ed25519KeySpec`,
  `MlDsa65SigSpec`, `IndexedSlhDsaShake128sSpec`, …) whose `VALID_ALIGNMENT`
  fails compilation unless the sizes declared by FIPS 204 / FIPS 205 / RFC 8032
  / SEC 1 match the live code-table row.
- SLH-DSA-SHAKE-128s/192s/256s Matter codes (seed, key, non-transferable key,
  signature) and indexed-signature codes, from kswg-cesr-specification PR #191
  (open; provisional). ML-DSA-44/65/87 indexed codes from keripy `main`
  (81712fba), including the 1-lead-byte `1A`/`1B`/`4A`/`4B` family.
- FIPS 204 ML-DSA-65/87 (`libcrux-ml-dsa` 0.0.13) and FIPS 205
  SLH-DSA-SHAKE-128s/192s/256s (`fips205` 0.5) signing and verification:
  `MlDsaSigningKey`, `SlhDsaSigningKey`, hedged and deterministic signing, pure
  variant with an empty context (as keripy signs). Part of the `crypto` feature.
- `SignatureAlgorithm` (with `MlDsaParameterSet` / `SlhDsaParameterSet`): the
  single runtime verification dispatch and code/length mapping.
- Validated value types: `CompactVerifyingKey` and `DigestPrimitive` (inline,
  `Copy`), `VerifyingKeyMaterial` and `SignaturePrimitive` (inline classical,
  `Bytes`-backed post-quantum via `FixedBytes<N>`), each at most 80 bytes.
- `SignatureError` variants `InvalidPublicKeyLength`, `HighS`, `MalformedHint`,
  `ResponseNormExceeded`, `ContextTooLong`, `RejectionSamplingExhausted`,
  `SlhDsaSigningFailed`, `Randomness`; new error types `ByteLengthError`,
  `DigestLengthError`, `MaterialLengthError`, `MaterialVerifyError`.
- `SigningKeyMaterial`: a signing key whose algorithm is chosen at run
  time (Ed25519, secp256k1, secp256r1, ML-DSA, SLH-DSA). It is built from
  the algorithm's seed by `from_seed`, exposes its verification key with
  `verfer`, and signs indexed with `sign_indexed`. Its `Debug` is redacted.
- `Salt::signing_key(path, tier, algorithm)` stretches `path` to the
  algorithm's seed length (keripy `Salter.signer` sizes its stretch to the
  seed code's raw size) and zeroizes the seed. `Salt::stretch_into` stretches
  into a caller-sized buffer of `SEED_LEN..=MAX_SEED_LEN` (32..=96) bytes.
  Each length is a distinct Argon2id output, byte-identical to libsodium.
- `SignatureAlgorithm::seed_len` and `nontransferable_verkey_code`.
- [**breaking**] `SaltError::SeedLength { actual }`,
  `KeyError::VerKeyCodeMismatch { algorithm, code }`, and the union
  `SaltKeyError { Salt, Key }`.

### Changed

- `VersionString::to_str` renders into a buffer pre-sized to the 17-byte
  frame (one allocation instead of `format!`'s growth reallocations); the
  output bytes are unchanged.

- [**breaking**] ECDSA verification (secp256k1 and secp256r1) is strict low-S:
  a signature with `s > n/2` fails with `SignatureError::HighS`. Signing
  normalizes `s`, so signatures this crate produces always verify. P-256
  signatures from signers that do not normalize (keripy/OpenSSL) are rejected
  when their `s` is high.
- [**breaking**] ECDSA verification requires the 33-byte compressed SEC 1 key
  the Matter code tables define; other lengths fail with
  `SignatureError::InvalidPublicKeyLength` instead of `VerificationFailed`.
- [**breaking**] Indexed-signature parsing (`IndexerBuilder::from_qb64` /
  `from_qb2`) rejects non-zero pad bits and lead bytes with the new
  `IndexerParseError::Payload(PayloadError)`; previously a second encoding of
  the same signature parsed. Encoding no longer contains an `assert_eq!`.
- [**breaking**] `IndexedSigCode` gains the ML-DSA and SLH-DSA variants and
  `layout()`; `Xizage::fs` is a plain `u16` and `XizageSize` is removed (no
  indexed code is variable-size). `SizeType::Fixed` holds a `u16`.
- [**breaking**] `MatterCode`, `VerKeyCode`, `SignatureCode` and `SeedCode`
  gain the SLH-DSA variants; `ValidationError` gains `InconsistentLayout`.

### Fixed

- `Indexer::to_qb2` no longer returns an empty vector on an internal encoding
  failure (`unwrap_or_default`).
- `Layout::decode_qb64_body` and `MatterBuilder::from_qualified_base64` decode
  with `URL_SAFE_NO_PAD`: RFC 4648 `=` padding (outside the CESR alphabet) in a
  payload's head or tail is `PayloadError::InvalidBase64` /
  `ParsingError::Base64` instead of a short raw value that later failed to
  re-encode. `decode_qb64_body` also checks the decoded length exactly.
- `MatterBuilder::from_qualified_base64` rejects a soft field outside the
  Base64 alphabet with `ValidationError::InvalidSoftFormat` (previously only
  non-UTF-8 soft was rejected, as `ParsingError::InvalidUtf8`).

### Changed (breaking)

- `SigningKeyMaterial::sign_indexed` returns a `Siger` without an attached
  `Verfer` for every algorithm (it previously attached a transferable verfer
  for Ed25519/ECDSA only), so a freshly signed `Siger` equals its wire
  decoding. `KeyPair::sign_indexed` is unchanged.

## [0.12.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.11.1...cesr-rs-v0.12.0) - 2026-10-02

### Added

- implement corrected CESR V1 protocol foundation

### Other

- align consumer examples with foundation versions
- stage coordinated foundation crate versions
- keep CESR archive verification below KERI layer

### Fixed

- The `cesr-rs` archive's unit tests no longer require a path-only
  `keri-events` development dependency that Cargo omits when packaging.
  The cross-layer signature/threshold test now runs in `keri-events`.

### Changed

- [**breaking**] `crypto::verify` now returns
  `VerificationError::UnsupportedAlgorithm { verkey }` for recognized Ed448
  key codes, instead of reporting an incompatible signature code when the
  signature is also Ed448. Ed25519 and ECDSA verification behavior is
  unchanged. Callers matching `CodeMismatch` for Ed448 must handle the new
  variant as an unsupported profile capability.

### Added

- The standalone `b64`, `core` and `crypto` feature profiles now compile
  without callers naming `alloc`: `b64` enables it, and its core-only encoder
  helper is absent from b64-only builds. The public API and wire bytes are
  unchanged; consumers using `--no-default-features --features b64` no longer
  need to add `alloc` explicitly. A17's isolated consumer matrix covers these
  profiles on the host and WASM target.
- `Matter::append_qb64` and `Indexer::append_qb64` write canonical CESR text
  directly into a caller-owned byte buffer. The existing owned-result methods
  now use the same encoder, avoiding padded raw copies and intermediate index
  strings. Existing qb64 output and parsing contracts are unchanged.

## [0.11.1](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.11.0...cesr-rs-v0.11.1) - 2026-09-17

### Added

- *(crypto)* #274 — 12-word BIP-39 mnemonic backup for Salt128 ([#284](https://github.com/devrandom-labs/cesr/pull/284))
- *(keri)* #94 K8 — direct-mode end-to-end proof example (native + wasm32 CI) ([#282](https://github.com/devrandom-labs/cesr/pull/282))
- *(keri)* #93 K7 — Custodian trait + SaltyCustodian salty derivation ([#271](https://github.com/devrandom-labs/cesr/pull/271))

### Added

- `crypto::salt` — `Salt` (Salt128 root secret, `Zeroizing`), `Tier`
  (libsodium-exact argon2id13 cost tiers), `stretch`/`key_pair` deterministic
  Ed25519 derivation, byte-identical to keripy `Salter.stretch` (#93).
- `KeyPair::<Ed25519>::from_seed_bytes` — allocation-free seed constructor (#93).
- `Salt::to_mnemonic` / `Salt::from_mnemonic` — 12-word BIP-39 English mnemonic
  backup of the 128-bit salt (raw entropy + 4-bit SHA-256 checksum; deliberately
  not PBKDF2/wallet-seed compatible — recovered entropy feeds `Salt::stretch`),
  plus `MnemonicError` (#274).

## [0.11.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.10.0...cesr-rs-v0.11.0) - 2026-07-29

### Other

- *(cesr)* #245 self dev-dependency enables test-utils for lib tests ([#247](https://github.com/devrandom-labs/cesr/pull/247))
- [**breaking**] #193 P4+P5 — collapse SequenceNumber onto cesr::Number; relocate qb64↔qb2 into cesr::b64 ([#240](https://github.com/devrandom-labs/cesr/pull/240))

### Added

- *(core)* `Ordinal` trait (`num`/`numh`) in `core::primitives` — the shared
  ordinal-whole-number contract renderable as minimal lowercase hex. `Number`
  now implements it, plus `Copy`, `LowerHex`, and `PartialOrd`/`Ord`/`Hash`
  (restoring the ordering/hashing the removed `SequenceNumber` provided; ordering
  is by magnitude for canonical numbers). `Seqner` stays as the fixed-width qb64
  ordinal (dormant until its first storage/attachment caller). (#193 P4)
- *(b64)* `b64::{Qb64, Qb2}` whole-blob qb64↔qb2 transcoders — relocated from
  `cesr-stream` into the crate that owns Base64 (the per-block transform is
  factored into private helpers). The decode direction is `Qb64::decode`. (#193 P5)

### Changed

- *(b64)* [**breaking**] `b64::Error` gains a `Misaligned { len, unit }` variant
  (input length not a multiple of the 4-char / 3-byte conversion unit). (#193 P5)

## [0.10.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.9.0...cesr-rs-v0.10.0) - 2026-07-24

### Added

- *(cesr)* [**breaking**] decode-free frame_size primitive; harden indexer/counter size math (#193 P1) ([#199](https://github.com/devrandom-labs/cesr/pull/199))

### Other

- *(b64)* single-allocation encode_int via MSB-first digit fill (2.31x) ([#215](https://github.com/devrandom-labs/cesr/pull/215))
- *(matter)* resolve Sizage once and drop PAD alloc in decode seam ([#216](https://github.com/devrandom-labs/cesr/pull/216))
- *(keri-codec)* [**breaking**] SAID onto types, EventSpec trait, serialize_event→EventRef ([#193](https://github.com/devrandom-labs/cesr/pull/193)) ([#205](https://github.com/devrandom-labs/cesr/pull/205))
- move all crates into crates/ directory (#192 follow-up) ([#198](https://github.com/devrandom-labs/cesr/pull/198))

### Added

- *(matter)* `CesrCode::placeholder()` — a fixed-width qb64 placeholder string (`#`-filled to the code's full size) for a self-addressing field before its digest is computed and back-patched; returns `Err(ValidationError::InvalidSizingOperation)` for variable-size codes. `DUMMY_CHAR` (the `#` sentinel, deliberately outside the Base64 alphabet) is now a public `cesr::core::matter::code` const. Both were previously duplicated inside `keri-codec`; hosting the size/alphabet fact in the substrate lets `keri-codec` reuse it instead of re-deriving it (#193).
- *(matter, indexer)* `MatterCode::frame_size` and `IndexedSigCode::frame_size` — decode-free full-qb64-size computation for the primitive at a stream head (reuse the checked `compute_full_size`; no raw-byte decode, no pad/lead validation). *(counter)* `CounterCodeV1`/`CounterCodeV2::from_base64_stream` — read a counter code from a stream head, closing the Matter/Counter asymmetry (`MatterCode` already had `from_base64_stream`). Together these let the `cesr-stream` framer size and skip primitives by calling `cesr` instead of re-deriving qb64 size math, and the shared checked path removes a latent bare-arithmetic overflow in the re-derived helpers (#193 P1).

### Changed

- *(matter)* `MatterBuilder::from_qualified_base64` decode seam does less redundant work per call. It resolved the `code -> Sizage` descriptor by re-running the ~110-variant `get_sizage()` match six times (once per field access, including inside `frame_size_of`), and allocated a fresh `PAD.repeat(xs)` `String` on every decode just to compare the xtra bytes. The descriptor is now resolved once and reused; the xtra check compares bytes directly (`xtra.iter().all(|&b| b == b'_')`, `PAD == "_"`); and `frame_size_of` is inlined so the soft tail is UTF-8-validated and `decode_int`-parsed exactly once (fixed codes still validate UTF-8, matching prior behavior). Behavior and error variants are byte-identical for every input. Measured (`matter_decode` bench, `cesr-stream`): ~7% faster on the variable-size decode path (`strb64_l0_variable` 71.8 → 66.7 ns, where the `PAD.repeat` allocation is dropped); the fixed-size path (`blake3_256_fixed`) is within noise (~1%).
- *(b64)* `encode_int` now performs a single heap allocation instead of two. It previously filled a `vec![b'A'; len]` least-significant-digit-first and then re-encoded it through `.into_iter().map(char::from).collect()` — a second allocation, because `char` widens each ASCII byte to 4 bytes before `String` re-narrows it. Digits are now written most-significant-first straight into one `String::with_capacity(len)` (exact capacity, never reallocates), and the per-digit `x /= 64` divide becomes a `val >> (6 * pos)` shift. Measured on the new `b64_int` bench: the 2-char count-code case goes 34.98 ns → 15.17 ns (2.31× faster); `decode_int` is untouched and unchanged at ~1.42 ns. No API, signature, or output change — `encode_int` remains infallible and byte-identical for every input; the `u64` roundtrip proptest was widened from `0..68_719_476_736` to the full `0..=u64::MAX` domain and boundary vectors up to `u64::MAX` were added.
- *(indexer)* [**breaking**] `IndexerParseError` gains a `SizeOverflow` variant. `IndexerBuilder::from_qb64`/`from_qb2` previously computed the variable-code full size with bare `index * 4 + cs`; they now route through a checked `compute_full_size` and return `SizeOverflow` on overflow, matching the Matter side's hardening. Downstream matches on `IndexerParseError` become non-exhaustive.
- *(counter)* [**breaking**] `CounterCodeError` gains `NotACounter` and `StreamTooShort { need }` variants, so `CounterCodeV1`/`CounterCodeV2::from_base64_stream` now distinguish "truncated — buffer more bytes" (`StreamTooShort`) from "not a counter head" (`NotACounter`) from "unknown code" (`UnknownCode`), instead of collapsing all three into `UnknownCode`. `stream_hard_size` returns to a `const fn`. Downstream matches on `CounterCodeError` become non-exhaustive and must handle the new variants; the `cesr-stream` framer now maps these variants directly rather than re-deriving the counter hard-size grammar.
- *(keri)* [**breaking**] workspace split phase 3 (#192, final) — the `keri` module is extracted into a new `keri-events` crate. `cesr::keri::X` is now `keri_events::X`; the `keri` and `internals` features are removed (`internals` moves to `keri-events`). `cesr::prelude` no longer re-exports `ConfigTrait` / `Identifier` / `KeriEvent`, and the crate-root re-exports of the keri vocabulary are gone. `cesr` gains a dev-dependency on `keri-events` for one `crypto` threshold test (a Cargo dev-cycle, permitted). No promotions were needed — `keri` reached only public `core` items. `cesr` is now the CESR substrate alone: `b64` + `core` + `crypto`. This completes the workspace split into `cesr` / `cesr-stream` / `keri-events` / `keri-codec`. No wire behavior changed; keripy differential and spine byte-identity suites pass unchanged.
- *(stream)* [**breaking**] workspace split phase 2 (#192) — the `stream` module is extracted into a new `cesr-stream` crate. `cesr::stream::X` is now `cesr_stream::X`; the `stream` and `async` features are removed (`async` moves to `cesr-stream`). `cesr::prelude` no longer re-exports `CesrEncode` / `CesrGroup` / `CesrMessage`. Two boundary-forced changes to items `stream` reached: `b64::alphabet::{B64_ALPHABET, b64_byte_to_index}` are promoted `pub(crate)` → `pub`, and the `CounterCodeV1` / `CounterCodeV2` count-code tables (in `core::counter`) lose their stray `#[cfg(feature = "stream")]` gate — they are now unconditional `core` primitives, consistent with their ungated siblings `MatterCode` / `IndexerCode`. No wire behavior changed; keripy differential and spine byte-identity suites pass unchanged. Mechanical carve — API redesign deferred to #193.
- *(serder)* [**breaking**] workspace split phase 1 (#192) — the `serder` module is extracted into a new `keri-codec` crate. `cesr::serder::X` is now `keri_codec::X`; the `serder` feature is removed. `cesr::prelude` no longer re-exports `KeriDeserialize` / `KeriSerialize` (they move to `keri_codec::prelude`). Any `cesr::serder` path named in the free-function-collapse entry below is now a `keri_codec` path. Three `cesr` items the codec reached across the new crate boundary are promoted from `pub(crate)` to `pub`: `core::version::VERSION_SIZE_MAX`, `keri::seal::scan_object`, and `stream::cold::ColdCode::detect` — the split surfaced pre-existing coupling rather than creating it. No wire behavior changed; the keripy differential and spine byte-identity suites pass unchanged. This is a mechanical carve — API redesign is deferred to #193.
- *(serder,stream)* [**breaking**] free-function collapse — the API surface moves onto types. Three owner decisions, no wire behavior changed anywhere (all keripy differential/byte-identity suites green):
  1. **serder is trait-only (serde shape).** `KeriSerialize` / `KeriDeserialize` (re-exported at `cesr::serder`, `cesr::prelude`, and the crate root) are now the *sole* (de)serialization surface; the free functions are deleted and their logic lives in the trait impls (write impls in `serder::serialize` over the single canonical writer, read impls in `serder::deserialize` over the strict canonical parser). The former per-ilk `serder::serialize::{icp,rot,ixn,dip,drt}` modules are deleted with their delegate fns. The borrowed-return `deserialize_*` forms are gone from the public API — the trait returns owned (`'static`) events via near-free `into_static`; `EventMessage::parse` now decodes through the trait. `serder::said` is untouched (module-as-domain, like `b64`).
  2. **`stream::parse` is a cursor.** The 18 free parse/skip helpers became methods on the new crate-internal `TextStream<'_>` checked cursor (named for the CESR spec's text domain, T): every advance goes through one bounds check; typed `read_*` methods and lenient `skip_*` framing methods preserve the exact skip-vs-parse distinction the group kinds depend on. Internal only — the module was `#[doc(hidden)]` before and stays so.
  3. **Module facades are type-attached.** Old free fn → new home:

  | Old (deleted) | New |
  |---|---|
  | `serder::deserialize_event(raw)` | `KeriEvent::deserialize(raw)` (`KeriDeserialize`) |
  | `serder::deserialize_inception(raw)` | `InceptionEvent::deserialize(raw)` |
  | `serder::deserialize_rotation(raw)` | `RotationEvent::deserialize(raw)` |
  | `serder::deserialize_interaction(raw)` | `InteractionEvent::deserialize(raw)` |
  | `serder::deserialize_delegated_inception(raw)` | `DelegatedInceptionEvent::deserialize(raw)` |
  | `serder::deserialize_delegated_rotation(raw)` | `DelegatedRotationEvent::deserialize(raw)` |
  | `serder::serialize(&event)` | `event.serialize()` (`KeriSerialize` for `KeriEvent`) |
  | `serder::serialize_inception(&e)` | `e.serialize()` (`KeriSerialize` for `InceptionEvent`) |
  | `serder::serialize_rotation(&e)` | `e.serialize()` |
  | `serder::serialize_interaction(&e)` | `e.serialize()` |
  | `serder::serialize_delegated_inception(&e)` | `e.serialize()` |
  | `serder::serialize_delegated_rotation(&e)` | `e.serialize()` |
  | `stream::parse_message(bytes)` | `CesrMessage::parse(bytes)` |
  | `stream::parse_group(bytes)` | `CesrGroup::parse(bytes)` |
  | `stream::parse_group_v2(bytes)` | `CesrGroup::parse_v2(bytes)` |
  | `stream::groups(bytes)` | `Groups::over(bytes)` |
  | `stream::groups_v2(bytes)` | `GroupsV2::over(bytes)` |
  | `stream::unwrap_generic_group(&qg, v)` | `QuadletGroup::unwrap_generic(&self, v)` |
  | `stream::detect_tritet(byte)` | `Tritet::detect(byte)` |
  | `stream::encode::encode_counter_v1(code, n)` | `CounterCodeV1::encode_count(self, n)` |
  | `stream::encode::encode_counter_v2(code, n)` | `CounterCodeV2::encode_count(self, n)` |
  | `stream::encode::encode_counter_auto_v1(code, n)` | `CounterCodeV1::encode_count_auto(self, n)` |
  | `stream::encode::encode_counter_auto_v2(code, n)` | `CounterCodeV2::encode_count_auto(self, n)` |
  | `stream::encode_version_string_v2(&vs)` | `vs.to_str().into_bytes()` (`core::version::VersionStringV2::to_str`, already the single owner of the V2 frame layout) |

  Deleted outright (pre-1.0, no deprecation shims). `stream::qb2::{qb64_to_qb2, qb2_to_qb64}` stay as a module-as-domain codec pair (owner-blessed, same convention as `b64::encode_int`/`decode_int`), as do `serder::said`'s functions. The `cesr-fn-ratchet` budgets are lowered to the new counts (serder 70 → 58, stream 35 → 2 — the two survivors are the owner-blessed `qb2` codec pair).

### Added

- *(ci)* spine phase 7 — tripwire gates. Two new flake checks encode the spine phases' architectural decisions so they cannot silently regress: `cesr-version-owner` fails if version-string wire grammar tokens (`KERI10`, `ACDC10`, `PPPPVVKKKK`, `b"KERI"`/`b"ACDC"`/`b"JSON"`/`b"CBOR"`/`b"MGPK"`, `const VERSION_STRING_LEN`/`VS_LEN` redefinitions) appear in production source outside the grammar's single owner `cesr/src/core/version.rs` (comment lines and `#[cfg(test)]`-gated items are exempt); `cesr-fn-ratchet` fails if any module's free `pub fn` count exceeds its recorded budget — the baseline (b64 6, core 0, crypto 6, keri 1, serder 70, stream 35, keri-rs 0) and the exact counting rule live in the new `free-fn-budget.toml`, and budgets may only be lowered. No library code changed.

- *(stream)* spine phase 4 — public group construction for the write spine. `ControllerIdxSigs::from_sigers(&[Siger<'_>]) -> Result<Self, ParseError>` and `WitnessIdxSigs::from_sigers(...)` build the `-A`/`-B` indexed-signature groups from a consumer's own signatures — the first public constructors on the attachment groups (all 27 stay otherwise crate-private). The count is derived from the input, never caller-supplied, so the count/raw invariant is held by construction; an empty slice yields a grammar-valid count-0 group (keripy's counter accepts count 0, `counting.py:878`; its `messagize` merely never emits one, `eventing.py:1605`). Both types are now also re-exported at `cesr::stream::{ControllerIdxSigs, WitnessIdxSigs}`. Additive.
- *(serder)* spine phase 4 — the write spine is complete. `SerializedEvent::frame_v1(&self, sigs: &ControllerIdxSigs, wigs: Option<&WitnessIdxSigs>) -> Result<Vec<u8>, FrameError>` frames a built event with its attachments as a KERI/CESR V1 message: body + `-V` attachment-group counter (count in quadlets, auto-promoting to `--V` above 4095 like keripy's `Counter`, `counting.py:872-875`) + `-A` controller sigs + optional `-B` witness receipts — the byte-exact mirror of keripy's `messagize` (`eventing.py:1605-1694`) and of `EventMessage::parse`, which round-trips its output. New `serder::FrameError` (thiserror: `MissingAuthenticator` mirroring messagize's refusal at `eventing.py:1582-1583`, `Encode(ParseError)` for counter-capacity overflows). Gated by `framed_inception_is_byte_identical_to_keripy` (`cesr/tests/spine_write.rs`): the fixture inception rebuilt from keripy's salt-derived seeds, re-signed in Rust, and framed — asserted byte-identical to keripy's `messagize` output. **Spec deviation, deliberate:** the spine spec (§2.3) names a free function `frame_event_v1`; it landed as the associated method `SerializedEvent::frame_v1` per the crate's behavior-lives-on-types convention (same call as phase 2's `EventMessage::parse`). Additive.

- *(serder)* spine phase 2 — the read spine. New `serder::message` module with `EventMessage<'a>`: `EventMessage::parse(&[u8]) -> Result<(EventMessage<'_>, &[u8]), EventMessageError>` parses one framed key event message (body + CESR V1 attachments, both keripy's framed `-V` layout and bare top-level groups) from the head of a stream and returns the exact remainder, so concatenated streams parse in a loop. The message carries the parsed `KeriEvent`, the exact signed byte span (borrowed from the input), and the attached controller (`-A`) / witness (`-B`) indexed signatures. New `serder::EventMessageError` (thiserror union — the first error type spanning the stream/serder seam): `Frame(ParseError)`, `Body(SerderError)`, `BareAttachment`, `UnexpectedGroup { group }`. **Spec deviation, deliberate:** the spine spec (§2.1) names a free function `parse_event_message`; it landed as the associated function `EventMessage::parse` per the crate's behavior-lives-on-types convention. Additive.
- *(keri-rs)* spine phase 2 — new opt-in `wire` feature (enables `cesr/serder`) with `Signed: From<&EventMessage>`: parsed wire messages feed `KeyState::incept`/`ingest` directly, and the `signed_bytes` provenance contract is held by construction. Default features unchanged — the sans-io #128 boundary stays the default. Covered by keripy-signed wire fixtures (`keri/tests/spine.rs`, generated by `scripts/keripy_spine_gen.py`). Additive.

### Fixed

- *(stream)* `encode_counter_v1` / `encode_counter_v2` now enforce their documented contract: a count that does not fit the counter code's soft field returns `ParseError::Malformed` instead of silently emitting an over-long (corrupt) counter (keripy rejects the same shape with `InvalidVarIndexError`, `counting.py:878-880`). Reachable through `encode_counter_auto_v1`/`_v2` only for codes without a big variant (e.g. V1 `-A` above 4095) or counts above the big capacity (`64^5 - 1`).

### Changed

- *(serder)* spine phase 6 — builder dedup, internal refactor. The five event builders move from the flat typestate (one struct carrying every field in every state plus a `PhantomData<State>` marker, with each transition re-listing all ~15 fields) to `core`'s per-state-struct style (`MatterBuilder`): each type state is a distinct struct carrying exactly the data accumulated so far, and transitions move whole values. The establishment payload the four establishment builders (`icp`, `dip`, `rot`, `drt`) accumulate identically is now shared scaffolding named by domain: `KeyConfiguration` (the `k`/`kt`/`n`/`nt` accumulator, in the new `builder::establishment` module) whose `validate()` is the single copy of the fourfold `build()` validation prologue (empty-keys, keripy majority defaults, integer-form fit, threshold well-formedness), returning the `SigningAuthority` the event asserts; `WitnessConfiguration` (`b`/`bt` for the inception family) and `WitnessRotation` (`br`/`ba`/`bt` against the prior set, for the rotation family) live in `builder::witness`, which stays the single home for witness validation. Public API preserved: every builder name, setter name/signature (including `const`-ness), and `build()` return type is unchanged, and all builder tests pass unmodified. Additive surface: new public marker trait `serder::builder::EventBuilderState` bounding the builders' state parameter (mirror of `core`'s `MatterBuilderState`); `InceptionBuilder::keys` / `DelegatedInceptionBuilder::keys` are now `const fn`. Behavior notes, all in dead or unpinned corners:
  - Dead defensive code removed: `rot`/`drt`/`ixn`/`dip` no longer store their type-state-required fields (`prefix`, `prior_event_said`, `delegator`) as `Option` and re-check them at `build()` — the checks were unreachable by construction. `SerderError::MissingBuilderField` is therefore never produced anymore; the variant is kept (documented as such) to avoid a breaking enum change.
  - Error-surfacing order in `rot`/`drt` `build()`: the `sn == 0` check now runs before the shared key-configuration validation instead of between its empty-keys check and its threshold checks. Observable only when `keys` is empty **and** `sn == 0` simultaneously — `SnBelowMinimum` now surfaces instead of `EmptyKeys`. Single-fault behavior (everything the tests and the keripy validation-parity suite pin) is byte-identical.
  - `sn` is stored as `u128` defaulting to 1 (was `Option<u128>` resolved at build); `witness_threshold` stays `Option<u32>` internally because `None` means "derive keripy's ample default", which needs the witness count only known at `build()`. No validation moved from `build()` to a setter, so no error surfaces earlier than before.
- *(stream)* [**breaking**] spine phase 5 — group unification. The ~20 hand-copied `{ raw, count }` group structs, their 18 one-function parse files, and the per-type `iter`/`into_vec`/`count`/`raw_bytes` impls are replaced by **one generic carrier per counting regime**, mirroring `core`'s `Matter<'a, C>` design: `stream::group::Group<K: GroupKind>` for element-counted groups and `stream::group::Frame<K: FrameKind>` for quadlet-counted framing groups. Each family is a sealed uninhabited kind in the new `stream::group::kinds` module (`ControllerIdxSig`, `SealSourceTriple`, `Attachment`, …) declaring its counter codes and element grammar (`element` for typed iteration, `skip` for lenient framing — the exact skip sequences of the old parsers, byte-for-byte); the two nested-counter families (`TransIdxSigGroup`, `TransLastIdxSigGroup`) carry custom grammars with the same validation messages. **All public group type names survive as aliases** (`ControllerIdxSigs = Group<ControllerIdxSig>`, `AttachmentGroup = Frame<Attachment>`, …), and `CesrGroup`, `Groups`/`GroupsV2`, `parse_group`/`parse_group_v2`, `count()`/`raw_bytes()`/`iter()`/`into_vec()`, and `ControllerIdxSigs::from_sigers`/`WitnessIdxSigs::from_sigers` are unchanged. Breaking details:
  - The 16 free encode wrappers are **deleted**: `encode_controller_idx_sigs_v1`, `encode_witness_idx_sigs_v1`, `encode_non_trans_receipt_couples_v1`, `encode_trans_receipt_quadruples_v1`, `encode_first_seen_replay_couples_v1`, `encode_seal_source_couples_v1`, `encode_seal_source_triples_v1`, `encode_trans_idx_sig_groups_v1`, `encode_trans_last_idx_sig_groups_v1`, `encode_attachment_group_v1`, `encode_generic_group_v1`, `encode_body_with_attachment_group_v1`, `encode_non_native_body_group_v1`, `encode_essr_payload_group_v1`, `encode_group_v1`, `encode_group_v2` (and the `impl_encode_element!`/`impl_encode_quadlet!` macros behind them). Encode through the `CesrEncode<V1>`/`CesrEncode<V2>` trait — four blanket impls on the carriers replace 50 macro-generated ones, and version safety is now type-level for **every** group: V2-only kinds do not implement the new `V1GroupKind`/`V1FrameKind` refinement traits, so encoding them as V1 does not compile (guaranteed by a `compile_fail` doctest on `V1GroupKind`).
  - The `stream::group::types` and `stream::group::iter` module paths are **removed**; every group name is importable from `stream::group` directly. `GroupIter<F>` (closure-parameterized) is replaced by the typed `stream::group::Elements<K>` iterator; `&Group<K>` now implements `IntoIterator`, and the old `GroupIter::{count, raw_bytes, into_remaining}` accessors are gone.
  - The 12 quadlet-counted newtypes (`AttachmentGroup`, `GenericGroup`, `PathedMaterialCouples`, …) no longer expose a public `.0` tuple field over `QuadletGroup`; use `quadlet_count()`, `raw_bytes()`, `to_bytes()`, and consuming `IntoIterator` on the `Frame<K>` alias instead.
  - No wire behavior changed: dispatch (the only place counter codes meet kinds), skip/element sequences, error messages, and counter capacities are ported verbatim — the keripy differential suites and all group tests stay green, and offset accumulation is now checked arithmetic in one place (`Group::parse`) instead of bare `+=` in 18 files.
- *(serder)* [**breaking**] spine phase 3 — deserialize now rejects malformed signing thresholds. `deserialize_event` / `deserialize_inception` / `deserialize_rotation` (and the delegated variants) enforce the same well-formedness the builders enforce, through the same shared helper (`validate_threshold` → `SigningThreshold::check_well_formed`): `kt` must be well-formed for the key count, and `nt` for the next-key count when next keys are committed. A wire event with `kt` exceeding `len(k)` (or `kt` 0, an empty weighted clause list, a weighted arity above the key count, or `nt` vs `n` mismatch) now fails with `SerderError::SigningThresholdOutOfRange` instead of parsing successfully and only being caught by the keri-rs fold. **Deviation from the phase card, deliberate:** no new `SerderError` variant — the failure domain already has one (`SigningThresholdOutOfRange`, the variant the builders return for the identical rule), and one variant per failure domain is the error-design law. Breaking: previously-accepted wire bytes are now rejected.
- *(keri-rs)* [**breaking**] spine phase 3 — the fold verifies witness receipts; `Signed.wigs` is load-bearing for the first time. New `Witnessing` (exported) pairs the event's governing witness set with its TOAD: each receipt is verified over `signed_bytes` against the non-transferable witness prefix its index selects — the declared `b` set at inception, the post-cut/add resolved set for a rotation, the state's carried set for an interaction (keripy `Kever.valSigsWigsDel`, `eventing.py:2735-2799` at the pin) — with out-of-range/invalid receipts skipped and duplicates counted once. At least TOAD distinct witnesses must have a valid receipt, else the new `Rejection::InsufficientWitnessReceipts { valid, required }` (terminal where keripy escrows partial witnessing; the consumer re-drives, same pattern as `OutOfOrder`). TOAD 0 is vacuously satisfied — unwitnessed KELs are unchanged. Covered by live-keypair receipt tests and a keripy-witnessed wire fixture (`keripy_icp_witnessed.cesr`, `scripts/keripy_spine_gen.py`).
- *(core,stream,serder)* [**breaking**] spine rung 1 — one owner for all version knowledge: `core::version`. `CesrVersion` is unified into a single enum (`V1`/`V2`, default `V2`) in `core::version` (no longer stream-gated), replacing both the dead `V1_0`/`V2_0` form and the duplicate in `stream::unwrap`; the `stream::CesrVersion` re-export and the crate-root `StreamCesrVersion` alias are **removed** — import `cesr::CesrVersion` or `cesr::core::version::CesrVersion`.
- *(serder)* [**breaking**] the `serder::version` module is **deleted**; `Protocol`, `SerializationKind`, and `VersionString` moved verbatim-in-spirit to `core::version` and are re-exported at `cesr::serder::{Protocol, SerializationKind, VersionString}`. `VersionString` now enforces its fixed-width invariants at construction (private fields; `new`/`with_size` return `Result` and reject `major`/`minor` > `0xF` and `size` > `0xFFFFFF`), exposes accessors (`proto()`, `major()`, `minor()`, `kind()`, `size()`), renders infallibly (`to_str() -> String`), and parses from bytes with a remainder: `parse(&[u8]) -> Result<(Self, &[u8]), VersionError>`. `Protocol::from_repr` / `SerializationKind::from_repr` now return `VersionError`.
- *(stream)* [**breaking**] `stream::parse_version_string` and `stream::parse_version_string_v2` are **removed**; use `core::version::VersionString::parse` / `VersionStringV2::parse`. `VersionStringV2` moved from `stream::message` to `core::version` as an owned, validated struct (`Protocol`/`SerializationKind` fields instead of `&str`/`ColdCode`; the protocol/genus majors are fixed at 2 by the frame and no longer stored) with `new`, accessors, `to_str()`, and remainder-returning `parse`. `stream::encode_version_string_v2` now takes `&core::version::VersionStringV2` and delegates to `VersionStringV2::to_str` — the shadow `kind_to_bytes` table in `stream::encode` is gone; `SerializationKind::as_str` is the only kind↔bytes table. Behavior note: the V1 parser now accepts hex major/minor digits (the old serder semantics, superset of keripy's `[0-9a-f]`) where the old stream parser accepted decimal only.
- *(core,stream,serder)* [**breaking**] new `core::version::VersionError` (thiserror, one variant per failure domain: `Truncated`, `UnknownProtocol`, `InvalidVersionDigit`, `UnknownKind`, `InvalidSizeHex`, `MissingTerminator`, `FieldOverflow`, `UnsupportedMajor`, `Base64`) is the single version-parse error. `stream::ParseError` gains a `Version(VersionError)` variant (`VersionError::Truncated` converts to `ParseError::NeedBytes`, preserving streaming retry semantics). `serder::SerderError` gains `Version(#[from] VersionError)` and **loses** `VersionStringOverflow` (now `VersionError::FieldOverflow` inside `Version`); `SerderError::InvalidVersionString` remains only for the serder-level checks (non-JSON kind on the strict read path, size field contradicting the input length).
- *(stream)* the sealed `stream::Version` trait gains `const VERSION: CesrVersion`, linking the `V1`/`V2` phantom marker types to their value-level `CesrVersion` tags.

- *(keri,serder)* [**breaking**] #129 zero-copy `KeriEvent<'a>` (rung 6 of #171, the final rung). `InceptionEvent`, `RotationEvent`, `InteractionEvent`, `DelegatedInceptionEvent`, `DelegatedRotationEvent`, `KeriEvent`, `Seal`, and `OpaqueSeal` gain a lifetime parameter — code naming them bare writes `<'static>` or `<'_>`; all gain `into_static()`. The events are covariant (compile-probed): **Vec lists were chosen over #129's original `Cow` lists** after a rustc variance probe showed `Cow`'s `ToOwned` projection makes the events invariant. `deserialize_event` / `deserialize_*` return events borrowing the input buffer; `KeriDeserialize` still returns owned events (near-free `into_static`). qb64 decode still allocates — the borrow covers `Matter` soft fields and opaque-seal payloads; the payoff is a future qb2 reader (the event shape is now ready). No wire bytes changed.
- *(serder)* [**breaking**] #171 rung 5 — single JSON writer, serde-free production path. Removed from the public API: `EventSerializer`, `SerdeJson`, `DirectJson`, `serialize_with`, `EventLayout` (now crate-internal), and the `SerderError::Json` error variant. Event serialization goes through the unchanged `serialize` / `serialize_*` / `KeriSerialize` entry points; the single canonical JSON writer produces byte-identical output (gated by the keripy byte-identity corpora). Renamed `serder::version::SerKind` → `SerializationKind`; it now carries the write-path dispatch (`render`), failing loud with the new `SerderError::UnsupportedSerializationKind` for kinds without a body codec (CBOR/MGPK/CESR), mirroring the strict reader. `serde`/`serde_json` are no longer production dependencies of the `serder` feature (dev-dependencies only). No wire bytes changed.
- *(keri)* [**breaking**] #130 migrate `Tholder` → `cesr::keri::SigningThreshold` — the signing-threshold domain type moves from `core::primitives` into `keri` (rung 4 of the #171 serder redesign). Weighted thresholds now use a flattened representation (`WeightedThreshold`: one contiguous weights buffer + cumulative clause boundaries), cutting per-threshold allocations from `1 + N` to `2`. `satisfy` → `satisfied_by`; `ThresholdError` → `SigningThresholdError` (adds `TooManyWeights` for the flattened-repr `u32` boundary overflow). No wire-format change — the #145 keripy byte-identity corpora stay green.

## [0.9.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.8.0...cesr-rs-v0.9.0) - 2026-07-13

### Fixed

- *(serder)* [**breaking**] #150 rot/drt config silent drop + seal codex parity ([#164](https://github.com/devrandom-labs/cesr/pull/164))

## [0.8.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.7.0...cesr-rs-v0.8.0) - 2026-07-12

### Fixed

- *(serder)* [**breaking**] #149 witness semantics parity in establishment builders ([#163](https://github.com/devrandom-labs/cesr/pull/163))

### Other

- *(keripy-sync)* keripy parity report ([#131](https://github.com/devrandom-labs/cesr/pull/131))

### Fixed

- *(serder)* [**breaking**] #149 witness semantics parity in establishment builders — `RotationBuilder`/`DelegatedRotationBuilder` require the prior witness set via a new `NeedsPriorWitnesses` typestate (`.prior_witnesses(vec![...])` after `.keys(...)`; pass `vec![]` for no witnesses); all four establishment builders now reject duplicate witnesses, non-prior removals, already-present additions, overlapping cut/add sets, and out-of-bounds TOADs; rot/drt TOAD defaults to `ample(post-rotation set)` instead of `0`

## [0.7.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.6.0...cesr-rs-v0.7.0) - 2026-07-11

### Fixed

- *(serder)* [**breaking**] #144 #148 honor prefix derivation and selectable SAID digest code on the write path ([#161](https://github.com/devrandom-labs/cesr/pull/161))
- *(serder)* #153 majority() checked conversion — drop unwrap_or sentinel ([#154](https://github.com/devrandom-labs/cesr/pull/154))

### Other

- *(parity)* #151 keripy parity gate — codex/formula/validation vectors ([#158](https://github.com/devrandom-labs/cesr/pull/158))
- *(diff)* #156 repin keripy oracle to de59bc7d — single pin source + corpus regen ([#157](https://github.com/devrandom-labs/cesr/pull/157))

## [0.6.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.5.0...cesr-rs-v0.6.0) - 2026-07-11

### Added

- *(serder)* [**breaking**] #142 strict canonical read-path parser — offset-based SAID verification ([#146](https://github.com/devrandom-labs/cesr/pull/146))
- *(serder)* #79 pluggable serialization backend — seam + DirectJson zero-copy writer ([#141](https://github.com/devrandom-labs/cesr/pull/141))

### Fixed

- *(serder)* [**breaking**] #147 ample(3) — port keripy's exact f1/f2 threshold formula ([#152](https://github.com/devrandom-labs/cesr/pull/152))
- *(serder)* [**breaking**] guard version-string fixed widths and validate at every deserialize entry ([#139](https://github.com/devrandom-labs/cesr/pull/139))

### Fixed (breaking)

- **`serder::ample`** now matches keripy's `ample()` exactly (`eventing.py`,
  keripy `de59bc7d`): `ample(3)` returns `3` (was `2`), so a 3-witness
  inception built without an explicit witness threshold emits `"bt":"3"`
  like keripy. The signature is now fallible —
  `ample(n: usize) -> Result<u32, SerderError>` — replacing the
  `unwrap_or(u32::MAX)` sentinel conversion with a typed
  `SerderError::Validation` when the threshold exceeds `u32` (#147).

## [0.5.0](https://github.com/devrandom-labs/cesr/compare/cesr-rs-v0.4.0...cesr-rs-v0.5.0) - 2026-07-08

### Added

- *(#87)* [**breaking**] K1 KeyState fold + domain model (Authority/Commitment/Establishment) (#136)
- *(#87)* [**breaking**] K1 — KeyState + pure key-state fold (sans-io KERI core) (#134)

### Other

- *(#96)* [**breaking**] K0 — convert to workspace + keri-rs sibling crate (#126)

### Added

- Standard derives (`Debug`, `PartialEq`, `Eq`; `Clone` on `Seqner`/`Number`) on
  `Matter`, `Number`, `Seqner`, and `Debug` on `Identifier` — needed by `keri-rs`'s
  `KeyState` (#87).

### Changed (breaking)

- **Removed** the logic-free `cesr::keri::KeyState` (and its `cesr::KeyState` re-export).
  Computed key state now lives in the `keri-rs` crate as a folded `KeyState<'a>` (#87).
- **`Tholder::satisfy`** is now index-based: `satisfy(indices: impl IntoIterator<Item = u32>)`
  instead of the count-based `satisfy(count: u64)`, and is no longer `const`. Weighted
  thresholds are positional (each clause owns a run of key positions), so satisfaction
  requires the signer index-set, not a bare count — the previous signature could only
  ever return `false` for `Weighted`. This is the single canonical satisfaction routine
  (the complete implementation previously lived in `keri-rs::threshold::satisfied_by`,
  now removed) (#87).

## [0.4.0](https://github.com/devrandom-labs/cesr/compare/v0.3.0...v0.4.0) - 2026-07-05

### Added

- *(#67)* [**breaking**] infallible Matter::to_qb64 in core (text encoding without stream) (#78)
- *(#69)* [**breaking**] type-unified, composable signature verification (#72)

### Fixed

- *(#76)* [**breaking**] checked size arithmetic in MatterBuilder variable-size parse (#77)

### Other

- *(#33)* [**breaking**] replace terrors::OneOf with domain error enums (#74)
- fix deep-fuzz workflow (engine-arg parsing + nightly toolchain) ([#75](https://github.com/devrandom-labs/cesr/pull/75))

### Changed

- **core (#76):** `ValidationError` gains a new `SizeOverflow` variant, returned
  when computing a variable-size primitive's full size from its decoded soft field
  overflows `usize`. As `ValidationError` is public and not `#[non_exhaustive]`,
  this is **breaking** (MINOR under 0.x) for downstream exhaustive `match` on it.
- **error ergonomics (#33):** removed the `terrors::OneOf` error-union layer in
  favour of purpose-built `thiserror` enums. **Breaking** (MINOR under 0.x):
  - `MatterBuilder::{from_qualified_base64, from_qualified_base2, build}` now return
    `Result<_, MatterBuildError>` (variants `Parsing`, `Validation`) instead of
    `OneOf<(ParsingError, ValidationError)>`.
  - `crypto::verify` now returns `Result<(), VerificationError>` (variants
    `Signature`, `CodeMismatch`) instead of `OneOf<(SignatureError, CodeMismatchError)>`.
  - The indexer builder's parse/validation methods (`from_qb64`, `from_qb2`,
    `with_index`, `with_indices`, `with_raw`) return the bare `IndexerParseError` /
    `IndexerValidationError` (previously wrapped in a single-element `OneOf`).
  - Consumers matching on these results switch from `.take::` / `.narrow::` to a
    normal `match` on the new enums / bare types.
  - `SerderError` gains a new `UnparseablePrimitive` variant (see _Fixed_ below).
    As `SerderError` is public and not `#[non_exhaustive]`, this is **breaking** for
    downstream exhaustive `match` on it.
  - The `terrors` dependency is dropped.
- **core / serder (#67):** qb64 text encoding moved to `core`. **Breaking**
  (MINOR under 0.x):
  - `Matter<C>` gains infallible `to_qb64() -> String` and `to_qb64b() -> Vec<u8>`;
    encoding a key/digest/signature to text no longer requires the `stream` feature.
  - `stream::encode::matter_to_qb64` **removed** (use `Matter::to_qb64b`).
  - `serder::primitives::{to_qb64_string, identifier_to_qb64_string}` now return
    `String` instead of `Result<String, SerderError>`; the internal
    `serder::serialize::{seal_to_json, matters_to_json_array}` helpers likewise
    became infallible.
  - `SerderError` loses the `Qb64Encoding` and `Encoding` variants (their only
    producers are gone). Breaking for downstream exhaustive `match` on `SerderError`.

### Fixed

- **core (#76):** `MatterBuilder::{from_qualified_base64, from_qualified_base2}` no
  longer compute the frame size (`fs = size * 4 + cs`, `bfs = ceil(fs * 3 / 4)`) from
  the attacker-controlled soft field with unchecked arithmetic. The three sites now
  use `checked_mul`/`checked_add` and return `ValidationError::SizeOverflow` on
  overflow, per the arithmetic-safety rule — previously a large declared size would
  panic in debug or silently wrap in release (a truncated frame slicing as valid).
  Latent, not reachable through the parse API today (variable codes cap the soft
  field at `ss=4`, so `size <= 2^24-1`); fixed as a defense-in-depth rule violation.
- **serder (#33):** a malformed-but-unparseable field value no longer collapses a
  `ParsingError` into `ValidationError::UnknownMatterCode(..)` via string
  formatting; a new `SerderError::UnparseablePrimitive { field, source }` variant
  carries the parsing error in its own failure domain.
- **stream (#33):** removed an `unreachable!()` panic on the matter-parse error path
  in `stream::parse::parse_matter`; the error mapping is now a total `match`.
- **core (#33):** `MatterBuilder::from_qualified_base64` no longer panics
  (`range end index N out of range for slice of length 0`) on a malformed qb64 whose
  decoded buffer is shorter than the code's declared lead size (e.g. `5BAA`). The
  lead-byte slices are now bounds-checked and return
  `MatterBuildError::Validation(ValidationError::StructuralIntegrityError)`. Found by
  the `deep-fuzz` `matter_from_qb64` target; the crash input is committed as a fuzz
  corpus regression seed.

### Added

- **crypto/devx (#69):** indexed signatures (`Siger`, the form attached to KERI
  events) can now be verified directly — closing the sign/verify asymmetry where
  `sign_indexed` produced a `Siger` but `verify` only accepted a `Cigar`. This
  lands as a **type-unified** verify surface rather than a one-off method:
  - A `crypto::Signature` trait implemented by both `Cigar` (non-indexed) and
    `Siger` (indexed), so a single generic `verify` covers both — the caller
    never branches on "indexed or not".
  - `KeyPair::<A>::verify<S: Signature>(&self, data, &S) -> Result<(), SignatureError>`
    — one generic method (was three duplicated `verify` methods) with per-curve
    crypto dispatched on `A` at **compile time** via the new
    `Algorithm::verify_bytes`. `kp.verify(msg, &cigar)` and `kp.verify(msg, &siger)`
    both work.
  - Free `crypto::verify<S: Signature>(verfer, data, &S)` — the verifier-key-driven
    form (mirrors keripy's `siger.verfer.verify(siger.raw, ser)`) for verifying
    with only public keys. Composes into lazy iterator chains over `stream`-parsed
    signature groups: `sigers.try_for_each(|s| verify(verfer, msg, s))`.
  - Verification is **strict**: a signature whose CESR code does not belong to the
    key's algorithm is a typed error, not a silent failure. The `Siger` index is
    CESR framing metadata and is not part of the signed payload.
  - Also adds `Algorithm::owns_indexed` and `Algorithm::NAME`.
  ([#69](https://github.com/devrandom-labs/cesr/issues/69))

### Breaking

- **crypto (#69):** verification now returns `Result<(), _>` instead of
  `Result<bool, _>`. `Ok(())` means verified; a cryptographically invalid
  signature is the new `SignatureError::Invalid`, moved out of the success channel
  so `verify(..).is_ok()` can no longer mistake a forgery for a valid signature.
  Affects `KeyPair::verify` and the free `crypto::verify`. Callers change
  `if kp.verify(..)?` to `kp.verify(..)?;` (propagate) or match on the error.
- **crypto (#69):** new `SignatureError::Invalid` and
  `SignatureError::CodeMismatch { expected, actual }` variants; `SignatureError`
  is not `#[non_exhaustive]`, so exhaustive downstream `match`es must add arms.
  The `Algorithm` trait gains required items (`NAME`, `verify_bytes`) — but it is
  **sealed**, so no external impls are affected.

## [0.3.0](https://github.com/devrandom-labs/cesr/compare/v0.2.0...v0.3.0) - 2026-07-03

### Added

- *(#68)* [**breaking**] self-addressing builder prefixes (write/read parity) (#71)
- *(#31)* prelude + flattened re-exports (#66)

### Other

- *(#32)* runnable examples for the primitive→event walk-through (#70)
- *(#64)* reproducible concurrent-parse allocation-payoff harness (#65)
- *(#30)* zero-copy stream parsing + test/coverage/mutation safeguards (#63)
- *(#57)* kill the utils dumping grounds + cohesive b64 (naming + error de-collision) (#62)
- *(#29)* add isolated base64-crate baseline; no faster codec found (#61)
- *(#57)* include stream in the no_std flake build
- *(#57)* [**breaking**] split b64 module into int/binary/charset
- *(#57)* [**breaking**] rename utils module -> b64, kill utils::utils inception
- *(#56)* [**breaking**] make encode_int infallible, fold stream::int_to_b64 into it
- *(#56)* consolidate base64 alphabet to one canonical table

### Added

- **api (#68):** `SerializedEvent::identifier() -> Option<Identifier<'static>>`
  bridge for chaining KEL events — hands an inception's self-addressing prefix to
  the next builder without re-parsing JSON.
  ([#68](https://github.com/devrandom-labs/cesr/issues/68))
- **api (#68):** `Clone` for `Matter` (all primitive aliases) and `Identifier`.
  ([#68](https://github.com/devrandom-labs/cesr/issues/68))
- **docs (#68):** examples `kel_chain` (a real `icp -> ixn -> rot` self-addressing
  chain) and `delegated_inception` (a self-addressing delegator), closing #32
  examples #5/#6.
  ([#68](https://github.com/devrandom-labs/cesr/issues/68))
- **devx (#31):** ergonomic public surface — flagship types are now reachable at
  the crate root (`cesr::Matter`, `cesr::Verfer`, `cesr::CesrGroup`, …) and at
  their module root (`cesr::core::Matter`), and a new `cesr::prelude` re-exports
  the common traits (`CesrEncode`, `KeriSerialize`/`KeriDeserialize`, `Algorithm`,
  `ConfigTrait`) plus headliner types for `use cesr::prelude::*;`. Purely
  additive — existing module paths are unchanged. The one name collision,
  `CesrVersion`, is disambiguated at the root as `cesr::CesrVersion` (core) and
  `cesr::StreamCesrVersion` (stream). Free functions remain module-qualified
  (`cesr::b64::encode_int`).
- **bench (#29):** `benches/base64.rs` — isolated `base64`-crate `URL_SAFE_NO_PAD`
  microbenchmarks at 32/64/1024 B, the reference baseline for the Base64 inner
  loop. Investigation outcome: a specialized scalar codec and stack-buffer
  allocation removal were both implemented and measured end-to-end, and both
  **regressed** (decode +8–16 %, encode +6 %). At CESR sizes the encode/decode
  seams are already overhead-bound on the fast `base64` engine plus thread-cached
  small allocations — no faster codec is available, so no production change ships.
  See #29 for the full measurement table.
- **test/ci (#30):** zero-copy safeguards — `tests/allocation.rs` (thread-local
  counting allocator) asserting group-iteration allocations stay **invariant to
  group count**, so a regression to per-group copying fails the suite; per-shape
  aliasing tests proving parsers slice rather than copy; full `GroupsV2` iterator
  coverage; a `stream_parse_scaling` benchmark (N = 1..256 groups); `cargo-mutants`
  in the dev shell for on-demand mutation testing (core stream logic: 100% of
  non-equivalent mutants killed); and on-demand `llvm-cov` coverage via
  `nix build .#coverage` plus a post-merge workflow (mirrors the `bombay` repo).
  None of these are gating checks. `QuadletGroup::to_bytes()` — O(1) shared-buffer
  accessor.
- **bench (#64):** `examples/concurrent_parse.rs` — a reproducible concurrent-parse
  allocation-payoff harness (run: `cargo run --release --example concurrent_parse
  --features stream`) answering the #30 follow-up "does the allocation reduction
  actually pay off?". It pits two real, public production arms parsing the same
  16-group stream: copy-once `groups()` (**2 allocs/stream**) vs a `parse_group()`
  loop that faithfully reproduces the pre-#30 per-group copy (**32 allocs/stream**,
  plus O(N²) remainder re-copying — exactly `origin/main`'s behavior). A
  single-threaded *armed* counting allocator self-checks the 1-vs-N invariant before
  any timing; the timed passes run *disarmed* across 1/2/4/8 threads so instrumentation
  never perturbs wall-clock. **Verdict: VINDICATED.** On a 14-core Apple M-series
  (release): copy-once/per-group throughput ratio **2.52× / 1.88× / 3.25× / 3.88×** at
  1/2/4/8 threads — copy-once wins at every thread count and the gap **widens under
  contention** (per-group scales only ~4.2× across an 8× thread increase — the
  allocator-contention signature). This does **not** contradict #30's single-thread
  regression note below: that used a 2-group fixture where O(N²)≈O(N) so the copy
  savings vanish; the win here needs both a larger group count and the faithful
  O(N²) `origin/main` baseline. Numbers are wall-clock and machine-dependent — the
  harness is a run-and-read measurement, not a CI gate.

### Changed

- **api (#68)!:** `RotationBuilder::prefix`, `InteractionBuilder::prefix`,
  `DelegatedInceptionBuilder::delegator`, and `DelegatedRotationBuilder::prefix`
  now take `impl Into<Identifier<'static>>` instead of `Prefixer<'static>`.
  Existing `Prefixer` call sites keep compiling; self-addressing (transferable)
  prefixes and delegators are now expressible, closing the write-path/read-path
  parity gap for both the direct (`icp -> ixn -> rot`) and delegated
  (`dip -> drt`) KEL chains.
  ([#68](https://github.com/devrandom-labs/cesr/issues/68))
- **perf (#30):** stream group parsing now slices a shared `bytes::Bytes` instead
  of `Bytes::copy_from_slice`, trading a small amount of per-parse CPU (Arc
  refcounting + a level of indirection) for **fewer heap allocations** — the
  intended benefit for allocator-pressure / fragmentation / no_std. Allocation
  count per multi-group message drops from ~N to **1** (0 on the async codec's
  non-quadlet decode path, which is now zero-copy on success). `unwrap_generic_group`
  and `Groups`/`GroupsV2` slice a once-copied region instead of re-copying. Public
  `parse_group` / `parse_group_v2` / `parse_message` / `groups` / `groups_v2`
  signatures are **unchanged — non-breaking**. **This is not a throughput win.**
  Measured cost (accepted, since fewer allocations is the goal): parsing is
  **~22–28 % slower on small streams** — CodSpeed on this PR:
  `controller_idx_sigs_1sig` −27.7 %, `multi_group_controller_witness` −21.7 %; the
  fixed overhead amortizes toward parity as stream size grows (per-group cost is
  ~equal to `main` at N≥16 groups). Borrowed `Matter<'a>` and a parser-combinator
  crate were evaluated and deliberately **not** adopted (see the issue).
  ([#30](https://github.com/devrandom-labs/cesr/issues/30))

### Changed

- **refactor (#57)!:** Killed the remaining "utils" dumping grounds. `stream::util`
  is removed (its `int_to_b64`/`b64_to_int` now route through `b64::encode_int` /
  `b64::decode_int`); `core::utils`'s code-size lookups moved to
  `core::matter::code::hard`; `stream::binary` is renamed `stream::qb2` (public
  `stream::qb64_to_qb2`/`qb2_to_qb64` paths unchanged). The single Base64 byte
  lookup is `b64::alphabet::b64_byte_to_index`.

### Breaking

- `RotationBuilder::prefix` / `InteractionBuilder::prefix` /
  `DelegatedInceptionBuilder::delegator` / `DelegatedRotationBuilder::prefix` now
  take `impl Into<Identifier<'static>>` instead of `Prefixer<'static>` (#68).
- `b64::decode_to_int` → `b64::decode_int` (input bound widened to `AsRef<[u8]>`).
- `core::indexer::error::{ParseError, ValidationError}` →
  `{IndexerParseError, IndexerValidationError}`.
- `stream::util` module removed; `stream::binary` module renamed `stream::qb2`
  (re-exported functions keep their `stream::` paths).

## [0.2.0](https://github.com/devrandom-labs/cesr/compare/v0.1.3...v0.2.0) - 2026-07-02

### Other

- Merge remote-tracking branch 'origin/main' into perf/p1.1-allocation-audit
- add justfile for a fast, multi-threaded local dev loop
- *(stream)* [**breaking**] encode Matter qb64 in-place, ~51% faster
- *(deps)* realign digest to 0.10 to collapse duplicate crypto stack

### Changed

- *(stream)* **BREAKING:** `matter_to_qb64` now returns `Result<Vec<u8>, ParseError>` instead of `Vec<u8>`. It Base64-encodes directly into the output buffer via `encode_slice`, removing an intermediate `String` and a padding reallocation, and replaces a release-compiled-out `debug_assert` with a real length-invariant check. `SerderError` gains a `Qb64Encoding(ParseError)` variant. Encode throughput improves ~51% (Ed25519 qb64: 84.7 ns → 41.8 ns, now faster than decode). ([#28](https://github.com/devrandom-labs/cesr/issues/28))

### Other

- *(deps)* realign `digest` to 0.10 to collapse a duplicate crypto stack in the shipped tree (drops `digest 0.11`, `crypto-common 0.2`, `hybrid-array`)

## [0.1.3](https://github.com/devrandom-labs/cesr/compare/v0.1.2...v0.1.3) - 2026-07-01

### Added

- *(diff)* keripy corpus generator (scripts/keripy_diff_gen.py)

### Fixed

- allow empty raw for zero-rawsize Matter codes ([#48](https://github.com/devrandom-labs/cesr/pull/48))
- zero-fill Indexer ondex slot for CurrentOnly codes ([#47](https://github.com/devrandom-labs/cesr/pull/47))
- *(diff)* embed corpus via include_str! for hermetic nextest

### Other

- make CodSpeed perf-gate pass the nix gate ([#41](https://github.com/devrandom-labs/cesr/pull/41))
- add CodSpeed continuous benchmarking
- *(diff)* include tests/corpus in the crane source filter
- *(diff)* extract indexer decode/encode helpers under clippy line limit
- *(diff)* rustfmt the keripy differential harness
- exclude keripy diff corpus from the typos gate
- *(diff)* nightly keripy differential parity workflow
- *(diff)* make Matter zero-raw finding a failing bug-probe ([#48](https://github.com/devrandom-labs/cesr/pull/48))
- *(diff)* composed-stream differential replay vs keripy
- *(diff)* Indexer differential replay vs keripy
- *(diff)* Counter v1+v2 differential replay vs keripy
- *(diff)* Matter differential replay vs keripy
- *(diff)* checked-in keripy corpus @v2.0.0.dev5 (653 vectors)
- *(diff)* scaffold keripy differential harness (loader + DiffVector)
- resolve P0.3 codec-entry-point open items + implementation plan
- design spec for P0.3 differential testing vs keripy

## [0.1.2](https://github.com/devrandom-labs/cesr/compare/v0.1.1...v0.1.2) - 2026-07-01

### Fixed

- *(matter)* reject malformed qb2 instead of panicking in from_qualified_base2 ([#43](https://github.com/devrandom-labs/cesr/pull/43))

### Other

- exclude release-plz CHANGELOG.md from the typos gate
- fix typo (driveable -> drivable) in fuzzing plan ([#26](https://github.com/devrandom-labs/cesr/pull/26))
- document the fuzzing harness ([#26](https://github.com/devrandom-labs/cesr/pull/26))
- add scheduled nightly deep-fuzz workflow ([#26](https://github.com/devrandom-labs/cesr/pull/26))
- add cesr-fuzz-replay corpus-replay check to the flake gate ([#26](https://github.com/devrandom-labs/cesr/pull/26))
- implementation plan for P0.2 fuzzing harness ([#26](https://github.com/devrandom-labs/cesr/pull/26))
- design spec for P0.2 fuzzing harness ([#26](https://github.com/devrandom-labs/cesr/pull/26))
- drop README-must-be-staged pre-commit enforcement
- Merge branch 'main' into perf/p0.1-benchmark-harness
- Merge branch 'main' into docs/strategy
- add foundation-first development strategy
- lift the API freeze — cesr is now in active development

## [0.1.1](https://github.com/devrandom-labs/cesr/compare/v0.1.0...v0.1.1) - 2026-06-30

### Other

- *(release)* add manual workflow_dispatch to the release workflow
- *(deps)* tune Dependabot for a frozen-API crate
- fix typos gate on merged main and list hygiene gates in README
- Merge pull request #12 from devrandom-labs/chore/repo-security
- port nexus guidelines to CLAUDE.md and gate releases on src changes

## [0.1.0](https://github.com/devrandom-labs/cesr/releases/tag/v0.1.0) - 2026-06-29

### Added

- publish to crates.io as cesr-rs (lib stays cesr) via release-plz
- cesr builds on wasm32 (getrandom js for crypto) ([#5](https://github.com/devrandom-labs/cesr/pull/5))

### Fixed

- base64 DecodeError works no_std (manual From, preserves API) ([#5](https://github.com/devrandom-labs/cesr/pull/5))

### Other

- use GitHub App token for release-plz (most-secure; keeps org locked down)
- remove references to private repos (agency, bombay) from public crate
- add release-plz for automated versioning + GitHub releases
- rustfmt import order in frozen_surface test
- import bombay git hooks + CI flake-check workflow ([#1](https://github.com/devrandom-labs/cesr/pull/1))
- freeze whole cesr surface + module/feature guide + versioning (#4, #6)
- assert frozen public API reachable as cesr::<module>::* ([#4](https://github.com/devrandom-labs/cesr/pull/4))
- pass god-level clippy (allow frozen-surface module_inception) + fmt ([#1](https://github.com/devrandom-labs/cesr/pull/1))
- no_std-ify modules (std -> core/alloc; gate std-only behind std feature) ([#5](https://github.com/devrandom-labs/cesr/pull/5))
- rewrite cross-module imports cesr_*::/keri_*:: -> crate::* ([#3](https://github.com/devrandom-labs/cesr/pull/3))
- wire cfg-gated modules + no_std preamble in lib.rs ([#3](https://github.com/devrandom-labs/cesr/pull/3))
- Nix flake harness (nexus-modeled, stable pin) + god-level clippy/deny/taplo ([#1](https://github.com/devrandom-labs/cesr/pull/1))
- copy CESR/KERI sources from agency into module dirs ([#2](https://github.com/devrandom-labs/cesr/pull/2))
- single-crate Cargo.toml with feature-gated modules (#1, #3)
- licenses, NOTICE, and pinned stable toolchain
- Initial commit
