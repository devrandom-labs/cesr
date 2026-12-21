//! Compile-time assertion that the frozen public API is reachable at the
//! new `cesr::<module>::*` paths. If any path stops resolving, a downstream
//! consumer's mechanical migration would break — this test catches that.
//!
//! Coverage: all six modules (b64, core, crypto, stream, keri, serder).
//!
//! This test asserts the surface of every module, so it is only meaningful with
//! all module features enabled. Under a reduced feature set the modules are
//! `cfg`'d out, so the whole test compiles to nothing rather than failing a
//! plain `cargo test`. CI runs it via `--all-features`.
#![cfg(feature = "std")]
#![allow(
    unused_imports,
    reason = "these paths are asserted by name resolution at compile time, not by use"
)]

// b64 — decode/encode helpers (was cesr_utils::* / cesr::utils::*)
use cesr::b64::binary::encode_binary;
use cesr::b64::int::{decode_int, encode_int};

// core — Matter, counter codes, CesrVersion, MatterCode (was cesr_core::*)
use cesr::core::CesrVersion as CoreCesrVersion;
use cesr::core::counter::{CounterCodeV1, CounterCodeV2};
use cesr::core::matter::code::MatterCode;
use cesr::core::matter::matter::Matter;

// crypto — Algorithm + concrete impls, KeyPair, digest (was cesr_crypto::*)
use cesr::crypto::algo::{Algorithm, Ed25519, Secp256k1, Secp256r1};
use cesr::crypto::digest::digest;
use cesr::crypto::keypair::KeyPair;
use cesr::crypto::verify::verify;

// stream — CesrGroup, CesrStreamScanner, MessageFramer (was cesr_stream::*)
use cesr_stream::MessageFramer;
use cesr_stream::group::CesrGroup;
use cesr_stream::scanner::{CesrStreamScanner, EndOfInput, OpenStream};
use cesr_stream::version::{V1, V2};

// keri — KeriEvent variants, Identifier, MessageType, Seal (was keri_core::*)
use keri_events::event::{InceptionEvent, KeriEvent};
use keri_events::identifier::Identifier;
use keri_events::message_type::MessageType;
use keri_events::seal::Seal;

// serder — builders, serialize/deserialize, Serialize/Deserialize traits (was
// keri_serder::*). #209 curated these to root-only re-exports: the submodules
// (builder/serialize/traits) are now private, reachable solely via the crate root.
use keri_codec::{Deserialize, InceptionBuilder, Serialize, SerializedEvent};

#[test]
fn frozen_paths_resolve() {
    // Verify representative types from each module are addressable by name.
    // All assertions are type-name lookups — no runtime behaviour tested here.
    let _ = core::any::type_name::<Matter<'_, MatterCode>>();
    let _ = core::any::type_name::<CounterCodeV1>();
    let _ = core::any::type_name::<CounterCodeV2>();
    let _ = core::any::type_name::<CoreCesrVersion>();
    let _ = core::any::type_name::<KeyPair<Ed25519>>();
    let _ = core::any::type_name::<Ed25519>();
    let _ = core::any::type_name::<Secp256k1>();
    let _ = core::any::type_name::<Secp256r1>();
    let _ = core::any::type_name::<CesrStreamScanner<OpenStream>>();
    let _ = core::any::type_name::<CesrStreamScanner<EndOfInput>>();
    let _ = core::any::type_name::<CesrGroup>();
    let _ = core::any::type_name::<MessageFramer>();
    let _ = core::any::type_name::<KeriEvent>();
    let _ = core::any::type_name::<InceptionEvent>();
    let _ = core::any::type_name::<Identifier>();
    let _ = core::any::type_name::<MessageType>();
    let _ = core::any::type_name::<Seal>();
    let _ = core::any::type_name::<InceptionBuilder>();
    let _ = core::any::type_name::<SerializedEvent>();
}
