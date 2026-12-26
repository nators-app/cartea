#![forbid(unsafe_code)]

pub mod generic_map;
pub mod json_min;
#[path = "../../engine_rust/src/map_guard.rs"]
pub mod map_guard;
#[path = "../../find_cli/src/security.rs"]
mod security;
pub mod secret_guard;
pub mod sha256_min;

pub const STANDALONE_ENGINE_DESC: &str =
    "Cartea Standalone CLI v0.2.0: an independent pure-Rust (stdlib only) knowledge-map engine. Its structure is inspired by Graphify (MIT); no Graphify code is included. Zero network, zero GUI, single-root confined.";
