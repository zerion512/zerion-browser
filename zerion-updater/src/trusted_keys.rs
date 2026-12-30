// SPDX-License-Identifier: MIT

#[derive(Clone, Copy, Debug)]
pub struct TrustedKey {
pub id: &'static str,
pub public_key_hex: &'static str,
pub active: bool,
}

pub const GITHUB_OWNER: &str = "zerion512";
pub const GITHUB_REPO: &str = "zerion-browser";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CURRENT_VERSION_CODE: u64 = 4_000_000;

pub const TRUSTED_KEYS: &[TrustedKey] = &[
TrustedKey {
id: "zerion-98019682",
public_key_hex: "c9e5f47877502e4fdf27c70d978e14ac17b9d3ea9aae1d771fd264ae491a89e4",
active: true,
},
];
