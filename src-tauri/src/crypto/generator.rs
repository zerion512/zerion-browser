use rand::{rngs::OsRng, Rng};
use serde::{Deserialize, Serialize};

const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+[]{}|;:,.?";

const WORDLIST: &[&str] = &[
    "anchor", "arctic", "ashlar", "atlas", "axiom", "basalt", "beacon", "binary",
    "bison", "carbon", "cedar", "cipher", "citadel", "cobalt", "comet", "copper",
    "cortex", "crater", "dagger", "delta", "drift", "eclipse", "ember", "enigma",
    "epoch", "falcon", "ferrite", "flint", "forge", "frost", "gamma", "glacier",
    "granite", "harbor", "helix", "horizon", "iron", "ivory", "jasper", "kernel",
    "kestrel", "kinetic", "lantern", "lattice", "ledger", "lithium", "lunar", "matrix",
    "mercury", "monolith", "nebula", "neutron", "nexus", "nickel", "nomad", "north",
    "obsidian", "omega", "onyx", "orbit", "osprey", "oxide", "paradox", "phantom",
    "photon", "pillar", "plasma", "prism", "pulsar", "quartz", "quasar", "radar",
    "raven", "reactor", "ridge", "rift", "rotor", "sable", "sector", "sentinel",
    "shadow", "shield", "signal", "silica", "silver", "slate", "solstice", "sonar",
    "spartan", "specter", "spire", "static", "stealth", "steel", "stratum", "summit",
    "syntax", "talon", "tempest", "tensor", "timber", "titan", "tundra", "turbine",
    "umbra", "valkyrie", "vapor", "vector", "velvet", "vertex", "vortex", "warden",
    "zenith", "zero", "zircon", "zonal",
];

#[derive(Debug, Clone, Deserialize)]
pub struct GeneratorOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub passphrase_mode: bool,
    pub word_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
}

pub fn generate_secret(opts: &GeneratorOptions) -> GeneratedSecret {
    let mut rng = OsRng;
    if opts.passphrase_mode {
        let count = opts.word_count.clamp(4, 12);
        let words: Vec<&str> = (0..count)
            .map(|_| WORDLIST[rng.gen_range(0..WORDLIST.len())])
            .collect();
        let value = words.join("-");
        let entropy_bits = (count as f64) * (WORDLIST.len() as f64).log2();
        return GeneratedSecret {
            value,
            entropy_bits: (entropy_bits * 10.0).round() / 10.0,
        };
    }

    let mut pool = Vec::new();
    if opts.uppercase {
        pool.extend_from_slice(UPPER);
    }
    if opts.lowercase {
        pool.extend_from_slice(LOWER);
    }
    if opts.digits {
        pool.extend_from_slice(DIGITS);
    }
    if opts.symbols {
        pool.extend_from_slice(SYMBOLS);
    }
    if pool.is_empty() {
        pool.extend_from_slice(UPPER);
        pool.extend_from_slice(LOWER);
        pool.extend_from_slice(DIGITS);
    }

    let len = opts.length.clamp(12, 96);
    let value: String = (0..len)
        .map(|_| pool[rng.gen_range(0..pool.len())] as char)
        .collect();
    let entropy_bits = (len as f64) * (pool.len() as f64).log2();
    GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
    }
}
