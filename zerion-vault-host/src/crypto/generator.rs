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

    let mut classes: Vec<&[u8]> = Vec::new();
    if opts.uppercase {
        classes.push(UPPER);
    }
    if opts.lowercase {
        classes.push(LOWER);
    }
    if opts.digits {
        classes.push(DIGITS);
    }
    if opts.symbols {
        classes.push(SYMBOLS);
    }
    if classes.is_empty() {
        classes.push(UPPER);
        classes.push(LOWER);
        classes.push(DIGITS);
    }

    let mut pool = Vec::new();
    for cls in &classes {
        pool.extend_from_slice(cls);
    }

    let len = opts.length.clamp(12, 96);
    let mut chars: Vec<char> = Vec::with_capacity(len);
    for cls in &classes {
        if chars.len() < len {
            chars.push(cls[rng.gen_range(0..cls.len())] as char);
        }
    }
    while chars.len() < len {
        chars.push(pool[rng.gen_range(0..pool.len())] as char);
    }
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }

    let value: String = chars.into_iter().collect();
    let entropy_bits = (len as f64) * (pool.len() as f64).log2();
    GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarantees_all_enabled_character_classes() {
        let g = generate_secret(&GeneratorOptions {
            length: 12,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            passphrase_mode: false,
            word_count: 6,
        });
        assert_eq!(g.value.len(), 12);
        assert!(g.value.chars().any(|c| UPPER.contains(&(c as u8))));
        assert!(g.value.chars().any(|c| LOWER.contains(&(c as u8))));
        assert!(g.value.chars().any(|c| DIGITS.contains(&(c as u8))));
        assert!(g.value.chars().any(|c| SYMBOLS.contains(&(c as u8))));
    }
}
