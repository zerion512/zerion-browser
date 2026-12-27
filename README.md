# Zerion v3.0.0

Next-generation privacy desktop browser built with **Rust** and **Tauri**, featuring a hardware-accelerated **Glass Dock** interface, real **Standard / Strict / Maximum Privacy** protection profiles, and an **Argon2id + 5-layer AEAD local password vault** with physical USB key support.

<a href="https://github.com/zerion512/zerion-browser/releases/latest">
  <img src="https://img.shields.io/badge/Download-Zerion%20v3.0.0-111318?style=for-the-badge&logo=github&logoColor=white&labelColor=090a0d" alt="Download Zerion v3.0.0" />
</a>

## What's New in v3.0.0

- **Transparent Glass Dock Interface:** Floating frosted-glass dock with specular reflections, spring hover magnification, live Vault/Download/Shield badges, and switchable **Bottom Dock / Left Glass Rail / Hidden** layouts (automatically WebView2-safe via `ResizeObserver` viewport syncing).
- **First-Class Privacy Modes (`STANDARD`, `STRICT`, `MAXIMUM`):** Real backend-enforced protection profiles wired across `privacy_engine.rs`, Chromium launch flags, `local_proxy.rs`, `cookie_guard.rs`, `shield_script.rs`, and `tab_manager.rs`, with 1-click switching from the Glass Dock Privacy Pill, Security Center, or Settings.
- **Hardened Network, Cookie & Fingerprint Defenses:** HTTP response telemetry stripping (`NEL`, `Report-To`, `Reporting-Endpoints`, `Expect-CT`, `Server-Timing`), `Set-Cookie` `SameSite` & max-age enforcement, `navigator.permissions.query` hard-denial, expanded 2026 tracker/fingerprinting blocklist, and Maximum-mode ephemeral tabs, 1ms `performance.now()` coarsening, sensor blocking, and `SharedArrayBuffer` removal.
- **Zero Telemetry & Verified Updates:** Zero external shell requests, mandatory fail-closed SHA-256 verification on updates, `Zeroize` + `[REDACTED]` vault memory handling, and seamless migration from v2.6.0 encrypted settings.

## Build & Run (Windows / macOS / Linux)

```bash
npm install
npm run check:rust
npm run test:rust
npm run build:all
```

Windows installers (`.exe` NSIS and `.msi` WiX) are generated under `src-tauri/target/release/bundle/`.

## Static Integrity Audit

```bash
python scripts/verify_v3_integrity.py
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Shell, WebView2 layout, Privacy Engine & Vault architecture
- [SECURITY.md](SECURITY.md) — Threat model, verified controls, and architecture boundaries
- [CHANGELOG.md](CHANGELOG.md) — Full version history
- [AUDIT_AND_TESTING_v3.0.md](AUDIT_AND_TESTING_v3.0.md) — v2.6.0 audit findings, v3.0.0 verification matrix, and release checklist

## License

MIT
