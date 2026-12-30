<div align="center">

# Zerion

**Hardened, private desktop browser for Windows x64**

Encrypted DNS · Fail-Closed VPN Guard · Offline Hardware-Backed Vault · Signed Updates

<br />

<a href="https://github.com/zerion512/zerion-browser/releases/latest">
  <img src="https://img.shields.io/badge/Download-Windows%20Setup%20(.exe)-111827?style=for-the-badge&logo=windows&logoColor=white" alt="Download Windows Setup (.exe)" />
</a>
<a href="https://github.com/zerion512/zerion-browser/releases/latest">
  <img src="https://img.shields.io/badge/Download-Windows%20MSI%20(.msi)-1f2937?style=for-the-badge&logo=windows&logoColor=white" alt="Download Windows MSI (.msi)" />
</a>
<a href="https://github.com/zerion512/zerion-browser/releases/latest">
  <img src="https://img.shields.io/badge/Download-Portable%20(.zip)-374151?style=for-the-badge&logo=files&logoColor=white" alt="Download Portable (.zip)" />
</a>

<br />

<a href="https://browser.zerion.lol/">
  <img src="https://img.shields.io/badge/Website-browser.zerion.lol-0f172a?style=flat-square" alt="Website" />
</a>
<a href="https://github.com/zerion512/zerion-browser/releases/latest">
  <img src="https://img.shields.io/github/v/release/zerion512/zerion-browser?style=flat-square&label=Release&color=334155" alt="Latest Release" />
</a>
<img src="https://img.shields.io/badge/Platform-Windows%20x64-475569?style=flat-square" alt="Platform Windows x64" />
<img src="https://img.shields.io/badge/Version-4.0.7-0f172a?style=flat-square" alt="Version 4.0.7" />

</div>

---

## Overview

**Zerion** is a privacy-focused, hardened desktop browser built for Windows x64 on Gecko. It pairs strict network and anti-fingerprinting defaults with a calm Liquid Glass interface, a fully offline Rust password vault, and a cryptographically verified updater.

### Key Features

| Area | Details |
| :--- | :--- |
| **Network Guard** | Quad9 DNS-over-HTTPS (`9.9.9.9`) by default, fail-closed VPN tunnel mode, optional SOCKS5/HTTP proxy routing, and IPv6 leak blocking. |
| **Hardening & Privacy** | WebRTC disabled, zero telemetry/studies/crash reporting, `resistFingerprinting` + letterboxing enabled, HTTPS-Only mode, and signed `uBlock Origin` bundled. |
| **Offline Password Vault** | Local Rust native host (`com.zerion.vault`) with Argon2id + AEAD encryption, TPM 2.0 binding, optional USB hardware key, RAM-only session mode, automatic save/update prompts, inline login suggestions, TOTP/2FA, generator, and audit — **strictly zero network dependencies**. |
| **Verified Updater** | Local Rust native host (`com.zerion.updater`) checking GitHub Releases over TLS 1.2/1.3 (WinHTTP) with Ed25519 signature verification, SHA-256 checks, anti-rollback protection, and atomic swap/rollback. |
| **Liquid Glass & Theme Studio** | `Zerion Dark` and `Zerion Light` built-in themes plus a full custom Theme Studio in `Settings → Appearance` (presets, waves/split/orbs/image backdrops, blur, tint, refraction, shine, radius, custom chrome bars, JSON import/export). |
| **Multi-Language Support** | Built-in language packs (`en-US`, `de`, `es-ES`, `fr`, `it`, `nl`, `pl`, `pt-BR`, `ru`, `tr`) with localized Zerion UI (`EN`/`DE`). |
| **Windows Default Browser** | Clean per-user registration for `http`/`https`, HTML, SVG, WebP, AVIF, and PDF via `Settings → Home and startup → Make Default` or Windows Settings. |

---

## Download

Get the latest signed Windows x64 builds from **[GitHub Releases](https://github.com/zerion512/zerion-browser/releases/latest)**:

- **Setup Installer (recommended):** `Zerion-4.0.7-Setup.exe` (per-user install, no admin rights required)
- **Enterprise / MSI Installer:** `Zerion-4.0.7-x64.msi` (WiX 5.0.2, per-user scope)
- **Portable Archive:** `Zerion-4.0.7-win64-portable.zip` (run `register_hosts.ps1` once if you want vault/updater/default-browser integration)
- **Integrity Verification:** `SHA256SUMS.txt`, `zerion-update-manifest.json`, and `zerion-update-manifest.json.sig`

---

## Architecture

```text
Browser Chrome & about:preferences
  ├── zerion-settings.mjs (Password Vault, Theme Studio, About Zerion Updater)
  └── zerion-vault@zerion.local (Network Guard, New Tab, Popup, Lockout Guard)
        ├── com.zerion.vault   ──► zerion-vault-host.exe (100% offline Rust)
        └── com.zerion.updater ──► zerion-updater.exe    (WinHTTP + Ed25519 Rust)
```

---

## Repository Structure

```text
gecko-overlay/      Branding, Liquid Glass CSS, built-in themes, extension, policies
zerion-vault-host/  Offline Rust password vault & local VPN probe (zero network crates)
zerion-updater/     Signed GitHub Releases updater & Windows host/browser registration
scripts/            Overlay patcher, dev rebuild, NSIS/WiX installers, signing & publish
tests/              Static security audit, live vault/updater protocol & runtime checks
```

---

## Build & Verify (Windows x64)

### 1. Audit & Tests

```powershell
python tests\static_audit.py
python tests\test_vault_protocol.py
python tests\test_updater_protocol.py
```

### 2. Build

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows_mach.ps1
```

For fast iterative UI/extension/Rust rebuilds on an existing Gecko build tree:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev_rebuild.ps1 -Rust -Launch
```

### 3. Signing Key Setup (Maintainers)

Keep the private Ed25519 release signing key strictly outside the repository:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\init_signing_key.ps1
```

---

## Security Policy

- Add-on signature enforcement (`MOZ_REQUIRE_SIGNING=1`, `xpinstall.signatures.required = true`) stays enabled.
- `zerion-vault-host` contains no HTTP or socket dependencies.
- Release artifacts are verified against a pinned Ed25519 public key and SHA-256 checksums before swap.
- Never commit private `*.key` files to source control.

---

## Website & Support

- Website: [https://browser.zerion.lol/](https://browser.zerion.lol/)
- Releases: [https://github.com/zerion512/zerion-browser/releases/latest](https://github.com/zerion512/zerion-browser/releases/latest)

## License

See [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
