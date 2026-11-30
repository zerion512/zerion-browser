# Zerion v1.0.0

Fast, security-hardened, open-source desktop browser built with **Rust** and **Tauri v2**.

## Download

<p align="left">
  <a href="https://github.com/zerion512/zerion-browser/releases/latest">
    <img src="https://img.shields.io/badge/Download_Zerion-v1.0.0-111318?style=for-the-badge&logo=github&logoColor=white&labelColor=2563eb" alt="Download Zerion v1.0.0" />
  </a>
  <a href="https://github.com/zerion512/zerion-browser/releases/latest">
    <img src="https://img.shields.io/badge/Windows_Setup-.EXE_(NSIS)-181c24?style=for-the-badge&logo=windows&logoColor=white&labelColor=0f172a" alt="Download Windows NSIS Installer" />
  </a>
  <a href="https://github.com/zerion512/zerion-browser/releases/latest">
    <img src="https://img.shields.io/badge/Windows_Installer-.MSI_(WiX)-181c24?style=for-the-badge&logo=windows&logoColor=white&labelColor=0f172a" alt="Download Windows MSI Installer" />
  </a>
</p>

All official installers and checksums are available on the [**GitHub Releases**](https://github.com/zerion512/zerion-browser/releases/latest) page.

## Speed & Architecture

- **Hybrid Direct-Turbo Networking:** Standard browsing connects natively through Chromium's C++ stack with **HTTP/3 (QUIC)**, **native DNS-over-HTTPS** (Cloudflare, Mullvad, Mullvad Adblock, Quad9, Google), **Encrypted Client Hello (ECH)**, `AsyncDns`, `ParallelDownloading`, `BackForwardCache`, and GPU rasterization.
- **Persistent Disk & V8 Bytecode Cache:** Normal tabs share a DACL-hardened profile cache for instant repeat loads and zero JS recompilation lag, while Ghost Workspaces and sensitive banking/auth domains remain strictly ephemeral (`.incognito(true)`).
- **Instant Startup & Zero Shell Jank:** Cached RAM-locked storage seed (`OnceLock<LockedSeed>`), background `spawn_blocking` integrity/RAT/DLL scans, cached preload scripts, `opt-level = 3` release builds, and clean hairline UI without heavy blur or cursor-tracking overhead.

## Mullvad & Tor-Grade Privacy

- **1-Click Tor & Mullvad SOCKS5 Support:** Connect via Tor (`socks5h://127.0.0.1:9050` / `9150`), Mullvad VPN (`socks5h://10.64.0.1:1080`), or any custom SOCKS5/HTTP proxy with remote DNS resolution (`.onion` aware), automatic `--disable-quic` UDP leak prevention, and fail-closed killswitch.
- **Hardened Anti-Fingerprinting & Isolation:** `StrictOriginIsolation`, `ThirdPartyStoragePartitioning`, `PartitionedCookies`, WebRTC non-proxied UDP blocking, deterministic origin-seeded Canvas/Audio/WebGL noise, `WEBGL_debug_renderer_info` stripping, sensor/hardware API blocking, 7-day script cookie clamping, clipboard hijack protection, and cryptominer Worker blocking.
- **Built-In uBlock Engine & Threat Intelligence:** O(1) `HashSet` tracker filter, cosmetic ad hiding, lightweight top-frame YouTube ad skipper, live site grading (`A+` to `F`), lookalike/IDN phishing detection, and magic-byte + entropy download scanning.
- **1-Click New Identity (Burn) & Encrypted Local Vault:** Instantly shreds all tabs, cookies, webcache, clipboard, RAM history, and temp profiles. Argon2id (`128 MiB`) + cascaded `AES-256-GCM` & `XChaCha20-Poly1305` vault with RAM page locking and strict `assert_shell_caller` IPC isolation across all 91 commands.

## License

MIT License — Copyright (c) 2026 Zerion Studios.
