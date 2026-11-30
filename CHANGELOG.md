# Changelog

## 1.0.0

- Initial public open-source release (Copyright © 2026 Zerion Studios)
- **Turbo Performance Engine:**
  - Hybrid Direct-Turbo WebView2 networking with native HTTP/3 (QUIC), native DoH + ECH, `AsyncDns`, `ParallelDownloading`, `BackForwardCache`, and GPU rasterization
  - Persistent DACL-hardened webcache/V8 bytecode profile for normal tabs while keeping Ghost Workspaces and sensitive banking/auth domains strictly ephemeral
  - Instant startup via `OnceLock<LockedSeed>` (eliminating repeated TPM 2.0 unseals) and background `tokio::task::spawn_blocking` integrity/RAT/DLL scans
  - Compiled `shield_script.rs` preload caching, lazy tracker `Set` in iframes, top-frame YouTube ad skipper, zero-alloc `Arc<ProxyPolicy>`, 256 KiB relay buffers, and `opt-level = 3` release optimization
- **Mullvad & Tor-Grade Privacy:**
  - Native Mullvad DoH, Mullvad Adblock DoH, and 1-click Tor (`9050` / `9150`) & Mullvad (`10.64.0.1:1080`) SOCKS5 presets with remote hostname resolution, `.onion` routing, and automatic `--disable-quic` leak protection
  - `StrictOriginIsolation`, `ThirdPartyStoragePartitioning`, `PartitionedCookies`, ECH, and 1-click Burn shredding including webcache
- **Crafted Non-Vibecoded UI & Installers:**
  - Stripped cursor spotlight tracking, click ripples, animated blur blobs, sheen sweeps, and neon halos in favor of crisp architectural dark surfaces, hairline 1px borders, and snappy 110–160 ms transitions
  - Redesigned NSIS (`.exe`) and WiX (`.msi`) installers with 4x supersampled Obsidian artwork, multi-language NSIS setup, LZMA compression, MIT license integration, and Windows browser registration hooks
