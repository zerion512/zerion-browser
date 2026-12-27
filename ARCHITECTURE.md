# Zerion v3.0.0 Architecture

## 1. Process & UI Topology

Zerion separates the privileged browser chrome (`shell` webview) from untrusted web content tabs:

- **Privileged Shell (`src/`):** Served exclusively from `tauri.localhost` under a strict Content Security Policy (`default-src 'self'; img-src 'self' data:; connect-src 'self'`). All 110 Tauri IPC commands verify the caller via `assert_shell_caller(&webview)`.
- **Untrusted Content Tabs (`src-tauri/src/browser/tab_manager.rs`):** Spawned as isolated child WebView2 instances with per-site process isolation (`--site-per-process`), strict origin isolation, hardened Chromium flags, and zero access to Tauri IPC capabilities (`capabilities/default.json` restricts capabilities exclusively to `"webviews": ["shell"]`).
- **WebView2-Safe Glass Dock (`src/index.html`, `src/styles/glass_dock.css`, `src/js/ui/glass_dock.js`, `src/js/ui/chrome.js`):**
  Because Windows WebView2 renders child tabs as native OS windows above DOM elements, `#glass-dock-region` lives inside `.viewport-stage-col` as a flex sibling outside `#viewport-host`. When the user switches between `Bottom Glass Dock`, `Left Glass Rail`, and `Hidden`, `ResizeObserver` immediately updates `viewport_update` bounds so child webviews never overlap or clip the dock. Whenever a floating popover or glass panel opens (`state.privacyPopoverOpen`, `state.activePanel`, etc.), `syncViewportGeometry` hides the child webview cleanly and restores it upon dismissal.

## 2. Centralized Privacy Engine (`src-tauri/src/sec/privacy_engine.rs`)

All privacy decisions flow through `normalize_privacy_settings`, `apply_privacy_mode_preset`, and `evaluate_privacy_policy`:

| Layer | `STANDARD` | `STRICT` (Default) | `MAXIMUM` |
|---|---|---|---|
| **Local Proxy & DNS** | Encrypted DoH, LAN SSRF guard, IPv6 leak guard | Fail-closed Mullvad DoH Killswitch, strict port firewall | Fail-closed DoH Killswitch, forced local proxy |
| **Transport / HTTPS** | `force_https`, TLS 1.2+ in Rust clients | `strict_https_only`, ECH | `strict_https_only`, ECH, zero downgrade |
| **Cookies & Headers** | Client-hint stripping, `SameSite=Lax`, 24h max-age clamp | Same + `NEL`/`Report-To`/`Server-Timing` stripping | `SameSite=Strict`, 1h max-age clamp, ephemeral tabs |
| **Fingerprinting & APIs** | Uniform `Zerion/3.0` crowd profile, WebRTC blocked | Ultra anti-fingerprint (Canvas, WebGL, Audio, DOMRect, Intl) + `permissions.query` denied | + 1ms `performance.now()`, `SharedArrayBuffer` disabled, motion/orientation sensors removed, cross-origin `sendBeacon` blocked, `document.fonts.check` hardened |
| **Execution & Capture** | Strict Chromium sandbox, site isolation | + sensitive-domain auto-isolation | + `--jitless`, `--no-expose-wasm`, `WDA_EXCLUDEFROMCAPTURE`, RAM history off |

## 3. Encrypted Local Storage & Hardware Vault

- **Vault Cryptography (`src-tauri/src/crypto/`):** Argon2id KDF + 5-layer authenticated encryption (`AES-256-GCM`, `XChaCha20-Poly1305`), optional physical USB keyfile (`KEYFILE.ZRN`) + Windows TPM 2.0 sealing.
- **Memory & Exit Hygiene:** Secret structs implement `Zeroize` and custom `[REDACTED]` `Debug` formatting. On shutdown or panic, `secure_shutdown_seal_and_scrub` seals active sessions, wipes clipboard secrets, and shreds ephemeral temp profiles.
- **Backward Compatibility:** New v3.0.0 `SecSettings` fields (`privacy_mode`, `dock_position`, `glass_effects`) use `#[serde(default)]` so existing v2.6.0 encrypted `settings.zrn` files upgrade automatically without data loss.
