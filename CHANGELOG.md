# Changelog

## 3.0.0

### Glass Dock Interface & Visual Redesign
- Added the floating translucent **Glass Dock** (`src/styles/glass_dock.css`, `src/js/ui/glass_dock.js`) with multi-layer frosted blur, specular top-edge reflections, spring hover magnification, and live Vault, Download, and Shield indicators.
- Added configurable **Glass Dock Position** (`Bottom Glass Dock`, `Left Glass Rail`, `Hidden`) and **Glass Blur & Specular Reflections** toggle in Settings, automatically synced to WebView2 bounds via `ResizeObserver`.
- Added the **Glass Privacy Mode Quick-Switcher Popover** directly on the dock with live `privacy_engine_status` telemetry badges.
- Redesigned top chrome, floating panels, popovers, command palette, modals, and New Tab + 3D Globe surfaces with unified glass depth tokens across all 12 dark and light themes.
- Fixed a v2.6.0 UI regression where Settings -> About displayed hardcoded `1.0.0` instead of the active version.

### Privacy Engine & Security Hardening
- Implemented first-class backend **Privacy Modes** (`STANDARD`, `STRICT`, `MAXIMUM`) in `config.rs`, `privacy_engine.rs`, `commands.rs` (`apply_privacy_mode`), `tab_manager.rs`, `local_proxy.rs`, and `shield_script.rs`.
- Added HTTP response header sanitization in `cookie_guard.rs` and `local_proxy.rs`: strips `NEL`, `Report-To`, `Reporting-Endpoints`, `Expect-CT`, `Server-Timing`, `X-Powered-By`, and `X-AspNet-Version`, and enforces `Set-Cookie` `SameSite` (`Lax` in Standard/Strict, `Strict` in Maximum) and lifetime clamping.
- Hardened `shield_script.rs`: overrides `navigator.permissions.query` for sensitive hardware/sensor permissions, bumps uniform identity to `Zerion/3.0`, and adds `MAXIMUM_PRIVACY_JS` (`performance.now()` 1ms coarsening, `SharedArrayBuffer` disabled, `DeviceOrientationEvent`/`DeviceMotionEvent`/`ReportingObserver` neutralized, cross-origin `sendBeacon` blocked, `document.fonts.check` hardened).
- Enforced ephemeral incognito tabs, `--jitless`, and `--no-expose-wasm` automatically in `MAXIMUM` privacy mode (`tab_manager.rs`).
- Expanded `CORE_BLOCKLIST` in `tracker_list.rs` with 2026 fingerprinting, RUM, and session-replay endpoints.
- Added 5 new Rust security & backward-compatibility tests in `security_tests.rs` plus an automated cross-layer verification script (`scripts/verify_v3_integrity.py`).

## 2.6.0

- Added central Privacy Engine (`sec::privacy_engine`) enforcing privacy invariants, strict Chromium isolation flags, and `privacy_engine_status` audit IPC.
- Removed all external Google/DuckDuckGo favicon network fetches from the privileged shell (`speed_dial.js`) and locked Shell CSP `img-src` to `'self' data:`.
- Closed plaintext OS DNS fallback leak in `local_proxy.rs`, added IPv6 leak blocking (`block_ipv6_leaks`), enforced LAN SSRF protection without requiring a SOCKS5 proxy, and added tracking-pixel path blocking.
- Enforced TLS 1.2+ across all internal HTTP clients (`dns_privacy`, `local_proxy`, `news`, `downloads`, `updater`).
- Made IPC authorization fail-closed in `ipc_guard.rs` and expanded blocked navigation schemes (`asset.localhost`, `ipc.localhost`, `about:srcdoc`, `data:image/svg+xml`, `ms-appx`).
- Hardened Anti-Fingerprinting (`Intl.NumberFormat`/`Collator`/`PluralRules`, `AudioContext`, `DOMRect` quantization, `getUserMedia`/`getDisplayMedia` gating) under uniform `Zerion/2.6` identity.
- Upgraded `tracker_list.rs` to a cached O(labels) compiled matcher supporting Adblock (`||domain^`) and hosts-file (`0.0.0.0 domain`) syntax and expanded URL tracking parameter stripping.
- Made `updater.rs` fail-closed on missing/invalid `SHA256SUMS`, enforced downgrade protection, 256 MB cap, optional Windows Authenticode check, and replaced `cmd /C start` with direct `ShellExecuteW`.
- Added `[REDACTED]` custom `Debug` implementations on credential/capture structs, fixed ephemeral profile shredding in `exit_hooks.rs`, and installed a panic cleanup hook.
- Blocked direct shell execution of `high_risk` masquerade downloads, added CRLF Mark-of-the-Web on native WebView2 downloads, and shredded failed partial downloads.
- Added 11 automated Rust security test suites (`sec::security_tests`), CI `cargo-audit`, release `SHA256SUMS.txt` + SBOM generation, and `scripts/benchmark_zerion.py`.

## 2.5.0

- Fixed Chromium feature flag corruption when combining ECH and anti-fingerprinting (--lang=en-US vs --enable-features).
- Fixed WebView2 COM deadlock when redirecting into isolated sensitive domains.
- Fixed permanent DNS_INFLIGHT leak on cancelled DoH requests with an RAII cleanup guard and added SOCKS5 handshake timeout.
- Stopped direct DNS warmup queries on startup when SOCKS5 proxy is configured or DoH is disabled.
- Moved minimize auto-lock sealing, vault_lock, and vault_seal_session_now off the UI thread.
- Fixed matchMedia default preference queries, XHR reuse, extension preload cache hashing, proxy URL normalization in updater/news, RSS tag parsing, and Windows reserved download filenames.
- Updated uniform identity to Zerion/2.5 across browser, network checks, and installers.

## 2.4.0

- Fixed freeze/crash when switching security profiles by converting settings_update and heavy browser/vault commands to async with background tab reattachment and non-blocking WDA_EXCLUDEFROMCAPTURE.
- Fixed duplicate Vault and panel rendering via atomic render-token guards across all async panels.
- Added uniform Zerion/2.4 User-Agent and matching Client Hints, OffscreenCanvas normalization, WebGL shader precision uniformity, and matchMedia privacy guards.
- Refined the UI into a crisp, flat native desktop browser shell with v2.4.0 NSIS and MSI installers.

## 2.3.1

- Implemented native RFC 8484 binary DNS-over-HTTPS wire protocol so Mullvad, Mullvad Adblock, Quad9, Cloudflare, and Google DoH resolve natively without hangs, with encrypted DoH fallback under killswitch.
- Unified anti-fingerprinting to a deterministic crowd-uniform profile across all Zerion users (uniform Chrome 134 UA/Client Hints, en-US locale, Intel UHD WebGL, non-destructive small-canvas normalization, font-face aware font guard, 0.1ms timer precision, and HTTP-to-HTTPS 307 auto-upgrade) for full site compatibility.
- Fixed the 3D globe pausing when switching themes or closing popovers, removed unnecessary start-page badges, and added clean Standard / Uniform / Strict security profiles.
- Updated NSIS and WiX/MSI installers with clean v2.3.1 branding.

## 2.2.1

- Rebuilt 3D globe zoom and rendering with smooth 60 FPS wheel interpolation, offscreen sphere gradient caching, dynamic zoom framing, and dedicated zoom controls.
- Completed light theme styling across New Tab, Topbar, Sidebar, Settings, Popovers, Modals, and News Drawer with a new Arctic light theme.
- Redesigned NSIS and WiX/MSI Windows installers with custom v2.2.1 graphics, dual user/system install mode, clean process termination, protocol registration, and WebView2 cache cleanup on upgrade.
- Hardened the GitHub release updater with multi-release fallback discovery and UAC-compatible Windows installer launching.

## 2.1.1

- Added per-webview geometry and visibility caching so unchanged tab layouts skip redundant WebView2 resize, move, and show calls.
- Eliminated per-keystroke DOM queries and forced reflows in the password capture listener while preserving full form, blur, submit, and navigation capture.
- Rewrote the 3D new-tab globe with typed-array geometry, backface culling, batched land rendering, cached gradients and text metrics, and automatic pause when overlays are open.
- Added an O(1) hostname decision cache to the in-page tracker shield and zero-allocation HSTS and same-site referer checks in the local security proxy.
- Moved background anti-dump, runtime threat detection, and RAM key rotation checks onto Tokio blocking threads to keep IPC and proxy tasks non-blocking.
- Coalesced rapid state updates and tab-change events and skipped DOM rebuilds for collapsed sidebars and closed popovers.

## 2.0.0

- Permanently fixed window visibility drops on Windows by reading persisted display affinity on startup, replacing `WDA_EXCLUDEFROMCAPTURE` with `WDA_MONITOR` plus DWM frame refresh, removing incompatible in-process mitigation policies, and adding focus/DPI/restore layout recovery.
- Replaced tab webview label reuse with unique per-instance labels to eliminate async close and re-create races.
- Removed web page autofill injection completely.
- Rebuilt the encrypted password vault with a master-detail layout, live auto-refreshing 2FA authenticator with countdown and one-click copy, password history with one-click restore, categories, favorites, unified strength and common-password scoring, Base32 and otpauth 2FA validation, safe editing that preserves passwords and 2FA secrets, clipboard auto-wipe countdown, and direct `.zrn` encrypted backup file export and import.
- Expanded theming to 12 dark and light themes with matched 3D globe palettes and optimized globe rendering.

## 1.1.0

- Initial public desktop release.
