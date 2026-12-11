# Changelog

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
