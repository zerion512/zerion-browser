# Changelog

## 2.0.0

- Permanently fixed window visibility drops on Windows by reading persisted display affinity on startup, replacing `WDA_EXCLUDEFROMCAPTURE` with `WDA_MONITOR` plus DWM frame refresh, removing incompatible in-process mitigation policies, and adding focus/DPI/restore layout recovery.
- Replaced tab webview label reuse with unique per-instance labels to eliminate async close and re-create races.
- Removed web page autofill injection completely.
- Rebuilt the encrypted password vault with a master-detail layout, live auto-refreshing 2FA authenticator with countdown and one-click copy, password history with one-click restore, categories, favorites, unified strength and common-password scoring, Base32 and otpauth 2FA validation, safe editing that preserves passwords and 2FA secrets, clipboard auto-wipe countdown, and direct `.zrn` encrypted backup file export and import.
- Expanded theming to 12 dark and light themes with matched 3D globe palettes and optimized globe rendering.

## 1.1.0

- Initial public desktop release.
