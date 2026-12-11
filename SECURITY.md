# Security Policy

## Architecture

- **Vault Cryptography:** Master passphrases are derived with Argon2id (`128 MiB`, 4 iterations, 4 lanes, 64-byte CSPRNG salt), optionally combined with a TPM 2.0 hardware key or external USB keyfile, and encrypted using cascaded authenticated ciphers (`AES-256-GCM` and `XChaCha20-Poly1305`) with 4 KiB padding and `HMAC-SHA512` verification.
- **Memory & Process Protection:** Active key material is stored in locked memory (`VirtualLock` / `mlock`) with `PAGE_NOACCESS` guarding and zeroized on lock, auto-lock timeout, window minimize, or exit. Process DACLs restrict non-system memory access.
- **IPC Isolation:** Tauri capabilities apply only to the local `shell` webview (`local: true`, `webviews: ["shell"]`), strict shell CSP is enforced, and every backend command validates `assert_shell_caller`.
- **Network Privacy:** Local proxy enforces tracker filtering, URL tracking-parameter stripping, LAN/metadata SSRF blocking, optional port restrictions, and DoH resolution.

## Reporting a Vulnerability

Please open a private security advisory on the `zerion512/zerion-browser` GitHub repository.
