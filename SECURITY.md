# Security Policy & Architecture Boundaries (Zerion v3.0.0)

## Supported Versions

| Version | Status |
|---|---|
| `3.0.x` | Supported (active security maintenance) |
| `< 3.0.0` | Upgrade to `3.0.0` recommended |

## Core Security Guarantees

1. **Zero Shell Telemetry:** The privileged shell makes zero background requests to external domains (all fonts, icons, speed-dial SVGs, and world-map geometry are bundled locally).
2. **Fail-Closed IPC Isolation:** Every Tauri command validates `assert_shell_caller(&webview)`. Content webviews cannot invoke shell commands or navigate to `tauri.localhost`, `asset.localhost`, `ipc.localhost`, `ms-appx`, `about:srcdoc`, or `data:image/svg+xml`.
3. **Fail-Closed Verified Updates:** Automated installer downloads enforce HTTPS/TLS 1.2+, strict semver downgrade rejection, 256 MB cap, trusted GitHub asset URL validation, and mandatory SHA-256 verification against `SHA256SUMS.txt` (shredding unverified files on mismatch).
4. **Network & Leak Protection:** Local loopback proxy enforces DoH without OS-DNS leak races, IPv6 leak blocking, LAN/RFC1918 SSRF & DNS-rebinding defense, strict web port allowlisting, response telemetry header stripping (`NEL`, `Report-To`, `Server-Timing`), and `Set-Cookie` hardening.
5. **Memory & Anti-Stealer Hygiene:** Vault secrets live encrypted in RAM with `Zeroize`, custom `[REDACTED]` debug output, Win32 process DACL hardening, anti-dump/RAT scanning, and optional physical USB keyfile binding.

## Honest Architecture Boundaries & Residual Risks

- **Operating System & WebView2 Boundary:** Content tabs run inside Microsoft Edge WebView2 (Chromium) child processes. User-mode defenses cannot guarantee immunity against malware already executing with Windows Administrator or Kernel privileges.
- **Anti-Tracking vs. Network Anonymity:** Zerion's deterministic `Zerion/3.0` crowd profile, DoH, and proxy support strongly mitigate commercial tracking and local ISP/DNS surveillance, but do not replace the Tor network against global traffic correlation.
- **Windows Authenticode Signing:** Unless a code-signing certificate is configured in GitHub Actions Secrets, release binaries rely on mandatory SHA-256 integrity checks (`SHA256SUMS.txt`); `require_authenticode_updates` remains configurable for signed builds.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`zerion512/zerion-browser`) with reproduction steps and affected version.
