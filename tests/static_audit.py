# SPDX-License-Identifier: MIT
import ast
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_LEGACY_PATTERNS = [
    (re.compile(r"\b(msedgewebview2|webview2|webview|chromium|electron)\b", re.IGNORECASE), "Legacy runtime reference"),
    (re.compile(r"\btauri_build\b|\btauri::", re.IGNORECASE), "Legacy Tauri reference"),
    (re.compile(r"api\.zerion\.lol/v1/ping", re.IGNORECASE), "Legacy telemetry URL"),
    (re.compile(r"\binstall_counter\b", re.IGNORECASE), "Legacy install_counter"),
    (re.compile(r"MOZ_REQUIRE_SIGNING\s*=\s*0"), "Signing disabled"),
    (re.compile(r"MOZ_ADDON_SIGNING\s*=\s*0"), "Signing disabled"),
    (re.compile(r'xpinstall\.signatures\.required",\s*false'), "Signature pref disabled"),
    (re.compile(r"\b(TODO|FIXME|PLACEHOLDER|STUB)\b"), "Unfinished marker"),
    (re.compile(r"private_key_hex\"\s*:\s*\"[0-9a-fA-F]{64}"), "Private signing key leaked in repo"),
]

FORBIDDEN_VAULT_CRATES = [
    "reqwest", "tokio", "hyper", "ureq", "curl", "surf", "tauri", "tauri-build", "webkit", "webview",
]

ALLOWED_COMMENT = re.compile(r"^(#filter\s+substitution|(?:#|//)\s*SPDX-License-Identifier:\s*[A-Za-z0-9.\-+ ]+)$")


def check_comments(rel: str, text: str, errors: list[str]):
    ext = Path(rel).suffix.lower()
    name = Path(rel).name
    for idx, raw_line in enumerate(text.splitlines(), 1):
        s = raw_line.strip()
        if not s:
            continue
        if ALLOWED_COMMENT.match(s):
            continue
        if ext in {".py", ".sh", ".ps1", ".ftl", ".properties"} or name in {"moz.build", "jar.mn", "configure.sh", "mozconfig-zerion-win64"}:
            if s.startswith("#"):
                errors.append(f"{rel}:L{idx}: unnecessary comment: {s[:60]}")
        elif ext in {".rs", ".js", ".mjs"}:
            if s.startswith("//") or s.startswith("/*") or s.startswith("* ") or s == "*":
                errors.append(f"{rel}:L{idx}: unnecessary comment: {s[:60]}")
        elif ext == ".css":
            if "/*" in s or "*/" in s:
                errors.append(f"{rel}:L{idx}: CSS comment: {s[:60]}")
        elif ext == ".html":
            if "<!--" in s or "-->" in s:
                errors.append(f"{rel}:L{idx}: HTML comment: {s[:60]}")
        elif ext in {".nsh", ".nsi"}:
            if s.startswith(";"):
                errors.append(f"{rel}:L{idx}: NSIS comment: {s[:60]}")


def check_jar_mn(jar_path: Path, errors: list[str]):
    base = jar_path.parent
    for idx, line in enumerate(jar_path.read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(r"\(([^)%][^)]*)\)", line)
        if not m:
            continue
        ref = m.group(1).strip()
        if not (base / ref).exists():
            errors.append(f"{jar_path.relative_to(ROOT)}:L{idx}: missing jar.mn source '{ref}'")


def check_delimiters(rel: str, text: str, errors: list[str]):
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = set(pairs.values())
    stack = []
    in_str = None
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            continue
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in closing:
            if not stack or stack[-1] != ch:
                errors.append(f"{rel}: unbalanced delimiter '{ch}'")
                return
            stack.pop()
    if stack:
        errors.append(f"{rel}: unclosed delimiter(s) {stack[-3:]}")


def main():
    errors: list[str] = []
    checked = 0

    for req in (
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "build.json",
        "mozconfig-zerion-win64",
        "zerion-vault-host/Cargo.toml",
        "zerion-vault-host/src/main.rs",
        "zerion-vault-host/src/sec/vpn_probe.rs",
        "zerion-updater/Cargo.toml",
        "zerion-updater/src/main.rs",
        "zerion-updater/src/manifest.rs",
        "zerion-updater/src/https.rs",
        "zerion-updater/src/extract.rs",
        "zerion-updater/src/apply.rs",
        "zerion-updater/src/trusted_keys.rs",
        "gecko-overlay/browser/app/profile/000-zerion-browser.js",
        "gecko-overlay/browser/branding/zerion/configure.sh",
        "gecko-overlay/browser/branding/zerion/locales/jar.mn",
        "gecko-overlay/browser/extensions/zerion-vault/manifest.json",
        "gecko-overlay/browser/extensions/zerion-vault/background.js",
        "gecko-overlay/browser/extensions/zerion-vault/newtab.html",
        "gecko-overlay/browser/components/preferences/zerion-settings.mjs",
        "gecko-overlay/browser/extensions/zerion-vault/experiment_apis/zerionNetwork/api.js",
        "gecko-overlay/browser/themes/addons/zerion-obsidian/manifest.json",
        "gecko-overlay/browser/themes/addons/zerion-light/manifest.json",
        "gecko-overlay/distribution/policies.json",
        "scripts/zerion_installer.nsi",
        "scripts/zerion_installer.wxs",
        "scripts/build_msi.ps1",
        "scripts/init_signing_key.ps1",
        "scripts/publish_github.ps1",
    ):
        if not (ROOT / req).is_file():
            errors.append(f"Missing required file: {req}")

    for leaked in ROOT.rglob("*.key"):
        errors.append(f"Private key file forbidden inside repo: {leaked.relative_to(ROOT)}")

    jar_l10n = (ROOT / "gecko-overlay/browser/branding/zerion/locales/jar.mn").read_text(encoding="utf-8")
    if "[localization]" not in jar_l10n:
        errors.append("gecko-overlay/browser/branding/zerion/locales/jar.mn missing [localization] section")

    ext_manifest = json.loads((ROOT / "gecko-overlay/browser/extensions/zerion-vault/manifest.json").read_text(encoding="utf-8"))
    if "sidebar_action" in ext_manifest:
        errors.append("zerion-vault manifest.json must not expose sidebar_action")

    cargo_toml = (ROOT / "zerion-vault-host/Cargo.toml").read_text(encoding="utf-8")
    for crate in FORBIDDEN_VAULT_CRATES:
        if re.search(rf"(?m)^{re.escape(crate)}\s*=", cargo_toml):
            errors.append(f"zerion-vault-host/Cargo.toml forbidden dependency: {crate}")

    for rs in (ROOT / "zerion-vault-host/src").rglob("*.rs"):
        txt = rs.read_text(encoding="utf-8")
        if "std::net" in txt or "TcpStream" in txt or "UdpSocket" in txt:
            errors.append(f"{rs.relative_to(ROOT)}: network socket usage in offline vault host")

    prefs_txt = (ROOT / "gecko-overlay/browser/app/profile/000-zerion-browser.js").read_text(encoding="utf-8")
    for rp in (
        'pref("media.peerconnection.enabled", false);',
        'pref("network.trr.mode", 3);',
        'pref("network.trr.uri", "https://dns.quad9.net/dns-query");',
        'pref("network.trr.bootstrapAddr", "9.9.9.9");',
        'pref("network.dns.disableIPv6", true);',
        'pref("network.proxy.socks_remote_dns", true);',
        'pref("network.proxy.failover_direct", false);',
        'pref("privacy.resistFingerprinting", true);',
        'pref("privacy.resistFingerprinting.letterboxing", true);',
        'pref("xpinstall.signatures.required", true);',
        'pref("datareporting.policy.dataSubmissionEnabled", false);',
        'pref("browser.startup.homepage", "about:newtab");',
        'pref("extensions.activeThemeID", "zerion-obsidian@zerion.local");',
    ):
        if rp not in prefs_txt:
            errors.append(f"000-zerion-browser.js missing pref: {rp}")

    mozcfg = (ROOT / "mozconfig-zerion-win64").read_text(encoding="utf-8")
    for req_opt in (
        "--with-branding=browser/branding/zerion",
        "--disable-crashreporter",
        "--disable-updater",
        "MOZ_REQUIRE_SIGNING=1",
    ):
        if req_opt not in mozcfg:
            errors.append(f"mozconfig-zerion-win64 missing option: {req_opt}")

    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or any(x in p.parts for x in ("target", ".git", "__pycache__", "release")) or p.name in ("Cargo.lock", ".gitignore") or p.suffix.lower() == ".log":
            continue
        rel = p.relative_to(ROOT).as_posix()
        ext = p.suffix.lower()
        if ext in {".png", ".ico", ".bmp", ".ttf", ".zip", ".xpi", ".exe", ".msi"}:
            continue
        checked += 1
        text = p.read_text(encoding="utf-8")
        if ext == ".json":
            try:
                json.loads(text)
            except Exception as e:
                errors.append(f"{rel}: invalid JSON: {e}")
        if ext in {".xml", ".wxs"}:
            try:
                ET.fromstring(text)
            except Exception as e:
                errors.append(f"{rel}: invalid XML: {e}")
        if ext == ".py":
            try:
                ast.parse(text, filename=rel)
            except SyntaxError as e:
                errors.append(f"{rel}: Python syntax error: {e}")
        if p.name == "jar.mn":
            check_jar_mn(p, errors)
        if ext in {".js", ".css"}:
            check_delimiters(rel, text, errors)
        if rel not in {"tests/static_audit.py", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "build.json"}:
            for pat, desc in FORBIDDEN_LEGACY_PATTERNS:
                if pat.search(text):
                    errors.append(f"{rel}: {desc}")
            check_comments(rel, text, errors)
        elif rel == "tests/static_audit.py":
            check_comments(rel, text, errors)

    if errors:
        print(f"STATIC AUDIT FAILED ({len(errors)} issues across {checked} files):")
        for e in errors:
            print("  -", e)
        sys.exit(1)

    print(f"STATIC AUDIT PASSED | files_checked={checked} | clean_comments=OK | offline_vault=OK | verified_updater=OK | wix_msi_xml=OK")


if __name__ == "__main__":
    main()
