#!/usr/bin/env python3
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check_balanced(text: str, rel: str):
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    i = 0
    n = len(text)
    in_str = None
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and in_str != "`":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            i += 1
            continue
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                raise AssertionError(f"Unbalanced delimiter '{ch}' in {rel} near offset {i}")
            stack.pop()
        i += 1
    if stack:
        raise AssertionError(f"Unclosed delimiters {stack} in {rel}")


def main():
    errors = []

    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    tconf = json.loads((ROOT / "src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
    cap = json.loads((ROOT / "src-tauri/capabilities/default.json").read_text(encoding="utf-8"))
    cargo = (ROOT / "src-tauri/Cargo.toml").read_text(encoding="utf-8")

    assert pkg["version"] == "3.0.0", f"package.json version mismatch: {pkg['version']}"
    assert tconf["version"] == "3.0.0", f"tauri.conf.json version mismatch: {tconf['version']}"
    assert 'version = "3.0.0"' in cargo, "Cargo.toml version mismatch"
    assert cap.get("webviews") == ["shell"], "Capabilities must be restricted to shell webview only"
    allowed_headers = {
        "Access-Control-Allow-Credentials", "Access-Control-Allow-Headers",
        "Access-Control-Allow-Methods", "Access-Control-Expose-Headers",
        "Access-Control-Max-Age", "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
        "Permissions-Policy", "Service-Worker-Allowed",
        "Timing-Allow-Origin", "X-Content-Type-Options", "Tauri-Custom-Header",
    }
    bad_headers = set(tconf.get("app", {}).get("security", {}).get("headers", {}).keys()) - allowed_headers
    if bad_headers:
        errors.append(f"Unsupported Tauri v2 security headers in tauri.conf.json: {sorted(bad_headers)}")

    lib_rs = (ROOT / "src-tauri/src/lib.rs").read_text(encoding="utf-8")
    m_handler = re.search(r"tauri::generate_handler!\[(.*?)\]", lib_rs, re.S)
    assert m_handler, "generate_handler! not found"
    registered = set()
    for line in m_handler.group(1).splitlines():
        s = line.strip().rstrip(",")
        if s:
            registered.add(s.split("::")[-1])

    defined_cmds = set()
    for p in (ROOT / "src-tauri/src").rglob("*.rs"):
        txt = p.read_text(encoding="utf-8")
        for m in re.finditer(r"#\[tauri::command\]\s+pub\s+(?:async\s+)?fn\s+([a-zA-Z0-9_]+)", txt):
            defined_cmds.add(m.group(1))
    missing_def = registered - defined_cmds
    if missing_def:
        errors.append(f"Registered commands missing #[tauri::command] definition: {sorted(missing_def)}")

    js_invokes = set()
    for p in (ROOT / "src/js").rglob("*.js"):
        txt = p.read_text(encoding="utf-8")
        for m in re.finditer(r"invoke\(\s*['\"]([a-zA-Z0-9_]+)['\"]", txt):
            js_invokes.add(m.group(1))
    missing_rust = sorted(js_invokes - registered)
    if missing_rust:
        errors.append(f"JS invokes missing in Rust generate_handler!: {missing_rust}")

    html = (ROOT / "src/index.html").read_text(encoding="utf-8")
    for m in re.finditer(r'<link[^>]+href="([^"]+)"', html):
        href = m.group(1)
        if not (ROOT / "src" / href).exists():
            errors.append(f"Missing stylesheet referenced in index.html: {href}")
    for m in re.finditer(r'<script[^>]+src="([^"]+)"', html):
        src = m.group(1)
        if not (ROOT / "src" / src).exists():
            errors.append(f"Missing script referenced in index.html: {src}")

    html_ids = set(re.findall(r'\bid="([^"]+)"', html))
    static_js = {
        "main.js", "chrome.js", "topbar.js", "sidebar.js", "newtab.js",
        "bookmarks_bar.js", "browser_menu.js", "downloads_popover.js",
        "page_tools_popover.js", "ublock_popover.js", "command_palette.js",
        "find_bar.js", "workspaces.js", "pw_prompt.js", "update_modal.js",
        "news_widget.js", "globe_3d.js", "toast.js", "glass_dock.js",
    }
    for p in (ROOT / "src/js").rglob("*.js"):
        if p.name in static_js:
            txt = p.read_text(encoding="utf-8")
            for m in re.finditer(r"getElementById\(\s*['\"]([^'\"]+)['\"]\s*\)", txt):
                if m.group(1) not in html_ids:
                    errors.append(f"Missing HTML id '{m.group(1)}' referenced in {p.relative_to(ROOT)}")

    for p in (ROOT / "src/styles").glob("*.css"):
        txt = p.read_text(encoding="utf-8")
        if txt.count("{") != txt.count("}"):
            errors.append(f"Unbalanced CSS braces in {p.relative_to(ROOT)}")

    allowed_urls = {"https://twitch.tv", "https://...", "http://www.w3.org/2000/svg", "https://github.com/login"}
    for p in (ROOT / "src").rglob("*"):
        if p.is_file() and p.suffix in (".html", ".js", ".css"):
            txt = p.read_text(encoding="utf-8")
            for m in re.finditer(r"https?://[^\s'\"`<>)]+", txt):
                if m.group(0) not in allowed_urls:
                    errors.append(f"Unexpected external URL in shell {p.relative_to(ROOT)}: {m.group(0)}")

    for p in list((ROOT / "src/js").rglob("*.js")) + list((ROOT / "src-tauri/src").rglob("*.rs")):
        for idx, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            st = line.strip()
            if st.startswith("//") or st.startswith("/*"):
                errors.append(f"Code comment found at {p.relative_to(ROOT)}:{idx}")

    if errors:
        print("INTEGRITY CHECK FAILED:")
        for e in errors:
            print("  -", e)
        sys.exit(1)

    print(
        f"INTEGRITY CHECK PASSED | version=3.0.0 | commands={len(registered)} | "
        f"js_invokes={len(js_invokes)} | html_ids={len(html_ids)} | zero_shell_telemetry=OK | zero_comments=OK"
    )


if __name__ == "__main__":
    main()
