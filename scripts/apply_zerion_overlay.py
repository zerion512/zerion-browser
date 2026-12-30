# SPDX-License-Identifier: MPL-2.0
import json
import re
import shutil
import sys
from pathlib import Path

OBSIDIAN_MARKER = "ZERION_OBSIDIAN_V4_START"

ADDONS_THEME_FILTER_CSS = '''
addon-card[addon-id="default-theme@mozilla.org"],
addon-card[addon-id="firefox-compact-light@mozilla.org"],
addon-card[addon-id="firefox-compact-dark@mozilla.org"],
addon-card[addon-id="firefox-alpenglow@mozilla.org"] {
  display: none !important;
}
'''

CLEAN_DEFAULT_BOOKMARKS_HTML = '''#filter substitution
<!DOCTYPE NETSCAPE-Bookmark-file-1>
<html>
<head>
    <meta charset="UTF-8">
    <link rel="localization" href="branding/brand.ftl"/>
    <link rel="localization" href="browser/profile/default-bookmarks.ftl"/>
    <title data-l10n-id="default-bookmarks-title">default-bookmarks-title</title>
</head>
<body>
<h1 data-l10n-id="default-bookmarks-heading">default-bookmarks-heading</h1>
<dl><p>
    <dt><a href="https://browser.zerion.lol/">Zerion</a></dt>
</dl>
</body>
</html>
'''


def copy_tree(src: Path, dst: Path):
    for p in src.rglob("*"):
        rel = p.relative_to(src)
        target = dst / rel
        if p.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, target)


def insert_dir_entry(moz_build: Path, entry: str):
    if not moz_build.is_file():
        raise RuntimeError(f"Missing file: {moz_build}")
    txt = moz_build.read_text(encoding="utf-8")
    if f'"{entry}"' in txt or f"'{entry}'" in txt:
        return
    m = re.search(r'(DIRS\s*\+=\s*\[)', txt)
    if not m:
        raise RuntimeError(f"Could not locate DIRS += [ in {moz_build}")
    pos = m.end()
    moz_build.write_text(txt[:pos] + f'\n    "{entry}",' + txt[pos:], encoding="utf-8", newline="\n")


def patch_themes_jar(gecko_root: Path):
    jar_mn = gecko_root / "browser/themes/addons/jar.mn"
    if not jar_mn.is_file():
        raise RuntimeError(f"Missing file: {jar_mn}")
    txt = jar_mn.read_text(encoding="utf-8")
    additions = []
    if "zerion-obsidian/manifest.json" not in txt:
        additions.append(
            "  content/builtin-themes/zerion-obsidian/icon.svg      (zerion-obsidian/icon.svg)\n"
            "  content/builtin-themes/zerion-obsidian/manifest.json (zerion-obsidian/manifest.json)"
        )
    if "zerion-light/manifest.json" not in txt:
        additions.append(
            "  content/builtin-themes/zerion-light/icon.svg         (zerion-light/icon.svg)\n"
            "  content/builtin-themes/zerion-light/manifest.json    (zerion-light/manifest.json)"
        )
    if additions:
        jar_mn.write_text(txt.rstrip() + "\n\n" + "\n".join(additions) + "\n", encoding="utf-8", newline="\n")


def patch_builtin_themes(gecko_root: Path):
    candidates = [
        gecko_root / "browser/themes/BuiltInThemeConfig.sys.mjs",
        gecko_root / "browser/themes/BuiltInThemesConfig.sys.mjs",
        gecko_root / "browser/themes/BuiltInThemes.sys.mjs",
    ]
    dark_entry = (
        '  [\n'
        '    "zerion-obsidian@zerion.local",\n'
        '    {\n'
        '      version: "4.0.8",\n'
        '      path: "resource://builtin-themes/zerion-obsidian/",\n'
        '      inApp: true,\n'
        '      nonNative: true,\n'
        '    },\n'
        '  ],\n'
    )
    light_entry = (
        '  [\n'
        '    "zerion-light@zerion.local",\n'
        '    {\n'
        '      version: "4.0.8",\n'
        '      path: "resource://builtin-themes/zerion-light/",\n'
        '      inApp: true,\n'
        '      nonNative: true,\n'
        '    },\n'
        '  ],\n'
    )
    for path in candidates:
        if not path.is_file():
            continue
        txt = path.read_text(encoding="utf-8")
        for remove_id in (
            r"firefox-alpenglow@mozilla\.org",
            r"firefox-compact-dark@mozilla\.org",
            r"firefox-compact-light@mozilla\.org",
        ):
            txt = re.sub(
                rf'\s*\[\s*["\']{remove_id}["\']\s*,\s*\{{[^}}]*\}}\s*,?\s*\],?',
                "",
                txt,
                flags=re.DOTALL,
            )
        m = re.search(r'(new Map\(\s*\[)', txt)
        if m:
            insert = ""
            if "zerion-obsidian@zerion.local" not in txt:
                insert += "\n" + dark_entry
            if "zerion-light@zerion.local" not in txt:
                insert += light_entry
            if insert:
                pos = m.end()
                txt = txt[:pos] + insert + txt[pos:]
        path.write_text(txt, encoding="utf-8", newline="\n")
        return
    raise RuntimeError("Could not locate BuiltInThemeConfig map")


def patch_builtin_addon_startup(gecko_root: Path):
    bt = gecko_root / "browser/themes/BuiltInThemes.sys.mjs"
    if not bt.is_file():
        return
    txt = bt.read_text(encoding="utf-8")
    hook = (
        '\n    lazy.AddonManager.maybeInstallBuiltinAddon(\n'
        '      "zerion-vault@zerion.local",\n'
        '      "4.0.8",\n'
        '      "resource://zerion-vault/"\n'
        '    );\n'
        '    lazy.AddonManager.maybeInstallBuiltinAddon(\n'
        '      "zerion-obsidian@zerion.local",\n'
        '      "4.0.8",\n'
        '      "resource://builtin-themes/zerion-obsidian/"\n'
        '    );\n'
        '    lazy.AddonManager.maybeInstallBuiltinAddon(\n'
        '      "zerion-light@zerion.local",\n'
        '      "4.0.8",\n'
        '      "resource://builtin-themes/zerion-light/"\n'
        '    );\n'
    )
    if (
        "zerion-vault@zerion.local" not in txt
        or "zerion-obsidian@zerion.local" not in txt
        or "zerion-light@zerion.local" not in txt
    ):
        for aid in ("zerion-vault@zerion\\.local", "zerion-obsidian@zerion\\.local", "zerion-light@zerion\\.local"):
            txt = re.sub(
                rf'\s*(?:lazy\.)?AddonManager\.maybeInstallBuiltinAddon\(\s*"{aid}"[^)]*\);\s*',
                "\n",
                txt,
                flags=re.DOTALL,
            )
        m = re.search(r'(ensureBuiltInThemes\s*\([^)]*\)\s*\{)', txt)
        if m:
            call_txt = hook if "lazy.AddonManager" in txt else hook.replace("lazy.AddonManager", "AddonManager")
            pos = m.end()
            txt = txt[:pos] + call_txt + txt[pos:]
    enable_hook = (
        '\n    if (\n'
        '      Services.prefs.getStringPref(kActiveThemePref, "default-theme@mozilla.org") ===\n'
        '      "default-theme@mozilla.org"\n'
        '    ) {\n'
        '      let zerionDark = await lazy.AddonManager.getAddonByID(\n'
        '        "zerion-obsidian@zerion.local"\n'
        '      );\n'
        '      if (zerionDark) {\n'
        '        await zerionDark.enable();\n'
        '      }\n'
        '    }\n'
    )
    if "zerionDark.enable()" not in txt:
        anchor = "await Promise.all(installPromises);"
        if anchor in txt:
            en_txt = enable_hook if "lazy.AddonManager" in txt else enable_hook.replace("lazy.AddonManager", "AddonManager")
            txt = txt.replace(anchor, anchor + "\n" + en_txt, 1)
    bt.write_text(txt, encoding="utf-8", newline="\n")


def patch_preferences_native(gecko_root: Path):
    prefs_dir = gecko_root / "browser/components/preferences"
    jar_mn = prefs_dir / "jar.mn"
    if jar_mn.is_file():
        jt = jar_mn.read_text(encoding="utf-8")
        if "zerion-settings.mjs" not in jt:
            jt = jt.rstrip() + "\n  content/browser/preferences/zerion-settings.mjs            (zerion-settings.mjs)\n"
            jar_mn.write_text(jt, encoding="utf-8", newline="\n")

    xhtml = prefs_dir / "preferences.xhtml"
    if xhtml.is_file():
        xt = xhtml.read_text(encoding="utf-8")
        xt = xt.replace(
            'iconsrc="chrome://browser/skin/sidebar/firefox.svg"',
            'iconsrc="chrome://branding/content/zerion-category.svg"',
        )
        script_tag = '  <script type="module" src="chrome://browser/content/preferences/zerion-settings.mjs"></script>'
        if "zerion-settings.mjs" not in xt:
            anchor = '<script type="module" src="chrome://browser/content/preferences/widgets/setting-pane.mjs"></script>'
            if anchor in xt:
                xt = xt.replace(anchor, anchor + "\n" + script_tag, 1)
            else:
                xt = xt.replace("</window>", script_tag + "\n</window>", 1)

        vault_nav = (
            '      <html:moz-page-nav-button id="category-zerion-vault"\n'
            '        view="paneZerionVault"\n'
            '        iconsrc="chrome://browser/skin/login.svg">\n'
            '        Password Vault\n'
            '      </html:moz-page-nav-button>'
        )
        if 'id="category-zerion-vault"' not in xt:
            pw_anchor = '      <html:moz-page-nav-button id="category-passwords-autofill"'
            if pw_anchor in xt:
                xt = xt.replace(pw_anchor, vault_nav + "\n" + pw_anchor, 1)
        xhtml.write_text(xt, encoding="utf-8", newline="\n")

    for mjs in prefs_dir.rglob("*.mjs"):
        mt = mjs.read_text(encoding="utf-8", errors="replace")
        if "chrome://browser/skin/sidebar/firefox.svg" in mt:
            mjs.write_text(
                mt.replace(
                    "chrome://browser/skin/sidebar/firefox.svg",
                    "chrome://branding/content/zerion-category.svg",
                ),
                encoding="utf-8",
                newline="\n",
            )


def patch_profile_prefs(gecko_root: Path):
    pref_dir = gecko_root / "browser/app/profile"
    mb_pref = pref_dir / "000-mullvad-browser.js"
    zr_pref = pref_dir / "000-zerion-browser.js"
    if mb_pref.is_file() and zr_pref.is_file():
        mb_txt = mb_pref.read_text(encoding="utf-8")
        for old_marker in ("/* ZERION_OVERLAY_MERGED */", 'pref("zerion.overlay.version", "4.0.0");', 'pref("zerion.overlay.version", "4.0.6");', 'pref("zerion.overlay.version", "4.0.7");', 'pref("zerion.overlay.version", "4.0.8");'):
            idx = mb_txt.find(old_marker)
            if idx != -1:
                mb_txt = mb_txt[:idx]
        mb_txt = re.sub(
            r'(?m)^pref\("browser\.startup\.homepage",\s*"about:mullvad-browser"\);$',
            'pref("browser.startup.homepage", "about:newtab");',
            mb_txt,
        )
        mb_txt = re.sub(
            r"https?://(?:www\.)?mullvad\.net(?:/[^\s\"'<>`)]*)?",
            "https://browser.zerion.lol/",
            mb_txt,
            flags=re.IGNORECASE,
        )
        mb_txt = re.sub(
            r"https?://(?:www\.|support\.)?torproject\.org(?:/[^\s\"'<>`)]*)?",
            "https://browser.zerion.lol/",
            mb_txt,
            flags=re.IGNORECASE,
        )
        zr_txt = zr_pref.read_text(encoding="utf-8")
        marker = 'pref("zerion.overlay.version", "4.0.8");'
        extra = '\npref("mullvadbrowser.migration.show_doh_notification", false);\n'
        mb_pref.write_text(mb_txt.rstrip() + "\n\n" + marker + "\n" + zr_txt + extra, encoding="utf-8", newline="\n")


def patch_module_ver(gecko_root: Path):
    mv = gecko_root / "browser/app/module.ver"
    if mv.is_file():
        txt = mv.read_text(encoding="utf-8", errors="replace")
        txt = re.sub(r"(?m)^WIN32_MODULE_COMPANYNAME=.*$", "WIN32_MODULE_COMPANYNAME=Zerion", txt)
        txt = re.sub(r"(?m)^WIN32_MODULE_COPYRIGHT=.*$", "WIN32_MODULE_COPYRIGHT=Zerion", txt)
        txt = re.sub(r"(?m)^WIN32_MODULE_TRADEMARKS=.*$", "WIN32_MODULE_TRADEMARKS=Zerion", txt)
        mv.write_text(txt, encoding="utf-8", newline="\n")


def patch_launcher_registry(gecko_root: Path):
    p = gecko_root / "toolkit/xre/LauncherRegistryInfo.cpp"
    if p.is_file():
        t = p.read_text(encoding="utf-8")
        old = 'appDir / L"" RELATIVE_DATA_DIR / L"blocklist"'
        if old in t:
            p.write_text(t.replace(old, 'appDir / L"Data" / L"blocklist"'), encoding="utf-8", newline="\n")


def patch_package_manifest(gecko_root: Path):
    p = gecko_root / "browser/installer/package-manifest.in"
    if p.is_file():
        t = p.read_text(encoding="utf-8").replace(
            "mullvadbrowser.VisualElementsManifest.xml",
            "zerion.VisualElementsManifest.xml",
        )
        t = "\n".join(l for l in t.splitlines() if "d19a89b9-76c1-4a61-bcd4-49e8de916403" not in l) + "\n"
        p.write_text(t, encoding="utf-8", newline="\n")


def append_css_block(css_path: Path, marker: str, block: str):
    if not css_path.is_file():
        return
    txt = css_path.read_text(encoding="utf-8")
    for old_m in ("ZERION_OBSIDIAN_THEME_START", marker):
        idx = txt.find(old_m)
        if idx != -1:
            line_start = txt.rfind("\n", 0, idx)
            txt = txt[: line_start if line_start != -1 else idx]
    css_path.write_text(txt.rstrip() + "\n\n/* " + marker + " */\n" + block.strip() + "\n", encoding="utf-8", newline="\n")


def patch_zen_obsidian_css(gecko_root: Path, repo_root: Path):
    css_dir = repo_root / "gecko-overlay/browser/branding/zerion/content"
    chrome_css = (css_dir / "zen-chrome.css").read_text(encoding="utf-8")
    incontent_css = (css_dir / "zen-incontent.css").read_text(encoding="utf-8")
    prefs_css = (css_dir / "zen-preferences.css").read_text(encoding="utf-8")
    home_css = (css_dir / "zen-home.css").read_text(encoding="utf-8")

    for rel in (
        "browser/themes/shared/browser-shared.css",
        "browser/themes/windows/browser.css",
    ):
        append_css_block(gecko_root / rel, OBSIDIAN_MARKER, chrome_css)
    for rel in (
        "toolkit/themes/shared/in-content/common-shared.css",
        "toolkit/themes/shared/design-system/tokens-brand.css",
    ):
        append_css_block(gecko_root / rel, OBSIDIAN_MARKER, incontent_css)
    append_css_block(
        gecko_root / "browser/themes/shared/preferences/preferences.css",
        OBSIDIAN_MARKER,
        incontent_css + "\n" + prefs_css,
    )
    for rel in (
        "toolkit/mozapps/extensions/content/aboutaddons.css",
        "toolkit/themes/shared/extensions/aboutaddons.css",
    ):
        append_css_block(gecko_root / rel, OBSIDIAN_MARKER, ADDONS_THEME_FILTER_CSS)
    for css_p in gecko_root.rglob("*.css"):
        low = css_p.name.lower()
        if any(k in low for k in ("mullvad", "basebrowser", "base-browser")) and "obj-" not in str(css_p):
            append_css_block(css_p, OBSIDIAN_MARKER, home_css)


def replace_mullvad_ui_icons(gecko_root: Path, repo_root: Path):
    z_svg = repo_root / "gecko-overlay/browser/branding/zerion/content/zerion-category.svg"
    if not z_svg.is_file():
        return
    svg_bytes = z_svg.read_bytes()
    replaced = 0
    for base in (gecko_root / "browser/themes", gecko_root / "browser/components"):
        if not base.is_dir():
            continue
        for svg in base.rglob("*.svg"):
            rel_low = svg.as_posix().lower()
            if (
                rel_low.endswith("sidebar/firefox.svg")
                or "mullvad" in svg.name.lower()
                or "base-browser" in svg.name.lower()
            ):
                svg.write_bytes(svg_bytes)
                replaced += 1
    print(f"REPLACED {replaced} upstream category/brand SVG icon(s) with Zerion emblem")


def scrub_mullvad_help_links(gecko_root: Path):
    url_patterns = [
        (re.compile(r"https?://(?:www\.)?mullvad\.net(?:/[^\s\"'<>`)]*)?", re.IGNORECASE), "https://browser.zerion.lol/"),
        (re.compile(r"https?://(?:www\.|support\.)?torproject\.org(?:/[^\s\"'<>`)]*)?", re.IGNORECASE), "https://browser.zerion.lol/"),
        (re.compile(r"support@mullvadvpn\.net", re.IGNORECASE), "https://browser.zerion.lol/"),
    ]
    roots = [
        gecko_root / "browser/base/content",
        gecko_root / "browser/components/preferences",
        gecko_root / "browser/components/mullvadbrowser",
        gecko_root / "browser/components/basebrowser",
    ]
    patched = 0
    for base in roots:
        if not base.is_dir():
            continue
        for f in base.rglob("*"):
            if not f.is_file() or f.suffix.lower() not in {".js", ".mjs", ".xhtml", ".html", ".inc"}:
                continue
            txt = f.read_text(encoding="utf-8", errors="replace")
            low = txt.lower()
            if "mullvad.net" not in low and "torproject.org" not in low and "support@mullvadvpn.net" not in low:
                continue
            new_txt = txt
            for pat, repl in url_patterns:
                new_txt = pat.sub(repl, new_txt)
            if new_txt != txt:
                f.write_text(new_txt, encoding="utf-8", newline="\n")
                patched += 1
    print(f"REPLACED Mullvad/Tor UI help links with Zerion links in {patched} file(s)")


def scrub_about_and_bookmarks(gecko_root: Path):
    bm_path = gecko_root / "browser/base/content/default-bookmarks.html"
    if bm_path.is_file():
        bm_path.write_text(CLEAN_DEFAULT_BOOKMARKS_HTML, encoding="utf-8", newline="\n")

    mb_ftl = gecko_root / "toolkit/locales/en-US/toolkit/global/mullvad-browser.ftl"
    if mb_ftl.is_file():
        txt = mb_ftl.read_text(encoding="utf-8", errors="replace")
        replacements = [
            (
                re.compile(r"(?m)^mullvad-about-desc\s*=.*$"),
                "mullvad-about-desc = { -brand-short-name } is a hardened, privacy-focused web browser engineered to minimize tracking, leaks, and fingerprinting.",
            ),
            (
                re.compile(r"(?m)^mullvad-about-feedback2\s*=.*$"),
                "mullvad-about-feedback2 = Support & updates: { $emailAddress }",
            ),
            (
                re.compile(r"(?m)^about-mullvad-browser-developed-by\s*=.*$"),
                "about-mullvad-browser-developed-by = Engineered for private, hardened desktop browsing.",
            ),
            (
                re.compile(r"(?m)^about-mullvad-browser-use-vpn\s*=.*$"),
                "about-mullvad-browser-use-vpn = Pair encrypted DNS with a verified VPN tunnel for fail-closed protection.",
            ),
            (
                re.compile(r"(?m)^mullvad-doh-notification-body\s*=.*$"),
                "mullvad-doh-notification-body = <strong>Your DNS over HTTPS settings are configured for encrypted resolution.</strong>",
            ),
        ]
        new_txt = txt
        for pat, repl in replacements:
            new_txt = pat.sub(repl, new_txt)
        if new_txt != txt:
            mb_ftl.write_text(new_txt, encoding="utf-8", newline="\n")


def scrub_ftl_value(val: str) -> str:
    val = re.sub(r"https?://(?:www\.)?mullvad\.net(?:/[^\s\"'<>`)]*)?", "https://browser.zerion.lol/", val, flags=re.IGNORECASE)
    val = re.sub(r"https?://(?:www\.|support\.)?torproject\.org(?:/[^\s\"'<>`)]*)?", "https://browser.zerion.lol/", val, flags=re.IGNORECASE)
    val = re.sub(r"support@mullvadvpn\.net", "https://browser.zerion.lol/", val, flags=re.IGNORECASE)
    parts = re.split(r"(\{[^}]*\})", val)
    out = []
    for part in parts:
        if part.startswith("{") and part.endswith("}"):
            out.append(part)
            continue
        s = part
        s = s.replace("Mullvad Browser", "Zerion")
        s = s.replace("MULLVAD BROWSER", "ZERION")
        s = s.replace("Tor Base Browser", "Zerion")
        s = s.replace("Tor Browser", "Zerion")
        s = s.replace("Base Browser", "Zerion")
        s = s.replace("Tor Project", "Zerion")
        s = s.replace("Mullvad VPN", "VPN")
        s = s.replace("Mullvad", "Zerion")
        s = s.replace("Firefox Alpenglow", "Zerion")
        s = s.replace("Mozilla Firefox", "Zerion")
        out.append(s)
    return "".join(out)


def scrub_upstream_ftl_files(gecko_root: Path):
    roots = [
        gecko_root / "browser/locales/en-US",
        gecko_root / "toolkit/locales/en-US",
    ]
    patched = 0
    for base in roots:
        if not base.is_dir():
            continue
        for ftl in base.rglob("*.ftl"):
            txt = ftl.read_text(encoding="utf-8", errors="replace")
            if not any(tok in txt for tok in ("Mullvad", "MULLVAD", "Tor Browser", "Tor Project", "Base Browser", "Mozilla Firefox", "Firefox Alpenglow", "mullvad.net", "torproject.org", "mullvadvpn.net")):
                continue
            new_lines = []
            changed = False
            for line in txt.splitlines():
                stripped = line.lstrip()
                if not stripped or stripped.startswith("#"):
                    new_lines.append(line)
                    continue
                if "=" in line and not line.startswith((" ", "\t")):
                    k, v = line.split("=", 1)
                    nv = scrub_ftl_value(v)
                    if nv != v:
                        changed = True
                    new_lines.append(k + "=" + nv)
                elif line.startswith((" ", "\t")):
                    nv = scrub_ftl_value(line)
                    if nv != line:
                        changed = True
                    new_lines.append(nv)
                else:
                    new_lines.append(line)
            if changed:
                ftl.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
                patched += 1
    print(f"SCRUBBED {patched} upstream FTL files for pure Zerion branding")


def patch_langpack_branding(gecko_root: Path):
    ext_mjs = gecko_root / "toolkit/components/extensions/Extension.sys.mjs"
    if not ext_mjs.is_file():
        return
    txt = ext_mjs.read_text(encoding="utf-8")
    new_index_literal = (
        '[\n'
        '          "resource://zerion-vault/branding/brand.ftl",\n'
        '          "resource://zerion-vault/toolkit/branding/brandings.ftl",\n'
        '          "resource://zerion-vault/toolkit/global/base-browser.ftl",\n'
        '          "resource://zerion-vault/toolkit/global/mullvad-browser.ftl",\n'
        '        ]'
    )
    if "resource://zerion-vault/toolkit/global/base-browser.ftl" in txt:
        return
    old_index_literal = '["branding/brand.ftl", "toolkit/branding/brandings.ftl"]'
    if old_index_literal in txt:
        txt = txt.replace(old_index_literal, new_index_literal, 1)
        ext_mjs.write_text(txt, encoding="utf-8", newline="\n")
        return
    old_chrome = (
        "      this.chromeRegistryHandle = lazy.aomStartup.registerChrome(\n"
        "        manifestURI,\n"
        "        this.startupData.chromeEntries\n"
        "      );"
    )
    new_chrome = (
        "      const zerionChromeEntries = this.startupData.chromeEntries.filter(\n"
        '        entry => entry[1] !== "branding"\n'
        "      );\n"
        "      if (zerionChromeEntries.length) {\n"
        "        this.chromeRegistryHandle = lazy.aomStartup.registerChrome(\n"
        "          manifestURI,\n"
        "          zerionChromeEntries\n"
        "        );\n"
        "      }"
    )
    old_reg = "    L10nRegistry.getInstance().registerSources(fileSources);"
    new_reg = (
        "    fileSources.push(\n"
        "      new L10nFileSource(\n"
        "        `zerion-branding-${langpackId}`,\n"
        "        langpackId,\n"
        "        this.startupData.languages,\n"
        '        "resource://zerion-vault/",\n'
        "        {},\n"
        f"        {new_index_literal}\n"
        "      )\n"
        "    );\n"
        "    L10nRegistry.getInstance().registerSources(fileSources);"
    )
    old_rm = (
        "    const sourcesToRemove = Object.keys(\n"
        "      this.startupData.l10nRegistrySources\n"
        "    ).map(sourceName => `${sourceName}-${this.startupData.langpackId}`);"
    )
    new_rm = (
        "    const sourcesToRemove = Object.keys(\n"
        "      this.startupData.l10nRegistrySources\n"
        "    ).map(sourceName => `${sourceName}-${this.startupData.langpackId}`);\n"
        "    sourcesToRemove.push(`zerion-branding-${this.startupData.langpackId}`);"
    )
    if old_chrome not in txt or old_reg not in txt or old_rm not in txt:
        raise RuntimeError("Could not locate Langpack hooks in Extension.sys.mjs")
    txt = txt.replace(old_chrome, new_chrome, 1)
    txt = txt.replace(old_reg, new_reg, 1)
    txt = txt.replace(old_rm, new_rm, 1)
    ext_mjs.write_text(txt, encoding="utf-8", newline="\n")


def patch_initial_pages(gecko_root: Path):
    browser_js = gecko_root / "browser/base/content/browser.js"
    if browser_js.is_file():
        txt = browser_js.read_text(encoding="utf-8")
        marker = 'url.schemeIs("moz-extension") && url.filePath === "/newtab.html"'
        if marker not in txt:
            target = (
                "  let nonQuery = url.prePath + url.filePath;\n"
                "  return gInitialPages.includes(nonQuery) || nonQuery == BROWSER_NEW_TAB_URL;"
            )
            replacement = (
                "  let nonQuery = url.prePath + url.filePath;\n"
                '  if (url.schemeIs("moz-extension") && url.filePath === "/newtab.html") {\n'
                "    return true;\n"
                "  }\n"
                "  return gInitialPages.includes(nonQuery) || nonQuery == BROWSER_NEW_TAB_URL;"
            )
            if target not in txt:
                raise RuntimeError("Could not locate isInitialPage body in browser.js")
            browser_js.write_text(txt.replace(target, replacement, 1), encoding="utf-8", newline="\n")

    util_js = gecko_root / "browser/base/content/utilityOverlay.js"
    if util_js.is_file():
        txt = util_js.read_text(encoding="utf-8")
        marker = 'aURL.split("?")[0].split("#")[0].endsWith("/newtab.html")'
        if marker not in txt:
            target = "function isBlankPageURL(aURL) {\n  return ("
            replacement = (
                "function isBlankPageURL(aURL) {\n"
                "  if (\n"
                '    typeof aURL === "string" &&\n'
                '    aURL.startsWith("moz-extension://") &&\n'
                '    aURL.split("?")[0].split("#")[0].endsWith("/newtab.html")\n'
                "  ) {\n"
                "    return true;\n"
                "  }\n"
                "  return ("
            )
            if target not in txt:
                raise RuntimeError("Could not locate isBlankPageURL in utilityOverlay.js")
            util_js.write_text(txt.replace(target, replacement, 1), encoding="utf-8", newline="\n")

    urlbar_mjs = gecko_root / "browser/components/urlbar/content/UrlbarInput.mjs"
    if urlbar_mjs.is_file():
        txt = urlbar_mjs.read_text(encoding="utf-8")
        marker = "isZerionNewTabUri"
        if marker not in txt:
            old_block = (
                "      if (\n"
                "        this.window.isInitialPage(uri) &&\n"
                "        lazy.BrowserUIUtils.checkEmptyPageOrigin(\n"
                "          this.window.gBrowser.selectedBrowser,\n"
                "          uri\n"
                "        )\n"
                "      ) {\n"
                '        value = "";\n'
                "      } else {"
            )
            new_block = (
                "      const isZerionNewTabUri =\n"
                '        uri && uri.schemeIs("moz-extension") && uri.filePath === "/newtab.html";\n'
                "      if (\n"
                "        isZerionNewTabUri ||\n"
                "        (this.window.isInitialPage(uri) &&\n"
                "          lazy.BrowserUIUtils.checkEmptyPageOrigin(\n"
                "            this.window.gBrowser.selectedBrowser,\n"
                "            uri\n"
                "          ))\n"
                "      ) {\n"
                '        value = "";\n'
                "      } else {"
            )
            old_valid = (
                "      valid =\n"
                "        !dueToSessionRestore &&\n"
                "        (!this.#canHandleAsBlankPage(uri.spec) ||\n"
                "          lazy.ExtensionUtils.isExtensionUrl(uri) ||\n"
                "          isInitialPageControlledByWebContent);"
            )
            new_valid = (
                "      valid =\n"
                "        !dueToSessionRestore &&\n"
                "        !isZerionNewTabUri &&\n"
                "        (!this.#canHandleAsBlankPage(uri.spec) ||\n"
                "          lazy.ExtensionUtils.isExtensionUrl(uri) ||\n"
                "          isInitialPageControlledByWebContent);"
            )
            old_else = (
                "    } else if (\n"
                "      this.window.isInitialPage(value) &&\n"
                "      lazy.BrowserUIUtils.checkEmptyPageOrigin(\n"
                "        this.window.gBrowser.selectedBrowser\n"
                "      )\n"
                "    ) {\n"
                '      value = "";\n'
                "      valid = true;\n"
                "    }"
            )
            new_else = (
                "    } else if (\n"
                '      (typeof value === "string" &&\n'
                '        value.startsWith("moz-extension://") &&\n'
                '        value.split("?")[0].split("#")[0].endsWith("/newtab.html")) ||\n'
                "      (this.window.isInitialPage(value) &&\n"
                "        lazy.BrowserUIUtils.checkEmptyPageOrigin(\n"
                "          this.window.gBrowser.selectedBrowser\n"
                "        ))\n"
                "    ) {\n"
                '      value = "";\n'
                "      valid = false;\n"
                "    }"
            )
            if old_block not in txt or old_valid not in txt or old_else not in txt:
                raise RuntimeError("Could not locate setURI hooks in UrlbarInput.mjs")
            txt = txt.replace(old_block, new_block, 1)
            txt = txt.replace(old_valid, new_valid, 1)
            txt = txt.replace(old_else, new_else, 1)
            urlbar_mjs.write_text(txt, encoding="utf-8", newline="\n")


def patch_shell_default_browser(gecko_root: Path):
    shell_mjs = gecko_root / "browser/components/shell/ShellService.sys.mjs"
    if not shell_mjs.is_file():
        return
    txt = shell_mjs.read_text(encoding="utf-8")
    marker = "ms-settings:defaultapps?registeredAppUser=Zerion"
    if marker in txt:
        return
    old_block = (
        "  async setDefaultBrowser(forAllUsers) {\n"
        "    // On Windows, our best chance is to set UserChoice, so try that first.\n"
        "    if (\n"
        '      AppConstants.platform == "win" &&\n'
        '      Services.prefs.getBoolPref("browser.shell.setDefaultBrowserUserChoice")\n'
        "    ) {\n"
        "      try {\n"
        "        await this.setAsDefaultUserChoice();\n"
        "        return;\n"
        "      } catch (err) {\n"
        "        lazy.log.warn(\n"
        '          "Error thrown during setAsDefaultUserChoice. Full exception:",\n'
        "          err\n"
        "        );\n"
        "\n"
        "        // intentionally fall through to setting via the non-user choice pathway on error\n"
        "      }\n"
        "    }\n"
        "\n"
        "    this.shellService.setDefaultBrowser(forAllUsers);\n"
        "    this._maybeShowSetDefaultGuidanceNotification();\n"
        "  },"
    )
    new_block = (
        "  async setDefaultBrowser(forAllUsers) {\n"
        '    if (AppConstants.platform == "win") {\n'
        "      try {\n"
        "        const proto = Cc[\n"
        '          "@mozilla.org/uriloader/external-protocol-service;1"\n'
        "        ].getService(Ci.nsIExternalProtocolService);\n"
        "        proto.loadURI(\n"
        "          Services.io.newURI(\n"
        '            "ms-settings:defaultapps?registeredAppUser=Zerion"\n'
        "          )\n"
        "        );\n"
        "        return;\n"
        "      } catch (_) {\n"
        "        try {\n"
        "          const proto = Cc[\n"
        '            "@mozilla.org/uriloader/external-protocol-service;1"\n'
        "          ].getService(Ci.nsIExternalProtocolService);\n"
        '          proto.loadURI(Services.io.newURI("ms-settings:defaultapps"));\n'
        "          return;\n"
        "        } catch (_) {}\n"
        "      }\n"
        "    }\n"
        "    this.shellService.setDefaultBrowser(forAllUsers);\n"
        "    this._maybeShowSetDefaultGuidanceNotification();\n"
        "  },"
    )
    if old_block not in txt:
        raise RuntimeError("Could not locate setDefaultBrowser in ShellService.sys.mjs")
    shell_mjs.write_text(txt.replace(old_block, new_block, 1), encoding="utf-8", newline="\n")


def patch_nsis_installer(gecko_root: Path):
    inst = gecko_root / "browser/installer/windows/nsis/installer.nsi"
    if inst.is_file():
        txt = inst.read_text(encoding="utf-8")
        if "zerion_hooks.nsh" not in txt:
            txt = '!include "zerion_hooks.nsh"\n' + txt
        if "!insertmacro ZerionRegisterVaultHost" not in txt:
            txt = txt.replace("SectionEnd", "  !insertmacro ZerionRegisterVaultHost\nSectionEnd", 1)
        inst.write_text(txt, encoding="utf-8", newline="\n")
    uninst = gecko_root / "browser/installer/windows/nsis/uninstaller.nsi"
    if uninst.is_file():
        txt = uninst.read_text(encoding="utf-8")
        if "zerion_hooks.nsh" not in txt:
            txt = '!include "zerion_hooks.nsh"\n' + txt
        if "!insertmacro ZerionUnregisterVaultHost" not in txt:
            txt = txt.replace("SectionEnd", "  !insertmacro ZerionUnregisterVaultHost\nSectionEnd", 1)
        uninst.write_text(txt, encoding="utf-8", newline="\n")


def main():
    if len(sys.argv) != 2:
        print("Usage: apply_zerion_overlay.py <source-dir>")
        sys.exit(2)
    repo_root = Path(__file__).resolve().parent.parent
    gecko_root = Path(sys.argv[1]).resolve()
    overlay = repo_root / "gecko-overlay"
    if not gecko_root.is_dir():
        raise RuntimeError(f"Target directory does not exist: {gecko_root}")
    copy_tree(overlay, gecko_root)
    shutil.copy2(repo_root / "mozconfig-zerion-win64", gecko_root / ".mozconfig")
    insert_dir_entry(gecko_root / "browser/extensions/moz.build", "zerion-vault")
    patch_themes_jar(gecko_root)
    patch_builtin_themes(gecko_root)
    patch_builtin_addon_startup(gecko_root)
    patch_preferences_native(gecko_root)
    patch_profile_prefs(gecko_root)
    patch_module_ver(gecko_root)
    patch_launcher_registry(gecko_root)
    patch_package_manifest(gecko_root)
    patch_zen_obsidian_css(gecko_root, repo_root)
    replace_mullvad_ui_icons(gecko_root, repo_root)
    scrub_mullvad_help_links(gecko_root)
    scrub_about_and_bookmarks(gecko_root)
    scrub_upstream_ftl_files(gecko_root)
    patch_langpack_branding(gecko_root)
    patch_initial_pages(gecko_root)
    patch_shell_default_browser(gecko_root)
    patch_nsis_installer(gecko_root)
    meta = json.loads((repo_root / "build.json").read_text(encoding="utf-8"))
    print(f"APPLIED Zerion v{meta['version']} final overlay to {gecko_root}")


if __name__ == "__main__":
    main()
