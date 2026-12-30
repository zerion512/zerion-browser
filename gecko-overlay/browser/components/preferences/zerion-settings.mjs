// SPDX-License-Identifier: MPL-2.0
"use strict";

const INITIAL_HASH = (window.location.hash || "").toLowerCase();

const THEME_PREF = "zerion.theme.config";
const THEME_BG_FILE = "zerion-theme-bg.txt";
const MAX_THEME_BG_LEN = 3_500_000;

const THEME_PRESETS = {
  "zerion-dark": {
    preset: "zerion-dark",
    label: "Zerion Dark",
    mode: "dark",
    backdrop: "waves",
    bg1: "#2a3342",
    bg2: "#0d131d",
    bg3: "#05070b",
    accent: "#f1f5f9",
    blur: 10,
    tint: 14,
    shine: 88,
    refraction: 55,
    radius: 22,
    dim: 16,
    chromeCustom: false,
    chromeFrame: "#090d14",
    chromeToolbar: "#111622",
    chromeTab: "#1b2333",
    chromeText: "#f4f6fa"
  },
  "zerion-light": {
    preset: "zerion-light",
    label: "Zerion Light",
    mode: "light",
    backdrop: "waves",
    bg1: "#ffffff",
    bg2: "#cbd6e6",
    bg3: "#e8eef7",
    accent: "#0f172a",
    blur: 12,
    tint: 42,
    shine: 96,
    refraction: 45,
    radius: 22,
    dim: 0,
    chromeCustom: false,
    chromeFrame: "#dde4ef",
    chromeToolbar: "#eef2f9",
    chromeTab: "#ffffff",
    chromeText: "#0f172a"
  },
  "solar-glass": {
    preset: "solar-glass",
    label: "Solar Glass",
    mode: "dark",
    backdrop: "waves",
    bg1: "#e6b557",
    bg2: "#16425b",
    bg3: "#040d17",
    accent: "#f7c86a",
    blur: 8,
    tint: 14,
    shine: 94,
    refraction: 72,
    radius: 24,
    dim: 12,
    chromeCustom: true,
    chromeFrame: "#071522",
    chromeToolbar: "#0d2336",
    chromeTab: "#193a54",
    chromeText: "#f8fafc"
  },
  "liquid-ocean": {
    preset: "liquid-ocean",
    label: "Liquid Ocean",
    mode: "dark",
    backdrop: "split",
    bg1: "#3ab0c9",
    bg2: "#0a4c95",
    bg3: "#031144",
    accent: "#7ce6ff",
    blur: 7,
    tint: 13,
    shine: 96,
    refraction: 76,
    radius: 24,
    dim: 8,
    chromeCustom: true,
    chromeFrame: "#04133e",
    chromeToolbar: "#072059",
    chromeTab: "#0f3a84",
    chromeText: "#f8fafc"
  },
  "aurora": {
    preset: "aurora",
    label: "Aurora",
    mode: "dark",
    backdrop: "waves",
    bg1: "#7c5cff",
    bg2: "#1f93b8",
    bg3: "#0b0d24",
    accent: "#b5a6ff",
    blur: 10,
    tint: 14,
    shine: 90,
    refraction: 64,
    radius: 22,
    dim: 14,
    chromeCustom: true,
    chromeFrame: "#0b0e24",
    chromeToolbar: "#131736",
    chromeTab: "#212754",
    chromeText: "#f8fafc"
  },
  "rose-quartz": {
    preset: "rose-quartz",
    label: "Rose Quartz",
    mode: "light",
    backdrop: "waves",
    bg1: "#f9c6d8",
    bg2: "#d8dff2",
    bg3: "#f7f3f6",
    accent: "#9f3b62",
    blur: 11,
    tint: 40,
    shine: 96,
    refraction: 48,
    radius: 24,
    dim: 0,
    chromeCustom: true,
    chromeFrame: "#ebe4ec",
    chromeToolbar: "#f6f0f5",
    chromeTab: "#ffffff",
    chromeText: "#231924"
  },
  "ember": {
    preset: "ember",
    label: "Ember",
    mode: "dark",
    backdrop: "waves",
    bg1: "#e87a38",
    bg2: "#6b231b",
    bg3: "#12090a",
    accent: "#ffad70",
    blur: 9,
    tint: 14,
    shine: 92,
    refraction: 66,
    radius: 22,
    dim: 14,
    chromeCustom: true,
    chromeFrame: "#140a0a",
    chromeToolbar: "#241212",
    chromeTab: "#3b1d1b",
    chromeText: "#fff7f2"
  },
  "glacier": {
    preset: "glacier",
    label: "Glacier",
    mode: "light",
    backdrop: "split",
    bg1: "#8bc5e8",
    bg2: "#d4e6f5",
    bg3: "#f2f7fc",
    accent: "#0e4f78",
    blur: 10,
    tint: 38,
    shine: 96,
    refraction: 52,
    radius: 24,
    dim: 0,
    chromeCustom: true,
    chromeFrame: "#d8e6f2",
    chromeToolbar: "#eaf2f9",
    chromeTab: "#ffffff",
    chromeText: "#0e2235"
  }
};

const STRINGS = {
  en: {
    navVault: "Password Vault",
    title: "Password Vault",
    subtitleLocked: "Encrypted on this device.",
    subtitleNoVault: "Create a vault or start a RAM session.",
    subtitleUnlocked: "Unlocked",
    hostUnavailable: "Vault service unavailable.",
    lock: "Lock",
    passphrase: "Passphrase",
    usbKey: "USB key",
    unlock: "Unlock",
    create: "Create",
    ramOnly: "RAM only",
    savedLogins: "Saved logins",
    search: "Search",
    noMatch: "No match.",
    noLogins: "No logins yet.",
    untitled: "Untitled",
    copy: "Copy",
    pwCopied: "Copied.",
    totpCopied: "2FA copied.",
    del: "Delete",
    entryRemoved: "Removed.",
    addLogin: "Add login",
    site: "Site",
    user: "User",
    password: "Password",
    totpSecret: "2FA secret",
    save: "Save",
    generate: "Generate",
    show: "Show",
    hide: "Hide",
    enterSite: "Enter a site first.",
    saved: "Saved.",
    tools: "Generator & audit",
    generatedOut: "Generated secret",
    gen24: "24 chars",
    gen6w: "6 words",
    audit: "Audit",
    wipe: "Wipe",
    wiped: "Clipboard cleared.",
    score: "Score",
    total: "Total",
    weak: "Weak",
    reused: "Reused",
    common: "Common",
    no2fa: "No 2FA",
    stale: "Stale",
    updaterKey: "Ed25519 + SHA-256",
    updaterKeyMissing: "Signing key not set",
    updaterLoading: "Loading...",
    updaterUpToDate: "Up to date.",
    updaterChecking: "Checking...",
    updaterDownloading: "Requesting administrator permission & downloading...",
    updaterReady: "ready. Restart to apply.",
    updaterAvailable: "available (verified).",
    updaterVerified: "verified.",
    autoCheck: "Auto-check",
    autoDownload: "Auto-download",
    checkBtn: "Check",
    downloadBtn: "Download",
    restartBtn: "Restart",
    rollbackBtn: "Rollback",
    restarting: "Restarting...",
    rollingBack: "Restoring previous version...",
    twoFaEnabled: "2FA",
    ramLabel: "RAM",
    tpmLabel: "TPM",
    studioTitle: "Theme Studio",
    studioSub: "Presets & full custom Liquid Glass.",
    presets: "Presets",
    previewLabel: "Liquid Glass",
    baseMode: "Mode",
    modeDark: "Dark",
    modeLight: "Light",
    backdrop: "Backdrop",
    bdWaves: "Waves",
    bdSplit: "Split",
    bdOrbs: "Orbs",
    bdSolid: "Solid",
    bdImage: "Image",
    uploadBg: "Upload image",
    clearBg: "Clear",
    color1: "Color 1",
    color2: "Color 2",
    color3: "Color 3",
    accent: "Accent",
    blur: "Blur",
    tint: "Glass tint",
    shine: "Edge shine",
    refraction: "Refraction",
    radius: "Radius",
    dim: "Dim",
    chromeColors: "Custom browser bar",
    chromeFrame: "Frame",
    chromeToolbar: "Toolbar",
    chromeTab: "Tab",
    chromeText: "Text",
    applyBtn: "Apply",
    exportBtn: "Export",
    importBtn: "Import",
    resetBtn: "Reset",
    themeSaved: "Applied.",
    themeExported: "Theme exported.",
    themeImported: "Theme imported.",
    themeInvalid: "Invalid theme file.",
    bgSaved: "Image saved.",
    bgTooBig: "Image invalid or too large.",
    defaultBrowserTitle: "Make Zerion your default browser?",
    defaultBrowserSubNotDefault: "Opens Windows Settings so you can select Zerion.",
    defaultBrowserSubDefault: "Zerion is your default browser.",
    defaultBrowserBtn: "Set as default",
    defaultBrowserActive: "Default active",
    tabLogins: "Logins",
    tabSecurity: "Security & USB",
    tabBackup: "Backup",
    tabTools: "Tools",
    pendingSaveTitle: "Do you want to save this password?",
    pendingUpdateTitle: "Update saved password?",
    pendingUnlockHint: "To save this password, please open your vault.",
    pendingMissingHint: "To save this password, please create a vault first.",
    overviewStorage: "Storage",
    overviewEncrypted: "AES / Argon2id",
    overviewRam: "RAM only",
    overviewUsb: "USB Key",
    overviewBound: "Bound",
    overviewUnbound: "Not bound",
    overview2fa: "2FA Protected",
    usbStep1: "1. Plug in USB drive",
    usbStep2: "2. Create key file (zerion.key)",
    usbStep3: "3. Protect vault with USB key",
    usbBackupNote: "Keep a backup copy of zerion.key. Without both zerion.key and your passphrase, the vault cannot be opened.",
    usbConfirmPass: "Confirm passphrase",
    confirmDelete: "Confirm?",
    veryStrongLbl: "Very strong",
    createHint: "Choose a strong master passphrase (at least 8 characters).",
    updateBtn: "Update",
    dismissBtn: "Dismiss",
    newLoginBtn: "+ New",
    editLoginTitle: "Edit login",
    urlLabel: "URL",
    categoryLabel: "Category",
    notesLabel: "Notes",
    favoriteLabel: "Favorite",
    allCategories: "All",
    favOnly: "Favorites",
    userBtn: "User",
    pwBtn: "PW",
    userCopied: "Username copied.",
    editBtn: "Edit",
    cancelBtn: "Cancel",
    strongLbl: "Strong",
    fairLbl: "Fair",
    weakLbl: "Weak",
    reusedLbl: "Reused",
    commonLbl: "Common",
    usbCardTitle: "USB hardware key",
    usbBound: "Vault bound to USB",
    usbNotBound: "Not bound to USB",
    usbRamWarn: "Save a vault first to bind a USB key.",
    usbNoDrive: "No USB drive detected.",
    usbKeyReady: "zerion.key ready",
    usbNoKey: "No key yet",
    usbRemovable: "Removable",
    usbExternal: "USB drive",
    usbRefresh: "Refresh",
    usbCreateKey: "Create USB key",
    usbKeyCreated: "USB key created.",
    usbOverwrite: "Replace existing key",
    usbBindBtn: "Bind Vault to USB",
    usbUnbindBtn: "Remove USB binding",
    usbBoundOk: "Vault bound to USB key.",
    usbUnboundOk: "USB binding removed.",
    usbPassPlaceholder: "Master passphrase (min 8 chars)",
    usbNeedKeyFirst: "Create a USB key on your drive first.",
    rekeyTitle: "Master passphrase",
    newPass: "New passphrase",
    confirmPass: "Confirm passphrase",
    keepUsb: "Keep USB key binding",
    rekeyBtn: "Change passphrase",
    rekeyOk: "Passphrase updated.",
    passMismatch: "Passphrases do not match.",
    settingsTitle: "Vault settings",
    autoLockMin: "Auto-lock (minutes, 0 = never)",
    clipSecs: "Clipboard clear (seconds)",
    saveSettings: "Save settings",
    settingsSaved: "Settings saved.",
    neverTitle: "Never-save websites",
    neverEmpty: "No blocked websites.",
    removeBtn: "Remove",
    backupExportTitle: "Encrypted backup export",
    backupImportTitle: "Encrypted backup import",
    backupPass: "Backup passphrase (min 8 chars)",
    exportBackup: "Export backup",
    importBackup: "Import backup",
    backupExported: "Backup downloaded.",
    backupImported: "Imported",
    csvTitle: "Import CSV",
    csvSub: "Supports Chrome, Firefox, Bitwarden, KeePass.",
    csvOverwrite: "Overwrite matching logins",
    importCsv: "Import CSV",
    csvDone: "CSV imported",
    lenLabel: "Length",
    copyOut: "Copy",
    passShortErr: "Use at least 8 characters."
  },
  de: {
    navVault: "Passwort-Tresor",
    title: "Passwort-Tresor",
    subtitleLocked: "Lokal verschlüsselt.",
    subtitleNoVault: "Tresor erstellen oder Nur-RAM starten.",
    subtitleUnlocked: "Offen",
    hostUnavailable: "Tresor-Dienst nicht erreichbar.",
    lock: "Sperren",
    passphrase: "Passwort",
    usbKey: "USB-Key",
    unlock: "Öffnen",
    create: "Erstellen",
    ramOnly: "Nur RAM",
    savedLogins: "Logins",
    search: "Suchen",
    noMatch: "Nichts gefunden.",
    noLogins: "Noch leer.",
    untitled: "Ohne Namen",
    copy: "Kopieren",
    pwCopied: "Kopiert.",
    totpCopied: "2FA kopiert.",
    del: "Löschen",
    entryRemoved: "Gelöscht.",
    addLogin: "Login hinzufügen",
    site: "Seite",
    user: "Benutzer",
    password: "Passwort",
    totpSecret: "2FA-Code",
    save: "Speichern",
    generate: "Generieren",
    show: "Zeigen",
    hide: "Verbergen",
    enterSite: "Erst eine Seite eingeben.",
    saved: "Gespeichert.",
    tools: "Generator & Prüfung",
    generatedOut: "Erzeugtes Passwort",
    gen24: "24 Zeichen",
    gen6w: "6 Wörter",
    audit: "Prüfen",
    wipe: "Leeren",
    wiped: "Zwischenablage geleert.",
    score: "Wert",
    total: "Gesamt",
    weak: "Schwach",
    reused: "Doppelt",
    common: "Häufig",
    no2fa: "Ohne 2FA",
    stale: "Alt",
    updaterKey: "Ed25519 + SHA-256",
    updaterKeyMissing: "Signaturschlüssel fehlt",
    updaterLoading: "Lädt...",
    updaterUpToDate: "Aktuell.",
    updaterChecking: "Prüft...",
    updaterDownloading: "Fordert Admin-Rechte an & lädt herunter...",
    updaterReady: "bereit. Neu starten.",
    updaterAvailable: "verfügbar (geprüft).",
    updaterVerified: "geprüft.",
    autoCheck: "Auto-Prüfung",
    autoDownload: "Auto-Download",
    checkBtn: "Prüfen",
    downloadBtn: "Laden",
    restartBtn: "Neu starten",
    rollbackBtn: "Zurück",
    restarting: "Startet neu...",
    rollingBack: "Stellt vorherige Version her...",
    twoFaEnabled: "2FA",
    ramLabel: "RAM",
    tpmLabel: "TPM",
    studioTitle: "Theme-Studio",
    studioSub: "Vorlagen & eigenes Liquid Glass.",
    presets: "Vorlagen",
    previewLabel: "Liquid Glass",
    baseMode: "Modus",
    modeDark: "Dunkel",
    modeLight: "Hell",
    backdrop: "Hintergrund",
    bdWaves: "Wellen",
    bdSplit: "Geteilt",
    bdOrbs: "Lichter",
    bdSolid: "Verlauf",
    bdImage: "Bild",
    uploadBg: "Bild laden",
    clearBg: "Leeren",
    color1: "Farbe 1",
    color2: "Farbe 2",
    color3: "Farbe 3",
    accent: "Akzent",
    blur: "Unschärfe",
    tint: "Tönung",
    shine: "Lichtkante",
    refraction: "Brechung",
    radius: "Rundung",
    dim: "Abdunkeln",
    chromeColors: "Eigene Browser-Leisten",
    chromeFrame: "Rahmen",
    chromeToolbar: "Leiste",
    chromeTab: "Tab",
    chromeText: "Text",
    applyBtn: "Anwenden",
    exportBtn: "Export",
    importBtn: "Import",
    resetBtn: "Standard",
    themeSaved: "Aktiv.",
    themeExported: "Theme exportiert.",
    themeImported: "Theme importiert.",
    themeInvalid: "Ungültige Theme-Datei.",
    bgSaved: "Bild gespeichert.",
    bgTooBig: "Bild ungültig oder zu groß.",
    defaultBrowserTitle: "Möchtest du Zerion als Standardbrowser festlegen?",
    defaultBrowserSubNotDefault: "Öffnet die Windows-Einstellungen, damit du Zerion auswählen kannst.",
    defaultBrowserSubDefault: "Zerion ist dein Standardbrowser.",
    defaultBrowserBtn: "Als Standard festlegen",
    defaultBrowserActive: "Standard aktiv",
    tabLogins: "Logins",
    tabSecurity: "Sicherheit & USB",
    tabBackup: "Backup",
    tabTools: "Werkzeuge",
    pendingSaveTitle: "Möchtest du dieses Passwort speichern?",
    pendingUpdateTitle: "Gespeichertes Passwort aktualisieren?",
    pendingUnlockHint: "Bitte öffne deinen Tresor, um dieses Passwort zu speichern.",
    pendingMissingHint: "Bitte erstelle zuerst einen Tresor, um dieses Passwort zu speichern.",
    overviewStorage: "Speicher",
    overviewEncrypted: "AES / Argon2id",
    overviewRam: "Nur RAM",
    overviewUsb: "USB-Key",
    overviewBound: "Gebunden",
    overviewUnbound: "Nicht gebunden",
    overview2fa: "2FA geschützt",
    usbStep1: "1. USB-Stick einstecken",
    usbStep2: "2. Schlüsseldatei erstellen (zerion.key)",
    usbStep3: "3. Tresor an USB-Key binden",
    usbBackupNote: "Bewahre eine Kopie von zerion.key sicher auf. Ohne zerion.key und dein Passwort lässt sich der Tresor nicht öffnen.",
    usbConfirmPass: "Passwort bestätigen",
    confirmDelete: "Sicher?",
    veryStrongLbl: "Sehr stark",
    createHint: "Wähle ein starkes Master-Passwort (mind. 8 Zeichen).",
    updateBtn: "Aktualisieren",
    dismissBtn: "Schließen",
    newLoginBtn: "+ Neu",
    editLoginTitle: "Login bearbeiten",
    urlLabel: "URL",
    categoryLabel: "Kategorie",
    notesLabel: "Notizen",
    favoriteLabel: "Favorit",
    allCategories: "Alle",
    favOnly: "Favoriten",
    userBtn: "User",
    pwBtn: "PW",
    userCopied: "Benutzername kopiert.",
    editBtn: "Bearbeiten",
    cancelBtn: "Abbrechen",
    strongLbl: "Stark",
    fairLbl: "Mittel",
    weakLbl: "Schwach",
    reusedLbl: "Doppelt",
    commonLbl: "Häufig",
    usbCardTitle: "USB-Hardware-Key",
    usbBound: "Tresor mit USB verknüpft",
    usbNotBound: "Nicht mit USB verknüpft",
    usbRamWarn: "Für USB-Bindung erst einen Tresor speichern.",
    usbNoDrive: "Kein USB-Stick erkannt.",
    usbKeyReady: "zerion.key bereit",
    usbNoKey: "Noch kein Key",
    usbRemovable: "Wechseldatenträger",
    usbExternal: "USB-Laufwerk",
    usbRefresh: "Aktualisieren",
    usbCreateKey: "USB-Key erstellen",
    usbKeyCreated: "USB-Key erstellt.",
    usbOverwrite: "Vorhandenen Key ersetzen",
    usbBindBtn: "Tresor an USB binden",
    usbUnbindBtn: "USB-Bindung lösen",
    usbBoundOk: "Tresor an USB-Key gebunden.",
    usbUnboundOk: "USB-Bindung gelöst.",
    usbPassPlaceholder: "Master-Passwort (mind. 8 Zeichen)",
    usbNeedKeyFirst: "Erstelle zuerst einen USB-Key auf deinem Stick.",
    rekeyTitle: "Master-Passwort ändern",
    newPass: "Neues Passwort",
    confirmPass: "Passwort bestätigen",
    keepUsb: "USB-Key-Bindung behalten",
    rekeyBtn: "Passwort ändern",
    rekeyOk: "Passwort aktualisiert.",
    passMismatch: "Passwörter stimmen nicht überein.",
    settingsTitle: "Tresor-Einstellungen",
    autoLockMin: "Auto-Sperre (Minuten, 0 = nie)",
    clipSecs: "Zwischenablage leeren (Sekunden)",
    saveSettings: "Speichern",
    settingsSaved: "Gespeichert.",
    neverTitle: "Nie speichern",
    neverEmpty: "Keine gesperrten Seiten.",
    removeBtn: "Entfernen",
    backupExportTitle: "Verschlüsseltes Backup exportieren",
    backupImportTitle: "Verschlüsseltes Backup importieren",
    backupPass: "Backup-Passwort (mind. 8 Zeichen)",
    exportBackup: "Backup exportieren",
    importBackup: "Backup importieren",
    backupExported: "Backup gespeichert.",
    backupImported: "Importiert",
    csvTitle: "CSV importieren",
    csvSub: "Chrome, Firefox, Bitwarden, KeePass.",
    csvOverwrite: "Vorhandene Logins überschreiben",
    importCsv: "CSV importieren",
    csvDone: "CSV importiert",
    lenLabel: "Länge",
    copyOut: "Kopieren",
    passShortErr: "Mindestens 8 Zeichen eingeben."
  }
};

function currentLang() {
  const raw = String(Services.locale.appLocaleAsBCP47 || "en").toLowerCase();
  return raw.startsWith("de") ? "de" : "en";
}

function t(key) {
  const lang = currentLang();
  return (STRINGS[lang] && STRINGS[lang][key]) || STRINGS.en[key] || key;
}

const HEX_RE = /^#[0-9a-fA-F]{6}$/;

function clampNum(val, min, max, fb) {
  const n = Number(val);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fb;
}

function safeHex(val, fb) {
  return typeof val === "string" && HEX_RE.test(val) ? val : fb;
}

function hexRgba(hex, alpha) {
  const c = safeHex(hex, "#0f172a").slice(1);
  return `rgba(${parseInt(c.slice(0, 2), 16)}, ${parseInt(c.slice(2, 4), 16)}, ${parseInt(c.slice(4, 6), 16)}, ${Number(alpha).toFixed(3)})`;
}

function sanitizeTheme(raw) {
  const base = raw && raw.preset && THEME_PRESETS[raw.preset] ? THEME_PRESETS[raw.preset] : THEME_PRESETS["zerion-dark"];
  const s = raw && typeof raw === "object" ? raw : {};
  const allowedBd = new Set(["waves", "split", "orbs", "solid", "image"]);
  return {
    preset: typeof s.preset === "string" ? s.preset : base.preset,
    mode: s.mode === "light" ? "light" : "dark",
    backdrop: allowedBd.has(s.backdrop) ? s.backdrop : base.backdrop,
    bg1: safeHex(s.bg1, base.bg1),
    bg2: safeHex(s.bg2, base.bg2),
    bg3: safeHex(s.bg3, base.bg3),
    accent: safeHex(s.accent, base.accent),
    blur: clampNum(s.blur, 0, 36, base.blur),
    tint: clampNum(s.tint, 0, 65, base.tint),
    shine: clampNum(s.shine, 0, 100, base.shine),
    refraction: clampNum(s.refraction, 0, 100, base.refraction),
    radius: clampNum(s.radius, 6, 32, base.radius),
    dim: clampNum(s.dim, 0, 75, base.dim),
    chromeCustom: Boolean(s.chromeCustom),
    chromeFrame: safeHex(s.chromeFrame, base.chromeFrame),
    chromeToolbar: safeHex(s.chromeToolbar, base.chromeToolbar),
    chromeTab: safeHex(s.chromeTab, base.chromeTab),
    chromeText: safeHex(s.chromeText, base.chromeText)
  };
}

function readStoredTheme() {
  try {
    const raw = Services.prefs.getStringPref(THEME_PREF, "");
    if (raw) {
      return sanitizeTheme(JSON.parse(raw));
    }
  } catch (_) {}
  const active = Services.prefs.getStringPref("extensions.activeThemeID", "zerion-obsidian@zerion.local");
  return sanitizeTheme(active === "zerion-light@zerion.local" ? THEME_PRESETS["zerion-light"] : THEME_PRESETS["zerion-dark"]);
}

async function readStoredBg() {
  try {
    const p = PathUtils.join(PathUtils.profileDir, THEME_BG_FILE);
    if (await IOUtils.exists(p)) {
      const txt = await IOUtils.readUTF8(p);
      if (txt && txt.startsWith("data:image/")) {
        return txt;
      }
    }
  } catch (_) {}
  return "";
}

async function writeStoredBg(dataUrl) {
  const p = PathUtils.join(PathUtils.profileDir, THEME_BG_FILE);
  if (!dataUrl) {
    try {
      if (await IOUtils.exists(p)) {
        await IOUtils.remove(p);
      }
    } catch (_) {}
    return "";
  }
  if (!String(dataUrl).startsWith("data:image/") || String(dataUrl).length > MAX_THEME_BG_LEN) {
    throw new Error(t("bgTooBig"));
  }
  await IOUtils.writeUTF8(p, String(dataUrl));
  return String(dataUrl);
}

function svgEl(tag, attrs = {}) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    n.setAttribute(k, String(v));
  }
  return n;
}

const SAFE_IMG_DATA_RE = /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/;

function createBackdropNode(cfg, bgDataUrl, idPrefix, fixedPos) {
  const wrap = h("div", fixedPos ? { id: "zerion-theme-backdrop", "aria-hidden": "true" } : { className: "zt-preview-bg" });
  wrap.style.cssText = fixedPos
    ? `position:fixed;inset:0;z-index:0;overflow:hidden;pointer-events:none;background:${cfg.bg3};`
    : `position:absolute;inset:0;overflow:hidden;pointer-events:none;background:${cfg.bg3};`;

  if (cfg.backdrop === "image" && bgDataUrl && SAFE_IMG_DATA_RE.test(bgDataUrl)) {
    const img = h("div");
    img.style.cssText = `position:absolute;inset:0;background-image:url("${bgDataUrl}");background-size:cover;background-position:center;`;
    wrap.appendChild(img);
  } else if (cfg.backdrop === "solid") {
    wrap.style.background = `linear-gradient(155deg, ${cfg.bg1} 0%, ${cfg.bg2} 55%, ${cfg.bg3} 100%)`;
  } else if (cfg.backdrop === "orbs") {
    wrap.style.background =
      `radial-gradient(62% 58% at 24% 26%, ${cfg.bg1} 0%, transparent 68%),` +
      `radial-gradient(58% 54% at 78% 72%, ${cfg.bg2} 0%, transparent 70%),` +
      `radial-gradient(50% 45% at 58% 18%, ${hexRgba(cfg.accent, 0.34)} 0%, transparent 66%),` +
      cfg.bg3;
  } else if (cfg.backdrop === "split") {
    const s = svgEl("svg", { viewBox: "0 0 1000 600", preserveAspectRatio: "none" });
    s.style.cssText = "position:absolute;inset:0;width:100%;height:100%;";
    const defs = svgEl("defs");
    const gl = svgEl("linearGradient", { id: idPrefix + "-sl", x1: "0", y1: "0", x2: "0.9", y2: "1" });
    gl.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg1 }));
    gl.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg2 }));
    const gr = svgEl("linearGradient", { id: idPrefix + "-sr", x1: "0", y1: "0", x2: "1", y2: "1" });
    gr.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg3 }));
    gr.appendChild(svgEl("stop", { offset: "72%", "stop-color": cfg.bg2 }));
    gr.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg1 }));
    defs.appendChild(gl);
    defs.appendChild(gr);
    s.appendChild(defs);
    s.appendChild(svgEl("rect", { x: "0", y: "0", width: "500", height: "600", fill: `url(#${idPrefix}-sl)` }));
    s.appendChild(svgEl("rect", { x: "500", y: "0", width: "500", height: "600", fill: `url(#${idPrefix}-sr)` }));
    wrap.appendChild(s);
  } else {
    const s = svgEl("svg", { viewBox: "0 0 1000 600", preserveAspectRatio: "none" });
    s.style.cssText = "position:absolute;inset:0;width:100%;height:100%;";
    const defs = svgEl("defs");
    const gm = svgEl("linearGradient", { id: idPrefix + "-wm", x1: "0", y1: "0", x2: "1", y2: "1" });
    gm.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg2 }));
    gm.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg3 }));
    const ga = svgEl("radialGradient", { id: idPrefix + "-wa", cx: "46%", cy: "24%", r: "64%" });
    ga.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg1 }));
    ga.appendChild(svgEl("stop", { offset: "46%", "stop-color": cfg.bg2 }));
    ga.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg3 }));
    defs.appendChild(gm);
    defs.appendChild(ga);
    s.appendChild(defs);
    s.appendChild(svgEl("rect", { width: "1000", height: "600", fill: `url(#${idPrefix}-wm)` }));
    s.appendChild(svgEl("circle", { cx: "360", cy: "110", r: "480", fill: `url(#${idPrefix}-wa)` }));
    s.appendChild(svgEl("path", { d: "M390,600 C435,345 640,210 1000,175 L1000,600 Z", fill: cfg.bg3 }));
    s.appendChild(svgEl("path", { d: "M0,455 C240,395 450,490 690,600 L0,600 Z", fill: cfg.bg2, opacity: "0.42" }));
    wrap.appendChild(s);
  }

  if (cfg.dim > 0) {
    const d = h("div");
    d.style.cssText = `position:absolute;inset:0;background:${cfg.mode === "light" ? `rgba(255,255,255,${(cfg.dim / 100).toFixed(2)})` : `rgba(3,6,12,${(cfg.dim / 100).toFixed(2)})`};`;
    wrap.appendChild(d);
  }
  return wrap;
}

function ensurePrefsSvgDefs(cfg) {
  const scale = Math.round((cfg.refraction / 100) * 24);
  let svg = document.getElementById("zerion-lg-svg-defs");
  if (!svg) {
    svg = svgEl("svg", { id: "zerion-lg-svg-defs", width: "0", height: "0" });
    svg.style.cssText = "position:absolute;pointer-events:none;width:0;height:0;";
    const defs = svgEl("defs");
    const filter = svgEl("filter", { id: "zerion-lg-refract", x: "-10%", y: "-10%", width: "120%", height: "120%", "color-interpolation-filters": "sRGB" });
    filter.appendChild(svgEl("feTurbulence", { type: "fractalNoise", baseFrequency: "0.011 0.011", numOctaves: "2", seed: "7", result: "noise" }));
    filter.appendChild(svgEl("feGaussianBlur", { in: "noise", stdDeviation: "2.4", result: "smooth" }));
    filter.appendChild(svgEl("feDisplacementMap", { id: "zerion-lg-disp", in: "SourceGraphic", in2: "smooth", scale: String(scale), xChannelSelector: "R", yChannelSelector: "G" }));
    defs.appendChild(filter);
    svg.appendChild(defs);
    document.body.prepend(svg);
  } else {
    const disp = document.getElementById("zerion-lg-disp");
    if (disp) {
      disp.setAttribute("scale", String(scale));
    }
  }
}

function applyThemeToPrefs(rawCfg, bgDataUrl) {
  const cfg = sanitizeTheme(rawCfg);
  const root = document.documentElement;
  const isLight = cfg.mode === "light";
  const s = cfg.shine / 100;
  const tt = cfg.tint / 100;

  root.dataset.zerionMode = cfg.mode;
  root.style.setProperty("--zv-bg1", cfg.bg1);
  root.style.setProperty("--zv-bg2", cfg.bg2);
  root.style.setProperty("--zv-bg3", cfg.bg3);
  root.style.setProperty("--zv-accent", cfg.accent);
  root.style.setProperty("--zv-blur", cfg.blur + "px");
  root.style.setProperty("--zv-radius", cfg.radius + "px");
  root.style.setProperty("--zv-fg", isLight ? "#0f172a" : "#ffffff");
  root.style.setProperty("--zv-muted", isLight ? "rgba(15, 23, 42, 0.62)" : "rgba(255, 255, 255, 0.66)");
  root.style.setProperty("--zv-fill-top", isLight ? hexRgba("#ffffff", Math.min(0.88, tt + 0.24)) : hexRgba("#ffffff", Math.min(0.45, tt + 0.08)));
  root.style.setProperty("--zv-fill-mid", isLight ? hexRgba("#ffffff", Math.max(0.24, tt * 0.72)) : hexRgba("#ffffff", Math.max(0.04, tt * 0.42)));
  root.style.setProperty("--zv-fill-bot", isLight ? hexRgba("#eef3fa", Math.min(0.76, tt + 0.14)) : hexRgba("#ffffff", Math.min(0.28, tt * 0.80)));
  root.style.setProperty("--zv-fill-hover", isLight ? hexRgba("#ffffff", Math.min(0.92, tt + 0.30)) : hexRgba("#ffffff", Math.min(0.42, tt + 0.12)));
  root.style.setProperty("--zv-input", isLight ? hexRgba("#ffffff", 0.56) : hexRgba("#000000", 0.24));
  root.style.setProperty("--zv-rim-a", hexRgba("#ffffff", Math.min(1, s * (isLight ? 1 : 0.96))));
  root.style.setProperty("--zv-rim-b", hexRgba("#ffffff", Math.min(0.9, s * (isLight ? 0.52 : 0.24))));
  root.style.setProperty("--zv-rim-c", hexRgba("#ffffff", Math.min(0.4, s * (isLight ? 0.22 : 0.05))));
  root.style.setProperty("--zv-rim-d", hexRgba("#ffffff", Math.min(0.92, s * (isLight ? 0.78 : 0.58))));
  root.style.setProperty("--zv-in-top", hexRgba("#ffffff", Math.min(0.95, s * (isLight ? 0.96 : 0.52))));
  root.style.setProperty("--zv-in-bot", hexRgba("#ffffff", Math.min(0.65, s * (isLight ? 0.55 : 0.22))));
  root.style.setProperty("--zv-shadow", isLight ? "0 14px 36px rgba(15, 23, 42, 0.12)" : "0 16px 40px rgba(0, 0, 0, 0.34)");
  root.style.setProperty("--zv-danger", isLight ? "#b91c1c" : "#fecaca");
  root.style.setProperty("--zv-danger-border", isLight ? "rgba(220, 38, 38, 0.36)" : "rgba(252, 165, 165, 0.45)");
  root.style.setProperty("--zv-filter", (cfg.refraction > 0 ? "url(#zerion-lg-refract) " : "") + `blur(${cfg.blur}px) saturate(175%) brightness(${isLight ? 1.04 : 1.07})`);

  if (document.body) {
    ensurePrefsSvgDefs(cfg);
    const old = document.getElementById("zerion-theme-backdrop");
    const next = createBackdropNode(cfg, bgDataUrl, "ztp", true);
    if (old) {
      old.replaceWith(next);
    } else {
      document.body.prepend(next);
    }
  }
}

let ignoringSelfTheme = false;

async function saveAndBroadcastTheme(cfg) {
  const clean = sanitizeTheme(cfg);
  try {
    if (Services.prefs.prefIsLocked(THEME_PREF)) {
      Services.prefs.unlockPref(THEME_PREF);
    }
    Services.prefs.setStringPref(THEME_PREF, JSON.stringify(clean));
    if (clean.mode === "light") {
      Services.prefs.setIntPref("ui.systemUsesDarkTheme", 0);
      Services.prefs.setIntPref("layout.css.prefers-color-scheme.content-override", 1);
    } else {
      Services.prefs.setIntPref("ui.systemUsesDarkTheme", 1);
      Services.prefs.setIntPref("layout.css.prefers-color-scheme.content-override", 0);
    }
  } catch (_) {}
  try {
    const { AddonManager } = ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
    if (clean.preset === "zerion-light" || clean.preset === "zerion-dark") {
      const targetId = clean.preset === "zerion-light" ? "zerion-light@zerion.local" : "zerion-obsidian@zerion.local";
      const ad = await AddonManager.getAddonByID(targetId);
      if (ad && !ad.isActive) {
        await ad.enable();
      }
    }
  } catch (_) {}
  ignoringSelfTheme = true;
  try {
    Services.obs.notifyObservers({ wrappedJSObject: { config: clean } }, "zerion-theme-changed");
  } finally {
    ignoringSelfTheme = false;
  }
  return clean;
}

let bridgeSeq = 0;
let mountTimer = null;
let directSeq = 0;
let directVaultState = null;
let directVaultQueue = Promise.resolve();

function isTransportError(err) {
  const raw = err && err.message ? String(err.message) : String(err || "");
  if (raw === t("hostUnavailable") || raw === "BRIDGE_NOT_READY") {
    return true;
  }
  return /file closed|end_of_file|eof|invalid process id|broken pipe|pipe closed|unexpected end of json|disconnected|host unavailable/i.test(raw);
}

function friendlyError(err) {
  const raw = err && err.message ? String(err.message) : String(err || "");
  if (!raw || isTransportError(err)) {
    return t("hostUnavailable");
  }
  return raw;
}

function killDirectVaultHost() {
  const prev = directVaultState;
  directVaultState = null;
  if (prev && prev.proc) {
    try { prev.proc.kill(); } catch (_) {}
  }
}

function resolveHostExe(name) {
  try {
    const gre = Services.dirsvc.get("GreD", Ci.nsIFile);
    const f = gre.clone();
    f.append(name);
    if (f.exists()) {
      return f.path;
    }
  } catch (_) {}
  return "";
}

async function readFramedJson(stdout) {
  const header = new Uint8Array(4);
  let filled = 0;
  while (filled < 4) {
    const buf = await stdout.read(4 - filled);
    if (!buf || !buf.byteLength) {
      throw new Error(t("hostUnavailable"));
    }
    const view = new Uint8Array(buf);
    header.set(view, filled);
    filled += view.byteLength;
  }
  const len = new DataView(header.buffer).getUint32(0, true);
  if (len === 0 || len > 4 * 1024 * 1024) {
    throw new Error(t("hostUnavailable"));
  }
  const body = new Uint8Array(len);
  let got = 0;
  while (got < len) {
    const chunk = await stdout.read(len - got);
    if (!chunk || !chunk.byteLength) {
      throw new Error(t("hostUnavailable"));
    }
    const v = new Uint8Array(chunk);
    body.set(v, got);
    got += v.byteLength;
  }
  return JSON.parse(new TextDecoder("utf-8").decode(body));
}

function encodeFramedJson(obj) {
  const data = new TextEncoder("utf-8").encode(JSON.stringify(obj));
  const out = new Uint8Array(4 + data.byteLength);
  new DataView(out.buffer).setUint32(0, data.byteLength, true);
  out.set(data, 4);
  return out.buffer;
}

async function ensureDirectVaultHost() {
  if (directVaultState && directVaultState.proc) {
    return directVaultState;
  }
  const exePath = resolveHostExe("zerion-vault-host.exe");
  if (!exePath) {
    throw new Error(t("hostUnavailable"));
  }
  const { Subprocess } = ChromeUtils.importESModule("resource://gre/modules/Subprocess.sys.mjs");
  const proc = await Subprocess.call({ command: exePath, arguments: [], stderr: "ignore" });
  directVaultState = { proc };
  return directVaultState;
}

async function callDirectNative(exeName, cmd, payload, persistent) {
  const id = "dir-" + (++directSeq);
  if (!persistent) {
    const exePath = resolveHostExe(exeName);
    if (!exePath) {
      throw new Error(t("hostUnavailable"));
    }
    const { Subprocess } = ChromeUtils.importESModule("resource://gre/modules/Subprocess.sys.mjs");
    const proc = await Subprocess.call({ command: exePath, arguments: [], stderr: "ignore" });
    try {
      await proc.stdin.write(encodeFramedJson({ id, cmd, payload }));
      const msg = await readFramedJson(proc.stdout);
      try { await proc.stdin.close(); } catch (_) {}
      if (msg && msg.ok) {
        return msg.data;
      }
      throw new Error((msg && msg.error) || "Operation failed");
    } catch (e) {
      throw new Error(friendlyError(e));
    } finally {
      try { proc.kill(); } catch (_) {}
    }
  }
  const runOnce = async () => {
    const st = await ensureDirectVaultHost();
    let msg;
    try {
      await st.proc.stdin.write(encodeFramedJson({ id, cmd, payload }));
      msg = await readFramedJson(st.proc.stdout);
    } catch (e) {
      killDirectVaultHost();
      const err = new Error(friendlyError(e));
      err.zerionTransport = true;
      throw err;
    }
    if (msg && msg.ok) {
      if (cmd === "vault_lock") {
        killDirectVaultHost();
      }
      return msg.data;
    }
    throw new Error((msg && msg.error) || "Operation failed");
  };
  const runWithRetry = async () => {
    try {
      return await runOnce();
    } catch (e) {
      if (e && e.zerionTransport) {
        return await runOnce();
      }
      throw e;
    }
  };
  const next = directVaultQueue.then(runWithRetry, runWithRetry);
  directVaultQueue = next.catch(() => {});
  return next;
}

function bridgeCallOnce(type, cmd = "", payload = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timeoutMs = type === "updater" && cmd === "updater_download" ? 330000 : 20000;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error("BRIDGE_NOT_READY"));
      }
    }, timeoutMs);
    const id = "pref-" + Date.now() + "-" + (++bridgeSeq);
    const req = {
      id,
      type,
      cmd,
      payload,
      handled: false,
      resolve: (res) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        if (res && res.ok) {
          resolve(res.data);
        } else {
          reject(new Error((res && res.error) || "Operation failed"));
        }
      }
    };
    try {
      Services.obs.notifyObservers({ wrappedJSObject: req }, "zerion-bridge-request");
    } catch (_) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error("BRIDGE_NOT_READY"));
      }
      return;
    }
    if (!req.handled && !settled) {
      settled = true;
      clearTimeout(timer);
      reject(new Error("BRIDGE_NOT_READY"));
    }
  });
}

async function wakeVaultAddon() {
  try {
    const { AddonManager } = ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
    const ad = await AddonManager.getAddonByID("zerion-vault@zerion.local");
    if (ad && !ad.isActive) {
      await ad.enable();
    }
  } catch (_) {}
}

async function bridgeCall(type, cmd = "", payload = {}) {
  if (type === "updater" && cmd === "get_prefs") {
    return {
      autoCheck: Services.prefs.getBoolPref("zerion.updates.autoCheck", true),
      autoDownload: Services.prefs.getBoolPref("zerion.updates.autoDownload", true)
    };
  }
  if (type === "updater" && cmd === "set_prefs") {
    if (payload && typeof payload.autoCheck === "boolean") {
      Services.prefs.setBoolPref("zerion.updates.autoCheck", payload.autoCheck);
    }
    if (payload && typeof payload.autoDownload === "boolean") {
      Services.prefs.setBoolPref("zerion.updates.autoDownload", payload.autoDownload);
    }
    return {
      autoCheck: Services.prefs.getBoolPref("zerion.updates.autoCheck", true),
      autoDownload: Services.prefs.getBoolPref("zerion.updates.autoDownload", true)
    };
  }

  if (type === "native" && directVaultState && directVaultState.proc) {
    return await callDirectNative("zerion-vault-host.exe", cmd, payload, true);
  }

  for (let attempt = 0; attempt < 12; attempt++) {
    try {
      return await bridgeCallOnce(type, cmd, payload);
    } catch (e) {
      if (e && e.message === "BRIDGE_NOT_READY") {
        if (attempt === 0) {
          wakeVaultAddon();
        }
        await new Promise((r) => setTimeout(r, 150));
        continue;
      }
      throw new Error(friendlyError(e));
    }
  }

  if (type === "native") {
    return await callDirectNative("zerion-vault-host.exe", cmd, payload, true);
  }
  if (type === "updater") {
    return await callDirectNative("zerion-updater.exe", cmd, payload, false);
  }
  throw new Error(t("hostUnavailable"));
}

function h(tag, attrs = {}, text = "") {
  const node = document.createElementNS("http://www.w3.org/1999/xhtml", tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") {
      node.className = v;
    } else if (k === "checked") {
      node.checked = Boolean(v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  if (text) {
    node.textContent = text;
  }
  return node;
}

let vaultCreds = [];
let vaultUI = null;
let aboutUI = null;
let studioUI = null;
let defaultBrowserUI = null;
let lastVaultState = null;
let lastUsbStatus = null;
let pendingLogin = null;
let neverDomains = [];
let activeVaultTab = "logins";
let vaultActiveFlag = false;
let editingCredId = "";
let favOnlyFilter = false;
const totpCache = new Map();
let totpTimer = null;
let activeThemeCfg = readStoredTheme();
let activeBgData = "";
let themeSaveTimer = null;

const VAULT_CATEGORIES = ["General", "Email", "Social", "Finance", "Work", "Dev", "Shopping"];

function stopTotpTimer() {
  if (totpTimer) {
    clearInterval(totpTimer);
    totpTimer = null;
  }
}

async function fetchTotpForVisible() {
  if (!vaultActiveFlag || activeVaultTab !== "logins" || !lastVaultState || !lastVaultState.unlocked) {
    return;
  }
  const withTotp = vaultCreds.filter((c) => c.has_totp);
  if (!withTotp.length) {
    return;
  }
  let changed = false;
  for (const c of withTotp) {
    const cached = totpCache.get(c.id);
    if (cached) {
      const elapsed = Math.floor((Date.now() - cached.fetchedAt) / 1000);
      if (cached.remaining_secs - elapsed > 1) {
        continue;
      }
    }
    try {
      const res = await bridgeCall("native", "cred_totp", { id: c.id });
      if (res && res.code) {
        totpCache.set(c.id, {
          code: res.code,
          remaining_secs: Number(res.remaining_secs || 30),
          fetchedAt: Date.now()
        });
        changed = true;
      }
    } catch (_) {}
  }
  if (changed) {
    renderVaultEntries();
  }
}

function updateTotpCountdowns() {
  if (!vaultUI || !vaultActiveFlag || activeVaultTab !== "logins" || !lastVaultState || !lastVaultState.unlocked) {
    return;
  }
  let needRefetch = false;
  for (const chip of vaultUI.entriesBox.querySelectorAll("[data-totp-id]")) {
    const id = chip.getAttribute("data-totp-id");
    const cached = totpCache.get(id);
    if (!cached) {
      needRefetch = true;
      continue;
    }
    const left = cached.remaining_secs - Math.floor((Date.now() - cached.fetchedAt) / 1000);
    if (left <= 0) {
      needRefetch = true;
      chip.textContent = cached.code.slice(0, 3) + " " + cached.code.slice(3) + " \u00b7 ...";
    } else {
      chip.textContent = cached.code.slice(0, 3) + " " + cached.code.slice(3) + " \u00b7 " + left + "s";
    }
  }
  if (needRefetch) {
    fetchTotpForVisible().catch(() => {});
  }
}

function startTotpTimer() {
  stopTotpTimer();
  if (!vaultActiveFlag || activeVaultTab !== "logins" || !lastVaultState || !lastVaultState.unlocked) {
    return;
  }
  fetchTotpForVisible().catch(() => {});
  totpTimer = setInterval(updateTotpCountdowns, 1000);
}

function calcPwStrength(pw) {
  const s = String(pw || "");
  if (!s) {
    return { pct: 0, lbl: "", weak: false };
  }
  let score = Math.min(60, s.length * 4);
  if (/[a-z]/.test(s)) { score += 10; }
  if (/[A-Z]/.test(s)) { score += 10; }
  if (/[0-9]/.test(s)) { score += 10; }
  if (/[^a-zA-Z0-9]/.test(s)) { score += 10; }
  const pct = Math.min(100, score);
  if (s.length < 8 || pct < 45) {
    return { pct: Math.max(15, pct), lbl: t("weakLbl"), weak: true };
  }
  if (pct < 70) {
    return { pct, lbl: t("fairLbl"), weak: false };
  }
  if (pct < 90) {
    return { pct, lbl: t("strongLbl"), weak: false };
  }
  return { pct: 100, lbl: t("veryStrongLbl"), weak: false };
}

function updateOverviewBar() {
  if (!vaultUI || !vaultUI.overviewStorageVal) {
    return;
  }
  const vs = lastVaultState;
  vaultUI.overviewStorageVal.textContent = vs && vs.ram_only ? t("overviewRam") : t("overviewEncrypted");
  vaultUI.overviewUsbVal.textContent = vs && vs.keyfile_bound ? t("overviewBound") : t("overviewUnbound");
  const total = vaultCreds.length;
  const with2fa = vaultCreds.filter((c) => c.has_totp).length;
  vaultUI.overview2faVal.textContent = `${with2fa} / ${total}`;
}

function renderPendingBar(container, unlocked) {
  container.textContent = "";
  if (!pendingLogin) {
    container.classList.add("zv-hidden");
    return;
  }
  container.classList.remove("zv-hidden");
  const info = h("div", { className: "zv-pending-info" });
  info.appendChild(
    h(
      "div",
      { className: "zv-entry-site" },
      pendingLogin.mode === "update" ? t("pendingUpdateTitle") : t("pendingSaveTitle")
    )
  );
  const lockedMsg = pendingLogin.mode === "vault_missing"
    ? t("pendingMissingHint")
    : t("pendingUnlockHint");
  info.appendChild(
    h(
      "div",
      { className: "zv-entry-user" },
      (pendingLogin.host || pendingLogin.site || "") +
        (pendingLogin.username ? " \u00b7 " + pendingLogin.username : "") +
        (!unlocked ? " \u2014 " + lockedMsg : "")
    )
  );
  container.appendChild(info);

  const acts = h("div", { className: "zv-row" });
  if (unlocked) {
    const userInp = h("input", {
      className: "zv-input",
      type: "text",
      placeholder: t("user")
    });
    userInp.value = pendingLogin.username || "";
    userInp.style.width = "160px";
    const saveBtn = h(
      "button",
      { className: "zv-btn small", type: "button" },
      pendingLogin.mode === "update" ? t("updateBtn") : t("save")
    );
    saveBtn.addEventListener("click", async () => {
      saveBtn.disabled = true;
      try {
        await bridgeCall("cred_pending_save", "", { username: userInp.value.trim() });
        pendingLogin = null;
        await refreshVaultPane();
        setVaultStatus(t("saved"), "ok");
      } catch (e) {
        setVaultStatus(e.message, "err");
      } finally {
        saveBtn.disabled = false;
      }
    });
    acts.appendChild(userInp);
    acts.appendChild(saveBtn);
  }
  const dismissBtn = h("button", { className: "zv-btn secondary small", type: "button" }, t("dismissBtn"));
  dismissBtn.addEventListener("click", async () => {
    try {
      await bridgeCall("cred_pending_dismiss", "", {});
    } catch (_) {}
    pendingLogin = null;
    renderPendingBar(vaultUI.lockedPending, false);
    renderPendingBar(vaultUI.unlockedPending, true);
  });
  acts.appendChild(dismissBtn);
  container.appendChild(acts);
}

function renderUsbStatusBar() {
  if (!vaultUI) {
    return;
  }
  const st = lastUsbStatus;
  vaultUI.lockedUsbBar.textContent = "";
  const info = h("span");
  if (st && st.drive_infos && st.drive_infos.length) {
    const first = st.drive_infos.find((d) => d.has_key) || st.drive_infos[0];
    const lbl = first.label ? ` (${first.label})` : "";
    info.appendChild(document.createTextNode("USB: "));
    info.appendChild(h("strong", {}, first.root + lbl));
    info.appendChild(document.createTextNode(" \u2014 " + (first.has_key ? t("usbKeyReady") : t("usbNoKey"))));
    if (st.found) {
      vaultUI.usbCheck.checked = true;
    }
  } else {
    info.textContent = t("usbNoDrive");
  }
  vaultUI.lockedUsbBar.appendChild(info);

  const acts = h("div", { className: "zv-row" });
  if (st && st.drive_infos && st.drive_infos.length && !st.found) {
    const mkBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("usbCreateKey"));
    mkBtn.addEventListener("click", async () => {
      mkBtn.disabled = true;
      try {
        lastUsbStatus = await bridgeCall("native", "usb_create", {
          drive: st.drive_infos[0].root,
          overwrite: false
        });
        vaultUI.usbCheck.checked = Boolean(lastUsbStatus && lastUsbStatus.found);
        renderUsbStatusBar();
        renderSecurityUsbTab();
        setVaultStatus(t("usbKeyCreated"), "ok");
      } catch (e) {
        setVaultStatus(e.message, "err");
      } finally {
        mkBtn.disabled = false;
      }
    });
    acts.appendChild(mkBtn);
  }
  const rfBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("usbRefresh"));
  rfBtn.addEventListener("click", async () => {
    try {
      lastUsbStatus = await bridgeCall("native", "usb_status", {});
      renderUsbStatusBar();
      renderSecurityUsbTab();
    } catch (e) {
      setVaultStatus(e.message, "err");
    }
  });
  acts.appendChild(rfBtn);
  vaultUI.lockedUsbBar.appendChild(acts);
}

function renderSecurityUsbTab() {
  if (!vaultUI) {
    return;
  }
  const vs = lastVaultState;
  const st = lastUsbStatus;
  if (vs && vs.ram_only) {
    vaultUI.usbBindState.textContent = t("usbRamWarn");
    vaultUI.usbBindBtn.disabled = true;
    vaultUI.usbUnbindBtn.disabled = true;
    vaultUI.rekeyBtn.disabled = true;
  } else {
    vaultUI.usbBindState.textContent = vs && vs.keyfile_bound ? t("usbBound") : t("usbNotBound");
    vaultUI.usbBindBtn.disabled = !(st && st.drive_infos && st.drive_infos.length);
    vaultUI.usbUnbindBtn.disabled = !(vs && vs.keyfile_bound);
    vaultUI.rekeyBtn.disabled = false;
    vaultUI.rekeyKeepUsb.checked = Boolean(vs && vs.keyfile_bound);
  }

  vaultUI.usbDriveList.textContent = "";
  vaultUI.usbDriveSelect.textContent = "";
  if (!st || !st.drive_infos || !st.drive_infos.length) {
    vaultUI.usbDriveList.appendChild(h("div", { className: "zv-drive-item" }, t("usbNoDrive")));
    vaultUI.usbDriveSelect.disabled = true;
    vaultUI.usbCreateBtn.disabled = true;
  } else {
    vaultUI.usbDriveSelect.disabled = false;
    vaultUI.usbCreateBtn.disabled = false;
    for (const d of st.drive_infos) {
      const optLabel = d.root + (d.label ? ` (${d.label})` : "");
      vaultUI.usbDriveSelect.appendChild(h("option", { value: d.root }, optLabel));
      const row = h("div", { className: "zv-drive-item" });
      const left = h("span");
      left.appendChild(h("strong", {}, optLabel));
      left.appendChild(
        document.createTextNode(
          " \u00b7 " + (d.is_removable ? t("usbRemovable") : t("usbExternal"))
        )
      );
      row.appendChild(left);
      row.appendChild(
        h("span", { className: "zv-pill" }, d.has_key ? t("usbKeyReady") : t("usbNoKey"))
      );
      vaultUI.usbDriveList.appendChild(row);
    }
  }

  vaultUI.neverList.textContent = "";
  if (!neverDomains.length) {
    vaultUI.neverList.appendChild(h("div", { className: "zv-meta-line" }, t("neverEmpty")));
  } else {
    for (const d of neverDomains) {
      const row = h("div", { className: "zv-never-item" });
      row.appendChild(h("span", { className: "zv-mono" }, d));
      const rm = h("button", { type: "button", className: "zv-btn secondary small" }, t("removeBtn"));
      rm.addEventListener("click", async () => {
        try {
          neverDomains = await bridgeCall("cred_never_remove", "", { host: d });
          renderSecurityUsbTab();
        } catch (e) {
          setVaultStatus(e.message, "err");
        }
      });
      row.appendChild(rm);
      vaultUI.neverList.appendChild(row);
    }
  }
}

function openCredEditor(entry = null) {
  if (!vaultUI) {
    return;
  }
  editingCredId = entry ? entry.id : "";
  vaultUI.editorCard.classList.remove("zv-hidden");
  vaultUI.editorTitle.textContent = entry ? t("editLoginTitle") : t("addLogin");
  vaultUI.siteInput.value = entry ? (entry.site || "") : "";
  vaultUI.urlInput.value = entry ? (entry.url || "") : "";
  vaultUI.userInput.value = entry ? (entry.username || "") : "";
  vaultUI.pwInput.value = "";
  vaultUI.pwInput.type = "password";
  vaultUI.togglePwBtn.textContent = t("show");
  vaultUI.totpInput.value = "";
  vaultUI.notesInput.value = entry ? (entry.notes || "") : "";
  vaultUI.catSelect.value = entry && entry.category ? entry.category : "General";
  vaultUI.favCheck.checked = Boolean(entry && entry.favorite);
  if (entry) {
    bridgeCall("native", "cred_reveal", { id: entry.id })
      .then((secret) => {
        if (editingCredId !== entry.id) {
          return;
        }
        vaultUI.pwInput.value = secret.password || "";
        vaultUI.totpInput.value = secret.totp_secret || "";
      })
      .catch((e) => setVaultStatus(e.message, "err"));
  }
  vaultUI.siteInput.focus();
}

function closeCredEditor() {
  if (!vaultUI) {
    return;
  }
  editingCredId = "";
  vaultUI.editorCard.classList.add("zv-hidden");
  vaultUI.siteInput.value = "";
  vaultUI.urlInput.value = "";
  vaultUI.userInput.value = "";
  vaultUI.pwInput.value = "";
  vaultUI.pwInput.type = "password";
  vaultUI.togglePwBtn.textContent = t("show");
  vaultUI.totpInput.value = "";
  vaultUI.notesInput.value = "";
  vaultUI.catSelect.value = "General";
  vaultUI.favCheck.checked = false;
}

function renderVaultEntries(queryOverride) {
  if (!vaultUI) {
    return;
  }
  const box = vaultUI.entriesBox;
  box.textContent = "";
  const q = (typeof queryOverride === "string" ? queryOverride : vaultUI.searchInput.value).trim().toLowerCase();
  const catFilter = vaultUI.catFilter.value || "";
  const rows = vaultCreds
    .filter((c) => {
      if (favOnlyFilter && !c.favorite) {
        return false;
      }
      if (catFilter && (c.category || "General") !== catFilter) {
        return false;
      }
      return (
        !q ||
        (c.site || "").toLowerCase().includes(q) ||
        (c.url || "").toLowerCase().includes(q) ||
        (c.username || "").toLowerCase().includes(q) ||
        (c.notes || "").toLowerCase().includes(q)
      );
    })
    .sort((a, b) => {
      if (Boolean(a.favorite) !== Boolean(b.favorite)) {
        return a.favorite ? -1 : 1;
      }
      return String(a.site || "").localeCompare(String(b.site || ""));
    });

  if (!rows.length) {
    box.appendChild(h("div", { className: "zv-msg" }, q || catFilter || favOnlyFilter ? t("noMatch") : t("noLogins")));
    return;
  }

  for (const c of rows) {
    const item = h("div", { className: "zv-cred-item" });
    const siteName = c.site || c.url || t("untitled");
    item.appendChild(h("div", { className: "zv-avatar" }, siteName.replace(/^https?:\/\//i, "").charAt(0) || "?"));

    const main = h("div", { className: "zv-cred-main" });
    const top = h("div", { className: "zv-cred-top" });
    top.appendChild(h("span", { className: "zv-entry-site" }, siteName));
    if (c.category && c.category !== "General") {
      top.appendChild(h("span", { className: "zv-pill" }, c.category));
    }
    const starBtn = h("button", {
      type: "button",
      className: c.favorite ? "zv-star-btn active" : "zv-star-btn",
      title: t("favoriteLabel")
    }, c.favorite ? "\u2605" : "\u2606");
    starBtn.addEventListener("click", async () => {
      try {
        const secret = await bridgeCall("native", "cred_reveal", { id: c.id });
        vaultCreds = await bridgeCall("native", "cred_save", {
          id: c.id,
          site: c.site,
          url: c.url,
          username: c.username,
          password: secret.password || "",
          totp_secret: secret.totp_secret || "",
          notes: c.notes || "",
          category: c.category || "General",
          favorite: !c.favorite
        });
        renderVaultEntries();
      } catch (e) {
        setVaultStatus(e.message, "err");
      }
    });
    top.appendChild(starBtn);
    if (c.reused) {
      top.appendChild(h("span", { className: "zv-pill warn" }, t("reusedLbl")));
    }
    if (c.is_common) {
      top.appendChild(h("span", { className: "zv-pill warn" }, t("commonLbl")));
    }
    main.appendChild(top);

    const sub = h("div", { className: "zv-cred-sub" });
    if (c.username) {
      sub.appendChild(h("span", {}, c.username));
    }
    const score = Number(c.strength ?? 0);
    const sLabel = score >= 70 ? t("strongLbl") : (score >= 45 ? t("fairLbl") : t("weakLbl"));
    sub.appendChild(h("span", { className: score < 45 ? "zv-pill warn" : "zv-pill" }, sLabel));
    if (c.has_totp) {
      const cached = totpCache.get(c.id);
      const chipText = cached
        ? cached.code.slice(0, 3) + " " + cached.code.slice(3) + " \u00b7 " + Math.max(0, cached.remaining_secs - Math.floor((Date.now() - cached.fetchedAt) / 1000)) + "s"
        : "2FA \u00b7 ...";
      const chip = h("button", {
        type: "button",
        className: "zv-totp-chip",
        "data-totp-id": c.id,
        title: t("totpCopied")
      }, chipText);
      chip.addEventListener("click", async () => {
        try {
          await bridgeCall("native", "cred_copy_secret", { id: c.id, field: "totp" });
          setVaultStatus(t("totpCopied"), "ok");
        } catch (e) {
          setVaultStatus(e.message, "err");
        }
      });
      sub.appendChild(chip);
    }
    main.appendChild(sub);

    const acts = h("div", { className: "zv-row zv-inline-btn" });
    if (c.username) {
      const cpUser = h("button", { className: "zv-btn secondary small", type: "button" }, t("userBtn"));
      cpUser.addEventListener("click", async () => {
        try {
          await bridgeCall("native", "cred_copy_secret", { id: c.id, field: "username" });
          setVaultStatus(t("userCopied"), "ok");
        } catch (e) {
          setVaultStatus(e.message, "err");
        }
      });
      acts.appendChild(cpUser);
    }

    const copyPw = h("button", { className: "zv-btn secondary small", type: "button" }, t("pwBtn"));
    copyPw.addEventListener("click", async () => {
      try {
        await bridgeCall("native", "cred_copy_secret", { id: c.id, field: "password" });
        setVaultStatus(t("pwCopied"), "ok");
      } catch (e) {
        setVaultStatus(e.message, "err");
      }
    });
    acts.appendChild(copyPw);

    const editBtn = h("button", { className: "zv-btn secondary small", type: "button" }, t("editBtn"));
    editBtn.addEventListener("click", () => openCredEditor(c));
    acts.appendChild(editBtn);

    const delBtn = h("button", { className: "zv-btn danger small", type: "button" }, t("del"));
    let confirmTimer = null;
    delBtn.addEventListener("click", async () => {
      if (delBtn.dataset.armed !== "1") {
        delBtn.dataset.armed = "1";
        delBtn.textContent = t("confirmDelete");
        confirmTimer = setTimeout(() => {
          delBtn.dataset.armed = "0";
          delBtn.textContent = t("del");
        }, 3000);
        return;
      }
      if (confirmTimer) {
        clearTimeout(confirmTimer);
      }
      try {
        vaultCreds = await bridgeCall("native", "cred_delete", { id: c.id });
        totpCache.delete(c.id);
        renderVaultEntries();
        updateOverviewBar();
        setVaultStatus(t("entryRemoved"), "ok");
      } catch (e) {
        setVaultStatus(e.message, "err");
      }
    });
    acts.appendChild(delBtn);

    item.appendChild(main);
    item.appendChild(acts);
    box.appendChild(item);
  }
}

function setVaultStatus(text, kind = "") {
  if (!vaultUI) {
    return;
  }
  vaultUI.msg.textContent = text ? friendlyError(text) : "";
  vaultUI.msg.className = kind ? "zv-msg " + kind : "zv-msg";
}

function renderAuditReport(container, rep) {
  container.textContent = "";
  const metrics = [
    [t("score"), String(rep.score ?? 100) + "/100"],
    [t("total"), String(rep.total ?? 0)],
    [t("weak"), String(rep.weak_count ?? 0)],
    [t("reused"), String(rep.reused_count ?? 0)],
    [t("common"), String(rep.common_count ?? 0)],
    [t("no2fa"), String(rep.without_2fa_count ?? 0)],
    [t("stale"), String(rep.stale_count ?? 0)]
  ];
  const grid = h("div", { className: "zv-audit-grid" });
  for (const [k, v] of metrics) {
    const cell = h("div", { className: "zv-audit-item" });
    cell.appendChild(h("span", { className: "zv-audit-k" }, k));
    cell.appendChild(h("span", { className: "zv-audit-v zv-mono" }, v));
    grid.appendChild(cell);
  }
  container.appendChild(grid);
}

function switchVaultTab(tabId) {
  activeVaultTab = tabId;
  if (!vaultUI) {
    return;
  }
  for (const [k, btn] of Object.entries(vaultUI.tabBtns)) {
    btn.classList.toggle("active", k === tabId);
  }
  for (const [k, pane] of Object.entries(vaultUI.tabPanes)) {
    pane.classList.toggle("zv-hidden", k !== tabId);
  }
  if (tabId === "logins") {
    startTotpTimer();
  } else {
    stopTotpTimer();
  }
  if (tabId === "security") {
    renderSecurityUsbTab();
  }
}

function applyVaultLabels() {
  const navBtn = document.getElementById("category-zerion-vault");
  if (navBtn) {
    navBtn.textContent = t("navVault");
  }
  if (defaultBrowserUI) {
    defaultBrowserUI.applyLabels();
  }
  if (!vaultUI) {
    return;
  }
  vaultUI.title.textContent = t("title");
  vaultUI.lockBtn.textContent = t("lock");
  vaultUI.passInput.placeholder = t("passphrase");
  vaultUI.passConfirmInput.placeholder = t("confirmPass");
  vaultUI.passEyeBtn.textContent = vaultUI.passInput.type === "password" ? t("show") : t("hide");
  vaultUI.usbText.textContent = t("usbKey");
  vaultUI.unlockBtn.textContent = t("unlock");
  vaultUI.createBtn.textContent = t("create");
  vaultUI.ramBtn.textContent = t("ramOnly");
  vaultUI.overviewStorageKey.textContent = t("overviewStorage");
  vaultUI.overviewUsbKey.textContent = t("overviewUsb");
  vaultUI.overview2faKey.textContent = t("overview2fa");
  vaultUI.usbStep1El.textContent = t("usbStep1");
  vaultUI.usbStep2El.textContent = t("usbStep2");
  vaultUI.usbStep3El.textContent = t("usbStep3");
  vaultUI.usbBackupNoteEl.textContent = t("usbBackupNote");
  vaultUI.usbConfirmPassInput.placeholder = t("usbConfirmPass");
  vaultUI.tabBtns.logins.textContent = t("tabLogins");
  vaultUI.tabBtns.security.textContent = t("tabSecurity");
  vaultUI.tabBtns.backup.textContent = t("tabBackup");
  vaultUI.tabBtns.tools.textContent = t("tabTools");
  vaultUI.searchInput.placeholder = t("search");
  vaultUI.newLoginBtn.textContent = t("newLoginBtn");
  vaultUI.favFilterBtn.textContent = "\u2605 " + t("favOnly");
  vaultUI.allCatOpt.textContent = t("allCategories");
  vaultUI.editorTitle.textContent = editingCredId ? t("editLoginTitle") : t("addLogin");
  vaultUI.siteInput.placeholder = t("site");
  vaultUI.urlInput.placeholder = t("urlLabel");
  vaultUI.userInput.placeholder = t("user");
  vaultUI.pwInput.placeholder = t("password");
  vaultUI.totpInput.placeholder = t("totpSecret");
  vaultUI.notesInput.placeholder = t("notesLabel");
  vaultUI.favCheckText.textContent = t("favoriteLabel");
  vaultUI.saveBtn.textContent = t("save");
  vaultUI.cancelEditBtn.textContent = t("cancelBtn");
  vaultUI.genInlineBtn.textContent = t("generate");
  vaultUI.togglePwBtn.textContent = vaultUI.pwInput.type === "password" ? t("show") : t("hide");
  vaultUI.usbCardTitle.textContent = t("usbCardTitle");
  vaultUI.usbRefreshBtn.textContent = t("usbRefresh");
  vaultUI.usbCreateBtn.textContent = t("usbCreateKey");
  vaultUI.usbOverwriteText.textContent = t("usbOverwrite");
  vaultUI.usbPassInput.placeholder = t("usbPassPlaceholder");
  vaultUI.usbBindBtn.textContent = t("usbBindBtn");
  vaultUI.usbUnbindBtn.textContent = t("usbUnbindBtn");
  vaultUI.rekeyTitle.textContent = t("rekeyTitle");
  vaultUI.rekeyNew.placeholder = t("newPass");
  vaultUI.rekeyConfirm.placeholder = t("confirmPass");
  vaultUI.rekeyKeepText.textContent = t("keepUsb");
  vaultUI.rekeyBtn.textContent = t("rekeyBtn");
  vaultUI.settingsTitle.textContent = t("settingsTitle");
  vaultUI.autoLockLbl.textContent = t("autoLockMin");
  vaultUI.clipLbl.textContent = t("clipSecs");
  vaultUI.saveSettingsBtn.textContent = t("saveSettings");
  vaultUI.neverTitle.textContent = t("neverTitle");
  vaultUI.exportTitle.textContent = t("backupExportTitle");
  vaultUI.exportPass.placeholder = t("backupPass");
  vaultUI.exportBtn.textContent = t("exportBackup");
  vaultUI.importTitle.textContent = t("backupImportTitle");
  vaultUI.importPass.placeholder = t("backupPass");
  vaultUI.importBtn.textContent = t("importBackup");
  vaultUI.csvTitle.textContent = t("csvTitle");
  vaultUI.csvSub.textContent = t("csvSub");
  vaultUI.csvOverwriteText.textContent = t("csvOverwrite");
  vaultUI.csvBtn.textContent = t("importCsv");
  vaultUI.toolsTitle.textContent = t("tools");
  vaultUI.genOut.placeholder = t("generatedOut");
  vaultUI.genPwBtn.textContent = t("gen24");
  vaultUI.genPhraseBtn.textContent = t("gen6w");
  vaultUI.genCopyBtn.textContent = t("copyOut");
  vaultUI.auditBtn.textContent = t("audit");
  vaultUI.wipeBtn.textContent = t("wipe");
  if (lastVaultState) {
    if (lastVaultState.unlocked) {
      const parts = [t("subtitleUnlocked")];
      if (lastVaultState.tpm_bound) {
        parts.push(t("tpmLabel"));
      }
      if (lastVaultState.keyfile_bound) {
        parts.push(t("usbKey"));
      }
      if (lastVaultState.ram_only) {
        parts.push(t("ramLabel"));
      }
      vaultUI.subtitle.textContent = parts.join(" \u00b7 ");
      updateOverviewBar();
      renderVaultEntries();
      renderSecurityUsbTab();
    } else {
      const exists = Boolean(lastVaultState.exists);
      vaultUI.subtitle.textContent = exists ? t("subtitleLocked") : t("subtitleNoVault");
      vaultUI.passConfirmWrap.classList.toggle("zv-hidden", exists);
      vaultUI.unlockBtn.classList.toggle("zv-hidden", !exists);
      vaultUI.createBtn.classList.toggle("zv-hidden", exists);
      vaultUI.createBtn.classList.toggle("secondary", exists);
    }
  } else {
    vaultUI.subtitle.textContent = t("subtitleLocked");
  }
  renderUsbStatusBar();
  renderPendingBar(vaultUI.lockedPending, false);
  renderPendingBar(vaultUI.unlockedPending, Boolean(lastVaultState && lastVaultState.unlocked));
}

function applyAboutLabels() {
  if (!aboutUI) {
    return;
  }
  aboutUI.autoCheckText.textContent = t("autoCheck");
  aboutUI.autoDlText.textContent = t("autoDownload");
  aboutUI.checkBtn.textContent = t("checkBtn");
  aboutUI.downloadBtn.textContent = t("downloadBtn");
  aboutUI.installBtn.textContent = t("restartBtn");
  aboutUI.rollbackBtn.textContent = t("rollbackBtn");
}

async function refreshVaultPane() {
  if (!vaultUI) {
    return;
  }
  try {
    const [st, usb, pend, never] = await Promise.all([
      bridgeCall("native", "vault_status", {}),
      bridgeCall("native", "usb_status", {}).catch(() => null),
      bridgeCall("cred_pending_get", "", {}).catch(() => null),
      bridgeCall("cred_never_list", "", {}).catch(() => [])
    ]);
    lastVaultState = st;
    lastUsbStatus = usb;
    pendingLogin = pend || null;
    neverDomains = Array.isArray(never) ? never : [];
    if (st.unlocked) {
      vaultUI.lockedCard.classList.add("zv-hidden");
      vaultUI.unlockedWrap.classList.remove("zv-hidden");
      vaultUI.lockBtn.classList.remove("zv-hidden");
      vaultCreds = await bridgeCall("native", "cred_list", {});
      try {
        const sec = await bridgeCall("native", "settings_get", {});
        if (sec) {
          vaultUI.autoLockInput.value = String(sec.auto_lock_minutes ?? 5);
          vaultUI.clipInput.value = String(sec.clipboard_ttl_secs ?? 15);
        }
      } catch (_) {}
      applyVaultLabels();
      setVaultStatus("", "");
      startTotpTimer();
    } else {
      stopTotpTimer();
      totpCache.clear();
      closeCredEditor();
      vaultUI.lockedCard.classList.remove("zv-hidden");
      vaultUI.unlockedWrap.classList.add("zv-hidden");
      vaultUI.lockBtn.classList.add("zv-hidden");
      applyVaultLabels();
      setVaultStatus("", "");
    }
  } catch (e) {
    setVaultStatus(e.message, "err");
  }
}

function buildVaultPane() {
  const pane = document.createXULElement("vbox");
  pane.id = "zerionVaultPane";
  pane.setAttribute("hidden", "true");

  const header = h("div", { className: "zv-header" });
  const titleBox = h("div");
  const title = h("h1", { className: "zv-title" }, t("title"));
  const subtitle = h("p", { className: "zv-subtitle" }, t("subtitleLocked"));
  titleBox.appendChild(title);
  titleBox.appendChild(subtitle);
  const lockBtn = h("button", { className: "zv-btn secondary zv-hidden", type: "button" }, t("lock"));
  header.appendChild(titleBox);
  header.appendChild(lockBtn);
  pane.appendChild(header);

  const lockedCard = h("div", { className: "zv-card" });
  const lockedPending = h("div", { className: "zv-pending-bar zv-hidden" });
  lockedCard.appendChild(lockedPending);
  const passWrap = h("div", { className: "zv-pass-wrap" });
  const passInput = h("input", { className: "zv-input", type: "password", placeholder: t("passphrase") });
  const passEyeBtn = h("button", { className: "zv-eye-btn", type: "button" }, t("show"));
  passWrap.appendChild(passInput);
  passWrap.appendChild(passEyeBtn);
  lockedCard.appendChild(passWrap);
  const passStrengthWrap = h("div", { className: "zv-strength-wrap zv-hidden" });
  const passStrengthTrack = h("div", { className: "zv-strength-track" });
  const passStrengthFill = h("div", { className: "zv-strength-fill" });
  passStrengthTrack.appendChild(passStrengthFill);
  const passStrengthLbl = h("span", { className: "zv-strength-lbl" }, "");
  passStrengthWrap.appendChild(passStrengthTrack);
  passStrengthWrap.appendChild(passStrengthLbl);
  lockedCard.appendChild(passStrengthWrap);
  const passConfirmWrap = h("div", { className: "zv-spacer-wrap zv-hidden" });
  passConfirmWrap.style.marginTop = "10px";
  const passConfirmInput = h("input", { className: "zv-input", type: "password", placeholder: t("confirmPass") });
  passConfirmWrap.appendChild(passConfirmInput);
  lockedCard.appendChild(passConfirmWrap);
  const lockedUsbBar = h("div", { className: "zv-usb-status" });
  lockedCard.appendChild(lockedUsbBar);
  const usbLabel = h("label", { className: "zv-check" });
  const usbCheck = h("input", { type: "checkbox" });
  const usbText = document.createTextNode(t("usbKey"));
  usbLabel.appendChild(usbCheck);
  usbLabel.appendChild(usbText);
  lockedCard.appendChild(usbLabel);

  const lockedActions = h("div", { className: "zv-row" });
  const unlockBtn = h("button", { className: "zv-btn", type: "button" }, t("unlock"));
  const createBtn = h("button", { className: "zv-btn secondary", type: "button" }, t("create"));
  const ramBtn = h("button", { className: "zv-btn secondary", type: "button" }, t("ramOnly"));
  lockedActions.appendChild(unlockBtn);
  lockedActions.appendChild(createBtn);
  lockedActions.appendChild(ramBtn);
  lockedCard.appendChild(lockedActions);
  pane.appendChild(lockedCard);

  const unlockedWrap = h("div", { className: "zv-hidden" });
  const overviewBar = h("div", { className: "zv-overview" });
  const ov1 = h("div", { className: "zv-stat" });
  const overviewStorageKey = h("span", { className: "zv-stat-k" }, t("overviewStorage"));
  const overviewStorageVal = h("span", { className: "zv-stat-v" }, t("overviewEncrypted"));
  ov1.appendChild(overviewStorageKey);
  ov1.appendChild(overviewStorageVal);
  const ov2 = h("div", { className: "zv-stat" });
  const overviewUsbKey = h("span", { className: "zv-stat-k" }, t("overviewUsb"));
  const overviewUsbVal = h("span", { className: "zv-stat-v" }, t("overviewUnbound"));
  ov2.appendChild(overviewUsbKey);
  ov2.appendChild(overviewUsbVal);
  const ov3 = h("div", { className: "zv-stat" });
  const overview2faKey = h("span", { className: "zv-stat-k" }, t("overview2fa"));
  const overview2faVal = h("span", { className: "zv-stat-v" }, "0 / 0");
  ov3.appendChild(overview2faKey);
  ov3.appendChild(overview2faVal);
  overviewBar.appendChild(ov1);
  overviewBar.appendChild(ov2);
  overviewBar.appendChild(ov3);
  unlockedWrap.appendChild(overviewBar);
  const tabBar = h("div", { className: "zv-tabs", role: "tablist" });
  const tabBtns = {
    logins: h("button", { type: "button", className: "active" }, t("tabLogins")),
    security: h("button", { type: "button" }, t("tabSecurity")),
    backup: h("button", { type: "button" }, t("tabBackup")),
    tools: h("button", { type: "button" }, t("tabTools"))
  };
  for (const [k, b] of Object.entries(tabBtns)) {
    b.addEventListener("click", () => switchVaultTab(k));
    tabBar.appendChild(b);
  }
  unlockedWrap.appendChild(tabBar);

  const loginsPane = h("div");
  const unlockedPending = h("div", { className: "zv-pending-bar zv-hidden" });
  loginsPane.appendChild(unlockedPending);

  const editorCard = h("div", { className: "zv-card zv-hidden" });
  const editorTitle = h("h2", { className: "zv-form-title" }, t("addLogin"));
  editorCard.appendChild(editorTitle);
  const grid = h("div", { className: "zv-grid" });
  const siteInput = h("input", { className: "zv-input", placeholder: t("site") });
  const urlInput = h("input", { className: "zv-input", placeholder: t("urlLabel") });
  const userInput = h("input", { className: "zv-input", placeholder: t("user") });
  const pwInput = h("input", { className: "zv-input", type: "password", placeholder: t("password") });
  const totpInput = h("input", { className: "zv-input zv-mono", placeholder: t("totpSecret") });
  const catSelect = h("select", { className: "zv-select" });
  for (const cat of VAULT_CATEGORIES) {
    catSelect.appendChild(h("option", { value: cat }, cat));
  }
  const notesInput = h("input", { className: "zv-input", placeholder: t("notesLabel") });
  const favWrap = h("label", { className: "zv-check" });
  const favCheck = h("input", { type: "checkbox" });
  const favCheckText = document.createTextNode(t("favoriteLabel"));
  favWrap.appendChild(favCheck);
  favWrap.appendChild(favCheckText);
  grid.appendChild(siteInput);
  grid.appendChild(urlInput);
  grid.appendChild(userInput);
  grid.appendChild(pwInput);
  grid.appendChild(totpInput);
  grid.appendChild(catSelect);
  grid.appendChild(notesInput);
  grid.appendChild(favWrap);
  editorCard.appendChild(grid);
  const addActions = h("div", { className: "zv-row" });
  const saveBtn = h("button", { className: "zv-btn", type: "button" }, t("save"));
  const genInlineBtn = h("button", { className: "zv-btn secondary", type: "button" }, t("generate"));
  const togglePwBtn = h("button", { className: "zv-btn secondary", type: "button" }, t("show"));
  const cancelEditBtn = h("button", { className: "zv-btn secondary", type: "button" }, t("cancelBtn"));
  addActions.appendChild(saveBtn);
  addActions.appendChild(genInlineBtn);
  addActions.appendChild(togglePwBtn);
  addActions.appendChild(cancelEditBtn);
  editorCard.appendChild(addActions);
  loginsPane.appendChild(editorCard);

  const loginsCard = h("div", { className: "zv-card" });
  const toolbar = h("div", { className: "zv-toolbar" });
  const searchInput = h("input", { className: "zv-input", type: "search", placeholder: t("search") });
  const catFilter = h("select", { className: "zv-select" });
  const allCatOpt = h("option", { value: "" }, t("allCategories"));
  catFilter.appendChild(allCatOpt);
  for (const cat of VAULT_CATEGORIES) {
    catFilter.appendChild(h("option", { value: cat }, cat));
  }
  const favFilterBtn = h("button", { type: "button", className: "zv-btn secondary small" }, "\u2605 " + t("favOnly"));
  const newLoginBtn = h("button", { type: "button", className: "zv-btn small" }, t("newLoginBtn"));
  toolbar.appendChild(searchInput);
  toolbar.appendChild(catFilter);
  toolbar.appendChild(favFilterBtn);
  toolbar.appendChild(newLoginBtn);
  loginsCard.appendChild(toolbar);
  const entriesBox = h("div", { className: "zv-cred-list" });
  loginsCard.appendChild(entriesBox);
  loginsPane.appendChild(loginsCard);

  const securityPane = h("div", { className: "zv-hidden" });
  const usbCard = h("div", { className: "zv-card" });
  const usbHead = h("div", { className: "zv-usb-head" });
  const usbCardTitle = h("h2", { className: "zv-card-title" }, t("usbCardTitle"));
  const usbRefreshBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("usbRefresh"));
  usbHead.appendChild(usbCardTitle);
  usbHead.appendChild(usbRefreshBtn);
  usbCard.appendChild(usbHead);
  const usbBindState = h("div", { className: "zv-meta-line" }, t("usbNotBound"));
  usbCard.appendChild(usbBindState);
  const usbStep1Wrap = h("div", { className: "zv-step" });
  const usbStep1El = h("div", { className: "zv-step-title" }, t("usbStep1"));
  const usbDriveList = h("div", { className: "zv-drive-list" });
  usbStep1Wrap.appendChild(usbStep1El);
  usbStep1Wrap.appendChild(usbDriveList);
  usbCard.appendChild(usbStep1Wrap);
  const usbStep2Wrap = h("div", { className: "zv-step" });
  const usbStep2El = h("div", { className: "zv-step-title" }, t("usbStep2"));
  const usbCreateRow = h("div", { className: "zv-row" });
  const usbDriveSelect = h("select", { className: "zv-select" });
  const usbCreateBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("usbCreateKey"));
  usbCreateRow.appendChild(usbDriveSelect);
  usbCreateRow.appendChild(usbCreateBtn);
  const usbOverwriteLabel = h("label", { className: "zv-check" });
  const usbOverwriteCheck = h("input", { type: "checkbox" });
  const usbOverwriteText = document.createTextNode(t("usbOverwrite"));
  usbOverwriteLabel.appendChild(usbOverwriteCheck);
  usbOverwriteLabel.appendChild(usbOverwriteText);
  usbStep2Wrap.appendChild(usbStep2El);
  usbStep2Wrap.appendChild(usbCreateRow);
  usbStep2Wrap.appendChild(usbOverwriteLabel);
  usbCard.appendChild(usbStep2Wrap);
  const usbStep3Wrap = h("div", { className: "zv-step" });
  const usbStep3El = h("div", { className: "zv-step-title" }, t("usbStep3"));
  const usbPassGrid = h("div", { className: "zv-grid" });
  const usbPassInput = h("input", { className: "zv-input", type: "password", placeholder: t("usbPassPlaceholder") });
  const usbConfirmPassInput = h("input", { className: "zv-input", type: "password", placeholder: t("usbConfirmPass") });
  usbPassGrid.appendChild(usbPassInput);
  usbPassGrid.appendChild(usbConfirmPassInput);
  const usbBindRow = h("div", { className: "zv-row" });
  const usbBindBtn = h("button", { type: "button", className: "zv-btn small" }, t("usbBindBtn"));
  const usbUnbindBtn = h("button", { type: "button", className: "zv-btn danger small" }, t("usbUnbindBtn"));
  usbBindRow.appendChild(usbBindBtn);
  usbBindRow.appendChild(usbUnbindBtn);
  const usbBackupNoteEl = h("div", { className: "zv-note-box" }, t("usbBackupNote"));
  usbStep3Wrap.appendChild(usbStep3El);
  usbStep3Wrap.appendChild(usbPassGrid);
  usbStep3Wrap.appendChild(usbBindRow);
  usbStep3Wrap.appendChild(usbBackupNoteEl);
  usbCard.appendChild(usbStep3Wrap);
  securityPane.appendChild(usbCard);

  const rekeyCard = h("div", { className: "zv-card" });
  const rekeyTitle = h("h2", { className: "zv-card-title" }, t("rekeyTitle"));
  rekeyCard.appendChild(rekeyTitle);
  const rekeyGrid = h("div", { className: "zv-grid" });
  const rekeyNew = h("input", { className: "zv-input", type: "password", placeholder: t("newPass") });
  const rekeyConfirm = h("input", { className: "zv-input", type: "password", placeholder: t("confirmPass") });
  rekeyGrid.appendChild(rekeyNew);
  rekeyGrid.appendChild(rekeyConfirm);
  rekeyCard.appendChild(rekeyGrid);
  const rekeyKeepLabel = h("label", { className: "zv-check" });
  const rekeyKeepUsb = h("input", { type: "checkbox" });
  const rekeyKeepText = document.createTextNode(t("keepUsb"));
  rekeyKeepLabel.appendChild(rekeyKeepUsb);
  rekeyKeepLabel.appendChild(rekeyKeepText);
  rekeyCard.appendChild(rekeyKeepLabel);
  const rekeyBtn = h("button", { type: "button", className: "zv-btn small" }, t("rekeyBtn"));
  rekeyCard.appendChild(rekeyBtn);
  securityPane.appendChild(rekeyCard);

  const settingsCard = h("div", { className: "zv-card" });
  const settingsTitle = h("h2", { className: "zv-card-title" }, t("settingsTitle"));
  settingsCard.appendChild(settingsTitle);
  const sGrid = h("div", { className: "zv-grid" });
  const autoWrap = h("div");
  const autoLockLbl = h("label", { className: "zv-field-lbl" }, t("autoLockMin"));
  const autoLockInput = h("input", { className: "zv-input zv-mono", type: "number", min: "0", max: "1440", value: "5" });
  autoWrap.appendChild(autoLockLbl);
  autoWrap.appendChild(autoLockInput);
  const clipWrap = h("div");
  const clipLbl = h("label", { className: "zv-field-lbl" }, t("clipSecs"));
  const clipInput = h("input", { className: "zv-input zv-mono", type: "number", min: "5", max: "120", value: "15" });
  clipWrap.appendChild(clipLbl);
  clipWrap.appendChild(clipInput);
  sGrid.appendChild(autoWrap);
  sGrid.appendChild(clipWrap);
  settingsCard.appendChild(sGrid);
  const saveSettingsBtn = h("button", { type: "button", className: "zv-btn small" }, t("saveSettings"));
  settingsCard.appendChild(saveSettingsBtn);
  securityPane.appendChild(settingsCard);

  const neverCard = h("div", { className: "zv-card" });
  const neverTitle = h("h2", { className: "zv-card-title" }, t("neverTitle"));
  neverCard.appendChild(neverTitle);
  const neverList = h("div", { className: "zv-never-list" });
  neverCard.appendChild(neverList);
  securityPane.appendChild(neverCard);

  const backupPane = h("div", { className: "zv-hidden" });
  const exportCard = h("div", { className: "zv-card" });
  const exportTitle = h("h2", { className: "zv-card-title" }, t("backupExportTitle"));
  const exportPass = h("input", { className: "zv-input", type: "password", placeholder: t("backupPass") });
  const exportBtn = h("button", { type: "button", className: "zv-btn small zv-spaced" }, t("exportBackup"));
  exportCard.appendChild(exportTitle);
  exportCard.appendChild(exportPass);
  exportCard.appendChild(exportBtn);
  backupPane.appendChild(exportCard);

  const importCard = h("div", { className: "zv-card" });
  const importTitle = h("h2", { className: "zv-card-title" }, t("backupImportTitle"));
  const importFile = h("input", { type: "file", accept: "application/json", className: "zv-input" });
  const importPass = h("input", { className: "zv-input zv-spaced", type: "password", placeholder: t("backupPass") });
  const importBtn = h("button", { type: "button", className: "zv-btn small zv-spaced" }, t("importBackup"));
  importCard.appendChild(importTitle);
  importCard.appendChild(importFile);
  importCard.appendChild(importPass);
  importCard.appendChild(importBtn);
  backupPane.appendChild(importCard);

  const csvCard = h("div", { className: "zv-card" });
  const csvTitle = h("h2", { className: "zv-card-title" }, t("csvTitle"));
  const csvSub = h("div", { className: "zv-meta-line" }, t("csvSub"));
  const csvFile = h("input", { type: "file", accept: ".csv,text/csv", className: "zv-input zv-spaced" });
  const csvOverwriteLabel = h("label", { className: "zv-check" });
  const csvOverwriteCheck = h("input", { type: "checkbox" });
  const csvOverwriteText = document.createTextNode(t("csvOverwrite"));
  csvOverwriteLabel.appendChild(csvOverwriteCheck);
  csvOverwriteLabel.appendChild(csvOverwriteText);
  const csvBtn = h("button", { type: "button", className: "zv-btn small" }, t("importCsv"));
  csvCard.appendChild(csvTitle);
  csvCard.appendChild(csvSub);
  csvCard.appendChild(csvFile);
  csvCard.appendChild(csvOverwriteLabel);
  csvCard.appendChild(csvBtn);
  backupPane.appendChild(csvCard);

  const toolsPane = h("div", { className: "zv-hidden" });
  const toolsCard = h("div", { className: "zv-card" });
  const toolsTitle = h("h2", { className: "zv-card-title" }, t("tools"));
  toolsCard.appendChild(toolsTitle);
  const genOut = h("input", { className: "zv-input zv-mono", readonly: "true", placeholder: t("generatedOut") });
  toolsCard.appendChild(genOut);
  const lenRow = h("div", { className: "zv-row zv-spaced" });
  const lenLbl = h("span", { className: "zt-lbl" }, t("lenLabel") + ": 24");
  const lenRange = h("input", { type: "range", min: "12", max: "48", value: "24", className: "zt-range" });
  lenRange.style.maxWidth = "220px";
  lenRange.addEventListener("input", () => {
    lenLbl.textContent = t("lenLabel") + ": " + lenRange.value;
  });
  const optUpper = h("input", { type: "checkbox", checked: true });
  const optLower = h("input", { type: "checkbox", checked: true });
  const optDigits = h("input", { type: "checkbox", checked: true });
  const optSymbols = h("input", { type: "checkbox", checked: true });
  lenRow.appendChild(lenLbl);
  lenRow.appendChild(lenRange);
  for (const [inp, lbl] of [[optUpper, "A-Z"], [optLower, "a-z"], [optDigits, "0-9"], [optSymbols, "!@#"]]) {
    const lb = h("label", { className: "zv-check" });
    lb.style.margin = "0";
    lb.appendChild(inp);
    lb.appendChild(document.createTextNode(lbl));
    lenRow.appendChild(lb);
  }
  toolsCard.appendChild(lenRow);
  const toolsRow = h("div", { className: "zv-row zv-spaced" });
  const genPwBtn = h("button", { className: "zv-btn secondary small", type: "button" }, t("gen24"));
  const genPhraseBtn = h("button", { className: "zv-btn secondary small", type: "button" }, t("gen6w"));
  const genCopyBtn = h("button", { className: "zv-btn secondary small", type: "button" }, t("copyOut"));
  const auditBtn = h("button", { className: "zv-btn secondary small", type: "button" }, t("audit"));
  const wipeBtn = h("button", { className: "zv-btn danger small", type: "button" }, t("wipe"));
  toolsRow.appendChild(genPwBtn);
  toolsRow.appendChild(genPhraseBtn);
  toolsRow.appendChild(genCopyBtn);
  toolsRow.appendChild(auditBtn);
  toolsRow.appendChild(wipeBtn);
  toolsCard.appendChild(toolsRow);
  const toolReport = h("div", { className: "zv-msg" });
  toolsCard.appendChild(toolReport);
  toolsPane.appendChild(toolsCard);

  const tabPanes = {
    logins: loginsPane,
    security: securityPane,
    backup: backupPane,
    tools: toolsPane
  };
  unlockedWrap.appendChild(loginsPane);
  unlockedWrap.appendChild(securityPane);
  unlockedWrap.appendChild(backupPane);
  unlockedWrap.appendChild(toolsPane);

  pane.appendChild(unlockedWrap);

  const msg = h("div", { className: "zv-msg" });
  pane.appendChild(msg);

  vaultUI = {
    pane,
    title,
    subtitle,
    lockBtn,
    lockedCard,
    lockedPending,
    lockedUsbBar,
    unlockedWrap,
    unlockedPending,
    tabBtns,
    tabPanes,
    passInput,
    passConfirmWrap,
    passConfirmInput,
    passEyeBtn,
    usbCheck,
    usbText,
    unlockBtn,
    createBtn,
    ramBtn,
    overviewStorageKey,
    overviewStorageVal,
    overviewUsbKey,
    overviewUsbVal,
    overview2faKey,
    overview2faVal,
    searchInput,
    catFilter,
    allCatOpt,
    favFilterBtn,
    newLoginBtn,
    entriesBox,
    editorCard,
    editorTitle,
    siteInput,
    urlInput,
    userInput,
    pwInput,
    totpInput,
    catSelect,
    notesInput,
    favCheck,
    favCheckText,
    saveBtn,
    cancelEditBtn,
    genInlineBtn,
    togglePwBtn,
    usbCardTitle,
    usbRefreshBtn,
    usbBindState,
    usbStep1El,
    usbStep2El,
    usbStep3El,
    usbBackupNoteEl,
    usbDriveList,
    usbDriveSelect,
    usbCreateBtn,
    usbOverwriteCheck,
    usbOverwriteText,
    usbPassInput,
    usbConfirmPassInput,
    usbBindBtn,
    usbUnbindBtn,
    rekeyTitle,
    rekeyNew,
    rekeyConfirm,
    rekeyKeepUsb,
    rekeyKeepText,
    rekeyBtn,
    settingsTitle,
    autoLockLbl,
    autoLockInput,
    clipLbl,
    clipInput,
    saveSettingsBtn,
    neverTitle,
    neverList,
    exportTitle,
    exportPass,
    exportBtn,
    importTitle,
    importFile,
    importPass,
    importBtn,
    csvTitle,
    csvSub,
    csvFile,
    csvOverwriteCheck,
    csvOverwriteText,
    csvBtn,
    toolsTitle,
    genOut,
    genPwBtn,
    genPhraseBtn,
    genCopyBtn,
    auditBtn,
    wipeBtn,
    msg
  };

  passEyeBtn.addEventListener("click", () => {
    const show = passInput.type === "password";
    passInput.type = show ? "text" : "password";
    passEyeBtn.textContent = show ? t("hide") : t("show");
  });

  unlockBtn.addEventListener("click", async () => {
    if (usbCheck.checked && lastUsbStatus && !lastUsbStatus.found) {
      setVaultStatus(t("usbNeedKeyFirst"), "err");
      return;
    }
    unlockBtn.disabled = true;
    try {
      await bridgeCall("native", "vault_unlock", { passphrase: passInput.value, use_usb_key: usbCheck.checked });
      passInput.value = "";
      passInput.type = "password";
      await refreshVaultPane();
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      unlockBtn.disabled = false;
    }
  });

  passInput.addEventListener("input", () => {
    const showMeter = Boolean(!lastVaultState || !lastVaultState.exists) && passInput.value.length > 0;
    passStrengthWrap.classList.toggle("zv-hidden", !showMeter);
    if (showMeter) {
      const s = calcPwStrength(passInput.value);
      passStrengthFill.style.width = s.pct + "%";
      passStrengthFill.classList.toggle("weak", s.weak);
      passStrengthLbl.textContent = s.lbl;
    }
  });

  passInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      if (lastVaultState && !lastVaultState.exists) {
        createBtn.click();
      } else {
        unlockBtn.click();
      }
    }
  });

  passConfirmInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      createBtn.click();
    }
  });

  createBtn.addEventListener("click", async () => {
    if (passInput.value.length < 8) {
      setVaultStatus(t("passShortErr"), "err");
      return;
    }
    if (!passConfirmWrap.classList.contains("zv-hidden") && passInput.value !== passConfirmInput.value) {
      setVaultStatus(t("passMismatch"), "err");
      passConfirmInput.focus();
      return;
    }
    if (usbCheck.checked && (!lastUsbStatus || !lastUsbStatus.found)) {
      setVaultStatus(t("usbNeedKeyFirst"), "err");
      return;
    }
    createBtn.disabled = true;
    try {
      await bridgeCall("native", "vault_create", { passphrase: passInput.value, hardware_bound: true, use_usb_key: usbCheck.checked });
      passInput.value = "";
      passConfirmInput.value = "";
      passInput.type = "password";
      passStrengthWrap.classList.add("zv-hidden");
      await refreshVaultPane();
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      createBtn.disabled = false;
    }
  });

  ramBtn.addEventListener("click", async () => {
    ramBtn.disabled = true;
    try {
      await bridgeCall("native", "vault_unlock_ram_only", {});
      await refreshVaultPane();
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      ramBtn.disabled = false;
    }
  });

  lockBtn.addEventListener("click", async () => {
    stopTotpTimer();
    totpCache.clear();
    try {
      await bridgeCall("native", "vault_lock", {});
      vaultCreds = [];
      closeCredEditor();
      toolReport.textContent = "";
      usbPassInput.value = "";
      rekeyNew.value = "";
      rekeyConfirm.value = "";
      await refreshVaultPane();
    } catch (e) {
      setVaultStatus(e.message, "err");
    }
  });

  searchInput.addEventListener("input", () => renderVaultEntries());
  catFilter.addEventListener("change", () => renderVaultEntries());
  favFilterBtn.addEventListener("click", () => {
    favOnlyFilter = !favOnlyFilter;
    favFilterBtn.classList.toggle("secondary", !favOnlyFilter);
    renderVaultEntries();
  });
  newLoginBtn.addEventListener("click", () => openCredEditor(null));
  cancelEditBtn.addEventListener("click", () => closeCredEditor());

  togglePwBtn.addEventListener("click", () => {
    const show = pwInput.type === "password";
    pwInput.type = show ? "text" : "password";
    togglePwBtn.textContent = show ? t("hide") : t("show");
  });

  saveBtn.addEventListener("click", async () => {
    if (!siteInput.value.trim() && !urlInput.value.trim()) {
      setVaultStatus(t("enterSite"), "err");
      siteInput.focus();
      return;
    }
    saveBtn.disabled = true;
    try {
      vaultCreds = await bridgeCall("native", "cred_save", {
        id: editingCredId || undefined,
        site: siteInput.value.trim(),
        url: urlInput.value.trim() || siteInput.value.trim(),
        username: userInput.value.trim(),
        password: pwInput.value,
        totp_secret: totpInput.value.trim(),
        notes: notesInput.value,
        category: catSelect.value || "General",
        favorite: favCheck.checked
      });
      if (editingCredId) {
        totpCache.delete(editingCredId);
      }
      closeCredEditor();
      renderVaultEntries();
      updateOverviewBar();
      startTotpTimer();
      setVaultStatus(t("saved"), "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      saveBtn.disabled = false;
    }
  });

  genInlineBtn.addEventListener("click", async () => {
    try {
      const g = await bridgeCall("native", "cred_generate", {
        length: 24, uppercase: true, lowercase: true, digits: true, symbols: true, passphrase_mode: false, word_count: 6
      });
      pwInput.value = g.value;
      pwInput.type = "text";
      togglePwBtn.textContent = t("hide");
    } catch (e) {
      setVaultStatus(e.message, "err");
    }
  });

  usbRefreshBtn.addEventListener("click", async () => {
    try {
      lastUsbStatus = await bridgeCall("native", "usb_status", {});
      renderUsbStatusBar();
      renderSecurityUsbTab();
    } catch (e) {
      setVaultStatus(e.message, "err");
    }
  });

  usbCreateBtn.addEventListener("click", async () => {
    const drive = usbDriveSelect.value;
    if (!drive) {
      setVaultStatus(t("usbNoDrive"), "err");
      return;
    }
    usbCreateBtn.disabled = true;
    try {
      lastUsbStatus = await bridgeCall("native", "usb_create", {
        drive,
        overwrite: usbOverwriteCheck.checked
      });
      usbOverwriteCheck.checked = false;
      renderUsbStatusBar();
      renderSecurityUsbTab();
      setVaultStatus(t("usbKeyCreated"), "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      usbCreateBtn.disabled = false;
    }
  });

  usbBindBtn.addEventListener("click", async () => {
    if (usbPassInput.value.length < 8) {
      setVaultStatus(t("passShortErr"), "err");
      usbPassInput.focus();
      return;
    }
    if (usbPassInput.value !== usbConfirmPassInput.value) {
      setVaultStatus(t("passMismatch"), "err");
      usbConfirmPassInput.focus();
      return;
    }
    usbBindBtn.disabled = true;
    try {
      const res = await bridgeCall("native", "vault_bind_usb", {
        passphrase: usbPassInput.value,
        drive: usbDriveSelect.value || "",
        create_if_missing: true
      });
      usbPassInput.value = "";
      usbConfirmPassInput.value = "";
      if (res && res.vault) {
        lastVaultState = res.vault;
      }
      if (res && res.usb) {
        lastUsbStatus = res.usb;
      }
      applyVaultLabels();
      setVaultStatus(t("usbBoundOk"), "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      usbBindBtn.disabled = false;
    }
  });

  usbUnbindBtn.addEventListener("click", async () => {
    if (usbPassInput.value.length < 8) {
      setVaultStatus(t("passShortErr"), "err");
      usbPassInput.focus();
      return;
    }
    if (usbPassInput.value !== usbConfirmPassInput.value) {
      setVaultStatus(t("passMismatch"), "err");
      usbConfirmPassInput.focus();
      return;
    }
    usbUnbindBtn.disabled = true;
    try {
      const res = await bridgeCall("native", "vault_unbind_usb", {
        passphrase: usbPassInput.value
      });
      usbPassInput.value = "";
      usbConfirmPassInput.value = "";
      if (res && res.vault) {
        lastVaultState = res.vault;
      }
      if (res && res.usb) {
        lastUsbStatus = res.usb;
      }
      applyVaultLabels();
      setVaultStatus(t("usbUnboundOk"), "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      usbUnbindBtn.disabled = false;
    }
  });

  rekeyBtn.addEventListener("click", async () => {
    if (rekeyNew.value.length < 8) {
      setVaultStatus(t("passShortErr"), "err");
      return;
    }
    if (rekeyNew.value !== rekeyConfirm.value) {
      setVaultStatus(t("passMismatch"), "err");
      return;
    }
    rekeyBtn.disabled = true;
    try {
      lastVaultState = await bridgeCall("native", "vault_rekey", {
        new_passphrase: rekeyNew.value,
        use_usb_key: rekeyKeepUsb.checked
      });
      rekeyNew.value = "";
      rekeyConfirm.value = "";
      applyVaultLabels();
      setVaultStatus(t("rekeyOk"), "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      rekeyBtn.disabled = false;
    }
  });

  saveSettingsBtn.addEventListener("click", async () => {
    saveSettingsBtn.disabled = true;
    try {
      const cur = await bridgeCall("native", "settings_get", {});
      const autoMins = Math.max(0, Math.min(1440, Math.trunc(Number(autoLockInput.value) || 0)));
      const clipSec = Math.max(5, Math.min(120, Math.trunc(Number(clipInput.value) || 15)));
      await bridgeCall("native", "settings_save", {
        ...cur,
        auto_lock_minutes: autoMins,
        clipboard_ttl_secs: clipSec
      });
      autoLockInput.value = String(autoMins);
      clipInput.value = String(clipSec);
      setVaultStatus(t("settingsSaved"), "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      saveSettingsBtn.disabled = false;
    }
  });

  exportBtn.addEventListener("click", async () => {
    if (exportPass.value.length < 8) {
      setVaultStatus(t("passShortErr"), "err");
      return;
    }
    exportBtn.disabled = true;
    try {
      const res = await bridgeCall("native", "backup_export", { passphrase: exportPass.value });
      exportPass.value = "";
      const blob = new Blob([res.backup_json || ""], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = h("a", { href: url, download: "zerion-vault-backup.json" });
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setVaultStatus(t("backupExported"), "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      exportBtn.disabled = false;
    }
  });

  importBtn.addEventListener("click", async () => {
    const f = importFile.files && importFile.files[0];
    if (!f || importPass.value.length < 8) {
      setVaultStatus(t("passShortErr"), "err");
      return;
    }
    importBtn.disabled = true;
    try {
      const text = await f.text();
      const res = await bridgeCall("native", "backup_import", {
        backup_json: text,
        passphrase: importPass.value
      });
      importPass.value = "";
      importFile.value = "";
      vaultCreds = await bridgeCall("native", "cred_list", {});
      renderVaultEntries();
      updateOverviewBar();
      setVaultStatus(`${t("backupImported")}: ${res.imported_credentials ?? 0}`, "ok");
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      importBtn.disabled = false;
    }
  });

  csvBtn.addEventListener("click", async () => {
    const f = csvFile.files && csvFile.files[0];
    if (!f) {
      return;
    }
    csvBtn.disabled = true;
    try {
      const text = await f.text();
      const res = await bridgeCall("native", "cred_import_csv", {
        csv_text: text,
        overwrite: csvOverwriteCheck.checked
      });
      csvFile.value = "";
      vaultCreds = await bridgeCall("native", "cred_list", {});
      renderVaultEntries();
      updateOverviewBar();
      setVaultStatus(
        `${t("csvDone")}: +${res.imported ?? 0} / ~${res.updated ?? 0} / -${res.skipped ?? 0}`,
        "ok"
      );
    } catch (e) {
      setVaultStatus(e.message, "err");
    } finally {
      csvBtn.disabled = false;
    }
  });

  genPwBtn.addEventListener("click", async () => {
    try {
      const g = await bridgeCall("native", "cred_generate", {
        length: Math.max(12, Math.min(48, Number(lenRange.value) || 24)),
        uppercase: optUpper.checked,
        lowercase: optLower.checked,
        digits: optDigits.checked,
        symbols: optSymbols.checked,
        passphrase_mode: false,
        word_count: 6
      });
      genOut.value = g.value;
      toolReport.textContent = "";
    } catch (e) {
      toolReport.textContent = e.message;
      toolReport.className = "zv-msg err";
    }
  });

  genPhraseBtn.addEventListener("click", async () => {
    try {
      const g = await bridgeCall("native", "cred_generate", {
        length: 24, uppercase: true, lowercase: true, digits: true, symbols: false, passphrase_mode: true, word_count: 6
      });
      genOut.value = g.value;
      toolReport.textContent = "";
    } catch (e) {
      toolReport.textContent = e.message;
      toolReport.className = "zv-msg err";
    }
  });

  genCopyBtn.addEventListener("click", async () => {
    if (!genOut.value) {
      return;
    }
    try {
      await navigator.clipboard.writeText(genOut.value);
      toolReport.textContent = t("pwCopied");
      toolReport.className = "zv-msg ok";
    } catch (e) {
      toolReport.textContent = e.message;
      toolReport.className = "zv-msg err";
    }
  });

  wipeBtn.addEventListener("click", async () => {
    try {
      await bridgeCall("native", "clipboard_wipe", {});
      toolReport.textContent = t("wiped");
      toolReport.className = "zv-msg ok";
    } catch (e) {
      toolReport.textContent = e.message;
      toolReport.className = "zv-msg err";
    }
  });

  auditBtn.addEventListener("click", async () => {
    try {
      const rep = await bridgeCall("native", "cred_audit", {});
      toolReport.className = "zv-msg";
      renderAuditReport(toolReport, rep);
    } catch (e) {
      toolReport.textContent = e.message;
      toolReport.className = "zv-msg err";
    }
  });

  return pane;
}

function buildDefaultBrowserCard() {
  const card = h("div", {
    id: "zerionDefaultBrowserCard",
    className: "zv-default-card",
    "data-category": "paneGeneral"
  });
  const copy = h("div", { className: "zv-default-copy" });
  const titleEl = h("div", { className: "zv-default-title" }, t("defaultBrowserTitle"));
  const subEl = h("div", { className: "zv-default-sub" }, t("defaultBrowserSubNotDefault"));
  copy.appendChild(titleEl);
  copy.appendChild(subEl);

  const btn = h("button", { type: "button", className: "zv-btn small" }, t("defaultBrowserBtn"));
  card.appendChild(copy);
  card.appendChild(btn);

  async function refresh() {
    let isDefault = false;
    try {
      const { ShellService } = ChromeUtils.importESModule(
        "moz-src:///browser/components/shell/ShellService.sys.mjs"
      );
      if (ShellService && typeof ShellService.isDefaultBrowser === "function") {
        isDefault = Boolean(ShellService.isDefaultBrowser(false, true));
      }
    } catch (_) {}
    titleEl.textContent = t("defaultBrowserTitle");
    if (isDefault) {
      subEl.textContent = t("defaultBrowserSubDefault");
      btn.textContent = t("defaultBrowserActive");
      btn.disabled = true;
    } else {
      subEl.textContent = t("defaultBrowserSubNotDefault");
      btn.textContent = t("defaultBrowserBtn");
      btn.disabled = false;
    }
  }

  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      const { ShellService } = ChromeUtils.importESModule(
        "moz-src:///browser/components/shell/ShellService.sys.mjs"
      );
      if (ShellService && typeof ShellService.setDefaultBrowser === "function") {
        await ShellService.setDefaultBrowser(false);
      } else {
        const proto = Cc["@mozilla.org/uriloader/external-protocol-service;1"]
          .getService(Ci.nsIExternalProtocolService);
        proto.loadURI(Services.io.newURI("ms-settings:defaultapps?registeredAppUser=Zerion"));
      }
    } catch (_) {
      try {
        const proto = Cc["@mozilla.org/uriloader/external-protocol-service;1"]
          .getService(Ci.nsIExternalProtocolService);
        proto.loadURI(Services.io.newURI("ms-settings:defaultapps?registeredAppUser=Zerion"));
      } catch (_) {}
    }
    setTimeout(refresh, 700);
  });

  defaultBrowserUI = { card, applyLabels: refresh, refresh };
  refresh();
  return card;
}

function mountDefaultBrowserCardIfPresent() {
  const startup = document.querySelector('setting-group[groupid="startupHome"]') || document.getElementById("startupGroup");
  if (!startup || !startup.parentElement) {
    return;
  }
  let card = document.getElementById("zerionDefaultBrowserCard");
  if (!card) {
    card = buildDefaultBrowserCard();
    card.removeAttribute("data-category");
    startup.parentElement.insertBefore(card, startup);
  } else if (card.parentElement !== startup.parentElement || card.nextElementSibling !== startup) {
    startup.parentElement.insertBefore(card, startup);
  }
}

function ensureVisibleDefaultCategory() {
  if (window.location.hash) {
    return;
  }
  const nav = document.getElementById("categories");
  if (!nav) {
    return;
  }
  const btns = Array.from(nav.querySelectorAll("moz-page-nav-button"));
  const selected = btns.find((b) => b.selected || b.hasAttribute("selected"));
  const hiddenSel = selected && getComputedStyle(selected).display === "none";
  if (!selected || hiddenSel || selected.id === "category-sync" || selected.id === "category-general") {
    if (typeof window.gotoPref === "function") {
      try {
        window.gotoPref("paneHome");
        return;
      } catch (_) {}
    }
    const homeBtn = document.getElementById("category-home");
    if (homeBtn) {
      homeBtn.click();
    }
  }
}

function buildThemeStudio() {
  const wrap = h("div", { id: "zerionThemeStudio", className: "zt-studio" });
  const head = h("div", { className: "zt-head" });
  const titleEl = h("div", { className: "zt-title" }, t("studioTitle"));
  const subEl = h("div", { className: "zt-sub" }, t("studioSub"));
  head.appendChild(titleEl);
  head.appendChild(subEl);
  wrap.appendChild(head);

  const preview = h("div", { className: "zt-preview" });
  const previewBgHolder = h("div", { className: "zt-preview-holder" });
  const previewGlass = h("div", { className: "zt-preview-pill" });
  const previewIcon = h("span", { className: "zt-preview-ico" }, "Z");
  const previewText = h("span", { className: "zt-preview-lbl" }, t("previewLabel"));
  previewGlass.appendChild(previewIcon);
  previewGlass.appendChild(previewText);
  preview.appendChild(previewBgHolder);
  preview.appendChild(previewGlass);
  wrap.appendChild(preview);

  const presetTitle = h("div", { className: "zt-sec-lbl" }, t("presets"));
  wrap.appendChild(presetTitle);
  const presetGrid = h("div", { className: "zt-presets" });
  const presetBtns = {};
  for (const [id, p] of Object.entries(THEME_PRESETS)) {
    const b = h("button", { type: "button", className: "zt-preset-btn" });
    const sw = h("span", { className: "zt-swatch" });
    sw.style.background = p.backdrop === "split"
      ? `linear-gradient(90deg, ${p.bg1} 0%, ${p.bg2} 50%, ${p.bg3} 50%, ${p.bg2} 100%)`
      : `radial-gradient(circle at 30% 25%, ${p.bg1}, ${p.bg2} 58%, ${p.bg3} 100%)`;
    const lbl = h("span", { className: "zt-preset-lbl" }, p.label);
    b.appendChild(sw);
    b.appendChild(lbl);
    b.addEventListener("click", () => {
      activeThemeCfg = sanitizeTheme({ ...p });
      syncStudioControls();
      commitThemeLive(true);
    });
    presetBtns[id] = b;
    presetGrid.appendChild(b);
  }
  wrap.appendChild(presetGrid);

  const segRow = h("div", { className: "zt-ctrl-row" });
  const modeGroup = h("div", { className: "zt-field" });
  const modeLbl = h("span", { className: "zt-lbl" }, t("baseMode"));
  const modeSeg = h("div", { className: "zt-seg" });
  const modeDarkBtn = h("button", { type: "button" }, t("modeDark"));
  const modeLightBtn = h("button", { type: "button" }, t("modeLight"));
  modeSeg.appendChild(modeDarkBtn);
  modeSeg.appendChild(modeLightBtn);
  modeGroup.appendChild(modeLbl);
  modeGroup.appendChild(modeSeg);
  segRow.appendChild(modeGroup);

  const bdGroup = h("div", { className: "zt-field zt-grow" });
  const bdLbl = h("span", { className: "zt-lbl" }, t("backdrop"));
  const bdSeg = h("div", { className: "zt-seg" });
  const bdBtns = {};
  for (const [k, lk] of [["waves", "bdWaves"], ["split", "bdSplit"], ["orbs", "bdOrbs"], ["solid", "bdSolid"], ["image", "bdImage"]]) {
    const bb = h("button", { type: "button" }, t(lk));
    bb.addEventListener("click", () => {
      activeThemeCfg.preset = "custom";
      activeThemeCfg.backdrop = k;
      syncStudioControls();
      commitThemeLive(true);
    });
    bdBtns[k] = bb;
    bdSeg.appendChild(bb);
  }
  bdGroup.appendChild(bdLbl);
  bdGroup.appendChild(bdSeg);
  segRow.appendChild(bdGroup);
  wrap.appendChild(segRow);

  const imgRow = h("div", { className: "zv-row zt-img-row" });
  const fileInput = h("input", { type: "file", accept: "image/png,image/jpeg,image/webp", className: "zv-hidden" });
  const uploadBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("uploadBg"));
  const clearBgBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("clearBg"));
  imgRow.appendChild(fileInput);
  imgRow.appendChild(uploadBtn);
  imgRow.appendChild(clearBgBtn);
  wrap.appendChild(imgRow);

  const colorsGrid = h("div", { className: "zt-colors" });
  function makeColorField(key, labelKey) {
    const box = h("label", { className: "zt-color-box" });
    const inp = h("input", { type: "color" });
    const sp = h("span", { className: "zt-lbl" }, t(labelKey));
    inp.addEventListener("input", () => {
      activeThemeCfg.preset = "custom";
      activeThemeCfg[key] = inp.value;
      syncStudioControls();
      commitThemeLive(false);
    });
    box.appendChild(inp);
    box.appendChild(sp);
    colorsGrid.appendChild(box);
    return { inp, sp };
  }
  const c1 = makeColorField("bg1", "color1");
  const c2 = makeColorField("bg2", "color2");
  const c3 = makeColorField("bg3", "color3");
  const cAcc = makeColorField("accent", "accent");
  wrap.appendChild(colorsGrid);

  const slidersGrid = h("div", { className: "zt-sliders" });
  function makeSlider(key, labelKey, min, max, unit) {
    const box = h("div", { className: "zt-slider-box" });
    const top = h("div", { className: "zt-slider-top" });
    const lbl = h("span", { className: "zt-lbl" }, t(labelKey));
    const val = h("span", { className: "zt-val zv-mono" }, "");
    top.appendChild(lbl);
    top.appendChild(val);
    const inp = h("input", { type: "range", min: String(min), max: String(max), step: "1", className: "zt-range" });
    inp.addEventListener("input", () => {
      activeThemeCfg.preset = "custom";
      activeThemeCfg[key] = Number(inp.value);
      val.textContent = String(inp.value) + unit;
      renderPreview();
      commitThemeLive(false);
    });
    box.appendChild(top);
    box.appendChild(inp);
    slidersGrid.appendChild(box);
    return { lbl, val, inp, unit };
  }
  const sBlur = makeSlider("blur", "blur", 0, 36, "px");
  const sTint = makeSlider("tint", "tint", 0, 65, "%");
  const sShine = makeSlider("shine", "shine", 0, 100, "%");
  const sRefract = makeSlider("refraction", "refraction", 0, 100, "%");
  const sRadius = makeSlider("radius", "radius", 6, 32, "px");
  const sDim = makeSlider("dim", "dim", 0, 75, "%");
  wrap.appendChild(slidersGrid);

  const chromeToggleLabel = h("label", { className: "zv-check" });
  const chromeToggle = h("input", { type: "checkbox" });
  const chromeToggleText = document.createTextNode(t("chromeColors"));
  chromeToggleLabel.appendChild(chromeToggle);
  chromeToggleLabel.appendChild(chromeToggleText);
  wrap.appendChild(chromeToggleLabel);

  const chromeGrid = h("div", { className: "zt-colors" });
  function makeChromeColor(key, labelKey) {
    const box = h("label", { className: "zt-color-box" });
    const inp = h("input", { type: "color" });
    const sp = h("span", { className: "zt-lbl" }, t(labelKey));
    inp.addEventListener("input", () => {
      activeThemeCfg.preset = "custom";
      activeThemeCfg.chromeCustom = true;
      activeThemeCfg[key] = inp.value;
      chromeToggle.checked = true;
      commitThemeLive(false);
    });
    box.appendChild(inp);
    box.appendChild(sp);
    chromeGrid.appendChild(box);
    return { inp, sp };
  }
  const cfFrame = makeChromeColor("chromeFrame", "chromeFrame");
  const cfBar = makeChromeColor("chromeToolbar", "chromeToolbar");
  const cfTab = makeChromeColor("chromeTab", "chromeTab");
  const cfTxt = makeChromeColor("chromeText", "chromeText");
  wrap.appendChild(chromeGrid);

  const actions = h("div", { className: "zv-row zv-spaced" });
  const applyBtn = h("button", { type: "button", className: "zv-btn small" }, t("applyBtn"));
  const exportBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("exportBtn"));
  const importBtn = h("button", { type: "button", className: "zv-btn secondary small" }, t("importBtn"));
  const importInput = h("input", { type: "file", accept: "application/json", className: "zv-hidden" });
  const resetBtn = h("button", { type: "button", className: "zv-btn danger small" }, t("resetBtn"));
  actions.appendChild(applyBtn);
  actions.appendChild(exportBtn);
  actions.appendChild(importBtn);
  actions.appendChild(importInput);
  actions.appendChild(resetBtn);
  wrap.appendChild(actions);

  const statusMsg = h("div", { className: "zv-msg" });
  wrap.appendChild(statusMsg);

  function setMsg(text, kind) {
    statusMsg.textContent = text;
    statusMsg.className = kind ? "zv-msg " + kind : "zv-msg";
  }

  function renderPreview() {
    const cfg = sanitizeTheme(activeThemeCfg);
    previewBgHolder.textContent = "";
    previewBgHolder.appendChild(createBackdropNode(cfg, activeBgData, "ztpv", false));
    previewGlass.style.borderRadius = cfg.radius + "px";
    previewGlass.style.color = cfg.mode === "light" ? "#0f172a" : "#ffffff";
    previewGlass.style.backdropFilter = (cfg.refraction > 0 ? "url(#zerion-lg-refract) " : "") + `blur(${cfg.blur}px) saturate(175%) brightness(${cfg.mode === "light" ? 1.04 : 1.07})`;
    const tt = cfg.tint / 100;
    const isL = cfg.mode === "light";
    previewGlass.style.background = isL
      ? `linear-gradient(135deg, ${hexRgba("#ffffff", Math.min(0.88, tt + 0.24))}, ${hexRgba("#ffffff", Math.max(0.22, tt * 0.72))} 52%, ${hexRgba("#eef3fa", Math.min(0.75, tt + 0.14))})`
      : `linear-gradient(135deg, ${hexRgba("#ffffff", Math.min(0.45, tt + 0.08))}, ${hexRgba("#ffffff", Math.max(0.03, tt * 0.42))} 52%, ${hexRgba("#ffffff", Math.min(0.28, tt * 0.8))})`;
  }

  function syncStudioControls() {
    const cfg = sanitizeTheme(activeThemeCfg);
    for (const [id, b] of Object.entries(presetBtns)) {
      b.classList.toggle("active", cfg.preset === id);
    }
    modeDarkBtn.classList.toggle("active", cfg.mode === "dark");
    modeLightBtn.classList.toggle("active", cfg.mode === "light");
    for (const [k, b] of Object.entries(bdBtns)) {
      b.classList.toggle("active", cfg.backdrop === k);
    }
    c1.inp.value = cfg.bg1;
    c2.inp.value = cfg.bg2;
    c3.inp.value = cfg.bg3;
    cAcc.inp.value = cfg.accent;
    for (const [sObj, val] of [[sBlur, cfg.blur], [sTint, cfg.tint], [sShine, cfg.shine], [sRefract, cfg.refraction], [sRadius, cfg.radius], [sDim, cfg.dim]]) {
      sObj.inp.value = String(val);
      sObj.val.textContent = String(val) + sObj.unit;
    }
    chromeToggle.checked = Boolean(cfg.chromeCustom);
    chromeGrid.classList.toggle("zv-hidden", !cfg.chromeCustom);
    cfFrame.inp.value = cfg.chromeFrame;
    cfBar.inp.value = cfg.chromeToolbar;
    cfTab.inp.value = cfg.chromeTab;
    cfTxt.inp.value = cfg.chromeText;
    imgRow.classList.toggle("zv-hidden", cfg.backdrop !== "image");
    renderPreview();
  }

  function commitThemeLive(immediate) {
    applyThemeToPrefs(activeThemeCfg, activeBgData);
    renderPreview();
    if (themeSaveTimer) {
      clearTimeout(themeSaveTimer);
      themeSaveTimer = null;
    }
    const doSave = async () => {
      await saveAndBroadcastTheme(activeThemeCfg);
    };
    if (immediate) {
      doSave().catch(() => {});
    } else {
      themeSaveTimer = setTimeout(() => {
        themeSaveTimer = null;
        doSave().catch(() => {});
      }, 65);
    }
  }

  modeDarkBtn.addEventListener("click", () => {
    activeThemeCfg.preset = "custom";
    activeThemeCfg.mode = "dark";
    syncStudioControls();
    commitThemeLive(true);
  });

  modeLightBtn.addEventListener("click", () => {
    activeThemeCfg.preset = "custom";
    activeThemeCfg.mode = "light";
    syncStudioControls();
    commitThemeLive(true);
  });

  chromeToggle.addEventListener("change", () => {
    activeThemeCfg.preset = "custom";
    activeThemeCfg.chromeCustom = chromeToggle.checked;
    syncStudioControls();
    commitThemeLive(true);
  });

  uploadBtn.addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => {
    const f = fileInput.files && fileInput.files[0];
    if (!f) {
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = async () => {
        try {
          const maxDim = 1600;
          const scale = Math.min(1, maxDim / Math.max(img.width || 1, img.height || 1));
          const cv = document.createElementNS("http://www.w3.org/1999/xhtml", "canvas");
          cv.width = Math.max(1, Math.round(img.width * scale));
          cv.height = Math.max(1, Math.round(img.height * scale));
          cv.getContext("2d").drawImage(img, 0, 0, cv.width, cv.height);
          const dataUrl = cv.toDataURL("image/jpeg", 0.82);
          activeBgData = await writeStoredBg(dataUrl);
          activeThemeCfg.preset = "custom";
          activeThemeCfg.backdrop = "image";
          syncStudioControls();
          commitThemeLive(true);
          Services.obs.notifyObservers({ wrappedJSObject: { bgUpdated: true } }, "zerion-theme-changed");
          setMsg(t("bgSaved"), "ok");
        } catch (e) {
          setMsg(e.message || t("bgTooBig"), "err");
        }
      };
      img.onerror = () => setMsg(t("bgTooBig"), "err");
      img.src = String(reader.result || "");
    };
    reader.readAsDataURL(f);
    fileInput.value = "";
  });

  clearBgBtn.addEventListener("click", async () => {
    try {
      await writeStoredBg("");
      activeBgData = "";
      activeThemeCfg.backdrop = "waves";
      syncStudioControls();
      commitThemeLive(true);
      Services.obs.notifyObservers({ wrappedJSObject: { bgUpdated: true } }, "zerion-theme-changed");
    } catch (_) {}
  });

  applyBtn.addEventListener("click", async () => {
    await saveAndBroadcastTheme(activeThemeCfg);
    setMsg(t("themeSaved"), "ok");
  });

  exportBtn.addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(sanitizeTheme(activeThemeCfg), null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: "zerion-theme.json" });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setMsg(t("themeExported"), "ok");
  });

  importBtn.addEventListener("click", () => importInput.click());
  importInput.addEventListener("change", () => {
    const f = importInput.files && importInput.files[0];
    if (!f) {
      return;
    }
    const r = new FileReader();
    r.onload = () => {
      try {
        const parsed = JSON.parse(String(r.result || ""));
        activeThemeCfg = sanitizeTheme(parsed);
        syncStudioControls();
        commitThemeLive(true);
        setMsg(t("themeImported"), "ok");
      } catch (_) {
        setMsg(t("themeInvalid"), "err");
      }
    };
    r.readAsText(f);
    importInput.value = "";
  });

  resetBtn.addEventListener("click", async () => {
    activeThemeCfg = sanitizeTheme(THEME_PRESETS["zerion-dark"]);
    await writeStoredBg("");
    activeBgData = "";
    syncStudioControls();
    commitThemeLive(true);
    setMsg(t("themeSaved"), "ok");
  });

  studioUI = {
    syncStudioControls,
    applyLabels() {
      titleEl.textContent = t("studioTitle");
      subEl.textContent = t("studioSub");
      presetTitle.textContent = t("presets");
      previewText.textContent = t("previewLabel");
      modeLbl.textContent = t("baseMode");
      modeDarkBtn.textContent = t("modeDark");
      modeLightBtn.textContent = t("modeLight");
      bdLbl.textContent = t("backdrop");
      bdBtns.waves.textContent = t("bdWaves");
      bdBtns.split.textContent = t("bdSplit");
      bdBtns.orbs.textContent = t("bdOrbs");
      bdBtns.solid.textContent = t("bdSolid");
      bdBtns.image.textContent = t("bdImage");
      uploadBtn.textContent = t("uploadBg");
      clearBgBtn.textContent = t("clearBg");
      c1.sp.textContent = t("color1");
      c2.sp.textContent = t("color2");
      c3.sp.textContent = t("color3");
      cAcc.sp.textContent = t("accent");
      sBlur.lbl.textContent = t("blur");
      sTint.lbl.textContent = t("tint");
      sShine.lbl.textContent = t("shine");
      sRefract.lbl.textContent = t("refraction");
      sRadius.lbl.textContent = t("radius");
      sDim.lbl.textContent = t("dim");
      chromeToggleText.textContent = t("chromeColors");
      cfFrame.sp.textContent = t("chromeFrame");
      cfBar.sp.textContent = t("chromeToolbar");
      cfTab.sp.textContent = t("chromeTab");
      cfTxt.sp.textContent = t("chromeText");
      applyBtn.textContent = t("applyBtn");
      exportBtn.textContent = t("exportBtn");
      importBtn.textContent = t("importBtn");
      resetBtn.textContent = t("resetBtn");
    }
  };

  syncStudioControls();
  return wrap;
}

function mountThemeStudioIfPresent() {
  const pane = document.querySelector('setting-pane[name="appearance"], [data-category="paneAppearance"]');
  if (!pane) {
    return;
  }
  const group = pane.querySelector('setting-group[groupid="browserTheme"]');
  if (!group) {
    return;
  }
  const existing = document.getElementById("zerionThemeStudio");
  if (existing) {
    if (existing.parentElement !== group) {
      group.appendChild(existing);
    }
    return;
  }
  group.appendChild(buildThemeStudio());
}

function buildAboutUpdaterPanel() {
  const box = h("div", { id: "zerionAboutUpdater", className: "zv-update-box" });
  const verLine = h("div", { className: "zv-update-ver" }, "Zerion 4.0.8");
  const keyLine = h("div", { className: "zv-meta-line zv-mono" }, t("updaterKey"));
  const statusLine = h("div", { className: "zv-update-status" }, t("updaterLoading"));
  const notesBox = h("div", { className: "zv-update-notes zv-hidden" });

  const checkStack = h("div", { className: "zv-check-stack" });
  const autoCheckLabel = h("label", { className: "zv-check" });
  const autoCheckInput = h("input", { type: "checkbox" });
  const autoCheckText = document.createTextNode(t("autoCheck"));
  autoCheckLabel.appendChild(autoCheckInput);
  autoCheckLabel.appendChild(autoCheckText);

  const autoDlLabel = h("label", { className: "zv-check" });
  const autoDlInput = h("input", { type: "checkbox" });
  const autoDlText = document.createTextNode(t("autoDownload"));
  autoDlLabel.appendChild(autoDlInput);
  autoDlLabel.appendChild(autoDlText);
  checkStack.appendChild(autoCheckLabel);
  checkStack.appendChild(autoDlLabel);

  const actions = h("div", { className: "zv-row" });
  const checkBtn = h("button", { className: "zv-btn", type: "button" }, t("checkBtn"));
  const downloadBtn = h("button", { className: "zv-btn secondary zv-hidden", type: "button" }, t("downloadBtn"));
  const installBtn = h("button", { className: "zv-btn zv-hidden", type: "button" }, t("restartBtn"));
  const rollbackBtn = h("button", { className: "zv-btn danger zv-hidden", type: "button" }, t("rollbackBtn"));
  actions.appendChild(checkBtn);
  actions.appendChild(downloadBtn);
  actions.appendChild(installBtn);
  actions.appendChild(rollbackBtn);

  box.appendChild(verLine);
  box.appendChild(keyLine);
  box.appendChild(statusLine);
  box.appendChild(notesBox);
  box.appendChild(checkStack);
  box.appendChild(actions);

  aboutUI = {
    autoCheckText,
    autoDlText,
    checkBtn,
    downloadBtn,
    installBtn,
    rollbackBtn
  };

  async function refreshStatus() {
    try {
      const [st, prefs] = await Promise.all([
        bridgeCall("updater", "updater_status", {}),
        bridgeCall("updater", "get_prefs", {})
      ]);
      verLine.textContent = "Zerion " + st.current_version;
      if (st.signing_keys_configured && st.trusted_keys && st.trusted_keys.length) {
        keyLine.textContent = t("updaterKey") + " \u00b7 " + st.trusted_keys[0].id;
      } else {
        keyLine.textContent = t("updaterKeyMissing");
      }
      autoCheckInput.checked = Boolean(prefs.autoCheck);
      autoDlInput.checked = Boolean(prefs.autoDownload);
      rollbackBtn.classList.toggle("zv-hidden", !st.rollback_available);

      if (st.staged) {
        statusLine.textContent = "Zerion " + st.staged.version + " " + t("updaterReady");
        statusLine.className = "zv-update-status ok";
        notesBox.textContent = st.staged.notes || "";
        notesBox.classList.toggle("zv-hidden", !st.staged.notes);
        installBtn.classList.remove("zv-hidden");
        downloadBtn.classList.add("zv-hidden");
      } else if (st.last_error) {
        if (/release missing signed manifest/i.test(st.last_error)) {
          statusLine.textContent = t("updaterUpToDate");
          statusLine.className = "zv-update-status ok";
        } else {
          statusLine.textContent = st.last_error;
          statusLine.className = "zv-update-status err";
        }
      } else {
        statusLine.textContent = t("updaterUpToDate");
        statusLine.className = "zv-update-status ok";
      }
    } catch (e) {
      statusLine.textContent = e.message;
      statusLine.className = "zv-update-status err";
    }
  }

  autoCheckInput.addEventListener("change", () => {
    bridgeCall("updater", "set_prefs", { autoCheck: autoCheckInput.checked }).catch(() => {});
  });

  autoDlInput.addEventListener("change", () => {
    bridgeCall("updater", "set_prefs", { autoDownload: autoDlInput.checked }).catch(() => {});
  });

  checkBtn.addEventListener("click", async () => {
    checkBtn.disabled = true;
    statusLine.textContent = t("updaterChecking");
    statusLine.className = "zv-update-status";
    try {
      const res = await bridgeCall("updater", "updater_check", {});
      if (res.update_available) {
        statusLine.textContent = "Zerion " + res.latest_version + " " + t("updaterAvailable");
        statusLine.className = "zv-update-status ok";
        notesBox.textContent = res.notes || "";
        notesBox.classList.toggle("zv-hidden", !res.notes);
        downloadBtn.classList.remove("zv-hidden");
      } else {
        statusLine.textContent = t("updaterUpToDate");
        statusLine.className = "zv-update-status ok";
        downloadBtn.classList.add("zv-hidden");
      }
    } catch (e) {
      statusLine.textContent = e.message;
      statusLine.className = "zv-update-status err";
    } finally {
      checkBtn.disabled = false;
    }
  });

  downloadBtn.addEventListener("click", async () => {
    downloadBtn.disabled = true;
    statusLine.textContent = t("updaterDownloading");
    statusLine.className = "zv-update-status";
    try {
      const res = await bridgeCall("updater", "updater_download", { elevate: true });
      statusLine.textContent = "Zerion " + res.version + " " + t("updaterVerified");
      statusLine.className = "zv-update-status ok";
      downloadBtn.classList.add("zv-hidden");
      installBtn.classList.remove("zv-hidden");
    } catch (e) {
      statusLine.textContent = e.message;
      statusLine.className = "zv-update-status err";
    } finally {
      downloadBtn.disabled = false;
    }
  });

  installBtn.addEventListener("click", async () => {
    installBtn.disabled = true;
    try {
      const res = await bridgeCall("updater", "updater_install", {});
      statusLine.textContent = res.message || t("restarting");
      statusLine.className = "zv-update-status ok";
      setTimeout(() => {
        Services.startup.quit(Ci.nsIAppStartup.eAttemptQuit);
      }, 600);
    } catch (e) {
      statusLine.textContent = e.message;
      statusLine.className = "zv-update-status err";
      installBtn.disabled = false;
    }
  });

  rollbackBtn.addEventListener("click", async () => {
    rollbackBtn.disabled = true;
    try {
      const res = await bridgeCall("updater", "updater_rollback", {});
      statusLine.textContent = res.message || t("rollingBack");
      statusLine.className = "zv-update-status ok";
      setTimeout(() => {
        Services.startup.quit(Ci.nsIAppStartup.eAttemptQuit);
      }, 600);
    } catch (e) {
      statusLine.textContent = e.message;
      statusLine.className = "zv-update-status err";
      rollbackBtn.disabled = false;
    }
  });

  refreshStatus();
  return box;
}

function mountAboutUpdaterIfPresent() {
  const aboutPane =
    document.querySelector('setting-pane[name="about"]') ||
    document.querySelector('[data-category="paneAbout"]');
  if (!aboutPane) {
    return;
  }

  const groups = Array.from(aboutPane.querySelectorAll("setting-group"));
  const updateGroup =
    groups.find((g) => /update|about/i.test(g.getAttribute("groupid") || "")) ||
    groups[0] ||
    null;

  for (const g of groups) {
    const roots = [g, g.shadowRoot].filter(Boolean);
    for (const r of roots) {
      const bars = r.querySelectorAll(
        'moz-message-bar, [id*="updatesManagedByOS"], [data-l10n-id*="update-managed"], [data-l10n-id*="update-manual"]'
      );
      for (const bar of bars) {
        if (bar.style.getPropertyValue("display") !== "none") {
          bar.style.setProperty("display", "none", "important");
        }
      }
    }
  }

  const existing = document.getElementById("zerionAboutUpdater");
  if (!updateGroup) {
    return;
  }

  if (existing) {
    if (existing.parentElement !== updateGroup) {
      updateGroup.appendChild(existing);
    }
    return;
  }
  updateGroup.appendChild(buildAboutUpdaterPanel());
}

function scheduleMounts() {
  if (mountTimer) {
    return;
  }
  mountTimer = setTimeout(() => {
    mountTimer = null;
    mountAboutUpdaterIfPresent();
    mountThemeStudioIfPresent();
    mountDefaultBrowserCardIfPresent();
  }, 80);
}

function initZerionSettings() {
  const nav = document.getElementById("categories");
  const mainPrefPane = document.getElementById("mainPrefPane");
  const policiesNotice = document.getElementById("policies-container-content");
  if (policiesNotice) {
    policiesNotice.setAttribute("hidden", "true");
    policiesNotice.style.setProperty("display", "none", "important");
  }
  if (!nav || !mainPrefPane) {
    return;
  }

  applyThemeToPrefs(activeThemeCfg, activeBgData);
  readStoredBg().then((bg) => {
    activeBgData = bg;
    applyThemeToPrefs(activeThemeCfg, activeBgData);
    if (studioUI) {
      studioUI.syncStudioControls();
    }
  }).catch(() => {});

  const vaultBtn = document.getElementById("category-zerion-vault");
  const vaultPane = buildVaultPane();
  mainPrefPane.appendChild(vaultPane);
  applyVaultLabels();

  const localeObserver = {
    observe() {
      applyVaultLabels();
      applyAboutLabels();
      if (studioUI) {
        studioUI.applyLabels();
      }
    }
  };
  Services.obs.addObserver(localeObserver, "intl:app-locales-changed");

  const themeObserver = {
    observe() {
      if (ignoringSelfTheme) {
        return;
      }
      activeThemeCfg = readStoredTheme();
      readStoredBg().then((bg) => {
        activeBgData = bg;
        applyThemeToPrefs(activeThemeCfg, activeBgData);
        if (studioUI) {
          studioUI.syncStudioControls();
        }
      }).catch(() => {});
    }
  };
  Services.obs.addObserver(themeObserver, "zerion-theme-changed");

  window.addEventListener(
    "unload",
    () => {
      stopTotpTimer();
      try { Services.obs.removeObserver(localeObserver, "intl:app-locales-changed"); } catch (_) {}
      try { Services.obs.removeObserver(themeObserver, "zerion-theme-changed"); } catch (_) {}
      killDirectVaultHost();
    },
    { once: true }
  );

  window.addEventListener("focus", () => {
    if (defaultBrowserUI) {
      defaultBrowserUI.refresh();
    }
  });

  let vaultActive = false;

  function showVaultPane() {
    vaultActive = true;
    vaultActiveFlag = true;
    mainPrefPane.classList.add("zerion-vault-active");
    vaultPane.removeAttribute("hidden");
    for (const btn of nav.querySelectorAll("moz-page-nav-button")) {
      if (btn.id === "category-zerion-vault") {
        btn.selected = true;
        btn.setAttribute("selected", "true");
      } else {
        btn.selected = false;
        btn.removeAttribute("selected");
      }
    }
    if (window.location.hash !== "#vault") {
      history.replaceState(null, "", "#vault");
    }
    refreshVaultPane();
  }

  function hideVaultPane() {
    vaultActive = false;
    vaultActiveFlag = false;
    stopTotpTimer();
    mainPrefPane.classList.remove("zerion-vault-active");
    vaultPane.setAttribute("hidden", "true");
    if (vaultBtn) {
      vaultBtn.selected = false;
      vaultBtn.removeAttribute("selected");
    }
  }

  if (vaultBtn) {
    vaultBtn.addEventListener(
      "click",
      (e) => {
        e.preventDefault();
        e.stopImmediatePropagation();
        showVaultPane();
      },
      true
    );
  }

  nav.addEventListener(
    "click",
    (e) => {
      const btn = e.target && e.target.closest ? e.target.closest("moz-page-nav-button") : null;
      if (btn && btn.id !== "category-zerion-vault") {
        hideVaultPane();
        if (btn.id === "category-about-firefox") {
          setTimeout(mountAboutUpdaterIfPresent, 120);
        }
        if (btn.id === "category-appearance") {
          setTimeout(mountThemeStudioIfPresent, 120);
        }
        if (btn.id === "category-home") {
          setTimeout(() => {
            mountDefaultBrowserCardIfPresent();
            if (defaultBrowserUI) {
              defaultBrowserUI.refresh();
            }
          }, 120);
        }
      }
    },
    true
  );

  const observer = new MutationObserver(() => {
    if (vaultActive) {
      if (!mainPrefPane.classList.contains("zerion-vault-active")) {
        mainPrefPane.classList.add("zerion-vault-active");
      }
      if (vaultPane.hasAttribute("hidden")) {
        vaultPane.removeAttribute("hidden");
      }
      if (window.location.hash !== "#vault") {
        history.replaceState(null, "", "#vault");
      }
    }
    scheduleMounts();
  });
  observer.observe(mainPrefPane, { childList: true, subtree: true, attributes: true, attributeFilter: ["hidden"] });

  function handleHash(hashOverride) {
    const hash = (typeof hashOverride === "string" ? hashOverride : (window.location.hash || "")).toLowerCase();
    if (hash === "#vault" || hash === "#passwords") {
      showVaultPane();
    } else if (hash === "#about") {
      hideVaultPane();
      const aboutBtn = document.getElementById("category-about-firefox");
      if (aboutBtn) {
        aboutBtn.click();
      }
      setTimeout(mountAboutUpdaterIfPresent, 150);
    } else if (hash === "#appearance" || hash === "#theme" || hash === "#themes") {
      hideVaultPane();
      const appBtn = document.getElementById("category-appearance");
      if (appBtn) {
        appBtn.click();
      }
      setTimeout(mountThemeStudioIfPresent, 150);
    } else {
      hideVaultPane();
    }
  }

  window.addEventListener("hashchange", () => handleHash());
  if (INITIAL_HASH === "#vault" || INITIAL_HASH === "#passwords") {
    showVaultPane();
  }
  setTimeout(() => {
    if (["#about", "#appearance", "#theme", "#themes"].includes(INITIAL_HASH)) {
      handleHash(INITIAL_HASH);
    } else if (INITIAL_HASH === "#vault" || INITIAL_HASH === "#passwords") {
      if (!vaultActive) {
        showVaultPane();
      }
    } else if (window.location.hash) {
      handleHash();
    } else {
      ensureVisibleDefaultCategory();
    }
    mountAboutUpdaterIfPresent();
    mountThemeStudioIfPresent();
    mountDefaultBrowserCardIfPresent();
  }, 150);
  setTimeout(() => {
    if (!vaultActive && !window.location.hash) {
      ensureVisibleDefaultCategory();
    }
    mountDefaultBrowserCardIfPresent();
  }, 600);
  setTimeout(() => {
    if (!vaultActive && !window.location.hash) {
      ensureVisibleDefaultCategory();
    }
    mountDefaultBrowserCardIfPresent();
  }, 1100);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initZerionSettings, { once: true });
} else {
  initZerionSettings();
}
