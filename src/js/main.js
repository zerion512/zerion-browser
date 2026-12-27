import { runClearAll } from "./core/clear_all.js";
import { invalidateRender } from "./core/render_guard.js";
import { applyTheme, initSavedTheme } from "./core/themes.js";
import { getDefaultCountryForLang, initI18n, onLanguageChange, t } from "./core/i18n.js";
import { bindShortcuts } from "./core/shortcuts.js";
import { bindBackendEvents } from "./events.js";
import { formatError, invoke } from "./ipc.js";
import { notify, state, subscribe } from "./state.js";
import { bindBookmarksBar, renderBookmarksBar } from "./ui/bookmarks_bar.js";
import { renderBookmarksPanel } from "./ui/bookmarks_panel.js";
import { bindBrowserMenu, closeBrowserMenu, renderBrowserMenu } from "./ui/browser_menu.js";
import { bindWindowControls, syncViewportGeometry } from "./ui/chrome.js";
import { initCommandPalette } from "./ui/command_palette.js";
import { renderDnsPanel } from "./ui/dns_panel.js";
import { renderDownloadsPanel } from "./ui/downloads_panel.js";
import { bindDownloadsPopover, closeDownloadsPopover, renderDownloadsPopover } from "./ui/downloads_popover.js";
import { renderExtensionsPanel } from "./ui/extensions_panel.js";
import { bindFindBar } from "./ui/find_bar.js";
import { bindGlassDock, closePrivacyModePopover, renderGlassDock } from "./ui/glass_dock.js";
import { flyGlobeToCountry, startGlobeBackground } from "./ui/globe_3d.js";
import { renderHistoryPanel } from "./ui/history_panel.js";
import { bindInfoTooltips } from "./ui/info_tip.js";
import { renderLockerPanel } from "./ui/locker_panel.js";
import { bindNewsWidget, loadCountryNews, setDefaultNewsCountry, setNewsDrawerOpen } from "./ui/news_widget.js";
import { bindNewTab, renderNewTab } from "./ui/newtab.js";
import { renderNotesPanel } from "./ui/notes_panel.js";
import { bindPageToolsPopover, closePageToolsPopover, renderPageToolsPopover } from "./ui/page_tools_popover.js";
import { renderPrivacyPanel } from "./ui/privacy_panel.js";
import { renderSettingsPanel } from "./ui/settings_panel.js";
import { createNewTab, renderSidebar, sleepInactiveTabsNow } from "./ui/sidebar.js";
import { toast } from "./ui/toast.js";
import { bindTopBar, renderTopBar } from "./ui/topbar.js";
import { bindUblockPopover, closeUblockPopover, renderUblockPopover } from "./ui/ublock_popover.js";
import { bindInteractiveMotion } from "./ui/ui_motion.js";
import { bindCredentialPrompt, renderCredentialPrompt, showCredentialPrompt } from "./ui/pw_prompt.js";
import { applyUpdateStatus, bindUpdateModal } from "./ui/update_modal.js";
import { cleanupVaultTimers, renderVaultPanel } from "./ui/vault_panel.js";
import { bindWorkspaceModal, renderWorkspaces } from "./ui/workspaces.js";

const PANEL_ICONS = {
  vault: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  locker: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`,
  extensions: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L4 5v6c0 5.5 3.4 9.8 8 11 4.6-1.2 8-5.5 8-11V5l-8-3z"/></svg>`,
  notes: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`,
  bookmarks: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`,
  downloads: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  privacy: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
  dns: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`,
  history: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 15"/></svg>`,
  settings: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`
};

const PANELS = {
  vault: { key: "vault", render: renderVaultPanel },
  locker: { key: "file_locker", render: renderLockerPanel },
  extensions: { key: "addons", render: renderExtensionsPanel },
  notes: { key: "notes", render: renderNotesPanel },
  bookmarks: { key: "bookmarks", render: renderBookmarksPanel },
  downloads: { key: "downloads", render: renderDownloadsPanel },
  privacy: { key: "security", render: renderPrivacyPanel },
  dns: { title: "DNS", render: renderDnsPanel },
  history: { key: "history", render: renderHistoryPanel },
  settings: { key: "settings", render: renderSettingsPanel }
};

function closePanel() {
  cleanupVaultTimers();
  invalidateRender(document.getElementById("panel-body"));
  state.activePanel = null;
  document.getElementById("panel-overlay")?.classList.add("hidden");
  notify();
  syncViewportGeometry();
}

async function renderCurrentPanel(key) {
  const meta = PANELS[key];
  if (!meta) return;
  const titleEl = document.getElementById("panel-title");
  const iconEl = document.getElementById("panel-icon");
  const subEl = document.getElementById("panel-subtitle");
  const bodyEl = document.getElementById("panel-body");
  if (titleEl) titleEl.textContent = meta.key ? t(meta.key) : meta.title;
  if (iconEl) iconEl.innerHTML = PANEL_ICONS[key] || PANEL_ICONS.settings;
  if (subEl) subEl.textContent = "";
  try {
    await meta.render(
      bodyEl,
      (sub) => {
        if (subEl) subEl.textContent = sub;
      },
      closePanel
    );
  } catch (err) {
    toast(formatError(err));
  }
}

async function openPanel(key) {
  if (state.menuOpen) closeBrowserMenu();
  if (state.ublockOpen) closeUblockPopover();
  if (state.toolsOpen) closePageToolsPopover();
  if (state.updateRequired) return;
  if (state.downloadsOpen) closeDownloadsPopover();
  if (state.privacyPopoverOpen) closePrivacyModePopover();
  if (state.activePanel === key) {
    closePanel();
    return;
  }
  if (!PANELS[key]) return;
  cleanupVaultTimers();

  state.activePanel = key;
  const overlay = document.getElementById("panel-overlay");
  const bodyEl = document.getElementById("panel-body");
  overlay?.classList.remove("hidden");
  if (bodyEl) {
    invalidateRender(bodyEl);
    bodyEl.scrollTop = 0;
  }
  notify();
  syncViewportGeometry();
  await renderCurrentPanel(key);
}

window.addEventListener("error", (ev) => {
  toast(ev.message || "UI error");
});

window.addEventListener("unhandledrejection", (ev) => {
  toast(formatError(ev.reason));
});

async function bootstrap() {
  initSavedTheme();
  bindInfoTooltips();
  bindInteractiveMotion();
  bindWindowControls();
  bindTopBar(openPanel);
  bindGlassDock(openPanel);
  bindBookmarksBar();
  bindBrowserMenu(openPanel);
  bindDownloadsPopover(openPanel);
  bindPageToolsPopover();
  bindUblockPopover(openPanel);
  bindCredentialPrompt();
  bindUpdateModal();
  bindNewTab(openPanel);
  bindWorkspaceModal();
  bindFindBar();
  initCommandPalette(openPanel);
  bindShortcuts(closePanel, openPanel);
  startGlobeBackground((countryCode, countryName) => {
    setNewsDrawerOpen(true);
    loadCountryNews(countryCode, countryName, false);
  });
  bindNewsWidget();

  document.getElementById("panel-close")?.addEventListener("click", closePanel);
  document.getElementById("btn-sleep-ram")?.addEventListener("click", sleepInactiveTabsNow);
  document.getElementById("btn-clear-all")?.addEventListener("click", runClearAll);

  document.querySelectorAll(".dock-btn").forEach((btn) => {
    btn.addEventListener("click", () => openPanel(btn.dataset.panel));
  });

  subscribe(() => {
    renderWorkspaces();
    renderSidebar();
    renderTopBar();
    renderGlassDock();
    renderBookmarksBar();
    renderBrowserMenu();
    renderDownloadsPopover();
    renderPageToolsPopover();
    renderUblockPopover();
    renderNewTab();
    renderCredentialPrompt();
  });

  onLanguageChange(() => {
    if (state.activePanel) {
      renderCurrentPanel(state.activePanel);
    }
  });

  try {
    const [snap, vault, settings, posture, engineReport, exts, downloads, quickTabs] = await Promise.all([
      invoke("browser_snapshot"),
      invoke("vault_status"),
      invoke("settings_get"),
      invoke("security_posture"),
      invoke("privacy_engine_status").catch(() => null),
      invoke("ext_list"),
      invoke("download_list"),
      invoke("quicktabs_list")
    ]);
    state.snapshot = snap;
    state.vault = vault;
    state.settings = settings;
    state.posture = posture;
    state.engineReport = engineReport;
    state.extensions = exts;
    state.downloads = downloads;
    state.quickTabs = quickTabs;
    if (settings?.theme_customized && settings?.theme) applyTheme(settings.theme);
    else applyTheme("obsidian");
    await initI18n(settings?.language || "auto");
    const defCountry = getDefaultCountryForLang();
    setDefaultNewsCountry(defCountry.code, defCountry.name);
    flyGlobeToCountry(defCountry.code);
    await bindBackendEvents();
    const [updSt, pendingMeta] = await Promise.all([
      invoke("update_status").catch(() => null),
      invoke("vault_get_pending_credential").catch(() => null)
    ]);
    if (updSt) applyUpdateStatus(updSt);
    if (pendingMeta) showCredentialPrompt(pendingMeta);
    const initialUrl = await invoke("startup_url_take").catch(() => null);
    if (initialUrl) {
      await createNewTab(initialUrl);
    }
  } catch (err) {
    await initI18n("auto");
    toast(formatError(err));
  }

  notify();
  syncViewportGeometry();
}

bootstrap();
