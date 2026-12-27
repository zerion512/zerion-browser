import { t } from "./core/i18n.js";
import { invoke, listen } from "./ipc.js";
import { notify, state } from "./state.js";
import { syncViewportGeometry } from "./ui/chrome.js";
import { clearCredentialPrompt, showCredentialPrompt } from "./ui/pw_prompt.js";
import { applyUpdateStatus, renderUpdateProgress } from "./ui/update_modal.js";
import { refreshDownloadsPanelIfOpen } from "./ui/downloads_panel.js";
import { renderDownloadsPopover } from "./ui/downloads_popover.js";
import { renderUblockPopover } from "./ui/ublock_popover.js";
import { toast } from "./ui/toast.js";

let tabsRefreshInFlight = false;
let tabsRefreshQueued = false;
let tabsRefreshTimer = null;
let lastTabsRefreshMs = 0;

async function runTabsRefreshNow() {
  if (tabsRefreshInFlight) {
    tabsRefreshQueued = true;
    return;
  }
  tabsRefreshInFlight = true;
  lastTabsRefreshMs = performance.now();
  try {
    state.snapshot = await invoke("browser_snapshot");
    notify();
  } finally {
    tabsRefreshInFlight = false;
    if (tabsRefreshQueued) {
      tabsRefreshQueued = false;
      scheduleTabsRefresh();
    }
  }
}

function scheduleTabsRefresh() {
  const elapsed = performance.now() - lastTabsRefreshMs;
  if (!tabsRefreshInFlight && !tabsRefreshTimer && elapsed >= 40) {
    runTabsRefreshNow();
    return;
  }
  if (tabsRefreshTimer) return;
  const wait = Math.max(12, 40 - elapsed);
  tabsRefreshTimer = setTimeout(() => {
    tabsRefreshTimer = null;
    runTabsRefreshNow();
  }, wait);
}

function refreshTabsCoalesced() {
  scheduleTabsRefresh();
}

export async function bindBackendEvents() {
  await listen("zerion://downloads-progress", async () => {
    state.downloads = await invoke("download_list");
    renderDownloadsPopover();
    refreshDownloadsPanelIfOpen();
  });

  await listen("zerion://downloads-changed", async () => {
    state.downloads = await invoke("download_list");
    notify();
    refreshDownloadsPanelIfOpen();
  });

  await listen("zerion://tabs-changed", () => {
    refreshTabsCoalesced();
  });

  await listen("zerion://shield-hit", (ev) => {
    if (typeof ev.payload === "number") {
      state.snapshot.blocked_requests = ev.payload;
      const badge = document.getElementById("ublock-badge");
      if (badge) badge.textContent = String(ev.payload);
      const gdBadge = document.getElementById("gd-shield-badge");
      if (gdBadge) {
        gdBadge.textContent = ev.payload > 999 ? "999+" : String(ev.payload);
        gdBadge.classList.toggle("hidden", ev.payload === 0);
      }
      if (state.ublockOpen) renderUblockPopover();
    }
  });

  await listen("zerion://threat-alert", async (ev) => {
    state.vault = await invoke("vault_status");
    state.posture = await invoke("security_posture");
    notify();
    const raw = String(ev.payload || "");
    toast(raw ? t(raw) : t("vault_locked_msg"));
  });

  await listen("zerion://window-resized", () => {
    syncViewportGeometry(false);
  });

  await listen("zerion://vault-autolocked", async () => {
    state.vault = await invoke("vault_status");
    clearCredentialPrompt();
    notify();
    toast(t("vault_locked_msg"));
  });

  await listen("zerion://credential-prompt", (ev) => { if (ev.payload) showCredentialPrompt(ev.payload); });
  await listen("zerion://credential-prompt-cleared", () => { clearCredentialPrompt(); });
  await listen("zerion://update-required", (ev) => { if (ev.payload) applyUpdateStatus(ev.payload); });
  await listen("zerion://update-progress", (ev) => { if (ev.payload) renderUpdateProgress(ev.payload); });

  await listen("zerion://burned", async () => {
    state.snapshot = await invoke("browser_snapshot");
    state.vault = await invoke("vault_status");
    state.downloads = await invoke("download_list");
    state.activePanel = null;
    state.menuOpen = false;
    state.paletteOpen = false;
    state.wsModalOpen = false;
    state.dialModalOpen = false;
    state.ublockOpen = false;
    state.toolsOpen = false;
    state.downloadsOpen = false;
    state.privacyPopoverOpen = false;
    state.findOpen = false;
    clearCredentialPrompt();
    [
      "panel-overlay",
      "privacy-mode-popover",
      "browser-menu-popover",
      "palette-backdrop",
      "workspace-modal",
      "dial-modal",
      "ublock-popover",
      "tools-popover",
      "downloads-popover",
      "find-bar"
    ].forEach((id) => document.getElementById(id)?.classList.add("hidden"));
    notify();
    syncViewportGeometry();
  });
}
