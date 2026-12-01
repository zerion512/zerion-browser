import { closeAutofillPopover } from "./autofill_popover.js";
import { anchorPopover, clearPopoverAnchor } from "./ui_motion.js";
import { runClearAll } from "../core/clear_all.js";
import { setLanguage, t } from "../core/i18n.js";
import { applyTheme, getActiveThemeId, RADIANT_THEMES } from "../core/themes.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { openPalette } from "./command_palette.js";
import { closeDownloadsPopover } from "./downloads_popover.js";
import { openFindBar } from "./find_bar.js";
import { closePageToolsPopover, openPageToolsPopover } from "./page_tools_popover.js";
import { createNewTab, toggleSplitView } from "./sidebar.js";
import { toast } from "./toast.js";
import { closeUblockPopover } from "./ublock_popover.js";

export function renderBrowserMenu() {
  const btn = document.getElementById("btn-browser-menu");
  const zoomEl = document.getElementById("menu-zoom-val");
  const vaultBadge = document.getElementById("menu-vault-badge");
  const dlBadge = document.getElementById("menu-dl-badge");
  const uboBadge = document.getElementById("menu-ubo-badge");
  const bmBarState = document.getElementById("menu-bmbar-state");

  btn?.classList.toggle("active", Boolean(state.menuOpen));

  const active = getActiveTab();
  if (zoomEl) zoomEl.textContent = `${Math.round((active?.zoom || 1) * 100)}%`;

  if (vaultBadge) {
    vaultBadge.textContent = state.vault.unlocked
      ? state.vault.ram_only ? t("vault_ram") : t("vault_open")
      : t("vault_locked");
    vaultBadge.classList.toggle("ok", Boolean(state.vault.unlocked));
  }

  if (dlBadge) {
    const n = (state.downloads || []).length;
    dlBadge.textContent = String(n);
    dlBadge.classList.toggle("hidden", n === 0);
  }

  if (uboBadge) {
    uboBadge.textContent = String(state.snapshot.blocked_requests || 0);
  }

  if (bmBarState) {
    bmBarState.textContent = state.bookmarksBarOpen ? t("on") : t("off");
    bmBarState.classList.toggle("ok", Boolean(state.bookmarksBarOpen));
  }

  const curLang = state.settings?.language || "auto";
  document.querySelectorAll(".menu-lang-pill").forEach((pill) => {
    pill.classList.toggle("active", pill.dataset.lang === curLang);
  });

  const curTheme = getActiveThemeId();
  document.querySelectorAll(".theme-orb-btn").forEach((orb) => {
    orb.classList.toggle("active", orb.dataset.themeId === curTheme);
  });
}

export function openBrowserMenu() {
  if (state.ublockOpen) closeUblockPopover();
  if (state.toolsOpen) closePageToolsPopover();
  if (state.downloadsOpen) closeDownloadsPopover();
  if (state.autofillOpen) closeAutofillPopover();
  state.menuOpen = true;
  document.getElementById("browser-menu-popover")?.classList.remove("hidden");
  anchorPopover("btn-browser-menu", "browser-menu-card");
  renderBrowserMenu();
  syncViewportGeometry();
}

export function closeBrowserMenu() {
  if (!state.menuOpen) return;
  state.menuOpen = false;
  document.getElementById("browser-menu-popover")?.classList.add("hidden");
  clearPopoverAnchor("browser-menu-card");
  renderBrowserMenu();
  syncViewportGeometry();
}

export function bindBrowserMenu(openPanel) {
  const backdrop = document.getElementById("browser-menu-popover");

  document.getElementById("btn-browser-menu")?.addEventListener("click", () => {
    if (state.menuOpen) closeBrowserMenu();
    else openBrowserMenu();
  });

  backdrop?.addEventListener("click", (e) => {
    if (e.target === backdrop) closeBrowserMenu();
  });

  const runZoom = async (action) => {
    const active = getActiveTab();
    if (!active || active.is_newtab) {
      toast(t("open_site_first"));
      return;
    }
    try {
      state.snapshot = await invoke("tab_eval_action", {
        tabId: active.id,
        action,
        payload: null
      });
      notify();
      renderBrowserMenu();
    } catch (err) {
      toast(formatError(err));
    }
  };

  document.getElementById("menu-new-tab")?.addEventListener("click", async () => {
    closeBrowserMenu();
    await createNewTab("");
  });

  document.getElementById("menu-private-ws")?.addEventListener("click", async () => {
    closeBrowserMenu();
    const priv = (state.snapshot.workspaces || []).find((w) => w.strict_ghost);
    if (priv) {
      try {
        state.snapshot = await invoke("workspace_select", { workspaceId: priv.id });
        state.activePanel = null;
        document.getElementById("panel-overlay")?.classList.add("hidden");
        notify();
        syncViewportGeometry();
      } catch (err) {
        toast(formatError(err));
      }
    }
  });

  document.getElementById("menu-split-view")?.addEventListener("click", async () => {
    closeBrowserMenu();
    await toggleSplitView();
  });

  document.getElementById("menu-toggle-sidebar")?.addEventListener("click", () => {
    closeBrowserMenu();
    state.sidebarOpen = !state.sidebarOpen;
    notify();
    syncViewportGeometry();
  });

  document.getElementById("menu-zoom-out")?.addEventListener("click", () => runZoom("zoom_out"));
  document.getElementById("menu-zoom-in")?.addEventListener("click", () => runZoom("zoom_in"));
  document.getElementById("menu-zoom-reset")?.addEventListener("click", () => runZoom("zoom_reset"));

  document.getElementById("menu-toggle-bmbar")?.addEventListener("click", () => {
    state.bookmarksBarOpen = !state.bookmarksBarOpen;
    notify();
    syncViewportGeometry();
  });

  document.querySelectorAll("[data-menu-panel]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeBrowserMenu();
      openPanel(btn.dataset.menuPanel);
    });
  });

  document.getElementById("menu-find")?.addEventListener("click", () => {
    closeBrowserMenu();
    openFindBar();
  });

  document.getElementById("menu-page-tools")?.addEventListener("click", () => {
    closeBrowserMenu();
    openPageToolsPopover();
  });

  document.getElementById("menu-palette")?.addEventListener("click", () => {
    closeBrowserMenu();
    openPalette();
  });

  document.querySelectorAll(".menu-lang-pill").forEach((pill) => {
    pill.addEventListener("click", async () => {
      const lang = pill.dataset.lang || "auto";
      setLanguage(lang);
      if (state.settings) {
        try {
          state.settings = await invoke("settings_update", {
            next: { ...state.settings, language: lang }
          });
        } catch (err) {
          toast(formatError(err));
        }
      }
      notify();
      renderBrowserMenu();
    });
  });

  const orbWrap = document.getElementById("menu-theme-orbs");
  if (orbWrap && orbWrap.children.length === 0) {
    for (const th of RADIANT_THEMES) {
      const orb = document.createElement("button");
      orb.type = "button";
      orb.className = "theme-orb-btn";
      orb.dataset.themeId = th.id;
      orb.title = th.name;
      orb.style.background = `linear-gradient(135deg, ${th.swatch[0]} 0%, ${th.swatch[1]} 58%, ${th.swatch[2]} 100%)`;
      orb.addEventListener("click", async () => {
        applyTheme(th.id);
        renderBrowserMenu();
        if (state.settings) {
          try {
            state.settings = await invoke("settings_update", {
              next: { ...state.settings, theme: th.id, theme_customized: true }
            });
          } catch (err) {
            toast(formatError(err));
          }
        }
        notify();
      });
      orbWrap.appendChild(orb);
    }
  }

  document.getElementById("menu-clear-session")?.addEventListener("click", async () => {
    closeBrowserMenu();
    await runClearAll();
  });

  document.getElementById("menu-exit")?.addEventListener("click", () => {
    invoke("window_close");
  });
}
