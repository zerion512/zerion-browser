import { el } from "../core/format.js";
import { t } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { getViewportBounds, syncViewportGeometry } from "./chrome.js";
import { closeTab, createNewTab, selectTab, togglePin } from "./sidebar.js";
import { toast } from "./toast.js";

let loadSafetyTimer = null;
let loadSafetyTabId = null;

function syncLoadingSafetyTimer(active) {
  if (active?.loading) {
    if (loadSafetyTabId !== active.id || !loadSafetyTimer) {
      clearTimeout(loadSafetyTimer);
      loadSafetyTabId = active.id;
      loadSafetyTimer = setTimeout(() => {
        const cur = getActiveTab();
        if (cur && cur.id === loadSafetyTabId && cur.loading) {
          cur.loading = false;
          notify();
        }
        loadSafetyTimer = null;
        loadSafetyTabId = null;
      }, 12000);
    }
  } else if (loadSafetyTimer) {
    clearTimeout(loadSafetyTimer);
    loadSafetyTimer = null;
    loadSafetyTabId = null;
  }
}

function buildBlankTabIcon() {
  const wrap = document.createElement("span");
  wrap.className = "tab-favicon-wrap";
  wrap.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`;
  return wrap;
}

function buildTabIconNode(tab) {
  if (tab.loading) return el("span", { class: "loading-dot" });
  if (tab.is_newtab) return buildBlankTabIcon();
  return createSiteLogoElement(tab.domain, tab.title, "tab-favicon-wrap");
}

function iconKeyForTab(tab) {
  if (tab.loading) return "loading";
  if (tab.is_newtab) return "newtab";
  return `site:${tab.domain || ""}`;
}

export function renderTopBar() {
  const strip = document.getElementById("top-tab-strip");
  const input = document.getElementById("url-input");
  const secBtn = document.getElementById("btn-site-security");
  const secText = document.getElementById("url-security-text");
  const loadBar = document.getElementById("load-bar");
  const chromeRail = document.getElementById("chrome-load-rail");
  const urlLoadPill = document.getElementById("url-loading-pill");
  const urlLoadText = document.getElementById("url-loading-text");
  const reloadBtn = document.getElementById("btn-reload");
  const vpLoadStage = document.getElementById("viewport-loading-stage");
  const vpLoadTitle = document.getElementById("vp-load-title");
  const vpLoadHost = document.getElementById("vp-load-host");
  const zoomBadge = document.getElementById("zoom-badge");
  const gradePill = document.getElementById("url-grade-pill");
  const vaultBtn = document.getElementById("btn-vault-state");
  const vaultText = document.getElementById("vault-pill-text");
  const proxyBtn = document.getElementById("btn-proxy-pill");
  const proxyText = document.getElementById("proxy-pill-text");
  const sidebarToggle = document.getElementById("btn-toggle-sidebar");

  sidebarToggle?.classList.toggle("active", state.sidebarOpen);

  if (strip) {
    const tabs = state.snapshot.tabs || [];
    const existing = new Map();
    Array.from(strip.children).forEach((child) => {
      if (child.dataset?.tabId) existing.set(child.dataset.tabId, child);
    });
    const hadAny = existing.size > 0;
    const keepIds = new Set(tabs.map((tab) => tab.id));

    for (const [id, node] of existing.entries()) {
      if (!keepIds.has(id)) {
        node.remove();
        existing.delete(id);
      }
    }

    tabs.forEach((tab, index) => {
      const isActive = tab.id === state.snapshot.active_tab_id;
      const titleLabel = tab.is_newtab ? t("new_tab") : tab.title;
      const tooltip = tab.is_newtab ? titleLabel : `${tab.title} — ${tab.url}`;
      const ikey = iconKeyForTab(tab);

      let tabNode = existing.get(tab.id);
      if (!tabNode) {
        const iconNode = buildTabIconNode(tab);
        const titleSpan = el("span", { class: "htab-title", text: titleLabel });
        const closeBtn = el("button", {
          type: "button",
          class: "htab-close",
          title: t("close"),
          onClick: (e) => {
            e.stopPropagation();
            closeTab(tab.id);
          }
        });
        closeBtn.innerHTML = `<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;

        tabNode = el(
          "div",
          {
            class: `htab${hadAny ? " tab-enter" : ""}`,
            "data-tab-id": tab.id,
            "data-icon-key": ikey,
            title: tooltip,
            onClick: () => selectTab(tab.id),
            onContextmenu: (e) => {
              e.preventDefault();
              togglePin(tab.id);
            }
          },
          [iconNode, titleSpan, closeBtn]
        );
        if (hadAny) {
          setTimeout(() => tabNode.classList.remove("tab-enter"), 220);
        }
      } else {
        if (tabNode.dataset.iconKey !== ikey) {
          const oldIcon = tabNode.firstElementChild;
          const freshIcon = buildTabIconNode(tab);
          if (oldIcon) tabNode.replaceChild(freshIcon, oldIcon);
          tabNode.dataset.iconKey = ikey;
        }
        const titleSpan = tabNode.querySelector(".htab-title");
        if (titleSpan && titleSpan.textContent !== titleLabel) {
          titleSpan.textContent = titleLabel;
        }
        if (tabNode.title !== tooltip) tabNode.title = tooltip;
        const closeBtn = tabNode.querySelector(".htab-close");
        if (closeBtn) closeBtn.title = t("close");
      }

      tabNode.classList.toggle("active", isActive);
      tabNode.classList.toggle("pinned", Boolean(tab.pinned));
      tabNode.classList.toggle("sleeping", Boolean(tab.sleeping));

      const currentAtIdx = strip.children[index];
      if (currentAtIdx !== tabNode) {
        strip.insertBefore(tabNode, currentAtIdx || null);
      }
    });
  }

  const active = getActiveTab();
  const isWeb = Boolean(active) && !active.is_newtab;

  if (input && document.activeElement !== input) {
    input.value = isWeb ? active.url : "";
  }

  if (secBtn && secText) {
    secBtn.classList.remove("warn", "neutral", "isolated");
    if (isWeb && active.warning_label) {
      secText.textContent = active.warning_label;
      secText.classList.remove("hidden");
      secBtn.classList.add("warn");
    } else if (isWeb && !active.is_https) {
      secText.textContent = "HTTP";
      secText.classList.remove("hidden");
      secBtn.classList.add("warn");
    } else if (isWeb) {
      secText.textContent = "";
      secText.classList.add("hidden");
    } else {
      secText.textContent = "";
      secText.classList.add("hidden");
      secBtn.classList.add("neutral");
    }
  }

  syncLoadingSafetyTimer(active);
  const isLoadingNow = Boolean(active?.loading);
  if (loadBar) {
    loadBar.classList.toggle("hidden", !isLoadingNow);
  }
  if (chromeRail) {
    chromeRail.classList.toggle("active", isLoadingNow);
  }
  if (urlLoadPill) {
    urlLoadPill.classList.toggle("hidden", !isLoadingNow);
  }
  if (urlLoadText) {
    urlLoadText.textContent = t("loading_label");
  }
  if (reloadBtn) {
    reloadBtn.classList.toggle("is-loading", isLoadingNow);
  }
  if (vpLoadStage) {
    vpLoadStage.classList.add("hidden");
    if (vpLoadTitle) vpLoadTitle.textContent = t("loading_label");
    if (vpLoadHost) vpLoadHost.textContent = active?.domain || active?.url || "";
  }

  if (gradePill) {
    if (isWeb) {
      const hasWarn = Boolean(active.warning_label);
      const isHttp = !active.is_https;
      const grade = hasWarn ? "D" : (isHttp ? "C" : "A+");
      gradePill.textContent = grade;
      gradePill.classList.remove("hidden", "warn", "danger");
      if (hasWarn) gradePill.classList.add("danger");
      else if (isHttp) gradePill.classList.add("warn");
    } else {
      gradePill.classList.add("hidden");
    }
  }

  if (zoomBadge) {
    if (isWeb && Math.abs(active.zoom - 1.0) > 0.01) {
      zoomBadge.textContent = `${Math.round(active.zoom * 100)}%`;
      zoomBadge.classList.remove("hidden");
    } else {
      zoomBadge.classList.add("hidden");
    }
  }

  if (proxyBtn && proxyText) {
    const p1 = (state.settings?.socks5_proxy || "").trim();
    const activeProxy = Boolean(p1);
    proxyBtn.classList.toggle("active", activeProxy);
    if (!activeProxy) {
      proxyText.textContent = "";
      proxyText.classList.add("hidden");
    } else {
      const saved = (state.settings?.saved_proxies || []).find((x) => x.url === p1);
      proxyText.textContent = saved?.label ? saved.label.slice(0, 14) : "Proxy";
      proxyText.classList.remove("hidden");
    }
  }

  if (vaultBtn && vaultText) {
    vaultBtn.classList.toggle("unlocked", state.vault.unlocked);
    if (state.vault.unlocked) {
      vaultText.textContent = state.vault.ram_only ? t("vault_ram") : t("vault_open");
    } else {
      vaultText.textContent = t("vault");
    }
  }
}

export function bindTopBar(openPanel) {
  const form = document.getElementById("url-form");
  const input = document.getElementById("url-input");

  document.getElementById("btn-top-new-tab")?.addEventListener("click", () => createNewTab(""));
  document.getElementById("btn-toggle-sidebar")?.addEventListener("click", () => {
    state.sidebarOpen = !state.sidebarOpen;
    notify();
    syncViewportGeometry();
  });

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = input.value.trim();
    if (!raw) return;
    const active = getActiveTab();
    if (!active) {
      await createNewTab(raw);
      return;
    }
    active.loading = true;
    notify();
    try {
      const bounds = getViewportBounds();
      if (bounds) {
        await invoke("viewport_update", {
          x: bounds.x,
          y: bounds.y,
          width: bounds.width,
          height: bounds.height,
          visible: true
        });
      }
      state.snapshot = await invoke("tab_navigate", {
        tabId: active.id,
        input: raw
      });
      state.activePanel = null;
      document.getElementById("panel-overlay")?.classList.add("hidden");
      notify();
      syncViewportGeometry();
      input.blur();
    } catch (err) {
      toast(formatError(err));
    }
  });

  const runAction = async (action) => {
    const active = getActiveTab();
    if (!active || active.is_newtab) return;
    try {
      state.snapshot = await invoke("tab_eval_action", {
        tabId: active.id,
        action,
        payload: null
      });
      notify();
    } catch (err) {
      toast(formatError(err));
    }
  };

  document.getElementById("btn-back")?.addEventListener("click", () => runAction("back"));
  document.getElementById("btn-forward")?.addEventListener("click", () => runAction("forward"));
  document.getElementById("btn-reload")?.addEventListener("click", () => {
    const active = getActiveTab();
    if (!active || active.is_newtab) return;
    if (active.loading) {
      active.loading = false;
      notify();
      runAction("stop");
    } else {
      active.loading = true;
      notify();
      runAction("reload");
    }
  });

  document.getElementById("btn-home")?.addEventListener("click", async () => {
    try {
      state.snapshot = await invoke("tab_show_home");
      state.activePanel = null;
      state.globeFocus = false;
      document.getElementById("panel-overlay")?.classList.add("hidden");
      notify();
      syncViewportGeometry();
    } catch (err) {
      toast(formatError(err));
    }
  });

  document.getElementById("btn-site-security")?.addEventListener("click", () => openPanel("privacy"));
  document.getElementById("url-grade-pill")?.addEventListener("click", () => openPanel("privacy"));
  document.getElementById("btn-proxy-pill")?.addEventListener("click", () => {
    window.__zerionSettingsTab = "network";
    openPanel("settings");
  });
  document.getElementById("btn-vault-state")?.addEventListener("click", () => openPanel("vault"));

  document.getElementById("btn-bookmark-page")?.addEventListener("click", async () => {
    const active = getActiveTab();
    if (!active || active.is_newtab) {
      toast(t("open_site_first"));
      return;
    }
    if (!state.vault.unlocked) {
      openPanel("vault");
      toast(t("open_vault_first"));
      return;
    }
    try {
      await invoke("vault_add_bookmark", {
        input: { title: active.title, url: active.url, folder: "General" }
      });
      state.vault = await invoke("vault_status");
      notify();
      toast(t("saved_msg"));
    } catch (err) {
      toast(formatError(err));
    }
  });
}
