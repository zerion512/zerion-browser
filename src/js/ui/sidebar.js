import { getLanguage, t } from "../core/i18n.js";
import { el } from "../core/format.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { getViewportBounds, syncViewportGeometry } from "./chrome.js";
import { toast } from "./toast.js";

let lastSidebarSig = "";

function buildBlankTabIcon() {
  const wrap = document.createElement("span");
  wrap.className = "tab-favicon-wrap";
  wrap.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="9"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`;
  return wrap;
}

function makeIconBtn(title, svgMarkup, onClick) {
  const btn = el("button", { type: "button", class: "tab-ctrl-btn", title, onClick });
  btn.innerHTML = svgMarkup;
  return btn;
}

export function renderSidebar() {
  const sidebar = document.getElementById("sidebar");
  sidebar?.classList.toggle("collapsed", !state.sidebarOpen);

  document.querySelectorAll(".dock-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.panel === state.activePanel);
  });

  const tabs = state.snapshot.tabs || [];
  const countNode = document.getElementById("tab-count");
  if (countNode) countNode.textContent = String(tabs.length);

  const pinnedEl = document.getElementById("pinned-list");
  const listEl = document.getElementById("tab-list");
  if (!pinnedEl || !listEl) return;

  const sig = JSON.stringify([
    getLanguage(),
    state.snapshot.active_tab_id,
    state.snapshot.split,
    tabs.map((x) => [x.id, x.title, x.domain, x.url, x.pinned, x.sleeping, x.loading, x.is_newtab])
  ]);
  if (sig === lastSidebarSig) return;
  lastSidebarSig = sig;

  pinnedEl.innerHTML = "";
  listEl.innerHTML = "";

  for (const tab of tabs) {
    const isActive = tab.id === state.snapshot.active_tab_id;
    const isSplitPeer =
      state.snapshot.split.enabled &&
      (state.snapshot.split.primary_tab_id === tab.id ||
        state.snapshot.split.secondary_tab_id === tab.id);

    const displayTitle = tab.is_newtab ? t("new_tab") : tab.title;
    const displayHost = tab.is_newtab ? t("newtab_host_label") : tab.domain;

    if (tab.pinned) {
      const iconNode = tab.is_newtab
        ? buildBlankTabIcon()
        : createSiteLogoElement(tab.domain, tab.title, "tab-favicon-wrap");
      const tile = el(
        "button",
        {
          class: `pinned-tile${isActive ? " active" : ""}${tab.sleeping ? " sleeping" : ""}`,
          title: `${displayTitle}${tab.url ? " - " + tab.url : ""}`,
          onClick: () => selectTab(tab.id),
          onContextmenu: (e) => {
            e.preventDefault();
            togglePin(tab.id);
          }
        },
        [iconNode]
      );
      pinnedEl.appendChild(tile);
      continue;
    }

    let leadingIcon;
    if (tab.loading) {
      leadingIcon = el("span", { class: "loading-dot" });
    } else if (tab.is_newtab) {
      leadingIcon = buildBlankTabIcon();
    } else {
      leadingIcon = createSiteLogoElement(tab.domain, tab.title, "tab-favicon-wrap");
    }

    const row = el(
      "div",
      {
        class: `tab-card${isActive ? " active" : ""}${isSplitPeer ? " split-peer" : ""}${tab.sleeping ? " sleeping" : ""}`,
        onClick: () => selectTab(tab.id)
      },
      [
        leadingIcon,
        el("div", { class: "tab-meta" }, [
          el("span", { class: "tab-name", text: displayTitle, title: tab.url || displayTitle }),
          el("span", { class: "tab-host", text: displayHost })
        ]),
        tab.sleeping ? el("span", { class: "sleep-tag", text: "Zzz" }) : null,
        el("div", { class: "tab-controls" }, [
          makeIconBtn(
            t("tt_pin_tab"),
            `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16h14v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6a1 1 0 0 1 1-1h1V3H7v2h1a1 1 0 0 1 1 1z"/></svg>`,
            (e) => {
              e.stopPropagation();
              togglePin(tab.id);
            }
          ),
          makeIconBtn(
            t("tt_dup_tab"),
            `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
            (e) => {
              e.stopPropagation();
              duplicateTab(tab.id);
            }
          ),
          makeIconBtn(
            t("tt_close_tab"),
            `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
            (e) => {
              e.stopPropagation();
              closeTab(tab.id);
            }
          )
        ])
      ]
    );
    listEl.appendChild(row);
  }
}

export async function createNewTab(url = "") {
  try {
    state.activePanel = null;
    document.getElementById("panel-overlay")?.classList.add("hidden");
    const trimmed = typeof url === "string" ? url.trim() : "";

    if (trimmed) {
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
      const active = getActiveTab();
      if (active && active.is_newtab) {
        state.snapshot = await invoke("tab_navigate", {
          tabId: active.id,
          input: trimmed
        });
        notify();
        syncViewportGeometry();
        return;
      }
    }

    state.snapshot = await invoke("tab_create", {
      url: trimmed,
      workspaceId: state.snapshot.active_workspace_id || null
    });
    notify();
    syncViewportGeometry();

    if (!trimmed) {
      setTimeout(() => {
        const searchBox = document.getElementById("newtab-search-input");
        searchBox?.focus();
      }, 30);
    }
  } catch (err) {
    toast(formatError(err));
  }
}

export async function sleepInactiveTabsNow() {
  try {
    const before = state.snapshot.sleeping_count || 0;
    state.snapshot = await invoke("tab_sleep_inactive");
    notify();
    const after = state.snapshot.sleeping_count || 0;
    toast(after > before ? t("tabs_slept_msg") : t("tabs_no_sleep_msg"));
  } catch (err) {
    toast(formatError(err));
  }
}

export async function duplicateTab(tabId) {
  try {
    state.snapshot = await invoke("tab_duplicate", { tabId });
    state.activePanel = null;
    document.getElementById("panel-overlay")?.classList.add("hidden");
    notify();
    syncViewportGeometry();
  } catch (err) {
    toast(formatError(err));
  }
}

export async function selectTab(tabId) {
  try {
    state.snapshot = await invoke("tab_select", { tabId });
    state.activePanel = null;
    document.getElementById("panel-overlay")?.classList.add("hidden");
    notify();
    syncViewportGeometry();
    const active = getActiveTab();
    if (active?.is_newtab) {
      setTimeout(() => document.getElementById("newtab-search-input")?.focus(), 20);
    }
  } catch (err) {
    toast(formatError(err));
  }
}

export async function closeTab(tabId) {
  try {
    state.snapshot = await invoke("tab_close", { tabId });
    notify();
    syncViewportGeometry();
  } catch (err) {
    toast(formatError(err));
  }
}

export async function togglePin(tabId) {
  try {
    state.snapshot = await invoke("tab_toggle_pin", { tabId });
    notify();
  } catch (err) {
    toast(formatError(err));
  }
}

export async function toggleSplitView() {
  const webTabs = (state.snapshot.tabs || []).filter((tab) => !tab.is_newtab);
  if (state.snapshot.split.enabled) {
    try {
      state.snapshot = await invoke("split_toggle", {
        primaryId: state.snapshot.split.primary_tab_id || "",
        secondaryId: state.snapshot.split.secondary_tab_id || ""
      });
      notify();
      syncViewportGeometry();
    } catch (err) {
      toast(formatError(err));
    }
    return;
  }

  if (webTabs.length < 2) {
    toast(t("split_need_two"));
    return;
  }

  const active = getActiveTab();
  const primary = active && !active.is_newtab ? active.id : webTabs[0].id;
  const secondary = webTabs.find((tab) => tab.id !== primary)?.id;
  if (!secondary) return;

  try {
    state.snapshot = await invoke("split_toggle", {
      primaryId: primary,
      secondaryId: secondary
    });
    state.activePanel = null;
    document.getElementById("panel-overlay")?.classList.add("hidden");
    notify();
    syncViewportGeometry();
  } catch (err) {
    toast(formatError(err));
  }
}
