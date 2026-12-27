import { runClearAll } from "../core/clear_all.js";
import { el } from "../core/format.js";
import { t, tf } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { createNewTab, selectTab, sleepInactiveTabsNow, toggleSplitView } from "./sidebar.js";
import { toast } from "./toast.js";

let openPanelFn = null;
let selectedIdx = 0;

function updateSelection() {
  const items = Array.from(document.querySelectorAll(".palette-item"));
  if (items.length === 0) return;
  selectedIdx = Math.max(0, Math.min(selectedIdx, items.length - 1));
  items.forEach((node, idx) => {
    node.classList.toggle("selected", idx === selectedIdx);
  });
  items[selectedIdx]?.scrollIntoView({ block: "nearest" });
}

export function initCommandPalette(openPanel) {
  openPanelFn = openPanel;
  const backdrop = document.getElementById("palette-backdrop");
  const input = document.getElementById("palette-input");

  backdrop?.addEventListener("click", (e) => {
    if (e.target === backdrop) closePalette();
  });

  input?.addEventListener("input", () => {
    selectedIdx = 0;
    renderItems(input.value);
  });
  input?.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closePalette();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      selectedIdx += 1;
      updateSelection();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      selectedIdx -= 1;
      updateSelection();
    } else if (e.key === "Enter") {
      const active = document.querySelector(".palette-item.selected") || document.querySelector(".palette-item");
      if (active) active.click();
    }
  });
}

export function openPalette() {
  state.paletteOpen = true;
  document.getElementById("palette-backdrop")?.classList.remove("hidden");
  syncViewportGeometry();
  const input = document.getElementById("palette-input");
  if (input) {
    input.value = "";
    input.focus();
  }
  selectedIdx = 0;
  renderItems("");
}

export function closePalette() {
  if (!state.paletteOpen) return;
  state.paletteOpen = false;
  document.getElementById("palette-backdrop")?.classList.add("hidden");
  notify();
  syncViewportGeometry();
}

function getCommands() {
  const base = [
    { label: t("pal_new_tab"), hint: "Ctrl+T", run: () => createNewTab("") },
    { label: t("pal_sleep"), hint: "RAM", run: () => sleepInactiveTabsNow() },
    { label: t("pal_split"), hint: "Ctrl+\\", run: () => toggleSplitView() },
    {
      label: t("pal_split_70"),
      hint: t("menu_split"),
      run: async () => {
        state.snapshot = await invoke("split_set_ratio", { ratio: 0.7 });
        notify();
      }
    },
    {
      label: t("pal_split_50"),
      hint: t("menu_split"),
      run: async () => {
        state.snapshot = await invoke("split_set_ratio", { ratio: 0.5 });
        notify();
      }
    },
    {
      label: t("pal_close_others"),
      hint: t("tabs"),
      run: async () => {
        const active = getActiveTab();
        if (!active) return;
        state.snapshot = await invoke("tab_close_others", { keepTabId: active.id });
        notify();
        syncViewportGeometry();
      }
    },
    {
      label: t("pal_pin_win"),
      hint: "Window",
      run: async () => {
        const pinned = await invoke("window_toggle_always_on_top");
        state.alwaysOnTop = Boolean(pinned);
        notify();
        toast(pinned ? t("win_pinned") : t("win_unpinned"));
      }
    },
    {
      label: t("pal_sidebar"),
      hint: "Ctrl+B",
      run: () => {
        state.sidebarOpen = !state.sidebarOpen;
        notify();
        syncViewportGeometry();
      }
    },
    { label: t("pal_vault"), hint: t("vault"), run: () => openPanelFn("vault") },
    { label: t("pal_locker"), hint: ".zrn", run: () => openPanelFn("locker") },
    { label: t("pal_ext"), hint: ".xpi", run: () => openPanelFn("extensions") },
    { label: t("pal_bm"), hint: t("bookmarks"), run: () => openPanelFn("bookmarks") },
    { label: t("pal_notes"), hint: t("notes"), run: () => openPanelFn("notes") },
    { label: t("pal_dl"), hint: "Ctrl+J", run: () => openPanelFn("downloads") },
    { label: t("pal_sec"), hint: t("security"), run: () => openPanelFn("privacy") },
    { label: t("pal_dns"), hint: "DoH", run: () => openPanelFn("dns") },
    { label: t("pal_hist"), hint: "Ctrl+H", run: () => openPanelFn("history") },
    { label: t("pal_settings"), hint: "Ctrl+,", run: () => openPanelFn("settings") },
    {
      label: t("os_default_btn"),
      hint: "Windows",
      run: async () => {
        try {
          await invoke("os_set_default_browser");
          toast(t("os_default_opened"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    {
      label: t("os_desktop_t"),
      hint: "Shortcut",
      run: async () => {
        try {
          const st = await invoke("os_integration_status");
          const next = !st.desktop_shortcut;
          await invoke("os_toggle_desktop_shortcut", { enable: next });
          toast(next ? t("os_shortcut_created") : t("os_shortcut_removed"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    {
      label: t("os_taskbar_btn"),
      hint: "Taskbar",
      run: async () => {
        try {
          await invoke("os_pin_to_taskbar");
          toast(t("os_taskbar_hint"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    {
      label: t("pal_lock"),
      hint: "Ctrl+Shift+L",
      run: async () => {
        state.vault = await invoke("vault_lock");
        notify();
        toast(t("vault_locked_msg"));
      }
    },
    { label: t("pal_burn"), hint: "Ctrl+Shift+Del", run: () => runClearAll() }
  ];

  const tabs = (state.snapshot.tabs || []).map((tab) => ({
    label: `${t("active_tab")}: ${tab.is_newtab ? t("new_tab") : tab.title}`,
    hint: tab.domain || "Zerion",
    run: () => selectTab(tab.id)
  }));

  return [...base, ...tabs];
}

function renderItems(query) {
  const list = document.getElementById("palette-list");
  if (!list) return;
  list.innerHTML = "";
  const q = query.trim().toLowerCase();

  const matches = getCommands().filter(
    (c) => !q || c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q)
  );

  if (q && matches.length === 0) {
    matches.push({
      label: tf("pal_open_q", { q: query.trim() }),
      hint: t("open_btn"),
      run: () => createNewTab(query.trim())
    });
  }

  matches.slice(0, 14).forEach((cmd, idx) => {
    list.appendChild(
      el(
        "button",
        {
          class: `palette-item${idx === selectedIdx ? " selected" : ""}`,
          onMouseenter: () => {
            selectedIdx = idx;
            updateSelection();
          },
          onClick: () => {
            closePalette();
            cmd.run();
          }
        },
        [
          el("span", { text: cmd.label }),
          el("span", { class: "kbd", text: cmd.hint })
        ]
      )
    );
  });
}
