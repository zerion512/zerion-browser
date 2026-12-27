import { t } from "./i18n.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { closeBrowserMenu } from "../ui/browser_menu.js";
import { syncViewportGeometry } from "../ui/chrome.js";
import { closePalette, openPalette } from "../ui/command_palette.js";
import { closeDownloadsPopover } from "../ui/downloads_popover.js";
import { closeFindBar, openFindBar } from "../ui/find_bar.js";
import { closeDialModal } from "../ui/newtab.js";
import { closePageToolsPopover } from "../ui/page_tools_popover.js";
import { closeTab, createNewTab, toggleSplitView } from "../ui/sidebar.js";
import { toast } from "../ui/toast.js";
import { closePrivacyModePopover } from "../ui/glass_dock.js";
import { closeUblockPopover } from "../ui/ublock_popover.js";
import { closeWorkspaceModal } from "../ui/workspaces.js";
import { runClearAll } from "./clear_all.js";

export function bindShortcuts(closePanel, openPanel) {
  window.addEventListener("keydown", async (e) => {
    if (state.updateRequired) return;
    const ctrl = e.ctrlKey || e.metaKey;

    if (e.key === "Escape") {
      if (state.dialModalOpen) closeDialModal();
      else if (state.wsModalOpen) closeWorkspaceModal();
      else if (state.menuOpen) closeBrowserMenu();
      else if (state.downloadsOpen) closeDownloadsPopover();
      else if (state.toolsOpen) closePageToolsPopover();
      else if (state.privacyPopoverOpen) closePrivacyModePopover();
      else if (state.ublockOpen) closeUblockPopover();
      else if (state.paletteOpen) closePalette();
      else if (state.findOpen) closeFindBar();
      else if (state.activePanel) closePanel();
      return;
    }

    if (e.altKey && e.key === "ArrowLeft") {
      e.preventDefault();
      await runActive("back");
      return;
    }
    if (e.altKey && e.key === "ArrowRight") {
      e.preventDefault();
      await runActive("forward");
      return;
    }

    if (!ctrl) return;
    const k = e.key.toLowerCase();

    if (k === "t" && !e.shiftKey) {
      e.preventDefault();
      await createNewTab("");
    } else if (k === "t" && e.shiftKey) {
      e.preventDefault();
      try {
        state.snapshot = await invoke("tab_reopen_closed");
        notify();
        syncViewportGeometry();
      } catch (err) {
        toast(formatError(err));
      }
    } else if (k === "w") {
      e.preventDefault();
      const active = getActiveTab();
      if (active) await closeTab(active.id);
    } else if (k === "r") {
      e.preventDefault();
      await runActive("reload");
    } else if (k === "l" && !e.shiftKey) {
      e.preventDefault();
      const box = document.getElementById("url-input");
      box?.focus();
      box?.select();
    } else if (k === "l" && e.shiftKey) {
      e.preventDefault();
      try {
        state.vault = await invoke("vault_lock");
        notify();
        toast(t("vault_locked_zeroized"));
      } catch (err) {
        toast(formatError(err));
      }
    } else if (k === "k") {
      e.preventDefault();
      if (state.paletteOpen) closePalette();
      else openPalette();
    } else if (k === "b" && e.shiftKey) {
      e.preventDefault();
      state.bookmarksBarOpen = !state.bookmarksBarOpen;
      notify();
      syncViewportGeometry();
    } else if (k === "b" && !e.shiftKey) {
      e.preventDefault();
      state.sidebarOpen = !state.sidebarOpen;
      notify();
      syncViewportGeometry();
    } else if (k === "h") {
      e.preventDefault();
      openPanel?.("history");
    } else if (k === "j") {
      e.preventDefault();
      openPanel?.("downloads");
    } else if (e.key === ",") {
      e.preventDefault();
      openPanel?.("settings");
    } else if (e.code === "Backslash") {
      e.preventDefault();
      await toggleSplitView();
    } else if (k === "f") {
      e.preventDefault();
      openFindBar();
    } else if (k === "=" || k === "+") {
      e.preventDefault();
      await runActive("zoom_in");
    } else if (k === "-") {
      e.preventDefault();
      await runActive("zoom_out");
    } else if (k === "0") {
      e.preventDefault();
      await runActive("zoom_reset");
    } else if (e.shiftKey && e.key === "Delete") {
      e.preventDefault();
      await runClearAll();
    }
  });
}

async function runActive(action) {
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
}
