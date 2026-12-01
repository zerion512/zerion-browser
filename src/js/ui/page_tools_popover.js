import { closeAutofillPopover } from "./autofill_popover.js";
import { anchorPopover, clearPopoverAnchor } from "./ui_motion.js";
import { t } from "../core/i18n.js";
import { closeBrowserMenu } from "./browser_menu.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { toggleSplitView } from "./sidebar.js";
import { toast } from "./toast.js";
import { closeDownloadsPopover } from "./downloads_popover.js";
import { closeUblockPopover } from "./ublock_popover.js";

export function renderPageToolsPopover() {
  const active = getActiveTab();
  const isWeb = Boolean(active) && !active.is_newtab;

  const zoomVal = document.getElementById("tool-zoom-value");
  if (zoomVal) {
    zoomVal.textContent = `${Math.round((active?.zoom || 1) * 100)}%`;
  }

  document.getElementById("btn-page-tools")?.classList.toggle("active", state.toolsOpen);
  document.getElementById("tool-reader")?.classList.toggle("active", Boolean(isWeb && active.reader_active));
  document.getElementById("tool-mono")?.classList.toggle("active", Boolean(isWeb && active.mono_dark));
  document.getElementById("tool-mute")?.classList.toggle("active", Boolean(isWeb && active.muted));
  document.getElementById("tool-split")?.classList.toggle("active", Boolean(state.snapshot.split.enabled));
  document.getElementById("tool-pin-top")?.classList.toggle("active", Boolean(state.alwaysOnTop));
}

export function openPageToolsPopover() {
  if (state.ublockOpen) closeUblockPopover();
  if (state.downloadsOpen) closeDownloadsPopover();
  if (state.menuOpen) closeBrowserMenu();
  if (state.autofillOpen) closeAutofillPopover();
  state.toolsOpen = true;
  document.getElementById("tools-popover")?.classList.remove("hidden");
  anchorPopover("btn-page-tools", "tools-card");
  renderPageToolsPopover();
  syncViewportGeometry();
}

export function closePageToolsPopover() {
  if (!state.toolsOpen) return;
  state.toolsOpen = false;
  document.getElementById("tools-popover")?.classList.add("hidden");
  clearPopoverAnchor("tools-card");
  renderPageToolsPopover();
  syncViewportGeometry();
}

export function bindPageToolsPopover() {
  const backdrop = document.getElementById("tools-popover");

  document.getElementById("btn-page-tools")?.addEventListener("click", () => {
    if (state.toolsOpen) closePageToolsPopover();
    else openPageToolsPopover();
  });

  backdrop?.addEventListener("click", (e) => {
    if (e.target === backdrop) closePageToolsPopover();
  });

  const runTabAction = async (action, msgKey = null, autoClose = false) => {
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
      if (msgKey) toast(t(msgKey));
      if (autoClose) closePageToolsPopover();
    } catch (err) {
      toast(formatError(err));
    }
  };

  document.getElementById("tool-zoom-out")?.addEventListener("click", () => runTabAction("zoom_out"));
  document.getElementById("tool-zoom-in")?.addEventListener("click", () => runTabAction("zoom_in"));
  document.getElementById("tool-zoom-reset")?.addEventListener("click", () => runTabAction("zoom_reset"));
  document.getElementById("tool-copy-clean")?.addEventListener("click", () =>
    runTabAction("copy_clean_url", "url_copied_msg", true)
  );
  document.getElementById("tool-reader")?.addEventListener("click", () =>
    runTabAction("reader", "reader_toggled", true)
  );
  document.getElementById("tool-mono")?.addEventListener("click", () =>
    runTabAction("mono_dark", "mono_toggled", true)
  );
  document.getElementById("tool-mute")?.addEventListener("click", () =>
    runTabAction("mute_toggle", "audio_toggled", true)
  );
  document.getElementById("tool-pip")?.addEventListener("click", () =>
    runTabAction("pip", null, true)
  );
  document.getElementById("tool-clear-site")?.addEventListener("click", () =>
    runTabAction("clear_tab_data", "tab_data_cleared", true)
  );

  document.getElementById("tool-split")?.addEventListener("click", async () => {
    closePageToolsPopover();
    await toggleSplitView();
  });

  document.getElementById("tool-pin-top")?.addEventListener("click", async () => {
    try {
      const pinned = await invoke("window_toggle_always_on_top");
      state.alwaysOnTop = Boolean(pinned);
      renderPageToolsPopover();
      toast(pinned ? t("win_pinned") : t("win_unpinned"));
    } catch (err) {
      toast(formatError(err));
    }
  });
}
