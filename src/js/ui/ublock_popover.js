import { closeAutofillPopover } from "./autofill_popover.js";
import { anchorPopover, clearPopoverAnchor } from "./ui_motion.js";
import { t } from "../core/i18n.js";
import { closeBrowserMenu } from "./browser_menu.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, isUblockEnabled, notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { closeDownloadsPopover } from "./downloads_popover.js";
import { closePageToolsPopover } from "./page_tools_popover.js";
import { toast } from "./toast.js";

export function renderUblockPopover() {
  const on = isUblockEnabled();
  const topBtn = document.getElementById("btn-ublock");
  const badge = document.getElementById("ublock-badge");
  const siteLabel = document.getElementById("ublock-site-label");
  const pill = document.getElementById("ublock-state-pill");
  const powerBtn = document.getElementById("ublock-power-btn");
  const powerHint = document.getElementById("ublock-power-hint");
  const statBlocked = document.getElementById("ublock-stat-blocked");
  const statCleaned = document.getElementById("ublock-stat-cleaned");

  const active = getActiveTab();
  const blocked = state.snapshot.blocked_requests || 0;
  const cleaned = state.snapshot.stripped_params || 0;

  topBtn?.classList.toggle("on", on);
  topBtn?.classList.toggle("off", !on);
  if (badge) badge.textContent = String(blocked);

  if (siteLabel) siteLabel.textContent = active && !active.is_newtab ? active.domain : t("ublock_all_sites");
  if (pill) {
    pill.textContent = on ? t("ublock_active") : t("ublock_paused");
    pill.classList.toggle("off", !on);
  }
  powerBtn?.classList.toggle("on", on);
  if (powerHint) powerHint.textContent = on ? t("blocking_ads") : t("paused_ads");
  if (statBlocked) statBlocked.textContent = String(blocked);
  if (statCleaned) statCleaned.textContent = String(cleaned);
}

export function openUblockPopover() {
  if (state.toolsOpen) closePageToolsPopover();
  if (state.downloadsOpen) closeDownloadsPopover();
  if (state.menuOpen) closeBrowserMenu();
  if (state.autofillOpen) closeAutofillPopover();
  state.ublockOpen = true;
  document.getElementById("ublock-popover")?.classList.remove("hidden");
  anchorPopover("btn-ublock", "ublock-card");
  renderUblockPopover();
  syncViewportGeometry();
}

export function closeUblockPopover() {
  if (!state.ublockOpen) return;
  state.ublockOpen = false;
  document.getElementById("ublock-popover")?.classList.add("hidden");
  clearPopoverAnchor("ublock-card");
  syncViewportGeometry();
}

export function bindUblockPopover(openPanel) {
  const backdrop = document.getElementById("ublock-popover");

  document.getElementById("btn-ublock")?.addEventListener("click", () => {
    if (state.ublockOpen) closeUblockPopover();
    else openUblockPopover();
  });

  backdrop?.addEventListener("click", (e) => {
    if (e.target === backdrop) closeUblockPopover();
  });

  document.getElementById("ublock-power-btn")?.addEventListener("click", async () => {
    try {
      state.extensions = await invoke("ext_toggle", { id: "ublock-origin-builtin" });
      notify();
      const nowOn = isUblockEnabled();
      toast(nowOn ? t("ublock_enabled_msg") : t("ublock_paused_msg"));
    } catch (err) {
      toast(formatError(err));
    }
  });

  document.getElementById("ublock-open-ext")?.addEventListener("click", () => {
    closeUblockPopover();
    openPanel("extensions");
  });

  document.getElementById("ublock-open-audit")?.addEventListener("click", () => {
    closeUblockPopover();
    openPanel("privacy");
  });
}
