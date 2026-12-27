import { runClearAll } from "../core/clear_all.js";
import { t } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { closeBrowserMenu } from "./browser_menu.js";
import { syncViewportGeometry } from "./chrome.js";
import { openPalette } from "./command_palette.js";
import { closeDownloadsPopover } from "./downloads_popover.js";
import { closePageToolsPopover } from "./page_tools_popover.js";
import { toggleSplitView } from "./sidebar.js";
import { toast } from "./toast.js";
import { closeUblockPopover } from "./ublock_popover.js";

let modeSwitching = false;

function normalizeMode(raw) {
  const v = String(raw || "strict").toLowerCase();
  if (v === "standard" || v === "maximum") return v;
  return "strict";
}

function positionPrivacyPopover() {
  const trigger = document.getElementById("gd-privacy-mode");
  const card = document.getElementById("privacy-mode-card");
  if (!trigger || !card) return;
  const r = trigger.getBoundingClientRect();
  const cw = 344;
  const ch = card.offsetHeight || 310;
  const dockPos = state.settings?.dock_position || "bottom";
  let left = r.left + r.width / 2 - cw / 2;
  let top = r.top - ch - 12;
  if (dockPos === "left") {
    left = r.right + 12;
    top = Math.min(window.innerHeight - ch - 14, Math.max(64, r.top - ch / 2));
  }
  left = Math.max(12, Math.min(window.innerWidth - cw - 12, left));
  top = Math.max(64, Math.min(window.innerHeight - ch - 12, top));
  card.style.left = `${Math.round(left)}px`;
  card.style.top = `${Math.round(top)}px`;
}

export function applyDockAppearance() {
  const col = document.getElementById("viewport-stage-col");
  const pos = state.settings?.dock_position || "bottom";
  if (col) {
    col.classList.toggle("dock-bottom", pos === "bottom");
    col.classList.toggle("dock-left", pos === "left");
    col.classList.toggle("dock-hidden", pos === "hidden");
  }
  const glassOn = state.settings?.glass_effects !== false;
  document.documentElement.classList.toggle("glass-reduced", !glassOn);
}

export function closePrivacyModePopover() {
  if (!state.privacyPopoverOpen) return;
  state.privacyPopoverOpen = false;
  document.getElementById("privacy-mode-popover")?.classList.add("hidden");
  renderGlassDock();
  notify();
  syncViewportGeometry();
}

export async function openPrivacyModePopover() {
  if (state.menuOpen) closeBrowserMenu();
  if (state.ublockOpen) closeUblockPopover();
  if (state.toolsOpen) closePageToolsPopover();
  if (state.downloadsOpen) closeDownloadsPopover();
  state.privacyPopoverOpen = true;
  document.getElementById("privacy-mode-popover")?.classList.remove("hidden");
  try {
    state.engineReport = await invoke("privacy_engine_status");
  } catch (_) {}
  renderGlassDock();
  positionPrivacyPopover();
  syncViewportGeometry();
}

export function renderGlassDock() {
  applyDockAppearance();

  const activePanel = state.activePanel;
  document.querySelectorAll(".gd-btn[data-gd-panel]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.gdPanel === activePanel);
  });

  document.getElementById("gd-sidebar")?.classList.toggle("active", Boolean(state.sidebarOpen));
  document.getElementById("gd-split")?.classList.toggle("active", Boolean(state.snapshot?.split?.enabled));

  const vaultDot = document.getElementById("gd-vault-dot");
  if (vaultDot) {
    vaultDot.classList.toggle("ok", Boolean(state.vault?.unlocked));
    vaultDot.classList.toggle("warn", !state.vault?.unlocked && Boolean(state.vault?.usb_key_present));
  }

  const dlBadge = document.getElementById("gd-dl-badge");
  if (dlBadge) {
    const activeDl = (state.downloads || []).filter((d) => d.status === "downloading").length;
    const totalDl = (state.downloads || []).length;
    const n = activeDl > 0 ? activeDl : totalDl;
    dlBadge.textContent = n > 99 ? "99+" : String(n);
    dlBadge.classList.toggle("hidden", n === 0);
  }

  const shieldBadge = document.getElementById("gd-shield-badge");
  if (shieldBadge) {
    const blk = Number(state.snapshot?.blocked_requests || 0);
    shieldBadge.textContent = blk > 999 ? "999+" : String(blk);
    shieldBadge.classList.toggle("hidden", blk === 0);
  }

  const mode = normalizeMode(state.settings?.privacy_mode);
  const modePill = document.getElementById("gd-privacy-mode");
  const modeLabel = document.getElementById("gd-privacy-label");
  if (modePill) {
    modePill.dataset.mode = mode;
    modePill.classList.toggle("active", Boolean(state.privacyPopoverOpen));
  }
  if (modeLabel) {
    modeLabel.textContent = mode.toUpperCase();
  }

  if (state.privacyPopoverOpen) {
    document.querySelectorAll(".pm-mode-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === mode);
      btn.disabled = modeSwitching;
    });
    const tele = document.getElementById("pm-telemetry-grid");
    const rep = state.engineReport;
    if (tele && rep) {
      const chips = [
        ["Zero Telemetry", rep.zero_shell_telemetry],
        ["Sandbox", rep.sandbox_strict],
        ["DoH Killswitch", rep.doh_fail_closed],
        ["HTTPS Strict", rep.https_first],
        ["IPv6 Guard", rep.ipv6_leak_guard],
        ["SameSite Strict", rep.cookie_samesite_strict],
        ["Ephemeral", rep.ephemeral_tabs],
        ["Timing Guard", rep.timing_coarsening]
      ];
      tele.innerHTML = chips
        .map(([lbl, on]) => `<span class="pm-chip${on ? " on" : ""}">${lbl}</span>`)
        .join("");
    }
    positionPrivacyPopover();
  }
}

export function bindGlassDock(openPanel) {
  document.getElementById("gd-home")?.addEventListener("click", async () => {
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

  document.getElementById("gd-sidebar")?.addEventListener("click", () => {
    state.sidebarOpen = !state.sidebarOpen;
    notify();
    syncViewportGeometry();
  });

  document.getElementById("gd-split")?.addEventListener("click", () => {
    toggleSplitView();
  });

  document.querySelectorAll(".gd-btn[data-gd-panel]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (state.privacyPopoverOpen) closePrivacyModePopover();
      openPanel(btn.dataset.gdPanel);
    });
  });

  document.getElementById("gd-palette")?.addEventListener("click", () => {
    if (state.privacyPopoverOpen) closePrivacyModePopover();
    openPalette();
  });

  document.getElementById("gd-clear")?.addEventListener("click", () => {
    if (state.privacyPopoverOpen) closePrivacyModePopover();
    runClearAll();
  });

  document.getElementById("gd-privacy-mode")?.addEventListener("click", () => {
    if (state.privacyPopoverOpen) closePrivacyModePopover();
    else openPrivacyModePopover();
  });

  const backdrop = document.getElementById("privacy-mode-popover");
  backdrop?.addEventListener("click", (e) => {
    if (e.target === backdrop) closePrivacyModePopover();
  });

  document.querySelectorAll(".pm-mode-opt").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetMode = btn.dataset.mode;
      if (modeSwitching || !targetMode) return;
      modeSwitching = true;
      renderGlassDock();
      try {
        state.settings = await invoke("apply_privacy_mode", { mode: targetMode });
        state.posture = await invoke("security_posture");
        state.engineReport = await invoke("privacy_engine_status");
        toast(`Privacy Mode: ${targetMode.toUpperCase()}`);
        notify();
      } catch (err) {
        toast(formatError(err));
      } finally {
        modeSwitching = false;
        renderGlassDock();
      }
    });
  });

  document.getElementById("pm-open-security")?.addEventListener("click", () => {
    closePrivacyModePopover();
    openPanel("privacy");
  });

  document.getElementById("pm-open-settings")?.addEventListener("click", () => {
    closePrivacyModePopover();
    window.__zerionSettingsTab = "privacy";
    openPanel("settings");
  });

  window.addEventListener("resize", () => {
    if (state.privacyPopoverOpen) positionPrivacyPopover();
  });
}
