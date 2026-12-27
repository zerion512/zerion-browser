import { formatBytes } from "../core/format.js";
import { t, tf } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { toast } from "./toast.js";

let downloading = false;

export function applyUpdateStatus(status) {
  state.updateStatus = status || null;
  state.updateRequired = Boolean(status?.update_required);
  if (state.updateRequired) showMandatoryUpdateModal(status);
  notify();
  syncViewportGeometry();
}

export function showMandatoryUpdateModal(status) {
  const modal = document.getElementById("update-modal");
  if (!modal || !status) return;

  state.updateRequired = true;
  state.activePanel = null;
  state.menuOpen = false;
  state.paletteOpen = false;
  state.wsModalOpen = false;
  state.dialModalOpen = false;
  state.ublockOpen = false;
  state.toolsOpen = false;
  state.downloadsOpen = false;
  state.privacyPopoverOpen = false;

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

  const titleEl = document.getElementById("upd-title");
  const subEl = document.getElementById("upd-sub");
  const verCurEl = document.getElementById("upd-ver-cur");
  const verNewEl = document.getElementById("upd-ver-new");
  const notesEl = document.getElementById("upd-notes");
  const dlBtn = document.getElementById("upd-download-btn");
  const ghBtn = document.getElementById("upd-github-btn");

  if (titleEl) titleEl.textContent = t("upd_required_title");
  if (subEl) subEl.textContent = t("upd_required_desc");
  if (verCurEl) verCurEl.textContent = `v${status.current_version}`;
  if (verNewEl) verNewEl.textContent = `v${status.latest_version}`;
  if (notesEl) {
    const body = (status.release_notes || "").trim();
    notesEl.textContent = body || tf("upd_default_notes", { ver: status.latest_version });
  }
  if (dlBtn) {
    dlBtn.textContent = status.download_url
      ? tf("upd_download_install", { ver: status.latest_version })
      : t("upd_open_github");
  }
  if (ghBtn) ghBtn.textContent = t("upd_open_github");

  modal.classList.remove("hidden");
  syncViewportGeometry();
}

export function renderUpdateProgress(prog) {
  const wrap = document.getElementById("upd-progress-wrap");
  const fill = document.getElementById("upd-progress-fill");
  const label = document.getElementById("upd-progress-label");
  const sha = document.getElementById("upd-sha-label");
  if (!wrap || !prog) return;

  wrap.classList.remove("hidden");
  if (fill) fill.style.width = `${Math.max(3, Math.min(100, prog.percent || 0))}%`;
  if (label) {
    if (prog.stage === "verifying") label.textContent = t("upd_stage_verify");
    else if (prog.stage === "launching") label.textContent = t("upd_stage_launch");
    else {
      const doneStr = formatBytes(prog.bytes || 0);
      const totStr = prog.total_bytes > 0 ? ` / ${formatBytes(prog.total_bytes)}` : "";
      label.textContent = `${t("upd_stage_dl")} ${prog.percent || 0}% (${doneStr}${totStr})`;
    }
  }
  if (sha && prog.sha256) {
    sha.textContent = `SHA-256: ${prog.sha256.slice(0, 24)}...`;
    sha.classList.remove("hidden");
  }
}

export function bindUpdateModal() {
  const dlBtn = document.getElementById("upd-download-btn");
  const ghBtn = document.getElementById("upd-github-btn");

  dlBtn?.addEventListener("click", async () => {
    if (downloading) return;
    if (!state.updateStatus?.download_url) {
      try { await invoke("update_open_release_page"); } catch (err) { toast(formatError(err)); }
      return;
    }
    downloading = true;
    dlBtn.disabled = true;
    try {
      await invoke("update_download_and_install");
    } catch (err) {
      downloading = false;
      dlBtn.disabled = false;
      toast(formatError(err));
    }
  });

  ghBtn?.addEventListener("click", async () => {
    try { await invoke("update_open_release_page"); } catch (err) { toast(formatError(err)); }
  });
}
