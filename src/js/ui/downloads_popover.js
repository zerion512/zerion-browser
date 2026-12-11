import { anchorPopover, clearPopoverAnchor, positionCard } from "./ui_motion.js";
import { el, formatBytes } from "../core/format.js";
import { t } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { closeBrowserMenu } from "./browser_menu.js";
import { syncViewportGeometry } from "./chrome.js";
import { closePageToolsPopover } from "./page_tools_popover.js";
import { toast } from "./toast.js";
import { closeUblockPopover } from "./ublock_popover.js";

const RING_CIRC = 72.26;
let doneFlashTimer = null;
let toastHideTimer = null;
let hadActiveDownload = false;
let lastDlPopSig = "";

export function formatDownloadSpeed(bps) {
  if (!bps || bps < 1024) return "";
  return `${formatBytes(bps)}/s`;
}

export function formatDownloadDetail(item) {
  if (item.status === "downloading") {
    const parts = [];
    if (item.total_bytes > 0) {
      parts.push(`${formatBytes(item.bytes)} / ${formatBytes(item.total_bytes)}`);
    } else if (item.bytes > 0) {
      parts.push(formatBytes(item.bytes));
    } else {
      parts.push(t("dl_loading"));
    }
    const spd = formatDownloadSpeed(item.speed_bps);
    if (spd) parts.push(spd);
    return parts.join(" · ");
  }
  if (item.status === "failed") return t("dl_failed");
  if (item.status === "danger_exec") return `${formatBytes(item.bytes)} · ${t("dl_exec_warn")}`;
  return `${formatBytes(item.bytes)} · ${t("dl_done")}`;
}

function updateLiveDownloadIndicator(list) {
  const dlBtn = document.getElementById("btn-downloads");
  const ringFg = document.getElementById("dl-ring-fg");
  const pctLabel = document.getElementById("downloads-pct-label");
  const badge = document.getElementById("downloads-badge");
  const liveToast = document.getElementById("dl-live-toast");
  const liveName = document.getElementById("dl-live-name");
  const livePct = document.getElementById("dl-live-pct");
  const liveFill = document.getElementById("dl-live-fill");
  const liveMeta = document.getElementById("dl-live-meta");

  const activeItems = list.filter((d) => d.status === "downloading");
  const isDownloading = activeItems.length > 0;

  if (isDownloading) {
    hadActiveDownload = true;
    clearTimeout(doneFlashTimer);
    clearTimeout(toastHideTimer);

    const primary = activeItems[0];
    let totalAll = 0;
    let bytesAll = 0;
    for (const a of activeItems) {
      bytesAll += a.bytes || 0;
      totalAll += a.total_bytes || 0;
    }
    const knownTotal = totalAll > 0;
    const avgPct = knownTotal
      ? Math.min(100, Math.round((bytesAll * 100) / totalAll))
      : (primary.percent || 0);

    dlBtn?.classList.add("downloading");
    dlBtn?.classList.remove("just-done");
    dlBtn?.classList.toggle("indeterminate", !knownTotal);

    if (ringFg) {
      const offset = knownTotal ? RING_CIRC * (1 - avgPct / 100) : RING_CIRC * 0.65;
      ringFg.style.strokeDashoffset = offset.toFixed(2);
    }
    if (pctLabel) {
      pctLabel.textContent = knownTotal ? `${avgPct}%` : formatBytes(primary.bytes || 0);
      pctLabel.classList.remove("hidden");
    }
    if (badge) badge.classList.add("hidden");

    if (liveToast && !state.downloadsOpen && state.activePanel !== "downloads") {
      liveToast.classList.remove("hidden", "done");
      positionCard("btn-downloads", "dl-live-toast");
      if (liveName) liveName.textContent = primary.filename;
      if (livePct) livePct.textContent = primary.total_bytes > 0 ? `${primary.percent || 0}%` : "...";
      if (liveFill) {
        liveFill.className = `dl-bar-fill active${primary.total_bytes > 0 ? "" : " indeterminate"}`;
        liveFill.style.width = `${primary.total_bytes > 0 ? Math.max(4, primary.percent || 0) : 40}%`;
      }
      if (liveMeta) liveMeta.textContent = formatDownloadDetail(primary);
    }
    return;
  }

  dlBtn?.classList.remove("downloading", "indeterminate");
  if (pctLabel) pctLabel.classList.add("hidden");
  if (badge) {
    badge.textContent = String(list.length);
    badge.classList.toggle("hidden", list.length === 0);
  }

  if (hadActiveDownload) {
    hadActiveDownload = false;
    const latest = list[0];
    if (latest && latest.status === "verified") {
      dlBtn?.classList.add("just-done");
      if (ringFg) ringFg.style.strokeDashoffset = "0";
      doneFlashTimer = setTimeout(() => {
        dlBtn?.classList.remove("just-done");
        if (ringFg) ringFg.style.strokeDashoffset = String(RING_CIRC);
      }, 2600);

      if (liveToast) {
        liveToast.classList.remove("hidden");
        liveToast.classList.add("done");
        positionCard("btn-downloads", "dl-live-toast");
        if (liveName) liveName.textContent = latest.filename;
        if (livePct) livePct.textContent = "100%";
        if (liveFill) {
          liveFill.className = "dl-bar-fill done";
          liveFill.style.width = "100%";
        }
        if (liveMeta) liveMeta.textContent = formatDownloadDetail(latest);
        toastHideTimer = setTimeout(() => {
          liveToast.classList.add("hidden");
        }, 3200);
      }
    } else if (liveToast) {
      liveToast.classList.add("hidden");
    }
  }
}

export function renderDownloadsPopover() {
  const list = state.downloads || [];
  const popList = document.getElementById("downloads-pop-list");
  const dlBtn = document.getElementById("btn-downloads");

  dlBtn?.classList.toggle("active", state.downloadsOpen);
  updateLiveDownloadIndicator(list);

  if (!state.downloadsOpen || !popList) return;
  const sig = JSON.stringify(list.slice(0, 12).map((d) => [d.id, d.status, d.bytes, d.total_bytes, d.percent, d.speed_bps]));
  if (sig === lastDlPopSig) return;
  lastDlPopSig = sig;
  popList.innerHTML = "";

  if (list.length === 0) {
    popList.appendChild(el("div", { class: "news-status", text: t("dl_empty") }));
    return;
  }

  for (const item of list.slice(0, 12)) {
    const isDl = item.status === "downloading";
    const isFailed = item.status === "failed";
    const pct = isDl ? (item.percent || 0) : (isFailed ? 0 : 100);
    const indet = isDl && !(item.total_bytes > 0);
    const pctText = isDl
      ? (item.total_bytes > 0 ? `${pct}%` : "...")
      : isFailed
        ? "!"
        : "100%";

    popList.appendChild(
      el("div", { class: "dl-pop-item" }, [
        el("div", { class: "dl-pop-top" }, [
          el("span", { class: "dl-pop-name", text: item.filename, title: item.path }),
          el("span", {
            class: `dl-pop-pct${!isDl && !isFailed ? " done" : ""}${isFailed ? " failed" : ""}`,
            text: pctText
          })
        ]),
        el("div", { class: "dl-bar-track" }, [
          el("div", {
            class: `dl-bar-fill${isDl ? " active" : ""}${indet ? " indeterminate" : ""}${!isDl && !isFailed ? " done" : ""}${isFailed ? " failed" : ""}`,
            style: `width:${indet ? 40 : (isDl ? Math.max(4, pct) : pct)}%`
          })
        ]),
        el("span", { class: "dl-pop-meta", text: formatDownloadDetail(item) }),
        !isDl
          ? el("div", { class: "btn-row" }, [
              el("button", {
                type: "button",
                class: "news-mini-btn",
                text: t("dl_open"),
                onClick: async () => {
                  try {
                    await invoke("download_open_file", { path: item.path });
                  } catch (err) {
                    toast(formatError(err));
                  }
                }
              }),
              el("button", {
                type: "button",
                class: "news-mini-btn",
                text: t("dl_folder"),
                onClick: async () => {
                  try {
                    await invoke("download_show_in_folder", { path: item.path });
                  } catch (err) {
                    toast(formatError(err));
                  }
                }
              }),
              el("button", {
                type: "button",
                class: "news-mini-btn",
                text: t("dl_delete"),
                onClick: async () => {
                  try {
                    await invoke("download_shred", { id: item.id });
                    state.downloads = await invoke("download_list");
                    renderDownloadsPopover();
                  } catch (err) {
                    toast(formatError(err));
                  }
                }
              })
            ])
          : null
      ])
    );
  }
}

export async function openDownloadsPopover() {
  if (state.ublockOpen) closeUblockPopover();
  if (state.toolsOpen) closePageToolsPopover();
  if (state.menuOpen) closeBrowserMenu();
  state.downloadsOpen = true;
  document.getElementById("dl-live-toast")?.classList.add("hidden");
  document.getElementById("downloads-popover")?.classList.remove("hidden");
  anchorPopover("btn-downloads", "downloads-card");
  try {
    state.downloads = await invoke("download_list");
  } catch (_) {}
  renderDownloadsPopover();
  syncViewportGeometry();
}

export function closeDownloadsPopover() {
  if (!state.downloadsOpen) return;
  state.downloadsOpen = false;
  document.getElementById("downloads-popover")?.classList.add("hidden");
  clearPopoverAnchor("downloads-card");
  renderDownloadsPopover();
  notify();
  syncViewportGeometry();
}

export function bindDownloadsPopover(openPanel) {
  const backdrop = document.getElementById("downloads-popover");
  document.getElementById("btn-downloads")?.addEventListener("click", () => {
    if (state.downloadsOpen) closeDownloadsPopover();
    else openDownloadsPopover();
  });

  document.getElementById("dl-live-toast")?.addEventListener("click", () => {
    openDownloadsPopover();
  });

  backdrop?.addEventListener("click", (e) => {
    if (e.target === backdrop) closeDownloadsPopover();
  });

  document.getElementById("downloads-open-panel")?.addEventListener("click", () => {
    closeDownloadsPopover();
    openPanel("downloads");
  });
}
