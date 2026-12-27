import { invoke } from "../ipc.js";
import { getActiveTab, state } from "../state.js";

let syncTimer = null;
let lastSentVp = "";

export function getViewportBounds() {
  if (document.hidden) return null;
  const host = document.getElementById("viewport-host");
  if (!host) return null;
  const rect = host.getBoundingClientRect();
  if (rect.width < 120 || rect.height < 120) return null;
  return {
    x: Math.round(rect.left + 1),
    y: Math.round(rect.top + 1),
    width: Math.max(240, Math.round(rect.width - 2)),
    height: Math.max(200, Math.round(rect.height - 2))
  };
}

export async function ensureViewportBounds(visible = true) {
  const bounds = getViewportBounds();
  if (!bounds) return;
  const sig = `${bounds.x}|${bounds.y}|${bounds.width}|${bounds.height}|${visible ? 1 : 0}`;
  if (sig === lastSentVp) return;
  lastSentVp = sig;
  try {
    await invoke("viewport_update", {
      x: bounds.x,
      y: bounds.y,
      width: bounds.width,
      height: bounds.height,
      visible
    });
  } catch (_) {
    lastSentVp = "";
  }
}

export function syncViewportGeometry(force = false) {
  if (force) lastSentVp = "";
  clearTimeout(syncTimer);
  syncTimer = setTimeout(async () => {
    const bounds = getViewportBounds();
    if (!bounds) return;
    const active = getActiveTab();
    const hasWebTab =
      state.snapshot.split.enabled ||
      (Boolean(active) && !active.is_newtab && !active.sleeping);

    const shouldShow =
      !state.activePanel &&
      !state.menuOpen &&
      !state.paletteOpen &&
      !state.wsModalOpen &&
      !state.dialModalOpen &&
      !state.ublockOpen &&
      !state.toolsOpen &&
      !state.downloadsOpen &&
      !state.privacyPopoverOpen &&
      !state.updateRequired &&
      hasWebTab;

    const sig = `${bounds.x}|${bounds.y}|${bounds.width}|${bounds.height}|${shouldShow ? 1 : 0}`;
    if (!force && sig === lastSentVp) return;
    lastSentVp = sig;
    try {
      await invoke("viewport_update", {
        x: bounds.x,
        y: bounds.y,
        width: bounds.width,
        height: bounds.height,
        visible: shouldShow
      });
    } catch (_) {
      lastSentVp = "";
    }
  }, force ? 0 : 16);
}

export function bindWindowControls() {
  document.getElementById("win-min")?.addEventListener("click", () => invoke("window_minimize"));
  document.getElementById("win-max")?.addEventListener("click", () => invoke("window_toggle_maximize"));
  document.getElementById("win-close")?.addEventListener("click", () => invoke("window_close"));

  const bindDrag = (id) => {
    const bar = document.getElementById(id);
    bar?.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      if (e.target.closest("button, input, form, a, .htab")) return;
      if (e.detail === 2) {
        invoke("window_toggle_maximize");
      } else {
        invoke("window_start_drag");
      }
    });
  };
  bindDrag("tabstrip-drag-bar");
  bindDrag("topbar-drag-bar");

  window.addEventListener("resize", () => syncViewportGeometry(false));
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) syncViewportGeometry(false);
  });

  const host = document.getElementById("viewport-host");
  if (host && typeof ResizeObserver !== "undefined") {
    const ro = new ResizeObserver(() => syncViewportGeometry(false));
    ro.observe(host);
  }

  document.getElementById("sidebar")?.addEventListener("transitionend", (e) => {
    if (e.propertyName === "width") syncViewportGeometry(true);
  });
}
