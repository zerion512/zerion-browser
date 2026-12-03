import { formatError, invoke } from "../ipc.js";
import { toast } from "./toast.js";
import { getActiveTab, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";

export function openFindBar() {
  state.findOpen = true;
  document.getElementById("find-bar")?.classList.remove("hidden");
  syncViewportGeometry();
  const input = document.getElementById("find-input");
  input?.focus();
  input?.select();
}

export function closeFindBar() {
  if (!state.findOpen) return;
  state.findOpen = false;
  document.getElementById("find-bar")?.classList.add("hidden");
  syncViewportGeometry();
}

async function runFind() {
  const active = getActiveTab();
  const term = document.getElementById("find-input")?.value || "";
  if (!active || active.is_newtab || !term) return;
  try {
    await invoke("tab_eval_action", {
      tabId: active.id,
      action: "find",
      payload: term
    });
  } catch (err) {
    toast(formatError(err));
  }
}

export function bindFindBar() {
  document.getElementById("find-next")?.addEventListener("click", runFind);
  document.getElementById("find-close")?.addEventListener("click", closeFindBar);
  document.getElementById("find-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runFind();
    if (e.key === "Escape") closeFindBar();
  });
}
