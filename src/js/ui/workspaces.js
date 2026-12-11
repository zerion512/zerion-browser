import { getLanguage, t, tf } from "../core/i18n.js";
import { el } from "../core/format.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { toast } from "./toast.js";

let lastWsSig = "";

export function closeWorkspaceModal() {
  if (!state.wsModalOpen) return;
  state.wsModalOpen = false;
  document.getElementById("workspace-modal")?.classList.add("hidden");
  notify();
  syncViewportGeometry();
}

export function renderWorkspaces() {
  const container = document.getElementById("workspace-strip");
  if (!container) return;

  const list = state.snapshot.workspaces || [];
  const sig = JSON.stringify([
    getLanguage(),
    state.snapshot.active_workspace_id,
    list.map((w) => [w.id, w.tag, w.name, w.strict_ghost])
  ]);
  if (sig === lastWsSig) return;
  lastWsSig = sig;

  container.innerHTML = "";

  for (const ws of list) {
    const active = ws.id === state.snapshot.active_workspace_id;
    const btn = el(
      "button",
      {
        class: `ws-btn${active ? " active" : ""}`,
        title: ws.strict_ghost ? `${ws.name} (${t("ws_strict_tag")})` : ws.name,
        onClick: async () => {
          try {
            state.snapshot = await invoke("workspace_select", { workspaceId: ws.id });
            state.activePanel = null;
            document.getElementById("panel-overlay")?.classList.add("hidden");
            notify();
            syncViewportGeometry();
          } catch (err) {
            toast(formatError(err));
          }
        }
      },
      [
        el("span", { text: ws.tag }),
        el("span", { class: "ws-name", text: ws.name })
      ]
    );
    container.appendChild(btn);
  }
}

export function bindWorkspaceModal() {
  const modal = document.getElementById("workspace-modal");
  const form = document.getElementById("workspace-form");
  const nameIn = document.getElementById("ws-name-input");
  const strictChk = document.getElementById("ws-strict-check");

  document.getElementById("btn-add-workspace")?.addEventListener("click", () => {
    state.wsModalOpen = true;
    modal?.classList.remove("hidden");
    if (nameIn) {
      nameIn.value = "";
      nameIn.focus();
    }
    if (strictChk) strictChk.checked = false;
    syncViewportGeometry();
  });

  document.getElementById("ws-cancel-btn")?.addEventListener("click", closeWorkspaceModal);
  modal?.addEventListener("click", (e) => {
    if (e.target === modal) closeWorkspaceModal();
  });

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = nameIn?.value.trim() || "";
    if (!name) return;
    try {
      state.snapshot = await invoke("workspace_create", {
        name,
        strictGhost: Boolean(strictChk?.checked)
      });
      closeWorkspaceModal();
      notify();
      toast(tf("ws_created", { name }));
    } catch (err) {
      toast(formatError(err));
    }
  });
}
