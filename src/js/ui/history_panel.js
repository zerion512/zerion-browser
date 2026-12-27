import { el, formatTime } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { t, tf } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { state } from "../state.js";
import { createNewTab } from "./sidebar.js";
import { toast } from "./toast.js";

export async function renderHistoryPanel(container, setSubtitle) {
  const renderToken = beginRender(container);
  const enabled = Boolean(state.settings?.ram_history_enabled);
  setSubtitle(enabled ? "RAM" : t("hist_off"));

  const entries = await invoke("history_list");
  if (!isRenderActive(container, renderToken)) return;

  const card = el("div", { class: "card" }, [
    el("div", { class: "btn-row", style: "justify-content: space-between;" }, [
      el("h3", { class: "card-title", text: tf("hist_title", { n: entries.length }) }),
      el("button", {
        class: "btn-secondary",
        text: t("clear_btn"),
        onClick: async () => {
          try {
            await invoke("history_clear");
            await renderHistoryPanel(container, setSubtitle);
            toast(t("cleared_msg"));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ])
  ]);

  const list = el("div", { class: "list-table" });
  if (entries.length === 0) {
    list.appendChild(
      el("div", {
        class: "dim",
        text: enabled ? t("hist_empty_on") : t("hist_empty_off")
      })
    );
  } else {
    for (const item of entries) {
      list.appendChild(
        el("div", { class: "list-row" }, [
          el("div", { class: "list-row-main" }, [
            el("span", { class: "list-row-title", text: item.title }),
            el("span", { class: "list-row-meta", text: `${formatTime(item.timestamp)} · ${item.url}` })
          ]),
          el("button", {
            class: "btn-secondary",
            text: t("open_btn"),
            onClick: () => createNewTab(item.url)
          })
        ])
      );
    }
  }

  card.appendChild(list);
  commitRender(container, renderToken, card);
}
