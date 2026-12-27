import { el } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { t } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { formatDownloadDetail } from "./downloads_popover.js";
import { toast } from "./toast.js";

let activePanelList = null;
let activePanelTitle = null;

function buildPanelRows(listEl, items, container, setSubtitle) {
  listEl.innerHTML = "";
  if (items.length === 0) {
    listEl.appendChild(el("div", { class: "dim", text: t("dl_empty") }));
    return;
  }

  for (const item of items) {
    const isDl = item.status === "downloading";
    const isFailed = item.status === "failed";
    const pct = isDl ? (item.percent || 0) : (isFailed ? 0 : 100);
    const indet = isDl && !(item.total_bytes > 0);

    listEl.appendChild(
      el("div", { class: "list-row" }, [
        el("div", { class: "list-row-main", style: "flex:1" }, [
          el("div", { class: "dl-title-line" }, [
            el("span", {
              class: "list-row-title",
              text: item.filename
            }),
            !isDl && item.risk?.risk_level
              ? el("span", {
                  class: `dl-risk-badge ${item.risk.risk_level}`,
                  title: (item.risk.reasons || []).join(" · ") || item.risk.detected_kind || "",
                  text: item.risk.risk_level === "high_risk"
                    ? t("dl_risk_high")
                    : item.risk.risk_level === "caution"
                      ? t("dl_risk_caution")
                      : t("dl_risk_safe")
                })
              : null
          ].filter(Boolean)),
          el("div", { class: "dl-panel-progress" }, [
            el("div", { class: "dl-bar-track" }, [
              el("div", {
                class: `dl-bar-fill${isDl ? " active" : ""}${indet ? " indeterminate" : ""}${!isDl && !isFailed ? " done" : ""}${isFailed ? " failed" : ""}`,
                style: `width:${indet ? 40 : (isDl ? Math.max(4, pct) : pct)}%`
              })
            ]),
            el("span", {
              class: "list-row-meta mono",
              text: `${isDl && item.total_bytes > 0 ? pct + "% · " : ""}${formatDownloadDetail(item)}`
            })
          ])
        ]),
        !isDl
          ? el("div", { class: "btn-row" }, [
              el("button", {
                class: "btn-primary",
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
                class: "btn-secondary",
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
                class: "btn-secondary",
                text: t("dl_delete"),
                onClick: async () => {
                  try {
                    await invoke("download_shred", { id: item.id });
                    state.downloads = await invoke("download_list");
                    notify();
                    await renderDownloadsPanel(container, setSubtitle);
                  } catch (err) {
                    toast(formatError(err));
                  }
                }
              })
            ])
          : el("span", {
              class: "dl-pop-pct",
              text: item.total_bytes > 0 ? `${pct}%` : "..."
            })
      ])
    );
  }
}

export function refreshDownloadsPanelIfOpen() {
  if (state.activePanel === "downloads" && activePanelList && activePanelList.isConnected) {
    const items = state.downloads || [];
    if (activePanelTitle) {
      activePanelTitle.textContent = `${t("downloads")} (${items.length})`;
    }
    buildPanelRows(activePanelList, items, activePanelList.closest("#panel-body"), () => {});
  }
}

export async function renderDownloadsPanel(container, setSubtitle) {
  const renderToken = beginRender(container);
  setSubtitle("");

  const urlIn = el("input", { type: "text", placeholder: "https://..." });
  const dlForm = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        const url = urlIn.value.trim();
        if (!url) return;
        urlIn.value = "";
        try {
          await invoke("download_start", { url });
          state.downloads = await invoke("download_list");
          notify();
          await renderDownloadsPanel(container, setSubtitle);
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: "URL" }),
      el("div", { class: "btn-row" }, [
        el("div", { class: "field", style: "flex:1" }, [urlIn]),
        el("button", { class: "btn-primary", type: "submit", text: t("dl_btn") })
      ])
    ]
  );

  const items = await invoke("download_list");
  if (!isRenderActive(container, renderToken)) return;
  state.downloads = items;
  notify();

  const titleNode = el("h3", { class: "card-title", text: `${t("downloads")} (${items.length})` });
  activePanelTitle = titleNode;
  const listCard = el("div", { class: "card" }, [titleNode]);
  const list = el("div", { class: "list-table" });
  activePanelList = list;
  buildPanelRows(list, items, container, setSubtitle);

  listCard.appendChild(list);
  commitRender(container, renderToken, dlForm, listCard);
}
