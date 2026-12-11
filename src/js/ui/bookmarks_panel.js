import { el } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { t, tf } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { createNewTab } from "./sidebar.js";
import { toast } from "./toast.js";

export async function renderBookmarksPanel(container, setSubtitle) {
  const renderToken = beginRender(container);
  setSubtitle("");

  if (!state.vault.unlocked) {
    container.replaceChildren(
      el("div", { class: "card" }, [
        el("h3", { class: "card-title", text: t("bm_locked_title") }),
        el("div", { class: "dim", text: t("bm_locked_desc") })
      ])
    );
    return;
  }

  const bookmarks = await invoke("vault_list_bookmarks");
  if (!isRenderActive(container, renderToken)) return;
  const titleIn = el("input", { type: "text", placeholder: t("ws_name_ph") });
  const urlIn = el("input", { type: "text", placeholder: "https://..." });
  const folderIn = el("input", { type: "text", placeholder: t("bm_folder_ph") });

  const form = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!titleIn.value.trim() || !urlIn.value.trim()) return;
        try {
          await invoke("vault_add_bookmark", {
            input: {
              title: titleIn.value.trim(),
              url: urlIn.value.trim(),
              folder: folderIn.value.trim() || t("bm_folder_default")
            }
          });
          state.vault = await invoke("vault_status");
          notify();
          await renderBookmarksPanel(container, setSubtitle);
          toast(t("saved_msg"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: t("bm_new") }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: t("bm_lbl_name") }), titleIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_url") }), urlIn]),
        el("div", { class: "field" }, [el("label", { text: t("bm_lbl_folder") }), folderIn])
      ]),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn-primary", type: "submit", text: t("save_btn") })
      ])
    ]
  );

  const listCard = el("div", { class: "card" }, [
    el("h3", { class: "card-title", text: tf("bm_list_title", { n: bookmarks.length }) })
  ]);
  const list = el("div", { class: "list-table" });

  if (bookmarks.length === 0) {
    list.appendChild(el("div", { class: "dim", text: t("bm_empty") }));
  } else {
    for (const bm of bookmarks) {
      list.appendChild(
        el("div", { class: "list-row" }, [
          el("div", { class: "vault-cred-lead" }, [
            createSiteLogoElement(bm.url, bm.title, "vault-site-logo"),
            el("div", { class: "list-row-main" }, [
              el("span", { class: "list-row-title", text: bm.title }),
              el("span", { class: "list-row-meta", text: `${bm.folder} · ${bm.url}` })
            ])
          ]),
          el("div", { class: "btn-row" }, [
            el("button", {
              class: "btn-secondary",
              text: t("open_btn"),
              onClick: () => createNewTab(bm.url)
            }),
            el("button", {
              class: "btn-secondary",
              text: t("delete_btn"),
              onClick: async () => {
                try {
                  await invoke("vault_delete_bookmark", { id: bm.id });
                  state.vault = await invoke("vault_status");
                  notify();
                  await renderBookmarksPanel(container, setSubtitle);
                } catch (err) {
                  toast(formatError(err));
                }
              }
            })
          ])
        ])
      );
    }
  }

  listCard.appendChild(list);
  commitRender(container, renderToken, form, listCard);
}
