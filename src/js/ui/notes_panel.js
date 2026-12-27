import { el, formatTime } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { t, tf } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { toast } from "./toast.js";

export async function renderNotesPanel(container, setSubtitle) {
  const renderToken = beginRender(container);
  setSubtitle("");

  if (!state.vault.unlocked) {
    container.replaceChildren(
      el("div", { class: "card" }, [
        el("h3", { class: "card-title", text: t("bm_locked_title") }),
        el("div", { class: "dim", text: t("notes_locked_desc") })
      ])
    );
    return;
  }

  const notes = await invoke("vault_list_notes");
  if (!isRenderActive(container, renderToken)) return;
  const titleIn = el("input", { type: "text", placeholder: t("notes_title_ph") });
  const bodyIn = el("textarea", { placeholder: t("notes_body_ph") });

  const form = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!titleIn.value.trim() || !bodyIn.value.trim()) return;
        try {
          await invoke("vault_save_note", {
            input: { id: null, title: titleIn.value.trim(), body: bodyIn.value }
          });
          state.vault = await invoke("vault_status");
          notify();
          await renderNotesPanel(container, setSubtitle);
          toast(t("saved_msg"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: t("notes_new") }),
      el("div", { class: "field" }, [el("label", { text: t("notes_lbl_title") }), titleIn]),
      el("div", { class: "field" }, [el("label", { text: t("notes_lbl_body") }), bodyIn]),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn-primary", type: "submit", text: t("save_btn") })
      ])
    ]
  );

  const listCard = el("div", { class: "card" }, [
    el("h3", { class: "card-title", text: tf("notes_list_title", { n: notes.length }) })
  ]);
  const list = el("div", { class: "list-table" });

  if (notes.length === 0) {
    list.appendChild(el("div", { class: "dim", text: t("notes_empty") }));
  } else {
    for (const note of notes) {
      list.appendChild(
        el("div", { class: "list-row" }, [
          el("div", { class: "list-row-main" }, [
            el("span", { class: "list-row-title", text: note.title }),
            el("span", { class: "list-row-meta", text: `${formatTime(note.updated_at)} · ${note.body.slice(0, 90)}` })
          ]),
          el("div", { class: "btn-row" }, [
            el("button", {
              class: "btn-secondary",
              text: t("copy_btn"),
              onClick: async () => {
                try {
                  const ttl = await invoke("vault_copy_secret", { value: note.body });
                  toast(tf("vault_copied_ttl", { ttl }));
                } catch (err) {
                  toast(formatError(err));
                }
              }
            }),
            el("button", {
              class: "btn-secondary",
              text: t("delete_btn"),
              onClick: async () => {
                try {
                  await invoke("vault_delete_note", { id: note.id });
                  state.vault = await invoke("vault_status");
                  notify();
                  await renderNotesPanel(container, setSubtitle);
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
