import { el } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { t, tf } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { toast } from "./toast.js";

const UBLOCK_BUILTIN_ID = "ublock-origin-builtin";

function uint8ToBase64(bytes) {
  const chunkSize = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + chunkSize)));
  }
  return btoa(parts.join(""));
}

export async function renderExtensionsPanel(container, setSubtitle) {
  const renderToken = beginRender(container);
  const list = await invoke("ext_list");
  if (!isRenderActive(container, renderToken)) return;
  state.extensions = list;
  notify();
  const updateSubtitle = (exts) => {
    const activeCount = (exts || []).filter((e) => e.enabled).length;
    setSubtitle(tf("ext_active_sub", { n: activeCount }));
  };
  updateSubtitle(list);

  const fileInput = el("input", {
    type: "file",
    accept: ".xpi,.zip",
    style: "display:none"
  });

  fileInput.addEventListener("change", async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    try {
      const buf = await file.arrayBuffer();
      const b64 = uint8ToBase64(new Uint8Array(buf));
      state.extensions = await invoke("ext_install_xpi_base64", {
        filename: file.name,
        dataB64: b64
      });
      await renderExtensionsPanel(container, setSubtitle);
      toast(tf("ext_installed_msg", { name: file.name }));
    } catch (err) {
      toast(formatError(err));
    } finally {
      fileInput.value = "";
    }
  });

  const pathIn = el("input", { type: "text", placeholder: t("ext_path_ph") });

  const xpiCard = el("div", { class: "card" }, [
    el("h3", { class: "card-title", text: t("ext_xpi_title") }),
    fileInput,
    el("div", { class: "btn-row" }, [
      el("button", {
        type: "button",
        class: "btn-primary",
        text: t("ext_choose_xpi"),
        onClick: () => fileInput.click()
      }),
      el("div", { class: "field", style: "flex:1" }, [pathIn]),
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: t("load_btn"),
        onClick: async () => {
          if (!pathIn.value.trim()) return;
          try {
            state.extensions = await invoke("ext_install_xpi_path", { path: pathIn.value.trim() });
            pathIn.value = "";
            await renderExtensionsPanel(container, setSubtitle);
            toast(t("ext_installed_ok"));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ])
  ]);

  const installedCard = el("div", { class: "card" }, [
    el("h3", { class: "card-title", text: tf("ext_installed_title", { n: list.length }) })
  ]);
  const extTable = el("div", { class: "list-table" });

  for (const ext of list) {
    const isBuiltin = ext.id === UBLOCK_BUILTIN_ID || ext.source === "Built-in";
    const sw = el("button", {
      type: "button",
      class: `switch${ext.enabled ? " on" : ""}`,
      onClick: async () => {
        try {
          state.extensions = await invoke("ext_toggle", { id: ext.id });
          const updated = (state.extensions || []).find((e) => e.id === ext.id);
          sw.classList.toggle("on", Boolean(updated?.enabled));
          updateSubtitle(state.extensions);
          notify();
        } catch (err) {
          toast(formatError(err));
        }
      }
    });

    const rowActions = [sw];
    if (!isBuiltin) {
      rowActions.push(
        el("button", {
          type: "button",
          class: "btn-secondary",
          text: t("remove_btn"),
          onClick: async () => {
            try {
              state.extensions = await invoke("ext_remove", { id: ext.id });
              await renderExtensionsPanel(container, setSubtitle);
            } catch (err) {
              toast(formatError(err));
            }
          }
        })
      );
    }

    extTable.appendChild(
      el("div", { class: "list-row" }, [
        el("div", { class: "list-row-main" }, [
          el("span", { class: "list-row-title", text: `${ext.name} ${ext.version}` }),
          el("span", { class: "list-row-meta", text: ext.description || "" })
        ]),
        el("div", { class: "btn-row" }, rowActions)
      ])
    );
  }
  installedCard.appendChild(extTable);

  const nameIn = el("input", { type: "text", placeholder: t("ws_name_ph") });
  const matchIn = el("input", { type: "text", placeholder: t("ext_match_ph") });
  const jsIn = el("textarea", { placeholder: "JavaScript" });
  const cssIn = el("textarea", { placeholder: "CSS" });

  const customCard = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!nameIn.value.trim()) return;
        try {
          state.extensions = await invoke("ext_create_custom", {
            name: nameIn.value.trim(),
            matchesPattern: matchIn.value.trim() || "<all_urls>",
            jsCode: jsIn.value,
            cssCode: cssIn.value
          });
          nameIn.value = "";
          matchIn.value = "";
          jsIn.value = "";
          cssIn.value = "";
          await renderExtensionsPanel(container, setSubtitle);
          toast(t("ext_created_ok"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: t("ext_custom_title") }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: t("bm_lbl_name") }), nameIn]),
        el("div", { class: "field" }, [el("label", { text: t("lbl_pattern") }), matchIn])
      ]),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: "JS" }), jsIn]),
        el("div", { class: "field" }, [el("label", { text: "CSS" }), cssIn])
      ]),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn-primary", type: "submit", text: t("add_btn") })
      ])
    ]
  );

  commitRender(container, renderToken, xpiCard, installedCard, customCard);
}
