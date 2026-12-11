import { el, formatBytes } from "../core/format.js";
import { t } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { toast } from "./toast.js";

export async function renderLockerPanel(container, setSubtitle) {
  container.innerHTML = "";
  setSubtitle(".zrn");

  const encPathIn = el("input", { type: "text", placeholder: t("locker_path_ph") });
  const encPassIn = el("input", { type: "password", placeholder: t("vault_pass_new_ph") });
  const shredChk = el("input", { type: "checkbox" });
  const resultBox = el("div", { class: "hash-box hidden" });

  const encForm = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!encPathIn.value.trim() || encPassIn.value.length < 8) {
          toast(t("locker_missing"));
          return;
        }
        try {
          const rep = await invoke("file_encrypt", {
            inputPath: encPathIn.value.trim(),
            passphrase: encPassIn.value,
            shredSource: Boolean(shredChk.checked)
          });
          encPassIn.value = "";
          resultBox.classList.remove("hidden");
          resultBox.textContent = `${rep.output_path} (${formatBytes(rep.output_bytes)})`;
          toast(t("locker_enc_ok"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: t("locker_enc_title") }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: t("locker_lbl_path") }), encPathIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_pass") }), encPassIn])
      ]),
      el("label", { class: "check-row" }, [
        shredChk,
        el("span", { text: t("locker_shred_src") })
      ]),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn-primary", type: "submit", text: t("locker_btn_enc") })
      ])
    ]
  );

  const decPathIn = el("input", { type: "text", placeholder: t("locker_zrn_ph") });
  const decPassIn = el("input", { type: "password", placeholder: t("vault_pw_ph") });

  const decForm = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!decPathIn.value.trim() || decPassIn.value.length < 8) {
          toast(t("locker_missing"));
          return;
        }
        try {
          const rep = await invoke("file_decrypt", {
            inputPath: decPathIn.value.trim(),
            passphrase: decPassIn.value
          });
          decPassIn.value = "";
          resultBox.classList.remove("hidden");
          resultBox.textContent = `${rep.output_path} (${formatBytes(rep.output_bytes)})`;
          toast(t("locker_dec_ok"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: t("locker_dec_title") }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: t("locker_lbl_zrn") }), decPathIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_pass") }), decPassIn])
      ]),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn-primary", type: "submit", text: t("locker_btn_dec") })
      ])
    ]
  );

  const shredPathIn = el("input", { type: "text", placeholder: t("locker_path_ph") });
  const shredForm = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!shredPathIn.value.trim()) return;
        try {
          await invoke("file_shred_path", { path: shredPathIn.value.trim() });
          shredPathIn.value = "";
          toast(t("deleted_msg"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: t("locker_shred_title") }),
      el("div", { class: "dim", text: t("locker_ssd_note") }),
      el("div", { class: "btn-row" }, [
        el("div", { class: "field", style: "flex:1" }, [shredPathIn]),
        el("button", { class: "btn-secondary", type: "submit", text: t("delete_btn") })
      ])
    ]
  );

  container.appendChild(resultBox);
  container.appendChild(encForm);
  container.appendChild(decForm);
  container.appendChild(shredForm);
}
