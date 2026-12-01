import { el } from "../core/format.js";
import { t, tf } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { closeBrowserMenu } from "./browser_menu.js";
import { syncViewportGeometry } from "./chrome.js";
import { closeDownloadsPopover } from "./downloads_popover.js";
import { closePageToolsPopover } from "./page_tools_popover.js";
import { toast } from "./toast.js";
import { closeUblockPopover } from "./ublock_popover.js";
import { anchorPopover, clearPopoverAnchor } from "./ui_motion.js";

let latestMatchData = null;

export async function refreshActiveTabMatches() {
  const btn = document.getElementById("btn-pw-autofill");
  const badge = document.getElementById("pw-autofill-count");
  const active = getActiveTab();
  const isWeb = Boolean(active) && !active.is_newtab && !active.sleeping;

  if (!isWeb) {
    latestMatchData = null;
    state.activeTabMatchCount = 0;
    btn?.classList.add("hidden");
    badge?.classList.add("hidden");
    return;
  }

  btn?.classList.remove("hidden");
  try {
    const res = await invoke("vault_match_active_tab");
    latestMatchData = res;
    const count = res?.matches?.length || 0;
    state.activeTabMatchCount = count;
    btn?.classList.toggle("has-match", count > 0);
    if (badge) {
      badge.textContent = String(count);
      badge.classList.toggle("hidden", count === 0);
    }
    if (state.autofillOpen) renderAutofillContent();
  } catch (_) {
    latestMatchData = null;
    if (badge) badge.classList.add("hidden");
  }
}

function renderAutofillContent() {
  const hostEl = document.getElementById("autofill-host-label");
  const statusEl = document.getElementById("autofill-status-pill");
  const bodyEl = document.getElementById("autofill-body");
  if (!bodyEl) return;

  const data = latestMatchData;
  bodyEl.innerHTML = "";

  if (!data || !data.has_web_tab) {
    if (hostEl) hostEl.textContent = t("vault");
    if (statusEl) statusEl.classList.add("hidden");
    bodyEl.appendChild(el("div", { class: "af-empty", text: t("open_site_first") }));
    return;
  }

  if (hostEl) hostEl.textContent = data.host;
  if (statusEl) {
    statusEl.classList.remove("hidden", "warn", "ok");
    if (data.blocked_reason) {
      statusEl.textContent = t("af_blocked_tag");
      statusEl.classList.add("warn");
    } else {
      statusEl.textContent = "HTTPS";
      statusEl.classList.add("ok");
    }
  }

  if (data.blocked_reason) {
    bodyEl.appendChild(el("div", { class: "af-warn-box", text: data.blocked_reason }));
  }

  if (!data.vault_unlocked) {
    const passIn = el("input", {
      type: "password",
      class: "af-unlock-in",
      placeholder: data.vault_exists ? t("vault_pass_ph") : t("vault_pass_new_ph")
    });
    const unlockBtn = el("button", {
      type: "submit",
      class: "btn-primary af-unlock-btn",
      text: data.vault_exists ? t("vault_btn_unlock") : t("vault_btn_create")
    });
    const form = el(
      "form",
      {
        class: "af-unlock-box",
        onSubmit: async (e) => {
          e.preventDefault();
          if (!passIn.value) return;
          unlockBtn.disabled = true;
          try {
            const usb = await invoke("vault_usb_status").catch(() => ({ found: false }));
            if (data.vault_exists) {
              state.vault = await invoke("vault_unlock", { passphrase: passIn.value, keyfileB64: null, useUsbKey: Boolean(usb.found) });
            } else {
              state.vault = await invoke("vault_init", { passphrase: passIn.value, keyfileB64: null, useUsbKey: Boolean(usb.found), hardwareBound: true, tpmUserPresence: false });
            }
            passIn.value = "";
            notify();
            await refreshActiveTabMatches();
            toast(t("vault_unlocked_msg"));
          } catch (err) {
            unlockBtn.disabled = false;
            toast(formatError(err));
          }
        }
      },
      [el("div", { class: "af-unlock-hint", text: t("af_locked_hint") }), passIn, unlockBtn]
    );
    bodyEl.appendChild(form);
    setTimeout(() => passIn.focus(), 30);
  } else {
    const matches = data.matches || [];
    if (matches.length === 0) {
      bodyEl.appendChild(el("div", { class: "af-empty", text: tf("af_no_matches", { host: data.host }) }));
    } else {
      const list = el("div", { class: "af-list" });
      for (const item of matches) {
        const rowBtns = [
          el("button", {
            type: "button",
            class: "btn-primary af-mini-btn",
            text: t("af_fill_btn"),
            disabled: Boolean(data.blocked_reason),
            onClick: async () => {
              try {
                await invoke("vault_autofill_credential", { id: item.id });
                closeAutofillPopover();
                toast(t("af_filled_msg"));
              } catch (err) {
                toast(formatError(err));
              }
            }
          })
        ];
        if (item.has_totp) {
          rowBtns.push(
            el("button", {
              type: "button",
              class: "btn-secondary af-mini-btn",
              text: "2FA",
              disabled: Boolean(data.blocked_reason),
              onClick: async () => {
                try {
                  const res = await invoke("vault_autofill_totp", { id: item.id });
                  closeAutofillPopover();
                  toast(`${t("af_totp_filled")} (${res.code})`);
                } catch (err) {
                  toast(formatError(err));
                }
              }
            })
          );
        }
        rowBtns.push(
          el("button", {
            type: "button",
            class: "btn-secondary af-mini-btn",
            text: t("copy_btn"),
            onClick: async () => {
              try {
                const ttl = await invoke("vault_copy_credential_password", { id: item.id });
                closeAutofillPopover();
                toast(tf("vault_copied_pw_hint", { ttl }));
              } catch (err) {
                toast(formatError(err));
              }
            }
          })
        );
        list.appendChild(
          el("div", { class: "af-row" }, [
            el("div", { class: "af-row-lead" }, [
              createSiteLogoElement(item.site, item.site, "af-site-ico"),
              el("div", { class: "af-row-meta" }, [
                el("strong", { text: item.username || item.site }),
                el("span", { text: item.site })
              ])
            ]),
            el("div", { class: "af-row-actions" }, rowBtns)
          ])
        );
      }
      bodyEl.appendChild(list);
    }
  }

  if (!data.blocked_reason) {
    bodyEl.appendChild(
      el("button", {
        type: "button",
        class: "af-gen-btn",
        text: t("af_gen_fill_btn"),
        onClick: async () => {
          try {
            await invoke("vault_generate_and_fill_password", { length: 24 });
            closeAutofillPopover();
            toast(t("af_gen_filled_msg"));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    );
  }
}

export async function openAutofillPopover() {
  if (state.updateRequired) return;
  if (state.ublockOpen) closeUblockPopover();
  if (state.toolsOpen) closePageToolsPopover();
  if (state.downloadsOpen) closeDownloadsPopover();
  if (state.menuOpen) closeBrowserMenu();

  state.autofillOpen = true;
  document.getElementById("btn-pw-autofill")?.classList.add("active");
  document.getElementById("autofill-popover")?.classList.remove("hidden");
  anchorPopover("btn-pw-autofill", "autofill-card");
  syncViewportGeometry();
  await refreshActiveTabMatches();
  renderAutofillContent();
}

export function closeAutofillPopover() {
  if (!state.autofillOpen) return;
  state.autofillOpen = false;
  document.getElementById("btn-pw-autofill")?.classList.remove("active");
  document.getElementById("autofill-popover")?.classList.add("hidden");
  clearPopoverAnchor("autofill-card");
  syncViewportGeometry();
}

export function bindAutofillPopover(openPanel) {
  const backdrop = document.getElementById("autofill-popover");
  document.getElementById("btn-pw-autofill")?.addEventListener("click", () => {
    if (state.autofillOpen) closeAutofillPopover();
    else openAutofillPopover();
  });
  backdrop?.addEventListener("click", (e) => {
    if (e.target === backdrop) closeAutofillPopover();
  });
  document.getElementById("autofill-open-vault")?.addEventListener("click", () => {
    closeAutofillPopover();
    openPanel("vault");
  });
}
