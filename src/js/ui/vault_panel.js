import { el, formatBytes } from "../core/format.js";
import { setLanguage, t, tf } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { refreshActiveTabMatches } from "./autofill_popover.js";
import { toast } from "./toast.js";

const KEY_SETS = {
  lower: "abcdefghijklmnopqrstuvwxyz0123456789".split(""),
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".split(""),
  sym: "!@#$%^&*()-_=+[]{}|;:,.?/~`0123456789".split("")
};

let activeTab = "logins";
let searchQuery = "";
let filterMode = "all";
let showAddForm = false;
let editingCred = null;

function cryptoShuffle(list) {
  const arr = [...list];
  const rand = new Uint32Array(arr.length);
  crypto.getRandomValues(rand);
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = rand[i] % (i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

function scoreLocalPassword(pw) {
  if (!pw) return 0;
  let cls = 0;
  if (/[A-Z]/.test(pw)) cls += 1;
  if (/[a-z]/.test(pw)) cls += 1;
  if (/[0-9]/.test(pw)) cls += 1;
  if (/[^A-Za-z0-9]/.test(pw)) cls += 1;
  const lenPts = pw.length >= 18 ? 78 : pw.length >= 14 ? 66 : pw.length >= 10 ? 45 : pw.length >= 8 ? 30 : 14;
  return Math.min(100, lenPts + cls * 6);
}

function buildAntiKeyloggerPad(getTargetInput) {
  let mode = "lower";
  let autoShuffle = true;
  let currentKeys = cryptoShuffle(KEY_SETS[mode]);

  const grid = el("div", { class: "vk-grid" });
  const autoChk = el("input", { type: "checkbox", checked: true });
  autoChk.addEventListener("change", () => { autoShuffle = Boolean(autoChk.checked); });

  const renderKeys = () => {
    grid.innerHTML = "";
    for (const ch of currentKeys) {
      grid.appendChild(
        el("button", {
          type: "button",
          class: "vk-key",
          text: ch,
          onClick: () => {
            const target = getTargetInput();
            if (!target) return;
            target.value += ch;
            target.dispatchEvent(new Event("input"));
            if (autoShuffle) { currentKeys = cryptoShuffle(KEY_SETS[mode]); renderKeys(); }
          }
        })
      );
    }
  };

  const setMode = (nextMode) => {
    mode = nextMode;
    currentKeys = cryptoShuffle(KEY_SETS[mode]);
    modeBtns.forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
    renderKeys();
  };

  const modeBtns = [
    el("button", { type: "button", class: "vk-ctrl active", "data-mode": "lower", text: "abc", onClick: () => setMode("lower") }),
    el("button", { type: "button", class: "vk-ctrl", "data-mode": "upper", text: "ABC", onClick: () => setMode("upper") }),
    el("button", { type: "button", class: "vk-ctrl", "data-mode": "sym", text: "!@#", onClick: () => setMode("sym") })
  ];

  const pad = el("div", { class: "vk-wrap" }, [
    el("div", { class: "vk-head" }, [
      el("span", { class: "vk-title", text: t("vault_vk_title") }),
      el("label", { class: "vk-auto" }, [autoChk, el("span", { text: t("vault_vk_auto") })])
    ]),
    grid,
    el("div", { class: "vk-bar" }, [
      ...modeBtns,
      el("button", { type: "button", class: "vk-ctrl", text: t("vault_vk_shuffle"), onClick: () => { currentKeys = cryptoShuffle(KEY_SETS[mode]); renderKeys(); } }),
      el("button", { type: "button", class: "vk-ctrl", text: "⌫", onClick: () => { const target = getTargetInput(); if (target) { target.value = target.value.slice(0, -1); target.dispatchEvent(new Event("input")); } } }),
      el("button", { type: "button", class: "vk-ctrl", text: t("vault_vk_clear"), onClick: () => { const target = getTargetInput(); if (target) { target.value = ""; target.dispatchEvent(new Event("input")); } } })
    ])
  ]);
  renderKeys();
  return pad;
}

export async function renderVaultPanel(container, setSubtitle, closePanel) {
  container.innerHTML = "";
  const [vaultSt, usb] = await Promise.all([invoke("vault_status"), invoke("vault_usb_status")]);
  state.vault = vaultSt;

  setSubtitle(state.vault.unlocked && state.vault.ram_only ? t("vault_ram") : "");

  if (!state.vault.unlocked) {
    renderLockedVault(container, usb, setSubtitle, closePanel);
    return;
  }

  const [credentials, health, activeMatches] = await Promise.all([
    invoke("vault_list_credentials"),
    invoke("vault_health_audit"),
    invoke("vault_match_active_tab").catch(() => null)
  ]);

  const shell = el("div", { class: "vp-shell" });
  const navRow = el("div", { class: "vp-top-bar" }, [
    el("div", { class: "vp-tabs" }, [
      vpTabBtn("logins", `${t("vault_logins")} (${credentials.length})`, container, setSubtitle, closePanel),
      vpTabBtn("generator", t("vp_tab_gen"), container, setSubtitle, closePanel),
      vpTabBtn("import", t("vp_tab_import"), container, setSubtitle, closePanel),
      vpTabBtn("security", t("vp_tab_security"), container, setSubtitle, closePanel)
    ]),
    el("div", { class: "vp-top-actions" }, [
      el("span", { class: `vp-score-chip${health.score >= 80 ? " ok" : health.score >= 55 ? " warn" : " danger"}`, text: `${health.score}%` }),
      el("button", {
        type: "button",
        class: "btn-secondary vp-lock-btn",
        text: t("vault_btn_lock"),
        onClick: async () => {
          try {
            state.vault = await invoke("vault_lock");
            showAddForm = false;
            editingCred = null;
            notify();
            await refreshActiveTabMatches();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("vault_locked_msg"));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ])
  ]);
  shell.appendChild(navRow);

  if (activeTab === "logins") renderLoginsTab(shell, credentials, activeMatches, container, setSubtitle, closePanel);
  else if (activeTab === "generator") renderGeneratorTab(shell);
  else if (activeTab === "import") renderImportTab(shell, container, setSubtitle, closePanel);
  else renderSecurityTab(shell, health, usb, container, setSubtitle, closePanel);

  container.appendChild(shell);
}

function vpTabBtn(key, label, container, setSubtitle, closePanel) {
  return el("button", {
    type: "button",
    class: `vp-tab-btn${activeTab === key ? " active" : ""}`,
    text: label,
    onClick: () => { activeTab = key; renderVaultPanel(container, setSubtitle, closePanel); }
  });
}

function renderLockedVault(container, usb, setSubtitle, closePanel) {
  let resetArmed = false;
  const exists = Boolean(state.vault.exists);

  const passIn = el("input", { type: "password", class: "vp-hero-input", placeholder: exists ? t("vault_pass_ph") : t("vault_pass_new_ph"), autocomplete: "off" });
  const confirmIn = el("input", { type: "password", class: "vp-hero-input", placeholder: t("vault_pass_confirm_ph"), autocomplete: "off" });
  const strengthBar = el("div", { class: "vp-strength-fill" });
  const strengthWrap = !exists ? el("div", { class: "vp-strength-track" }, [strengthBar]) : null;
  if (!exists) {
    passIn.addEventListener("input", () => {
      const sc = scoreLocalPassword(passIn.value);
      strengthBar.style.width = `${sc}%`;
      strengthBar.className = `vp-strength-fill ${sc >= 75 ? "ok" : sc >= 45 ? "warn" : "danger"}`;
    });
  }

  const keyfileIn = el("input", { type: "password", placeholder: t("vault_keyfile_ph") });
  const usbCheck = el("input", { type: "checkbox", checked: Boolean(usb.found), disabled: !usb.found });
  const hwCheck = el("input", { type: "checkbox", checked: true });
  const upCheck = el("input", { type: "checkbox", checked: false });

  let activeInput = passIn;
  passIn.addEventListener("focus", () => { activeInput = passIn; });
  confirmIn.addEventListener("focus", () => { activeInput = confirmIn; });

  const submitBtn = el("button", { class: "btn-primary vp-hero-submit", type: "submit", text: exists ? t("vault_btn_unlock") : t("vault_btn_create") });

  const lockSvg = document.createElement("div");
  lockSvg.className = "vp-hero-emblem";
  lockSvg.innerHTML = `<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/><circle cx="12" cy="16" r="1.3" fill="currentColor"/></svg>`;

  const usbBtns = [el("button", { type: "button", class: "btn-secondary", text: t("vault_btn_recheck"), onClick: () => renderVaultPanel(container, setSubtitle, closePanel) })];
  if (!usb.found && usb.drives && usb.drives.length > 0) {
    for (const drv of usb.drives) {
      usbBtns.push(
        el("button", {
          type: "button",
          class: "btn-secondary",
          text: tf("vault_usb_create_on", { drive: drv }),
          onClick: async () => {
            try {
              await invoke("vault_usb_create_keyfile", { drive: drv });
              toast(tf("vault_usb_created", { drive: drv }));
              await renderVaultPanel(container, setSubtitle, closePanel);
            } catch (err) { toast(formatError(err)); }
          }
        })
      );
    }
  }

  const advDetails = el("details", { class: "vp-advanced" }, [
    el("summary", { class: "vp-advanced-sum", text: t("vp_advanced_sec") }),
    el("div", { class: "vp-advanced-body" }, [
      buildAntiKeyloggerPad(() => activeInput),
      el("div", { class: "vp-adv-row" }, [
        el("label", { class: "check-row" }, [usbCheck, el("span", { text: usb.found ? tf("vault_usb_use", { drive: usb.drive }) : t("vault_usb_missing") })]),
        el("div", { class: "btn-row" }, usbBtns)
      ]),
      !exists ? el("label", { class: "check-row" }, [hwCheck, el("span", { text: t("vault_bind_pc_tpm") })]) : null,
      !exists ? el("label", { class: "check-row" }, [upCheck, el("span", { text: t("vault_bind_pin") })]) : null,
      el("div", { class: "field" }, [el("label", { text: t("vault_lbl_keyfile") }), keyfileIn]),
      el("div", { class: "btn-row" }, [
        !exists
          ? el("button", {
              type: "button",
              class: "btn-secondary",
              text: t("vault_btn_gen_kf"),
              onClick: async () => {
                try {
                  const kf = await invoke("vault_generate_keyfile");
                  keyfileIn.type = "text";
                  keyfileIn.value = kf;
                  toast(t("vault_kf_created"));
                } catch (err) { toast(formatError(err)); }
              }
            })
          : null,
        el("button", {
          type: "button",
          class: "btn-secondary",
          text: t("vault_ram_start"),
          onClick: async () => {
            try {
              state.vault = await invoke("vault_init_ram_only");
              state.posture = await invoke("security_posture");
              notify();
              await refreshActiveTabMatches();
              toast(t("ram_vault_started"));
              await renderVaultPanel(container, setSubtitle, closePanel);
            } catch (err) { toast(formatError(err)); }
          }
        }),
        exists
          ? el("button", {
              type: "button",
              class: "btn-secondary",
              text: t("vault_btn_reset"),
              onClick: async () => {
                if (!resetArmed) { resetArmed = true; toast(t("vault_reset_arm")); return; }
                try {
                  await invoke("vault_shred_all");
                  state.vault = await invoke("vault_status");
                  notify();
                  toast(t("vault_deleted_msg"));
                  await renderVaultPanel(container, setSubtitle, closePanel);
                } catch (err) { toast(formatError(err)); }
              }
            })
          : null
      ])
    ])
  ]);

  const form = el(
    "form",
    {
      class: "vp-hero-card",
      onSubmit: async (e) => {
        e.preventDefault();
        const pass = passIn.value;
        if (!exists && pass.length < 8) { toast(t("vault_min_8")); return; }
        if (!exists && pass !== confirmIn.value) { toast(t("vault_pass_mismatch")); return; }
        submitBtn.disabled = true;
        try {
          const kf = keyfileIn.value.trim() || null;
          const useUsb = Boolean(usb.found && usbCheck.checked);
          state.vault = await invoke(
            exists ? "vault_unlock" : "vault_init",
            exists
              ? { passphrase: pass, keyfileB64: kf, useUsbKey: useUsb }
              : { passphrase: pass, keyfileB64: kf, useUsbKey: useUsb, hardwareBound: Boolean(hwCheck.checked), tpmUserPresence: Boolean(upCheck.checked) }
          );
          passIn.value = "";
          confirmIn.value = "";
          const prevLang = state.settings?.language || "auto";
          state.settings = await invoke("settings_get");
          state.posture = await invoke("security_posture");
          state.extensions = await invoke("ext_list");
          if (state.settings?.language && state.settings.language !== prevLang) setLanguage(state.settings.language);
          notify();
          await refreshActiveTabMatches();
          toast(t("vault_unlocked_msg"));
          await renderVaultPanel(container, setSubtitle, closePanel);
        } catch (err) {
          submitBtn.disabled = false;
          toast(formatError(err));
        }
      }
    },
    [
      lockSvg,
      el("h2", { class: "vp-hero-title", text: exists ? t("vault_open_title") : t("vault_create_title") }),
      el("p", { class: "vp-hero-sub", text: exists ? t("vp_unlock_sub") : t("vp_create_sub") }),

      el("div", { class: "vp-hero-fields" }, [passIn, strengthWrap, !exists ? confirmIn : null, submitBtn]),
      advDetails
    ]
  );
  container.appendChild(el("div", { class: "vp-locked-wrap" }, [form]));
  setTimeout(() => passIn.focus(), 40);
}

function renderLoginsTab(shell, credentials, activeMatches, container, setSubtitle, closePanel) {
  const matchedIds = new Set((activeMatches?.matches || []).map((m) => m.id));
  const searchIn = el("input", { type: "text", class: "vp-search-in", value: searchQuery, placeholder: t("vp_search_ph") });
  const filterBar = el("div", { class: "vp-filter-pills" }, [
    filterPill("all", t("vp_filter_all"), container, setSubtitle, closePanel),
    filterPill("2fa", "2FA", container, setSubtitle, closePanel),
    filterPill("weak", t("vp_filter_weak"), container, setSubtitle, closePanel),
    filterPill("reused", t("vp_filter_reused"), container, setSubtitle, closePanel)
  ]);
  const addToggleBtn = el("button", {
    type: "button",
    class: "btn-primary vp-add-btn",
    text: showAddForm ? t("cancel") : `+ ${t("vp_add_btn")}`,
    onClick: () => { showAddForm = !showAddForm; if (!showAddForm) editingCred = null; renderVaultPanel(container, setSubtitle, closePanel); }
  });
  shell.appendChild(el("div", { class: "vp-toolbar" }, [searchIn, filterBar, addToggleBtn]));

  if (showAddForm) {
    const active = getActiveTab();
    const defSite = editingCred ? editingCred.site : (active && !active.is_newtab ? active.domain : "");
    const defUrl = editingCred ? editingCred.url : (active && !active.is_newtab ? active.url : "");
    const siteIn = el("input", { type: "text", value: defSite, placeholder: "github.com" });
    const urlIn = el("input", { type: "text", value: defUrl, placeholder: "https://github.com/login" });
    const userIn = el("input", { type: "text", value: editingCred?.username || "", placeholder: t("vault_user_ph") });
    const passIn = el("input", { type: "password", placeholder: editingCred ? t("vp_keep_or_new_pw") : t("vault_pw_ph") });
    const totpIn = el("input", { type: "text", placeholder: t("vault_2fa_ph") });
    const notesIn = el("input", { type: "text", value: editingCred?.notes || "", placeholder: t("vault_note_ph") });

    const form = el(
      "form",
      {
        class: "vp-card vp-add-card",
        onSubmit: async (e) => {
          e.preventDefault();
          const siteVal = siteIn.value.trim();
          let pwVal = passIn.value;
          if (!siteVal) { toast(t("vault_missing_site_pw")); return; }
          if (!pwVal && editingCred) {
            try { pwVal = await invoke("vault_peek_credential_password", { id: editingCred.id }); }
            catch (err) { toast(formatError(err)); return; }
          }
          if (!pwVal) { toast(t("vault_missing_site_pw")); return; }
          try {
            await invoke("vault_save_credential", {
              input: { id: editingCred ? editingCred.id : null, site: siteVal, url: urlIn.value.trim(), username: userIn.value.trim(), password: pwVal, totp_secret: totpIn.value.trim(), notes: notesIn.value.trim() }
            });
            passIn.value = "";
            showAddForm = false;
            editingCred = null;
            state.vault = await invoke("vault_status");
            notify();
            await refreshActiveTabMatches();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("saved_msg"));
          } catch (err) { toast(formatError(err)); }
        }
      },
      [
        el("div", { class: "vp-card-head" }, [
          el("strong", { text: editingCred ? t("vp_edit_login") : t("vault_add_login") }),
          el("button", {
            type: "button",
            class: "btn-secondary vp-mini-act",
            text: t("vault_btn_gen"),
            onClick: async () => {
              try {
                const res = await invoke("vault_generate_secret", { options: { length: 24, uppercase: true, lowercase: true, digits: true, symbols: true, passphrase_mode: false, word_count: 6 } });
                passIn.type = "text";
                passIn.value = res.value;
              } catch (err) { toast(formatError(err)); }
            }
          })
        ]),
        el("div", { class: "form-grid" }, [
          el("div", { class: "field" }, [el("label", { text: t("vault_lbl_site") }), siteIn]),
          el("div", { class: "field" }, [el("label", { text: t("vault_lbl_user") }), userIn]),
          el("div", { class: "field" }, [el("label", { text: t("vault_lbl_pass") }), passIn]),
          el("div", { class: "field" }, [el("label", { text: t("vault_lbl_url") }), urlIn]),
          el("div", { class: "field" }, [el("label", { text: t("vault_lbl_2fa") }), totpIn]),
          el("div", { class: "field" }, [el("label", { text: t("vault_lbl_note") }), notesIn])
        ]),
        el("div", { class: "btn-row" }, [
          el("button", { type: "submit", class: "btn-primary", text: t("save_btn") }),
          el("button", { type: "button", class: "btn-secondary", text: t("cancel"), onClick: () => { showAddForm = false; editingCred = null; renderVaultPanel(container, setSubtitle, closePanel); } })
        ])
      ]
    );
    shell.appendChild(form);
  }

  const listWrap = el("div", { class: "vp-cred-list" });
  const renderRows = () => {
    listWrap.innerHTML = "";
    const q = searchQuery.trim().toLowerCase();
    const filtered = credentials.filter((item) => {
      if (filterMode === "2fa" && !item.has_totp) return false;
      if (filterMode === "weak" && (item.strength ?? 100) >= 60) return false;
      if (filterMode === "reused" && !item.reused) return false;
      if (!q) return true;
      return (item.site || "").toLowerCase().includes(q) || (item.username || "").toLowerCase().includes(q) || (item.url || "").toLowerCase().includes(q) || (item.notes || "").toLowerCase().includes(q);
    });

    if (filtered.length === 0) {
      listWrap.appendChild(
        el("div", { class: "vp-empty-state" }, [
          el("strong", { text: credentials.length === 0 ? t("vault_no_logins") : t("vp_no_results") }),
          credentials.length === 0
            ? el("button", { type: "button", class: "btn-secondary", text: t("vp_import_from_browser"), onClick: () => { activeTab = "import"; renderVaultPanel(container, setSubtitle, closePanel); } })
            : null
        ])
      );
      return;
    }

    for (const item of filtered) {
      const peekSlot = el("span", { class: "peek-pill hidden" });
      let peekTimer = null;
      const tags = [];
      const st = item.strength ?? 80;
      if (st < 60) tags.push(el("span", { class: "vp-tag danger", text: t("vp_tag_weak") }));
      else if (st >= 80) tags.push(el("span", { class: "vp-tag ok", text: t("vp_tag_strong") }));
      if (item.reused) tags.push(el("span", { class: "vp-tag warn", text: t("vp_tag_reused") }));
      if (item.has_totp) tags.push(el("span", { class: "vp-tag", text: "2FA" }));

      const actions = [];
      if (matchedIds.has(item.id) && !activeMatches?.blocked_reason) {
        actions.push(
          el("button", {
            type: "button",
            class: "btn-primary vp-mini-act",
            text: t("af_fill_btn"),
            onClick: async () => {
              try { await invoke("vault_autofill_credential", { id: item.id }); closePanel?.(); toast(t("af_filled_msg")); }
              catch (err) { toast(formatError(err)); }
            }
          })
        );
      }
      actions.push(
        el("button", { type: "button", class: "btn-secondary vp-mini-act", text: t("copy_btn"), onClick: async () => { try { const ttl = await invoke("vault_copy_credential_password", { id: item.id }); toast(tf("vault_copied_pw_hint", { ttl })); } catch (err) { toast(formatError(err)); } } }),
        el("button", { type: "button", class: "btn-secondary vp-mini-act", text: t("vault_btn_user"), onClick: async () => { try { const ttl = await invoke("vault_copy_secret", { value: item.username }); toast(tf("vault_copied_ttl", { ttl })); } catch (err) { toast(formatError(err)); } } }),
        el("button", {
          type: "button",
          class: "btn-secondary vp-mini-act",
          text: t("vault_btn_peek"),
          onClick: async () => {
            try {
              const pw = await invoke("vault_peek_credential_password", { id: item.id });
              clearTimeout(peekTimer);
              peekSlot.textContent = pw;
              peekSlot.classList.remove("hidden");
              peekTimer = setTimeout(() => { peekSlot.textContent = ""; peekSlot.classList.add("hidden"); }, 5000);
            } catch (err) { toast(formatError(err)); }
          }
        })
      );
      if (item.has_totp) {
        actions.push(
          el("button", {
            type: "button",
            class: "btn-secondary vp-mini-act",
            text: "2FA",
            onClick: async () => {
              try {
                const totp = await invoke("vault_totp_code", { id: item.id });
                clearTimeout(peekTimer);
                peekSlot.textContent = `${totp.code} (${totp.remaining_secs}s)`;
                peekSlot.classList.remove("hidden");
                peekTimer = setTimeout(() => { peekSlot.textContent = ""; peekSlot.classList.add("hidden"); }, 6000);
              } catch (err) { toast(formatError(err)); }
            }
          })
        );
      }
      actions.push(
        el("button", { type: "button", class: "btn-secondary vp-mini-act", text: t("vp_edit_btn"), onClick: () => { editingCred = item; showAddForm = true; renderVaultPanel(container, setSubtitle, closePanel); } }),
        el("button", {
          type: "button",
          class: "btn-secondary vp-mini-act danger",
          text: t("delete_btn"),
          onClick: async () => {
            try {
              await invoke("vault_delete_credential", { id: item.id });
              state.vault = await invoke("vault_status");
              notify();
              await refreshActiveTabMatches();
              await renderVaultPanel(container, setSubtitle, closePanel);
            } catch (err) { toast(formatError(err)); }
          }
        })
      );

      listWrap.appendChild(
        el("div", { class: "vp-cred-row" }, [
          el("div", { class: "vp-cred-left" }, [
            createSiteLogoElement(item.site, item.site, "vault-site-logo"),
            el("div", { class: "vp-cred-info" }, [
              el("div", { class: "vp-cred-title-line" }, [el("strong", { text: item.site }), ...tags]),
              el("span", { class: "vp-cred-user", text: item.username || "-" }),
              peekSlot
            ])
          ]),
          el("div", { class: "vp-cred-actions" }, actions)
        ])
      );
    }
  };

  searchIn.addEventListener("input", () => { searchQuery = searchIn.value; renderRows(); });
  renderRows();
  shell.appendChild(listWrap);
}

function filterPill(key, label, container, setSubtitle, closePanel) {
  return el("button", {
    type: "button",
    class: `vp-filter-btn${filterMode === key ? " active" : ""}`,
    text: label,
    onClick: () => { filterMode = key; renderVaultPanel(container, setSubtitle, closePanel); }
  });
}

function renderGeneratorTab(shell) {
  let opts = { length: 24, uppercase: true, lowercase: true, digits: true, symbols: true, passphrase_mode: false, word_count: 5 };
  const outBox = el("div", { class: "vp-gen-output", text: "..." });
  const entPill = el("span", { class: "vp-pill ok", text: "0 bits" });
  const lenVal = el("span", { class: "mono", text: String(opts.length) });
  const lenSlider = el("input", { type: "range", min: "12", max: "64", value: String(opts.length), class: "vp-slider" });
  let latestVal = "";

  const regenerate = async () => {
    try {
      const res = await invoke("vault_generate_secret", { options: opts });
      latestVal = res.value;
      outBox.textContent = res.value;
      entPill.textContent = `${res.entropy_bits} bits`;
    } catch (err) { toast(formatError(err)); }
  };
  lenSlider.addEventListener("input", () => { opts.length = Number(lenSlider.value); lenVal.textContent = String(opts.length); regenerate(); });

  const makeToggle = (label, key) => {
    const chk = el("input", { type: "checkbox", checked: Boolean(opts[key]) });
    chk.addEventListener("change", () => { opts[key] = Boolean(chk.checked); regenerate(); });
    return el("label", { class: "vp-gen-chk" }, [chk, el("span", { text: label })]);
  };

  shell.appendChild(
    el("div", { class: "vp-card vp-gen-card" }, [
      el("div", { class: "vp-card-head" }, [el("strong", { text: t("vp_gen_title") }), entPill]),
      outBox,
      el("div", { class: "btn-row" }, [
        el("button", { type: "button", class: "btn-primary", text: t("copy_btn"), onClick: async () => { if (!latestVal) return; try { const ttl = await invoke("vault_copy_secret", { value: latestVal }); toast(tf("vault_copied_ttl", { ttl })); } catch (err) { toast(formatError(err)); } } }),
        el("button", { type: "button", class: "btn-secondary", text: t("refresh"), onClick: regenerate }),
        el("button", { type: "button", class: "btn-secondary", text: t("af_gen_fill_btn"), onClick: async () => { try { await invoke("vault_generate_and_fill_password", { length: opts.length }); toast(t("af_gen_filled_msg")); } catch (err) { toast(formatError(err)); } } })
      ]),
      el("div", { class: "vp-gen-slider-row" }, [el("span", { text: t("vp_gen_len") }), lenSlider, lenVal]),
      el("div", { class: "vp-gen-opts" }, [makeToggle("A-Z", "uppercase"), makeToggle("a-z", "lowercase"), makeToggle("0-9", "digits"), makeToggle("!@#", "symbols"), makeToggle(t("vp_gen_words"), "passphrase_mode")])
    ])
  );
  regenerate();
}

function renderImportTab(shell, container, setSubtitle, closePanel) {
  const resultBox = el("div", { class: "vp-import-result hidden" });
  const overwriteChk = el("input", { type: "checkbox", checked: true });
  const shredChk = el("input", { type: "checkbox", checked: true });
  const fileIn = el("input", { type: "file", accept: ".csv,text/csv", class: "hidden" });
  const pathIn = el("input", { type: "text", placeholder: "C:\\Users\\...\\passwords.csv" });

  const showReport = async (rep) => {
    resultBox.classList.remove("hidden");
    resultBox.textContent = tf("vp_csv_result", { fmt: rep.detected_format, imp: rep.imported, upd: rep.updated, skip: rep.skipped }) + (rep.shredded_source ? ` · ${t("vp_csv_shredded")}` : "");
    state.vault = await invoke("vault_status");
    notify();
    await refreshActiveTabMatches();
  };

  const runCsvTextImport = async (rawText) => {
    if (!rawText || !rawText.trim()) return;
    try {
      const rep = await invoke("vault_import_csv", { csvText: rawText, overwriteExisting: Boolean(overwriteChk.checked) });
      await showReport(rep);
      toast(tf("vp_csv_toast", { imp: rep.imported, upd: rep.updated }));
    } catch (err) { toast(formatError(err)); }
  };

  fileIn.addEventListener("change", async () => {
    const f = fileIn.files?.[0];
    if (!f) return;
    const text = await f.text();
    fileIn.value = "";
    await runCsvTextImport(text);
  });

  const dropZone = el("div", { class: "vp-dropzone", onClick: () => fileIn.click() }, [
    el("strong", { text: t("vp_csv_drop_title") }),
    el("span", { text: t("vp_csv_browsers") }),
    fileIn
  ]);
  dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("drag"); });
  dropZone.addEventListener("dragleave", () => { dropZone.classList.remove("drag"); });
  dropZone.addEventListener("drop", async (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag");
    const f = e.dataTransfer?.files?.[0];
    if (!f) return;
    await runCsvTextImport(await f.text());
  });

  const importCard = el("div", { class: "vp-card" }, [
    el("div", { class: "vp-card-head" }, [
      el("strong", { text: t("vp_csv_title") })
    ]),
    dropZone,
    el("label", { class: "check-row" }, [overwriteChk, el("span", { text: t("vp_csv_overwrite") })]),
    el("div", { class: "vp-path-row" }, [
      pathIn,
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: t("vp_csv_import_path"),
        onClick: async () => {
          if (!pathIn.value.trim()) return;
          try {
            const rep = await invoke("vault_import_csv_file", { path: pathIn.value.trim(), overwriteExisting: Boolean(overwriteChk.checked), shredAfter: Boolean(shredChk.checked) });
            pathIn.value = "";
            await showReport(rep);
            toast(tf("vp_csv_toast", { imp: rep.imported, upd: rep.updated }));
          } catch (err) { toast(formatError(err)); }
        }
      })
    ]),
    el("label", { class: "check-row" }, [shredChk, el("span", { text: t("vp_csv_shred_opt") })]),
    resultBox
  ]);

  const backupPassIn = el("input", { type: "password", placeholder: t("vault_backup_ph") });
  const backupArea = el("textarea", { placeholder: ".zrn JSON", rows: 3 });

  const backupCard = el("div", { class: "vp-card" }, [
    el("div", { class: "vp-card-head" }, [el("strong", { text: t("vault_export_card") })]),
    el("div", { class: "btn-row" }, [
      el("button", { type: "button", class: "btn-primary", text: "Export CSV", onClick: async () => { try { const path = await invoke("vault_extract_credentials", { format: "csv", saveToDownloads: true }); toast(tf("vault_saved_to", { path })); } catch (err) { toast(formatError(err)); } } }),
      el("button", { type: "button", class: "btn-secondary", text: "Export JSON", onClick: async () => { try { const path = await invoke("vault_extract_credentials", { format: "json", saveToDownloads: true }); toast(tf("vault_saved_to", { path })); } catch (err) { toast(formatError(err)); } } }),
      el("button", { type: "button", class: "btn-secondary", text: "Export .zrn", onClick: async () => { try { backupArea.value = await invoke("vault_export_offline_backup", { backupPassphrase: backupPassIn.value }); toast(t("vault_backup_created")); } catch (err) { toast(formatError(err)); } } }),
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: "Import .zrn",
        onClick: async () => {
          try {
            state.vault = await invoke("vault_import_offline_backup", { rawJson: backupArea.value, backupPassphrase: backupPassIn.value });
            notify();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("vault_imported"));
          } catch (err) { toast(formatError(err)); }
        }
      })
    ]),
    el("div", { class: "field" }, [el("label", { text: t("vault_lbl_backup_pw") }), backupPassIn]),
    el("div", { class: "field" }, [backupArea])
  ]);

  shell.appendChild(importCard);
  shell.appendChild(backupCard);
}

function renderSecurityTab(shell, health, usb, container, setSubtitle, closePanel) {
  let deleteArmed = false;
  const stats = el("div", { class: "health-strip" }, [
    metric(t("vault_score"), `${health.score}%`),
    metric(t("vp_filter_weak"), String(health.weak_count)),
    metric(t("vp_filter_reused"), String(health.reused_count)),
    metric(t("vault_tpm_pin_lbl"), state.vault.tpm_bound ? "TPM" : t("vault_sub_standard"))
  ]);

  const promptOn = state.settings?.password_prompt_enabled !== false;
  const promptSw = el("button", {
    type: "button",
    class: `switch${promptOn ? " on" : ""}`,
    onClick: async () => {
      const next = { ...(state.settings || {}), password_prompt_enabled: !promptOn };
      try {
        state.settings = await invoke("settings_update", { next });
        notify();
        await renderVaultPanel(container, setSubtitle, closePanel);
        toast(t("saved_msg"));
      } catch (err) { toast(formatError(err)); }
    }
  });

  const neverDomains = state.settings?.never_save_domains || [];
  const neverList = el("div", { class: "vp-never-list" });
  if (neverDomains.length === 0) {
    neverList.appendChild(el("span", { class: "dim", text: t("vp_never_empty") }));
  } else {
    for (const host of neverDomains) {
      neverList.appendChild(
        el("span", { class: "vp-never-chip" }, [
          el("span", { text: host }),
          el("button", {
            type: "button",
            text: "×",
            onClick: async () => {
              try {
                await invoke("vault_remove_never_domain", { host });
                state.settings = await invoke("settings_get");
                await renderVaultPanel(container, setSubtitle, closePanel);
              } catch (err) { toast(formatError(err)); }
            }
          })
        ])
      );
    }
  }

  const rekeyIn = el("input", { type: "password", placeholder: t("vault_rekey_ph") });
  const rekeyUpChk = el("input", { type: "checkbox", checked: Boolean(state.vault.tpm_user_presence) });

  const secCard = el("div", { class: "vp-card" }, [
    el("div", { class: "vp-sec-row" }, [
      el("div", { class: "vp-sec-copy" }, [el("strong", { text: t("vp_prompt_toggle_t") }), el("span", { text: t("vp_prompt_toggle_d") })]),
      promptSw
    ]),
    el("div", { class: "vp-never-wrap" }, [el("label", { text: t("vp_never_sites_lbl") }), neverList]),
    el("div", { class: "field" }, [el("label", { text: t("vault_lbl_change_pw") }), rekeyIn]),
    el("label", { class: "check-row" }, [rekeyUpChk, el("span", { text: t("vault_rekey_pin") })]),
    el("div", { class: "btn-row" }, [
      el("button", {
        type: "button",
        class: "btn-primary",
        text: t("vault_btn_change_pw"),
        onClick: async () => {
          if (rekeyIn.value.length < 8) { toast(t("vault_min_8")); return; }
          try {
            await invoke("vault_change_password", { newPassphrase: rekeyIn.value, keyfileB64: null, useUsbKey: Boolean(usb.found), hardwareBound: null, tpmUserPresence: Boolean(rekeyUpChk.checked) });
            rekeyIn.value = "";
            state.vault = await invoke("vault_status");
            state.posture = await invoke("security_posture");
            notify();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("vault_rekeyed"));
          } catch (err) { toast(formatError(err)); }
        }
      }),
      !state.vault.ram_only
        ? el("button", {
            type: "button",
            class: "btn-secondary",
            text: t("vault_btn_seal_session"),
            onClick: async () => {
              try {
                const rep = await invoke("vault_seal_session_now");
                toast(tf("vault_session_sealed", { files: rep.files_sealed, size: formatBytes(rep.bytes_sealed) }));
              } catch (err) { toast(formatError(err)); }
            }
          })
        : null,
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: t("vault_btn_shred"),
        onClick: async () => {
          if (!deleteArmed) { deleteArmed = true; toast(t("vault_reset_arm")); return; }
          try {
            await invoke("vault_shred_all");
            state.vault = await invoke("vault_status");
            notify();
            await refreshActiveTabMatches();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("vault_deleted_msg"));
          } catch (err) { toast(formatError(err)); }
        }
      })
    ])
  ]);

  shell.appendChild(stats);
  shell.appendChild(secCard);
}

function metric(k, v) {
  return el("div", { class: "status-box" }, [el("span", { class: "k", text: k }), el("span", { class: "v", text: v })]);
}
