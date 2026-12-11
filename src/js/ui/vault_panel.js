import { el, formatBytes, formatTime } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { setLanguage, t, tf } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { applyTheme } from "../core/themes.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { createNewTab } from "./sidebar.js";
import { toast } from "./toast.js";

const KEY_SETS = {
  lower: "abcdefghijklmnopqrstuvwxyz0123456789".split(""),
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".split(""),
  sym: "!@#$%^&*()-_=+[]{}|;:,.?/~`0123456789".split("")
};

const CATEGORIES = ["General", "Work", "Finance", "Social", "Dev", "Shopping", "Imported"];

let activeTab = "logins";
let searchQuery = "";
let filterMode = "all";
let categoryFilter = "all";
let sortMode = "recent";
let selectedId = null;
let detailMode = "view";
let editingCred = null;
let prefillPassword = "";
let totpInterval = null;
let revealTimer = null;
let clipCountdownInterval = null;

export function cleanupVaultTimers() {
  if (totpInterval) {
    clearInterval(totpInterval);
    totpInterval = null;
  }
  if (revealTimer) {
    clearTimeout(revealTimer);
    revealTimer = null;
  }
  if (clipCountdownInterval) {
    clearInterval(clipCountdownInterval);
    clipCountdownInterval = null;
  }
}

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
  const lenPts =
    pw.length >= 20 ? 80 :
    pw.length >= 16 ? 70 :
    pw.length >= 12 ? 54 :
    pw.length >= 8 ? 34 : 14;
  return Math.min(100, lenPts + cls * 5);
}

function strengthTone(score) {
  if (score >= 80) return "ok";
  if (score >= 60) return "warn";
  return "danger";
}

function formatTotpDisplay(code) {
  const s = String(code || "");
  return s.length === 6 ? `${s.slice(0, 3)} ${s.slice(3)}` : s;
}

function buildAntiKeyloggerPad(getTargetInput) {
  let mode = "lower";
  let autoShuffle = true;
  let currentKeys = cryptoShuffle(KEY_SETS[mode]);

  const grid = el("div", { class: "vk-grid" });
  const autoChk = el("input", { type: "checkbox", checked: true });
  autoChk.addEventListener("change", () => {
    autoShuffle = Boolean(autoChk.checked);
  });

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
            if (autoShuffle) {
              currentKeys = cryptoShuffle(KEY_SETS[mode]);
              renderKeys();
            }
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
      el("button", {
        type: "button",
        class: "vk-ctrl",
        text: "⌫",
        onClick: () => {
          const target = getTargetInput();
          if (target) {
            target.value = target.value.slice(0, -1);
            target.dispatchEvent(new Event("input"));
          }
        }
      }),
      el("button", {
        type: "button",
        class: "vk-ctrl",
        text: t("vault_vk_clear"),
        onClick: () => {
          const target = getTargetInput();
          if (target) {
            target.value = "";
            target.dispatchEvent(new Event("input"));
          }
        }
      })
    ])
  ]);
  renderKeys();
  return pad;
}

export async function renderVaultPanel(container, setSubtitle, closePanel) {
  const renderToken = beginRender(container);
  cleanupVaultTimers();
  const [vaultSt, usb] = await Promise.all([invoke("vault_status"), invoke("vault_usb_status")]);
  if (!isRenderActive(container, renderToken)) return;
  state.vault = vaultSt;

  setSubtitle(state.vault.unlocked && state.vault.ram_only ? t("vault_ram") : "");

  if (!state.vault.unlocked) {
    container.replaceChildren();
    renderLockedVault(container, usb, setSubtitle, closePanel);
    return;
  }

  const [credentials, health] = await Promise.all([
    invoke("vault_list_credentials"),
    invoke("vault_health_audit")
  ]);
  if (!isRenderActive(container, renderToken)) return;

  const shell = el("div", { class: "vp-shell" });
  const clipPill = el("span", { class: "vp-clip-pill hidden", id: "vp-clip-pill" });
  const navRow = el("div", { class: "vp-top-bar" }, [
    el("div", { class: "vp-tabs" }, [
      vpTabBtn("logins", `${t("vault_logins")} (${credentials.length})`, container, setSubtitle, closePanel),
      vpTabBtn("generator", t("vp_tab_gen"), container, setSubtitle, closePanel),
      vpTabBtn("import", t("vp_tab_import"), container, setSubtitle, closePanel),
      vpTabBtn("security", t("vp_tab_security"), container, setSubtitle, closePanel)
    ]),
    el("div", { class: "vp-top-actions" }, [
      clipPill,
      el("button", {
        type: "button",
        class: `vp-score-chip ${strengthTone(health.score)}`,
        title: t("vault_score"),
        text: `${t("vault_score")} ${health.score}%`,
        onClick: () => {
          activeTab = "security";
          renderVaultPanel(container, setSubtitle, closePanel);
        }
      }),
      el("button", {
        type: "button",
        class: "btn-secondary vp-lock-btn",
        text: t("vault_btn_lock"),
        onClick: async () => {
          try {
            cleanupVaultTimers();
            state.vault = await invoke("vault_lock");
            selectedId = null;
            detailMode = "view";
            editingCred = null;
            prefillPassword = "";
            notify();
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

  if (activeTab === "logins") renderLoginsWorkspace(shell, credentials, container, setSubtitle, closePanel);
  else if (activeTab === "generator") renderGeneratorTab(shell, container, setSubtitle, closePanel);
  else if (activeTab === "import") renderImportTab(shell, container, setSubtitle, closePanel);
  else renderSecurityTab(shell, health, usb, container, setSubtitle, closePanel);

  commitRender(container, renderToken, shell);
}

function showClipboardCountdown(ttlSecs) {
  const pill = document.getElementById("vp-clip-pill");
  if (!pill || !ttlSecs || ttlSecs <= 0) return;
  if (clipCountdownInterval) clearInterval(clipCountdownInterval);
  let left = ttlSecs;
  pill.textContent = tf("vp_clip_clear_in", { s: left });
  pill.classList.remove("hidden");
  clipCountdownInterval = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      clearInterval(clipCountdownInterval);
      clipCountdownInterval = null;
      pill.classList.add("hidden");
    } else {
      pill.textContent = tf("vp_clip_clear_in", { s: left });
    }
  }, 1000);
}

function vpTabBtn(key, label, container, setSubtitle, closePanel) {
  return el("button", {
    type: "button",
    class: `vp-tab-btn${activeTab === key ? " active" : ""}`,
    text: label,
    onClick: () => {
      activeTab = key;
      renderVaultPanel(container, setSubtitle, closePanel);
    }
  });
}

function renderLockedVault(container, usb, setSubtitle, closePanel) {
  let resetArmed = false;
  const exists = Boolean(state.vault.exists);

  const passIn = el("input", {
    type: "password",
    class: "vp-hero-input",
    placeholder: exists ? t("vault_pass_ph") : t("vault_pass_new_ph"),
    autocomplete: "off"
  });
  const confirmIn = el("input", {
    type: "password",
    class: "vp-hero-input",
    placeholder: t("vault_pass_confirm_ph"),
    autocomplete: "off"
  });
  const strengthBar = el("div", { class: "vp-strength-fill" });
  const strengthWrap = !exists ? el("div", { class: "vp-strength-track" }, [strengthBar]) : null;
  if (!exists) {
    passIn.addEventListener("input", () => {
      const sc = scoreLocalPassword(passIn.value);
      strengthBar.style.width = `${sc}%`;
      strengthBar.className = `vp-strength-fill ${strengthTone(sc)}`;
    });
  }

  const keyfileIn = el("input", { type: "password", placeholder: t("vault_keyfile_ph") });
  const usbCheck = el("input", { type: "checkbox", checked: Boolean(usb.found), disabled: !usb.found });
  const hwCheck = el("input", { type: "checkbox", checked: true });
  const upCheck = el("input", { type: "checkbox", checked: false });

  let activeInput = passIn;
  passIn.addEventListener("focus", () => { activeInput = passIn; });
  confirmIn.addEventListener("focus", () => { activeInput = confirmIn; });

  const submitBtn = el("button", {
    class: "btn-primary vp-hero-submit",
    type: "submit",
    text: exists ? t("vault_btn_unlock") : t("vault_btn_create")
  });

  const lockSvg = document.createElement("div");
  lockSvg.className = "vp-hero-emblem";
  lockSvg.innerHTML = `<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/><circle cx="12" cy="16" r="1.3" fill="currentColor"/></svg>`;

  const usbBtns = [
    el("button", {
      type: "button",
      class: "btn-secondary",
      text: t("vault_btn_recheck"),
      onClick: () => renderVaultPanel(container, setSubtitle, closePanel)
    })
  ];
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
            } catch (err) {
              toast(formatError(err));
            }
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
        el("label", { class: "check-row" }, [
          usbCheck,
          el("span", { text: usb.found ? tf("vault_usb_use", { drive: usb.drive }) : t("vault_usb_missing") })
        ]),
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
                } catch (err) {
                  toast(formatError(err));
                }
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
              toast(t("ram_vault_started"));
              await renderVaultPanel(container, setSubtitle, closePanel);
            } catch (err) {
              toast(formatError(err));
            }
          }
        }),
        exists
          ? el("button", {
              type: "button",
              class: "btn-secondary",
              text: t("vault_btn_reset"),
              onClick: async () => {
                if (!resetArmed) {
                  resetArmed = true;
                  toast(t("vault_reset_arm"));
                  return;
                }
                try {
                  await invoke("vault_shred_all");
                  state.vault = await invoke("vault_status");
                  notify();
                  toast(t("vault_deleted_msg"));
                  await renderVaultPanel(container, setSubtitle, closePanel);
                } catch (err) {
                  toast(formatError(err));
                }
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
        if (!exists && pass.length < 8) {
          toast(t("vault_min_8"));
          return;
        }
        if (!exists && pass !== confirmIn.value) {
          toast(t("vault_pass_mismatch"));
          return;
        }
        submitBtn.disabled = true;
        try {
          const kf = keyfileIn.value.trim() || null;
          const useUsb = Boolean(usb.found && usbCheck.checked);
          state.vault = await invoke(
            exists ? "vault_unlock" : "vault_init",
            exists
              ? { passphrase: pass, keyfileB64: kf, useUsbKey: useUsb }
              : {
                  passphrase: pass,
                  keyfileB64: kf,
                  useUsbKey: useUsb,
                  hardwareBound: Boolean(hwCheck.checked),
                  tpmUserPresence: Boolean(upCheck.checked)
                }
          );
          passIn.value = "";
          confirmIn.value = "";
          const prevLang = state.settings?.language || "auto";
          state.settings = await invoke("settings_get");
          state.posture = await invoke("security_posture");
          state.extensions = await invoke("ext_list");
          if (state.settings?.theme_customized && state.settings?.theme) {
            applyTheme(state.settings.theme);
          }
          if (state.settings?.language && state.settings.language !== prevLang) {
            setLanguage(state.settings.language);
          }
          notify();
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
  container.replaceChildren(el("div", { class: "vp-locked-wrap" }, [form]));
  setTimeout(() => passIn.focus(), 40);
}

function renderLoginsWorkspace(shell, credentials, container, setSubtitle, closePanel) {
  const searchIn = el("input", {
    type: "text",
    class: "vp-search-in",
    value: searchQuery,
    placeholder: t("vp_search_ph")
  });

  const catSel = el("select", { class: "flat-select vp-compact-select" }, [
    el("option", { value: "all", text: t("vp_cat_all") }),
    ...CATEGORIES.map((c) => el("option", { value: c, text: c }))
  ]);
  catSel.value = categoryFilter;
  catSel.addEventListener("change", () => {
    categoryFilter = catSel.value;
    renderMasterList();
  });

  const sortSel = el("select", { class: "flat-select vp-compact-select" }, [
    el("option", { value: "recent", text: t("vp_sort_recent") }),
    el("option", { value: "az", text: "A–Z" }),
    el("option", { value: "weak", text: t("vp_sort_weakest") })
  ]);
  sortSel.value = sortMode;
  sortSel.addEventListener("change", () => {
    sortMode = sortSel.value;
    renderMasterList();
  });

  const addBtn = el("button", {
    type: "button",
    class: "btn-primary vp-add-btn",
    text: detailMode === "add" ? t("cancel") : `+ ${t("vp_add_btn")}`,
    onClick: () => {
      if (detailMode === "add") {
        detailMode = "view";
        editingCred = null;
        prefillPassword = "";
      } else {
        detailMode = "add";
        editingCred = null;
      }
      renderVaultPanel(container, setSubtitle, closePanel);
    }
  });

  const filterBar = el("div", { class: "vp-filter-pills" }, [
    filterPill("all", t("vp_filter_all"), container, setSubtitle, closePanel),
    filterPill("fav", t("vp_filter_fav"), container, setSubtitle, closePanel),
    filterPill("2fa", "2FA", container, setSubtitle, closePanel),
    filterPill("weak", t("vp_filter_weak"), container, setSubtitle, closePanel),
    filterPill("reused", t("vp_filter_reused"), container, setSubtitle, closePanel)
  ]);

  shell.appendChild(
    el("div", { class: "vp-toolbar" }, [searchIn, filterBar, catSel, sortSel, addBtn])
  );

  const split = el("div", { class: "vp-split" });
  const listPane = el("div", { class: "vp-list-pane" });
  const detailPane = el("div", { class: "vp-detail-pane" });
  split.appendChild(listPane);
  split.appendChild(detailPane);
  shell.appendChild(split);

  const getFiltered = () => {
    const q = searchQuery.trim().toLowerCase();
    const list = credentials.filter((item) => {
      if (filterMode === "fav" && !item.favorite) return false;
      if (filterMode === "2fa" && !item.has_totp) return false;
      if (filterMode === "weak" && (item.strength ?? 100) >= 60) return false;
      if (filterMode === "reused" && !item.reused) return false;
      if (categoryFilter !== "all" && (item.category || "General") !== categoryFilter) return false;
      if (!q) return true;
      return (
        (item.site || "").toLowerCase().includes(q) ||
        (item.username || "").toLowerCase().includes(q) ||
        (item.url || "").toLowerCase().includes(q) ||
        (item.notes || "").toLowerCase().includes(q) ||
        (item.category || "").toLowerCase().includes(q)
      );
    });
    list.sort((a, b) => {
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      if (sortMode === "az") return (a.site || "").localeCompare(b.site || "");
      if (sortMode === "weak") return (a.strength ?? 100) - (b.strength ?? 100);
      return (b.updated_at || 0) - (a.updated_at || 0);
    });
    return list;
  };

  const renderDetail = (filteredList) => {
    if (totpInterval) {
      clearInterval(totpInterval);
      totpInterval = null;
    }
    if (revealTimer) {
      clearTimeout(revealTimer);
      revealTimer = null;
    }
    detailPane.innerHTML = "";

    if (detailMode === "add" || detailMode === "edit") {
      renderCredentialEditor(detailPane, detailMode === "edit" ? editingCred : null, container, setSubtitle, closePanel);
      return;
    }

    let current = credentials.find((c) => c.id === selectedId) || filteredList[0] || null;
    if (!current) {
      detailPane.appendChild(
        el("div", { class: "vp-detail-empty" }, [
          el("strong", { text: credentials.length === 0 ? t("vault_no_logins") : t("vp_no_results") }),
          el("span", { class: "dim", text: t("vp_detail_empty_hint") }),
          el("div", { class: "btn-row" }, [
            el("button", {
              type: "button",
              class: "btn-primary",
              text: `+ ${t("vp_add_btn")}`,
              onClick: () => {
                detailMode = "add";
                editingCred = null;
                renderDetail(filteredList);
              }
            }),
            credentials.length === 0
              ? el("button", {
                  type: "button",
                  class: "btn-secondary",
                  text: t("vp_import_from_browser"),
                  onClick: () => {
                    activeTab = "import";
                    renderVaultPanel(container, setSubtitle, closePanel);
                  }
                })
              : null
          ])
        ])
      );
      return;
    }

    selectedId = current.id;
    let revealed = false;
    let deleteArmed = false;

    const favBtn = el("button", {
      type: "button",
      class: `vp-star-btn${current.favorite ? " active" : ""}`,
      title: t("vp_filter_fav"),
      text: current.favorite ? "★" : "☆",
      onClick: async () => {
        try {
          const nextFav = await invoke("vault_toggle_favorite", { id: current.id });
          current.favorite = nextFav;
          renderMasterList();
          renderDetail(getFiltered());
        } catch (err) {
          toast(formatError(err));
        }
      }
    });

    const delBtn = el("button", {
      type: "button",
      class: "btn-secondary vp-mini-act danger",
      text: t("delete_btn"),
      onClick: async () => {
        if (!deleteArmed) {
          deleteArmed = true;
          delBtn.textContent = t("vp_confirm_del");
          return;
        }
        try {
          await invoke("vault_delete_credential", { id: current.id });
          selectedId = null;
          state.vault = await invoke("vault_status");
          notify();
          await renderVaultPanel(container, setSubtitle, closePanel);
          toast(t("vp_deleted_msg"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    });

    const headCard = el("div", { class: "vp-detail-head" }, [
      el("div", { class: "vp-detail-brand" }, [
        createSiteLogoElement(current.site, current.site, "vp-detail-logo"),
        el("div", { class: "vp-detail-titles" }, [
          el("div", { class: "vp-cred-title-line" }, [
            el("h3", { text: current.site }),
            el("span", { class: "vp-tag", text: current.category || "General" }),
            current.has_totp ? el("span", { class: "vp-tag ok", text: "2FA" }) : null
          ]),
          el("span", { class: "vp-detail-url mono", text: current.url || current.site })
        ])
      ]),
      el("div", { class: "vp-detail-head-acts" }, [
        favBtn,
        current.url
          ? el("button", {
              type: "button",
              class: "btn-secondary vp-mini-act",
              text: t("vp_open_site"),
              onClick: async () => {
                closePanel?.();
                await createNewTab(current.url);
              }
            })
          : null,
        el("button", {
          type: "button",
          class: "btn-secondary vp-mini-act",
          text: t("vp_edit_btn"),
          onClick: () => {
            editingCred = current;
            detailMode = "edit";
            renderDetail(filteredList);
          }
        }),
        delBtn
      ])
    ]);

    const userRow = el("div", { class: "vp-field-box" }, [
      el("div", { class: "vp-field-meta" }, [
        el("span", { class: "vp-field-lbl", text: t("vault_lbl_user") }),
        el("div", { class: "vp-field-val mono", text: current.username || "-" })
      ]),
      el("button", {
        type: "button",
        class: "btn-secondary vp-mini-act",
        text: t("copy_btn"),
        onClick: async () => {
          if (!current.username) return;
          try {
            const ttl = await invoke("vault_copy_secret", { value: current.username });
            showClipboardCountdown(ttl);
            toast(tf("vault_copied_ttl", { ttl }));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ]);

    const pwDisplay = el("div", { class: "vp-field-val mono vp-pw-mask", text: "••••••••••••••••" });
    const peekBtn = el("button", {
      type: "button",
      class: "btn-secondary vp-mini-act",
      text: t("vault_btn_peek"),
      onClick: async () => {
        if (revealed) {
          revealed = false;
          clearTimeout(revealTimer);
          pwDisplay.textContent = "••••••••••••••••";
          pwDisplay.classList.add("vp-pw-mask");
          peekBtn.textContent = t("vault_btn_peek");
          return;
        }
        try {
          const pw = await invoke("vault_peek_credential_password", { id: current.id });
          revealed = true;
          pwDisplay.textContent = pw;
          pwDisplay.classList.remove("vp-pw-mask");
          peekBtn.textContent = t("vp_hide_btn");
          clearTimeout(revealTimer);
          revealTimer = setTimeout(() => {
            revealed = false;
            pwDisplay.textContent = "••••••••••••••••";
            pwDisplay.classList.add("vp-pw-mask");
            peekBtn.textContent = t("vault_btn_peek");
          }, 10000);
        } catch (err) {
          toast(formatError(err));
        }
      }
    });

    const stScore = current.strength ?? 80;
    const stTone = strengthTone(stScore);
    const strengthRow = el("div", { class: "vp-pw-strength-row" }, [
      el("div", { class: "vp-strength-track" }, [
        el("div", { class: `vp-strength-fill ${stTone}`, style: `width:${stScore}%` })
      ]),
      el("div", { class: "vp-pw-badges" }, [
        el("span", {
          class: `vp-tag ${stTone}`,
          text: `${stScore >= 80 ? t("vp_tag_strong") : stScore >= 60 ? t("vp_tag_fair") : t("vp_tag_weak")} · ${stScore}%`
        }),
        current.reused ? el("span", { class: "vp-tag warn", text: t("vp_tag_reused") }) : null,
        current.is_common ? el("span", { class: "vp-tag danger", text: t("vp_tag_common") }) : null
      ])
    ]);

    const passBox = el("div", { class: "vp-field-box col" }, [
      el("div", { class: "vp-field-top" }, [
        el("div", { class: "vp-field-meta" }, [
          el("span", { class: "vp-field-lbl", text: t("vault_lbl_pass") }),
          pwDisplay
        ]),
        el("div", { class: "vp-cred-actions" }, [
          el("button", {
            type: "button",
            class: "btn-primary vp-mini-act",
            text: t("copy_btn"),
            onClick: async () => {
              try {
                const ttl = await invoke("vault_copy_credential_password", { id: current.id });
                showClipboardCountdown(ttl);
                toast(tf("vault_copied_pw_hint", { ttl }));
              } catch (err) {
                toast(formatError(err));
              }
            }
          }),
          peekBtn
        ])
      ]),
      strengthRow
    ]);

    detailPane.appendChild(headCard);
    detailPane.appendChild(userRow);
    detailPane.appendChild(passBox);

    if (current.has_totp) {
      const codeEl = el("span", { class: "vp-totp-digits mono", text: "--- ---" });
      const remEl = el("span", { class: "vp-totp-rem mono", text: "30s" });
      const barFill = el("div", { class: "vp-totp-fill", style: "width:100%" });
      const totpBox = el("div", { class: "vp-field-box col vp-totp-box" }, [
        el("div", { class: "vp-field-top" }, [
          el("div", { class: "vp-field-meta" }, [
            el("span", { class: "vp-field-lbl", text: t("vp_totp_live") }),
            el("div", { class: "vp-totp-line" }, [codeEl, remEl])
          ]),
          el("button", {
            type: "button",
            class: "btn-primary vp-mini-act",
            text: t("vp_copy_2fa"),
            onClick: async () => {
              try {
                const [totp, ttl] = await invoke("vault_copy_totp_code", { id: current.id });
                codeEl.textContent = formatTotpDisplay(totp.code);
                showClipboardCountdown(ttl);
                toast(tf("vault_copied_ttl", { ttl }));
              } catch (err) {
                toast(formatError(err));
              }
            }
          })
        ]),
        el("div", { class: "vp-totp-track" }, [barFill])
      ]);
      detailPane.appendChild(totpBox);

      const refreshTotp = async () => {
        try {
          const totp = await invoke("vault_totp_code", { id: current.id });
          codeEl.textContent = formatTotpDisplay(totp.code);
          remEl.textContent = `${totp.remaining_secs}s`;
          const pct = Math.max(0, Math.min(100, (totp.remaining_secs / (totp.period_secs || 30)) * 100));
          barFill.style.width = `${pct}%`;
          barFill.classList.toggle("warn", totp.remaining_secs <= 6);
        } catch (_) {
          codeEl.textContent = "ERR";
        }
      };
      refreshTotp();
      totpInterval = setInterval(refreshTotp, 1000);
    }

    if (current.notes && current.notes.trim()) {
      detailPane.appendChild(
        el("div", { class: "vp-field-box col" }, [
          el("span", { class: "vp-field-lbl", text: t("vault_lbl_note") }),
          el("div", { class: "vp-notes-body", text: current.notes })
        ])
      );
    }

    if ((current.history_count || 0) > 0) {
      const histList = el("div", { class: "vp-hist-list" });
      const histDetails = el("details", { class: "vp-hist-details" }, [
        el("summary", { class: "vp-hist-sum", text: `${t("vp_pw_history")} (${current.history_count})` }),
        histList
      ]);
      histDetails.addEventListener("toggle", async () => {
        if (!histDetails.open || histList.children.length > 0) return;
        try {
          const rows = await invoke("vault_get_password_history", { id: current.id });
          histList.innerHTML = "";
          for (const h of rows) {
            histList.appendChild(
              el("div", { class: "vp-hist-row" }, [
                el("span", { class: "mono dim", text: `${formatTime(h.updated_at)} · ${h.length} chars` }),
                el("button", {
                  type: "button",
                  class: "btn-secondary vp-mini-act",
                  text: t("vp_restore_btn"),
                  onClick: async () => {
                    try {
                      await invoke("vault_restore_password_history", { id: current.id, index: h.index });
                      await renderVaultPanel(container, setSubtitle, closePanel);
                      toast(t("vp_restored_msg"));
                    } catch (err) {
                      toast(formatError(err));
                    }
                  }
                })
              ])
            );
          }
        } catch (err) {
          toast(formatError(err));
        }
      });
      detailPane.appendChild(histDetails);
    }

    detailPane.appendChild(
      el("div", { class: "vp-detail-foot mono dim" }, [
        el("span", { text: `${t("vp_updated_lbl")}: ${formatTime(current.updated_at)}` })
      ])
    );
  };

  const renderMasterList = () => {
    listPane.innerHTML = "";
    const filtered = getFiltered();
    if (filtered.length === 0) {
      listPane.appendChild(
        el("div", { class: "vp-list-empty", text: credentials.length === 0 ? t("vault_no_logins") : t("vp_no_results") })
      );
      renderDetail(filtered);
      return;
    }
    if (!selectedId || !filtered.some((c) => c.id === selectedId)) {
      selectedId = filtered[0].id;
    }
    for (const item of filtered) {
      const isSelected = item.id === selectedId && detailMode === "view";
      const dotTone = strengthTone(item.strength ?? 80);
      listPane.appendChild(
        el(
          "button",
          {
            type: "button",
            class: `vp-list-item${isSelected ? " active" : ""}`,
            onClick: () => {
              selectedId = item.id;
              detailMode = "view";
              editingCred = null;
              renderMasterList();
            }
          },
          [
            createSiteLogoElement(item.site, item.site, "vault-site-logo"),
            el("div", { class: "vp-list-meta" }, [
              el("div", { class: "vp-list-top" }, [
                el("strong", { text: item.site }),
                item.favorite ? el("span", { class: "vp-list-star", text: "★" }) : null
              ]),
              el("span", { class: "vp-list-sub", text: item.username || item.category || "-" })
            ]),
            el("div", { class: "vp-list-indicators" }, [
              item.has_totp ? el("span", { class: "vp-mini-2fa", text: "2FA" }) : null,
              el("span", { class: `vp-strength-dot ${dotTone}`, title: `${item.strength ?? 80}%` })
            ])
          ]
        )
      );
    }
    renderDetail(filtered);
  };

  searchIn.addEventListener("input", () => {
    searchQuery = searchIn.value;
    renderMasterList();
  });

  renderMasterList();
}

function renderCredentialEditor(detailPane, cred, container, setSubtitle, closePanel) {
  const isEdit = Boolean(cred);
  const active = getActiveTab();
  const defSite = isEdit ? cred.site : (active && !active.is_newtab ? active.domain : "");
  const defUrl = isEdit ? cred.url : (active && !active.is_newtab ? active.url : "");

  const siteIn = el("input", { type: "text", value: defSite, placeholder: "github.com" });
  const urlIn = el("input", { type: "text", value: defUrl, placeholder: "https://github.com/login" });
  const userIn = el("input", { type: "text", value: cred?.username || "", placeholder: t("vault_user_ph") });
  const passIn = el("input", {
    type: prefillPassword ? "text" : "password",
    value: isEdit ? "" : prefillPassword,
    placeholder: isEdit ? t("vp_keep_or_new_pw") : t("vault_pw_ph")
  });
  const totpIn = el("input", {
    type: "text",
    placeholder: isEdit && cred.has_totp ? t("vp_keep_or_new_2fa") : t("vault_2fa_ph")
  });
  const clearTotpChk = el("input", { type: "checkbox", checked: false });
  const catSel = el("select", { class: "flat-select" }, CATEGORIES.map((c) => el("option", { value: c, text: c })));
  catSel.value = cred?.category && CATEGORIES.includes(cred.category) ? cred.category : "General";
  const favChk = el("input", { type: "checkbox", checked: Boolean(cred?.favorite) });
  const notesIn = el("textarea", { rows: 3, placeholder: t("vault_note_ph") });
  notesIn.value = cred?.notes || "";

  const strengthBar = el("div", { class: "vp-strength-fill" });
  const updateBar = () => {
    const sc = scoreLocalPassword(passIn.value);
    strengthBar.style.width = `${sc}%`;
    strengthBar.className = `vp-strength-fill ${strengthTone(sc)}`;
  };
  passIn.addEventListener("input", updateBar);
  updateBar();

  const togglePwBtn = el("button", {
    type: "button",
    class: "btn-secondary vp-mini-act",
    text: passIn.type === "text" ? t("vp_hide_btn") : t("vault_btn_peek"),
    onClick: () => {
      const next = passIn.type === "password" ? "text" : "password";
      passIn.type = next;
      togglePwBtn.textContent = next === "text" ? t("vp_hide_btn") : t("vault_btn_peek");
    }
  });

  const form = el(
    "form",
    {
      class: "vp-editor-form",
      onSubmit: async (e) => {
        e.preventDefault();
        const siteVal = siteIn.value.trim();
        const pwVal = passIn.value;
        if (!siteVal) {
          toast(t("vault_missing_site_pw"));
          return;
        }
        if (!isEdit && !pwVal) {
          toast(t("vault_missing_site_pw"));
          return;
        }
        try {
          const saved = await invoke("vault_save_credential", {
            input: {
              id: isEdit ? cred.id : null,
              site: siteVal,
              url: urlIn.value.trim(),
              username: userIn.value.trim(),
              password: pwVal.length > 0 ? pwVal : null,
              totp_secret: totpIn.value.trim().length > 0 ? totpIn.value.trim() : null,
              clear_totp: isEdit && cred.has_totp ? Boolean(clearTotpChk.checked) : false,
              notes: notesIn.value,
              category: catSel.value,
              favorite: Boolean(favChk.checked)
            }
          });
          passIn.value = "";
          prefillPassword = "";
          selectedId = saved.id;
          detailMode = "view";
          editingCred = null;
          state.vault = await invoke("vault_status");
          notify();
          await renderVaultPanel(container, setSubtitle, closePanel);
          toast(t("saved_msg"));
        } catch (err) {
          toast(formatError(err));
        }
      }
    },
    [
      el("div", { class: "vp-card-head" }, [
        el("strong", { text: isEdit ? t("vp_edit_login") : t("vault_add_login") }),
        el("div", { class: "vp-cred-actions" }, [
          el("button", {
            type: "button",
            class: "btn-secondary vp-mini-act",
            text: t("vault_btn_gen"),
            onClick: async () => {
              try {
                const res = await invoke("vault_generate_secret", {
                  options: { length: 24, uppercase: true, lowercase: true, digits: true, symbols: true, passphrase_mode: false, word_count: 6 }
                });
                passIn.type = "text";
                passIn.value = res.value;
                togglePwBtn.textContent = t("vp_hide_btn");
                updateBar();
              } catch (err) {
                toast(formatError(err));
              }
            }
          }),
          togglePwBtn
        ])
      ]),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_site") }), siteIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_user") }), userIn]),
        el("div", { class: "field" }, [
          el("label", { text: t("vault_lbl_pass") }),
          passIn,
          el("div", { class: "vp-strength-track", style: "margin-top:4px" }, [strengthBar])
        ]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_url") }), urlIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_2fa") }), totpIn]),
        el("div", { class: "field" }, [el("label", { text: t("vp_cat_lbl") }), catSel])
      ]),
      isEdit && cred.has_totp
        ? el("label", { class: "check-row" }, [clearTotpChk, el("span", { text: t("vp_clear_2fa_opt") })])
        : null,
      el("label", { class: "check-row" }, [favChk, el("span", { text: t("vp_mark_fav") })]),
      el("div", { class: "field" }, [el("label", { text: t("vault_lbl_note") }), notesIn]),
      el("div", { class: "btn-row" }, [
        el("button", { type: "submit", class: "btn-primary", text: t("save_btn") }),
        el("button", {
          type: "button",
          class: "btn-secondary",
          text: t("cancel"),
          onClick: () => {
            detailMode = "view";
            editingCred = null;
            prefillPassword = "";
            renderVaultPanel(container, setSubtitle, closePanel);
          }
        })
      ])
    ]
  );

  detailPane.appendChild(form);
}

function filterPill(key, label, container, setSubtitle, closePanel) {
  return el("button", {
    type: "button",
    class: `vp-filter-btn${filterMode === key ? " active" : ""}`,
    text: label,
    onClick: () => {
      filterMode = key;
      renderVaultPanel(container, setSubtitle, closePanel);
    }
  });
}

function renderGeneratorTab(shell, container, setSubtitle, closePanel) {
  let opts = {
    length: 24,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    passphrase_mode: false,
    word_count: 6
  };
  const outBox = el("div", { class: "vp-gen-output", text: "..." });
  const entPill = el("span", { class: "vp-pill ok", text: "0 bits" });
  const lenVal = el("span", { class: "mono", text: String(opts.length) });
  const lenSlider = el("input", { type: "range", min: "10", max: "64", value: String(opts.length), class: "vp-slider" });
  const wordVal = el("span", { class: "mono", text: String(opts.word_count) });
  const wordSlider = el("input", { type: "range", min: "3", max: "10", value: String(opts.word_count), class: "vp-slider" });
  let latestVal = "";

  const regenerate = async () => {
    try {
      const res = await invoke("vault_generate_secret", { options: opts });
      latestVal = res.value;
      outBox.textContent = res.value;
      entPill.textContent = `${res.entropy_bits} bits`;
    } catch (err) {
      toast(formatError(err));
    }
  };

  lenSlider.addEventListener("input", () => {
    opts.length = Number(lenSlider.value);
    lenVal.textContent = String(opts.length);
    regenerate();
  });
  wordSlider.addEventListener("input", () => {
    opts.word_count = Number(wordSlider.value);
    wordVal.textContent = String(opts.word_count);
    regenerate();
  });

  const makeToggle = (label, key) => {
    const chk = el("input", { type: "checkbox", checked: Boolean(opts[key]) });
    chk.addEventListener("change", () => {
      opts[key] = Boolean(chk.checked);
      regenerate();
    });
    return el("label", { class: "vp-gen-chk" }, [chk, el("span", { text: label })]);
  };

  shell.appendChild(
    el("div", { class: "vp-card vp-gen-card" }, [
      el("div", { class: "vp-card-head" }, [el("strong", { text: t("vp_gen_title") }), entPill]),
      outBox,
      el("div", { class: "btn-row" }, [
        el("button", {
          type: "button",
          class: "btn-primary",
          text: t("copy_btn"),
          onClick: async () => {
            if (!latestVal) return;
            try {
              const ttl = await invoke("vault_copy_secret", { value: latestVal });
              showClipboardCountdown(ttl);
              toast(tf("vault_copied_ttl", { ttl }));
            } catch (err) {
              toast(formatError(err));
            }
          }
        }),
        el("button", { type: "button", class: "btn-secondary", text: t("refresh"), onClick: regenerate }),
        el("button", {
          type: "button",
          class: "btn-secondary",
          text: t("vp_use_new_login"),
          onClick: () => {
            if (!latestVal) return;
            prefillPassword = latestVal;
            activeTab = "logins";
            detailMode = "add";
            editingCred = null;
            renderVaultPanel(container, setSubtitle, closePanel);
          }
        })
      ]),
      el("div", { class: "vp-gen-slider-row" }, [el("span", { text: t("vp_gen_len") }), lenSlider, lenVal]),
      el("div", { class: "vp-gen-slider-row" }, [el("span", { text: t("vp_gen_words") }), wordSlider, wordVal]),
      el("div", { class: "vp-gen-opts" }, [
        makeToggle("A-Z", "uppercase"),
        makeToggle("a-z", "lowercase"),
        makeToggle("0-9", "digits"),
        makeToggle("!@#", "symbols"),
        makeToggle(t("vp_gen_words"), "passphrase_mode")
      ])
    ])
  );
  regenerate();
}

function renderImportTab(shell, container, setSubtitle, closePanel) {
  const resultBox = el("div", { class: "vp-import-result hidden" });
  const overwriteChk = el("input", { type: "checkbox", checked: true });
  const shredChk = el("input", { type: "checkbox", checked: true });
  const fileIn = el("input", { type: "file", accept: ".csv,text/csv", class: "hidden" });
  const pathIn = el("input", { type: "text", placeholder: "C:\Users\...\passwords.csv" });

  const showReport = async (rep) => {
    resultBox.classList.remove("hidden");
    resultBox.textContent =
      tf("vp_csv_result", { fmt: rep.detected_format, imp: rep.imported, upd: rep.updated, skip: rep.skipped }) +
      (rep.shredded_source ? ` · ${t("vp_csv_shredded")}` : "");
    state.vault = await invoke("vault_status");
    notify();
  };

  const runCsvTextImport = async (rawText) => {
    if (!rawText || !rawText.trim()) return;
    try {
      const rep = await invoke("vault_import_csv", {
        csvText: rawText,
        overwriteExisting: Boolean(overwriteChk.checked)
      });
      await showReport(rep);
      toast(tf("vp_csv_toast", { imp: rep.imported, upd: rep.updated }));
    } catch (err) {
      toast(formatError(err));
    }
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
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag");
  });
  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drag");
  });
  dropZone.addEventListener("drop", async (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag");
    const f = e.dataTransfer?.files?.[0];
    if (!f) return;
    await runCsvTextImport(await f.text());
  });

  const importCard = el("div", { class: "vp-card" }, [
    el("div", { class: "vp-card-head" }, [el("strong", { text: t("vp_csv_title") })]),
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
            const rep = await invoke("vault_import_csv_file", {
              path: pathIn.value.trim(),
              overwriteExisting: Boolean(overwriteChk.checked),
              shredAfter: Boolean(shredChk.checked)
            });
            pathIn.value = "";
            await showReport(rep);
            toast(tf("vp_csv_toast", { imp: rep.imported, upd: rep.updated }));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ]),
    el("label", { class: "check-row" }, [shredChk, el("span", { text: t("vp_csv_shred_opt") })]),
    resultBox
  ]);

  const backupPassIn = el("input", { type: "password", placeholder: t("vault_backup_ph") });
  const backupFileIn = el("input", { type: "file", accept: ".zrn,.json", class: "hidden" });
  const backupArea = el("textarea", { placeholder: ".zrn JSON", rows: 3 });

  backupFileIn.addEventListener("change", async () => {
    const f = backupFileIn.files?.[0];
    if (!f) return;
    backupArea.value = await f.text();
    backupFileIn.value = "";
    toast(t("vp_backup_loaded"));
  });

  const backupCard = el("div", { class: "vp-card" }, [
    el("div", { class: "vp-card-head" }, [el("strong", { text: t("vault_export_card") })]),
    el("div", { class: "btn-row" }, [
      el("button", {
        type: "button",
        class: "btn-primary",
        text: t("vp_export_zrn_file"),
        onClick: async () => {
          if (backupPassIn.value.length < 8) {
            toast(t("vault_min_8"));
            return;
          }
          try {
            const path = await invoke("vault_export_backup_file", { backupPassphrase: backupPassIn.value });
            toast(tf("vault_saved_to", { path }));
          } catch (err) {
            toast(formatError(err));
          }
        }
      }),
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: t("vp_load_zrn_file"),
        onClick: () => backupFileIn.click()
      }),
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: "Export CSV",
        onClick: async () => {
          try {
            const path = await invoke("vault_extract_credentials", { format: "csv", saveToDownloads: true });
            toast(tf("vault_saved_to", { path }));
          } catch (err) {
            toast(formatError(err));
          }
        }
      }),
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: "Export JSON",
        onClick: async () => {
          try {
            const path = await invoke("vault_extract_credentials", { format: "json", saveToDownloads: true });
            toast(tf("vault_saved_to", { path }));
          } catch (err) {
            toast(formatError(err));
          }
        }
      }),
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: "Import .zrn",
        onClick: async () => {
          if (!backupArea.value.trim()) return;
          try {
            state.vault = await invoke("vault_import_offline_backup", {
              rawJson: backupArea.value,
              backupPassphrase: backupPassIn.value
            });
            notify();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("vault_imported"));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ]),
    backupFileIn,
    el("div", { class: "field" }, [el("label", { text: t("vault_lbl_backup_pw") }), backupPassIn]),
    el("div", { class: "field" }, [backupArea])
  ]);

  shell.appendChild(importCard);
  shell.appendChild(backupCard);
}

function renderSecurityTab(shell, health, usb, container, setSubtitle, closePanel) {
  let deleteArmed = false;

  const jumpFilter = (mode) => {
    filterMode = mode;
    activeTab = "logins";
    renderVaultPanel(container, setSubtitle, closePanel);
  };

  const stats = el("div", { class: "health-strip" }, [
    metric(t("vault_score"), `${health.score}%`, strengthTone(health.score)),
    metric(t("vp_filter_weak"), String(health.weak_count), health.weak_count > 0 ? "danger" : "ok", () => jumpFilter("weak")),
    metric(t("vp_filter_reused"), String(health.reused_count), health.reused_count > 0 ? "warn" : "ok", () => jumpFilter("reused")),
    metric(t("vp_stale_lbl"), String(health.stale_count || 0), (health.stale_count || 0) > 0 ? "warn" : "ok")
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
      } catch (err) {
        toast(formatError(err));
      }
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
              } catch (err) {
                toast(formatError(err));
              }
            }
          })
        ])
      );
    }
  }

  const rekeyIn = el("input", { type: "password", placeholder: t("vault_rekey_ph") });
  const rekeyConfirmIn = el("input", { type: "password", placeholder: t("vault_pass_confirm_ph") });
  const rekeyUpChk = el("input", { type: "checkbox", checked: Boolean(state.vault.tpm_user_presence) });

  const secCard = el("div", { class: "vp-card" }, [
    el("div", { class: "vp-sec-row" }, [
      el("div", { class: "vp-sec-copy" }, [
        el("strong", { text: t("vp_prompt_toggle_t") }),
        el("span", { text: t("vp_prompt_toggle_d") })
      ]),
      promptSw
    ]),
    el("div", { class: "vp-never-wrap" }, [el("label", { text: t("vp_never_sites_lbl") }), neverList]),
    el("div", { class: "form-grid" }, [
      el("div", { class: "field" }, [el("label", { text: t("vault_lbl_change_pw") }), rekeyIn]),
      el("div", { class: "field" }, [el("label", { text: t("vault_pass_confirm_ph") }), rekeyConfirmIn])
    ]),
    el("label", { class: "check-row" }, [rekeyUpChk, el("span", { text: t("vault_rekey_pin") })]),
    el("div", { class: "btn-row" }, [
      el("button", {
        type: "button",
        class: "btn-primary",
        text: t("vault_btn_change_pw"),
        onClick: async () => {
          if (rekeyIn.value.length < 8) {
            toast(t("vault_min_8"));
            return;
          }
          if (rekeyIn.value !== rekeyConfirmIn.value) {
            toast(t("vault_pass_mismatch"));
            return;
          }
          try {
            await invoke("vault_change_password", {
              newPassphrase: rekeyIn.value,
              keyfileB64: null,
              useUsbKey: Boolean(usb.found),
              hardwareBound: null,
              tpmUserPresence: Boolean(rekeyUpChk.checked)
            });
            rekeyIn.value = "";
            rekeyConfirmIn.value = "";
            state.vault = await invoke("vault_status");
            state.posture = await invoke("security_posture");
            notify();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("vault_rekeyed"));
          } catch (err) {
            toast(formatError(err));
          }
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
              } catch (err) {
                toast(formatError(err));
              }
            }
          })
        : null,
      el("button", {
        type: "button",
        class: "btn-danger vp-mini-act",
        text: t("vault_btn_shred"),
        onClick: async () => {
          if (!deleteArmed) {
            deleteArmed = true;
            toast(t("vault_reset_arm"));
            return;
          }
          try {
            await invoke("vault_shred_all");
            state.vault = await invoke("vault_status");
            notify();
            await renderVaultPanel(container, setSubtitle, closePanel);
            toast(t("vault_deleted_msg"));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ])
  ]);

  shell.appendChild(stats);
  shell.appendChild(secCard);
}

function metric(k, v, tone = "", onClick = null) {
  return el(
    onClick ? "button" : "div",
    {
      type: onClick ? "button" : undefined,
      class: `status-box${tone ? " " + tone : ""}${onClick ? " clickable" : ""}`,
      onClick: onClick || undefined
    },
    [el("span", { class: "k", text: k }), el("span", { class: "v", text: v })]
  );
}
