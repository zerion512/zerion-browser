import { el, formatBytes } from "../core/format.js";
import { setLanguage, t, tf } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { toast } from "./toast.js";

const KEY_SETS = {
  lower: "abcdefghijklmnopqrstuvwxyz0123456789".split(""),
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".split(""),
  sym: "!@#$%^&*()-_=+[]{}|;:,.?/~`0123456789".split("")
};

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
      el("button", {
        type: "button",
        class: "vk-ctrl",
        text: t("vault_vk_shuffle"),
        onClick: () => {
          currentKeys = cryptoShuffle(KEY_SETS[mode]);
          renderKeys();
        }
      }),
      (() => {
        const bk = el("button", {
          type: "button",
          class: "vk-ctrl",
          onClick: () => {
            const target = getTargetInput();
            if (target) target.value = target.value.slice(0, -1);
          }
        });
        bk.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 4H8l-7 8 7 8h13a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2z"/><line x1="18" y1="9" x2="12" y2="15"/><line x1="12" y1="9" x2="18" y2="15"/></svg>`;
        return bk;
      })(),
      el("button", {
        type: "button",
        class: "vk-ctrl",
        text: t("vault_vk_clear"),
        onClick: () => {
          const target = getTargetInput();
          if (target) target.value = "";
        }
      })
    ])
  ]);

  renderKeys();
  return pad;
}

export async function renderVaultPanel(container, setSubtitle, closePanel) {
  container.innerHTML = "";
  const [vaultSt, usb] = await Promise.all([
    invoke("vault_status"),
    invoke("vault_usb_status")
  ]);
  state.vault = vaultSt;
  const bindTag = state.vault.tpm_user_presence
    ? t("sec_val_tpm_pin")
    : (state.vault.tpm_bound ? "TPM 2.0" : (state.vault.hardware_bound ? t("vault_sub_hw") : t("vault_sub_standard")));

  setSubtitle(
    state.vault.unlocked
      ? (state.vault.ram_only
        ? t("vault_ram")
        : `${bindTag}${state.vault.session_encrypted ? t("vault_sub_session") : ""}`)
      : t("vault_sub_locked")
  );

  if (!state.vault.unlocked) {
    let resetArmed = false;
    const passIn = el("input", {
      type: "password",
      placeholder: state.vault.exists ? t("vault_pass_ph") : t("vault_pass_new_ph")
    });
    const confirmIn = el("input", {
      type: "password",
      placeholder: t("vault_pass_confirm_ph")
    });
    const keyfileIn = el("input", {
      type: "password",
      placeholder: t("vault_keyfile_ph")
    });
    const usbCheck = el("input", {
      type: "checkbox",
      checked: Boolean(usb.found),
      disabled: !usb.found
    });
    const hwCheck = el("input", {
      type: "checkbox",
      checked: true
    });
    const upCheck = el("input", {
      type: "checkbox",
      checked: false
    });

    let activeInput = passIn;
    passIn.addEventListener("focus", () => { activeInput = passIn; });
    confirmIn.addEventListener("focus", () => { activeInput = confirmIn; });

    const submitBtn = el("button", {
      class: "btn-primary",
      type: "submit",
      text: state.vault.exists ? t("vault_btn_unlock") : t("vault_btn_create")
    });

    const usbActions = [
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: t("vault_btn_recheck"),
        onClick: () => renderVaultPanel(container, setSubtitle, closePanel)
      })
    ];

    if (!usb.found && usb.drives && usb.drives.length > 0) {
      for (const drv of usb.drives) {
        usbActions.push(
          el("button", {
            type: "button",
            class: "btn-primary",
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

    const usbCard = el("div", { class: "card usb-card" }, [
      el("div", { class: "card-header-row" }, [
        el("h3", { class: "card-title", text: t("vault_usb_card") }),
        el("span", {
          class: `usb-badge${usb.found ? " ok" : ""}`,
          text: usb.found ? `${usb.drive}zerion.key` : (usb.drives?.length ? t("vault_usb_no_key") : t("vault_usb_none"))
        })
      ]),
      el("div", { class: "btn-row" }, usbActions)
    ]);

    const form = el(
      "form",
      {
        class: "card",
        onSubmit: async (e) => {
          e.preventDefault();
          const pass = passIn.value;
          if (!state.vault.exists && pass !== confirmIn.value) {
            toast(t("vault_pass_mismatch"));
            return;
          }
          submitBtn.disabled = true;
          try {
            const kf = keyfileIn.value.trim() || null;
            const useUsb = Boolean(usb.found && usbCheck.checked);
            state.vault = await invoke(
              state.vault.exists ? "vault_unlock" : "vault_init",
              state.vault.exists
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
        el("h3", {
          class: "card-title",
          text: state.vault.exists ? t("vault_open_title") : t("vault_create_title")
        }),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_pass") }), passIn]),
        !state.vault.exists
          ? el("div", { class: "field" }, [el("label", { text: t("vault_lbl_confirm") }), confirmIn])
          : null,
        buildAntiKeyloggerPad(() => activeInput),
        el("label", { class: "check-row" }, [
          usbCheck,
          el("span", {
            text: usb.found
              ? tf("vault_usb_use", { drive: usb.drive })
              : t("vault_usb_missing")
          })
        ]),
        !state.vault.exists
          ? el("label", { class: "check-row" }, [
              hwCheck,
              el("span", { text: t("vault_bind_pc_tpm") })
            ])
          : null,
        !state.vault.exists
          ? el("label", { class: "check-row" }, [
              upCheck,
              el("span", { text: t("vault_bind_pin") })
            ])
          : null,
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_keyfile") }), keyfileIn]),
        el("div", { class: "btn-row" }, [
          submitBtn,
          !state.vault.exists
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
            : el("button", {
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
        ])
      ]
    );

    const ramCard = el("div", { class: "card" }, [
      el("h3", { class: "card-title", text: t("vault_ram_card") }),
      el("div", { class: "dim", text: t("vault_ram_desc") }),
      el("div", { class: "btn-row" }, [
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
        })
      ])
    ]);

    container.appendChild(usbCard);
    container.appendChild(form);
    container.appendChild(ramCard);
    return;
  }

  let deleteArmed = false;
  const [credentials, health] = await Promise.all([
    invoke("vault_list_credentials"),
    invoke("vault_health_audit")
  ]);

  const healthGrid = el("div", { class: "health-strip" }, [
    metric(t("vault_score"), `${health.score}%`),
    metric(t("vault_logins"), String(health.total)),
    metric(
      t("vault_tpm_pin_lbl"),
      state.vault.tpm_user_presence
        ? t("vault_pin_on")
        : (state.vault.tpm_bound ? t("vault_tpm_no_pin") : t("off"))
    ),
    metric(t("vault_session_lbl"), state.vault.session_encrypted ? t("vault_sess_encrypted") : t("vault_incognito"))
  ]);

  const siteIn = el("input", { type: "text", placeholder: "github.com" });
  const urlIn = el("input", { type: "text", placeholder: "https://github.com/login" });
  const userIn = el("input", { type: "text", placeholder: t("vault_user_ph") });
  const passIn = el("input", { type: "password", placeholder: t("vault_pw_ph") });
  const totpIn = el("input", { type: "text", placeholder: t("vault_2fa_ph") });
  const notesIn = el("input", { type: "text", placeholder: t("vault_note_ph") });

  const addForm = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (!siteIn.value.trim() || !passIn.value) {
          toast(t("vault_missing_site_pw"));
          return;
        }
        try {
          await invoke("vault_save_credential", {
            input: {
              id: null,
              site: siteIn.value.trim(),
              url: urlIn.value.trim(),
              username: userIn.value.trim(),
              password: passIn.value,
              totp_secret: totpIn.value.trim(),
              notes: notesIn.value.trim()
            }
          });
          passIn.value = "";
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
      el("h3", { class: "card-title", text: t("vault_add_login") }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_site") }), siteIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_url") }), urlIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_user") }), userIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_pass") }), passIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_2fa") }), totpIn]),
        el("div", { class: "field" }, [el("label", { text: t("vault_lbl_note") }), notesIn])
      ]),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn-primary", type: "submit", text: t("save_btn") }),
        el("button", {
          type: "button",
          class: "btn-secondary",
          text: t("vault_btn_gen"),
          onClick: async () => {
            try {
              const res = await invoke("vault_generate_secret", {
                options: {
                  length: 28,
                  uppercase: true,
                  lowercase: true,
                  digits: true,
                  symbols: true,
                  passphrase_mode: false,
                  word_count: 6
                }
              });
              passIn.type = "text";
              passIn.value = res.value;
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
                  toast(
                    tf("vault_session_sealed", {
                      files: rep.files_sealed,
                      size: formatBytes(rep.bytes_sealed)
                    })
                  );
                } catch (err) {
                  toast(formatError(err));
                }
              }
            })
          : null,
        el("button", {
          type: "button",
          class: "btn-secondary",
          text: t("vault_btn_lock"),
          onClick: async () => {
            try {
              state.vault = await invoke("vault_lock");
              notify();
              await renderVaultPanel(container, setSubtitle, closePanel);
              toast(t("vault_locked_msg"));
            } catch (err) {
              toast(formatError(err));
            }
          }
        })
      ])
    ]
  );

  const listCard = el("div", { class: "card" }, [
    el("h3", { class: "card-title", text: `${t("vault_logins")} (${credentials.length})` })
  ]);
  const listWrap = el("div", { class: "list-table" });

  if (credentials.length === 0) {
    listWrap.appendChild(el("div", { class: "dim", text: t("vault_no_logins") }));
  } else {
    for (const item of credentials) {
      const peekSlot = el("span", { class: "peek-pill hidden" });
      let peekTimer = null;

      const actions = [
        el("button", {
          class: "btn-primary",
          text: t("vault_btn_peek"),
          onClick: async () => {
            try {
              const pw = await invoke("vault_peek_credential_password", { id: item.id });
              clearTimeout(peekTimer);
              peekSlot.textContent = pw;
              peekSlot.classList.remove("hidden");
              peekTimer = setTimeout(() => {
                peekSlot.textContent = "";
                peekSlot.classList.add("hidden");
              }, 5000);
            } catch (err) {
              toast(formatError(err));
            }
          }
        }),
        el("button", {
          class: "btn-secondary",
          text: t("vault_btn_user"),
          onClick: async () => {
            try {
              const ttl = await invoke("vault_copy_secret", { value: item.username });
              toast(tf("vault_copied_ttl", { ttl }));
            } catch (err) {
              toast(formatError(err));
            }
          }
        }),
        el("button", {
          class: "btn-secondary",
          text: t("copy_btn"),
          onClick: async () => {
            try {
              const ttl = await invoke("vault_copy_credential_password", { id: item.id });
              toast(tf("vault_copied_pw_hint", { ttl }));
            } catch (err) {
              toast(formatError(err));
            }
          }
        })
      ];

      if (item.has_totp) {
        actions.push(
          el("button", {
            class: "btn-secondary",
            text: "2FA",
            onClick: async () => {
              try {
                const totp = await invoke("vault_totp_code", { id: item.id });
                clearTimeout(peekTimer);
                peekSlot.textContent = `${totp.code} (${totp.remaining_secs}s)`;
                peekSlot.classList.remove("hidden");
                peekTimer = setTimeout(() => {
                  peekSlot.textContent = "";
                  peekSlot.classList.add("hidden");
                }, 6000);
              } catch (err) {
                toast(formatError(err));
              }
            }
          })
        );
      }

      actions.push(
        el("button", {
          class: "btn-secondary",
          text: t("delete_btn"),
          onClick: async () => {
            try {
              await invoke("vault_delete_credential", { id: item.id });
              state.vault = await invoke("vault_status");
              notify();
              await renderVaultPanel(container, setSubtitle, closePanel);
            } catch (err) {
              toast(formatError(err));
            }
          }
        })
      );

      listWrap.appendChild(
        el("div", { class: "list-row" }, [
          el("div", { class: "vault-cred-lead" }, [
            createSiteLogoElement(item.site, item.site, "vault-site-logo"),
            el("div", { class: "list-row-main" }, [
              el("span", { class: "list-row-title", text: item.site }),
              el("span", { class: "list-row-meta", text: item.username || "-" }),
              peekSlot
            ])
          ]),
          el("div", { class: "btn-row" }, actions)
        ])
      );
    }
  }
  listCard.appendChild(listWrap);

  const extractOut = el("textarea", { placeholder: "JSON / CSV / .zrn" });
  const rekeyIn = el("input", { type: "password", placeholder: t("vault_rekey_ph") });
  const rekeyUpChk = el("input", { type: "checkbox", checked: Boolean(state.vault.tpm_user_presence) });
  const backupPassIn = el("input", { type: "password", placeholder: t("vault_backup_ph") });

  const extractCard = el("div", { class: "card" }, [
    el("h3", { class: "card-title", text: t("vault_export_card") }),
    el("div", { class: "btn-row" }, [
      el("button", {
        type: "button",
        class: "btn-primary",
        text: "CSV",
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
        text: "JSON",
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
        text: "Export .zrn",
        onClick: async () => {
          try {
            extractOut.value = await invoke("vault_export_offline_backup", { backupPassphrase: backupPassIn.value });
            toast(t("vault_backup_created"));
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
          try {
            state.vault = await invoke("vault_import_offline_backup", {
              rawJson: extractOut.value,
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
    el("div", { class: "form-grid" }, [
      el("div", { class: "field" }, [el("label", { text: t("vault_lbl_change_pw") }), rekeyIn]),
      el("div", { class: "field" }, [el("label", { text: t("vault_lbl_backup_pw") }), backupPassIn])
    ]),
    el("label", { class: "check-row" }, [
      rekeyUpChk,
      el("span", { text: t("vault_rekey_pin") })
    ]),
    el("div", { class: "field" }, [extractOut]),
    el("div", { class: "btn-row" }, [
      el("button", {
        type: "button",
        class: "btn-secondary",
        text: t("vault_btn_change_pw"),
        onClick: async () => {
          if (rekeyIn.value.length < 8) {
            toast(t("vault_min_8"));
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
      el("button", {
        type: "button",
        class: "btn-secondary",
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

  container.appendChild(healthGrid);
  container.appendChild(addForm);
  container.appendChild(listCard);
  container.appendChild(extractCard);
}

function metric(k, v) {
  return el("div", { class: "status-box" }, [
    el("span", { class: "k", text: k }),
    el("span", { class: "v", text: v })
  ]);
}
