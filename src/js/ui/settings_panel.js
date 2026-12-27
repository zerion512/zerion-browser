import { el } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { setLanguage, t } from "../core/i18n.js";
import { applyTheme, getActiveThemeId, RADIANT_THEMES } from "../core/themes.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { applyDockAppearance } from "./glass_dock.js";
import { sleepInactiveTabsNow } from "./sidebar.js";
import { toast } from "./toast.js";
import { applyUpdateStatus } from "./update_modal.js";

let activeTab = "general";

function buildProxyUrl(proto, host, user, pass) {
  const cleanHost = host
    .trim()
    .replace(/^[a-z0-9+.-]+:\/\//i, "")
    .replace(/\/+$/, "");
  if (!cleanHost) return "";
  const scheme = proto === "http" ? "http" : "socks5h";
  const u = user.trim();
  const p = pass.trim();
  if (u) {
    const auth = p
      ? `${encodeURIComponent(u)}:${encodeURIComponent(p)}`
      : encodeURIComponent(u);
    return `${scheme}://${auth}@${cleanHost}`;
  }
  return `${scheme}://${cleanHost}`;
}

function maskProxyDisplay(url) {
  return String(url || "").replace(/\/\/([^:@/]+):([^@/]+)@/, "//$1:***@");
}

export async function renderSettingsPanel(container, setSubtitle) {
  if (window.__zerionSettingsTab) {
    activeTab = window.__zerionSettingsTab;
    window.__zerionSettingsTab = null;
  }
  const renderToken = beginRender(container);
  const [loadedSettings, osStatus] = await Promise.all([
    invoke("settings_get"),
    invoke("os_integration_status").catch(() => null)
  ]);
  if (!isRenderActive(container, renderToken)) return;
  state.settings = loadedSettings;
  setSubtitle("");

  const s = { ...state.settings };
  if (!Array.isArray(s.saved_proxies)) s.saved_proxies = [];

  const layout = el("div", { class: "settings-layout" });
  const nav = el("nav", { class: "settings-rail" }, [
    railItem("general", t("set_nav_general"), container, setSubtitle),
    railItem("privacy", t("set_nav_privacy"), container, setSubtitle),
    railItem("network", t("set_nav_network"), container, setSubtitle),
    railItem("performance", t("set_nav_performance"), container, setSubtitle)
  ]);
  const main = el("div", { class: "settings-main" });
  layout.appendChild(nav);
  layout.appendChild(main);
  if (!commitRender(container, renderToken, layout)) return;

  if (activeTab === "general") {
    const engineSel = el("select", { class: "flat-select" }, [
      el("option", { value: "duckduckgo", text: "DuckDuckGo" }),
      el("option", { value: "google", text: "Google" }),
      el("option", { value: "brave", text: "Brave Search" }),
      el("option", { value: "startpage", text: "Startpage" }),
      el("option", { value: "ecosia", text: "Ecosia" })
    ]);
    engineSel.value = s.search_engine;
    engineSel.addEventListener("change", async () => {
      s.search_engine = engineSel.value;
      await persist(s);
    });

    const langSel = el("select", { class: "flat-select" }, [
      el("option", { value: "auto", text: t("set_lang_auto") }),
      el("option", { value: "en", text: "English" }),
      el("option", { value: "de", text: "Deutsch" }),
      el("option", { value: "tr", text: "Türkçe" }),
      el("option", { value: "fr", text: "Français" }),
      el("option", { value: "es", text: "Español" })
    ]);
    langSel.value = s.language || "auto";
    langSel.addEventListener("change", async () => {
      s.language = langSel.value;
      await persist(s);
    });

    const basicsSec = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-title", text: t("set_grp_basics") }),
      el("div", { class: "flat-rows" }, [
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: t("set_lbl_engine") }),
            el("span", { text: t("set_engine_desc") })
          ]),
          engineSel
        ]),
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: t("set_lbl_lang") }),
            el("span", { text: t("set_lang_desc") })
          ]),
          langSel
        ])
      ])
    ]);
    const updSt = state.updateStatus || { current_version: "3.0.0", latest_version: "3.0.0", update_required: false, checked: false };
    const updInfoText = updSt.update_required
      ? `${t("upd_available_short")} v${updSt.latest_version}`
      : (updSt.checked ? `${t("upd_up_to_date")} (v${updSt.current_version})` : `v${updSt.current_version}`);
    const updCheckBtn = el("button", {
      type: "button",
      class: "btn-secondary",
      text: t("upd_check_btn"),
      onClick: async () => {
        updCheckBtn.disabled = true;
        try {
          const res = await invoke("update_check_now");
          applyUpdateStatus(res);
          if (!res.update_required) {
            toast(res.error ? `${t("upd_check_err")}: ${res.error}` : `${t("upd_up_to_date")} (v${res.current_version})`);
          }
          await renderSettingsPanel(container, setSubtitle);
        } catch (err) { toast(formatError(err)); }
        finally { updCheckBtn.disabled = false; }
      }
    });
    const updSec = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-title", text: t("upd_section_title") }),
      el("div", { class: "flat-rows" }, [
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [el("strong", { text: `Zerion v${updSt.current_version || "3.0.0"}` }), el("span", { text: updInfoText })]),
          updCheckBtn
        ])
      ])
    ]);
    main.appendChild(updSec);
    main.appendChild(basicsSec);

    const activeTheme = s.theme || getActiveThemeId();
    const darkThemes = RADIANT_THEMES.filter((th) => th.mode !== "light");
    const lightThemes = RADIANT_THEMES.filter((th) => th.mode === "light");
    const buildThemeCard = (th) =>
      el(
        "button",
        {
          type: "button",
          class: `theme-card-btn${activeTheme === th.id ? " active" : ""}`,
          onClick: async () => {
            applyTheme(th.id);
            s.theme = th.id;
            s.theme_customized = true;
            await persist(s);
            await renderSettingsPanel(container, setSubtitle);
          }
        },
        [
          el("span", {
            class: "theme-card-swatch",
            style: `background:linear-gradient(135deg, ${th.swatch[0]} 0%, ${th.swatch[1]} 55%, ${th.swatch[2]} 100%)`
          }),
          el("span", { text: th.name })
        ]
      );

    const dockPosSel = el("select", { class: "flat-select" }, [
      el("option", { value: "bottom", text: "Bottom Bar" }),
      el("option", { value: "left", text: "Left Rail" }),
      el("option", { value: "hidden", text: "Hidden" })
    ]);
    dockPosSel.value = s.dock_position || "bottom";
    dockPosSel.addEventListener("change", async () => {
      s.dock_position = dockPosSel.value;
      await persist(s);
      applyDockAppearance();
      syncViewportGeometry(true);
    });

    const glassSw = el("button", {
      type: "button",
      class: `switch${s.glass_effects !== false ? " on" : ""}`,
      onClick: async () => {
        s.glass_effects = s.glass_effects === false;
        glassSw.classList.toggle("on", s.glass_effects);
        await persist(s);
        applyDockAppearance();
      }
    });

    const dockSec = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-title", text: "Navigation Dock" }),
      el("div", { class: "flat-rows" }, [
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: "Dock Position" }),
            el("span", { text: "Place the quick-access dock at the bottom, left rail, or hide it" })
          ]),
          dockPosSel
        ]),
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: "Translucent Surfaces" }),
            el("span", { text: "Use subtle translucency on the dock and globe controls" })
          ]),
          glassSw
        ])
      ])
    ]);
    main.appendChild(dockSec);

    const appearanceSec = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-title", text: t("set_grp_appearance") }),
      el("div", { class: "theme-group-label", text: t("set_themes_dark") }),
      el("div", { class: "theme-card-grid" }, darkThemes.map(buildThemeCard)),
      el("div", { class: "theme-group-label", text: t("set_themes_light") }),
      el("div", { class: "theme-card-grid" }, lightThemes.map(buildThemeCard))
    ]);
    main.appendChild(appearanceSec);

    if (osStatus && osStatus.is_windows) {
      const defAction = osStatus.is_default_browser
        ? el("span", { class: "flat-tag ok", text: t("os_default_active") })
        : el("button", {
            type: "button",
            class: "btn-primary",
            text: t("os_default_btn"),
            onClick: async () => {
              try {
                await invoke("os_set_default_browser");
                toast(t("os_default_opened"));
                await renderSettingsPanel(container, setSubtitle);
              } catch (err) {
                toast(formatError(err));
              }
            }
          });

      const deskSw = el("button", {
        type: "button",
        class: `switch${osStatus.desktop_shortcut ? " on" : ""}`,
        onClick: async () => {
          const next = !osStatus.desktop_shortcut;
          try {
            await invoke("os_toggle_desktop_shortcut", { enable: next });
            toast(next ? t("os_shortcut_created") : t("os_shortcut_removed"));
            await renderSettingsPanel(container, setSubtitle);
          } catch (err) {
            toast(formatError(err));
          }
        }
      });

      const startSw = el("button", {
        type: "button",
        class: `switch${osStatus.start_menu_shortcut ? " on" : ""}`,
        onClick: async () => {
          const next = !osStatus.start_menu_shortcut;
          try {
            await invoke("os_toggle_start_menu_shortcut", { enable: next });
            toast(next ? t("os_shortcut_created") : t("os_shortcut_removed"));
            await renderSettingsPanel(container, setSubtitle);
          } catch (err) {
            toast(formatError(err));
          }
        }
      });

      const autoSw = el("button", {
        type: "button",
        class: `switch${osStatus.autostart_enabled ? " on" : ""}`,
        onClick: async () => {
          const next = !osStatus.autostart_enabled;
          try {
            await invoke("os_toggle_autostart", { enable: next });
            toast(t("saved_msg"));
            await renderSettingsPanel(container, setSubtitle);
          } catch (err) {
            toast(formatError(err));
          }
        }
      });

      const osSec = el("div", { class: "flat-section" }, [
        el("div", { class: "flat-section-title", text: t("os_grp_title") }),
        el("div", { class: "flat-rows" }, [
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: t("os_default_t") }),
              el("span", { text: t("os_default_d") })
            ]),
            defAction
          ]),
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: t("os_desktop_t") }),
              el("span", { text: t("os_desktop_d") })
            ]),
            deskSw
          ]),
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: t("os_startmenu_t") }),
              el("span", { text: t("os_startmenu_d") })
            ]),
            startSw
          ]),
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: t("os_taskbar_t") }),
              el("span", { text: t("os_taskbar_d") })
            ]),
            el("button", {
              type: "button",
              class: "btn-secondary",
              text: t("os_taskbar_btn"),
              onClick: async () => {
                try {
                  await invoke("os_pin_to_taskbar");
                  toast(t("os_taskbar_hint"));
                } catch (err) {
                  toast(formatError(err));
                }
              }
            })
          ]),
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: t("os_autostart_t") }),
              el("span", { text: t("os_autostart_d") })
            ]),
            autoSw
          ])
        ])
      ]);
      main.appendChild(osSec);
    }

    const aboutSec = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-title", text: t("set_grp_about") }),
      el("div", { class: "flat-rows compact" }, [
        el("div", { class: "flat-row compact" }, [
          el("span", { class: "flat-kv-key", text: "Zerion" }),
          el("span", { class: "flat-kv-val mono", text: `v${updSt.current_version || "3.0.0"}` })
        ]),
        el("div", { class: "flat-row compact" }, [
          el("span", { class: "flat-kv-key", text: t("lbl_copyright") }),
          el("span", { class: "flat-kv-val mono", text: "© 2026 Zerion Studios" })
        ])
      ])
    ]);
    main.appendChild(aboutSec);
    return;
  }

  if (activeTab === "privacy") {
    const modeSel = el("select", { class: "flat-select" }, [
      el("option", { value: "standard", text: "Standard" }),
      el("option", { value: "strict", text: "Strict (Recommended)" }),
      el("option", { value: "maximum", text: "Maximum Privacy" })
    ]);
    modeSel.value = s.privacy_mode || "strict";
    modeSel.addEventListener("change", async () => {
      try {
        state.settings = await invoke("apply_privacy_mode", { mode: modeSel.value });
        state.posture = await invoke("security_posture");
        state.engineReport = await invoke("privacy_engine_status");
        notify();
        toast(`Privacy Mode: ${modeSel.value.toUpperCase()}`);
        await renderSettingsPanel(container, setSubtitle);
      } catch (err) {
        toast(formatError(err));
      }
    });
    main.appendChild(
      el("div", { class: "flat-section" }, [
        el("div", { class: "flat-section-title", text: "Privacy Mode" }),
        el("div", { class: "flat-rows" }, [
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: "Active Protection Profile" }),
              el("span", { text: "Standard, Strict, or Maximum Privacy — enforced across network, sandbox & preload shields" })
            ]),
            modeSel
          ])
        ])
      ])
    );

    const groups = [
      {
        title: t("set_grp_web_shield"),
        defs: [
          ["block_trackers", t("set_block_track_t"), t("set_block_track_d")],
          ["force_https", t("set_force_https_t"), t("set_force_https_d")],
          ["strict_https_only", t("set_https_only_t"), t("set_https_only_d")],
          ["strip_tracking_params", t("set_strip_url_t"), t("set_strip_url_d")],
          ["strip_referer", t("set_referer_t"), t("set_referer_d")],
          ["block_popups", t("set_popups_t"), t("set_popups_d")],
          ["block_punycode_homographs", t("set_homograph_t"), t("set_homograph_d")],
          ["block_ipv6_leaks", "Block IPv6 Leaks", "Prevent IPv6 fallback outside your encrypted DoH / proxy tunnel"]
        ]
      },
      {
        title: t("set_grp_fingerprint"),
        defs: [
          ["ultra_anti_fingerprint", t("set_ultra_fp_t"), t("set_ultra_fp_d")],
          ["spoof_fingerprint", t("set_dnt_t"), t("set_dnt_d")],
          ["block_webrtc", t("set_webrtc_t"), t("set_webrtc_d")],
          ["block_permissions", t("set_hw_block_t"), t("set_hw_block_d")],
          ["jitless_mode", t("set_jitless_t"), t("set_jitless_d")],
          ["block_wasm", t("set_wasm_t"), t("set_wasm_d")]
        ]
      },
      {
        title: t("set_grp_vault_sess"),
        defs: [
          ["anti_capture", t("set_capture_t"), t("set_capture_d")],
          ["lock_on_minimize", t("set_lock_min_t"), t("set_lock_min_d")],
          ["encrypt_sessions", t("set_enc_sess_t"), t("set_enc_sess_d")],
          ["isolate_sensitive_domains", t("set_isolate_t"), t("set_isolate_d")],
          ["anonymous_install_counter", "Anonymous Install Counter", "Count this installation once on zerion.lol without IP storage or personal data"]
        ]
      }
    ];

    for (const grp of groups) {
      const sec = el("div", { class: "flat-section" }, [
        el("div", { class: "flat-section-title", text: grp.title })
      ]);
      const rows = el("div", { class: "flat-rows" });
      for (const [key, title, desc] of grp.defs) {
        const sw = el("button", {
          type: "button",
          class: `switch${s[key] ? " on" : ""}`,
          onClick: async () => {
            s[key] = !s[key];
            sw.classList.toggle("on", s[key]);
            await persist(s);
          }
        });
        rows.appendChild(
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: title }),
              el("span", { text: desc })
            ]),
            sw
          ])
        );
      }
      sec.appendChild(rows);
      main.appendChild(sec);
    }

    const clipIn = el("input", {
      type: "number",
      class: "flat-num",
      value: String(s.clipboard_ttl_secs),
      min: "3",
      max: "120"
    });
    const lockIn = el("input", {
      type: "number",
      class: "flat-num",
      value: String(s.auto_lock_minutes),
      min: "0",
      max: "120"
    });

    const saveTimers = async () => {
      s.clipboard_ttl_secs = Math.max(3, Math.min(120, Math.floor(Number(clipIn.value) || 15)));
      s.auto_lock_minutes = Math.max(0, Math.min(120, Math.floor(Number(lockIn.value) || 0)));
      await persist(s);
    };
    clipIn.addEventListener("change", saveTimers);
    lockIn.addEventListener("change", saveTimers);

    main.appendChild(
      el("div", { class: "flat-section" }, [
        el("div", { class: "flat-section-title", text: t("set_grp_timers") }),
        el("div", { class: "flat-rows" }, [
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: t("set_lbl_clip") }),
              el("span", { text: t("set_clip_desc") })
            ]),
            clipIn
          ]),
          el("div", { class: "flat-row" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { text: t("set_lbl_autolock") }),
              el("span", { text: t("set_autolock_desc") })
            ]),
            lockIn
          ])
        ])
      ])
    );
    return;
  }

  if (activeTab === "network") {
    const dohSel = el("select", { class: "flat-select" }, [
      el("option", { value: "cloudflare", text: "Cloudflare 1.1.1.1" }),
      el("option", { value: "mullvad", text: "Mullvad DoH" }),
      el("option", { value: "mullvad_adblock", text: "Mullvad Adblock DoH" }),
      el("option", { value: "quad9", text: "Quad9" }),
      el("option", { value: "google", text: "Google DoH" })
    ]);
    dohSel.value = ["cloudflare", "mullvad", "mullvad_adblock", "google", "quad9"].includes(s.doh_provider)
      ? s.doh_provider
      : "cloudflare";

    const proxyIn = el("input", {
      type: "text",
      value: (s.socks5_proxy || "").trim(),
      placeholder: "socks5h://host:1080"
    });

    const uaIn = el("input", {
      type: "text",
      value: s.custom_user_agent,
      placeholder: t("set_ua_ph")
    });

    const exitStatusEl = el("div", {
      class: "proxy-status-bar mono",
      text: s.socks5_proxy
        ? `${t("set_proxy_active")}: ${maskProxyDisplay(s.socks5_proxy)}`
        : t("set_proxy_direct")
    });

    const netForm = el(
      "form",
      {
        class: "flat-section",
        onSubmit: async (e) => {
          e.preventDefault();
          s.doh_provider = dohSel.value;
          s.socks5_proxy = proxyIn.value.trim();
          s.custom_user_agent = uaIn.value.trim();
          await persist(s);
          await renderSettingsPanel(container, setSubtitle);
        }
      },
      [
        el("div", { class: "flat-section-head" }, [
          el("span", { class: "flat-section-title", text: t("set_net_title") }),
          s.socks5_proxy
            ? el("button", {
                type: "button",
                class: "flat-ghost-btn",
                text: t("set_proxy_disconnect"),
                onClick: async () => {
                  s.socks5_proxy = "";
                  await persist(s);
                  await renderSettingsPanel(container, setSubtitle);
                }
              })
            : el("span", { class: "flat-meta mono", text: "Direct" })
        ]),
        exitStatusEl,
        el("div", { class: "form-grid" }, [
          el("div", { class: "field" }, [el("label", { text: t("set_lbl_active_proxy") }), proxyIn]),
          el("div", { class: "field" }, [el("label", { text: "DNS (DoH)" }), dohSel])
        ]),
        el("div", { class: "btn-row" }, [
          el("button", {
            type: "button",
            class: "flat-ghost-btn",
            text: "Tor SOCKS5 (9050)",
            onClick: async () => {
              proxyIn.value = "socks5h://127.0.0.1:9050";
              s.socks5_proxy = proxyIn.value;
              await persist(s);
              await renderSettingsPanel(container, setSubtitle);
            }
          }),
          el("button", {
            type: "button",
            class: "flat-ghost-btn",
            text: "Tor Browser (9150)",
            onClick: async () => {
              proxyIn.value = "socks5h://127.0.0.1:9150";
              s.socks5_proxy = proxyIn.value;
              await persist(s);
              await renderSettingsPanel(container, setSubtitle);
            }
          }),
          el("button", {
            type: "button",
            class: "flat-ghost-btn",
            text: "Mullvad SOCKS5",
            onClick: async () => {
              proxyIn.value = "socks5h://10.64.0.1:1080";
              s.socks5_proxy = proxyIn.value;
              s.doh_provider = "mullvad";
              await persist(s);
              await renderSettingsPanel(container, setSubtitle);
            }
          })
        ]),
        el("div", { class: "field" }, [el("label", { text: t("set_lbl_ua") }), uaIn]),
        el("div", { class: "btn-row" }, [
          el("button", { class: "btn-primary", type: "submit", text: t("save_btn") }),
          el("button", {
            type: "button",
            class: "btn-secondary",
            text: t("set_exit_check_btn"),
            onClick: async () => {
              exitStatusEl.textContent = t("set_exit_checking");
              try {
                if (proxyIn.value.trim() !== (s.socks5_proxy || "").trim()) {
                  s.socks5_proxy = proxyIn.value.trim();
                  await persist(s);
                }
                const res = await invoke("proxy_exit_check");
                if (res.ok) {
                  const tag = res.via_proxy ? "PROXY" : "DIRECT";
                  const loc = [res.city, res.country].filter(Boolean).join(", ");
                  exitStatusEl.textContent = `${tag} · ${res.ip}${loc ? " · " + loc : ""}`;
                } else {
                  exitStatusEl.textContent = res.error || t("set_exit_failed");
                }
              } catch (err) {
                exitStatusEl.textContent = formatError(err);
              }
            }
          })
        ])
      ]
    );
    main.appendChild(netForm);

    const netDefs = [
      ["doh_for_tabs", t("set_doh_tabs_t"), t("set_doh_tabs_d")],
      ["doh_killswitch", t("set_doh_ks_t"), t("set_doh_ks_d")],
      ["strict_port_firewall", t("set_port_fw_t"), t("set_port_fw_d")],
      ["block_lan_ssrf", t("set_ssrf_t"), t("set_ssrf_d")]
    ];
    const netToggles = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-title", text: t("set_grp_net_rules") })
    ]);
    const netRows = el("div", { class: "flat-rows" });
    for (const [key, title, desc] of netDefs) {
      const sw = el("button", {
        type: "button",
        class: `switch${s[key] ? " on" : ""}`,
        onClick: async () => {
          s[key] = !s[key];
          sw.classList.toggle("on", s[key]);
          await persist(s);
        }
      });
      netRows.appendChild(
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: title }),
            el("span", { text: desc })
          ]),
          sw
        ])
      );
    }
    netToggles.appendChild(netRows);
    main.appendChild(netToggles);

    const protoSel = el("select", {}, [
      el("option", { value: "socks5", text: "SOCKS5" }),
      el("option", { value: "http", text: "HTTP" })
    ]);
    const savedNameIn = el("input", { type: "text", placeholder: t("set_saved_name_ph") });
    const savedHostIn = el("input", { type: "text", placeholder: "123.45.67.89:1080" });
    const savedUserIn = el("input", { type: "text", placeholder: t("set_proxy_user_ph") });
    const savedPassIn = el("input", { type: "password", placeholder: t("set_proxy_pass_ph") });

    const savedListEl = el("div", { class: "flat-rows compact" });
    if (s.saved_proxies.length === 0) {
      savedListEl.appendChild(el("div", { class: "flat-empty", text: t("set_saved_empty") }));
    } else {
      for (const sp of s.saved_proxies) {
        const isCur = s.socks5_proxy === sp.url;
        const protoTag = sp.url.startsWith("http") ? "HTTP" : "SOCKS5";
        savedListEl.appendChild(
          el("div", { class: `flat-row compact${isCur ? " active" : ""}` }, [
            el("div", { class: "proxy-node-meta" }, [
              el("span", { class: "proxy-proto-tag mono", text: protoTag }),
              el("strong", { text: sp.label }),
              el("span", { class: "dim mono", text: maskProxyDisplay(sp.url) })
            ]),
            el("div", { class: "btn-row" }, [
              el("button", {
                type: "button",
                class: isCur ? "btn-secondary" : "btn-primary",
                text: isCur ? t("set_proxy_disconnect") : t("set_proxy_connect"),
                onClick: async () => {
                  s.socks5_proxy = isCur ? "" : sp.url;
                  await persist(s);
                  await renderSettingsPanel(container, setSubtitle);
                }
              }),
              el("button", {
                type: "button",
                class: "flat-ghost-btn",
                text: t("dl_delete"),
                onClick: async () => {
                  if (s.socks5_proxy === sp.url) s.socks5_proxy = "";
                  s.saved_proxies = s.saved_proxies.filter((x) => x.id !== sp.id);
                  await persist(s);
                  await renderSettingsPanel(container, setSubtitle);
                }
              })
            ])
          ])
        );
      }
    }

    const addSavedForm = el(
      "form",
      {
        class: "flat-section",
        onSubmit: async (e) => {
          e.preventDefault();
          const url = buildProxyUrl(
            protoSel.value,
            savedHostIn.value,
            savedUserIn.value,
            savedPassIn.value
          );
          if (!url) return;
          const label = savedNameIn.value.trim() || savedHostIn.value.trim();
          s.saved_proxies = [
            ...s.saved_proxies,
            { id: `${Date.now()}`, label, url, country: "" }
          ];
          s.socks5_proxy = url;
          await persist(s);
          await renderSettingsPanel(container, setSubtitle);
        }
      },
      [
        el("div", { class: "flat-section-title", text: t("set_saved_proxies_title") }),
        el("div", { class: "form-grid" }, [
          el("div", { class: "field" }, [el("label", { text: t("lbl_protocol") }), protoSel]),
          el("div", { class: "field" }, [el("label", { text: t("set_saved_name_lbl") }), savedNameIn]),
          el("div", { class: "field" }, [el("label", { text: t("lbl_host_port") }), savedHostIn]),
          el("div", { class: "field" }, [el("label", { text: t("lbl_user") }), savedUserIn])
        ]),
        el("div", { class: "field" }, [el("label", { text: t("lbl_password") }), savedPassIn]),
        el("div", { class: "btn-row" }, [
          el("button", { type: "submit", class: "btn-primary", text: t("set_proxy_add_btn") })
        ]),
        savedListEl
      ]
    );
    main.appendChild(addSavedForm);
    return;
  }

  const sleepIn = el("input", {
    type: "number",
    class: "flat-num",
    value: String(s.tab_sleep_minutes ?? 10),
    min: "0",
    max: "240"
  });
  sleepIn.addEventListener("change", async () => {
    s.tab_sleep_minutes = Math.max(0, Math.min(240, Math.floor(Number(sleepIn.value) || 0)));
    await persist(s);
  });

  const histSwitch = el("button", {
    type: "button",
    class: `switch${s.ram_history_enabled ? " on" : ""}`,
    onClick: async () => {
      s.ram_history_enabled = !s.ram_history_enabled;
      histSwitch.classList.toggle("on", s.ram_history_enabled);
      await persist(s);
    }
  });

  main.appendChild(
    el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-title", text: t("set_perf_title") }),
      el("div", { class: "flat-rows" }, [
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: t("set_lbl_sleep") }),
            el("span", { text: t("set_sleep_desc") })
          ]),
          sleepIn
        ]),
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: t("set_ram_hist_t") }),
            el("span", { text: t("set_ram_hist_d") })
          ]),
          histSwitch
        ]),
        el("div", { class: "flat-row" }, [
          el("div", { class: "flat-row-copy" }, [
            el("strong", { text: t("free_ram") }),
            el("span", { text: t("set_free_ram_desc") })
          ]),
          el("button", {
            type: "button",
            class: "btn-secondary",
            text: t("free_ram"),
            onClick: () => sleepInactiveTabsNow()
          })
        ])
      ])
    ])
  );
}

function railItem(key, label, container, setSubtitle) {
  return el("button", {
    type: "button",
    class: `settings-rail-btn${activeTab === key ? " active" : ""}`,
    text: label,
    onClick: () => {
      activeTab = key;
      renderSettingsPanel(container, setSubtitle);
    }
  });
}

async function persist(next) {
  const prevLang = state.settings?.language || "auto";
  try {
    state.settings = await invoke("settings_update", { next });
    if (next.language && next.language !== prevLang) {
      setLanguage(next.language);
    }
    state.posture = await invoke("security_posture");
    state.engineReport = await invoke("privacy_engine_status").catch(() => state.engineReport);
    notify();
    toast(t("saved_msg"));
  } catch (err) {
    toast(formatError(err));
  }
}
