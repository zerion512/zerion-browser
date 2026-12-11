import { el, formatBytes, formatTime } from "../core/format.js";
import { beginRender, commitRender, isRenderActive } from "../core/render_guard.js";
import { t, tf } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { toast } from "./toast.js";

let activeSecTab = "protection";
let levelSwitching = false;

export async function renderPrivacyPanel(container, setSubtitle) {
  const renderToken = beginRender(container);
  const [posture, settings, integrity, auditLog, folderAudit, ratScan, vaultSt, readiness, siteRep] = await Promise.all([
    invoke("security_posture"),
    invoke("settings_get"),
    invoke("binary_integrity"),
    invoke("network_audit_list"),
    invoke("folder_storage_audit"),
    invoke("rat_threat_scan"),
    invoke("vault_status"),
    invoke("security_readiness_score"),
    invoke("site_security_report", { url: null })
  ]);
  if (!isRenderActive(container, renderToken)) return;
  state.posture = posture;
  state.settings = settings;
  state.vault = vaultSt;
  setSubtitle("");

  const s = { ...settings };
  const hasDanger =
    Boolean(posture.memory_dump_detected) ||
    Boolean(ratScan.text_tampered) ||
    Boolean(ratScan.binary_tampered) ||
    Boolean(ratScan.os_security?.kernel_debugger_detected);
  const hasWarn =
    !hasDanger &&
    ((ratScan.suspicious_artifacts || []).length > 0 || Boolean(ratScan.elevated_admin));

  const statusTone = hasDanger ? "danger" : hasWarn ? "warn" : "ok";
  const statusHeadline = hasDanger
    ? t("sec_status_alert")
    : hasWarn
      ? t("sec_status_notice")
      : t("sec_status_ok");

  const statusMeta = hasDanger
    ? t("sec_status_alert_sub")
    : hasWarn
      ? tf("sec_status_notice_sub", { n: (ratScan.suspicious_artifacts || []).length })
      : tf("sec_status_ok_sub", { blocked: state.snapshot?.blocked_requests || 0 });

  const headerStrip = el("div", { class: "sec-head-strip" }, [
    el("div", { class: "sec-head-left" }, [
      el("span", { class: `sec-dot ${statusTone}` }),
      el("div", { class: "sec-head-copy" }, [
        el("strong", { text: statusHeadline }),
        el("span", { text: statusMeta })
      ])
    ]),
    el("button", {
      type: "button",
      class: "btn-secondary",
      text: t("sec_rescan"),
      onClick: async () => {
        await renderPrivacyPanel(container, setSubtitle);
        toast(t("sec_scan_done"));
      }
    })
  ]);

  const tabNav = el("div", { class: "sec-tabs" }, [
    secTabBtn("protection", t("sec_tab_protection"), container, setSubtitle),
    secTabBtn("domains", t("sec_tab_domains"), container, setSubtitle),
    secTabBtn("activity", t("sec_tab_activity"), container, setSubtitle),
    secTabBtn("system", t("sec_tab_system"), container, setSubtitle)
  ]);

  const ringR = 38;
  const ringC = 2 * Math.PI * ringR;
  const ringOffset = ringC * (1 - Math.max(0, Math.min(100, readiness.score || 0)) / 100);
  const ringSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  ringSvg.setAttribute("class", "sec-ring-svg");
  ringSvg.setAttribute("viewBox", "0 0 92 92");
  const trackC = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  trackC.setAttribute("class", "sec-ring-track");
  trackC.setAttribute("cx", "46");
  trackC.setAttribute("cy", "46");
  trackC.setAttribute("r", String(ringR));
  const fillC = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  fillC.setAttribute("class", "sec-ring-fill");
  fillC.setAttribute("cx", "46");
  fillC.setAttribute("cy", "46");
  fillC.setAttribute("r", String(ringR));
  fillC.setAttribute("stroke-dasharray", ringC.toFixed(2));
  fillC.setAttribute("stroke-dashoffset", ringOffset.toFixed(2));
  ringSvg.appendChild(trackC);
  ringSvg.appendChild(fillC);

  const gaugeCard = el("div", { class: "sec-gauge-card" }, [
    el("div", { class: "sec-ring-wrap" }, [
      ringSvg,
      el("div", { class: "sec-ring-center" }, [
        el("span", { class: "sec-ring-grade", text: readiness.grade || "A" }),
        el("span", { class: "sec-ring-score mono", text: `${readiness.score || 0}/100` })
      ])
    ]),
    el("div", { class: "sec-gauge-info" }, [
      el("strong", { text: t("sec_readiness_title") }),
      el("span", { text: tf("sec_readiness_sub", { active: readiness.active_defenses || 0, total: readiness.total_defenses || 12 }) })
    ])
  ]);

  const siteTone = siteRep.score >= 85 ? "ok" : (siteRep.score >= 60 ? "warn" : "danger");
  const siteCard = el("div", { class: "sec-site-card" }, [
    el("div", { class: "sec-site-top" }, [
      el("span", { class: "sec-site-host mono", text: siteRep.host || "zerion" }),
      el("span", { class: `sec-signal-chip ${siteTone} mono`, text: `${siteRep.grade} · ${siteRep.score}` })
    ]),
    el(
      "div",
      { class: "sec-signal-chips" },
      (siteRep.signals || []).slice(0, 5).map((sig) =>
        el("span", {
          class: `sec-signal-chip ${sig.status || "ok"}`,
          text: `${sig.label}: ${sig.detail}`
        })
      )
    )
  ]);

  const heroGrid = el("div", { class: "sec-hero-grid" }, [gaugeCard, siteCard]);
  const shell = el("div", { class: "sec-shell" }, [headerStrip, heroGrid, tabNav]);
  const body = el("div", { class: "sec-body" });
  shell.appendChild(body);
  if (!commitRender(container, renderToken, shell)) return;

  if (activeSecTab === "protection") {
    const isStrict = Boolean(s.ultra_anti_fingerprint && s.strict_https_only && s.doh_killswitch && s.jitless_mode && s.block_wasm);
    const isUniform = !isStrict && Boolean(s.ultra_anti_fingerprint && s.strict_https_only && s.doh_killswitch);
    const activeLevel = isStrict ? "strict" : isUniform ? "uniform" : "standard";
    const applyLevel = async (lvl) => {
      if (levelSwitching || lvl === activeLevel) return;
      levelSwitching = true;
      levelBar.querySelectorAll("button").forEach((b) => { b.disabled = true; });
      const next = { ...s };
      if (lvl === "standard") {
        next.block_trackers = true;
        next.force_https = true;
        next.strict_https_only = false;
        next.spoof_fingerprint = true;
        next.ultra_anti_fingerprint = false;
        next.doh_for_tabs = true;
        next.doh_killswitch = false;
        next.jitless_mode = false;
        next.block_wasm = false;
        next.anti_capture = false;
      } else if (lvl === "uniform") {
        next.block_trackers = true;
        next.force_https = true;
        next.strict_https_only = true;
        next.strip_tracking_params = true;
        next.block_webrtc = true;
        next.block_permissions = true;
        next.spoof_fingerprint = true;
        next.ultra_anti_fingerprint = true;
        next.doh_for_tabs = true;
        next.doh_killswitch = true;
        next.doh_provider = "mullvad_adblock";
        next.strip_referer = true;
        next.block_cryptominers = true;
        next.clamp_cookie_lifetime = true;
        next.clipboard_hijack_guard = true;
        next.ech_enabled = true;
        next.jitless_mode = false;
        next.block_wasm = false;
        next.anti_capture = false;
      } else {
        next.block_trackers = true;
        next.force_https = true;
        next.strict_https_only = true;
        next.strip_tracking_params = true;
        next.block_webrtc = true;
        next.block_permissions = true;
        next.spoof_fingerprint = true;
        next.ultra_anti_fingerprint = true;
        next.doh_for_tabs = true;
        next.doh_killswitch = true;
        next.doh_provider = "mullvad_adblock";
        next.strip_referer = true;
        next.block_cryptominers = true;
        next.clamp_cookie_lifetime = true;
        next.clipboard_hijack_guard = true;
        next.ech_enabled = true;
        next.jitless_mode = true;
        next.block_wasm = true;
        next.anti_capture = true;
      }
      try {
        state.settings = await invoke("settings_update", { next });
        state.posture = await invoke("security_posture");
        notify();
        levelSwitching = false;
        await renderPrivacyPanel(container, setSubtitle);
      } catch (err) {
        levelSwitching = false;
        levelBar.querySelectorAll("button").forEach((b) => { b.disabled = false; });
        toast(formatError(err));
      }
    };
    const levelBar = el("div", { class: "sec-level-grid" }, [
      el("button", { type: "button", class: `sec-level-btn${activeLevel === "standard" ? " active" : ""}`, onClick: () => applyLevel("standard") }, [
        el("strong", { text: "Standard" }),
        el("span", { text: "Trackers, HTTPS, base mask" })
      ]),
      el("button", { type: "button", class: `sec-level-btn${activeLevel === "uniform" ? " active" : ""}`, onClick: () => applyLevel("uniform") }, [
        el("strong", { text: "Uniform" }),
        el("span", { text: "Identical Zerion ID, Mullvad DoH, HTTPS-only" })
      ]),
      el("button", { type: "button", class: `sec-level-btn${activeLevel === "strict" ? " active" : ""}`, onClick: () => applyLevel("strict") }, [
        el("strong", { text: "Strict" }),
        el("span", { text: "Uniform + JITless, no WASM, capture block" })
      ])
    ]);
    body.appendChild(levelBar);
    const groups = [
      {
        title: t("sec_grp_browsing"),
        items: [
          ["block_trackers", t("set_block_track_t"), t("set_block_track_d")],
          ["force_https", t("set_force_https_t"), t("set_force_https_d")],
          ["strip_tracking_params", t("set_strip_url_t"), t("set_strip_url_d")],
          ["block_popups", t("set_popups_t"), t("set_popups_d")],
          ["strip_referer", t("set_referer_t"), t("set_referer_d")],
          ["block_cryptominers", t("set_miners_t"), t("set_miners_d")],
          ["clamp_cookie_lifetime", t("set_cookie_clamp_t"), t("set_cookie_clamp_d")],
          ["clipboard_hijack_guard", t("set_clipguard_t"), t("set_clipguard_d")],
          ["ech_enabled", t("set_ech_t"), t("set_ech_d")]
        ]
      },
      {
        title: t("sec_grp_isolation"),
        items: [
          ["isolate_sensitive_domains", t("set_isolate_t"), t("set_isolate_d")],
          ["block_webrtc", t("set_webrtc_t"), t("set_webrtc_d")],
          ["block_permissions", t("set_hw_block_t"), t("set_hw_block_d")],
          ["ultra_anti_fingerprint", t("set_ultra_fp_t"), t("set_ultra_fp_d")],
          ["anti_capture", t("set_capture_t"), t("set_capture_d")]
        ]
      }
    ];

    for (const grp of groups) {
      const section = el("div", { class: "flat-section" }, [
        el("div", { class: "flat-section-title", text: grp.title })
      ]);
      const rows = el("div", { class: "flat-rows" });
      for (const [key, title, desc] of grp.items) {
        const sw = el("button", {
          type: "button",
          class: `switch${s[key] ? " on" : ""}`,
          onClick: async () => {
            s[key] = !s[key];
            sw.classList.toggle("on", s[key]);
            try {
              state.settings = await invoke("settings_update", { next: s });
              state.posture = await invoke("security_posture");
              notify();
            } catch (err) {
              toast(formatError(err));
            }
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
      section.appendChild(rows);
      body.appendChild(section);
    }
    return;
  }

  if (activeSecTab === "domains") {
    const sensDomains = Array.isArray(s.sensitive_domains) ? s.sensitive_domains : [];
    const sensIn = el("input", { type: "text", placeholder: t("sec_sens_ph") });
    const sensSection = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-head" }, [
        el("span", { class: "flat-section-title", text: t("sec_sens_heading") }),
        el("span", { class: "flat-count mono", text: String(sensDomains.length) })
      ]),
      el("p", { class: "flat-hint", text: t("sec_sens_desc") }),
      el(
        "form",
        {
          class: "flat-inline-form",
          onSubmit: async (e) => {
            e.preventDefault();
            const val = sensIn.value
              .trim()
              .replace(/^https?:\/\//i, "")
              .split("/")[0]
              .toLowerCase();
            if (!val) return;
            if (!sensDomains.includes(val)) {
              const next = { ...s, sensitive_domains: [val, ...sensDomains] };
              try {
                state.settings = await invoke("settings_update", { next });
                await renderPrivacyPanel(container, setSubtitle);
                toast(tf("sec_sens_added", { domain: val }));
              } catch (err) {
                toast(formatError(err));
              }
            }
          }
        },
        [
          sensIn,
          el("button", { class: "btn-primary", type: "submit", text: t("sec_sens_btn") })
        ]
      )
    ]);

    const sensList = el("div", { class: "flat-rows compact" });
    if (sensDomains.length === 0) {
      sensList.appendChild(el("div", { class: "flat-empty", text: t("sec_sens_empty") }));
    } else {
      for (const domain of sensDomains.slice(0, 40)) {
        sensList.appendChild(
          el("div", { class: "flat-row compact" }, [
            el("span", { class: "flat-mono-val mono", text: domain }),
            el("button", {
              type: "button",
              class: "flat-ghost-btn",
              text: t("remove_btn"),
              onClick: async () => {
                try {
                  const next = {
                    ...s,
                    sensitive_domains: sensDomains.filter((d) => d !== domain)
                  };
                  state.settings = await invoke("settings_update", { next });
                  notify();
                  await renderPrivacyPanel(container, setSubtitle);
                } catch (err) {
                  toast(formatError(err));
                }
              }
            })
          ])
        );
      }
    }
    sensSection.appendChild(sensList);
    body.appendChild(sensSection);

    const ruleIn = el("input", { type: "text", placeholder: "tracker.example.com" });
    const blockSection = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-head" }, [
        el("span", { class: "flat-section-title", text: t("sec_blocklist_card") }),
        el("span", { class: "flat-count mono", text: String(s.custom_blocklist.length) })
      ]),
      el(
        "form",
        {
          class: "flat-inline-form",
          onSubmit: async (e) => {
            e.preventDefault();
            const val = ruleIn.value.trim().toLowerCase();
            if (!val) return;
            if (!s.custom_blocklist.includes(val)) {
              const next = { ...s, custom_blocklist: [...s.custom_blocklist, val] };
              try {
                state.settings = await invoke("settings_update", { next });
                await renderPrivacyPanel(container, setSubtitle);
                toast(tf("sec_blocked_msg", { domain: val }));
              } catch (err) {
                toast(formatError(err));
              }
            }
          }
        },
        [
          ruleIn,
          el("button", { class: "btn-primary", type: "submit", text: t("sec_block_btn") })
        ]
      )
    ]);

    const rulesList = el("div", { class: "flat-rows compact" });
    if (s.custom_blocklist.length === 0) {
      rulesList.appendChild(el("div", { class: "flat-empty", text: t("sec_no_rules") }));
    } else {
      for (const domain of s.custom_blocklist) {
        rulesList.appendChild(
          el("div", { class: "flat-row compact" }, [
            el("span", { class: "flat-mono-val mono", text: domain }),
            el("button", {
              type: "button",
              class: "flat-ghost-btn",
              text: t("remove_btn"),
              onClick: async () => {
                try {
                  const next = {
                    ...s,
                    custom_blocklist: s.custom_blocklist.filter((d) => d !== domain)
                  };
                  state.settings = await invoke("settings_update", { next });
                  notify();
                  await renderPrivacyPanel(container, setSubtitle);
                } catch (err) {
                  toast(formatError(err));
                }
              }
            })
          ])
        );
      }
    }
    blockSection.appendChild(rulesList);
    body.appendChild(blockSection);
    return;
  }

  if (activeSecTab === "activity") {
    const actSection = el("div", { class: "flat-section" }, [
      el("div", { class: "flat-section-head" }, [
        el("span", { class: "flat-section-title", text: tf("sec_audit_card", { n: auditLog.length }) }),
        el("button", {
          type: "button",
          class: "flat-ghost-btn",
          text: t("clear_btn"),
          onClick: async () => {
            try {
              await invoke("network_audit_clear");
              await renderPrivacyPanel(container, setSubtitle);
            } catch (err) {
              toast(formatError(err));
            }
          }
        })
      ])
    ]);

    const actRows = el("div", { class: "flat-rows compact" });
    if (auditLog.length === 0) {
      actRows.appendChild(el("div", { class: "flat-empty", text: t("sec_no_entries") }));
    } else {
      for (const ev of auditLog.slice(0, 80)) {
        actRows.appendChild(
          el("div", { class: "flat-row compact" }, [
            el("div", { class: "flat-row-copy" }, [
              el("strong", { class: "mono", text: ev.target }),
              el("span", { text: `${ev.kind}${ev.detail ? " · " + ev.detail : ""}` })
            ]),
            el("span", { class: "flat-meta mono", text: formatTime(ev.timestamp) })
          ])
        );
      }
    }
    actSection.appendChild(actRows);
    body.appendChild(actSection);
    return;
  }

  const os = ratScan.os_security || {};
  const runtimeRows = [
    [
      t("sec_kv_memory"),
      posture.ram_page_noaccess ? t("sec_val_protected") : t("sec_val_standard"),
      posture.ram_page_noaccess ? "ok" : ""
    ],
    [
      t("sec_kv_antidump"),
      posture.memory_dump_detected
        ? t("sec_dump_alert")
        : posture.anti_dump_trap_armed
          ? t("sec_val_active")
          : t("sec_val_off"),
      posture.memory_dump_detected ? "danger" : posture.anti_dump_trap_armed ? "ok" : ""
    ],
    [
      t("sec_kv_process"),
      posture.process_dacl_hardened
        ? posture.child_processes_hardened > 0
          ? `${t("sec_val_active")} (+${posture.child_processes_hardened})`
          : t("sec_val_active")
        : t("sec_val_standard"),
      posture.process_dacl_hardened ? "ok" : ""
    ],
    [
      t("sec_kv_code"),
      ratScan.text_tampered || ratScan.binary_tampered ? t("sec_tampered") : t("sec_val_verified"),
      ratScan.text_tampered || ratScan.binary_tampered ? "danger" : "ok"
    ],
    [
      t("sec_kv_tpm"),
      posture.vault_user_presence_bound
        ? t("sec_val_tpm_pin")
        : ratScan.tpm_active
          ? t("sec_val_active")
          : t("sec_val_hw"),
      posture.vault_user_presence_bound || ratScan.tpm_active ? "ok" : ""
    ],
    [
      t("sec_kv_proxy"),
      posture.local_proxy_active ? `127.0.0.1:${posture.local_proxy_port}` : t("sec_val_off"),
      posture.local_proxy_active ? "ok" : "warn"
    ],
    [
      t("sec_kv_usb"),
      posture.usb_key_detected ? t("sec_val_connected") : t("sec_val_none"),
      posture.usb_key_detected ? "ok" : ""
    ]
  ];

  body.appendChild(kvSection(t("sec_grp_runtime"), runtimeRows));

  const winRows = [
    ["Secure Boot", os.secure_boot_enabled ? t("sec_val_active") : t("sec_val_off"), os.secure_boot_enabled ? "ok" : ""],
    ["HVCI", os.hvci_enabled ? t("sec_val_active") : t("sec_val_off"), os.hvci_enabled ? "ok" : ""],
    ["LSA Protection", os.lsa_ppl_enabled ? t("sec_val_active") : t("sec_val_off"), os.lsa_ppl_enabled ? "ok" : ""],
    ["Credential Guard", os.credential_guard_enabled ? t("sec_val_active") : t("sec_val_off"), os.credential_guard_enabled ? "ok" : ""],
    [
      "UAC",
      os.uac_strict ? t("sec_val_strict") : os.uac_enabled ? t("sec_val_standard") : t("sec_val_off"),
      os.uac_strict ? "ok" : os.uac_enabled ? "" : "danger"
    ],
    [
      t("sec_kv_privileges"),
      ratScan.elevated_admin ? t("sec_val_admin") : t("sec_val_standard_user"),
      ratScan.elevated_admin ? "warn" : "ok"
    ]
  ];
  body.appendChild(kvSection(t("sec_grp_windows"), winRows));

  const threatSection = el("div", { class: "flat-section" }, [
    el("div", { class: "flat-section-head" }, [
      el("span", { class: "flat-section-title", text: t("sec_grp_threats") }),
      el("span", {
        class: `flat-tag ${(ratScan.suspicious_artifacts || []).length > 0 ? "warn" : "ok"}`,
        text: (ratScan.suspicious_artifacts || []).length > 0
          ? `${ratScan.suspicious_artifacts.length}`
          : t("sec_val_clean")
      })
    ])
  ]);
  const threatRows = el("div", { class: "flat-rows compact" });
  if ((ratScan.suspicious_artifacts || []).length === 0) {
    threatRows.appendChild(el("div", { class: "flat-empty", text: t("sec_rat_clean_desc") }));
  } else {
    for (const hit of ratScan.suspicious_artifacts) {
      threatRows.appendChild(
        el("div", { class: "flat-row compact" }, [
          el("span", { class: "flat-mono-val mono", text: hit })
        ])
      );
    }
  }
  threatSection.appendChild(threatRows);
  body.appendChild(threatSection);

  const storageSection = el("div", { class: "flat-section" }, [
    el("div", { class: "flat-section-head" }, [
      el("span", { class: "flat-section-title", text: t("sec_storage_card") }),
      el("span", { class: "flat-meta mono", text: folderAudit.root_dir })
    ])
  ]);
  const storageRows = el("div", { class: "flat-rows compact" });
  for (const entry of folderAudit.entries) {
    storageRows.appendChild(
      el("div", { class: "flat-row compact" }, [
        el("div", { class: "flat-row-copy" }, [
          el("strong", { text: entry.name }),
          el("span", { class: "mono", text: formatBytes(entry.size_bytes) })
        ]),
        el("span", { class: "flat-meta mono", text: entry.storage_mode })
      ])
    );
  }
  storageSection.appendChild(storageRows);
  body.appendChild(storageSection);

  const hashSection = el("div", { class: "flat-section" }, [
    el("div", { class: "flat-section-head" }, [
      el("span", { class: "flat-section-title", text: `SHA-256 · ${formatBytes(integrity.size_bytes)}` }),
      el("button", {
        type: "button",
        class: "flat-ghost-btn",
        text: t("copy_btn"),
        onClick: async () => {
          try {
            await invoke("vault_copy_secret", { value: integrity.sha256 });
            toast(t("copied_msg"));
          } catch (err) {
            toast(formatError(err));
          }
        }
      })
    ]),
    el("div", { class: "hash-line mono", text: integrity.sha256 })
  ]);
  body.appendChild(hashSection);
}

function secTabBtn(key, label, container, setSubtitle) {
  return el("button", {
    type: "button",
    class: `sec-tab-btn${activeSecTab === key ? " active" : ""}`,
    text: label,
    onClick: () => {
      activeSecTab = key;
      renderPrivacyPanel(container, setSubtitle);
    }
  });
}

function kvSection(title, rows) {
  const sec = el("div", { class: "flat-section" }, [
    el("div", { class: "flat-section-title", text: title })
  ]);
  const list = el("div", { class: "flat-rows compact" });
  for (const [label, value, tone] of rows) {
    list.appendChild(
      el("div", { class: "flat-row compact" }, [
        el("span", { class: "flat-kv-key", text: label }),
        el("span", { class: `flat-kv-val mono${tone ? " " + tone : ""}`, text: value })
      ])
    );
  }
  sec.appendChild(list);
  return sec;
}
