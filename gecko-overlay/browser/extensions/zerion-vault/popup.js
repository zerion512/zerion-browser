// SPDX-License-Identifier: MIT
"use strict";

const { t, syncLocale } = window.ZerionI18n;

function send(msg) {
  return browser.runtime.sendMessage(msg).then((res) => {
    if (!res || !res.ok) {
      throw new Error((res && res.error) || "Request failed");
    }
    return res.data;
  });
}

function el(id) {
  return document.getElementById(id);
}

let currentPolicy = {
  desiredMode: "quad9_doh",
  useVpnSocks5: false,
  disableIpv6: true,
  customProxyType: "none",
  customProxyHost: "",
  customProxyPort: 0
};
let pendingProxyType = "none";
let lastState = null;
let lastVaultStatus = null;
let allCreds = [];
let pendingLogin = null;
let vaultFeedbackTimer = null;
let netFeedbackTimer = null;
let lastIpValue = "";
let lastDnsValue = "9.9.9.9";

function setVaultFeedback(text, kind = "", unlocked = false) {
  const target = unlocked ? el("vaultUnlockedMsg") : el("vaultMsg");
  if (!target) {
    return;
  }
  target.textContent = text;
  if (unlocked) {
    target.className = kind ? "msg " + kind : "msg";
  } else {
    target.className = kind === "err" ? "vault-sub err" : "vault-sub";
  }
  if (vaultFeedbackTimer) {
    clearTimeout(vaultFeedbackTimer);
    vaultFeedbackTimer = null;
  }
  if (kind === "ok" && unlocked) {
    vaultFeedbackTimer = setTimeout(() => {
      target.textContent = "";
      target.className = "msg";
    }, 2200);
  }
}

function setNetFeedback(text, kind = "") {
  const target = el("netStatusMsg");
  target.textContent = text;
  target.className = kind ? "msg " + kind : "msg";
  if (netFeedbackTimer) {
    clearTimeout(netFeedbackTimer);
    netFeedbackTimer = null;
  }
  if (kind === "ok") {
    netFeedbackTimer = setTimeout(() => {
      target.textContent = "";
      target.className = "msg";
    }, 1800);
  }
}

async function copyText(val, label) {
  if (!val) {
    return;
  }
  try {
    await navigator.clipboard.writeText(val);
    setNetFeedback(label + " " + t("copied", "copied"), "ok");
  } catch (_) {
    setNetFeedback(t("copy_failed", "Copy failed"), "err");
  }
}

function syncProxyButtons(pt) {
  el("proxyNoneBtn").classList.toggle("active", pt === "none");
  el("proxySocksBtn").classList.toggle("active", pt === "socks5");
  el("proxyHttpBtn").classList.toggle("active", pt === "http");
  el("proxyFields").classList.toggle("hidden", pt === "none");
}

function syncControlsFromPolicy() {
  const isVpn = currentPolicy.desiredMode === "vpn_tunnel";
  el("modeQuad9Btn").classList.toggle("active", !isVpn);
  el("modeVpnBtn").classList.toggle("active", isVpn);
  el("vpnSocksRow").classList.toggle("hidden", !isVpn);
  el("useVpnSocks").checked = Boolean(currentPolicy.useVpnSocks5);
  el("disableIpv6").checked = Boolean(currentPolicy.disableIpv6);

  pendingProxyType = currentPolicy.customProxyType || "none";
  syncProxyButtons(pendingProxyType);
  el("customProxyHost").value = currentPolicy.customProxyHost || "";
  el("customProxyPort").value = currentPolicy.customProxyPort ? String(currentPolicy.customProxyPort) : "";
}

function applyStateToUI(st) {
  lastState = st;
  if (st.policy) {
    currentPolicy = { ...currentPolicy, ...st.policy };
  }
  syncControlsFromPolicy();

  const hero = el("heroCard");
  const title = el("heroTitle");
  const metaIp = el("metaIp");
  const metaDns = el("metaDns");

  if (st.lockedOut) {
    hero.className = "hero danger";
    title.textContent = t("status_blocked", "Blocked");
    lastIpValue = "";
    lastDnsValue = "";
    metaIp.textContent = t("status_no_tunnel", "No tunnel");
    metaDns.textContent = t("status_blocked", "Blocked");
    setNetFeedback(st.lockoutReason || t("blocked_default", "No VPN tunnel active."), "err");
  } else if (st.effectiveMode === "vpn_tunnel") {
    hero.className = "hero";
    title.textContent = t("status_vpn_active", "VPN active");
    lastIpValue = (st.vpnProbe && st.vpnProbe.tunnel_ip) || "";
    lastDnsValue = (st.vpnProbe && st.vpnProbe.dns_servers && st.vpnProbe.dns_servers[0]) || "";
    metaIp.textContent = lastIpValue || t("status_active", "Active");
    metaDns.textContent = lastDnsValue || t("status_tunnel", "Tunnel");
    setNetFeedback("");
  } else {
    hero.className = "hero";
    title.textContent = t("status_quad9", "Quad9");
    lastIpValue =
      currentPolicy.customProxyType !== "none" && currentPolicy.customProxyHost
        ? currentPolicy.customProxyHost + ":" + currentPolicy.customProxyPort
        : "";
    lastDnsValue = "9.9.9.9";
    metaIp.textContent = lastIpValue || t("status_direct", "Direct");
    metaDns.textContent = "9.9.9.9";
    setNetFeedback("");
  }

  if (st.posture) {
    const onTxt = t("posture_on", "on");
    const offTxt = t("posture_off", "off");
    el("pWebrtc").textContent = st.posture.webrtcDisabled ? offTxt : onTxt;
    el("pWebrtc").className = st.posture.webrtcDisabled ? "" : "off";
    el("pIpv6").textContent = st.posture.ipv6Disabled ? offTxt : onTxt;
    el("pIpv6").className = st.posture.ipv6Disabled ? "" : "off";
    const rfpOn = Boolean(st.posture.rfpEnabled && st.posture.letterboxingEnabled);
    el("pRfp").textContent = rfpOn ? onTxt : offTxt;
    el("pRfp").className = rfpOn ? "" : "off";
    el("pTelemetry").textContent = st.posture.telemetryDisabled ? offTxt : onTxt;
    el("pTelemetry").className = st.posture.telemetryDisabled ? "" : "off";
  }
}

async function renderNetwork() {
  const btn = el("refreshNetBtn");
  btn.classList.add("busy");
  btn.disabled = true;
  try {
    const st = await send({ type: "network_get_state" });
    if (st && st.posture && st.posture.appLocale) {
      await syncLocale(st.posture.appLocale);
    }
    applyStateToUI(st);
    if (lastVaultStatus) {
      applyVaultSummary(lastVaultStatus);
    }
  } catch (e) {
    setNetFeedback(e.message, "err");
  } finally {
    btn.classList.remove("busy");
    btn.disabled = false;
  }
}

async function updatePolicy(patch) {
  const next = { ...currentPolicy, ...patch };
  try {
    const st = await send({ type: "network_set_policy", policy: next });
    applyStateToUI(st);
  } catch (e) {
    syncControlsFromPolicy();
    setNetFeedback(e.message, "err");
  }
}

function updateVaultBadge(count, unlocked) {
  const badge = el("vaultCountBadge");
  if (!unlocked) {
    badge.classList.add("hidden");
    return;
  }
  badge.textContent = String(count);
  badge.classList.remove("hidden");
}

function renderCredList(filterText = "") {
  const box = el("credList");
  box.textContent = "";
  const q = filterText.trim().toLowerCase();
  const rows = allCreds.filter(
    (c) => !q || (c.site || "").toLowerCase().includes(q) || (c.username || "").toLowerCase().includes(q)
  );
  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "msg";
    empty.textContent = q ? t("no_match", "No match") : t("empty_vault", "Empty");
    box.appendChild(empty);
    return;
  }
  for (const c of rows) {
    const card = document.createElement("div");
    card.className = "cred-card";

    const name = c.site || c.url || "?";
    const avatar = document.createElement("div");
    avatar.className = "cred-avatar";
    avatar.textContent = name.replace(/^https?:\/\//i, "").charAt(0) || "?";

    const info = document.createElement("div");
    info.className = "cred-info";
    const sEl = document.createElement("div");
    sEl.className = "cred-site";
    sEl.textContent = name;
    const uEl = document.createElement("div");
    uEl.className = "cred-user";
    uEl.textContent = (c.username || t("no_user", "No user")) + (c.has_totp ? " \u00b7 2FA" : "");
    info.appendChild(sEl);
    info.appendChild(uEl);

    const acts = document.createElement("div");
    acts.className = "cred-acts";

    const fillBtn = document.createElement("button");
    fillBtn.type = "button";
    fillBtn.className = "btn sm";
    fillBtn.textContent = t("fill", "Fill");
    fillBtn.addEventListener("click", async () => {
      try {
        await send({ type: "autofill_active_tab", id: c.id });
        setVaultFeedback(t("filled", "Filled"), "ok", true);
      } catch (e) {
        setVaultFeedback(e.message, "err", true);
      }
    });

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn secondary sm";
    copyBtn.textContent = t("pw_short", "PW");
    copyBtn.addEventListener("click", async () => {
      try {
        await send({ type: "native", cmd: "cred_copy_secret", payload: { id: c.id, field: "password" } });
        setVaultFeedback(t("pw_copied", "Copied (15s)"), "ok", true);
      } catch (e) {
        setVaultFeedback(e.message, "err", true);
      }
    });

    acts.appendChild(fillBtn);
    acts.appendChild(copyBtn);

    if (c.has_totp) {
      const totpBtn = document.createElement("button");
      totpBtn.type = "button";
      totpBtn.className = "btn secondary sm";
      totpBtn.textContent = "2FA";
      totpBtn.addEventListener("click", async () => {
        try {
          await send({ type: "native", cmd: "cred_copy_secret", payload: { id: c.id, field: "totp" } });
          setVaultFeedback(t("totp_copied", "2FA copied"), "ok", true);
        } catch (e) {
          setVaultFeedback(e.message, "err", true);
        }
      });
      acts.appendChild(totpBtn);
    }

    card.appendChild(avatar);
    card.appendChild(info);
    card.appendChild(acts);
    box.appendChild(card);
  }
}

function applyVaultSummary(st) {
  if (st.unlocked) {
    el("vaultSummary").textContent =
      t("vault_unlocked", "Unlocked") + (st.tpm_bound ? " \u00b7 TPM" : "") + (st.ram_only ? " \u00b7 RAM" : "");
    renderCredList(el("credSearch").value);
  } else {
    setVaultFeedback(st.exists ? t("vault_locked", "Locked") : t("vault_missing", "No vault yet"), "", false);
  }
}

async function renderPendingBanner() {
  const banner = el("pendingBanner");
  const dot = el("vaultPendingDot");
  if (!banner || !dot) {
    return;
  }
  try {
    pendingLogin = await send({ type: "cred_pending_get" });
  } catch (_) {
    pendingLogin = null;
  }
  if (!pendingLogin) {
    banner.classList.add("hidden");
    dot.classList.add("hidden");
    return;
  }
  dot.classList.remove("hidden");
  banner.classList.remove("hidden");
  el("pendingTitle").textContent = pendingLogin.mode === "update"
    ? t("pending_update_title", "Update saved password?")
    : t("pending_save_title", "Do you want to save this password?");
  const extraHint = pendingLogin.unlocked
    ? ""
    : (pendingLogin.mode === "vault_missing"
        ? " \u00b7 " + t("pending_vault_missing_msg", "To save this password, please create a vault first.")
        : " \u00b7 " + t("pending_vault_locked_msg", "To save this password, please open your vault."));
  el("pendingSub").textContent = (pendingLogin.host || pendingLogin.site || "") +
    (pendingLogin.username ? " \u00b7 " + pendingLogin.username : "") + extraHint;
  el("pendingActionBtn").textContent = pendingLogin.unlocked
    ? (pendingLogin.mode === "update" ? t("save", "Save") : t("save", "Save"))
    : (pendingLogin.mode === "vault_missing"
        ? t("pending_create_save", "Create Vault")
        : t("pending_unlock_save", "Open Vault"));
}

async function renderVault() {
  await renderPendingBanner();
  try {
    const st = await send({ type: "native", cmd: "vault_status" });
    lastVaultStatus = st;
    if (st.unlocked) {
      el("vaultLockedBox").classList.add("hidden");
      el("vaultUnlockedBox").classList.remove("hidden");
      allCreds = await send({ type: "native", cmd: "cred_list" });
      updateVaultBadge(allCreds.length, true);
      applyVaultSummary(st);
      setVaultFeedback("", "", true);
    } else {
      el("vaultLockedBox").classList.remove("hidden");
      el("vaultUnlockedBox").classList.add("hidden");
      updateVaultBadge(0, false);
      applyVaultSummary(st);
    }
  } catch (e) {
    updateVaultBadge(0, false);
    setVaultFeedback(cleanErrorMessage(e), "err", false);
  }
}

document.querySelectorAll(".tabs button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tabs button").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".section").forEach((s) => s.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    el("tab-" + btn.dataset.tab).classList.add("active");
  });
});

el("refreshNetBtn").addEventListener("click", renderNetwork);
el("copyIpBtn").addEventListener("click", () => copyText(lastIpValue, "IP"));
el("copyDnsBtn").addEventListener("click", () => copyText(lastDnsValue, "DNS"));

el("modeQuad9Btn").addEventListener("click", () => updatePolicy({ desiredMode: "quad9_doh", useVpnSocks5: false }));
el("modeVpnBtn").addEventListener("click", () => updatePolicy({ desiredMode: "vpn_tunnel" }));
el("useVpnSocks").addEventListener("change", () => updatePolicy({ useVpnSocks5: el("useVpnSocks").checked }));
el("disableIpv6").addEventListener("change", () => updatePolicy({ disableIpv6: el("disableIpv6").checked }));

el("proxyNoneBtn").addEventListener("click", () => {
  pendingProxyType = "none";
  updatePolicy({ customProxyType: "none", customProxyHost: "", customProxyPort: 0 });
});
el("proxySocksBtn").addEventListener("click", () => {
  pendingProxyType = "socks5";
  syncProxyButtons("socks5");
  el("customProxyHost").focus();
});
el("proxyHttpBtn").addEventListener("click", () => {
  pendingProxyType = "http";
  syncProxyButtons("http");
  el("customProxyHost").focus();
});

function commitCustomProxy() {
  const host = el("customProxyHost").value.trim() || "127.0.0.1";
  const rawPort = el("customProxyPort").value.trim();
  const port = rawPort ? Number(rawPort) : 1080;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    setNetFeedback(t("proxy_invalid_port", "Invalid port (1-65535)"), "err");
    el("customProxyPort").focus();
    return;
  }
  updatePolicy({
    customProxyType: pendingProxyType === "none" ? "socks5" : pendingProxyType,
    customProxyHost: host,
    customProxyPort: port
  });
}

el("applyProxyBtn").addEventListener("click", commitCustomProxy);
el("customProxyHost").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    commitCustomProxy();
  }
});
el("customProxyPort").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    commitCustomProxy();
  }
});

el("togglePassVisBtn").addEventListener("click", () => {
  const inp = el("vaultPass");
  inp.type = inp.type === "password" ? "text" : "password";
});

el("unlockBtn").addEventListener("click", async () => {
  const btn = el("unlockBtn");
  btn.disabled = true;
  try {
    await send({
      type: "native",
      cmd: "vault_unlock",
      payload: { passphrase: el("vaultPass").value, use_usb_key: el("vaultUsb").checked }
    });
    el("vaultPass").value = "";
    el("vaultPass").type = "password";
    await renderVault();
  } catch (e) {
    setVaultFeedback(cleanErrorMessage(e), "err", false);
  } finally {
    btn.disabled = false;
  }
});

el("ramSessionBtn").addEventListener("click", async () => {
  const btn = el("ramSessionBtn");
  btn.disabled = true;
  try {
    await send({ type: "native", cmd: "vault_unlock_ram_only", payload: {} });
    await renderVault();
  } catch (e) {
    setVaultFeedback(cleanErrorMessage(e), "err", false);
  } finally {
    btn.disabled = false;
  }
});

el("vaultPass").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    el("unlockBtn").click();
  }
});

el("quickGenBtn").addEventListener("click", async () => {
  try {
    const g = await send({
      type: "native",
      cmd: "cred_generate",
      payload: { length: 24, uppercase: true, lowercase: true, digits: true, symbols: true, passphrase_mode: false, word_count: 6 }
    });
    await navigator.clipboard.writeText(g.value);
    setVaultFeedback(t("gen_copied", "24-char password copied"), "ok", true);
  } catch (e) {
    setVaultFeedback(e.message, "err", true);
  }
});

el("lockBtn").addEventListener("click", async () => {
  try {
    await send({ type: "native", cmd: "vault_lock" });
    allCreds = [];
    await renderVault();
  } catch (e) {
    setVaultFeedback(e.message, "err", true);
  }
});

el("credSearch").addEventListener("input", (e) => renderCredList(e.target.value));

function cleanErrorMessage(e) {
  const raw = e && e.message ? String(e.message) : String(e || "");
  if (/file closed|bridge_not_ready|invalid process id|disconnected/i.test(raw)) {
    return t("vault_unavailable", "Vault service unavailable.");
  }
  return raw || t("vault_unavailable", "Vault service unavailable.");
}

async function openSettingsAndClose(section) {
  let ok = false;
  for (let i = 0; i < 3; i++) {
    try {
      const res = await browser.runtime.sendMessage({ type: "open_settings", section });
      if (res && res.ok) {
        ok = true;
        break;
      }
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!ok) {
    const errText = t("open_settings_failed", "Could not open Settings");
    const vaultTab = el("tab-vault");
    if (vaultTab && vaultTab.classList.contains("active")) {
      const unlocked = !el("vaultUnlockedBox").classList.contains("hidden");
      setVaultFeedback(errText, "err", unlocked);
    } else {
      setNetFeedback(errText, "err");
    }
    return;
  }
  window.close();
}

el("headerSettingsBtn").addEventListener("click", () => openSettingsAndClose(""));
el("openVaultSettingsBtn").addEventListener("click", () => openSettingsAndClose("vault"));
el("footerVaultBtn").addEventListener("click", () => openSettingsAndClose("vault"));
el("footerUpdatesBtn").addEventListener("click", () => openSettingsAndClose("about"));

el("pendingActionBtn").addEventListener("click", async () => {
  if (!pendingLogin) {
    return;
  }
  if (!pendingLogin.unlocked) {
    await openSettingsAndClose("vault");
    return;
  }
  const btn = el("pendingActionBtn");
  btn.disabled = true;
  try {
    await send({ type: "cred_pending_save", payload: { username: pendingLogin.username || "" } });
    await renderVault();
    setVaultFeedback(t("saved", "Saved"), "ok", true);
  } catch (e) {
    setVaultFeedback(cleanErrorMessage(e), "err", true);
  } finally {
    btn.disabled = false;
  }
});

el("pendingDismissBtn").addEventListener("click", async () => {
  try {
    await send({ type: "cred_pending_dismiss" });
  } catch (_) {}
  await renderPendingBanner();
});

if (lastState) {
  applyStateToUI(lastState);
}
renderNetwork();
renderVault();
