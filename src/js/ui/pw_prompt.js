import { t, tf } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { toast } from "./toast.js";

let peekTimer = null;
let peeking = false;
let userEditedPassword = false;

export function showCredentialPrompt(meta) {
  state.pendingCred = meta || null;
  peeking = false;
  userEditedPassword = false;
  clearTimeout(peekTimer);
  renderCredentialPrompt();
  syncViewportGeometry(true);
}

export function clearCredentialPrompt() {
  state.pendingCred = null;
  peeking = false;
  userEditedPassword = false;
  clearTimeout(peekTimer);
  const bar = document.getElementById("pw-save-bar");
  const pwIn = document.getElementById("pw-save-pass");
  const masterIn = document.getElementById("pw-save-master");
  if (pwIn) {
    pwIn.value = "";
    pwIn.type = "password";
  }
  if (masterIn) masterIn.value = "";
  bar?.classList.add("hidden");
  syncViewportGeometry(true);
}

export function renderCredentialPrompt() {
  const bar = document.getElementById("pw-save-bar");
  const meta = state.pendingCred;
  if (!bar) return;
  if (!meta || state.updateRequired) {
    bar.classList.add("hidden");
    return;
  }
  bar.classList.remove("hidden");

  const logoWrap = document.getElementById("pw-save-logo");
  const titleEl = document.getElementById("pw-save-title");
  const userIn = document.getElementById("pw-save-user");
  const pwIn = document.getElementById("pw-save-pass");
  const masterWrap = document.getElementById("pw-save-master-wrap");
  const masterIn = document.getElementById("pw-save-master");
  const saveBtn = document.getElementById("pw-save-confirm");
  const neverBtn = document.getElementById("pw-save-never");

  if (logoWrap) {
    logoWrap.innerHTML = "";
    logoWrap.appendChild(createSiteLogoElement(meta.site, meta.site, "pw-save-site-ico"));
  }
  if (titleEl) {
    titleEl.textContent = meta.is_update
      ? tf("pw_prompt_update_title", { site: meta.site })
      : tf("pw_prompt_save_title", { site: meta.site });
  }
  if (userIn && document.activeElement !== userIn) {
    userIn.value = meta.username || "";
    userIn.placeholder = t("vault_user_ph");
  }
  if (pwIn && !peeking && !userEditedPassword && document.activeElement !== pwIn) {
    pwIn.type = "password";
    pwIn.value = "";
    pwIn.placeholder = "••••••••••••";
  }

  const unlocked = Boolean(state.vault?.unlocked);
  if (masterWrap && masterIn) {
    masterWrap.classList.toggle("hidden", unlocked);
    masterIn.placeholder = state.vault?.exists ? t("pw_prompt_unlock_ph") : t("pw_prompt_create_ph");
  }
  if (saveBtn) {
    saveBtn.textContent = !unlocked
      ? (state.vault?.exists ? t("pw_prompt_unlock_save") : t("pw_prompt_create_save"))
      : (meta.is_update ? t("pw_prompt_update_btn") : t("save_btn"));
  }
  if (neverBtn) neverBtn.textContent = t("pw_prompt_never");
}

export function bindCredentialPrompt() {
  const form = document.getElementById("pw-save-form");
  const userIn = document.getElementById("pw-save-user");
  const pwIn = document.getElementById("pw-save-pass");
  const masterIn = document.getElementById("pw-save-master");
  const peekBtn = document.getElementById("pw-save-peek");
  const neverBtn = document.getElementById("pw-save-never");
  const closeBtn = document.getElementById("pw-save-close");
  const saveBtn = document.getElementById("pw-save-confirm");

  pwIn?.addEventListener("input", () => {
    userEditedPassword = pwIn.value.length > 0;
  });

  peekBtn?.addEventListener("click", async () => {
    if (!pwIn) return;
    if (peeking) {
      peeking = false;
      clearTimeout(peekTimer);
      pwIn.type = "password";
      if (!userEditedPassword) pwIn.value = "";
      return;
    }
    if (userEditedPassword && pwIn.value) {
      peeking = true;
      pwIn.type = "text";
      clearTimeout(peekTimer);
      peekTimer = setTimeout(() => {
        peeking = false;
        pwIn.type = "password";
      }, 8000);
      return;
    }
    try {
      const secret = await invoke("vault_peek_pending_password");
      peeking = true;
      pwIn.type = "text";
      pwIn.value = secret;
      clearTimeout(peekTimer);
      peekTimer = setTimeout(() => {
        peeking = false;
        pwIn.type = "password";
        if (!userEditedPassword) pwIn.value = "";
      }, 8000);
    } catch (err) {
      toast(formatError(err));
    }
  });

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.pendingCred) return;
    const unlocked = Boolean(state.vault?.unlocked);
    const master = masterIn ? masterIn.value : "";
    if (!unlocked && !master) {
      masterIn?.focus();
      toast(t("pw_prompt_need_master"));
      return;
    }
    if (saveBtn) saveBtn.disabled = true;
    try {
      const customPw = pwIn && pwIn.value.length > 0 && (userEditedPassword || peeking) ? pwIn.value : null;
      const nextStatus = await invoke("vault_save_pending_credential", {
        username: userIn ? userIn.value.trim() : null,
        password: customPw,
        site: state.pendingCred.site,
        masterPassphrase: unlocked ? null : master
      });
      state.vault = nextStatus;
      clearCredentialPrompt();
      notify();
      toast(t("pw_prompt_saved"));
    } catch (err) {
      toast(formatError(err));
    } finally {
      if (saveBtn) saveBtn.disabled = false;
    }
  });

  neverBtn?.addEventListener("click", async () => {
    try {
      await invoke("vault_dismiss_pending_credential", { neverForSite: true });
      state.settings = await invoke("settings_get");
      clearCredentialPrompt();
      toast(t("pw_prompt_never_saved"));
    } catch (err) {
      toast(formatError(err));
    }
  });

  closeBtn?.addEventListener("click", async () => {
    try {
      await invoke("vault_dismiss_pending_credential", { neverForSite: false });
    } catch (_) {}
    clearCredentialPrompt();
  });
}
