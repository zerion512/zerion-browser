import { el } from "../core/format.js";
import { getLanguage, getLocaleTag, t } from "../core/i18n.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { formatError, invoke } from "../ipc.js";
import { getActiveTab, notify, state } from "../state.js";
import { syncViewportGeometry } from "./chrome.js";
import { createNewTab } from "./sidebar.js";
import { toast } from "./toast.js";

const ENGINES = [
  { id: "duckduckgo", label: "DDG" },
  { id: "google", label: "Google" },
  { id: "brave", label: "Brave" },
  { id: "startpage", label: "Startpage" },
  { id: "ecosia", label: "Ecosia" }
];

let lastDialSig = "";

function updateClock() {
  const clockEl = document.getElementById("newtab-clock");
  const dateEl = document.getElementById("newtab-date");
  if (!clockEl && !dateEl) return;
  const now = new Date();
  const loc = getLocaleTag();
  if (clockEl) {
    clockEl.textContent = now.toLocaleTimeString(loc, {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false
    });
  }
  if (dateEl) {
    dateEl.textContent = now.toLocaleDateString(loc, {
      weekday: "short",
      month: "short",
      day: "numeric"
    });
  }
}

export function openAddDialModal() {
  const modal = document.getElementById("dial-modal");
  const titleIn = document.getElementById("dial-title-input");
  const urlIn = document.getElementById("dial-url-input");
  state.dialModalOpen = true;
  modal?.classList.remove("hidden");
  if (titleIn) {
    titleIn.value = "";
    titleIn.focus();
  }
  if (urlIn) urlIn.value = "";
  syncViewportGeometry();
}

export function closeDialModal() {
  if (!state.dialModalOpen) return;
  state.dialModalOpen = false;
  document.getElementById("dial-modal")?.classList.add("hidden");
  notify();
  syncViewportGeometry();
}

export function renderNewTab() {
  const stage = document.getElementById("newtab-stage");
  const grid = document.getElementById("speed-dial-grid");
  const wsPill = document.getElementById("newtab-ws-pill");
  const focusBtn = document.getElementById("btn-globe-focus");
  const focusLabel = document.getElementById("globe-focus-label");
  const newsBtn = document.getElementById("btn-news-open");
  const engLabel = document.getElementById("engine-cycle-label");

  const active = getActiveTab();
  const showingWeb =
    state.snapshot.split.enabled ||
    (Boolean(active) && !active.is_newtab && !active.sleeping);
  stage?.classList.toggle("hidden", showingWeb || Boolean(state.activePanel));
  stage?.classList.toggle("globe-focus", Boolean(state.globeFocus));

  if (focusBtn) focusBtn.classList.toggle("active", Boolean(state.globeFocus));
  if (focusLabel) focusLabel.textContent = state.globeFocus ? t("show_start") : t("explore_globe");
  if (newsBtn) newsBtn.classList.toggle("active", Boolean(state.newsOpen));

  if (engLabel) {
    const cur = state.settings?.search_engine || "duckduckgo";
    const meta = ENGINES.find((e) => e.id === cur) || ENGINES[0];
    engLabel.textContent = meta.label;
  }

  if (wsPill) {
    const activeWs = (state.snapshot.workspaces || []).find(
      (w) => w.id === state.snapshot.active_workspace_id
    );
    const isPriv = Boolean(activeWs?.strict_ghost);
    wsPill.textContent = activeWs?.name?.toUpperCase() || t("private_badge");
    wsPill.classList.toggle("hidden", !isPriv);
  }

  const shieldTier = document.getElementById("nt-shield-tier");
  const shieldMeta = document.getElementById("nt-shield-meta");
  if (shieldTier && shieldMeta && state.settings) {
    const s = state.settings;
    const isApex = Boolean(s.ultra_anti_fingerprint && s.strict_https_only && s.jitless_mode && s.block_wasm);
    const isHard = Boolean(s.ultra_anti_fingerprint && s.strict_https_only);
    shieldTier.textContent = isApex ? "FORTRESS MAX" : isHard ? "MULLVAD+ HARDENED" : "STANDARD";
    const doh = (s.doh_provider || "mullvad_adblock").replace("_", " ").toUpperCase();
    const blk = state.snapshot?.blocked_requests || 0;
    shieldMeta.textContent = `DoH ${doh} · ${s.ultra_anti_fingerprint ? "Ultra Anti-FP" : "Anti-FP"} · ${blk} blocked`;
  }
  updateClock();

  if (!grid) return;
  const dials = state.quickTabs || [];
  const dialSig = JSON.stringify([
    getLanguage(),
    dials.map((d) => [d.title, d.url, d.host])
  ]);
  if (dialSig === lastDialSig) return;
  lastDialSig = dialSig;

  grid.innerHTML = "";

  dials.forEach((item, idx) => {
    const badge = createSiteLogoElement(item.host || item.url, item.title, "dial-logo");
    const card = el(
      "div",
      {
        class: "dial-card",
        title: item.url,
        style: `--i:${idx}`,
        onClick: () => createNewTab(item.url)
      },
      [
        badge,
        el("span", { class: "dial-name", text: item.title }),
        (() => {
          const dbtn = el("button", {
            type: "button",
            class: "dial-del",
            title: t("close"),
            onClick: async (e) => {
              e.stopPropagation();
              const next = (state.quickTabs || []).filter((_, i) => i !== idx);
              try {
                state.quickTabs = await invoke("quicktabs_save", { items: next });
                notify();
              } catch (err) {
                toast(formatError(err));
              }
            }
          });
          dbtn.innerHTML = `<svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;
          return dbtn;
        })()
      ]
    );
    grid.appendChild(card);
  });

  grid.appendChild(
    el(
      "button",
      {
        type: "button",
        class: "dial-card add-tile",
        style: `--i:${dials.length}`,
        title: t("add_site_title"),
        onClick: openAddDialModal
      },
      [
        (() => {
          const logo = el("span", { class: "dial-logo" });
          logo.innerHTML = `<span class="dial-add-plus"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg></span>`;
          return logo;
        })(),
        el("span", { class: "dial-name", text: t("add_site") })
      ]
    )
  );
}

export function bindNewTab(openPanel) {
  updateClock();
  setInterval(updateClock, 15000);


  const form = document.getElementById("newtab-search-form");
  const input = document.getElementById("newtab-search-input");
  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = input?.value.trim() || "";
    if (!q) return;
    input.value = "";
    await createNewTab(q);
  });

  document.getElementById("btn-engine-cycle")?.addEventListener("click", async () => {
    if (!state.settings) return;
    const cur = state.settings.search_engine || "duckduckgo";
    const idx = ENGINES.findIndex((e) => e.id === cur);
    const nextEng = ENGINES[(idx + 1) % ENGINES.length];
    try {
      state.settings = await invoke("settings_update", {
        next: { ...state.settings, search_engine: nextEng.id }
      });
      notify();
      toast(nextEng.label);
    } catch (err) {
      toast(formatError(err));
    }
  });

  document.getElementById("nt-shield-hud")?.addEventListener("click", () => openPanel("privacy"));
  document.getElementById("btn-globe-focus")?.addEventListener("click", () => {
    state.globeFocus = !state.globeFocus;
    notify();
  });


  window.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    const tag = (document.activeElement?.tagName || "").toUpperCase();
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    const active = getActiveTab();
    if ((!active || active.is_newtab) && !state.activePanel && !state.paletteOpen && !state.menuOpen) {
      e.preventDefault();
      if (state.globeFocus) {
        state.globeFocus = false;
        notify();
      }
      input?.focus();
    }
  });

  const modal = document.getElementById("dial-modal");
  const dialForm = document.getElementById("dial-form");
  const titleIn = document.getElementById("dial-title-input");
  const urlIn = document.getElementById("dial-url-input");

  document.getElementById("dial-cancel-btn")?.addEventListener("click", closeDialModal);
  modal?.addEventListener("click", (e) => {
    if (e.target === modal) closeDialModal();
  });

  dialForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const title = titleIn?.value.trim() || "";
    let rawUrl = urlIn?.value.trim() || "";
    if (!title || !rawUrl) return;
    if (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://")) {
      rawUrl = "https://" + rawUrl;
    }
    let host = "";
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        toast("Invalid URL");
        return;
      }
      host = parsed.hostname.replace(/^www\./, "");
    } catch (_) {
      toast("Invalid URL");
      return;
    }
    const next = [...(state.quickTabs || []), { title, url: rawUrl, host }];
    try {
      state.quickTabs = await invoke("quicktabs_save", { items: next });
      closeDialModal();
      notify();
      toast(t("saved_msg"));
    } catch (err) {
      toast(formatError(err));
    }
  });
}
