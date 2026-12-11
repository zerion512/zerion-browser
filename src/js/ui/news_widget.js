import { el } from "../core/format.js";
import { onLanguageChange, t } from "../core/i18n.js";
import { COUNTRY_SHAPES } from "../core/world_geo.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { flyGlobeToCountry, getAllGlobeCountries, getSelectedCountry } from "./globe_3d.js";
import { createNewTab } from "./sidebar.js";
import { toast } from "./toast.js";

const FEATURED_COUNTRIES = [
  { code: "DEU", label: "Germany" },
  { code: "USA", label: "USA" },
  { code: "GBR", label: "UK" },
  { code: "FRA", label: "France" },
  { code: "JPN", label: "Japan" },
  { code: "TUR", label: "Turkey" },
  { code: "ITA", label: "Italy" },
  { code: "ESP", label: "Spain" },
  { code: "CHE", label: "Switzerland" },
  { code: "AUT", label: "Austria" },
  { code: "POL", label: "Poland" },
  { code: "NLD", label: "Netherlands" },
  { code: "BRA", label: "Brazil" },
  { code: "AUS", label: "Australia" },
  { code: "CAN", label: "Canada" },
  { code: "IND", label: "India" },
  { code: "KOR", label: "South Korea" },
  { code: "UKR", label: "Ukraine" }
];

let currentCode = "USA";
let currentName = "United States";
let loadedOnce = false;
let newsReqSeq = 0;

export function setDefaultNewsCountry(code, name) {
  currentCode = (code || "USA").toUpperCase();
  currentName = name || "United States";
  const titleEl = document.getElementById("news-country-title");
  if (titleEl) titleEl.textContent = `${currentName} · ${t("daily_news")}`;
  const barEl = document.getElementById("country-shape-bar");
  if (barEl) {
    barEl.querySelectorAll(".country-chip-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.code === currentCode);
    });
  }
}

export function setNewsDrawerOpen(open) {
  state.newsOpen = Boolean(open);
  const drawer = document.getElementById("news-drawer");
  drawer?.classList.toggle("collapsed", !state.newsOpen);
  notify();
  if (state.newsOpen && !loadedOnce) {
    loadCountryNews(currentCode, currentName, false);
  }
}

export async function loadCountryNews(code, name = "", forceRefresh = false) {
  loadedOnce = true;
  const reqId = ++newsReqSeq;
  currentCode = (code || "USA").toUpperCase();
  const matched = getAllGlobeCountries().find((c) => c.code === currentCode);
  currentName = name || matched?.name || currentCode;

  const titleEl = document.getElementById("news-country-title");
  const listEl = document.getElementById("news-list");
  const barEl = document.getElementById("country-shape-bar");

  if (barEl) {
    barEl.querySelectorAll(".country-chip-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.code === currentCode);
    });
  }

  if (titleEl) {
    titleEl.textContent = `${currentName} · ${t("daily_news")}`;
  }

  if (listEl) {
    listEl.innerHTML = "";
    for (let s = 0; s < 5; s += 1) {
      listEl.appendChild(
        el("div", { class: "news-skeleton" }, [
          el("div", { class: "news-skel-line w90" }),
          el("div", { class: "news-skel-line w70" }),
          el("div", { class: "news-skel-line w45" })
        ])
      );
    }
  }

  try {
    const feed = await invoke("news_fetch_country", {
      countryCode: currentCode,
      countryName: currentName,
      forceRefresh
    });
    if (reqId !== newsReqSeq) return;
    if (titleEl) {
      titleEl.textContent = `${feed.country_name} · ${t("daily_news")}`;
    }
    if (!listEl) return;
    listEl.innerHTML = "";

    if (!feed.articles || feed.articles.length === 0) {
      listEl.appendChild(el("div", { class: "news-status", text: t("no_news") }));
      return;
    }

    feed.articles.forEach((art, idx) => {
      listEl.appendChild(
        el(
          "button",
          {
            type: "button",
            class: "news-item",
            style: `--i:${Math.min(idx, 10)}`,
            title: art.url,
            onClick: () => createNewTab(art.url)
          },
          [
            el("span", { class: "news-item-title", text: art.title }),
            el("span", {
              class: "news-item-meta",
              text: `${art.source}${art.published ? " · " + art.published : ""}`
            })
          ]
        )
      );
    });
  } catch (err) {
    if (reqId !== newsReqSeq) return;
    if (listEl) {
      listEl.innerHTML = "";
      listEl.appendChild(el("div", { class: "news-status", text: t("err_news") }));
    }
    toast(formatError(err));
  }
}

export function bindNewsWidget() {
  const barEl = document.getElementById("country-shape-bar");
  const searchIn = document.getElementById("news-country-search");
  const resultsEl = document.getElementById("news-country-results");

  if (barEl) {
    barEl.innerHTML = "";
    for (const item of FEATURED_COUNTRIES) {
      const svgPath = COUNTRY_SHAPES[item.code] || "";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `country-chip-btn${item.code === currentCode ? " active" : ""}`;
      btn.dataset.code = item.code;
      const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 36 28");
    svg.setAttribute("aria-hidden", "true");
    const pathEl = document.createElementNS(ns, "path");
    pathEl.setAttribute("d", svgPath);
    svg.appendChild(pathEl);
    btn.appendChild(svg);
    btn.appendChild(el("span", { text: item.label }));
      btn.addEventListener("click", () => {
        flyGlobeToCountry(item.code);
        loadCountryNews(item.code, item.label, false);
      });
      barEl.appendChild(btn);
    }
  }

  searchIn?.addEventListener("input", () => {
    const q = searchIn.value.trim().toLowerCase();
    if (!resultsEl) return;
    if (!q) {
      resultsEl.classList.add("hidden");
      resultsEl.innerHTML = "";
      return;
    }
    const matches = getAllGlobeCountries()
      .filter((c) => c.name.toLowerCase().includes(q) || c.code.toLowerCase().includes(q))
      .slice(0, 12);
    resultsEl.innerHTML = "";
    if (matches.length === 0) {
      resultsEl.classList.add("hidden");
      return;
    }
    for (const m of matches) {
      resultsEl.appendChild(
        el("button", {
          type: "button",
          class: "news-country-opt",
          text: `${m.name} (${m.code})`,
          onClick: () => {
            searchIn.value = "";
            resultsEl.classList.add("hidden");
            flyGlobeToCountry(m.code);
            loadCountryNews(m.code, m.name, false);
          }
        })
      );
    }
    resultsEl.classList.remove("hidden");
  });

  document.addEventListener("click", (e) => {
    if (resultsEl && !e.target.closest(".news-search-row")) {
      resultsEl.classList.add("hidden");
    }
  });

  document.getElementById("btn-news-refresh")?.addEventListener("click", () => {
    const cur = getSelectedCountry();
    loadCountryNews(cur.code || currentCode, cur.name || currentName, true);
  });

  document.getElementById("btn-news-open")?.addEventListener("click", () => {
    setNewsDrawerOpen(!state.newsOpen);
  });

  document.getElementById("btn-news-close")?.addEventListener("click", () => {
    setNewsDrawerOpen(false);
  });

  onLanguageChange(() => {
    const titleEl = document.getElementById("news-country-title");
    if (titleEl) titleEl.textContent = `${currentName} · ${t("daily_news")}`;
  });
}
