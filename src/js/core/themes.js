export const RADIANT_THEMES = [
  {
    id: "obsidian",
    name: "Obsidian",
    swatch: ["#0b0c0f", "#181a20", "#e4e4e7"],
    globe: {
      haloInner: "rgba(228, 228, 231, 0.12)",
      haloMid: "rgba(161, 161, 170, 0.04)",
      ocean0: "#1c1f28",
      ocean1: "#12141b",
      ocean2: "#0a0c10",
      oceanRim: "#343947",
      grid: "rgba(255, 255, 255, 0.085)",
      land: "#2d3240",
      landStroke: "rgba(228, 228, 231, 0.34)",
      hoverFill: "rgba(228, 228, 231, 0.65)",
      hoverStroke: "#f4f4f5",
      activeFill: "rgba(244, 244, 245, 0.88)",
      activeStroke: "#ffffff",
      pulse: "228, 228, 231",
      dot: "#f4f4f5",
      rim: "rgba(255, 255, 255, 0.22)",
      outerStroke: "rgba(255, 255, 255, 0.22)"
    }
  },
  {
    id: "aurora",
    name: "Slate",
    swatch: ["#0d1117", "#1c2430", "#93b4dc"],
    globe: {
      haloInner: "rgba(147, 180, 220, 0.14)",
      haloMid: "rgba(100, 130, 170, 0.05)",
      ocean0: "#192232",
      ocean1: "#101622",
      ocean2: "#090d14",
      oceanRim: "#30415a",
      grid: "rgba(147, 180, 220, 0.08)",
      land: "#28354a",
      landStroke: "rgba(147, 180, 220, 0.34)",
      hoverFill: "rgba(147, 180, 220, 0.68)",
      hoverStroke: "#e2edf8",
      activeFill: "rgba(147, 180, 220, 0.88)",
      activeStroke: "#ffffff",
      pulse: "147, 180, 220",
      dot: "#e2edf8",
      rim: "rgba(147, 180, 220, 0.26)",
      outerStroke: "rgba(147, 180, 220, 0.24)"
    }
  },
  {
    id: "emerald",
    name: "Pine",
    swatch: ["#0b100e", "#16211d", "#74b89c"],
    globe: {
      haloInner: "rgba(116, 184, 156, 0.14)",
      haloMid: "rgba(80, 135, 112, 0.05)",
      ocean0: "#152620",
      ocean1: "#0d1814",
      ocean2: "#070f0c",
      oceanRim: "#28463b",
      grid: "rgba(116, 184, 156, 0.08)",
      land: "#223b32",
      landStroke: "rgba(116, 184, 156, 0.34)",
      hoverFill: "rgba(116, 184, 156, 0.66)",
      hoverStroke: "#e6f5ee",
      activeFill: "rgba(116, 184, 156, 0.88)",
      activeStroke: "#ffffff",
      pulse: "116, 184, 156",
      dot: "#e6f5ee",
      rim: "rgba(116, 184, 156, 0.24)",
      outerStroke: "rgba(116, 184, 156, 0.22)"
    }
  },
  {
    id: "solaris",
    name: "Sand",
    swatch: ["#110f0d", "#211d18", "#d4b08c"],
    globe: {
      haloInner: "rgba(212, 176, 140, 0.14)",
      haloMid: "rgba(160, 128, 96, 0.05)",
      ocean0: "#241f19",
      ocean1: "#171410",
      ocean2: "#0d0b09",
      oceanRim: "#453b30",
      grid: "rgba(212, 176, 140, 0.08)",
      land: "#382f27",
      landStroke: "rgba(212, 176, 140, 0.34)",
      hoverFill: "rgba(212, 176, 140, 0.66)",
      hoverStroke: "#f6efe7",
      activeFill: "rgba(212, 176, 140, 0.88)",
      activeStroke: "#ffffff",
      pulse: "212, 176, 140",
      dot: "#f6efe7",
      rim: "rgba(212, 176, 140, 0.24)",
      outerStroke: "rgba(212, 176, 140, 0.22)"
    }
  },
  {
    id: "nebula",
    name: "Dusk",
    swatch: ["#0e0d12", "#1c1a26", "#a79ec8"],
    globe: {
      haloInner: "rgba(167, 158, 200, 0.14)",
      haloMid: "rgba(120, 112, 155, 0.05)",
      ocean0: "#1f1d2c",
      ocean1: "#14121d",
      ocean2: "#0b0a10",
      oceanRim: "#3c3752",
      grid: "rgba(167, 158, 200, 0.08)",
      land: "#302c42",
      landStroke: "rgba(167, 158, 200, 0.34)",
      hoverFill: "rgba(167, 158, 200, 0.66)",
      hoverStroke: "#efedf7",
      activeFill: "rgba(167, 158, 200, 0.88)",
      activeStroke: "#ffffff",
      pulse: "167, 158, 200",
      dot: "#efedf7",
      rim: "rgba(167, 158, 200, 0.24)",
      outerStroke: "rgba(167, 158, 200, 0.22)"
    }
  },
  {
    id: "crimson",
    name: "Oxblood",
    swatch: ["#110c0d", "#22171a", "#c98a93"],
    globe: {
      haloInner: "rgba(201, 138, 147, 0.14)",
      haloMid: "rgba(150, 96, 105, 0.05)",
      ocean0: "#26191d",
      ocean1: "#181012",
      ocean2: "#0d0809",
      oceanRim: "#492e35",
      grid: "rgba(201, 138, 147, 0.08)",
      land: "#3b252b",
      landStroke: "rgba(201, 138, 147, 0.34)",
      hoverFill: "rgba(201, 138, 147, 0.66)",
      hoverStroke: "#f8ecee",
      activeFill: "rgba(201, 138, 147, 0.88)",
      activeStroke: "#ffffff",
      pulse: "201, 138, 147",
      dot: "#f8ecee",
      rim: "rgba(201, 138, 147, 0.24)",
      outerStroke: "rgba(201, 138, 147, 0.22)"
    }
  }
];

const STORAGE_KEY = "zerion_theme";
let activeThemeId = "obsidian";
const themeListeners = new Set();

export function getActiveThemeId() {
  return activeThemeId;
}

export function getThemeMeta(id) {
  return RADIANT_THEMES.find((t) => t.id === id) || RADIANT_THEMES[0];
}

export function getActiveTheme() {
  return getThemeMeta(activeThemeId);
}

export function getThemeGlobePalette() {
  return getThemeMeta(activeThemeId).globe;
}

export function onThemeChange(fn) {
  themeListeners.add(fn);
  return () => themeListeners.delete(fn);
}

export function applyTheme(id, persistLocal = true) {
  const found = getThemeMeta(id);
  activeThemeId = found.id;
  document.documentElement.setAttribute("data-theme", found.id);
  if (persistLocal) {
    try {
      localStorage.setItem(STORAGE_KEY, found.id);
    } catch (_) {}
  }
  for (const fn of themeListeners) {
    try {
      fn(found);
    } catch (_) {}
  }
  return found;
}

export function initSavedTheme() {
  let saved = "obsidian";
  try {
    saved = localStorage.getItem(STORAGE_KEY) || "obsidian";
  } catch (_) {}
  return applyTheme(saved, false);
}
