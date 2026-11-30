export const RADIANT_THEMES = [
  {
    id: "aurora",
    name: "Aurora",
    swatch: ["#38bdf8", "#8b5cf6", "#2dd4bf"],
    globe: {
      haloInner: "rgba(56, 189, 248, 0.24)",
      haloMid: "rgba(139, 92, 246, 0.12)",
      ocean0: "#192642",
      ocean1: "#0e1529",
      ocean2: "#070b16",
      oceanRim: "#294670",
      grid: "rgba(125, 211, 252, 0.085)",
      land: "#253352",
      landStroke: "rgba(147, 197, 253, 0.36)",
      hoverFill: "rgba(56, 189, 248, 0.74)",
      hoverStroke: "#e0f2fe",
      activeFill: "rgba(139, 92, 246, 0.88)",
      activeStroke: "#ffffff",
      pulse: "56, 189, 248",
      dot: "#e0f2fe",
      rim: "rgba(139, 92, 246, 0.38)",
      outerStroke: "rgba(56, 189, 248, 0.36)"
    }
  },
  {
    id: "solaris",
    name: "Solaris",
    swatch: ["#ff7e5f", "#f43f5e", "#fbbf24"],
    globe: {
      haloInner: "rgba(255, 126, 95, 0.24)",
      haloMid: "rgba(244, 63, 94, 0.11)",
      ocean0: "#341d26",
      ocean1: "#1d1016",
      ocean2: "#0d070a",
      oceanRim: "#5c2a36",
      grid: "rgba(253, 186, 116, 0.085)",
      land: "#4a2832",
      landStroke: "rgba(254, 205, 211, 0.34)",
      hoverFill: "rgba(255, 126, 95, 0.76)",
      hoverStroke: "#fff7ed",
      activeFill: "rgba(244, 63, 94, 0.88)",
      activeStroke: "#ffffff",
      pulse: "251, 191, 36",
      dot: "#fef3c7",
      rim: "rgba(255, 126, 95, 0.38)",
      outerStroke: "rgba(251, 146, 60, 0.36)"
    }
  },
  {
    id: "nebula",
    name: "Nebula",
    swatch: ["#a855f7", "#ec4899", "#6366f1"],
    globe: {
      haloInner: "rgba(168, 85, 247, 0.25)",
      haloMid: "rgba(236, 72, 153, 0.12)",
      ocean0: "#271842",
      ocean1: "#140d26",
      ocean2: "#090613",
      oceanRim: "#4b2875",
      grid: "rgba(216, 180, 254, 0.085)",
      land: "#38255c",
      landStroke: "rgba(244, 114, 182, 0.36)",
      hoverFill: "rgba(168, 85, 247, 0.76)",
      hoverStroke: "#fae8ff",
      activeFill: "rgba(236, 72, 153, 0.88)",
      activeStroke: "#ffffff",
      pulse: "236, 72, 153",
      dot: "#fdf2f8",
      rim: "rgba(236, 72, 153, 0.38)",
      outerStroke: "rgba(168, 85, 247, 0.38)"
    }
  },
  {
    id: "emerald",
    name: "Emerald",
    swatch: ["#10b981", "#14b8a6", "#06b6d4"],
    globe: {
      haloInner: "rgba(16, 185, 129, 0.24)",
      haloMid: "rgba(6, 182, 212, 0.11)",
      ocean0: "#11332c",
      ocean1: "#091d19",
      ocean2: "#040d0b",
      oceanRim: "#1d574b",
      grid: "rgba(110, 231, 183, 0.085)",
      land: "#1d453c",
      landStroke: "rgba(94, 234, 212, 0.36)",
      hoverFill: "rgba(16, 185, 129, 0.76)",
      hoverStroke: "#ecfdf5",
      activeFill: "rgba(6, 182, 212, 0.88)",
      activeStroke: "#ffffff",
      pulse: "20, 184, 166",
      dot: "#ccfbf1",
      rim: "rgba(16, 185, 129, 0.36)",
      outerStroke: "rgba(45, 212, 191, 0.36)"
    }
  },
  {
    id: "crimson",
    name: "Crimson",
    swatch: ["#ef4444", "#f97316", "#ec4899"],
    globe: {
      haloInner: "rgba(239, 68, 68, 0.24)",
      haloMid: "rgba(249, 115, 22, 0.11)",
      ocean0: "#36141a",
      ocean1: "#1d0a0e",
      ocean2: "#0d0406",
      oceanRim: "#61202b",
      grid: "rgba(252, 165, 165, 0.085)",
      land: "#4a1e26",
      landStroke: "rgba(253, 186, 116, 0.34)",
      hoverFill: "rgba(239, 68, 68, 0.76)",
      hoverStroke: "#fef2f2",
      activeFill: "rgba(249, 115, 22, 0.88)",
      activeStroke: "#ffffff",
      pulse: "249, 115, 22",
      dot: "#ffedd5",
      rim: "rgba(239, 68, 68, 0.38)",
      outerStroke: "rgba(249, 115, 22, 0.36)"
    }
  },
  {
    id: "obsidian",
    name: "Obsidian",
    swatch: ["#ffffff", "#e4e4e7", "#a1a1aa"],
    globe: {
      haloInner: "rgba(255, 255, 255, 0.18)",
      haloMid: "rgba(212, 212, 216, 0.07)",
      ocean0: "#25262e",
      ocean1: "#15161b",
      ocean2: "#0a0a0e",
      oceanRim: "#3f414d",
      grid: "rgba(255, 255, 255, 0.075)",
      land: "#383a46",
      landStroke: "rgba(255, 255, 255, 0.32)",
      hoverFill: "rgba(244, 244, 245, 0.76)",
      hoverStroke: "#ffffff",
      activeFill: "rgba(255, 255, 255, 0.92)",
      activeStroke: "#ffffff",
      pulse: "255, 255, 255",
      dot: "#ffffff",
      rim: "rgba(255, 255, 255, 0.32)",
      outerStroke: "rgba(255, 255, 255, 0.28)"
    }
  }
];

let currentThemeId = "obsidian";

export function getActiveThemeId() {
  return currentThemeId;
}

export function getThemeMeta(id) {
  return RADIANT_THEMES.find((t) => t.id === id) || RADIANT_THEMES[RADIANT_THEMES.length - 1];
}

export function getThemeGlobePalette() {
  return getThemeMeta(currentThemeId).globe;
}

export function applyTheme(id) {
  const meta = getThemeMeta(id);
  currentThemeId = meta.id;
  document.documentElement.setAttribute("data-theme", meta.id);
  try {
    localStorage.setItem("zerion_theme", meta.id);
  } catch (_) {}
  return meta;
}

export function initSavedTheme() {
  try {
    const saved = localStorage.getItem("zerion_theme");
    if (saved) {
      applyTheme(saved);
      return;
    }
  } catch (_) {}
  applyTheme("obsidian");
}
