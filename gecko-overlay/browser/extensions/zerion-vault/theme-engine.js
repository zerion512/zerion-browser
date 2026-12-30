// SPDX-License-Identifier: MIT
"use strict";

(() => {
  const PRESETS = {
    "zerion-dark": {
      preset: "zerion-dark",
      label: "Zerion Dark",
      mode: "dark",
      backdrop: "waves",
      bg1: "#2a3342",
      bg2: "#0d131d",
      bg3: "#05070b",
      accent: "#f1f5f9",
      blur: 10,
      tint: 14,
      shine: 88,
      refraction: 55,
      radius: 22,
      dim: 16,
      chromeCustom: false,
      chromeFrame: "#090d14",
      chromeToolbar: "#111622",
      chromeTab: "#1b2333",
      chromeText: "#f4f6fa"
    },
    "zerion-light": {
      preset: "zerion-light",
      label: "Zerion Light",
      mode: "light",
      backdrop: "waves",
      bg1: "#ffffff",
      bg2: "#cbd6e6",
      bg3: "#e8eef7",
      accent: "#0f172a",
      blur: 12,
      tint: 42,
      shine: 96,
      refraction: 45,
      radius: 22,
      dim: 0,
      chromeCustom: false,
      chromeFrame: "#dde4ef",
      chromeToolbar: "#eef2f9",
      chromeTab: "#ffffff",
      chromeText: "#0f172a"
    },
    "solar-glass": {
      preset: "solar-glass",
      label: "Solar Glass",
      mode: "dark",
      backdrop: "waves",
      bg1: "#e6b557",
      bg2: "#16425b",
      bg3: "#040d17",
      accent: "#f7c86a",
      blur: 8,
      tint: 14,
      shine: 94,
      refraction: 72,
      radius: 24,
      dim: 12,
      chromeCustom: true,
      chromeFrame: "#071522",
      chromeToolbar: "#0d2336",
      chromeTab: "#193a54",
      chromeText: "#f8fafc"
    },
    "liquid-ocean": {
      preset: "liquid-ocean",
      label: "Liquid Ocean",
      mode: "dark",
      backdrop: "split",
      bg1: "#3ab0c9",
      bg2: "#0a4c95",
      bg3: "#031144",
      accent: "#7ce6ff",
      blur: 7,
      tint: 13,
      shine: 96,
      refraction: 76,
      radius: 24,
      dim: 8,
      chromeCustom: true,
      chromeFrame: "#04133e",
      chromeToolbar: "#072059",
      chromeTab: "#0f3a84",
      chromeText: "#f8fafc"
    },
    "aurora": {
      preset: "aurora",
      label: "Aurora",
      mode: "dark",
      backdrop: "waves",
      bg1: "#7c5cff",
      bg2: "#1f93b8",
      bg3: "#0b0d24",
      accent: "#b5a6ff",
      blur: 10,
      tint: 14,
      shine: 90,
      refraction: 64,
      radius: 22,
      dim: 14,
      chromeCustom: true,
      chromeFrame: "#0b0e24",
      chromeToolbar: "#131736",
      chromeTab: "#212754",
      chromeText: "#f8fafc"
    },
    "rose-quartz": {
      preset: "rose-quartz",
      label: "Rose Quartz",
      mode: "light",
      backdrop: "waves",
      bg1: "#f9c6d8",
      bg2: "#d8dff2",
      bg3: "#f7f3f6",
      accent: "#9f3b62",
      blur: 11,
      tint: 40,
      shine: 96,
      refraction: 48,
      radius: 24,
      dim: 0,
      chromeCustom: true,
      chromeFrame: "#ebe4ec",
      chromeToolbar: "#f6f0f5",
      chromeTab: "#ffffff",
      chromeText: "#231924"
    },
    "ember": {
      preset: "ember",
      label: "Ember",
      mode: "dark",
      backdrop: "waves",
      bg1: "#e87a38",
      bg2: "#6b231b",
      bg3: "#12090a",
      accent: "#ffad70",
      blur: 9,
      tint: 14,
      shine: 92,
      refraction: 66,
      radius: 22,
      dim: 14,
      chromeCustom: true,
      chromeFrame: "#140a0a",
      chromeToolbar: "#241212",
      chromeTab: "#3b1d1b",
      chromeText: "#fff7f2"
    },
    "glacier": {
      preset: "glacier",
      label: "Glacier",
      mode: "light",
      backdrop: "split",
      bg1: "#8bc5e8",
      bg2: "#d4e6f5",
      bg3: "#f2f7fc",
      accent: "#0e4f78",
      blur: 10,
      tint: 38,
      shine: 96,
      refraction: 52,
      radius: 24,
      dim: 0,
      chromeCustom: true,
      chromeFrame: "#d8e6f2",
      chromeToolbar: "#eaf2f9",
      chromeTab: "#ffffff",
      chromeText: "#0e2235"
    }
  };

  const HEX_RE = /^#[0-9a-fA-F]{6}$/;

  function clamp(val, min, max, fallback) {
    const n = Number(val);
    if (!Number.isFinite(n)) {
      return fallback;
    }
    return Math.min(max, Math.max(min, n));
  }

  function safeHex(val, fallback) {
    return typeof val === "string" && HEX_RE.test(val) ? val : fallback;
  }

  function sanitizeTheme(raw) {
    const base = (raw && raw.preset && PRESETS[raw.preset]) ? PRESETS[raw.preset] : PRESETS["zerion-dark"];
    const src = raw && typeof raw === "object" ? raw : {};
    const mode = src.mode === "light" ? "light" : "dark";
    const allowedBackdrops = new Set(["waves", "split", "orbs", "solid", "image"]);
    const backdrop = allowedBackdrops.has(src.backdrop) ? src.backdrop : base.backdrop;
    return {
      preset: typeof src.preset === "string" ? src.preset : base.preset,
      mode,
      backdrop,
      bg1: safeHex(src.bg1, base.bg1),
      bg2: safeHex(src.bg2, base.bg2),
      bg3: safeHex(src.bg3, base.bg3),
      accent: safeHex(src.accent, base.accent),
      blur: clamp(src.blur, 0, 36, base.blur),
      tint: clamp(src.tint, 0, 65, base.tint),
      shine: clamp(src.shine, 0, 100, base.shine),
      refraction: clamp(src.refraction, 0, 100, base.refraction),
      radius: clamp(src.radius, 6, 32, base.radius),
      dim: clamp(src.dim, 0, 75, base.dim),
      chromeCustom: Boolean(src.chromeCustom),
      chromeFrame: safeHex(src.chromeFrame, base.chromeFrame),
      chromeToolbar: safeHex(src.chromeToolbar, base.chromeToolbar),
      chromeTab: safeHex(src.chromeTab, base.chromeTab),
      chromeText: safeHex(src.chromeText, base.chromeText)
    };
  }

  function hexToRgb(hex) {
    const clean = safeHex(hex, "#0f172a").slice(1);
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16)
    ];
  }

  function rgba(hex, alpha) {
    const [r, g, b] = hexToRgb(hex);
    return `rgba(${r}, ${g}, ${b}, ${Number(alpha).toFixed(3)})`;
  }

  function ensureSvgDefs(cfg) {
    const scale = Math.round((cfg.refraction / 100) * 24);
    let svg = document.getElementById("zerion-lg-svg-defs");
    if (!svg) {
      svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.id = "zerion-lg-svg-defs";
      svg.setAttribute("width", "0");
      svg.setAttribute("height", "0");
      svg.style.cssText = "position:absolute;pointer-events:none;width:0;height:0;";
      const defs = document.createElementNS("http://www.w3.org/2000/svg", "defs");
      const filter = document.createElementNS("http://www.w3.org/2000/svg", "filter");
      filter.id = "zerion-lg-refract";
      filter.setAttribute("x", "-10%");
      filter.setAttribute("y", "-10%");
      filter.setAttribute("width", "120%");
      filter.setAttribute("height", "120%");
      filter.setAttribute("color-interpolation-filters", "sRGB");
      const turb = document.createElementNS("http://www.w3.org/2000/svg", "feTurbulence");
      turb.setAttribute("type", "fractalNoise");
      turb.setAttribute("baseFrequency", "0.011 0.011");
      turb.setAttribute("numOctaves", "2");
      turb.setAttribute("seed", "7");
      turb.setAttribute("result", "noise");
      const gblur = document.createElementNS("http://www.w3.org/2000/svg", "feGaussianBlur");
      gblur.setAttribute("in", "noise");
      gblur.setAttribute("stdDeviation", "2.4");
      gblur.setAttribute("result", "smooth");
      const disp = document.createElementNS("http://www.w3.org/2000/svg", "feDisplacementMap");
      disp.id = "zerion-lg-disp";
      disp.setAttribute("in", "SourceGraphic");
      disp.setAttribute("in2", "smooth");
      disp.setAttribute("scale", String(scale));
      disp.setAttribute("xChannelSelector", "R");
      disp.setAttribute("yChannelSelector", "G");
      filter.appendChild(turb);
      filter.appendChild(gblur);
      filter.appendChild(disp);
      defs.appendChild(filter);
      svg.appendChild(defs);
      (document.body || document.documentElement).prepend(svg);
    } else {
      const disp = document.getElementById("zerion-lg-disp");
      if (disp) {
        disp.setAttribute("scale", String(scale));
      }
    }
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  const SAFE_IMG_DATA_RE = /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/;

  function buildBackdropNode(cfg, bgDataUrl) {
    const wrap = document.createElement("div");
    wrap.id = "zerion-theme-backdrop";
    wrap.setAttribute("aria-hidden", "true");
    wrap.style.cssText = "position:fixed;inset:0;z-index:0;overflow:hidden;pointer-events:none;background:" + cfg.bg3 + ";";

    if (cfg.backdrop === "image" && bgDataUrl && SAFE_IMG_DATA_RE.test(bgDataUrl)) {
      const img = document.createElement("div");
      img.style.cssText = `position:absolute;inset:0;background-image:url("${bgDataUrl}");background-size:cover;background-position:center;`;
      wrap.appendChild(img);
    } else if (cfg.backdrop === "solid") {
      wrap.style.background = `linear-gradient(155deg, ${cfg.bg1} 0%, ${cfg.bg2} 55%, ${cfg.bg3} 100%)`;
    } else if (cfg.backdrop === "orbs") {
      wrap.style.background =
        `radial-gradient(62% 58% at 24% 26%, ${cfg.bg1} 0%, transparent 68%),` +
        `radial-gradient(58% 54% at 78% 72%, ${cfg.bg2} 0%, transparent 70%),` +
        `radial-gradient(50% 45% at 58% 18%, ${rgba(cfg.accent, 0.34)} 0%, transparent 66%),` +
        cfg.bg3;
    } else if (cfg.backdrop === "split") {
      const s = svgEl("svg", { viewBox: "0 0 1000 600", preserveAspectRatio: "none" });
      s.style.cssText = "position:absolute;inset:0;width:100%;height:100%;";
      const defs = svgEl("defs");
      const gl = svgEl("linearGradient", { id: "zt-sl", x1: "0", y1: "0", x2: "0.9", y2: "1" });
      gl.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg1 }));
      gl.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg2 }));
      const gr = svgEl("linearGradient", { id: "zt-sr", x1: "0", y1: "0", x2: "1", y2: "1" });
      gr.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg3 }));
      gr.appendChild(svgEl("stop", { offset: "72%", "stop-color": cfg.bg2 }));
      gr.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg1 }));
      defs.appendChild(gl);
      defs.appendChild(gr);
      s.appendChild(defs);
      s.appendChild(svgEl("rect", { x: "0", y: "0", width: "500", height: "600", fill: "url(#zt-sl)" }));
      s.appendChild(svgEl("rect", { x: "500", y: "0", width: "500", height: "600", fill: "url(#zt-sr)" }));
      wrap.appendChild(s);
    } else {
      const s = svgEl("svg", { viewBox: "0 0 1000 600", preserveAspectRatio: "none" });
      s.style.cssText = "position:absolute;inset:0;width:100%;height:100%;";
      const defs = svgEl("defs");
      const gMain = svgEl("linearGradient", { id: "zt-wm", x1: "0", y1: "0", x2: "1", y2: "1" });
      gMain.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg2 }));
      gMain.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg3 }));
      const gArc = svgEl("radialGradient", { id: "zt-wa", cx: "46%", cy: "24%", r: "64%" });
      gArc.appendChild(svgEl("stop", { offset: "0%", "stop-color": cfg.bg1 }));
      gArc.appendChild(svgEl("stop", { offset: "46%", "stop-color": cfg.bg2 }));
      gArc.appendChild(svgEl("stop", { offset: "100%", "stop-color": cfg.bg3 }));
      defs.appendChild(gMain);
      defs.appendChild(gArc);
      s.appendChild(defs);
      s.appendChild(svgEl("rect", { width: "1000", height: "600", fill: "url(#zt-wm)" }));
      s.appendChild(svgEl("circle", { cx: "360", cy: "110", r: "480", fill: "url(#zt-wa)" }));
      s.appendChild(svgEl("path", { d: "M390,600 C435,345 640,210 1000,175 L1000,600 Z", fill: cfg.bg3 }));
      s.appendChild(svgEl("path", { d: "M0,455 C240,395 450,490 690,600 L0,600 Z", fill: cfg.bg2, opacity: "0.42" }));
      wrap.appendChild(s);
    }

    if (cfg.dim > 0) {
      const dim = document.createElement("div");
      const dimColor = cfg.mode === "light" ? `rgba(255,255,255,${(cfg.dim / 100).toFixed(2)})` : `rgba(3,6,12,${(cfg.dim / 100).toFixed(2)})`;
      dim.style.cssText = `position:absolute;inset:0;background:${dimColor};`;
      wrap.appendChild(dim);
    }
    return wrap;
  }

  function applyThemeToDocument(rawCfg, bgDataUrl = "") {
    const cfg = sanitizeTheme(rawCfg);
    const root = document.documentElement;
    const isLight = cfg.mode === "light";
    const s = cfg.shine / 100;
    const t = cfg.tint / 100;
    const useRefract = cfg.refraction > 0;

    root.dataset.zerionMode = cfg.mode;
    root.style.setProperty("--lg-blur", cfg.blur + "px");
    root.style.setProperty("--lg-radius", cfg.radius + "px");
    root.style.setProperty("--lg-accent", cfg.accent);
    root.style.setProperty("--lg-bg1", cfg.bg1);
    root.style.setProperty("--lg-bg2", cfg.bg2);
    root.style.setProperty("--lg-bg3", cfg.bg3);
    root.style.setProperty("--lg-fg", isLight ? "#0f172a" : "#ffffff");
    root.style.setProperty("--lg-fg-soft", isLight ? "rgba(15, 23, 42, 0.82)" : "rgba(255, 255, 255, 0.86)");
    root.style.setProperty("--lg-muted", isLight ? "rgba(15, 23, 42, 0.60)" : "rgba(255, 255, 255, 0.66)");
    root.style.setProperty("--lg-fill-top", isLight ? rgba("#ffffff", Math.min(0.88, t + 0.24)) : rgba("#ffffff", Math.min(0.45, t + 0.08)));
    root.style.setProperty("--lg-fill-mid", isLight ? rgba("#ffffff", Math.max(0.22, t * 0.72)) : rgba("#ffffff", Math.max(0.03, t * 0.42)));
    root.style.setProperty("--lg-fill-bot", isLight ? rgba("#eef3fa", Math.min(0.75, t + 0.14)) : rgba("#ffffff", Math.min(0.30, t * 0.82)));
    root.style.setProperty("--lg-fill-hover", isLight ? rgba("#ffffff", Math.min(0.92, t + 0.30)) : rgba("#ffffff", Math.min(0.42, t + 0.11)));
    root.style.setProperty("--lg-rim-a", rgba("#ffffff", Math.min(1, s * (isLight ? 1.0 : 0.96))));
    root.style.setProperty("--lg-rim-b", rgba("#ffffff", Math.min(0.9, s * (isLight ? 0.50 : 0.24))));
    root.style.setProperty("--lg-rim-c", rgba("#ffffff", Math.min(0.4, s * (isLight ? 0.22 : 0.06))));
    root.style.setProperty("--lg-rim-d", rgba("#ffffff", Math.min(0.92, s * (isLight ? 0.75 : 0.60))));
    root.style.setProperty("--lg-in-top", rgba("#ffffff", Math.min(0.95, s * (isLight ? 0.95 : 0.56))));
    root.style.setProperty("--lg-in-bot", rgba("#ffffff", Math.min(0.65, s * (isLight ? 0.55 : 0.26))));
    root.style.setProperty("--lg-in-side", rgba("#ffffff", Math.min(0.45, s * (isLight ? 0.35 : 0.18))));
    root.style.setProperty("--lg-shadow", isLight ? "0 14px 36px rgba(15, 23, 42, 0.13)" : "0 16px 42px rgba(0, 0, 0, 0.36)");
    root.style.setProperty("--lg-shadow-sm", isLight ? "0 8px 22px rgba(15, 23, 42, 0.10)" : "0 8px 24px rgba(0, 0, 0, 0.28)");
    root.style.setProperty("--lg-input-bg", isLight ? rgba("#ffffff", 0.45) : rgba("#000000", 0.24));
    root.style.setProperty("--lg-switch-off", isLight ? rgba("#0f172a", 0.16) : rgba("#ffffff", 0.14));
    root.style.setProperty("--lg-switch-on", isLight ? rgba(cfg.accent, 0.85) : rgba(cfg.accent, 0.52));
    root.style.setProperty("--lg-danger", isLight ? "#b91c1c" : "#fecaca");
    root.style.setProperty("--lg-danger-bg", isLight ? "rgba(220, 38, 38, 0.18)" : "rgba(239, 68, 68, 0.22)");
    root.style.setProperty("--lg-danger-rim", isLight ? "rgba(220, 38, 38, 0.42)" : "rgba(252, 165, 165, 0.55)");
    root.style.setProperty(
      "--lg-backdrop-filter",
      (useRefract ? "url(#zerion-lg-refract) " : "") + `blur(${cfg.blur}px) saturate(175%) brightness(${isLight ? 1.04 : 1.07})`
    );

    if (document.body) {
      ensureSvgDefs(cfg);
      const old = document.getElementById("zerion-theme-backdrop");
      const next = buildBackdropNode(cfg, bgDataUrl);
      if (old) {
        old.replaceWith(next);
      } else {
        document.body.prepend(next);
      }
    }
    return cfg;
  }

  function buildChromeThemeObject(rawCfg) {
    const cfg = sanitizeTheme(rawCfg);
    const isLight = cfg.mode === "light";
    const frame = cfg.chromeCustom ? cfg.chromeFrame : (isLight ? "#dde4ef" : "#090d14");
    const toolbar = cfg.chromeCustom ? cfg.chromeToolbar : (isLight ? "#eef2f9" : "#111622");
    const tab = cfg.chromeCustom ? cfg.chromeTab : (isLight ? "#ffffff" : "#1b2333");
    const text = cfg.chromeCustom ? cfg.chromeText : (isLight ? "#0f172a" : "#f4f6fa");
    return {
      properties: {
        color_scheme: isLight ? "light" : "dark",
        content_color_scheme: isLight ? "light" : "dark"
      },
      colors: {
        frame,
        frame_inactive: frame,
        tab_background_text: rgba(text, 0.62),
        tab_selected: tab,
        tab_text: text,
        tab_line: rgba(cfg.accent, 0.55),
        tab_loading: cfg.accent,
        toolbar,
        toolbar_text: text,
        toolbar_field: isLight ? "rgba(255, 255, 255, 0.72)" : "rgba(255, 255, 255, 0.08)",
        toolbar_field_text: text,
        toolbar_field_border: isLight ? "rgba(15, 23, 42, 0.14)" : "rgba(255, 255, 255, 0.16)",
        toolbar_field_border_focus: rgba(cfg.accent, 0.65),
        toolbar_field_focus: isLight ? "#ffffff" : tab,
        toolbar_field_highlight: rgba(cfg.accent, 0.25),
        toolbar_field_highlight_text: text,
        toolbar_top_separator: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.08)",
        toolbar_bottom_separator: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.08)",
        toolbar_vertical_separator: isLight ? "rgba(15, 23, 42, 0.10)" : "rgba(255, 255, 255, 0.12)",
        button_background_hover: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.11)",
        button_background_active: isLight ? "rgba(15, 23, 42, 0.14)" : "rgba(255, 255, 255, 0.18)",
        popup: toolbar,
        popup_text: text,
        popup_border: isLight ? "rgba(15, 23, 42, 0.14)" : "rgba(255, 255, 255, 0.16)",
        popup_highlight: rgba(cfg.accent, 0.18),
        popup_highlight_text: text,
        sidebar: frame,
        sidebar_text: text,
        sidebar_border: isLight ? "rgba(15, 23, 42, 0.10)" : "rgba(255, 255, 255, 0.10)",
        sidebar_highlight: tab,
        sidebar_highlight_text: text,
        ntp_background: cfg.bg3,
        ntp_text: text,
        ntp_card_background: tab,
        icons: rgba(text, 0.78),
        icons_attention: cfg.accent
      }
    };
  }

  async function syncFromBackground() {
    if (typeof browser === "undefined" || !browser.runtime || !browser.runtime.sendMessage) {
      return applyThemeToDocument(PRESETS["zerion-dark"], "");
    }
    try {
      const res = await browser.runtime.sendMessage({ type: "theme_get" });
      if (res && res.ok && res.data) {
        return applyThemeToDocument(res.data.config || PRESETS["zerion-dark"], res.data.bgData || "");
      }
    } catch (_) {}
    return applyThemeToDocument(PRESETS["zerion-dark"], "");
  }

  if (typeof browser !== "undefined" && browser.runtime && browser.runtime.onMessage) {
    browser.runtime.onMessage.addListener((msg) => {
      if (msg && msg.type === "zerion_theme_broadcast") {
        applyThemeToDocument(msg.config || PRESETS["zerion-dark"], msg.bgData || "");
      }
    });
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      syncFromBackground();
    }
  });
  window.addEventListener("focus", () => {
    syncFromBackground();
  });

  window.ZerionTheme = {
    PRESETS,
    sanitizeTheme,
    applyThemeToDocument,
    buildChromeThemeObject,
    buildBackdropNode,
    ensureSvgDefs,
    syncFromBackground,
    rgba
  };

  if (document.body) {
    applyThemeToDocument(PRESETS["zerion-dark"], "");
  }
  syncFromBackground();
})();
