import { getActiveTheme, getThemeGlobePalette, onThemeChange } from "../core/themes.js";
import { WORLD_COUNTRIES } from "../core/world_geo.js";
import { getActiveTab, state, subscribe } from "../state.js";

const DEG2RAD = Math.PI / 180;
const RAD2DEG = 180 / Math.PI;

const PREPARED_COUNTRIES = WORLD_COUNTRIES.map((country) => {
  let minLon = 180;
  let maxLon = -180;
  let minLat = 90;
  let maxLat = -90;

  const rings3d = country.r.map((flat) => {
    const pts = [];
    for (let i = 0; i < flat.length; i += 2) {
      const lon = flat[i];
      const lat = flat[i + 1];
      if (lon < minLon) minLon = lon;
      if (lon > maxLon) maxLon = lon;
      if (lat < minLat) minLat = lat;
      if (lat > maxLat) maxLat = lat;
      const latR = lat * DEG2RAD;
      const lonR = lon * DEG2RAD;
      const cl = Math.cos(latR);
      pts.push({
        lon,
        lat,
        x: cl * Math.sin(lonR),
        y: -Math.sin(latR),
        z: cl * Math.cos(lonR)
      });
    }
    return pts;
  });

  const cLonR = country.p[0] * DEG2RAD;
  const cLatR = country.p[1] * DEG2RAD;
  const cCl = Math.cos(cLatR);

  return {
    code: country.c,
    name: country.n,
    area: country.a,
    lon: country.p[0],
    lat: country.p[1],
    cx: cCl * Math.sin(cLonR),
    cy: -Math.sin(cLatR),
    cz: cCl * Math.cos(cLonR),
    bbox: { minLon, maxLon, minLat, maxLat },
    rings: rings3d
  };
});

const COUNTRY_BY_CODE = new Map(PREPARED_COUNTRIES.map((c) => [c.code, c]));

const PRIORITY_LABELS = new Set([
  "DEU", "USA", "GBR", "FRA", "JPN", "TUR", "ITA", "ESP", "BRA", "AUS",
  "CAN", "IND", "CHE", "POL", "NLD", "KOR", "UKR", "AUT", "MEX", "ARG",
  "ZAF", "EGY", "SAU", "SWE", "NOR", "CHN", "RUS", "IDN"
]);

let rafId = null;
let targetRotY = null;
let targetRotX = null;
let selectedCode = "USA";
let hoveredCode = null;
let onCountrySelectCb = null;

function pointInRing(lon, lat, ring) {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const xi = ring[i].lon;
    const yi = ring[i].lat;
    const xj = ring[j].lon;
    const yj = ring[j].lat;
    if (Math.abs(xi - xj) > 180) continue;
    const intersect =
      yi > lat !== yj > lat &&
      lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-12) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function findCountryAtLonLat(lon, lat) {
  let fallback = null;
  let bestDist = 4.2;

  for (let i = 0; i < PREPARED_COUNTRIES.length; i += 1) {
    const c = PREPARED_COUNTRIES[i];
    if (lat < c.bbox.minLat - 0.8 || lat > c.bbox.maxLat + 0.8) continue;
    if (lon < c.bbox.minLon - 0.8 || lon > c.bbox.maxLon + 0.8) continue;
    for (let r = 0; r < c.rings.length; r += 1) {
      if (pointInRing(lon, lat, c.rings[r])) {
        return c;
      }
    }
    const d = Math.hypot(lon - c.lon, lat - c.lat);
    if (d < bestDist) {
      bestDist = d;
      fallback = c;
    }
  }
  return fallback;
}

export function getAllGlobeCountries() {
  return PREPARED_COUNTRIES;
}

export function getSelectedCountry() {
  return COUNTRY_BY_CODE.get(selectedCode) || { code: "USA", name: "United States" };
}

export function flyGlobeToCountry(code) {
  const norm = (code || "USA").toUpperCase();
  const match = COUNTRY_BY_CODE.get(norm);
  selectedCode = match ? match.code : norm;
  if (!match) return;
  const hoverBadge = document.getElementById("globe-hover-badge");
  if (hoverBadge) hoverBadge.textContent = match.name;
  targetRotY = -match.lon * DEG2RAD;
  targetRotX = Math.max(-1.18, Math.min(1.18, match.lat * DEG2RAD));
}

export function startGlobeBackground(onCountrySelect) {
  onCountrySelectCb = onCountrySelect;
  const canvas = document.getElementById("globe-canvas");
  const stage = document.getElementById("newtab-stage");
  const hoverBadge = document.getElementById("globe-hover-badge");
  if (!canvas || !stage) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let cachedHeroBottom = 0;
  let lastDpr = 0;
  let rotY = -10.7 * DEG2RAD;
  let rotX = 48.0 * DEG2RAD;
  let velY = 0.00028;
  let velX = 0;
  let zoomScale = 1.0;
  let curCx = 0;
  let curCy = 0;
  let curRad = 220;
  let geoReady = false;
  let dragging = false;
  let movedDist = 0;
  let lastX = 0;
  let lastY = 0;

  const isGlobeActive = () => {
    if (document.hidden || state.activePanel) return false;
    if (state.snapshot?.split?.enabled) return false;
    const active = getActiveTab();
    return !active || active.is_newtab || active.sleeping;
  };

  let lastFrameTs = 0;

  const syncCanvasSize = () => {
    const parent = canvas.parentElement;
    if (!parent) return false;
    const w = parent.clientWidth;
    const h = parent.clientHeight;
    if (w <= 0 || h <= 0) return false;
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const targetW = Math.max(1, Math.floor(w * dpr));
    const targetH = Math.max(1, Math.floor(h * dpr));
    if (w !== width || h !== height || dpr !== lastDpr || canvas.width !== targetW || canvas.height !== targetH) {
      width = w;
      height = h;
      lastDpr = dpr;
      canvas.width = targetW;
      canvas.height = targetH;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const heroEl = document.getElementById("newtab-hero");
      if (heroEl) {
        const hr = heroEl.getBoundingClientRect();
        const cr = canvas.getBoundingClientRect();
        cachedHeroBottom = hr.bottom - cr.top + 12;
      }
    }
    return true;
  };

  const ensureGlobeLoop = () => {
    if (!isGlobeActive()) return;
    syncCanvasSize();
    if (!rafId) {
      rafId = requestAnimationFrame(drawFrame);
    }
  };

  const resize = () => {
    if (syncCanvasSize()) {
      ensureGlobeLoop();
    }
  };

  const desiredGeometry = () => {
    const newsOpen = Boolean(state.newsOpen);
    const focus = Boolean(state.globeFocus);
    const usableW = newsOpen ? Math.max(420, width - 352) : width;
    const cxPos = usableW * 0.5;
    const cyPos = focus ? height * 0.49 : height * 0.72;
    const baseRad = focus
      ? Math.min(usableW * 0.37, height * 0.42)
      : Math.min(usableW * 0.34, height * 0.44);
    const radius = Math.max(150, baseRad) * zoomScale;
    return { cxPos, cyPos, radius };
  };

  const project = (x, y, z, cosY, sinY, cosX, sinX) => {
    const x1 = x * cosY + z * sinY;
    const z1 = -x * sinY + z * cosY;
    const y2 = y * cosX + z1 * sinX;
    const z2 = -y * sinX + z1 * cosX;
    return { x: x1, y: y2, z: z2 };
  };

  const screenToCountry = (clientX, clientY) => {
    const rect = canvas.getBoundingClientRect();
    const mx = clientX - rect.left;
    const my = clientY - rect.top;
    const nx = (mx - curCx) / curRad;
    const ny = (my - curCy) / curRad;
    const r2 = nx * nx + ny * ny;
    if (r2 > 1) return null;

    const nz = Math.sqrt(Math.max(0, 1 - r2));
    const cosY = Math.cos(rotY);
    const sinY = Math.sin(rotY);
    const cosX = Math.cos(rotX);
    const sinX = Math.sin(rotX);

    const y1 = ny * cosX - nz * sinX;
    const z1 = ny * sinX + nz * cosX;
    const x0 = nx * cosY - z1 * sinY;
    const z0 = nx * sinY + z1 * cosY;

    const lat = Math.asin(Math.max(-1, Math.min(1, -y1))) * RAD2DEG;
    const lon = Math.atan2(x0, z0) * RAD2DEG;
    return findCountryAtLonLat(lon, lat);
  };

  const isInteractiveOverlay = (target) =>
    Boolean(target?.closest("input, button, form, .dial-card, .news-drawer, .globe-pill-bar"));

  stage.addEventListener("pointerdown", (e) => {
    if (isInteractiveOverlay(e.target)) return;
    dragging = true;
    movedDist = 0;
    targetRotY = null;
    targetRotX = null;
    lastX = e.clientX;
    lastY = e.clientY;
    stage.classList.add("grabbing");
    try { stage.setPointerCapture(e.pointerId); } catch (_) {}
  });

  stage.addEventListener("pointermove", (e) => {
    if (dragging) {
      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      movedDist += Math.hypot(dx, dy);
      lastX = e.clientX;
      lastY = e.clientY;
      const sens = 0.0056 / Math.sqrt(zoomScale);
      rotY += dx * sens;
      rotX = Math.max(-1.25, Math.min(1.25, rotX + dy * sens));
      velY = dx * sens * 0.22;
      velX = dy * sens * 0.18;
      return;
    }

    if (isInteractiveOverlay(e.target)) {
      hoveredCode = null;
      stage.classList.remove("country-hover");
      return;
    }

    const hit = screenToCountry(e.clientX, e.clientY);
    hoveredCode = hit ? hit.code : null;
    stage.classList.toggle("country-hover", Boolean(hit));
    if (hoverBadge) {
      if (hit) {
        hoverBadge.textContent = `${hit.name} (${hit.code})`;
      } else {
        const cur = getSelectedCountry();
        hoverBadge.textContent = cur.name;
      }
    }
  });

  const endDrag = (e) => {
    if (!dragging) return;
    dragging = false;
    stage.classList.remove("grabbing");
    if (movedDist < 7 && e) {
      const hit = screenToCountry(e.clientX, e.clientY);
      if (hit) {
        flyGlobeToCountry(hit.code);
        if (hoverBadge) hoverBadge.textContent = hit.name;
        if (onCountrySelectCb) onCountrySelectCb(hit.code, hit.name);
      }
    }
  };

  stage.addEventListener("pointerup", endDrag);
  stage.addEventListener("pointercancel", () => {
    dragging = false;
    stage.classList.remove("grabbing");
  });

  stage.addEventListener("wheel", (e) => {
    if (e.target.closest(".panel-overlay, .news-drawer")) return;
    zoomScale = Math.max(0.78, Math.min(2.05, zoomScale - e.deltaY * 0.0007));
  }, { passive: true });

  const drawFrame = (now = 0) => {
    rafId = null;
    if (!isGlobeActive()) {
      return;
    }
    if (width <= 0 || height <= 0) {
      if (!syncCanvasSize()) {
        rafId = requestAnimationFrame(drawFrame);
        return;
      }
    }
    rafId = requestAnimationFrame(drawFrame);
    const interactive = dragging || targetRotY !== null || Math.abs(velX) > 0.0005 || Math.abs(velY) > 0.0008;
    const minInterval = interactive ? 16 : 33;
    if (now && lastFrameTs && now - lastFrameTs < minInterval) {
      return;
    }
    lastFrameTs = now;

    const goal = desiredGeometry();
    if (!geoReady) {
      curCx = goal.cxPos;
      curCy = goal.cyPos;
      curRad = goal.radius;
      geoReady = true;
    } else {
      curCx += (goal.cxPos - curCx) * 0.12;
      curCy += (goal.cyPos - curCy) * 0.12;
      curRad += (goal.radius - curRad) * 0.12;
    }

    if (!dragging) {
      if (targetRotY !== null && targetRotX !== null) {
        let diffY = targetRotY - rotY;
        while (diffY > Math.PI) diffY -= Math.PI * 2;
        while (diffY < -Math.PI) diffY += Math.PI * 2;
        rotY += diffY * 0.1;
        rotX += (targetRotX - rotX) * 0.1;
        if (Math.abs(diffY) < 0.003 && Math.abs(targetRotX - rotX) < 0.003) {
          targetRotY = null;
          targetRotX = null;
          velY = 0.00016;
          velX = 0;
        }
      } else {
        rotY += velY;
        rotX = Math.max(-1.25, Math.min(1.25, rotX + velX));
        velY = velY * 0.94 + 0.00016 * 0.06;
        velX *= 0.88;
      }
    }

    ctx.clearRect(0, 0, width, height);
    const cxPos = curCx;
    const cyPos = curCy;
    const radius = curRad;
    const cosY = Math.cos(rotY);
    const sinY = Math.sin(rotY);
    const cosX = Math.cos(rotX);
    const sinX = Math.sin(rotX);

    const pal = getThemeGlobePalette();
    const halo = ctx.createRadialGradient(cxPos, cyPos, radius * 0.86, cxPos, cyPos, radius * 1.28);
    halo.addColorStop(0, pal.haloInner);
    halo.addColorStop(0.48, pal.haloMid);
    halo.addColorStop(1, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = halo;
    ctx.beginPath();
    ctx.arc(cxPos, cyPos, radius * 1.24, 0, Math.PI * 2);
    ctx.fill();

    const oceanGrad = ctx.createRadialGradient(
      cxPos - radius * 0.36,
      cyPos - radius * 0.34,
      radius * 0.06,
      cxPos,
      cyPos,
      radius
    );
    oceanGrad.addColorStop(0, pal.ocean0);
    oceanGrad.addColorStop(0.48, pal.ocean1);
    oceanGrad.addColorStop(0.88, pal.ocean2);
    oceanGrad.addColorStop(1, pal.oceanRim);

    ctx.save();
    ctx.beginPath();
    ctx.arc(cxPos, cyPos, radius, 0, Math.PI * 2);
    ctx.fillStyle = oceanGrad;
    ctx.fill();
    ctx.clip();

    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 0.75;
    for (let latDeg = -60; latDeg <= 60; latDeg += 30) {
      const latR = latDeg * DEG2RAD;
      const cl = Math.cos(latR);
      const sl = Math.sin(latR);
      ctx.beginPath();
      let started = false;
      for (let lonDeg = -180; lonDeg <= 180; lonDeg += 6) {
        const lonR = lonDeg * DEG2RAD;
        const pr = project(cl * Math.sin(lonR), -sl, cl * Math.cos(lonR), cosY, sinY, cosX, sinX);
        if (pr.z > 0) {
          const sx = cxPos + pr.x * radius;
          const sy = cyPos + pr.y * radius;
          if (!started) { ctx.moveTo(sx, sy); started = true; }
          else ctx.lineTo(sx, sy);
        } else {
          started = false;
        }
      }
      ctx.stroke();
    }

    for (let lonDeg = -180; lonDeg < 180; lonDeg += 30) {
      const lonR = lonDeg * DEG2RAD;
      const sn = Math.sin(lonR);
      const cn = Math.cos(lonR);
      ctx.beginPath();
      let started = false;
      for (let latDeg = -84; latDeg <= 84; latDeg += 6) {
        const latR = latDeg * DEG2RAD;
        const cl = Math.cos(latR);
        const pr = project(cl * sn, -Math.sin(latR), cl * cn, cosY, sinY, cosX, sinX);
        if (pr.z > 0) {
          const sx = cxPos + pr.x * radius;
          const sy = cyPos + pr.y * radius;
          if (!started) { ctx.moveTo(sx, sy); started = true; }
          else ctx.lineTo(sx, sy);
        } else {
          started = false;
        }
      }
      ctx.stroke();
    }

    for (let i = 0; i < PREPARED_COUNTRIES.length; i += 1) {
      const c = PREPARED_COUNTRIES[i];
      const isSelected = c.code === selectedCode;
      const isHovered = c.code === hoveredCode;

      ctx.beginPath();
      let anyVisible = false;

      for (let r = 0; r < c.rings.length; r += 1) {
        const ring = c.rings[r];
        let frontCount = 0;
        const projected = new Array(ring.length);
        for (let k = 0; k < ring.length; k += 1) {
          const pt = ring[k];
          const pr = project(pt.x, pt.y, pt.z, cosY, sinY, cosX, sinX);
          projected[k] = pr;
          if (pr.z > 0.01) frontCount += 1;
        }
        if (frontCount < 2) continue;

        anyVisible = true;
        for (let k = 0; k < projected.length; k += 1) {
          let { x, y, z } = projected[k];
          if (z < 0) {
            const m = Math.hypot(x, y) || 1;
            x /= m;
            y /= m;
          }
          const sx = cxPos + x * radius;
          const sy = cyPos + y * radius;
          if (k === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        }
        ctx.closePath();
      }

      if (!anyVisible) continue;

      if (isSelected) {
        ctx.fillStyle = pal.activeFill;
        ctx.strokeStyle = pal.activeStroke;
        ctx.lineWidth = 1.45;
      } else if (isHovered) {
        ctx.fillStyle = pal.hoverFill;
        ctx.strokeStyle = pal.hoverStroke;
        ctx.lineWidth = 1.2;
      } else {
        ctx.fillStyle = pal.land;
        ctx.strokeStyle = pal.landStroke;
        ctx.lineWidth = 0.65;
      }

      ctx.fill();
      ctx.stroke();
    }

    const selCountry = COUNTRY_BY_CODE.get(selectedCode);
    if (selCountry) {
      const sp = project(selCountry.cx, selCountry.cy, selCountry.cz, cosY, sinY, cosX, sinX);
      if (sp.z > 0.14) {
        const bx = cxPos + sp.x * radius;
        const by = cyPos + sp.y * radius;
        const phase = (performance.now() % 2200) / 2200;
        ctx.beginPath();
        ctx.arc(bx, by, 4 + phase * 18, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${pal.pulse}, ${(1 - phase) * 0.68})`;
        ctx.lineWidth = 1.4;
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(bx, by, 3.2, 0, Math.PI * 2);
        ctx.fillStyle = pal.dot;
        ctx.fill();
      }
    }

    const rim = ctx.createRadialGradient(cxPos, cyPos, radius * 0.76, cxPos, cyPos, radius);
    rim.addColorStop(0, "rgba(0, 0, 0, 0)");
    rim.addColorStop(0.84, "rgba(0, 0, 0, 0.28)");
    rim.addColorStop(1, pal.rim);
    ctx.fillStyle = rim;
    ctx.beginPath();
    ctx.arc(cxPos, cyPos, radius, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();

    ctx.beginPath();
    ctx.arc(cxPos, cyPos, radius, 0, Math.PI * 2);
    ctx.strokeStyle = pal.outerStroke;
    ctx.lineWidth = 1.15;
    ctx.stroke();

    const heroBottom = state.globeFocus ? 0 : cachedHeroBottom;

    const isLight = getActiveTheme().mode === "light";
    const labelCandidates = [];
    for (let i = 0; i < PREPARED_COUNTRIES.length; i += 1) {
      const c = PREPARED_COUNTRIES[i];
      const isSelected = c.code === selectedCode;
      const isHovered = c.code === hoveredCode;
      const showByZoom = state.globeFocus
        ? (zoomScale > 1.35 ? c.area > 1.8 : PRIORITY_LABELS.has(c.code))
        : (isSelected || isHovered || (PRIORITY_LABELS.has(c.code) && c.area > 18));
      if (!isSelected && !isHovered && !showByZoom) continue;

      const pr = project(c.cx, c.cy, c.cz, cosY, sinY, cosX, sinX);
      if (pr.z < (isSelected || isHovered ? 0.16 : 0.42)) continue;

      const sx = cxPos + pr.x * radius;
      const sy = cyPos + pr.y * radius;
      if (!state.globeFocus && sy < heroBottom) continue;
      if (sy > height - 66) continue;

      labelCandidates.push({
        c,
        sx,
        sy,
        z: pr.z,
        prio: isSelected ? 3 : isHovered ? 2 : 1
      });
    }

    labelCandidates.sort((a, b) => b.prio - a.prio || b.z - a.z);
    const placed = [];
    ctx.font = "600 10.5px 'ZerionSans', sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";

    for (const item of labelCandidates) {
      const text = item.c.name;
      const tw = ctx.measureText(text).width + 11;
      const th = 18;
      const box = { x1: item.sx - tw / 2, y1: item.sy - th / 2, x2: item.sx + tw / 2, y2: item.sy + th / 2 };

      if (item.prio === 1) {
        let overlaps = false;
        for (const p of placed) {
          if (!(box.x2 + 6 < p.x1 || box.x1 - 6 > p.x2 || box.y2 + 4 < p.y1 || box.y1 - 4 > p.y2)) {
            overlaps = true;
            break;
          }
        }
        if (overlaps) continue;
      }
      placed.push(box);

      ctx.fillStyle = isLight
        ? (item.prio === 3 ? "#181715" : item.prio === 2 ? "#ffffff" : "rgba(255, 255, 255, 0.88)")
        : (item.prio === 3 ? "#f4f4f5" : item.prio === 2 ? "#24242b" : "rgba(14, 14, 18, 0.84)");
      ctx.strokeStyle = isLight
        ? (item.prio === 3 ? "#181715" : item.prio === 2 ? "rgba(24, 23, 21, 0.45)" : "rgba(24, 23, 21, 0.18)")
        : (item.prio === 3 ? "#ffffff" : item.prio === 2 ? "rgba(255, 255, 255, 0.55)" : "rgba(255, 255, 255, 0.16)");
      ctx.lineWidth = 0.8;
      ctx.beginPath();
      ctx.roundRect(box.x1, box.y1, tw, th, 5);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = isLight
        ? (item.prio === 3 ? "#ffffff" : "#181715")
        : (item.prio === 3 ? "#09090b" : item.prio === 2 ? "#ffffff" : "rgba(238, 238, 244, 0.92)");
      ctx.fillText(text, item.sx, item.sy + 0.5);
    }
  };

  if (hoverBadge) hoverBadge.textContent = getSelectedCountry().name;
  syncCanvasSize();
  window.addEventListener("resize", resize);
  if (typeof ResizeObserver !== "undefined" && canvas.parentElement) {
    const ro = new ResizeObserver(() => resize());
    ro.observe(canvas.parentElement);
  }
  subscribe(ensureGlobeLoop);
  onThemeChange(ensureGlobeLoop);
  document.addEventListener("visibilitychange", ensureGlobeLoop);
  if (rafId) cancelAnimationFrame(rafId);
  rafId = null;
  ensureGlobeLoop();
}
