import { getActiveTheme, getActiveThemeId, getThemeGlobePalette, onThemeChange } from "../core/themes.js";
import { WORLD_COUNTRIES } from "../core/world_geo.js";
import { getActiveTab, state, subscribe } from "../state.js";

const DEG2RAD = Math.PI / 180;
const RAD2DEG = 180 / Math.PI;
const MIN_ZOOM = 0.72;
const MAX_ZOOM = 2.75;

let maxRingVerts = 64;

const PREPARED_COUNTRIES = WORLD_COUNTRIES.map((country) => {
  let minLon = 180;
  let maxLon = -180;
  let minLat = 90;
  let maxLat = -90;

  const cLonR = country.p[0] * DEG2RAD;
  const cLatR = country.p[1] * DEG2RAD;
  const cCl = Math.cos(cLatR);
  const cx = cCl * Math.sin(cLonR);
  const cy = -Math.sin(cLatR);
  const cz = cCl * Math.cos(cLonR);

  let minDot = 1;

  const rings3d = country.r.map((flat) => {
    const count = flat.length >> 1;
    if (count > maxRingVerts) maxRingVerts = count;
    const xyz = new Float32Array(count * 3);
    const lonLat = new Float32Array(count * 2);
    for (let i = 0, v = 0; i < flat.length; i += 2, v += 1) {
      const lon = flat[i];
      const lat = flat[i + 1];
      if (lon < minLon) minLon = lon;
      if (lon > maxLon) maxLon = lon;
      if (lat < minLat) minLat = lat;
      if (lat > maxLat) maxLat = lat;
      const latR = lat * DEG2RAD;
      const lonR = lon * DEG2RAD;
      const cl = Math.cos(latR);
      const x = cl * Math.sin(lonR);
      const y = -Math.sin(latR);
      const z = cl * Math.cos(lonR);
      const v3 = v * 3;
      xyz[v3] = x;
      xyz[v3 + 1] = y;
      xyz[v3 + 2] = z;
      const v2 = v * 2;
      lonLat[v2] = lon;
      lonLat[v2 + 1] = lat;
      const dot = x * cx + y * cy + z * cz;
      if (dot < minDot) minDot = dot;
    }
    return { count, xyz, lonLat };
  });

  const clampedDot = Math.max(-1, Math.min(1, minDot));
  const sinRad = Math.sqrt(Math.max(0, 1 - clampedDot * clampedDot));
  const cullZ = clampedDot < 0 ? -1.05 : -(sinRad + 0.08);

  return {
    code: country.c,
    name: country.n,
    area: country.a,
    lon: country.p[0],
    lat: country.p[1],
    cx,
    cy,
    cz,
    cullZ,
    bbox: { minLon, maxLon, minLat, maxLat },
    rings: rings3d
  };
});

const LAT_GRID_LINES = [];
for (let latDeg = -60; latDeg <= 60; latDeg += 30) {
  const latR = latDeg * DEG2RAD;
  const cl = Math.cos(latR);
  const sl = -Math.sin(latR);
  const pts = [];
  for (let lonDeg = -180; lonDeg <= 180; lonDeg += 8) {
    const lonR = lonDeg * DEG2RAD;
    pts.push(cl * Math.sin(lonR), sl, cl * Math.cos(lonR));
  }
  LAT_GRID_LINES.push(new Float32Array(pts));
}

const LON_GRID_LINES = [];
for (let lonDeg = -180; lonDeg < 180; lonDeg += 30) {
  const lonR = lonDeg * DEG2RAD;
  const sn = Math.sin(lonR);
  const cn = Math.cos(lonR);
  const pts = [];
  for (let latDeg = -84; latDeg <= 84; latDeg += 8) {
    const latR = latDeg * DEG2RAD;
    const cl = Math.cos(latR);
    pts.push(cl * sn, -Math.sin(latR), cl * cn);
  }
  LON_GRID_LINES.push(new Float32Array(pts));
}

const COUNTRY_BY_CODE = new Map(PREPARED_COUNTRIES.map((c) => [c.code, c]));

const PRIORITY_LABELS = new Set([
  "DEU", "USA", "GBR", "FRA", "JPN", "TUR", "ITA", "ESP", "BRA", "AUS",
  "CAN", "IND", "CHE", "POL", "NLD", "KOR", "UKR", "AUT", "MEX", "ARG",
  "ZAF", "EGY", "SAU", "SWE", "NOR", "CHN", "RUS", "IDN"
]);

const scratchX = new Float32Array(maxRingVerts);
const scratchY = new Float32Array(maxRingVerts);
const scratchZ = new Float32Array(maxRingVerts);

let rafId = null;
let targetRotY = null;
let targetRotX = null;
let selectedCode = "USA";
let hoveredCode = null;
let onCountrySelectCb = null;

function pointInRing(lon, lat, lonLat, count) {
  let inside = false;
  for (let i = 0, j = count - 1; i < count; j = i++) {
    const xi = lonLat[i * 2];
    const yi = lonLat[i * 2 + 1];
    const xj = lonLat[j * 2];
    const yj = lonLat[j * 2 + 1];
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
      const ring = c.rings[r];
      if (pointInRing(lon, lat, ring.lonLat, ring.count)) {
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
  const zoomLabel = document.getElementById("globe-zoom-label");
  if (!canvas || !stage) return;
  const ctx = canvas.getContext("2d", { alpha: true });
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let cachedHeroBottom = 0;
  let canvasLeft = 0;
  let canvasTop = 0;
  let lastDpr = 0;
  let rotY = -10.7 * DEG2RAD;
  let rotX = 48.0 * DEG2RAD;
  let velY = 0.00034;
  let velX = 0;
  let zoomScale = 1.0;
  let targetZoom = 1.0;
  let lastZoomPct = -1;
  let curCx = 0;
  let curCy = 0;
  let curRad = 220;
  let geoReady = false;
  let dragging = false;
  let movedDist = 0;
  let lastX = 0;
  let lastY = 0;
  let lastFrameTs = 0;
  let lastHoverTs = 0;

  let sphereCacheTheme = "";
  let sphereCacheCanvas = null;
  let starCacheKey = "";
  let starCacheCanvas = null;
  const labelWidthCache = new Map();

  const updateZoomBadge = () => {
    if (!zoomLabel) return;
    const pct = Math.round(targetZoom * 100);
    if (pct !== lastZoomPct) {
      lastZoomPct = pct;
      zoomLabel.textContent = `${pct}%`;
    }
  };

  const setTargetZoom = (next) => {
    targetZoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, next));
    updateZoomBadge();
    ensureGlobeLoop();
  };

  const isGlobeActive = () => {
    if (document.hidden || state.activePanel || state.updateRequired) {
      return false;
    }
    if (state.snapshot?.split?.enabled) return false;
    const active = getActiveTab();
    return !active || active.is_newtab || active.sleeping;
  };

  const syncCanvasSize = () => {
    const parent = canvas.parentElement;
    if (!parent) return false;
    const w = parent.clientWidth;
    const h = parent.clientHeight;
    if (w <= 0 || h <= 0) return false;
    const dpr = Math.min(window.devicePixelRatio || 1, 1.25);
    const targetW = Math.max(1, Math.floor(w * dpr));
    const targetH = Math.max(1, Math.floor(h * dpr));
    if (w !== width || h !== height || dpr !== lastDpr || canvas.width !== targetW || canvas.height !== targetH) {
      width = w;
      height = h;
      lastDpr = dpr;
      canvas.width = targetW;
      canvas.height = targetH;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      starCacheKey = "";
      const cr = canvas.getBoundingClientRect();
      canvasLeft = cr.left;
      canvasTop = cr.top;
      const heroEl = document.getElementById("newtab-hero");
      if (heroEl) {
        const hr = heroEl.getBoundingClientRect();
        cachedHeroBottom = hr.bottom - cr.top + 12;
      }
    }
    return true;
  };

  const ensureGlobeLoop = () => {
    if (!isGlobeActive()) {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      lastFrameTs = 0;
      return;
    }
    syncCanvasSize();
    if (!rafId) {
      lastFrameTs = 0;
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
    const zoomLift = focus ? 0 : Math.max(0, zoomScale - 1) * 0.14;
    const cyPos = focus ? height * 0.49 : height * (0.72 - zoomLift);
    const baseRad = focus
      ? Math.min(usableW * 0.37, height * 0.42)
      : Math.min(usableW * 0.34, height * 0.44);
    const radius = Math.max(150, baseRad) * zoomScale;
    return { cxPos, cyPos, radius };
  };

  const screenToCountry = (clientX, clientY) => {
    const mx = clientX - canvasLeft;
    const my = clientY - canvasTop;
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
    Boolean(target?.closest("input, button, form, .dial-card, .news-drawer, .globe-pill-bar, .nt-shield-hud"));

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

    const now = performance.now();
    if (now - lastHoverTs < 36) return;
    lastHoverTs = now;

    if (isInteractiveOverlay(e.target)) {
      if (hoveredCode !== null) {
        hoveredCode = null;
        stage.classList.remove("country-hover");
      }
      return;
    }

    const hit = screenToCountry(e.clientX, e.clientY);
    const nextCode = hit ? hit.code : null;
    if (nextCode === hoveredCode) return;
    hoveredCode = nextCode;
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

  stage.addEventListener("dblclick", (e) => {
    if (isInteractiveOverlay(e.target)) return;
    setTargetZoom(Math.abs(targetZoom - 1.0) < 0.06 ? 1.6 : 1.0);
  });

  stage.addEventListener("wheel", (e) => {
    if (e.target.closest(".panel-overlay, .news-drawer")) return;
    e.preventDefault();
    const raw = e.deltaMode === 1 ? e.deltaY * 24 : e.deltaMode === 2 ? e.deltaY * 240 : e.deltaY;
    const clamped = Math.max(-140, Math.min(140, raw));
    const factor = Math.exp(-clamped * 0.00145);
    setTargetZoom(targetZoom * factor);
  }, { passive: false });

  document.getElementById("btn-globe-zoom-in")?.addEventListener("click", () => setTargetZoom(targetZoom + 0.25));
  document.getElementById("btn-globe-zoom-out")?.addEventListener("click", () => setTargetZoom(targetZoom - 0.25));
  document.getElementById("btn-globe-zoom-reset")?.addEventListener("click", () => setTargetZoom(1.0));

  const getStarSprite = (pal, isLight) => {
    const key = `${getActiveThemeId()}|${width}|${height}`;
    if (starCacheCanvas && starCacheKey === key) return starCacheCanvas;
    starCacheKey = key;
    const off = document.createElement("canvas");
    off.width = Math.max(1, width);
    off.height = Math.max(1, height);
    const octx = off.getContext("2d");
    if (!octx) return null;
    let seed = 1337;
    const nextR = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed / 4294967296;
    };
    const count = isLight ? 44 : 88;
    for (let i = 0; i < count; i += 1) {
      const sx = nextR() * width;
      const sy = nextR() * height;
      const sr = 0.7 + nextR() * 1.4;
      const alpha = (isLight ? 0.08 : 0.14) + nextR() * (isLight ? 0.14 : 0.34);
      octx.fillStyle = `rgba(${pal.pulse}, ${alpha.toFixed(3)})`;
      octx.beginPath();
      octx.arc(sx, sy, sr, 0, Math.PI * 2);
      octx.fill();
    }
    starCacheCanvas = off;
    return off;
  };

  const getSphereSprite = (pal) => {
    const themeId = getActiveThemeId();
    if (sphereCacheCanvas && sphereCacheTheme === themeId) {
      return sphereCacheCanvas;
    }
    sphereCacheTheme = themeId;
    const size = 680;
    const half = size * 0.5;
    const r = 240;
    const off = document.createElement("canvas");
    off.width = size;
    off.height = size;
    const octx = off.getContext("2d");
    if (!octx) return null;

    const halo = octx.createRadialGradient(half, half, r * 0.85, half, half, r * 1.38);
    halo.addColorStop(0, pal.haloInner);
    halo.addColorStop(0.45, pal.haloMid);
    halo.addColorStop(1, "rgba(0, 0, 0, 0)");
    octx.fillStyle = halo;
    octx.beginPath();
    octx.arc(half, half, r * 1.36, 0, Math.PI * 2);
    octx.fill();

    const oceanGrad = octx.createRadialGradient(
      half - r * 0.34,
      half - r * 0.32,
      r * 0.05,
      half,
      half,
      r
    );
    oceanGrad.addColorStop(0, pal.ocean0);
    oceanGrad.addColorStop(0.48, pal.ocean1);
    oceanGrad.addColorStop(0.88, pal.ocean2);
    oceanGrad.addColorStop(1, pal.oceanRim);
    octx.fillStyle = oceanGrad;
    octx.beginPath();
    octx.arc(half, half, r, 0, Math.PI * 2);
    octx.fill();

    const rim = octx.createRadialGradient(half, half, r * 0.74, half, half, r);
    rim.addColorStop(0, "rgba(0, 0, 0, 0)");
    rim.addColorStop(0.84, "rgba(0, 0, 0, 0.22)");
    rim.addColorStop(1, pal.rim);
    octx.fillStyle = rim;
    octx.beginPath();
    octx.arc(half, half, r, 0, Math.PI * 2);
    octx.fill();

    sphereCacheCanvas = off;
    return off;
  };

  const drawGridLine = (arr, cxPos, cyPos, radius, cosY, sinY, cosX, sinX) => {
    let started = false;
    for (let i = 0; i < arr.length; i += 3) {
      const px = arr[i];
      const py = arr[i + 1];
      const pz = arr[i + 2];
      const x1 = px * cosY + pz * sinY;
      const z1 = -px * sinY + pz * cosY;
      const z2 = -py * sinX + z1 * cosX;
      if (z2 > 0) {
        const y2 = py * cosX + z1 * sinX;
        const sx = cxPos + x1 * radius;
        const sy = cyPos + y2 * radius;
        if (!started) {
          ctx.moveTo(sx, sy);
          started = true;
        } else {
          ctx.lineTo(sx, sy);
        }
      } else {
        started = false;
      }
    }
  };

  const drawFrame = (now = 0) => {
    rafId = null;
    if (!isGlobeActive()) return;
    if (width <= 0 || height <= 0) {
      if (!syncCanvasSize()) {
        rafId = requestAnimationFrame(drawFrame);
        return;
      }
    }
    rafId = requestAnimationFrame(drawFrame);

    const zooming = Math.abs(targetZoom - zoomScale) > 0.0015;
    const interactive =
      dragging ||
      zooming ||
      targetRotY !== null ||
      Math.abs(velX) > 0.0005 ||
      Math.abs(velY) > 0.0008;
    const minInterval = interactive ? 15 : 33;
    if (now && lastFrameTs && now - lastFrameTs < minInterval) return;
    const dtScale = lastFrameTs && now ? Math.min(2.2, (now - lastFrameTs) / 16.67) : 1;
    lastFrameTs = now;

    if (zooming) {
      const zk = Math.min(1, 0.24 * dtScale);
      zoomScale += (targetZoom - zoomScale) * zk;
      if (Math.abs(targetZoom - zoomScale) <= 0.0015) zoomScale = targetZoom;
    }

    const goal = desiredGeometry();
    if (!geoReady) {
      curCx = goal.cxPos;
      curCy = goal.cyPos;
      curRad = goal.radius;
      geoReady = true;
    } else {
      const k = Math.min(1, 0.2 * dtScale);
      curCx += (goal.cxPos - curCx) * k;
      curCy += (goal.cyPos - curCy) * k;
      curRad += (goal.radius - curRad) * k;
    }

    if (!dragging) {
      if (targetRotY !== null && targetRotX !== null) {
        let diffY = targetRotY - rotY;
        while (diffY > Math.PI) diffY -= Math.PI * 2;
        while (diffY < -Math.PI) diffY += Math.PI * 2;
        const k = Math.min(1, 0.11 * dtScale);
        rotY += diffY * k;
        rotX += (targetRotX - rotX) * k;
        if (Math.abs(diffY) < 0.003 && Math.abs(targetRotX - rotX) < 0.003) {
          targetRotY = null;
          targetRotX = null;
          velY = 0.00022;
          velX = 0;
        }
      } else {
        rotY += velY * dtScale;
        rotX = Math.max(-1.25, Math.min(1.25, rotX + velX * dtScale));
        velY = velY * 0.94 + 0.00022 * 0.06;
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
    const isLight = getActiveTheme().mode === "light";

    const stars = getStarSprite(pal, isLight);
    if (stars) ctx.drawImage(stars, 0, 0, width, height);

    ctx.save();
    ctx.translate(cxPos, cyPos);
    ctx.rotate(-0.24);
    ctx.beginPath();
    ctx.ellipse(0, 0, radius * 1.18, radius * 0.34, 0, 0, Math.PI * 2);
    ctx.strokeStyle = `rgba(${pal.pulse}, ${isLight ? 0.16 : 0.13})`;
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.restore();

    const sprite = getSphereSprite(pal);
    if (sprite) {
      const drawScale = radius / 240;
      const drawSize = 680 * drawScale;
      const halfDraw = drawSize * 0.5;
      ctx.drawImage(sprite, cxPos - halfDraw, cyPos - halfDraw, drawSize, drawSize);
    }

    ctx.save();
    ctx.beginPath();
    ctx.arc(cxPos, cyPos, radius, 0, Math.PI * 2);
    ctx.clip();

    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 0.75;
    ctx.beginPath();
    for (let i = 0; i < LAT_GRID_LINES.length; i += 1) {
      drawGridLine(LAT_GRID_LINES[i], cxPos, cyPos, radius, cosY, sinY, cosX, sinX);
    }
    for (let i = 0; i < LON_GRID_LINES.length; i += 1) {
      drawGridLine(LON_GRID_LINES[i], cxPos, cyPos, radius, cosY, sinY, cosX, sinX);
    }
    ctx.stroke();

    ctx.fillStyle = pal.land;
    ctx.strokeStyle = pal.landStroke;
    ctx.lineWidth = 0.65;
    ctx.beginPath();

    let selCountryDraw = null;
    let hovCountryDraw = null;

    for (let i = 0; i < PREPARED_COUNTRIES.length; i += 1) {
      const c = PREPARED_COUNTRIES[i];
      const cz1 = -c.cx * sinY + c.cz * cosY;
      const cz2 = -c.cy * sinX + cz1 * cosX;
      if (cz2 < c.cullZ) continue;

      if (c.code === selectedCode) {
        selCountryDraw = c;
        continue;
      }
      if (c.code === hoveredCode) {
        hovCountryDraw = c;
        continue;
      }

      for (let r = 0; r < c.rings.length; r += 1) {
        const ring = c.rings[r];
        const xyz = ring.xyz;
        const count = ring.count;
        let frontCount = 0;
        for (let k = 0; k < count; k += 1) {
          const v3 = k * 3;
          const px = xyz[v3];
          const py = xyz[v3 + 1];
          const pz = xyz[v3 + 2];
          const x1 = px * cosY + pz * sinY;
          const z1 = -px * sinY + pz * cosY;
          const y2 = py * cosX + z1 * sinX;
          const z2 = -py * sinX + z1 * cosX;
          scratchX[k] = x1;
          scratchY[k] = y2;
          scratchZ[k] = z2;
          if (z2 > 0.01) frontCount += 1;
        }
        if (frontCount < 2) continue;

        for (let k = 0; k < count; k += 1) {
          let vx = scratchX[k];
          let vy = scratchY[k];
          if (scratchZ[k] < 0) {
            const m = Math.sqrt(vx * vx + vy * vy) || 1;
            vx /= m;
            vy /= m;
          }
          const sx = cxPos + vx * radius;
          const sy = cyPos + vy * radius;
          if (k === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        }
        ctx.closePath();
      }
    }
    ctx.fill();
    ctx.stroke();

    const drawHighlightCountry = (c, fill, stroke, lw) => {
      if (!c) return;
      ctx.beginPath();
      let anyVisible = false;
      for (let r = 0; r < c.rings.length; r += 1) {
        const ring = c.rings[r];
        const xyz = ring.xyz;
        const count = ring.count;
        let frontCount = 0;
        for (let k = 0; k < count; k += 1) {
          const v3 = k * 3;
          const px = xyz[v3];
          const py = xyz[v3 + 1];
          const pz = xyz[v3 + 2];
          const x1 = px * cosY + pz * sinY;
          const z1 = -px * sinY + pz * cosY;
          const y2 = py * cosX + z1 * sinX;
          const z2 = -py * sinX + z1 * cosX;
          scratchX[k] = x1;
          scratchY[k] = y2;
          scratchZ[k] = z2;
          if (z2 > 0.01) frontCount += 1;
        }
        if (frontCount < 2) continue;
        anyVisible = true;
        for (let k = 0; k < count; k += 1) {
          let vx = scratchX[k];
          let vy = scratchY[k];
          if (scratchZ[k] < 0) {
            const m = Math.sqrt(vx * vx + vy * vy) || 1;
            vx /= m;
            vy /= m;
          }
          const sx = cxPos + vx * radius;
          const sy = cyPos + vy * radius;
          if (k === 0) ctx.moveTo(sx, sy);
          else ctx.lineTo(sx, sy);
        }
        ctx.closePath();
      }
      if (!anyVisible) return;
      ctx.fillStyle = fill;
      ctx.strokeStyle = stroke;
      ctx.lineWidth = lw;
      ctx.fill();
      ctx.stroke();
    };

    drawHighlightCountry(hovCountryDraw, pal.hoverFill, pal.hoverStroke, 1.25);
    drawHighlightCountry(selCountryDraw, pal.activeFill, pal.activeStroke, 1.5);

    const selCountry = COUNTRY_BY_CODE.get(selectedCode);
    if (selCountry) {
      const sz1 = -selCountry.cx * sinY + selCountry.cz * cosY;
      const sz2 = -selCountry.cy * sinX + sz1 * cosX;
      if (sz2 > 0.14) {
        const sx1 = selCountry.cx * cosY + selCountry.cz * sinY;
        const sy2 = selCountry.cy * cosX + sz1 * sinX;
        const bx = cxPos + sx1 * radius;
        const by = cyPos + sy2 * radius;
        const phase = ((now || performance.now()) % 2200) / 2200;
        ctx.beginPath();
        ctx.arc(bx, by, 4 + phase * 22, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${pal.pulse}, ${(1 - phase) * 0.72})`;
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(bx, by, 3.5, 0, Math.PI * 2);
        ctx.fillStyle = pal.dot;
        ctx.fill();
      }
    }

    ctx.restore();

    ctx.beginPath();
    ctx.arc(cxPos, cyPos, radius, 0, Math.PI * 2);
    ctx.strokeStyle = pal.outerStroke;
    ctx.lineWidth = 1.25;
    ctx.stroke();

    const heroBottom = state.globeFocus ? 0 : cachedHeroBottom;
    const labelCandidates = [];
    for (let i = 0; i < PREPARED_COUNTRIES.length; i += 1) {
      const c = PREPARED_COUNTRIES[i];
      const isSelected = c.code === selectedCode;
      const isHovered = c.code === hoveredCode;
      const showByZoom = state.globeFocus
        ? (zoomScale > 1.35 ? c.area > 1.8 : PRIORITY_LABELS.has(c.code))
        : (isSelected || isHovered || (PRIORITY_LABELS.has(c.code) && c.area > 18));
      if (!isSelected && !isHovered && !showByZoom) continue;

      const z1 = -c.cx * sinY + c.cz * cosY;
      const z2 = -c.cy * sinX + z1 * cosX;
      if (z2 < (isSelected || isHovered ? 0.16 : 0.42)) continue;

      const x1 = c.cx * cosY + c.cz * sinY;
      const y2 = c.cy * cosX + z1 * sinX;
      const sx = cxPos + x1 * radius;
      const sy = cyPos + y2 * radius;
      if (!state.globeFocus && sy < heroBottom) continue;
      if (sy > height - 66) continue;

      labelCandidates.push({
        c,
        sx,
        sy,
        z: z2,
        prio: isSelected ? 3 : isHovered ? 2 : 1
      });
    }

    labelCandidates.sort((a, b) => b.prio - a.prio || b.z - a.z);
    const placed = [];
    ctx.font = "600 10.5px 'ZerionSans', sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";

    for (let i = 0; i < labelCandidates.length; i += 1) {
      const item = labelCandidates[i];
      const text = item.c.name;
      let tw = labelWidthCache.get(text);
      if (tw === undefined) {
        tw = ctx.measureText(text).width + 11;
        labelWidthCache.set(text, tw);
      }
      const th = 18;
      const box = {
        x1: item.sx - tw * 0.5,
        y1: item.sy - th * 0.5,
        x2: item.sx + tw * 0.5,
        y2: item.sy + th * 0.5
      };
      if (item.prio === 1) {
        let overlaps = false;
        for (let j = 0; j < placed.length; j += 1) {
          const p = placed[j];
          if (!(box.x2 + 6 < p.x1 || box.x1 - 6 > p.x2 || box.y2 + 4 < p.y1 || box.y1 - 4 > p.y2)) {
            overlaps = true;
            break;
          }
        }
        if (overlaps) continue;
      }
      placed.push(box);

      ctx.fillStyle = isLight
        ? (item.prio === 3 ? "#0f172a" : item.prio === 2 ? "#ffffff" : "rgba(255, 255, 255, 0.92)")
        : (item.prio === 3 ? "#f4f4f5" : item.prio === 2 ? "#24242b" : "rgba(14, 14, 18, 0.84)");
      ctx.strokeStyle = isLight
        ? (item.prio === 3 ? "#0f172a" : item.prio === 2 ? "rgba(15, 23, 42, 0.45)" : "rgba(15, 23, 42, 0.2)")
        : (item.prio === 3 ? "#ffffff" : item.prio === 2 ? "rgba(255, 255, 255, 0.55)" : "rgba(255, 255, 255, 0.16)");
      ctx.lineWidth = 0.8;
      ctx.beginPath();
      ctx.roundRect(box.x1, box.y1, tw, th, 5);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = isLight
        ? (item.prio === 3 ? "#ffffff" : "#0f172a")
        : (item.prio === 3 ? "#09090b" : item.prio === 2 ? "#ffffff" : "rgba(238, 238, 244, 0.92)");
      ctx.fillText(text, item.sx, item.sy + 0.5);
    }
  };

  if (hoverBadge) hoverBadge.textContent = getSelectedCountry().name;
  updateZoomBadge();
  syncCanvasSize();
  window.addEventListener("resize", resize);
  if (typeof ResizeObserver !== "undefined" && canvas.parentElement) {
    const ro = new ResizeObserver(() => resize());
    ro.observe(canvas.parentElement);
  }
  subscribe(ensureGlobeLoop);
  onThemeChange(() => {
    sphereCacheTheme = "";
    starCacheKey = "";
    ensureGlobeLoop();
  });
  document.addEventListener("visibilitychange", ensureGlobeLoop);
  if (rafId) cancelAnimationFrame(rafId);
  rafId = null;
  ensureGlobeLoop();
}
