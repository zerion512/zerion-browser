const BRAND_GLOWS = {
  "youtube.com": "rgba(255, 42, 42, 0.42)",
  "youtu.be": "rgba(255, 42, 42, 0.42)",
  "github.com": "rgba(220, 228, 242, 0.30)",
  "duckduckgo.com": "rgba(222, 88, 51, 0.40)",
  "discord.com": "rgba(88, 101, 242, 0.48)",
  "wikipedia.org": "rgba(226, 232, 240, 0.28)",
  "reddit.com": "rgba(255, 69, 0, 0.42)",
  "x.com": "rgba(235, 240, 248, 0.32)",
  "twitter.com": "rgba(29, 155, 240, 0.42)",
  "mullvad.net": "rgba(255, 213, 36, 0.36)",
  "twitch.tv": "rgba(145, 70, 255, 0.46)",
  "spotify.com": "rgba(30, 215, 96, 0.40)",
  "netflix.com": "rgba(229, 9, 20, 0.42)",
  "google.com": "rgba(66, 133, 244, 0.40)",
  "steam.com": "rgba(102, 192, 244, 0.38)",
  "steampowered.com": "rgba(102, 192, 244, 0.38)",
  "amazon.com": "rgba(255, 153, 0, 0.38)",
  "amazon.de": "rgba(255, 153, 0, 0.38)",
  "proton.me": "rgba(109, 74, 255, 0.44)",
  "instagram.com": "rgba(225, 48, 108, 0.42)",
  "tiktok.com": "rgba(0, 242, 234, 0.38)",
  "openai.com": "rgba(16, 163, 127, 0.40)",
  "chatgpt.com": "rgba(16, 163, 127, 0.40)"
};

const OFFLINE_SVG_FALLBACKS = {
  "youtube.com": `<svg width="24" height="24" viewBox="0 0 24 24"><path d="M23.5 6.2a3 3 0 0 0-2.1-2.1C19.5 3.6 12 3.6 12 3.6s-7.5 0-9.4.5A3 3 0 0 0 .5 6.2 31.4 31.4 0 0 0 0 12a31.4 31.4 0 0 0 .5 5.8 3 3 0 0 0 2.1 2.1c1.9.5 9.4.5 9.4.5s7.5 0 9.4-.5a3 3 0 0 0 2.1-2.1A31.4 31.4 0 0 0 24 12a31.4 31.4 0 0 0-.5-5.8z" fill="#FF0000"/><polygon points="9.6,15.6 15.8,12 9.6,8.4" fill="#FFFFFF"/></svg>`,
  "github.com": `<svg width="24" height="24" viewBox="0 0 24 24"><path fill="currentColor" d="M12 .5A11.5 11.5 0 0 0 8.36 22.9c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.54-3.88-1.54-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.2 1.77 1.2 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.26.73-1.55-2.56-.29-5.25-1.28-5.25-5.7 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.16-1.18 3.16-1.18.63 1.59.23 2.76.12 3.05.74.81 1.19 1.84 1.19 3.1 0 4.43-2.7 5.41-5.27 5.69.41.36.79 1.07.79 2.15v3.19c0 .31.21.67.8.56A11.5 11.5 0 0 0 12 .5z"/></svg>`,
  "discord.com": `<svg width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="6" fill="#5865F2"/><path fill="#FFFFFF" d="M18.2 7.2a13.7 13.7 0 0 0-3.4-1.05c-.15.26-.31.62-.43.9a12.7 12.7 0 0 0-3.74 0c-.12-.28-.29-.64-.43-.9A13.7 13.7 0 0 0 6.8 7.2C4.65 10.42 4.07 13.56 4.36 16.65a13.8 13.8 0 0 0 4.16 2.1c.34-.46.63-.94.89-1.46-.49-.18-.96-.41-1.4-.67.12-.09.23-.18.34-.27 2.71 1.26 5.66 1.26 8.34 0 .11.09.23.18.34.27-.44.26-.91.49-1.4.67.26.52.55 1 .89 1.46a13.8 13.8 0 0 0 4.17-2.1c.35-3.58-.59-6.69-2.49-9.45zM9.6 14.75c-.82 0-1.49-.75-1.49-1.67s.66-1.67 1.49-1.67 1.5.75 1.49 1.67c0 .92-.66 1.67-1.49 1.67zm5.52 0c-.82 0-1.49-.75-1.49-1.67s.66-1.67 1.49-1.67 1.5.75 1.49 1.67c0 .92-.66 1.67-1.49 1.67z"/></svg>`,
  "x.com": `<svg width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="6" fill="#090a0d" stroke="rgba(255,255,255,0.22)" stroke-width="1"/><path fill="#FFFFFF" d="M16.5 5.2h2.3l-5 5.7 5.9 7.8h-4.6l-3.6-4.7-4.1 4.7H5.1l5.3-6.1-5.6-7.4h4.7l3.2 4.3 3.8-4.3zm-.8 12.1h1.3L8.7 6.5H7.3l8.4 10.8z"/></svg>`,
  "duckduckgo.com": `<svg width="24" height="24" viewBox="0 0 24 24"><circle cx="12" cy="12" r="11" fill="#DE5833"/><circle cx="12" cy="11" r="5" fill="#FFFFFF"/><circle cx="10.4" cy="10.2" r="1.1" fill="#181A20"/><circle cx="13.6" cy="10.2" r="1.1" fill="#181A20"/><ellipse cx="12" cy="13.2" rx="3" ry="1.4" fill="#F5B82E"/></svg>`,
  "wikipedia.org": `<svg width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="6" fill="#23262F" stroke="rgba(255,255,255,0.18)" stroke-width="1"/><text x="12" y="16.5" text-anchor="middle" fill="#F4F4F6" font-family="Georgia,serif" font-size="13" font-weight="700">W</text></svg>`,
  "reddit.com": `<svg width="24" height="24" viewBox="0 0 24 24"><circle cx="12" cy="12" r="11" fill="#FF4500"/><circle cx="12" cy="13" r="5.5" fill="#FFFFFF"/><circle cx="10" cy="12.5" r="1" fill="#FF4500"/><circle cx="14" cy="12.5" r="1" fill="#FF4500"/><path d="M9.8 15.2c1.2.8 3.2.8 4.4 0" stroke="#FF4500" stroke-width="1.2" fill="none" stroke-linecap="round"/></svg>`,
  "mullvad.net": `<svg width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="6" fill="#192E45"/><circle cx="12" cy="12" r="6" fill="#FFD524"/></svg>`,
  "proton.me": `<svg width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="6" fill="#6D4AFF"/><path d="M7 17V7h5.2a3.3 3.3 0 0 1 0 6.6H9.6V17H7zm2.6-5.5h2.4a1.2 1.2 0 0 0 0-2.4H9.6v2.4z" fill="#FFFFFF"/></svg>`,
  "twitch.tv": `<svg width="24" height="24" viewBox="0 0 24 24"><rect x="1" y="1" width="22" height="22" rx="6" fill="#9146FF"/><path d="M6 5h12v8.5l-3 3h-3l-2 2v-2H6V5zm9 3v3.5h1.5V8H15zm-4 0v3.5h1.5V8H11z" fill="#FFFFFF"/></svg>`
};

export function cleanHost(hostOrUrl) {
  let raw = String(hostOrUrl || "").trim().toLowerCase();
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    try {
      raw = new URL(raw).hostname.toLowerCase();
    } catch (_) {}
  }
  return raw.replace(/^www\./, "").split("/")[0];
}

export function getBrandGlowForHost(host) {
  const clean = cleanHost(host);
  for (const [domain, color] of Object.entries(BRAND_GLOWS)) {
    if (clean === domain || clean.endsWith("." + domain)) {
      return color;
    }
  }
  return "rgba(79, 140, 255, 0.36)";
}

export function faviconSourcesForHost() {
  return [];
}

export function createSiteLogoElement(host, title, sizeClass = "dial-logo") {
  const clean = cleanHost(host);
  const wrap = document.createElement("span");
  wrap.className = sizeClass;

  for (const [domain, svg] of Object.entries(OFFLINE_SVG_FALLBACKS)) {
    if (clean === domain || clean.endsWith("." + domain)) {
      wrap.innerHTML = svg;
      return wrap;
    }
  }

  const fallback = document.createElement("span");
  fallback.className = "site-letter-fallback";
  fallback.textContent = ((title || clean || "Z")[0] || "Z").toUpperCase();
  wrap.appendChild(fallback);
  return wrap;
}
