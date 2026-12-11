use crate::config::SecSettings;
use crate::extensions::schema::InstalledExtension;
use crate::extensions::ublock::{build_extensions_preload, UBLOCK_ID};
use crate::sec::tracker_list::build_js_blocklist;
use crate::vault::capture::{build_capture_preload_js, CaptureChannel};
use rand::RngCore;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Mutex, OnceLock};

static PRELOAD_CACHE: OnceLock<Mutex<(u64, String)>> = OnceLock::new();
static SESSION_SALT: OnceLock<u64> = OnceLock::new();

const NATIVE_MASK_JS: &str = r#"
const zNativeFns = new WeakMap();
const zDef = function(obj, prop, desc) {
  try {
    const d = Object.assign({ configurable: true, enumerable: true }, desc);
    if ('value' in d && d.writable === undefined) {
      d.writable = true;
    }
    if (typeof d.value === 'function') {
      zNativeFns.set(d.value, prop);
    }
    if (typeof d.get === 'function') {
      zNativeFns.set(d.get, 'get ' + prop);
    }
    if (typeof d.set === 'function') {
      zNativeFns.set(d.set, 'set ' + prop);
    }
    Object.defineProperty(obj, prop, d);
  } catch (_) {}
};
try {
  const origFnToString = Function.prototype.toString;
  const maskedToString = function toString() {
    if (typeof this === 'function' && zNativeFns.has(this)) {
      return 'function ' + zNativeFns.get(this) + '() { [native code] }';
    }
    return origFnToString.apply(this, arguments);
  };
  zNativeFns.set(maskedToString, 'toString');
  Object.defineProperty(Function.prototype, 'toString', {
    value: maskedToString,
    writable: true,
    configurable: true
  });
} catch (_) {}
"#;

const WEBRTC_BLOCK_JS: &str = r#"
const zDeny = function() { throw new DOMException('Blocked', 'SecurityError'); };
['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection', 'RTCDataChannel', 'RTCSessionDescription', 'RTCIceCandidate'].forEach(function(k) {
  if (k in window) {
    zDef(window, k, { value: zDeny, configurable: false, writable: false });
  }
});
"#;

const PERMISSIONS_BLOCK_JS: &str = r#"
if (navigator.geolocation) {
  zDef(navigator.geolocation, 'getCurrentPosition', { value: function(_s, e) { if (e) e({ code: 1, message: 'Denied' }); } });
  zDef(navigator.geolocation, 'watchPosition', { value: function(_s, e) { if (e) e({ code: 1, message: 'Denied' }); return 0; } });
}
if ('Notification' in window) {
  zDef(Notification, 'permission', { get: function() { return 'denied'; } });
  zDef(Notification, 'requestPermission', { value: function() { return Promise.resolve('denied'); } });
}
['bluetooth', 'usb', 'hid', 'serial', 'getBattery', 'requestMIDIAccess', 'wakeLock', 'xr', 'nfc', 'presentation', 'managed'].forEach(function(prop) {
  if (prop in navigator) {
    zDef(navigator, prop, { get: function() { return undefined; } });
  }
});
if (navigator.getGamepads) {
  zDef(navigator, 'getGamepads', { value: function() { return []; } });
}
if (navigator.clipboard && navigator.clipboard.readText) {
  zDef(navigator.clipboard, 'readText', {
    value: function() { return Promise.reject(new DOMException('Blocked', 'NotAllowedError')); }
  });
}
if (navigator.clipboard && navigator.clipboard.read) {
  zDef(navigator.clipboard, 'read', {
    value: function() { return Promise.reject(new DOMException('Blocked', 'NotAllowedError')); }
  });
}
"#;

const FINGERPRINT_CORE_JS: &str = r#"
const zHash32 = function(str) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
};
const zOriginSeed = zHash32(String(zSessionSalt) + '|' + String(location.origin || 'opaque')) | 1;
const zPrng = function(idx) {
  let x = (zOriginSeed ^ Math.imul(idx + 1, 2654435761)) >>> 0;
  x ^= x << 13;
  x ^= x >>> 17;
  x ^= x << 5;
  return x >>> 0;
};
zDef(navigator, 'webdriver', { get: function() { return false; } });
zDef(navigator, 'doNotTrack', { get: function() { return '1'; } });
zDef(navigator, 'globalPrivacyControl', { get: function() { return true; } });
zDef(navigator, 'hardwareConcurrency', { get: function() { return 4; } });
zDef(navigator, 'deviceMemory', { get: function() { return 4; } });
const zFakeConn = Object.freeze({
  effectiveType: '4g',
  rtt: 50,
  downlink: 10,
  saveData: false,
  onchange: null,
  addEventListener: function() {},
  removeEventListener: function() {},
  dispatchEvent: function() { return false; }
});
zDef(navigator, 'connection', { get: function() { return zFakeConn; } });
zDef(navigator, 'maxTouchPoints', { get: function() { return 0; } });

const zPerturbRgba = function(data) {
  if (!data || data.length < 16) return;
  const step = Math.max(4, Math.floor(data.length / 96)) & ~3;
  for (let i = 0; i < data.length; i += step) {
    const r = zPrng(i);
    const ch = r % 3;
    const idx = i + ch;
    if (idx < data.length && data[idx] > 1 && data[idx] < 254) {
      data[idx] = data[idx] + ((r & 1) ? 1 : -1);
    }
  }
};
try {
  const zAddCanvasNoise = function(canvas) {
    try {
      if (!canvas || canvas.width <= 0 || canvas.height <= 0 || canvas.width * canvas.height > 262144) return;
      const c2d = canvas.getContext && canvas.getContext('2d');
      if (!c2d) return;
      const img = CanvasRenderingContext2D.prototype.getImageData.call(c2d, 0, 0, canvas.width, canvas.height);
      if (img && img.data) c2d.putImageData(img, 0, 0);
    } catch (_) {}
  };
  const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
  zDef(HTMLCanvasElement.prototype, 'toDataURL', {
    value: function toDataURL() {
      zAddCanvasNoise(this);
      return origToDataURL.apply(this, arguments);
    }
  });
  const origToBlob = HTMLCanvasElement.prototype.toBlob;
  if (origToBlob) {
    zDef(HTMLCanvasElement.prototype, 'toBlob', {
      value: function toBlob() {
        zAddCanvasNoise(this);
        return origToBlob.apply(this, arguments);
      }
    });
  }
} catch (_) {}
try {
  const origGetImg = CanvasRenderingContext2D.prototype.getImageData;
  zDef(CanvasRenderingContext2D.prototype, 'getImageData', {
    value: function getImageData() {
      const img = origGetImg.apply(this, arguments);
      try {
        if (img && img.data && img.data.length <= 262144) {
          zPerturbRgba(img.data);
        }
      } catch (_) {}
      return img;
    }
  });
} catch (_) {}

try {
  const patchGl = function(proto) {
    if (!proto) return;
    if (proto.getParameter) {
      const orig = proto.getParameter;
      zDef(proto, 'getParameter', {
        value: function getParameter(p) {
          if (p === 37445) return 'Google Inc. (Generic)';
          if (p === 37446) return 'ANGLE (Generic, OpenGL ES 3.0)';
          if (p === 7936) return 'WebKit';
          if (p === 7937) return 'WebKit WebGL';
          if (p === 3379) return 8192;
          if (p === 34076) return 8192;
          return orig.apply(this, arguments);
        }
      });
    }
    if (proto.getSupportedExtensions) {
      const origExt = proto.getSupportedExtensions;
      zDef(proto, 'getSupportedExtensions', {
        value: function getSupportedExtensions() {
          const list = origExt.apply(this, arguments) || [];
          return list.filter(function(name) {
            return name !== 'WEBGL_debug_renderer_info';
          });
        }
      });
    }
    if (proto.readPixels) {
      const origRead = proto.readPixels;
      zDef(proto, 'readPixels', {
        value: function readPixels() {
          origRead.apply(this, arguments);
          try {
            const out = arguments[6];
            if (out && out.length >= 16 && out.length <= 262144) zPerturbRgba(out);
          } catch (_) {}
        }
      });
    }
  };
  if (window.WebGLRenderingContext) patchGl(WebGLRenderingContext.prototype);
  if (window.WebGL2RenderingContext) patchGl(WebGL2RenderingContext.prototype);
} catch (_) {}
try {
  if (window.AudioBuffer && AudioBuffer.prototype.getChannelData) {
    const origCh = AudioBuffer.prototype.getChannelData;
    zDef(AudioBuffer.prototype, 'getChannelData', {
      value: function getChannelData() {
        const arr = origCh.apply(this, arguments);
        if (arr && arr.length > 0 && !arr.__zNoised) {
          try {
            Object.defineProperty(arr, '__zNoised', { value: true });
            const step = Math.max(1, Math.floor(arr.length / 48));
            for (let i = 0; i < arr.length; i += step) {
              const delta = ((zPrng(i) % 5) - 2) * 1e-7;
              arr[i] = arr[i] + delta;
            }
          } catch (_) {}
        }
        return arr;
      }
    });
  }
} catch (_) {}
try {
  if (window.AnalyserNode && AnalyserNode.prototype.getFloatFrequencyData) {
    const origFreq = AnalyserNode.prototype.getFloatFrequencyData;
    zDef(AnalyserNode.prototype, 'getFloatFrequencyData', {
      value: function getFloatFrequencyData(arr) {
        origFreq.apply(this, arguments);
        if (arr && arr.length > 0) {
          const step = Math.max(1, Math.floor(arr.length / 32));
          for (let i = 0; i < arr.length; i += step) {
            arr[i] = arr[i] + (((zPrng(i) % 3) - 1) * 1e-4);
          }
        }
      }
    });
  }
} catch (_) {}
"#;

const ULTRA_ANTI_FP_JS: &str = r#"
zDef(navigator, 'language', { get: function() { return 'en-US'; } });
zDef(navigator, 'languages', { get: function() { return Object.freeze(['en-US', 'en']); } });
zDef(navigator, 'platform', { get: function() { return 'Win32'; } });
zDef(navigator, 'vendor', { get: function() { return 'Google Inc.'; } });
zDef(navigator, 'gpu', { get: function() { return undefined; } });
zDef(navigator, 'plugins', { get: function() { return Object.freeze([]); } });
zDef(navigator, 'mimeTypes', { get: function() { return Object.freeze([]); } });
try {
  const zBrands = Object.freeze([
    Object.freeze({ brand: 'Chromium', version: '131' }),
    Object.freeze({ brand: 'Not_A Brand', version: '24' })
  ]);
  const zUad = Object.freeze({
    brands: zBrands,
    mobile: false,
    platform: 'Windows',
    toJSON: function() { return { brands: zBrands, mobile: false, platform: 'Windows' }; },
    getHighEntropyValues: function(hints) {
      const full = {
        architecture: 'x86',
        bitness: '64',
        brands: zBrands,
        fullVersionList: zBrands,
        mobile: false,
        model: '',
        platform: 'Windows',
        platformVersion: '10.0.0',
        uaFullVersion: '131.0.0.0',
        wow64: false
      };
      const out = { brands: zBrands, mobile: false, platform: 'Windows' };
      if (Array.isArray(hints)) {
        hints.forEach(function(h) { if (h in full) out[h] = full[h]; });
      }
      return Promise.resolve(out);
    }
  });
  zDef(navigator, 'userAgentData', { get: function() { return zUad; } });
} catch (_) {}
try {
  zDef(Date.prototype, 'getTimezoneOffset', {
    value: function getTimezoneOffset() { return 0; }
  });
  const origResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
  zDef(Intl.DateTimeFormat.prototype, 'resolvedOptions', {
    value: function resolvedOptions() {
      const r = origResolved.apply(this, arguments);
      try {
        r.timeZone = 'UTC';
        r.locale = 'en-US';
      } catch (_) {}
      return r;
    }
  });
} catch (_) {}
try {
  const zScreen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24, availLeft: 0, availTop: 0 };
  Object.keys(zScreen).forEach(function(k) {
    zDef(window.screen, k, { get: function() { return zScreen[k]; } });
  });
  zDef(window, 'devicePixelRatio', { get: function() { return 1; } });
  zDef(window, 'screenX', { get: function() { return 0; } });
  zDef(window, 'screenY', { get: function() { return 0; } });
  zDef(window, 'screenLeft', { get: function() { return 0; } });
  zDef(window, 'screenTop', { get: function() { return 0; } });
  const origInnerW = Object.getOwnPropertyDescriptor(window, 'innerWidth');
  const origInnerH = Object.getOwnPropertyDescriptor(window, 'innerHeight');
  const zBucketW = function() {
    const raw = origInnerW && origInnerW.get ? origInnerW.get.call(window) : 1200;
    return raw > 400 ? Math.max(400, Math.floor(raw / 200) * 200) : raw;
  };
  const zBucketH = function() {
    const raw = origInnerH && origInnerH.get ? origInnerH.get.call(window) : 800;
    return raw > 300 ? Math.max(300, Math.floor(raw / 100) * 100) : raw;
  };
  if (origInnerW && origInnerW.configurable) {
    zDef(window, 'innerWidth', { get: zBucketW });
  }
  if (origInnerH && origInnerH.configurable) {
    zDef(window, 'innerHeight', { get: zBucketH });
  }
  zDef(window, 'outerWidth', { get: function() { return window.innerWidth; } });
  zDef(window, 'outerHeight', { get: function() { return window.innerHeight; } });
} catch (_) {}
try {
  const zQuantRect = function(r) {
    if (!r) return r;
    const q = function(v) { return Math.round(v * 2) / 2; };
    const x = q(r.x), y = q(r.y), w = q(r.width), h = q(r.height);
    if (typeof DOMRect === 'function') return new DOMRect(x, y, w, h);
    return { x: x, y: y, width: w, height: h, top: y, left: x, right: x + w, bottom: y + h };
  };
  const origElRect = Element.prototype.getBoundingClientRect;
  zDef(Element.prototype, 'getBoundingClientRect', {
    value: function getBoundingClientRect() {
      return zQuantRect(origElRect.apply(this, arguments));
    }
  });
  if (window.Range && Range.prototype.getBoundingClientRect) {
    const origRangeRect = Range.prototype.getBoundingClientRect;
    zDef(Range.prototype, 'getBoundingClientRect', {
      value: function getBoundingClientRect() {
        return zQuantRect(origRangeRect.apply(this, arguments));
      }
    });
  }
} catch (_) {}
try {
  const zSafeFonts = new Set(['arial', 'helvetica', 'times new roman', 'times', 'courier new', 'courier', 'verdana', 'georgia', 'tahoma', 'trebuchet ms', 'impact', 'sans-serif', 'serif', 'monospace', 'system-ui']);
  if (document.fonts && document.fonts.check) {
    const origCheck = document.fonts.check.bind(document.fonts);
    zDef(document.fonts, 'check', {
      value: function check(font, text) {
        try {
          const fam = String(font || '').toLowerCase();
          let allowed = false;
          zSafeFonts.forEach(function(sf) { if (fam.indexOf(sf) !== -1) allowed = true; });
          if (!allowed) return false;
        } catch (_) {}
        return origCheck(font, text);
      }
    });
  }
} catch (_) {}
try {
  if (window.performance && performance.now) {
    const origNow = performance.now.bind(performance);
    zDef(performance, 'now', {
      value: function now() { return Math.floor(origNow()); }
    });
  }
} catch (_) {}
try {
  if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) {
    zDef(navigator.mediaDevices, 'enumerateDevices', {
      value: function enumerateDevices() { return Promise.resolve([]); }
    });
  }
} catch (_) {}
try {
  if (window.speechSynthesis && speechSynthesis.getVoices) {
    zDef(speechSynthesis, 'getVoices', {
      value: function getVoices() { return []; }
    });
  }
} catch (_) {}
try {
  if ('SpeechRecognition' in window) zDef(window, 'SpeechRecognition', { get: function() { return undefined; } });
  if ('webkitSpeechRecognition' in window) zDef(window, 'webkitSpeechRecognition', { get: function() { return undefined; } });
} catch (_) {}
try {
  if (window.name && window.name.length > 0 && document.referrer) {
    try {
      if (new URL(document.referrer).origin !== location.origin) window.name = '';
    } catch (_) { window.name = ''; }
  }
} catch (_) {}
['Accelerometer', 'Gyroscope', 'LinearAccelerationSensor', 'Magnetometer', 'AbsoluteOrientationSensor', 'RelativeOrientationSensor', 'AmbientLightSensor', 'GravitySensor', 'ReportingObserver'].forEach(function(k) {
  if (k in window) zDef(window, k, { get: function() { return undefined; } });
});
if (navigator.vibrate) {
  zDef(navigator, 'vibrate', { value: function vibrate() { return false; } });
}
try {
  if (navigator.storage && navigator.storage.estimate) {
    zDef(navigator.storage, 'estimate', {
      value: function estimate() {
        return Promise.resolve({ quota: 2147483648, usage: 0 });
      }
    });
  }
  if (window.screen && window.screen.orientation) {
    zDef(window.screen.orientation, 'type', { get: function() { return 'landscape-primary'; } });
    zDef(window.screen.orientation, 'angle', { get: function() { return 0; } });
  }
  if ('openDatabase' in window) {
    zDef(window, 'openDatabase', { get: function() { return undefined; } });
  }
  if (navigator.keyboard) {
    zDef(navigator, 'keyboard', { get: function() { return undefined; } });
  }
  const origMatchMedia = window.matchMedia;
  if (typeof origMatchMedia === 'function') {
    zDef(window, 'matchMedia', {
      value: function matchMedia(q) {
        const res = origMatchMedia.apply(this, arguments);
        const s = String(q || '').toLowerCase();
        if (s.indexOf('prefers-reduced-motion') !== -1 || s.indexOf('prefers-contrast') !== -1) {
          return Object.assign(Object.create(MediaQueryList.prototype), {
            media: q,
            matches: false,
            onchange: null,
            addListener: function() {},
            removeListener: function() {},
            addEventListener: function() {},
            removeEventListener: function() {},
            dispatchEvent: function() { return false; }
          });
        }
        return res;
      }
    });
  }
  if (window.performance && performance.getEntriesByType) {
    const origEntries = performance.getEntriesByType.bind(performance);
    zDef(performance, 'getEntriesByType', {
      value: function getEntriesByType(kind) {
        if (kind === 'resource') return [];
        return origEntries(kind);
      }
    });
  }
} catch (_) {}
try {
  document.addEventListener('click', function(e) {
    const a = e.target && e.target.closest ? e.target.closest('a') : null;
    if (!a) return;
    if (a.hasAttribute('ping')) a.removeAttribute('ping');
    if (a.target === '_blank') {
      const curRel = (a.getAttribute('rel') || '').toLowerCase();
      if (curRel.indexOf('noopener') === -1) {
        a.setAttribute('rel', (curRel ? curRel + ' ' : '') + 'noopener noreferrer');
      }
    }
  }, true);
} catch (_) {}
"#;

const WASM_BLOCK_JS: &str = r#"
zDef(window, 'WebAssembly', {
  get: function() { return undefined; },
  configurable: false
});
"#;

const POPUP_BLOCK_JS: &str = r#"
try {
  const origOpen = window.open;
  zDef(window, 'open', {
    value: function open(url, target) {
      const hasUser = !navigator.userActivation || navigator.userActivation.isActive;
      if (hasUser) {
        return origOpen ? origOpen.apply(this, arguments) : null;
      }
      if (!url || !target || target === '_blank') {
        return null;
      }
      return origOpen ? origOpen.apply(this, arguments) : null;
    }
  });
} catch (_) {}
"#;

const STRIP_REFERER_JS: &str = r#"
try {
  const zRefDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'referrer');
  if (zRefDesc && zRefDesc.get && zRefDesc.configurable) {
    zDef(Document.prototype, 'referrer', {
      get: function referrer() {
        try {
          const r = zRefDesc.get.call(this);
          if (!r) return '';
          return new URL(r).origin === location.origin ? r : '';
        } catch (_) {
          return '';
        }
      },
      configurable: true
    });
  }
} catch (_) {}
"#;

const CRYPTOMINER_GUARD_JS: &str = r#"
try {
  const zMinerRx = /(coinhive|coin-hive|authedmine|cryptoloot|crypto-loot|jsecoin|webminepool|minero|coinimp|deepminer|cryptonoter|cryptonight|monerominer|webminer)/i;
  if (typeof window.Worker === 'function') {
    const OrigWorker = window.Worker;
    const GuardedWorker = function Worker(scriptURL, opts) {
      if (zMinerRx.test(String(scriptURL || ''))) {
        throw new DOMException('Blocked', 'SecurityError');
      }
      return opts !== undefined ? new OrigWorker(scriptURL, opts) : new OrigWorker(scriptURL);
    };
    GuardedWorker.prototype = OrigWorker.prototype;
    zDef(window, 'Worker', { value: GuardedWorker });
  }
  if (typeof window.SharedWorker === 'function') {
    const OrigShared = window.SharedWorker;
    const GuardedShared = function SharedWorker(scriptURL, opts) {
      if (zMinerRx.test(String(scriptURL || ''))) {
        throw new DOMException('Blocked', 'SecurityError');
      }
      return opts !== undefined ? new OrigShared(scriptURL, opts) : new OrigShared(scriptURL);
    };
    GuardedShared.prototype = OrigShared.prototype;
    zDef(window, 'SharedWorker', { value: GuardedShared });
  }
} catch (_) {}
"#;

const COOKIE_CLAMP_JS: &str = r#"
try {
  const zProto = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie') ? Document.prototype : HTMLDocument.prototype;
  const zCookieDesc = Object.getOwnPropertyDescriptor(zProto, 'cookie');
  if (zCookieDesc && zCookieDesc.get && zCookieDesc.set && zCookieDesc.configurable) {
    const MAX_SEC = 604800;
    zDef(zProto, 'cookie', {
      get: function cookie() { return zCookieDesc.get.call(this); },
      set: function cookie(val) {
        try {
          const raw = String(val || '');
          const semi = raw.indexOf(';');
          if (semi === -1) {
            return zCookieDesc.set.call(this, raw);
          }
          const head = raw.slice(0, semi);
          let attrs = raw.slice(semi);
          attrs = attrs.replace(/;\s*max-age\s*=\s*(\d+)/i, function(_m, n) {
            const v = parseInt(n, 10);
            return '; max-age=' + (Number.isFinite(v) && v > MAX_SEC ? MAX_SEC : v);
          });
          attrs = attrs.replace(/;\s*expires\s*=\s*([^;]+)/i, function(m, dt) {
            const parsed = Date.parse(dt.trim());
            const cap = Date.now() + MAX_SEC * 1000;
            if (Number.isFinite(parsed) && parsed > cap) {
              return '; expires=' + new Date(cap).toUTCString();
            }
            return m;
          });
          return zCookieDesc.set.call(this, head + attrs);
        } catch (_) {
          return zCookieDesc.set.call(this, val);
        }
      },
      configurable: true
    });
  }
} catch (_) {}
"#;

const CLIPBOARD_HIJACK_GUARD_JS: &str = r#"
try {
  const zHasGesture = function() {
    try {
      if (navigator.userActivation && typeof navigator.userActivation.isActive === 'boolean') {
        return navigator.userActivation.isActive;
      }
    } catch (_) {}
    return true;
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    const origWT = navigator.clipboard.writeText.bind(navigator.clipboard);
    zDef(navigator.clipboard, 'writeText', {
      value: function writeText(txt) {
        if (!zHasGesture()) {
          return Promise.reject(new DOMException('User gesture required', 'NotAllowedError'));
        }
        return origWT(txt);
      }
    });
  }
  if (navigator.clipboard && navigator.clipboard.write) {
    const origW = navigator.clipboard.write.bind(navigator.clipboard);
    zDef(navigator.clipboard, 'write', {
      value: function write(items) {
        if (!zHasGesture()) {
          return Promise.reject(new DOMException('User gesture required', 'NotAllowedError'));
        }
        return origW(items);
      }
    });
  }
  if (document.execCommand) {
    const origExec = document.execCommand.bind(document);
    zDef(document, 'execCommand', {
      value: function execCommand(cmd) {
        if (String(cmd || '').toLowerCase() === 'copy' && !zHasGesture()) {
          return false;
        }
        return origExec.apply(document, arguments);
      }
    });
  }
} catch (_) {}
"#;

const DIALOG_ABUSE_GUARD_JS: &str = r#"
try {
  let zDialogCount = 0;
  let zDialogReset = Date.now();
  const zAllowDialog = function() {
    const now = Date.now();
    if (now - zDialogReset > 8000) {
      zDialogReset = now;
      zDialogCount = 0;
    }
    zDialogCount += 1;
    return zDialogCount <= 3;
  };
  ['alert', 'confirm', 'prompt'].forEach(function(fn) {
    if (typeof window[fn] === 'function') {
      const orig = window[fn].bind(window);
      zDef(window, fn, {
        value: function() {
          if (!zAllowDialog()) return fn === 'confirm' ? false : (fn === 'prompt' ? null : undefined);
          return orig.apply(window, arguments);
        }
      });
    }
  });
} catch (_) {}
"#;

const TRACKER_SHIM_TAIL_JS: &str = r#"
let zSet = null;
const zGetSet = function() {
  if (!zSet) zSet = new Set(zBlocked);
  return zSet;
};
const zExtractUrl = function(raw) {
  if (typeof raw === 'string') return raw;
  if (!raw || typeof raw !== 'object') return '';
  if (typeof raw.href === 'string') return raw.href;
  if (typeof raw.url === 'string') return raw.url;
  return '';
};
const zHostCache = new Map();
const zFastHost = function(u) {
  let start = -1;
  if (u.startsWith('https://')) start = 8;
  else if (u.startsWith('http://')) start = 7;
  else if (u.startsWith('//')) start = 2;
  else if (u.startsWith('wss://')) start = 6;
  else if (u.startsWith('ws://')) start = 5;
  if (start === -1) return '';
  let end = u.length;
  for (let i = start; i < u.length; i++) {
    const cc = u.charCodeAt(i);
    if (cc === 47 || cc === 58 || cc === 63 || cc === 35) {
      end = i;
      break;
    }
    if (cc === 64 || cc === 91) return '';
  }
  return end > start ? u.slice(start, end).toLowerCase() : '';
};
const zIsBad = function(u) {
  if (!u || typeof u !== 'string') return false;
  const c0 = u.charCodeAt(0);
  if (c0 === 47 && u.charCodeAt(1) !== 47) return false;
  if (c0 === 35 || c0 === 63) return false;
  if (u.startsWith('data:') || u.startsWith('blob:') || u.startsWith('about:')) return false;
  try {
    let h = zFastHost(u);
    if (!h) {
      h = new URL(u, location.href).hostname.toLowerCase();
    }
    if (!h) return false;
    const cached = zHostCache.get(h);
    if (cached !== undefined) return cached;
    const set = zGetSet();
    let probe = h;
    let blocked = set.has(probe);
    if (!blocked) {
      let dot = probe.indexOf('.');
      while (dot !== -1) {
        probe = probe.slice(dot + 1);
        if (set.has(probe)) {
          blocked = true;
          break;
        }
        dot = probe.indexOf('.');
      }
    }
    if (zHostCache.size >= 512) zHostCache.clear();
    zHostCache.set(h, blocked);
    return blocked;
  } catch (_) { return false; }
};
if (navigator.sendBeacon) {
  const origB = navigator.sendBeacon.bind(navigator);
  zDef(navigator, 'sendBeacon', {
    value: function sendBeacon(u, d) {
      const s = zExtractUrl(u);
      if (s && zIsBad(s)) return true;
      return origB(u, d);
    }
  });
}
if (window.fetch) {
  const origF = window.fetch.bind(window);
  zDef(window, 'fetch', {
    value: function fetch(r) {
      const u = zExtractUrl(r);
      if (u && zIsBad(u)) {
        return Promise.reject(new TypeError('Failed to fetch'));
      }
      return origF.apply(window, arguments);
    }
  });
}
if (window.WebSocket) {
  const OrigWS = window.WebSocket;
  const WrappedWS = function WebSocket(u, p) {
    const s = zExtractUrl(u);
    if (s && zIsBad(s)) {
      throw new DOMException('Blocked', 'SecurityError');
    }
    return p !== undefined ? new OrigWS(u, p) : new OrigWS(u);
  };
  WrappedWS.prototype = OrigWS.prototype;
  WrappedWS.CONNECTING = OrigWS.CONNECTING;
  WrappedWS.OPEN = OrigWS.OPEN;
  WrappedWS.CLOSING = OrigWS.CLOSING;
  WrappedWS.CLOSED = OrigWS.CLOSED;
  zDef(window, 'WebSocket', { value: WrappedWS });
}
if (window.XMLHttpRequest) {
  const origO = XMLHttpRequest.prototype.open;
  const origS = XMLHttpRequest.prototype.send;
  zDef(XMLHttpRequest.prototype, 'open', {
    value: function open(m, u) {
      const s = zExtractUrl(u);
      this.__zDrop = Boolean(s && zIsBad(s));
      return origO.apply(this, arguments);
    }
  });
  zDef(XMLHttpRequest.prototype, 'send', {
    value: function send() {
      if (this.__zDrop) {
        const xhr = this;
        setTimeout(function() {
          try {
            Object.defineProperty(xhr, 'readyState', { value: 4, configurable: true });
            Object.defineProperty(xhr, 'status', { value: 0, configurable: true });
            Object.defineProperty(xhr, 'responseText', { value: '', configurable: true });
            if (typeof xhr.onreadystatechange === 'function') xhr.onreadystatechange();
            xhr.dispatchEvent(new Event('readystatechange'));
            if (typeof xhr.onerror === 'function') xhr.onerror(new ProgressEvent('error'));
            xhr.dispatchEvent(new ProgressEvent('error'));
            xhr.dispatchEvent(new ProgressEvent('loadend'));
          } catch (_) {}
        }, 0);
        return;
      }
      return origS.apply(this, arguments);
    }
  });
}
"#;

fn preload_cache_key(settings: &SecSettings, extensions: &[InstalledExtension]) -> u64 {
    let mut h = DefaultHasher::new();
    settings.block_webrtc.hash(&mut h);
    settings.block_permissions.hash(&mut h);
    settings.spoof_fingerprint.hash(&mut h);
    settings.ultra_anti_fingerprint.hash(&mut h);
    settings.block_wasm.hash(&mut h);
    settings.block_popups.hash(&mut h);
    settings.strip_referer.hash(&mut h);
    settings.block_cryptominers.hash(&mut h);
    settings.clamp_cookie_lifetime.hash(&mut h);
    settings.clipboard_hijack_guard.hash(&mut h);
    settings.block_trackers.hash(&mut h);
    settings.custom_blocklist.hash(&mut h);
    settings.password_prompt_enabled.hash(&mut h);
    for ext in extensions {
        ext.id.hash(&mut h);
        ext.enabled.hash(&mut h);
        ext.rules.len().hash(&mut h);
    }
    h.finish()
}

pub fn build_preload_script(
    settings: &SecSettings,
    extensions: &[InstalledExtension],
    capture_channel: &CaptureChannel,
) -> String {
    let key = preload_cache_key(settings, extensions);
    let cache = PRELOAD_CACHE.get_or_init(|| Mutex::new((0, String::new())));
    if let Ok(g) = cache.lock() {
        if g.0 == key && !g.1.is_empty() {
            return g.1.clone();
        }
    }

    let ublock_enabled = extensions
        .iter()
        .find(|e| e.id == UBLOCK_ID)
        .map(|e| e.enabled)
        .unwrap_or(true);
    let blocklist_json = build_js_blocklist(&settings.custom_blocklist);

    let session_salt = *SESSION_SALT.get_or_init(|| {
        let mut salt_bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
        u64::from_le_bytes(salt_bytes)
    });

    let mut script = String::with_capacity(16384);
    script.push_str("(function(){'use strict';const zSessionSalt='");
    script.push_str(&session_salt.to_string());
    script.push_str("';");
    script.push_str(NATIVE_MASK_JS);

    if settings.block_webrtc {
        script.push_str(WEBRTC_BLOCK_JS);
    }

    if settings.block_permissions {
        script.push_str(PERMISSIONS_BLOCK_JS);
    }

    if settings.spoof_fingerprint || settings.ultra_anti_fingerprint {
        script.push_str(FINGERPRINT_CORE_JS);
    }

    if settings.ultra_anti_fingerprint {
        script.push_str(ULTRA_ANTI_FP_JS);
    }

    if settings.block_wasm {
        script.push_str(WASM_BLOCK_JS);
    }

    if settings.block_popups {
        script.push_str(POPUP_BLOCK_JS);
    }

    if settings.strip_referer {
        script.push_str(STRIP_REFERER_JS);
    }

    if settings.block_cryptominers {
        script.push_str(CRYPTOMINER_GUARD_JS);
    }

    if settings.clamp_cookie_lifetime {
        script.push_str(COOKIE_CLAMP_JS);
    }

    if settings.clipboard_hijack_guard {
        script.push_str(CLIPBOARD_HIJACK_GUARD_JS);
    }

    if settings.block_popups {
        script.push_str(DIALOG_ABUSE_GUARD_JS);
    }

    if settings.block_trackers && ublock_enabled {
        script.push_str("const zBlocked=");
        script.push_str(&blocklist_json);
        script.push(';');
        script.push_str(TRACKER_SHIM_TAIL_JS);
    }

    script.push_str("})();");
    script.push_str(&build_extensions_preload(extensions));
    if settings.password_prompt_enabled {
        script.push_str(&build_capture_preload_js(capture_channel));
    }
    if let Ok(mut g) = cache.lock() {
        *g = (key, script.clone());
    }
    script
}
