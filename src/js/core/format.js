const BOOL_ATTRS = new Set([
  "checked",
  "disabled",
  "selected",
  "readonly",
  "required",
  "multiple",
  "hidden",
  "autofocus"
]);

export function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function formatTime(unixSec) {
  if (!unixSec) return "-";
  const d = new Date(unixSec * 1000);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") {
      node.className = v;
    } else if (k === "text") {
      node.textContent = v;
    } else if (k === "value" && v !== null && v !== undefined) {
      node.value = String(v);
      node.setAttribute("value", String(v));
    } else if (BOOL_ATTRS.has(k)) {
      const flag = Boolean(v);
      node[k === "readonly" ? "readOnly" : k] = flag;
      if (flag) {
        node.setAttribute(k, "");
      } else {
        node.removeAttribute(k);
      }
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (typeof child === "string") {
      node.appendChild(document.createTextNode(child));
    } else if (child) {
      node.appendChild(child);
    }
  }
  return node;
}
