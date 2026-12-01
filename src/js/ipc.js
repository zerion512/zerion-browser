const tauriCore = () => window.__TAURI__?.core;
const tauriEvent = () => window.__TAURI__?.event;

export async function invoke(cmd, args = {}) {
  const core = tauriCore();
  if (!core) {
    throw new Error("Tauri IPC unavailable");
  }
  return core.invoke(cmd, args);
}

export async function listen(eventName, handler) {
  const ev = tauriEvent();
  if (!ev) return () => {};
  return ev.listen(eventName, handler);
}

export function formatError(err) {
  if (!err) return "Unknown error";
  if (typeof err === "string") return err;
  if (err.message) return err.message;
  return JSON.stringify(err);
}
