import { tf } from "./i18n.js";
import { formatError, invoke } from "../ipc.js";
import { notify, state } from "../state.js";
import { syncViewportGeometry } from "../ui/chrome.js";
import { clearCredentialPrompt } from "../ui/pw_prompt.js";
import { toast } from "../ui/toast.js";

export async function runClearAll() {
  try {
    const report = await invoke("sec_clear_all");
    state.snapshot = await invoke("browser_snapshot");
    state.vault = await invoke("vault_status");
    state.downloads = await invoke("download_list");
    state.activePanel = null;
    state.menuOpen = false;
    state.paletteOpen = false;
    state.wsModalOpen = false;
    state.dialModalOpen = false;
    state.ublockOpen = false;
    state.toolsOpen = false;
    state.downloadsOpen = false;
    state.findOpen = false;
    clearCredentialPrompt();
    [
      "panel-overlay",
      "browser-menu-popover",
      "palette-backdrop",
      "workspace-modal",
      "dial-modal",
      "ublock-popover",
      "tools-popover",
      "downloads-popover",
      "find-bar"
    ].forEach((id) => document.getElementById(id)?.classList.add("hidden"));
    notify();
    syncViewportGeometry(true);
    toast(tf("burn_summary", { count: report.tabs_destroyed }));
  } catch (err) {
    toast(formatError(err));
  }
}
