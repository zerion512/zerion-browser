export const state = {
  snapshot: {
    workspaces: [],
    active_workspace_id: "",
    tabs: [],
    active_tab_id: null,
    split: {
      enabled: false,
      primary_tab_id: null,
      secondary_tab_id: null,
      ratio: 0.5
    },
    blocked_requests: 0,
    stripped_params: 0,
    sleeping_count: 0
  },
  vault: {
    exists: false,
    unlocked: false,
    credential_count: 0,
    bookmark_count: 0,
    note_count: 0,
    ram_locked: false,
    ram_sealed: true,
    keyfile_bound: false,
    hardware_bound: false,
    tpm_bound: false,
    tpm_user_presence: false,
    ram_only: false,
    session_encrypted: false,
    usb_key_present: false,
    cipher_version: 8
  },
  extensions: [],
  downloads: [],
  quickTabs: [],
  settings: null,
  posture: null,
  activePanel: null,
  sidebarOpen: false,
  bookmarksBarOpen: true,
  globeFocus: false,
  newsOpen: false,
  alwaysOnTop: false,
  menuOpen: false,
  paletteOpen: false,
  wsModalOpen: false,
  dialModalOpen: false,
  ublockOpen: false,
  toolsOpen: false,
  downloadsOpen: false,
  autofillOpen: false,
  findOpen: false,
  pendingCred: null,
  activeTabMatchCount: 0,
  updateStatus: null,
  updateRequired: false
};

const listeners = new Set();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify() {
  for (const fn of listeners) {
    fn(state);
  }
}

export function getActiveTab() {
  if (!state.snapshot.active_tab_id) return null;
  return state.snapshot.tabs.find((t) => t.id === state.snapshot.active_tab_id) || null;
}

export function isUblockEnabled() {
  const ubo = (state.extensions || []).find((e) => e.id === "ublock-origin-builtin");
  return ubo ? Boolean(ubo.enabled) : true;
}
