import { el } from "../core/format.js";
import { createSiteLogoElement } from "../core/speed_dial.js";
import { state } from "../state.js";
import { openAddDialModal } from "./newtab.js";
import { createNewTab } from "./sidebar.js";

let lastBmSig = "";

export function renderBookmarksBar() {
  const bar = document.getElementById("bookmarks-bar");
  const list = document.getElementById("bookmarks-bar-list");
  if (!bar || !list) return;

  bar.classList.toggle("hidden", !state.bookmarksBarOpen);

  const items = state.quickTabs || [];
  const sig = JSON.stringify(items.map((x) => [x.title, x.url, x.host]));
  if (sig === lastBmSig) return;
  lastBmSig = sig;

  list.innerHTML = "";
  for (const item of items) {
    const icon = createSiteLogoElement(item.host, item.title, "bmbar-icon");
    list.appendChild(
      el(
        "button",
        {
          type: "button",
          class: "bmbar-item",
          title: item.url,
          onClick: () => createNewTab(item.url)
        },
        [icon, el("span", { class: "bmbar-label", text: item.title })]
      )
    );
  }
}

export function bindBookmarksBar() {
  document.getElementById("btn-bmbar-add")?.addEventListener("click", openAddDialModal);
}
