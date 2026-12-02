let tipNode = null;
let activeAnchor = null;

function ensureTipNode() {
  if (!tipNode) {
    tipNode = document.createElement("div");
    tipNode.id = "zerion-info-tooltip";
    tipNode.className = "info-tooltip hidden";
    document.body.appendChild(tipNode);
  }
  return tipNode;
}

export function showInfoTip(anchor, text) {
  if (!anchor || !text) return;
  const tip = ensureTipNode();
  tip.textContent = text;
  tip.classList.remove("hidden");
  activeAnchor = anchor;

  const rect = anchor.getBoundingClientRect();
  const tipRect = tip.getBoundingClientRect();
  const pad = 10;

  let left = rect.left + rect.width / 2 - tipRect.width / 2;
  if (left < pad) left = pad;
  if (left + tipRect.width > window.innerWidth - pad) {
    left = window.innerWidth - tipRect.width - pad;
  }

  let top = rect.top - tipRect.height - 8;
  if (top < pad) {
    top = rect.bottom + 8;
  }

  tip.style.left = `${Math.round(left)}px`;
  tip.style.top = `${Math.round(top)}px`;
}

export function hideInfoTip() {
  if (tipNode) tipNode.classList.add("hidden");
  activeAnchor = null;
}

export function createInfoDot(text) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "info-dot";
  btn.textContent = "i";
  btn.setAttribute("data-info", text);
  btn.setAttribute("aria-label", text);
  return btn;
}

export function bindInfoTooltips() {
  document.addEventListener("mouseover", (e) => {
    const dot = e.target.closest(".info-dot");
    if (dot) {
      const msg = dot.getAttribute("data-info");
      if (msg) showInfoTip(dot, msg);
    }
  });

  document.addEventListener("mouseout", (e) => {
    const dot = e.target.closest(".info-dot");
    if (dot && activeAnchor === dot) {
      hideInfoTip();
    }
  });

  document.addEventListener("click", (e) => {
    const dot = e.target.closest(".info-dot");
    if (dot) {
      e.preventDefault();
      e.stopPropagation();
      const msg = dot.getAttribute("data-info");
      if (activeAnchor === dot && tipNode && !tipNode.classList.contains("hidden")) {
        hideInfoTip();
      } else if (msg) {
        showInfoTip(dot, msg);
      }
      return;
    }
    if (activeAnchor) {
      hideInfoTip();
    }
  });

  window.addEventListener("scroll", hideInfoTip, true);
  window.addEventListener("resize", hideInfoTip);
}
