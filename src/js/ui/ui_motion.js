const activeAnchors = new Map();

export function anchorPopover(triggerId, cardId) {
  activeAnchors.set(cardId, triggerId);
  positionCard(triggerId, cardId);
}

export function clearPopoverAnchor(cardId) {
  activeAnchors.delete(cardId);
}

export function positionCard(triggerId, cardId) {
  const trigger = document.getElementById(triggerId);
  const card = document.getElementById(cardId);
  if (!trigger || !card) return;

  const rect = trigger.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) return;

  const pad = 10;
  const top = Math.round(rect.bottom + 8);
  const cardW = card.offsetWidth || 300;
  let rightGap = Math.max(pad, Math.round(window.innerWidth - rect.right));
  if (window.innerWidth - rightGap - cardW < pad) {
    rightGap = Math.max(pad, window.innerWidth - cardW - pad);
  }

  const maxH = Math.max(200, window.innerHeight - top - pad);
  card.style.top = `${top}px`;
  card.style.right = `${rightGap}px`;
  card.style.left = "auto";
  card.style.maxHeight = `${maxH}px`;
}

export function bindInteractiveMotion() {
  window.addEventListener("resize", () => {
    for (const [cardId, triggerId] of activeAnchors.entries()) {
      positionCard(triggerId, cardId);
    }
  });

  const reloadBtn = document.getElementById("btn-reload");
  reloadBtn?.addEventListener("click", () => {
    reloadBtn.classList.remove("spin-once");
    void reloadBtn.offsetWidth;
    reloadBtn.classList.add("spin-once");
    setTimeout(() => reloadBtn.classList.remove("spin-once"), 480);
  });
}
