const containerSeq = new WeakMap();

export function beginRender(container) {
  if (!container) return 0;
  const next = (containerSeq.get(container) || 0) + 1;
  containerSeq.set(container, next);
  return next;
}

export function isRenderActive(container, token) {
  return Boolean(container) && containerSeq.get(container) === token;
}

export function invalidateRender(container) {
  if (!container) return;
  containerSeq.set(container, (containerSeq.get(container) || 0) + 1);
}

export function commitRender(container, token, ...nodes) {
  if (!isRenderActive(container, token)) return false;
  container.replaceChildren(...nodes);
  return true;
}
