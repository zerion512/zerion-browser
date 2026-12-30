// SPDX-License-Identifier: MIT
"use strict";

if (!window.__zerionAutofillInstalled) {
  window.__zerionAutofillInstalled = true;
  browser.runtime.onMessage.addListener((msg) => {
    if (!msg || msg.type !== "zerion_fill_form") {
      return;
    }
    const isVisible = (el) => !el.disabled && !el.readOnly && el.offsetParent !== null;
    const setVal = (el, val) => {
      const proto = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
      if (proto && proto.set) {
        proto.set.call(el, val);
      } else {
        el.value = val;
      }
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    };

    const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);
    const targetPw = pwInputs.length ? pwInputs[0] : null;
    if (targetPw && typeof msg.password === "string" && msg.password.length > 0) {
      setVal(targetPw, msg.password);
    }

    if (typeof msg.username === "string" && msg.username.length > 0) {
      const scope = targetPw && targetPw.form ? targetPw.form : document;
      const selector = 'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[name*="login" i], input[name*="email" i], input[type="text"]';
      const candidates = Array.from(scope.querySelectorAll(selector)).filter(
        (el) => isVisible(el) && el.type !== "password" && el !== targetPw
      );
      if (candidates.length) {
        let chosen = candidates[0];
        if (targetPw) {
          const preceding = candidates.filter(
            (el) => Boolean(el.compareDocumentPosition(targetPw) & Node.DOCUMENT_POSITION_FOLLOWING)
          );
          if (preceding.length) {
            chosen = preceding[preceding.length - 1];
          }
        }
        setVal(chosen, msg.username);
      }
    }
  });
}
