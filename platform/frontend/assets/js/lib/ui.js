import { html, render } from "./dom.js";

// ---------- Toasts ----------
let toastRoot = null;

export function toast(message, { tone = "success", detail = "" } = {}) {
  if (!toastRoot) {
    toastRoot = document.createElement("div");
    toastRoot.className = "toasts";
    toastRoot.setAttribute("role", "status");
    toastRoot.setAttribute("aria-live", "polite");
    document.body.appendChild(toastRoot);
  }
  const el = document.createElement("div");
  el.className = `toast toast-${tone}`;
  render(el, html`<span class="toast-dot" aria-hidden="true"></span><div><strong>${message}</strong>${detail ? html`<span>${detail}</span>` : ""}</div>`);
  toastRoot.appendChild(el);
  requestAnimationFrame(() => el.classList.add("in"));
  setTimeout(() => {
    el.classList.remove("in");
    setTimeout(() => el.remove(), 300);
  }, tone === "error" ? 6000 : 4200);
}

// ---------- Dialog (replaces window.confirm, which embedded viewers block) ----------

function trapFocus(container, event) {
  if (event.key !== "Tab") return;
  const focusable = container.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) { last.focus(); event.preventDefault(); }
  else if (!event.shiftKey && document.activeElement === last) { first.focus(); event.preventDefault(); }
}

export function confirmDialog({ title, body, confirmLabel = "Confirm", tone = "primary", cancelLabel = "Cancel" }) {
  return new Promise((resolve) => {
    const previous = document.activeElement;
    const overlay = document.createElement("div");
    overlay.className = "overlay";
    render(overlay, html`
      <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="dlg-title">
        <h2 id="dlg-title">${title}</h2>
        <div class="dialog-body">${body}</div>
        <div class="dialog-actions">
          <button type="button" class="btn btn-quiet" data-choice="cancel">${cancelLabel}</button>
          <button type="button" class="btn btn-${tone}" data-choice="ok">${confirmLabel}</button>
        </div>
      </div>`);
    document.body.appendChild(overlay);
    requestAnimationFrame(() => overlay.classList.add("in"));
    const dialog = overlay.querySelector(".dialog");
    overlay.querySelector('[data-choice="ok"]').focus();

    function close(result) {
      overlay.classList.remove("in");
      document.removeEventListener("keydown", onKey);
      setTimeout(() => overlay.remove(), 200);
      previous?.focus?.();
      resolve(result);
    }
    function onKey(event) {
      if (event.key === "Escape") close(false);
      trapFocus(dialog, event);
    }
    document.addEventListener("keydown", onKey);
    overlay.addEventListener("click", (event) => {
      if (event.target === overlay) close(false);
      const choice = event.target.closest("[data-choice]")?.dataset.choice;
      if (choice) close(choice === "ok");
    });
  });
}

// ---------- Side drawer for detail views ----------

export function openDrawer({ title, content, onClose, wide = false }) {
  const previous = document.activeElement;
  const overlay = document.createElement("div");
  overlay.className = "overlay overlay-drawer";
  render(overlay, html`
    <aside class="drawer ${wide ? "drawer-wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
      <header class="drawer-head">
        <h2 id="drawer-title">${title}</h2>
        <button type="button" class="icon-btn" data-close aria-label="Close panel">✕</button>
      </header>
      <div class="drawer-body"></div>
    </aside>`);
  document.body.appendChild(overlay);
  const body = overlay.querySelector(".drawer-body");
  const drawer = overlay.querySelector(".drawer");
  if (typeof content === "function") content(body);
  else render(body, content);
  requestAnimationFrame(() => overlay.classList.add("in"));
  overlay.querySelector("[data-close]").focus();

  function close() {
    overlay.classList.remove("in");
    document.removeEventListener("keydown", onKey);
    setTimeout(() => overlay.remove(), 220);
    previous?.focus?.();
    onClose?.();
  }
  function onKey(event) {
    if (event.key === "Escape" && !document.querySelector(".overlay:not(.overlay-drawer)")) close();
    trapFocus(drawer, event);
  }
  document.addEventListener("keydown", onKey);
  overlay.addEventListener("click", (event) => {
    if (event.target === overlay || event.target.closest("[data-close]")) close();
  });
  return { body, close, element: overlay };
}

// ---------- Clipboard ----------

export async function copyText(text, sourceEl) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied to clipboard");
    return true;
  } catch {
    if (sourceEl) {
      const range = document.createRange();
      range.selectNodeContents(sourceEl);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
    toast("Copy was blocked here", { tone: "info", detail: "The text is selected — press Ctrl+C (⌘C) to copy it." });
    return false;
  }
}
