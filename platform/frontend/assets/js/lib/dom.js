// Safe HTML templating: every interpolated value is escaped unless it was
// produced by html`` (or wrapped with raw()). This keeps user input and
// log content from ever being parsed as markup (XSS protection).

class SafeHTML {
  constructor(value) { this.value = value; }
  toString() { return this.value; }
}

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

function serialize(value) {
  if (value === null || value === undefined || value === false) return "";
  if (value instanceof SafeHTML) return value.value;
  if (Array.isArray(value)) return value.map(serialize).join("");
  return escapeHTML(value);
}

export function html(strings, ...values) {
  let out = "";
  strings.forEach((chunk, i) => {
    out += chunk;
    if (i < values.length) out += serialize(values[i]);
  });
  return new SafeHTML(out);
}

/** Trusted markup only (static SVG icons written in this codebase). */
export function raw(markup) {
  return new SafeHTML(markup);
}

export function render(target, template) {
  target.innerHTML = serialize(template);
  return target;
}

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

/**
 * Event delegation: on(root, "click", "[data-action]", handler)
 * Returns a function that removes the listener.
 */
export function on(root, type, selector, handler) {
  const listener = (event) => {
    const match = event.target.closest(selector);
    if (match && root.contains(match)) handler(event, match);
  };
  root.addEventListener(type, listener);
  return () => root.removeEventListener(type, listener);
}

export function formData(form) {
  const data = {};
  new FormData(form).forEach((value, key) => {
    data[key] = typeof value === "string" ? value.trim() : value;
  });
  return data;
}

export function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
