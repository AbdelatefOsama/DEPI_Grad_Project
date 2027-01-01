// Field validators return an error message string, or "" when valid.

export const TRACKING_RE = /^NT-\d{3}-\d{4}-EG$/;

export function normalizeTracking(value) {
  return String(value || "").toUpperCase().replace(/\s+/g, "").replace(/^NT(\d)/, "NT-$1");
}

export const rules = {
  required: (label) => (v) => (String(v ?? "").trim() ? "" : `Enter ${label}.`),
  minLength: (n, label) => (v) => (String(v ?? "").trim().length >= n ? "" : `${label} needs at least ${n} characters.`),
  email: () => (v) => (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(v ?? "").trim()) ? "" : "Enter a valid e-mail address, like name@company.com."),
  egyptMobile: () => (v) => (/^01[0125]\d{8}$/.test(String(v ?? "").replace(/[\s-]/g, "")) ? "" : "Enter an Egyptian mobile number: 11 digits starting with 010, 011, 012 or 015."),
  tracking: () => (v) => (TRACKING_RE.test(normalizeTracking(v)) ? "" : "Tracking numbers look like NT-482-1947-EG."),
  optionalTracking: () => (v) => (!String(v ?? "").trim() || TRACKING_RE.test(normalizeTracking(v)) ? "" : "Tracking numbers look like NT-482-1947-EG."),
  range: (min, max, label, unit = "") => (v) => {
    const n = Number(v);
    if (v === "" || Number.isNaN(n)) return `Enter ${label}.`;
    return n >= min && n <= max ? "" : `${label} must be between ${min} and ${max}${unit}.`;
  },
  awsAccount: () => (v) => (/^\d{12}$/.test(String(v ?? "").trim()) ? "" : "AWS account IDs are 12 digits."),
};

/** Validate a form's values against { field: [rule, ...] }. */
export function validate(values, schema) {
  const errors = {};
  for (const [field, checks] of Object.entries(schema)) {
    for (const check of checks) {
      const message = check(values[field], values);
      if (message) { errors[field] = message; break; }
    }
  }
  return errors;
}

/** Show / clear inline errors on fields that use the .field markup. */
export function showErrors(form, errors) {
  form.querySelectorAll(".field").forEach((field) => {
    const input = field.querySelector("input, select, textarea");
    const slot = field.querySelector(".field-error");
    if (!input || !slot) return;
    const message = errors[input.name] || "";
    slot.textContent = message;
    field.classList.toggle("has-error", Boolean(message));
    input.setAttribute("aria-invalid", message ? "true" : "false");
  });
  const first = Object.keys(errors)[0];
  if (first) form.querySelector(`[name="${first}"]`)?.focus();
  return Object.keys(errors).length === 0;
}

// ---------- CIDR helpers (used to stop partners picking overlapping ranges) ----------

export function parseCIDR(value) {
  const m = String(value || "").trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!m) return null;
  const octets = m.slice(1, 5).map(Number);
  const prefix = Number(m[5]);
  if (octets.some((o) => o > 255) || prefix < 8 || prefix > 28) return null;
  const ip = ((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  return { network, broadcast: (network | (~mask >>> 0)) >>> 0, prefix, aligned: network === ip };
}

export function cidrOverlaps(a, b) {
  const x = parseCIDR(a);
  const y = parseCIDR(b);
  if (!x || !y) return false;
  return x.network <= y.broadcast && y.network <= x.broadcast;
}
