// Formatting helpers. Times from the API are ISO strings in UTC; the platform shows UTC
// the way the AWS consoles do.

const toMs = (v) => (v == null ? NaN : typeof v === "number" ? v : Date.parse(v));
const int = new Intl.NumberFormat("en-US");

export const number = (n) => (n == null || Number.isNaN(Number(n)) ? "—" : int.format(Math.round(Number(n))));

export function bytes(n) {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = n / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
  return `${value.toFixed(value < 10 ? 2 : 1)} ${units[i]}`;
}

/** Milliseconds to "4m 12s". */
export function duration(ms) {
  if (ms == null || Number.isNaN(ms)) return "—";
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return rem ? `${m}m ${rem}s` : `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)} days`;
}

export const seconds = (s) => (s == null ? "—" : duration(s * 1000));

export function utcTime(ts, withSeconds = true) {
  const ms = toMs(ts);
  if (Number.isNaN(ms)) return "—";
  const d = new Date(ms);
  const p = (v) => String(v).padStart(2, "0");
  return `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}${withSeconds ? ":" + p(d.getUTCSeconds()) : ""}`;
}

export function utcDate(ts) {
  const ms = toMs(ts);
  return Number.isNaN(ms) ? "—" : new Date(ms).toISOString().slice(0, 10);
}

export function utcDateTime(ts) {
  const ms = toMs(ts);
  return Number.isNaN(ms) ? "—" : `${utcDate(ms)} ${utcTime(ms)} UTC`;
}

export function relative(ts, now = Date.now()) {
  const ms = toMs(ts);
  if (Number.isNaN(ms)) return "—";
  const diff = Math.round((now - ms) / 1000);
  if (diff < 45) return "just now";
  if (diff < 3600) return `${Math.round(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.round(diff / 3600)} h ago`;
  const days = Math.round(diff / 86400);
  return days === 1 ? "yesterday" : `${days} days ago`;
}

export const isoAttr = (ts) => { const ms = toMs(ts); return Number.isNaN(ms) ? "" : new Date(ms).toISOString(); };
