import { html, render, on } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { api } from "../../lib/api.js";
import { PAGES } from "../services/access.js";

// Shown when a page that isn't in this user's menu is opened by URL. The server
// records the attempt; the page's purpose and who may open it are not described.
export function forbidden(root, ctx, name, home) {
  render(root, html`
    <section class="denied" aria-labelledby="denied-title">
      <span class="denied-icon">${icon("lock", 22)}</span>
      <p class="eyebrow">Error 403</p>
      <h1 id="denied-title">Access denied</h1>
      <p class="muted">Your account doesn't have access to this page. The attempt was recorded in the platform audit log.</p>
      <p class="muted small">If you need access for your work, ask a platform admin.</p>
      <button type="button" class="btn btn-accent" data-home>Back to ${PAGES[home].label}</button>
    </section>`);
  // Ask the server for the page's data: it refuses with 403 and writes the audit row.
  api.get(name === "reports" ? "/api/reports/incidents" : `/api/${name}`).catch(() => {});
  return on(root, "click", "[data-home]", () => ctx.go(home));
}
