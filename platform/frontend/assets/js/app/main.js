import { createRouter } from "../lib/router.js";
import { html, render, on, $, $$ } from "../lib/dom.js";
import { icon } from "../lib/icons.js";
import { toast, openDrawer } from "../lib/ui.js";
import { api, onSessionEnd } from "../lib/api.js";
import { PAGES, GROUP_ORDER } from "./services/access.js";
import { setDetection } from "./services/detection.js";
import { signIn } from "./pages/login.js";
import { dashboard } from "./pages/dashboard.js";
import { threats, openFindingDrawer } from "./pages/threats.js";
import { incidents, openIncidentDrawer } from "./pages/incidents.js";
import { response } from "./pages/response.js";
import { alarms } from "./pages/alarms.js";
import { investigation } from "./pages/investigation.js";
import { network } from "./pages/network.js";
import { edge } from "./pages/edge.js";
import { compliance } from "./pages/compliance.js";
import { lab } from "./pages/lab.js";
import { reports } from "./pages/reports.js";
import { users } from "./pages/users.js";
import { audit } from "./pages/audit.js";
import { config } from "./pages/config.js";
import { forbidden } from "./pages/forbidden.js";
import { accountForm } from "./pages/account.js";

const VIEWS = { dashboard, threats, incidents, response, alarms, investigation, network, edge, compliance, lab, reports, users, audit, config };
const app = $("#app");
let teardown = null;

async function start(message) {
  if (teardown) { teardown(); teardown = null; }
  render(app, html`<div class="boot"><span class="spinner"></span></div>`);
  let state;
  try {
    state = await api.get("/api/auth/session");
  } catch (error) {
    render(app, html`<div class="boot"><div class="state"><h3>The platform can't be reached</h3><p>${error.message}</p><button type="button" class="btn btn-quiet btn-sm" id="boot-retry">Try again</button></div></div>`);
    $("#boot-retry").addEventListener("click", () => start());
    return;
  }
  if (state.stage !== "active") {
    document.title = state.setup_required ? "Set up — NileTech Cloud Security" : "Sign in — NileTech Cloud Security";
    signIn(app, { ...state, message }, () => {
      if (!location.hash) history.replaceState(null, "", location.pathname + location.search);
      start();
    });
    if (message) toast(message, { tone: "info" });
    return;
  }
  setDetection(state.detection);
  teardown = shell(state);
}

const initials = (name) => name.split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();

function navFor(pages) {
  return GROUP_ORDER.map((group) => {
    const items = pages.filter((p) => PAGES[p]?.group === group);
    if (!items.length) return "";
    return html`<p class="nav-group">${group}</p>${items.map((id) => html`<a href="#${id}" data-nav="${id}">${icon(PAGES[id].icon, 16)}<span>${PAGES[id].label}</span><span class="nav-badge" data-badge="${id}" hidden></span></a>`)}`;
  });
}

function shell(session) {
  const { user, pages, actions } = session;
  const home = pages[0];
  render(app, html`
    <div class="app-shell">
      <aside class="sidebar" id="sidebar">
        <div class="brand"><span class="brand-mark">${icon("shield", 16)}</span><div><strong>NileTech Cloud Security</strong><span>Security operations</span></div></div>
        <nav class="side-nav" aria-label="Platform">${navFor(pages)}</nav>
        <div class="side-foot">
          <div class="who"><span class="avatar">${initials(user.name)}</span><div class="min0"><strong>${user.name}</strong><span>${user.role_label}</span></div></div>
          <div class="side-actions">
            <button type="button" class="btn btn-ghost btn-sm" data-account>${icon("lock", 14)} Password</button>
            <button type="button" class="btn btn-ghost btn-sm" data-signout>${icon("logout", 14)} Sign out</button>
          </div>
        </div>
      </aside>
      <div class="main-col">
        <header class="mobile-bar">
          <button type="button" class="icon-btn" id="nav-toggle" aria-controls="sidebar" aria-expanded="false" aria-label="Menu">${icon("menu", 16)}</button>
          <strong>NileTech Cloud Security</strong>
          <span class="avatar sm">${initials(user.name)}</span>
        </header>
        <main id="view" class="view" tabindex="-1"></main>
      </div>
    </div>`);

  const view = $("#view");
  const sidebar = $("#sidebar");
  const toggle = $("#nav-toggle");
  const ctx = {
    user,
    state: {},
    can: (action) => actions.includes(action),
    canOpen: (page) => pages.includes(page),
    openIncident: (id) => (pages.includes("incidents") ? openIncidentDrawer(id, ctx) : null),
    openFinding: (id) => (pages.includes("threats") ? openFindingDrawer(id, ctx) : null),
    go: (page) => router.go(page),
    refreshBadges: () => badges(),
  };

  const router = createRouter({
    routes: VIEWS,
    fallback: home,
    onRoute(name, page) {
      sidebar.classList.remove("open");
      toggle.setAttribute("aria-expanded", "false");
      $$(".overlay").forEach((o) => o.remove());
      view.classList.remove("enter");
      let cleanup;
      if (!pages.includes(name)) {
        document.title = "Access denied — NileTech Cloud Security";
        $$("[data-nav]").forEach((a) => a.setAttribute("aria-current", "false"));
        cleanup = forbidden(view, ctx, name, home);
      } else {
        document.title = `${PAGES[name].label} — NileTech Cloud Security`;
        $$("[data-nav]").forEach((a) => a.setAttribute("aria-current", a.dataset.nav === name ? "page" : "false"));
        cleanup = page(view, ctx);
      }
      void view.offsetWidth;
      view.classList.add("enter");
      window.scrollTo({ top: 0 });
      return cleanup;
    },
  });

  async function badges() {
    const set = (id, n, tone) => {
      const el = $(`[data-badge="${id}"]`);
      if (!el) return;
      el.hidden = !n;
      el.textContent = String(n);
      el.className = `nav-badge ${tone}`;
    };
    try {
      if (pages.includes("incidents")) {
        const data = await api.get("/api/incidents?scope=active&passive=1");
        set("incidents", data.incidents.length, "crit");
      }
      if (pages.includes("alarms")) {
        const data = await api.get("/api/alarms?passive=1");
        set("alarms", data.alarms.ok ? data.alarms.data.filter((a) => a.state === "ALARM").length : 0, "warn");
      }
    } catch { /* badges are a convenience; the pages show the errors */ }
  }
  badges();
  const badgeTimer = setInterval(badges, 60000);

  const stopSessionWatch = onSessionEnd(() => start("Your session ended. Sign in again."));

  const offs = [
    on(app, "click", "[data-signout]", async () => {
      await api.post("/api/auth/logout").catch(() => {});
      history.replaceState(null, "", location.pathname + location.search);
      start();
      toast("Signed out");
    }),
    on(app, "click", "[data-account]", () => {
      openDrawer({ title: "Change your password", content: accountForm });
    }),
  ];
  toggle.addEventListener("click", () => {
    const open = !sidebar.classList.contains("open");
    sidebar.classList.toggle("open", open);
    toggle.setAttribute("aria-expanded", String(open));
  });

  // Ask the server whether the session is still alive once a minute, so an idle
  // timeout or a role change made by an admin is noticed without a click.
  const aliveTimer = setInterval(async () => {
    try {
      const s = await api.get("/api/auth/session?passive=1");
      if (s.stage !== "active") start("Your session ended. Sign in again.");
      else if (s.user.role !== user.role || s.pages.join() !== pages.join()) start();
    } catch { /* offline for a moment: the next call will tell */ }
  }, 60000);

  router.start();
  return () => {
    clearInterval(badgeTimer);
    clearInterval(aliveTimer);
    stopSessionWatch();
    offs.forEach((off) => off());
    router.stop();
    $$(".overlay").forEach((o) => o.remove());
  };
}

start();
