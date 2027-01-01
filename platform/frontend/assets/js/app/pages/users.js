import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { relative } from "../../lib/format.js";
import { toast, confirmDialog, openDrawer, copyText } from "../../lib/ui.js";
import { rules, validate, showErrors } from "../../lib/validate.js";
import { api } from "../../lib/api.js";
import { asyncPage, act } from "../components/page.js";
import { PAGES, ACTION_LABELS } from "../services/access.js";

const ROLE_ORDER = ["admin", "analyst", "responder", "network", "auditor"];

/** Show a temporary password once, with a copy button. */
function showSecret(title, email, password) {
  openDrawer({
    title,
    content: (body) => {
      render(body, html`
        <p>Give this temporary password to <span class="mono">${email}</span> in person or over a trusted channel. It is shown only now.</p>
        <div class="secret-row"><code class="code secret" id="temp-pw">${password}</code><button type="button" class="btn btn-quiet btn-sm" data-copy>${icon("copy", 13)} Copy</button></div>
        <p class="muted small">At first sign-in they must choose their own password and register an authenticator app.</p>`);
      on(body, "click", "[data-copy]", () => copyText(password, $("#temp-pw", body)));
    },
  });
}

export function users(root, ctx) {
  const state = { adding: false };
  let data = null;

  function draw(d) {
    data = d;
    const roleLabel = (r) => d.roles[r]?.label || r;
    const list = [...d.users].sort((a, b) => ROLE_ORDER.indexOf(a.role) - ROLE_ORDER.indexOf(b.role) || a.email.localeCompare(b.email));
    const admins = d.users.filter((u) => u.role === "admin" && u.status === "active").length;
    const locked = (u) => u.user_id === ctx.user.user_id || (u.role === "admin" && u.status === "active" && admins === 1);
    render(root, html`
      <header class="page-top">
        <div><h1>Users &amp; roles</h1><p class="sub">Platform accounts, their roles and MFA · visible to admins only</p></div>
        <div class="top-actions"><button type="button" class="btn btn-accent btn-sm" data-add>${icon("lock", 13)} Add user</button></div>
      </header>

      ${state.adding ? html`<section class="panel">
        <div class="panel-head"><h2>New user</h2></div>
        <form class="panel-body form-grid" id="add-form" novalidate>
          <div class="field"><label for="u-name">Full name</label><input class="input" id="u-name" name="name" autocomplete="off"><p class="field-error"></p></div>
          <div class="field"><label for="u-email">Work e-mail</label><input class="input" id="u-email" name="email" type="email" autocomplete="off"><p class="field-error"></p></div>
          <div class="field"><label for="u-role">Role</label><select class="select" id="u-role" name="role">${ROLE_ORDER.slice(1).map((r) => html`<option value="${r}">${roleLabel(r)}</option>`)}<option value="admin">Admin</option></select><p class="field-error"></p></div>
          <p class="muted small span-all">The platform creates a random temporary password. The user must change it and register an authenticator app at first sign-in.</p>
          <div class="row-end span-all"><button type="button" class="btn btn-ghost btn-sm" data-cancel-add>Cancel</button><button type="submit" class="btn btn-accent btn-sm">Create user</button></div>
        </form>
      </section>` : ""}

      ${d.roster?.enabled ? html`<section class="panel">
        <div class="panel-head"><h2>Terraform user list</h2><span class="meta mono">${d.roster.parameter}</span></div>
        <div class="panel-body">
          <p class="muted small">${d.roster.count} ${d.roster.count === 1 ? "account is" : "accounts are"} kept in <span class="mono">users.auto.tfvars</span> (variable <span class="mono">platform_users</span>). They are created again with the same role whenever the infrastructure is re-created, and their role can only be changed there, followed by <span class="mono">terraform apply</span>. A new account's temporary password is on the server: <span class="mono">sudo niletech sync-users</span>.</p>
          ${d.roster.error ? html`<p class="field-error">Couldn't read the list: ${d.roster.error}</p>` : ""}
          ${(d.roster.problems || []).map((p) => html`<p class="field-error">${p}</p>`)}
        </div>
      </section>` : ""}

      <section class="panel">
        <div class="panel-head"><h2>Accounts</h2><span class="meta">${list.length} ${list.length === 1 ? "user" : "users"} · ${list.filter((u) => u.status === "active").length} active</span></div>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>User</th><th>Role</th><th>MFA</th><th>Status</th><th>Last sign-in</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>${list.map((u) => {
            const self = u.user_id === ctx.user.user_id;
            return html`<tr class="${u.status === "disabled" ? "row-muted" : ""}">
              <td><strong>${u.name}</strong>${self ? html` <span class="badge plain">You</span>` : ""}<span class="sub-cell mono">${u.email}</span></td>
              <td>${u.managed ? html`<span>${roleLabel(u.role)}</span> <span class="badge info" title="Set in the Terraform user list (users.auto.tfvars). Change the role there and run terraform apply.">Terraform</span>` : locked(u) ? html`<span>${roleLabel(u.role)}</span>` : html`<label class="sr-only" for="role-${u.user_id}">Role for ${u.email}</label><select class="select select-sm" id="role-${u.user_id}" data-role="${u.user_id}">${ROLE_ORDER.map((r) => html`<option value="${r}" ${r === u.role ? "selected" : ""}>${roleLabel(r)}</option>`)}</select>`}</td>
              <td>${u.mfa_enrolled ? html`<span class="badge ok">Enrolled</span>` : html`<span class="badge warn">Not set up</span>`}</td>
              <td>${u.status === "disabled" ? html`<span class="badge plain">Disabled</span>` : u.locked ? html`<span class="badge crit">Locked</span>` : u.must_change_password ? html`<span class="badge info">Temporary password</span>` : html`<span class="badge ok">Active</span>`}</td>
              <td class="num">${u.last_login_at ? relative(u.last_login_at) : "Never"}</td>
              <td class="cell-actions">
                ${u.locked ? html`<button type="button" class="btn btn-ghost btn-sm" data-unlock="${u.user_id}">Unlock</button>` : ""}
                ${!self ? html`<button type="button" class="btn btn-ghost btn-sm" data-reset-pw="${u.user_id}">Reset password</button><button type="button" class="btn btn-ghost btn-sm" data-reset-mfa="${u.user_id}">Reset MFA</button>` : ""}
                ${locked(u) ? "" : html`<button type="button" class="btn btn-ghost btn-sm" data-toggle="${u.user_id}">${u.status === "active" ? "Disable" : "Enable"}</button>`}
              </td>
            </tr>`;
          })}</tbody>
        </table></div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>What each role can open</h2><span class="meta">other pages are hidden from the role's menu and refused by the server</span></div>
        <div class="table-wrap"><table class="table table-dense matrix">
          <thead><tr><th>Page</th>${ROLE_ORDER.map((r) => html`<th>${roleLabel(r)}</th>`)}</tr></thead>
          <tbody>${Object.entries(d.pages).map(([page, roles]) => html`<tr><td>${PAGES[page]?.label || page}</td>${ROLE_ORDER.map((r) => html`<td>${roles.includes(r) ? html`<span class="yes" aria-label="Yes">${icon("check", 14)}</span>` : html`<span class="no" aria-label="No">—</span>`}</td>`)}</tr>`)}</tbody>
        </table></div>
      </section>
      <section class="panel">
        <div class="panel-head"><h2>What each role can do</h2><span class="meta">actions a role can't take are not shown to it</span></div>
        <div class="table-wrap"><table class="table table-dense matrix">
          <thead><tr><th>Action</th>${ROLE_ORDER.map((r) => html`<th>${roleLabel(r)}</th>`)}</tr></thead>
          <tbody>${Object.entries(d.actions).map(([action, roles]) => html`<tr><td>${ACTION_LABELS[action] || action}</td>${ROLE_ORDER.map((r) => html`<td>${roles.includes(r) ? html`<span class="yes" aria-label="Yes">${icon("check", 14)}</span>` : html`<span class="no" aria-label="No">—</span>`}</td>`)}</tr>`)}</tbody>
        </table></div>
      </section>`);
  }

  const page = asyncPage(root, { load: () => api.get("/api/users"), draw });
  const user = (id) => data.users.find((u) => u.user_id === id);
  const offs = [
    on(root, "click", "[data-add]", () => { state.adding = true; draw(data); $("#u-name", root)?.focus(); }),
    on(root, "click", "[data-cancel-add]", () => { state.adding = false; draw(data); }),
    on(root, "submit", "#add-form", async (e) => {
      e.preventDefault();
      const form = e.target;
      const v = { name: form.name.value.trim(), email: form.email.value.trim().toLowerCase(), role: form.role.value };
      if (!showErrors(form, validate(v, { name: [rules.required("the person's name")], email: [rules.required("a work e-mail"), rules.email()] }))) return;
      try {
        const result = await api.post("/api/users", v);
        state.adding = false;
        await page.refresh();
        showSecret("User created", result.email, result.temporary_password);
      } catch (error) {
        if (error.field) showErrors(form, { [error.field]: error.message });
        else toast("Couldn't create the user", { tone: "error", detail: error.message });
      }
    }),
    on(root, "change", "[data-role]", async (e) => {
      const u = user(e.target.dataset.role);
      const to = e.target.value;
      if (to === "admin") {
        const ok = await confirmDialog({ title: "Make this user an admin?", body: html`<p><span class="mono">${u.email}</span> will see every page, including users, settings and the audit log.</p>`, confirmLabel: "Make admin", tone: "danger" });
        if (!ok) { e.target.value = u.role; return; }
      }
      const done = await act(e.target, () => api.patch(`/api/users/${u.user_id}`, { role: to }), { success: `${u.email} is now ${data.roles[to].label}. Their open sessions were signed out.` });
      if (!done) e.target.value = u.role;
      page.refresh();
    }),
    on(root, "click", "[data-toggle]", async (_, b) => {
      const u = user(b.dataset.toggle);
      const disabling = u.status === "active";
      if (disabling) {
        const ok = await confirmDialog({ title: "Disable this account?", body: html`<p><span class="mono">${u.email}</span> is signed out at once and can't sign in until an admin enables the account again.</p>`, confirmLabel: "Disable", tone: "danger" });
        if (!ok) return;
      }
      await act(b, () => api.patch(`/api/users/${u.user_id}`, { status: disabling ? "disabled" : "active" }), { success: disabling ? "Account disabled" : "Account enabled" });
      page.refresh();
    }),
    on(root, "click", "[data-reset-mfa]", async (_, b) => {
      const u = user(b.dataset.resetMfa);
      const ok = await confirmDialog({ title: "Reset MFA?", body: html`<p>The authenticator registered to <span class="mono">${u.email}</span> stops working and they are signed out. At the next sign-in they register a new one.</p>`, confirmLabel: "Reset MFA", tone: "danger" });
      if (!ok) return;
      await act(b, () => api.post(`/api/users/${u.user_id}/reset-mfa`), { success: "MFA reset" });
      page.refresh();
    }),
    on(root, "click", "[data-reset-pw]", async (_, b) => {
      const u = user(b.dataset.resetPw);
      const ok = await confirmDialog({ title: "Issue a temporary password?", body: html`<p><span class="mono">${u.email}</span> is signed out, and their current password stops working.</p>`, confirmLabel: "Reset password", tone: "danger" });
      if (!ok) return;
      const result = await act(b, () => api.post(`/api/users/${u.user_id}/reset-password`));
      if (result) { showSecret("Temporary password", result.email, result.temporary_password); page.refresh(); }
    }),
    on(root, "click", "[data-unlock]", async (_, b) => {
      await act(b, () => api.post(`/api/users/${b.dataset.unlock}/unlock`), { success: "Account unlocked" });
      page.refresh();
    }),
  ];
  return () => { page.stop(); offs.forEach((o) => o()); };
}
