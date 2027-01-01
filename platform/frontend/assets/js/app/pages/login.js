import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { rules, validate, showErrors } from "../../lib/validate.js";
import { copyText } from "../../lib/ui.js";
import { api } from "../../lib/api.js";
import { qrSvg } from "../components/qr.js";

const PASSWORD_HINT = "At least 12 characters, mixing three of: lower-case, upper-case, digits, symbols.";

/**
 * Sign-in flow. `state` comes from GET /api/auth/session:
 *   { stage: null, setup_required } | { stage: "change_password" | "enrol" | "mfa", email }
 * Calls onDone() once the session is active.
 */
export function signIn(root, state, onDone) {
  const brand = html`<div class="brand brand-lg">
    <span class="brand-mark">${icon("shield", 18)}</span>
    <div><strong>NileTech Cloud Security</strong><span>Security operations platform</span></div>
  </div>`;

  function card(title, lead, body) {
    render(root, html`<div class="login login-single"><section class="login-card">${brand}<h1>${title}</h1>${lead ? html`<p class="muted">${lead}</p>` : ""}${body}</section></div>`);
    const first = root.querySelector("input:not([type=hidden])");
    if (first) first.focus();
  }

  function fail(form, error, fallbackField) {
    const out = $(".form-error", form);
    if (error.field && form.elements[error.field]) {
      showErrors(form, { [error.field]: error.message });
      out.textContent = "";
    } else {
      out.textContent = error.message;
    }
    if (fallbackField && form.elements[fallbackField]) {
      form.elements[fallbackField].value = "";
      form.elements[fallbackField].focus();
    }
  }

  async function busy(form, fn) {
    const button = $("button[type=submit]", form);
    button.disabled = true;
    try { await fn(); } finally { if (button.isConnected) button.disabled = false; }
  }

  // ---------- first run ----------
  function setup() {
    card("Set up the platform", "Create the first admin account. You'll need the one-time setup token from the server.", html`
      <form id="setup-form" novalidate>
        <div class="field"><label for="token">Setup token</label><input class="input mono" id="token" name="token" autocomplete="off" spellcheck="false"><p class="hint">On the server: <span class="mono">sudo cat /var/lib/niletech/setup-token</span></p><p class="field-error"></p></div>
        <div class="field"><label for="name">Full name</label><input class="input" id="name" name="name" autocomplete="name"><p class="field-error"></p></div>
        <div class="field"><label for="email">Work e-mail</label><input class="input" id="email" name="email" type="email" autocomplete="username"><p class="field-error"></p></div>
        <div class="field"><label for="password">Password</label><input class="input" id="password" name="password" type="password" autocomplete="new-password"><p class="hint">${PASSWORD_HINT}</p><p class="field-error"></p></div>
        <div class="field"><label for="confirm">Repeat password</label><input class="input" id="confirm" name="confirm" type="password" autocomplete="new-password"><p class="field-error"></p></div>
        <p class="form-error" role="alert"></p>
        <button class="btn btn-accent btn-block" type="submit">Create admin account</button>
      </form>`);
  }

  // ---------- e-mail + password ----------
  function password(message = "") {
    card("Sign in", "Reachable only over the NileTech VPN.", html`
      <form id="login-form" novalidate>
        <div class="field"><label for="email">Work e-mail</label><input class="input" id="email" name="email" type="email" autocomplete="username"><p class="field-error"></p></div>
        <div class="field"><label for="password">Password</label><input class="input" id="password" name="password" type="password" autocomplete="current-password"><p class="field-error"></p></div>
        <p class="form-error" role="alert">${message}</p>
        <button class="btn btn-accent btn-block" type="submit">Continue</button>
      </form>
      <p class="muted small login-foot">Forgot your password or lost your phone? Ask a platform admin to reset it.</p>`);
  }

  // ---------- temporary password ----------
  function changePassword() {
    card("Choose your password", "You signed in with a temporary password. Choose your own before you continue.", html`
      <form id="change-form" novalidate>
        <div class="field"><label for="password">New password</label><input class="input" id="password" name="password" type="password" autocomplete="new-password"><p class="hint">${PASSWORD_HINT}</p><p class="field-error"></p></div>
        <div class="field"><label for="confirm">Repeat password</label><input class="input" id="confirm" name="confirm" type="password" autocomplete="new-password"><p class="field-error"></p></div>
        <p class="form-error" role="alert"></p>
        <button class="btn btn-accent btn-block" type="submit">Save password</button>
        <button class="btn btn-ghost btn-block" type="button" data-restart>Use a different account</button>
      </form>`);
  }

  // ---------- authenticator registration ----------
  async function enrol() {
    card("Set up two-step verification", "Scan the code with an authenticator app (Microsoft Authenticator, Google Authenticator, Authy), then enter the 6-digit code it shows.", html`<div id="enrol-body" class="loading"><span class="spinner"></span><span>Preparing…</span></div>`);
    try {
      const info = await api.get("/api/auth/enrol");
      render($("#enrol-body", root), html`
        <div class="enrol">
          <div class="qr-wrap">${qrSvg(info.uri)}</div>
          <div class="field"><span class="label">Can't scan? Enter this key</span><div class="secret-row"><code class="code secret" id="mfa-secret">${info.secret.replace(/(.{4})/g, "$1 ").trim()}</code><button type="button" class="btn btn-quiet btn-sm" data-copy-secret>${icon("copy", 13)} Copy</button></div><p class="hint">Account ${info.account} · time-based · 6 digits</p></div>
        </div>
        <form id="enrol-form" novalidate>
          <div class="field"><label for="code">Code from the app</label><input class="input input-code mono" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="000000"><p class="field-error"></p></div>
          <p class="form-error" role="alert"></p>
          <button class="btn btn-accent btn-block" type="submit">Verify and finish</button>
          <button class="btn btn-ghost btn-block" type="button" data-restart>Use a different account</button>
        </form>`);
      $("#enrol-body", root).classList.remove("loading");
      $("#code", root).focus();
    } catch (error) {
      password(error.message);
    }
  }

  // ---------- TOTP ----------
  function mfa(email) {
    card("Two-step verification", html`Enter the 6-digit code from the authenticator app registered to <span class="mono">${email}</span>.`, html`
      <form id="mfa-form" novalidate>
        <div class="field"><label for="code">Authentication code</label><input class="input input-code mono" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="000000"><p class="field-error"></p></div>
        <p class="form-error" role="alert"></p>
        <button class="btn btn-accent btn-block" type="submit">Verify and sign in</button>
        <button class="btn btn-ghost btn-block" type="button" data-restart>Use a different account</button>
      </form>`);
  }

  let email = state.email || "";
  function go(stage, message) {
    if (stage === "active") return finish();
    if (stage === "change_password") return changePassword();
    if (stage === "enrol") return enrol();
    if (stage === "mfa") return mfa(email);
    return password(message);
  }

  const passwordRules = [rules.required("a password")];
  const offs = [
    on(root, "submit", "#setup-form", (e) => {
      e.preventDefault();
      const form = e.target;
      const v = { token: form.token.value.trim(), name: form.name.value.trim(), email: form.email.value.trim(), password: form.password.value, confirm: form.confirm.value };
      const errors = validate(v, { token: [rules.required("the setup token")], name: [rules.required("your name")], email: [rules.required("your work e-mail"), rules.email()], password: passwordRules });
      if (!errors.confirm && v.password !== v.confirm) errors.confirm = "The passwords don't match.";
      if (!showErrors(form, errors)) return;
      busy(form, async () => {
        try {
          await api.post("/api/setup", { token: v.token, name: v.name, email: v.email, password: v.password });
          email = v.email.toLowerCase();
          const step = await api.post("/api/auth/login", { email: v.email, password: v.password });
          go(step.stage);
        } catch (error) { fail(form, error); }
      });
    }),
    on(root, "submit", "#login-form", (e) => {
      e.preventDefault();
      const form = e.target;
      const v = { email: form.email.value.trim(), password: form.password.value };
      const errors = validate(v, { email: [rules.required("your work e-mail"), rules.email()], password: passwordRules });
      if (!showErrors(form, errors)) return;
      busy(form, async () => {
        try {
          const step = await api.post("/api/auth/login", v);
          email = v.email.toLowerCase();
          go(step.stage);
        } catch (error) { fail(form, error, "password"); }
      });
    }),
    on(root, "submit", "#change-form", (e) => {
      e.preventDefault();
      const form = e.target;
      const v = { password: form.password.value, confirm: form.confirm.value };
      const errors = validate(v, { password: passwordRules });
      if (!errors.confirm && v.password !== v.confirm) errors.confirm = "The passwords don't match.";
      if (!showErrors(form, errors)) return;
      busy(form, async () => {
        try { go((await api.post("/api/auth/password", { password: v.password })).stage); } catch (error) { if (error.status === 401) password("Your sign-in expired. Start again."); else fail(form, error); }
      });
    }),
    on(root, "submit", "#enrol-form, #mfa-form", (e) => {
      e.preventDefault();
      const form = e.target;
      const code = form.code.value.replace(/\s/g, "");
      if (!showErrors(form, validate({ code }, { code: [rules.required("the 6-digit code")] }))) return;
      busy(form, async () => {
        try {
          await api.post(form.id === "enrol-form" ? "/api/auth/enrol" : "/api/auth/mfa", { code });
          finish();
        } catch (error) {
          if (error.status === 423 || error.status === 401 && error.code !== "invalid_code") password(error.message);
          else fail(form, error, "code");
        }
      });
    }),
    on(root, "click", "[data-restart]", async () => { await api.post("/api/auth/logout").catch(() => {}); password(); }),
    on(root, "click", "[data-copy-secret]", (_, btn) => copyText($("#mfa-secret", root).textContent.replace(/\s/g, ""), $("#mfa-secret", root) || btn)),
  ];

  function finish() {
    offs.forEach((off) => off());
    onDone();
  }

  if (state.setup_required) setup();
  else go(state.stage);
}
