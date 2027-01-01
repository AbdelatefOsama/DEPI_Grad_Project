import { html, render, on, $ } from "../../lib/dom.js";
import { rules, validate, showErrors } from "../../lib/validate.js";
import { toast } from "../../lib/ui.js";
import { api } from "../../lib/api.js";

/** Change-password form shown in a drawer. Other sessions of the user are signed out. */
export function accountForm(body) {
  render(body, html`
    <form id="account-form" class="stack" novalidate>
      <p class="muted small">Changing your password signs you out everywhere else.</p>
      <div class="field"><label for="acc-current">Current password</label><input class="input" id="acc-current" name="current" type="password" autocomplete="current-password"><p class="field-error"></p></div>
      <div class="field"><label for="acc-password">New password</label><input class="input" id="acc-password" name="password" type="password" autocomplete="new-password"><p class="hint">At least 12 characters, mixing three of: lower-case, upper-case, digits, symbols.</p><p class="field-error"></p></div>
      <div class="field"><label for="acc-confirm">Repeat new password</label><input class="input" id="acc-confirm" name="confirm" type="password" autocomplete="new-password"><p class="field-error"></p></div>
      <p class="form-error" role="alert"></p>
      <div class="row-end"><button type="submit" class="btn btn-accent btn-sm">Change password</button></div>
    </form>`);
  {
    const form = $("#account-form", body);
    const off = on(body, "submit", "#account-form", async (e) => {
      e.preventDefault();
      const v = { current: form.current.value, password: form.password.value, confirm: form.confirm.value };
      const errors = validate(v, { current: [rules.required("your current password")], password: [rules.required("a new password")] });
      if (!errors.confirm && v.password !== v.confirm) errors.confirm = "The passwords don't match.";
      if (!showErrors(form, errors)) return;
      try {
        await api.post("/api/auth/password", { current: v.current, password: v.password });
        off();
        form.closest(".overlay")?.querySelector("[data-close]")?.click();
        toast("Password changed", { detail: "Your other sessions were signed out." });
      } catch (error) {
        if (error.field) showErrors(form, { [error.field]: error.message });
        else $(".form-error", form).textContent = error.message;
      }
    });
  }
}
