import { render, on } from "../../lib/dom.js";
import { toast } from "../../lib/ui.js";
import { loading, pageError } from "./widgets.js";

/**
 * Load a page's data, draw it, and keep it fresh.
 * Returns { refresh, stop, data } — call stop() from the page's cleanup.
 */
export function asyncPage(root, { load, draw, interval = 0, loadingText }) {
  let alive = true;
  let data = null;
  let running = null;
  render(root, loading(loadingText));

  async function refresh(auto = false) {
    if (running) return running;
    running = (async () => {
      try {
        const next = await load(auto === true);
        if (!alive) return;
        data = next;
        draw(data);
      } catch (error) {
        if (!alive) return;
        if (error.status === 401) return; // the shell handles ended sessions
        if (!data) render(root, pageError(error));
        else toast("Couldn't refresh", { tone: "error", detail: error.message });
      } finally {
        running = null;
      }
    })();
    return running;
  }

  const off = on(root, "click", "[data-retry]", () => { render(root, loading(loadingText)); refresh(); });
  const manual = () => refresh(false);
  refresh();
  // Automatic refreshes pass auto=true so pages can mark them passive (they must not keep an idle session alive).
  const timer = interval ? setInterval(() => refresh(true), interval) : null;
  return {
    refresh: manual,
    get data() { return data; },
    stop() { alive = false; off(); if (timer) clearInterval(timer); },
  };
}

/** Run an action button: disable it while the request runs, report errors as a toast. */
export async function act(button, fn, { success, error: errorTitle = "That didn't work" } = {}) {
  if (button) button.disabled = true;
  try {
    const result = await fn();
    if (success) toast(typeof success === "function" ? success(result) : success);
    return result;
  } catch (error) {
    if (error.status !== 401) toast(errorTitle, { tone: "error", detail: error.message });
    return undefined;
  } finally {
    if (button && button.isConnected) button.disabled = false;
  }
}
