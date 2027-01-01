// Hash router. Views are plain names (#track, #incidents) so links can be
// bookmarked and shared; detail state (selected incident, filters) stays in memory.

export function createRouter({ routes, fallback, onRoute }) {
  let current = null;
  let cleanup = null;

  function resolve() {
    const name = decodeURIComponent((location.hash || "").replace(/^#/, ""));
    return routes[name] ? name : fallback;
  }

  function run() {
    const name = resolve();
    if (typeof cleanup === "function") cleanup();
    cleanup = null;
    current = name;
    cleanup = onRoute(name, routes[name]) || null;
  }

  return {
    start() {
      window.addEventListener("hashchange", run);
      run();
    },
    go(name) {
      if (`#${name}` === location.hash) run();
      else location.hash = name;
    },
    refresh: run,
    stop() {
      window.removeEventListener("hashchange", run);
      if (typeof cleanup === "function") cleanup();
      cleanup = null;
    },
    get current() { return current; },
  };
}
