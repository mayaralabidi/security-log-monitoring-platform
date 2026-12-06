(() => {
  const root = document.documentElement;
  const btn = document.getElementById("theme-toggle");
  const label = document.getElementById("theme-label");
  const setLabel = () => { if (label) label.textContent = root.dataset.bsTheme === "dark" ? "Light mode" : "Dark mode"; };
  setLabel();
  if (btn) btn.addEventListener("click", () => {
    const next = root.dataset.bsTheme === "dark" ? "light" : "dark";
    root.dataset.bsTheme = next;
    try { localStorage.setItem("theme", next); } catch (_) {}
    setLabel();
    window.dispatchEvent(new Event("themechange"));
  });

  const burger = document.getElementById("nav-toggle");
  if (burger) burger.addEventListener("click", () => document.body.classList.toggle("nav-open"));

  const menu = document.querySelector(".slm-menu");
  if (menu) {
    document.addEventListener("click", e => { if (!menu.contains(e.target)) menu.removeAttribute("open"); });
    document.addEventListener("keydown", e => { if (e.key === "Escape") menu.removeAttribute("open"); });
  }

  const health = document.getElementById("health");
  if (health) {
    const NAMES = {elasticsearch: "Elasticsearch", mongodb: "MongoDB", redis: "Redis"};
    fetch("/api/v1/health").then(r => r.json()).then(d => {
      const all = Object.keys(d.services);
      const down = all.filter(k => d.services[k] !== "up");
      const nm = k => NAMES[k] || k;
      health.dataset.state = down.length ? "bad" : "ok";
      health.textContent = down.length ? "Degraded: " + down.map(nm).join(", ") + " unreachable" : all.map(nm).join(", ") + ": all healthy";
    }).catch(() => { health.dataset.state = "bad"; health.textContent = "Status unavailable"; });
  }
})();
