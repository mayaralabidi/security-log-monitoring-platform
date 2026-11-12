(() => {
  const root = document.documentElement;
  const btn = document.getElementById("theme-toggle");
  const label = () => { btn.textContent = root.dataset.bsTheme === "dark" ? "Light mode" : "Dark mode"; };
  label();
  btn.addEventListener("click", () => {
    const next = root.dataset.bsTheme === "dark" ? "light" : "dark";
    root.dataset.bsTheme = next;
    try { localStorage.setItem("theme", next); } catch (_) {}
    label();
    window.dispatchEvent(new Event("themechange"));
  });
  const health = document.getElementById("health");
  fetch("/api/v1/health").then(r => r.json()).then(d => {
    const down = Object.entries(d.services).filter(([, v]) => v !== "up").map(([k]) => k);
    health.textContent = down.length ? "Degraded: " + down.join(", ") + " unreachable" : "Elasticsearch and MongoDB: all healthy";
  }).catch(() => { health.textContent = "Status unavailable"; });
})();
