(() => {
  const $ = (id) => document.getElementById("st-" + id);
  const section = document.getElementById("tab-stream");
  const n = (v) => (v === null || v === undefined) ? "–" : Number(v).toLocaleString("en-US");
  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const STATE = { active: ["Receiving", "success"], quiet: ["Quiet", "info"], none: ["No stream events yet", "secondary"] };
  const ago = (s) => (s === null || s === undefined) ? "" : s < 60 ? s + " s ago" : s < 3600 ? Math.floor(s / 60) + " min ago" : Math.floor(s / 3600) + " h ago";
  let chart = null;

  function colors() {
    Chart.defaults.color = css("--slm-muted");
    Chart.defaults.borderColor = css("--slm-border");
    Chart.defaults.font.family = css("--bs-font-sans-serif");
  }

  function draw(rows) {
    const labels = rows.map((r) => r.t.slice(11, 16));
    const data = rows.map((r) => r.count);
    if (chart) { chart.data.labels = labels; chart.data.datasets[0].data = data; chart.update(); return; }
    chart = new Chart($("chart"), {
      type: "bar",
      data: { labels, datasets: [{ label: "Events", data, backgroundColor: css("--slm-accent-hi"), borderRadius: 3 }] },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { display: false } },
                 scales: { x: { grid: { display: false } }, y: { beginAtZero: true, grid: { color: css("--slm-border") } } } },
    });
  }

  async function refresh() {
    try {
      const r = await fetch("/api/v1/stream/status");
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
      $("err").classList.add("d-none");
      const [label, tone] = STATE[d.state] || STATE.none;
      const b = $("state"); b.textContent = label; b.className = "badge text-bg-" + tone;
      $("last").textContent = d.last_event ? d.last_event.replace("T", " ").slice(0, 19) + " UTC (" + ago(d.seconds_since_last) + ")" : "–";
      $("k15").textContent = n(d.last_15_min);
      $("k60").textContent = n(d.last_hour);
      $("krej").textContent = n(d.rejected_last_hour);
      $("krej").classList.toggle("text-danger", d.rejected_last_hour > 0);
      $("empty").classList.toggle("d-none", d.state !== "none");
      draw(d.per_minute);
    } catch (e) {
      $("err").textContent = e.message; $("err").classList.remove("d-none");
    }
  }

  // Poll only while the Stream tab is visible. data.js is loaded first, so it has already shown the tab
  const tick = () => { if (!section.hidden) refresh(); };
  colors();
  window.addEventListener("hashchange", tick);
  window.addEventListener("themechange", () => { colors(); if (chart) { chart.destroy(); chart = null; tick(); } });
  tick();
  setInterval(tick, 5000);
})();
