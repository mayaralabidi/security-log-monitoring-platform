// All values go through textContent: log messages can contain attacker-controlled text.
const $ = id => document.getElementById(id);
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const BADGE = {CRITICAL: "danger", ERROR: "warning", WARNING: "info", INFO: "secondary", DEBUG: "dark"};
const n = v => (v === null || v === undefined) ? "–" : Number(v).toLocaleString("en-US");
const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const dark = () => document.documentElement.dataset.bsTheme === "dark";
const CIRC = 2 * Math.PI * 52;
let chart = null;

function drawChart(buckets) {
  const labels = buckets.map(b => b.t.slice(5, 10) + " " + b.t.slice(11, 16));
  const data = buckets.map(b => b.count);
  if (chart) { chart.data.labels = labels; chart.data.datasets[0].data = data; chart.update(); return; }
  const canvas = $("chart"), ctx = canvas.getContext("2d");
  const line = css("--slm-accent-hi");
  const g = ctx.createLinearGradient(0, 0, 0, 250);
  g.addColorStop(0, dark() ? "rgba(79,215,217,.38)" : "rgba(15,118,110,.28)");
  g.addColorStop(1, "rgba(79,215,217,0)");
  chart = new Chart(canvas, {
    type: "line",
    data: {labels, datasets: [{label: "Logs", data, borderColor: line, backgroundColor: g, fill: true, tension: .4,
      borderWidth: 2.5, pointRadius: 0, pointHoverRadius: 5, pointHoverBackgroundColor: line}]},
    options: {maintainAspectRatio: false, interaction: {mode: "index", intersect: false}, plugins: {legend: {display: false}},
      scales: {x: {grid: {display: false}, ticks: {maxTicksLimit: 8}}, y: {beginAtZero: true, grid: {color: css("--slm-border")}}}}
  });
}

function drawRing(rate) {
  const fg = $("ring");
  fg.setAttribute("stroke-dasharray", CIRC.toFixed(1));
  fg.setAttribute("stroke-dashoffset", CIRC.toFixed(1));
  const r = rate === null || rate === undefined ? 0 : Math.max(0, Math.min(100, Number(rate)));
  requestAnimationFrame(() => requestAnimationFrame(() => fg.setAttribute("stroke-dashoffset", (CIRC * (1 - r / 100)).toFixed(1))));
}

async function refresh() {
  try {
    const [rs, rl] = await Promise.all([fetch("/api/v1/stats?hours=24"), fetch("/api/v1/logs?per_page=6")]);
    const s = await rs.json(), l = await rl.json();
    if (!rs.ok) throw new Error(s.error || "Stats unavailable");
    if (!rl.ok) throw new Error(l.error || "Logs unavailable");
    $("err").classList.add("d-none");
    $("k-total").textContent = n(s.total_logs);
    $("k-today").textContent = n(s.logs_today);
    $("k-errors").textContent = n(s.error_logs);
    $("k-files").textContent = n(s.files_uploaded);
    $("k-auth").textContent = s.auth_success_rate === null ? "–" : s.auth_success_rate + "%";
    drawRing(s.auth_success_rate);
    drawChart(s.logs_per_hour.buckets);

    const ips = $("ips"); ips.replaceChildren();
    if (!s.top_failing_ips.length) { const tr = el("tr"); const td = el("td", "text-secondary", "No failed logins."); td.colSpan = 3; tr.append(td); ips.append(tr); }
    const max = Math.max(1, ...s.top_failing_ips.map(i => i.failures));
    s.top_failing_ips.forEach(i => {
      const tr = el("tr");
      const f = el("td"); const wrap = el("div", "slm-bar"); const fill = el("span"); fill.style.width = Math.round(100 * i.failures / max) + "%";
      wrap.append(fill); f.append(el("div", "small fw-semibold", n(i.failures)), wrap);
      tr.append(el("td", "font-monospace", i.ip), el("td", "", i.country || "-"), f);
      ips.append(tr);
    });

    const tb = $("latest"); tb.replaceChildren();
    l.logs.forEach(x => {
      const tr = el("tr");
      tr.append(el("td", "text-nowrap font-monospace small", (x.time || "").replace("T", " ").slice(0, 19)));
      const lv = el("td"); lv.append(el("span", "badge text-bg-" + (BADGE[x.level] || "secondary"), x.level || "-")); tr.append(lv);
      tr.append(el("td", "small", x.service || "-"), el("td", "small slm-clip", x.message || ""));
      tb.append(tr);
    });
    $("updated").textContent = "Last 24 hours. Updated " + new Date().toLocaleTimeString() + ", refreshes every 30 s.";
  } catch (e) {
    $("err").textContent = e.message; $("err").classList.remove("d-none");
  }
}
function themeColors() {
  Chart.defaults.color = css("--slm-muted");
  Chart.defaults.borderColor = css("--slm-border");
  Chart.defaults.font.family = css("--bs-font-sans-serif");
}
themeColors();
window.addEventListener("themechange", () => { themeColors(); if (chart) { chart.destroy(); chart = null; refresh(); } });
refresh();
setInterval(refresh, 30000);
