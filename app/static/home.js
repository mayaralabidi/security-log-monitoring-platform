// All values go through textContent: log messages can contain attacker-controlled text.
const $ = id => document.getElementById(id);
const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const BADGE = {CRITICAL: "danger", ERROR: "warning", WARNING: "info", INFO: "secondary", DEBUG: "dark"};
const n = v => (v === null || v === undefined) ? "–" : Number(v).toLocaleString("en-US");
let chart = null;

function drawChart(buckets) {
  const labels = buckets.map(b => b.t.slice(5, 10) + " " + b.t.slice(11, 16));
  const data = buckets.map(b => b.count);
  if (chart) { chart.data.labels = labels; chart.data.datasets[0].data = data; chart.update(); return; }
  chart = new Chart($("chart"), {
    type: "bar",
    data: {labels, datasets: [{label: "Logs", data, backgroundColor: "#14b8a6"}]},
    options: {maintainAspectRatio: false, plugins: {legend: {display: false}},
              scales: {x: {ticks: {maxTicksLimit: 8}}, y: {beginAtZero: true}}}
  });
}

async function refresh() {
  try {
    const [rs, rl] = await Promise.all([fetch("/api/v1/stats?hours=24"), fetch("/api/v1/logs?per_page=5")]);
    const s = await rs.json(), l = await rl.json();
    if (!rs.ok) throw new Error(s.error || "Stats unavailable");
    if (!rl.ok) throw new Error(l.error || "Logs unavailable");
    $("err").classList.add("d-none");
    $("k-total").textContent = n(s.total_logs);
    $("k-today").textContent = n(s.logs_today);
    $("k-errors").textContent = n(s.error_logs);
    $("k-files").textContent = n(s.files_uploaded);
    $("k-auth").textContent = s.auth_success_rate === null ? "–" : s.auth_success_rate + " %";
    drawChart(s.logs_per_hour.buckets);
    const ips = $("ips"); ips.replaceChildren();
    if (!s.top_failing_ips.length) { const tr = el("tr"); const td = el("td", "text-secondary", "No failed logins."); td.colSpan = 3; tr.append(td); ips.append(tr); }
    s.top_failing_ips.forEach(i => {
      const tr = el("tr");
      tr.append(el("td", "font-monospace", i.ip), el("td", "", i.country || "-"), el("td", "text-end", n(i.failures)));
      ips.append(tr);
    });
    const tb = $("latest"); tb.replaceChildren();
    l.logs.forEach(x => {
      const tr = el("tr");
      tr.append(el("td", "text-nowrap font-monospace", (x.time || "").replace("T", " ").slice(0, 19)));
      const lv = el("td"); lv.append(el("span", "badge text-bg-" + (BADGE[x.level] || "secondary"), x.level || "-")); tr.append(lv);
      tr.append(el("td", "", x.service || "-"), el("td", "", x.message || ""));
      tb.append(tr);
    });
    $("updated").textContent = "Last 24 hours. Updated " + new Date().toLocaleTimeString() + ", refreshes every 30 s.";
  } catch (e) {
    $("err").textContent = e.message; $("err").classList.remove("d-none");
  }
}
function themeColors() {
  const st = getComputedStyle(document.body);
  Chart.defaults.color = st.color;
  Chart.defaults.borderColor = st.getPropertyValue("--bs-border-color");
}
themeColors();
window.addEventListener("themechange", () => { themeColors(); if (chart) { chart.destroy(); chart = null; refresh(); } });
refresh();
setInterval(refresh, 30000);
