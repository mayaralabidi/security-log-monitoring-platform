(() => {
  const $ = (id) => document.getElementById("an-" + id);
  const section = document.getElementById("tab-anomalies");
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
  const n = (v) => (v === null || v === undefined) ? "–" : Number(v).toLocaleString("en-US");
  const fmt = (t) => (t ? t.replace("T", " ").slice(0, 19) : "-");
  const TONE = { new: "info", reviewed: "success", dismissed: "secondary" };
  const PER = 10;
  const view = { status: "new", hours: 24, page: 1 };
  let seq = 0;

  async function api(method, url, body) {
    const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
    return d;
  }
  const fail = (e) => { const b = $("err"); b.textContent = e.message; b.classList.remove("d-none"); };
  const btn = (label, cls, fn) => { const b = el("button", "btn btn-sm " + cls, label); b.type = "button"; b.onclick = fn; return b; };

  function fmtVal(f, v) {
    if (typeof v !== "number") return "–";
    if (f.startsWith("ratio_")) return Math.round(v * 100) + " %";
    if (f === "request_rate") return v.toFixed(2) + "/s";
    return Number.isInteger(v) ? String(v) : v.toFixed(2);
  }

  async function loadModel() {
    const m = await api("GET", "/api/anomalies/model");
    const s = $("state");
    if (m.state === "none") {
      s.textContent = "No worker yet"; s.className = "badge text-bg-secondary";
      $("model").textContent = "The ML worker has not reported yet.";
      return;
    }
    const on = m.state === "active";
    s.textContent = on ? "Worker active" : "Worker silent";
    s.className = "badge text-bg-" + (on ? "success" : "danger");
    $("model").textContent = `Model ${m.version}, trained ${fmt(m.trained_at)} UTC on ${n(m.train_windows)} windows, threshold ${Number(m.threshold).toFixed(3)}, last check ${m.seconds_since_tick} s ago`;
  }

  async function setStatus(e, status) {
    try { await api("POST", "/api/anomalies/review", { status, ip: e.ip, start: e.start, end: e.last_window_end }); }
    catch (x) { fail(x); return; }
    refresh();
  }

  function row(e) {
    const tr = el("tr");
    const ep = el("td", "small");
    ep.append(el("div", "text-nowrap", fmt(e.start)),
              el("div", "text-secondary", `${e.windows} window${e.windows === 1 ? "" : "s"}, until ${fmt(e.last_window_end).slice(11)}`));
    const sc = el("td");
    sc.append(el("div", "fw-semibold", Number(e.max_score).toFixed(2)), el("div", "small text-secondary", "threshold " + Number(e.threshold).toFixed(2)));
    const why = el("td"), chips = el("div", "d-flex flex-wrap gap-1");
    (e.top_features || []).forEach((f) => {
      const c = el("span", "badge text-bg-secondary fw-normal", `${f.feature} ${fmtVal(f.feature, f.value)}`);
      c.title = `Normal average ${fmtVal(f.feature, f.normal_mean)}, z-score ${Number(f.z).toFixed(1)}`;
      chips.append(c);
    });
    why.append(chips);
    const st = el("td"); st.append(el("span", "badge text-bg-" + (TONE[e.status] || "secondary"), e.status));
    const ac = el("td"), box = el("div", "d-flex flex-wrap gap-2");
    if (e.status === "new") {
      box.append(btn("Review", "btn-outline-success", () => setStatus(e, "reviewed")), btn("Dismiss", "btn-outline-secondary", () => setStatus(e, "dismissed")));
    } else {
      box.append(btn("Reopen", "btn-outline-secondary", () => setStatus(e, "new")));
    }
    ac.append(box);
    tr.append(el("td", "text-nowrap font-monospace small", fmt(e.detected_at)), el("td", "font-monospace", e.ip), ep, sc, why, st, ac);
    return tr;
  }

  async function loadList() {
    const mine = ++seq;
    const d = await api("GET", `/api/anomalies?status=${view.status}&hours=${view.hours}&page=${view.page}&per_page=${PER}`);
    if (mine !== seq) return;
    ["new", "reviewed", "dismissed"].forEach((k) => { $("c-" + k).textContent = d.counts[k]; });
    document.querySelectorAll("#an-tabs button").forEach((b) => {
      b.className = "btn btn-sm " + (b.dataset.status === view.status ? "btn-primary" : "btn-outline-secondary");
    });
    const tb = $("rows"); tb.replaceChildren();
    if (!d.episodes.length) {
      const tr = el("tr"), td = el("td", "text-secondary", "No anomalies here."); td.colSpan = 7; tr.append(td); tb.append(tr);
    }
    d.episodes.forEach((e) => tb.append(row(e)));
    $("pager").textContent = `${n(d.total)} episode${d.total === 1 ? "" : "s"}, page ${d.page} of ${d.pages}` + (d.truncated ? ", only the most recent windows are shown" : "");
    $("prev").disabled = d.page <= 1; $("next").disabled = d.page >= d.pages;
  }

  async function refresh() {
    try { await Promise.all([loadList(), loadModel()]); $("err").classList.add("d-none"); }
    catch (e) { fail(e); }
  }

  document.querySelectorAll("#an-tabs button").forEach((b) => b.addEventListener("click", () => { view.status = b.dataset.status; view.page = 1; refresh(); }));
  $("hours").addEventListener("change", () => { view.hours = parseInt($("hours").value, 10); view.page = 1; refresh(); });
  $("prev").onclick = () => { view.page -= 1; refresh(); };
  $("next").onclick = () => { view.page += 1; refresh(); };

  // Poll only while the tab is visible. data.js shows the tab in its own hashchange listener,
  // so the check is deferred: it works whichever of the two scripts is loaded first
  const tick = () => { if (!section.hidden) refresh(); };
  window.addEventListener("hashchange", () => setTimeout(tick, 0));
  setTimeout(tick, 0);
  setInterval(tick, 15000);
})();
