(() => {
  const $ = (id) => document.getElementById("al-" + id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
  const SEV = { critical: "danger", high: "warning", medium: "info", low: "secondary" };
  const STATE = { open: "info", acknowledged: "success", resolved: "secondary", snoozed: "secondary" };
  const fmt = (t) => (t ? t.replace("T", " ").slice(0, 19) : "-");
  const view = { status: "open", page: 1 };
  let current = null;

  async function api(method, url, body) {
    const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
    return d;
  }
  const fail = (e) => { const b = $("err"); b.textContent = e.message; b.classList.remove("d-none"); };

  async function act(id, action, minutes) {
    try { await api("POST", `/api/alerts/${id}/action`, minutes ? { action, minutes } : { action }); $("err").classList.add("d-none"); }
    catch (e) { fail(e); }
    load();
  }
  const btn = (label, cls, fn) => { const b = el("button", "btn btn-sm " + cls, label); b.onclick = fn; return b; };

  function actions(a) {
    const box = el("div", "d-flex flex-wrap gap-2 align-items-center");
    if (a.status === "open") box.append(btn("Acknowledge", "btn-outline-primary", () => act(a.id, "acknowledge")));
    if (a.status !== "resolved") box.append(btn("Resolve", "btn-outline-success", () => act(a.id, "resolve")));
    if (a.status === "open" || a.status === "acknowledged") {
      const sel = el("select", "form-select form-select-sm w-auto");
      [["", "Snooze"], ["60", "1 hour"], ["240", "4 hours"], ["1440", "24 hours"]].forEach(([v, t]) => { const o = el("option", "", t); o.value = v; sel.append(o); });
      sel.onchange = () => { if (sel.value) act(a.id, "snooze", parseInt(sel.value, 10)); };
      box.append(sel);
    }
    if (a.status === "resolved" || a.status === "snoozed") box.append(btn("Reopen", "btn-outline-secondary", () => act(a.id, "reopen")));
    box.append(btn("Details" + (a.comments_count ? " (" + a.comments_count + ")" : ""), "btn-outline-secondary", () => openDetail(a.id)));
    return box;
  }

  function row(a) {
    const tr = el("tr");
    tr.append(el("td", "text-nowrap font-monospace small", fmt(a.raised_at)));
    const sev = el("td"); sev.append(el("span", "badge text-bg-" + (SEV[a.severity] || "secondary"), a.severity)); tr.append(sev);
    tr.append(el("td", "", a.rule_name), el("td", "font-monospace small", a.key), el("td", "text-end", a.count.toLocaleString()));
    const st = el("td"); st.append(el("span", "badge text-bg-" + (STATE[a.status] || "secondary"), a.status));
    if (a.status === "snoozed" && a.snoozed_until) st.append(el("div", "small text-secondary", "until " + fmt(a.snoozed_until).slice(11, 16)));
    tr.append(st);
    const ac = el("td"); ac.append(actions(a)); tr.append(ac);
    return tr;
  }

  async function load() {
    try {
      const d = await api("GET", `/api/alerts?status=${view.status}&page=${view.page}&per_page=15`);
      $("err").classList.add("d-none");
      Object.entries(d.counts).forEach(([k, v]) => { $("c-" + k).textContent = v; });
      document.querySelectorAll("#al-tabs button").forEach((b) => {
        b.className = "btn btn-sm " + (b.dataset.status === view.status ? "btn-primary" : "btn-outline-secondary");
      });
      const tb = $("rows"); tb.replaceChildren();
      if (!d.alerts.length) { const tr = el("tr"); const td = el("td", "text-secondary", "No alerts here."); td.colSpan = 7; tr.append(td); tb.append(tr); }
      d.alerts.forEach((a) => tb.append(row(a)));
      $("pager").textContent = `${d.total.toLocaleString()} alert${d.total === 1 ? "" : "s"} · page ${d.page} of ${d.pages}`;
      $("prev").disabled = d.page <= 1; $("next").disabled = d.page >= d.pages;
    } catch (e) { fail(e); }
  }

  function renderDetail(a) {
    $("d-title").textContent = a.rule_name;
    const f = $("d-fields"); f.replaceChildren();
    [["Severity", a.severity], ["Source", a.key], ["Events", String(a.count)], ["Window", a.window_minutes + " minutes"],
     ["Status", a.status], ["Raised (UTC)", fmt(a.raised_at)], ["Acknowledged by", a.acknowledged_by || "-"], ["Resolved by", a.resolved_by || "-"]]
      .forEach(([k, v]) => f.append(el("dt", "col-sm-4", k), el("dd", "col-sm-8", v)));
    const ul = $("d-comments"); ul.replaceChildren();
    if (!a.comments.length) ul.append(el("li", "text-secondary", "No comments yet."));
    a.comments.forEach((c) => {
      const li = el("li", "mb-2");
      li.append(el("div", "small text-secondary", c.user + " · " + fmt(c.ts)), el("div", "", c.text));
      ul.append(li);
    });
  }
  async function openDetail(id) {
    current = id;
    try { renderDetail(await api("GET", "/api/alerts/" + id)); bootstrap.Modal.getOrCreateInstance($("detail")).show(); }
    catch (e) { fail(e); }
  }
  $("d-form").onsubmit = async (ev) => {
    ev.preventDefault();
    try { renderDetail(await api("POST", `/api/alerts/${current}/comments`, { text: $("d-text").value })); $("d-text").value = ""; load(); }
    catch (e) { fail(e); }
  };

  document.querySelectorAll("#al-tabs button").forEach((b) => b.addEventListener("click", () => { view.status = b.dataset.status; view.page = 1; load(); }));
  $("prev").onclick = () => { view.page -= 1; load(); };
  $("next").onclick = () => { view.page += 1; load(); };

  fetch("/api/alerts/worker").then((r) => r.json()).then((d) => {
    const w = $("worker");
    w.textContent = d.running ? "Worker running · last check " + d.last_check_seconds + " s ago" : "Worker not running";
    w.className = "badge text-bg-" + (d.running ? "success" : "danger");
  }).catch(() => {});
  load();
  setInterval(() => { if (!document.getElementById("tab-alerts").hidden) load(); }, 20000);
})();
