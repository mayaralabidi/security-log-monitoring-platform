(() => {
  const $ = (id) => document.getElementById("ru-" + id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
  const SEV = { critical: "danger", high: "warning", medium: "info", low: "secondary" };
  let editing = null;
  const FILTERS = [["action", "f-action"], ["outcome", "f-outcome"], ["level", "f-level"], ["service", "f-service"]];

  async function api(method, url, body) {
    const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
    return d;
  }
  const fail = (e) => { const b = $("err"); b.textContent = e.message; b.classList.remove("d-none"); };
  const clear = () => $("err").classList.add("d-none");

  function collect() {
    const kind = $("kind").value, filters = {};
    FILTERS.forEach(([k, id]) => { if ($(id).value) filters[k] = $(id).value; });
    const body = {
      name: $("name").value.trim(), description: $("description").value.trim(), kind, filters,
      group_by: kind === "silence" ? "none" : $("group_by").value,
      threshold: kind === "silence" ? 1 : parseInt($("threshold").value, 10),
      window_minutes: parseInt($("window").value, 10), severity: $("severity").value,
      cooldown_minutes: parseInt($("cooldown").value, 10), active: $("active").checked, block_ip: $("block").checked,
    };
    if (kind === "regex") body.pattern = $("pattern").value;
    return body;
  }

  function summary(b) {
    const who = { none: "", "source.ip": " from the same IP address", "user.name": " for the same user" }[b.group_by] || "";
    const key = { none: "rule", "source.ip": "IP address", "user.name": "user" }[b.group_by] || "rule";
    const w = b.window_minutes + " minutes";
    const f = Object.entries(b.filters || {}).map(([k, v]) => k + " " + v).join(", ");
    let s;
    if (b.kind === "silence") s = `If no matching logs arrive within ${w}, raise a ${b.severity} alert.`;
    else if (b.kind === "regex") s = `If ${b.threshold} log line(s) matching "${b.pattern || ""}"${who} appear within ${w}, raise a ${b.severity} alert.`;
    else s = `If ${b.threshold} matching events${who} happen within ${w}, raise a ${b.severity} alert.`;
    if (f) s += ` Only events with: ${f}.`;
    if (b.block_ip) s += " Block that IP for 1 hour.";
    return s + ` Do not alert again for the same ${key} for ${b.cooldown_minutes} minutes.`;
  }

  function sync() {
    const k = $("kind").value;
    $("g-pattern").classList.toggle("d-none", k !== "regex");
    $("g-group").classList.toggle("d-none", k === "silence");
    $("g-threshold").classList.toggle("d-none", k === "silence");
    $("plain").textContent = summary(collect());
  }
  document.querySelectorAll("#ru-form input, #ru-form select").forEach((i) => i.addEventListener("input", sync));

  function fill(r) {
    editing = r ? r.id : null;
    $("form-title").textContent = r ? "Edit rule: " + r.name : "New rule";
    $("name").value = r ? r.name : ""; $("description").value = r ? r.description || "" : "";
    $("kind").value = r ? r.kind : "threshold";
    FILTERS.forEach(([k, id]) => { $(id).value = r && r.filters ? r.filters[k] || "" : ""; });
    $("pattern").value = r ? r.pattern || "" : "";
    $("group_by").value = r ? r.group_by : "source.ip"; $("threshold").value = r ? r.threshold : 10;
    $("window").value = r ? r.window_minutes : 5; $("severity").value = r ? r.severity : "high";
    $("cooldown").value = r ? r.cooldown_minutes : 30; $("block").checked = r ? r.block_ip : false; $("active").checked = r ? r.active : false;
    $("result").textContent = "Run a test to see how often this rule would have fired.";
    sync();
  }

  function condition(r) {
    const g = { none: "", "source.ip": " per IP", "user.name": " per user" }[r.group_by] || "";
    if (r.kind === "silence") return `no logs in ${r.window_minutes} min`;
    if (r.kind === "regex") return `${r.threshold} match(es) of "${r.pattern}"${g} in ${r.window_minutes} min`;
    return `${r.threshold} events${g} in ${r.window_minutes} min`;
  }

  async function load() {
    try {
      const d = await api("GET", "/api/alerts/rules");
      const tb = $("rows"); tb.replaceChildren();
      if (!d.rules.length) { const tr = el("tr"); const td = el("td", "text-secondary", "No rules yet."); td.colSpan = 6; tr.append(td); tb.append(tr); }
      d.rules.forEach((r) => {
        const tr = el("tr");
        tr.append(el("td", "", r.name), el("td", "", r.kind), el("td", "small", condition(r)));
        const sv = el("td"); sv.append(el("span", "badge text-bg-" + (SEV[r.severity] || "secondary"), r.severity)); tr.append(sv);
        const st = el("td"); st.append(el("span", "badge text-bg-" + (r.active ? "success" : "secondary"), r.active ? "Active" : "Paused")); tr.append(st);
        const ac = el("td", "d-flex gap-2");
        const edit = el("button", "btn btn-sm btn-outline-primary", "Edit"); edit.onclick = () => { fill(r); window.scrollTo({ top: 0, behavior: "smooth" }); };
        const tog = el("button", "btn btn-sm btn-outline-secondary", r.active ? "Pause" : "Activate");
        tog.onclick = async () => { try { await api("PATCH", "/api/alerts/rules/" + r.id, { active: !r.active }); clear(); } catch (e) { fail(e); } load(); };
        ac.append(edit, tog); tr.append(ac); tb.append(tr);
      });
    } catch (e) { fail(e); }
  }

  $("form").onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      if (editing) await api("PATCH", "/api/alerts/rules/" + editing, collect());
      else await api("POST", "/api/alerts/rules", collect());
      clear(); fill(null);
    } catch (e) { fail(e); }
    load();
  };
  $("cancel").onclick = () => { clear(); fill(null); };
  $("test").onclick = async () => {
    const box = $("result"); box.replaceChildren(); box.textContent = "Testing...";
    try {
      const d = await api("POST", "/api/alerts/rules/test", { ...collect(), hours: 24 }); clear();
      box.replaceChildren(el("p", "", `On the last 24 hours this rule would have fired ${d.fired} time${d.fired === 1 ? "" : "s"}.`));
      if (d.details.length) {
        const t = el("table", "table table-sm mb-2"), h = el("tr");
        ["Key", "Fired", "Peak events"].forEach((x) => h.append(el("th", "", x))); t.append(h);
        d.details.forEach((x) => { const tr = el("tr"); tr.append(el("td", "font-monospace small", x.key), el("td", "", String(x.fired)), el("td", "", String(x.peak))); t.append(tr); });
        box.append(t);
      }
      box.append(el("div", "form-text", "Approximate: fixed time windows, and only the 20 busiest keys are checked."));
    } catch (e) { box.textContent = ""; fail(e); }
  };
  fill(null);
  load();
})();
