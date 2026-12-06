(() => {
  const $ = (id) => document.getElementById("bl-" + id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
  const admin = $("wrap").dataset.admin === "1";
  const fmt = (t) => (t ? t.replace("T", " ").slice(0, 16) : "-");

  async function api(method, url, body) {
    const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
    return d;
  }
  const fail = (e) => { const b = $("err"); b.textContent = e.message; b.classList.remove("d-none"); };

  function left(b) {
    const td = el("td", "", "");
    const bar = el("div", "progress mb-1"); bar.style.height = ".5rem";
    const fill = el("div", "progress-bar bg-danger"); fill.style.width = Math.round((100 * b.minutes_left) / b.total_minutes) + "%";
    bar.append(fill);
    td.append(bar, el("span", "small", b.minutes_left + " min left"));
    return td;
  }
  function who(b) { return b.source === "rule" ? "alert worker" : b.blocked_by; }

  function renderActive(list) {
    const tb = $("active"); tb.replaceChildren();
    if (!list.length) { const tr = el("tr"); const td = el("td", "text-secondary", "No active blocks."); td.colSpan = 5; tr.append(td); tb.append(tr); }
    list.forEach((b) => {
      const tr = el("tr");
      tr.append(el("td", "font-monospace", b.ip), el("td", "", b.reason), el("td", "", who(b)), left(b));
      const ac = el("td");
      if (admin) {
        const u = el("button", "btn btn-sm btn-outline-secondary", "Unblock");
        u.onclick = async () => { try { await api("POST", "/api/blocked-ips/" + b.id + "/release"); $("err").classList.add("d-none"); } catch (e) { fail(e); } load(); };
        ac.append(u);
      }
      tr.append(ac); tb.append(tr);
    });
  }
  function renderHistory(list) {
    const tb = $("history"); tb.replaceChildren();
    if (!list.length) { const tr = el("tr"); const td = el("td", "text-secondary", "Nothing yet."); td.colSpan = 5; tr.append(td); tb.append(tr); }
    list.forEach((b) => {
      const tr = el("tr");
      tr.append(el("td", "font-monospace", b.ip), el("td", "", b.reason), el("td", "", who(b)), el("td", "text-nowrap small", fmt(b.created_at)),
                el("td", "small", b.released_by ? "released by " + b.released_by + " · " + fmt(b.released_at) : "expired " + fmt(b.expires_at)));
      tb.append(tr);
    });
  }
  async function load() {
    try {
      const [a, h] = await Promise.all([api("GET", "/api/blocked-ips?status=active&per_page=100"), api("GET", "/api/blocked-ips?status=history&per_page=20")]);
      $("err").classList.add("d-none");
      $("n-active").textContent = a.counts.active; $("n-history").textContent = a.counts.history;
      renderActive(a.blocked); renderHistory(h.blocked);
    } catch (e) { fail(e); }
  }
  const form = $("form");
  if (form) form.onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      await api("POST", "/api/blocked-ips", { ip: $("ip").value.trim(), reason: $("reason").value.trim(), minutes: parseInt($("minutes").value, 10) });
      $("ip").value = ""; $("reason").value = ""; $("err").classList.add("d-none");
    } catch (e) { fail(e); }
    load();
  };
  load();
  setInterval(() => { if (!document.getElementById("tab-blocked").hidden) load(); }, 30000);
})();
