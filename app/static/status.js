(() => {
  const $ = (id) => document.getElementById(id);
  const COLOR = { uploaded: "secondary", processing: "info", done: "success", failed: "danger", unknown: "warning" };
  const LABEL = { uploaded: "Uploaded", processing: "Processing", done: "Done", failed: "Failed", unknown: "Unknown" };
  const fmt = (n) => (n == null ? "–" : n.toLocaleString());
  const view = { sort: "date", order: "desc", page: 1 };
  let timer = null, seq = 0;

  function td(child, cls) {
    const el = document.createElement("td");
    if (cls) el.className = cls;
    if (typeof child === "string") el.textContent = child; else el.appendChild(child);
    return el;
  }

  function row(u) {
    const tr = document.createElement("tr");
    const code = document.createElement("code"); code.textContent = u.upload_id;
    const badge = document.createElement("span");
    badge.className = `badge text-bg-${COLOR[u.state] || "secondary"}`;
    badge.textContent = LABEL[u.state] || u.state;
    const prog = document.createElement("div"); prog.className = "progress";
    prog.setAttribute("role", "progressbar");
    const bar = document.createElement("div");
    bar.className = `progress-bar bg-${COLOR[u.state] || "secondary"}`;
    bar.style.width = u.percent + "%";
    bar.textContent = u.percent + "%";
    prog.appendChild(bar);
    tr.append(td(u.filename), td(code), td(badge), td(prog),
              td(fmt(u.indexed), "text-end"), td(fmt(u.rejected), "text-end"),
              td(fmt(u.expected), "text-end"),
              td(new Date(u.confirmed_at).toLocaleString(), "text-nowrap small"), td(detailsBtn(u)));
    return tr;
  }

  function detailsBtn(u) {
    const b = document.createElement("button");
    b.className = "btn btn-sm btn-outline-primary";
    b.textContent = "Details";
    b.onclick = () => showDetails(u.upload_id, u.filename);
    return b;
  }

  async function showDetails(id, name) {
    $("d-title").textContent = name;
    $("d-note").textContent = "Loading…";
    $("d-head").replaceChildren();
    $("d-body").replaceChildren();
    bootstrap.Modal.getOrCreateInstance($("details")).show();
    try {
      const res = await fetch("/api/v1/files/" + encodeURIComponent(id) + "/preview");
      const d = await res.json();
      if (!res.ok) throw new Error(d.error || "Request failed");
      if (!d.available) { $("d-note").textContent = "No preview was stored for this upload (made before this feature)."; return; }
      $("d-note").textContent = d.columns.length + " columns, first " + d.rows.length + " lines"
        + (d.source ? " · source: " + d.source : "") + (d.tag ? " · tag: " + d.tag : "");
      const hr = document.createElement("tr");
      d.columns.forEach((c) => { const th = document.createElement("th"); th.textContent = c; hr.appendChild(th); });
      $("d-head").appendChild(hr);
      d.rows.forEach((r) => {
        const tr = document.createElement("tr");
        r.forEach((v) => {
          const c = document.createElement("td");
          c.textContent = v; c.title = v; c.className = "text-truncate"; c.style.maxWidth = "220px";
          tr.appendChild(c);
        });
        $("d-body").appendChild(tr);
      });
    } catch (e) { $("d-note").textContent = e.message; }
  }

  function params() {
    const p = new URLSearchParams({ sort: view.sort, order: view.order, page: view.page, per_page: 10 });
    const text = $("q").value.trim();
    if (text) p.set("q", text);
    if ($("ext").value) p.set("ext", $("ext").value);
    if ($("state").value) p.set("state", $("state").value);
    return p;
  }

  function render(d) {
    $("rows").replaceChildren(...d.uploads.map(row));
    const filtered = $("q").value.trim() || $("ext").value || $("state").value;
    $("empty").textContent = filtered ? "No uploads match these filters." : "No uploads yet.";
    $("empty").classList.toggle("d-none", d.total > 0);
    $("pager-info").textContent =
      `${d.total.toLocaleString()} upload${d.total === 1 ? "" : "s"} · page ${d.page} of ${d.pages}`;
    $("prev").disabled = d.page <= 1;
    $("next").disabled = d.page >= d.pages;
    document.querySelectorAll("th[data-sort]").forEach((th) => {
      const active = th.dataset.sort === view.sort;
      th.querySelector(".arrow").textContent = active ? (view.order === "asc" ? "▲" : "▼") : "";
      th.setAttribute("aria-sort", active ? (view.order === "asc" ? "ascending" : "descending") : "none");
    });
  }

  async function refresh() {
    clearTimeout(timer);
    if ($("tab-ingestion").hidden) { timer = setTimeout(refresh, 1000); return; }  // poll only while the tab is visible
    const mine = ++seq;
    let delay = 2000;
    try {
      const res = await fetch("/api/uploads?" + params());
      if (!res.ok) throw new Error();
      const d = await res.json();
      if (mine !== seq) return;
      if (d.page > d.pages) { view.page = d.pages; return refresh(); }
      render(d);
      $("err").classList.add("d-none");
      if (d.uploads.every((u) => u.state === "done" || u.state === "failed")) delay = 8000;
    } catch (_) {
      if (mine !== seq) return;
      $("err").classList.remove("d-none");
      delay = 5000;
    }
    timer = setTimeout(refresh, delay);
  }

  function changed() { view.page = 1; refresh(); }

  let debounce = null;
  $("q").addEventListener("input", () => { clearTimeout(debounce); debounce = setTimeout(changed, 300); });
  $("ext").addEventListener("change", changed);
  $("state").addEventListener("change", changed);
  $("prev").addEventListener("click", () => { view.page -= 1; refresh(); });
  $("next").addEventListener("click", () => { view.page += 1; refresh(); });
  document.querySelectorAll("th[data-sort] button").forEach((b) =>
    b.addEventListener("click", () => {
      const field = b.closest("th").dataset.sort;
      if (view.sort === field) view.order = view.order === "asc" ? "desc" : "asc";
      else { view.sort = field; view.order = field === "name" ? "asc" : "desc"; }
      changed();
    }));

  refresh();
})();
