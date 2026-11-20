// All log content is inserted with textContent: log messages can hold attacker-controlled text (SQLi, scripts).
const KEYS = ["q", "level", "service", "from", "to"];
const BADGE = {CRITICAL: "danger", ERROR: "warning", WARNING: "info", INFO: "secondary", DEBUG: "dark"};
const state = {sort: "time", order: "desc", page: 1};
const params = new URLSearchParams(location.search);
KEYS.forEach(k => { if (params.get(k)) state[k] = params.get(k); });
if (params.get("sort")) state.sort = params.get("sort");
if (params.get("order")) state.order = params.get("order");
if (params.get("page")) state.page = parseInt(params.get("page"), 10) || 1;

const $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const fmt = t => (t || "").replace("T", " ").slice(0, 19);

function qs(extra) {
  const p = new URLSearchParams();
  KEYS.forEach(k => { if (state[k]) p.set(k, state[k]); });
  p.set("sort", state.sort); p.set("order", state.order); p.set("page", state.page);
  Object.entries(extra || {}).forEach(([k, v]) => p.set(k, v));
  return p.toString();
}

function go(changes) {
  Object.assign(state, changes);
  history.replaceState(null, "", "/results?" + qs());
  load();
}

let ctrl = null;
async function load() {
  $("err").classList.add("d-none");
  if (!$("rows").children.length) $("summary").textContent = "Loading…";
  $("edit").href = "/search?" + qs();
  $("export").href = "/api/v1/logs/export.csv?" + qs({live: 1});
  const chips = $("chips"); chips.replaceChildren();
  KEYS.forEach(k => { if (state[k]) chips.append(el("span", "badge text-bg-secondary", k + ": " + state[k])); });
  let data;
  if (ctrl) ctrl.abort();
  ctrl = new AbortController();
  try {
    const r = await fetch("/api/v1/logs?" + qs({per_page: 50, live: 1}), {signal: ctrl.signal});
    data = await r.json();
    $("cache").classList.toggle("d-none", r.headers.get("X-Cache") !== "HIT");
    if (!r.ok) throw new Error(data.error || "Request failed");
  } catch (e) {
    if (e.name === "AbortError") return;
    $("rows").replaceChildren(); $("pager").replaceChildren();
    $("summary").textContent = "";
    $("err").textContent = e.message; $("err").classList.remove("d-none");
    return;
  }
  $("summary").textContent = data.total.toLocaleString() + " logs in " + data.took_ms + " ms";
  const dym = $("dym"); dym.replaceChildren(); dym.classList.add("d-none");
  if (data.did_you_mean) {
    const a = el("a", "", data.did_you_mean); a.href = "#";
    a.onclick = e => { e.preventDefault(); go({q: data.did_you_mean, page: 1}); };
    dym.append(el("span", "text-secondary", "Did you mean: "), a, el("span", "text-secondary", " ?"));
    dym.classList.remove("d-none");
  }
  const tb = $("rows"); tb.replaceChildren();
  if (!data.logs.length) { const tr = el("tr"); const td = el("td", "text-secondary", "No logs match these filters."); td.colSpan = 5; tr.append(td); tb.append(tr); }
  data.logs.forEach(l => {
    const tr = el("tr");
    tr.append(el("td", "text-nowrap font-monospace", fmt(l.time)));
    const lv = el("td"); lv.append(el("span", "badge text-bg-" + (BADGE[l.level] || "secondary"), l.level || "-")); tr.append(lv);
    tr.append(el("td", "", l.service || "-"), el("td", "", l.message || ""));
    const act = el("td"); const b = el("button", "btn btn-sm btn-outline-primary", "Details");
    b.onclick = () => showDetail(l.id); act.append(b); tr.append(act);
    tb.append(tr);
  });
  document.querySelectorAll("[data-sort]").forEach(a => {
    const on = a.dataset.sort === state.sort;
    a.textContent = a.textContent.replace(/ [▲▼]$/, "") + (on ? (state.order === "asc" ? " ▲" : " ▼") : "");
  });
  renderPager(data.page, data.pages);
}

function renderPager(page, pages) {
  const ul = $("pager"); ul.replaceChildren();
  const item = (label, target, disabled, active) => {
    const li = el("li", "page-item" + (disabled ? " disabled" : "") + (active ? " active" : ""));
    const a = el("a", "page-link", label); a.href = "#";
    a.onclick = e => { e.preventDefault(); if (!disabled && !active) go({page: target}); };
    li.append(a); ul.append(li);
  };
  item("‹", page - 1, page <= 1);
  for (let p = Math.max(1, page - 2); p <= Math.min(pages, page + 2); p++) item(String(p), p, false, p === page);
  item("›", page + 1, page >= pages);
}

async function showDetail(id) {
  const dl = $("fields"); dl.replaceChildren(); $("raw").textContent = "Loading…";
  new bootstrap.Modal($("detail")).show();
  try {
    const r = await fetch("/api/v1/logs/" + encodeURIComponent(id));
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || "Request failed");
    [["Time", fmt(d.time) + " UTC"], ["Level", d.level], ["Service", d.service], ["Event", d.event], ["Outcome", d.outcome],
     ["Source IP", d.ip], ["Country", d.country], ["User", d.user], ["Index", d.index]]
      .forEach(([k, v]) => { dl.append(el("dt", "col-sm-3", k), el("dd", "col-sm-9", v || "-")); });
    $("raw").textContent = d.raw || "(not available)";
  } catch (e) { $("raw").textContent = e.message; }
}

document.querySelectorAll("[data-sort]").forEach(a => a.onclick = e => {
  e.preventDefault();
  const s = a.dataset.sort;
  go({sort: s, order: state.sort === s && state.order === "desc" ? "asc" : "desc", page: 1});
});
if (KEYS.some(k => state[k])) {  // record the search once per page open, not on sort or paging
  const body = {}; KEYS.forEach(k => { if (state[k]) body[k] = state[k]; });
  fetch("/api/v1/searches", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)}).catch(() => {});
}
const live = $("live");
live.value = state.q || "";
let tmr = null;
function saveSearch() {
  const body = {}; KEYS.forEach(k => { if (state[k]) body[k] = state[k]; });
  if (Object.keys(body).length)
    fetch("/api/v1/searches", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)}).catch(() => {});
}
live.addEventListener("input", () => {
  clearTimeout(tmr);
  tmr = setTimeout(() => {
    const v = live.value.trim();
    if (v.length === 1) return;  // wait for at least 2 letters
    go({q: v, page: 1});
  }, 250);
});
live.addEventListener("keydown", e => {
  if (e.key === "Enter") { e.preventDefault(); clearTimeout(tmr); go({q: live.value.trim(), page: 1}); saveSearch(); }
});
live.addEventListener("change", saveSearch);
load();
