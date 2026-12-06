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
const f = $("f"), live = $("live");
KEYS.forEach(k => { if (state[k]) f.elements[k].value = state[k]; });

function qs(extra) {
  const p = new URLSearchParams();
  KEYS.forEach(k => { if (state[k]) p.set(k, state[k]); });
  p.set("sort", state.sort); p.set("order", state.order); p.set("page", state.page);
  Object.entries(extra || {}).forEach(([k, v]) => p.set(k, v));
  return p.toString();
}

function go(changes) {
  Object.assign(state, changes);
  history.replaceState(null, "", "/search?" + qs());
  load();
}

let ctrl = null;
async function load() {
  $("err").classList.add("d-none");
  if (!$("rows").children.length) $("summary").textContent = "Loading…";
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
    a.onclick = e => { e.preventDefault(); live.value = data.did_you_mean; go({q: data.did_you_mean, page: 1}); };
    dym.append(el("span", "text-secondary", "Did you mean: "), a, el("span", "text-secondary", " ?"));
    dym.classList.remove("d-none");
  }
  const tb = $("rows"); tb.replaceChildren();
  if (!data.logs.length) { const tr = el("tr"); const td = el("td", "text-secondary", "No logs match these filters."); td.colSpan = 5; tr.append(td); tb.append(tr); }
  data.logs.forEach(l => {
    const tr = el("tr");
    tr.append(el("td", "text-nowrap font-monospace small", fmt(l.time)));
    const lv = el("td"); lv.append(el("span", "badge text-bg-" + (BADGE[l.level] || "secondary"), l.level || "-")); tr.append(lv);
    tr.append(el("td", "small", l.service || "-"));
    const m = el("td", "small slm-clip", l.message || ""); m.title = l.message || ""; tr.append(m);
    const act = el("td"); act.append(el("button", "btn btn-sm btn-outline-primary", "Details")); tr.append(act);
    tr.onclick = () => showDetail(l.id, tr);  // the button's click bubbles up here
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

let detailSeq = 0;
async function showDetail(id, tr) {
  const my = ++detailSeq;
  document.querySelectorAll("#rows tr.sel").forEach(r => r.classList.remove("sel"));
  if (tr) tr.classList.add("sel");
  $("detail-empty").classList.add("d-none"); $("detail-body").classList.remove("d-none");
  const dl = $("fields"); dl.replaceChildren(); $("d-level").replaceChildren(); $("raw").textContent = "Loading…";
  try {
    const r = await fetch("/api/v1/logs/" + encodeURIComponent(id));
    const d = await r.json();
    if (my !== detailSeq) return;
    if (!r.ok) throw new Error(d.error || "Request failed");
    $("d-level").append(el("span", "badge text-bg-" + (BADGE[d.level] || "secondary"), d.level || "-"));
    [["Time", fmt(d.time) + " UTC"], ["Service", d.service], ["Event", d.event], ["Outcome", d.outcome],
     ["Source IP", d.ip], ["Country", d.country], ["User", d.user], ["Index", d.index]]
      .forEach(([k, v]) => { dl.append(el("dt", "col-sm-4", k), el("dd", "col-sm-8 text-break", v || "-")); });
    $("raw").textContent = d.raw || "(not available)";
  } catch (e) { if (my === detailSeq) $("raw").textContent = e.message; }
}
function closeDetail() {
  detailSeq++;
  $("detail-empty").classList.remove("d-none"); $("detail-body").classList.add("d-none");
  document.querySelectorAll("#rows tr.sel").forEach(r => r.classList.remove("sel"));
}

function saveSearch() {
  const body = {}; KEYS.forEach(k => { if (state[k]) body[k] = state[k]; });
  if (Object.keys(body).length)
    fetch("/api/v1/searches", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)}).then(() => loadRecent()).catch(() => {});
}

document.querySelectorAll("[data-sort]").forEach(a => a.onclick = e => {
  e.preventDefault();
  const s = a.dataset.sort;
  go({sort: s, order: state.sort === s && state.order === "desc" ? "asc" : "desc", page: 1});
});
["level", "service", "from", "to"].forEach(k => f.elements[k].addEventListener("change", () => {
  go({[k]: f.elements[k].value, page: 1}); saveSearch();
}));
document.querySelectorAll("[data-range]").forEach(b => b.onclick = () => {
  const from = new Date(Date.now() - parseInt(b.dataset.range, 10) * 3600e3).toISOString().slice(0, 16);
  f.elements.from.value = from; f.elements.to.value = "";
  go({from, to: "", page: 1}); saveSearch();
});
$("reset").onclick = () => {
  KEYS.forEach(k => { f.elements[k].value = ""; delete state[k]; });
  closeDetail(); go({page: 1});
};
f.addEventListener("submit", e => { e.preventDefault(); clearTimeout(tmr); go({q: live.value.trim(), page: 1}); saveSearch(); });

let tmr = null;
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
if (KEYS.some(k => state[k])) saveSearch();  // record a search opened from a link once, not on sort or paging
load();

async function loadRecent() {
  const box = $("recent");
  try {
    const r = await fetch("/api/v1/searches?limit=6");
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || "Request failed");
    box.replaceChildren();
    if (!d.searches.length) { box.classList.add("d-none"); return; }
    box.classList.remove("d-none");
    box.append(el("span", "text-secondary small me-1", "Recent searches"));
    d.searches.forEach(s => {
      const label = Object.entries(s.filters).map(([k, v]) => k === "q" ? v : k + ": " + v).join(" · ");
      const b = el("button", "slm-chip", label.length > 40 ? label.slice(0, 38) + "…" : label);
      b.type = "button"; b.title = fmt(s.created_at) + " UTC";
      b.onclick = () => {
        KEYS.forEach(k => { const v = s.filters[k] || ""; f.elements[k].value = v; if (v) state[k] = v; else delete state[k]; });
        closeDetail(); go({page: 1});
      };
      box.append(b);
    });
  } catch (_) { box.classList.add("d-none"); }
}
loadRecent();
