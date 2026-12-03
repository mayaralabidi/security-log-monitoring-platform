(() => {
  const $ = (id) => document.getElementById(id);
  const wrap = $("wrap");
  const base = wrap.dataset.base, dash = wrap.dataset.dash;
  const RANGES = { "24h": "now-24h", "7d": "now-7d", "30d": "now-30d" };  // allowlist: nothing typed by the user reaches the URL

  function url(range, embed) {
    return base + "/app/dashboards#/view/" + encodeURIComponent(dash) + "?" + (embed ? "embed=true&" : "") +
      "_g=(filters:!(),refreshInterval:(pause:!t,value:60000),time:(from:" + RANGES[range] + ",to:now))";
  }
  function show() {
    const r = RANGES[$("range").value] ? $("range").value : "7d";
    $("frame").src = url(r, true);
    $("newtab").href = url(r, false);
  }
  $("range").addEventListener("change", show);

  fetch("/api/kibana/status").then((r) => r.json()).then((d) => {
    if (!d.up) { $("down").classList.remove("d-none"); wrap.classList.add("d-none"); return; }
    show();
  }).catch(() => { $("down").classList.remove("d-none"); wrap.classList.add("d-none"); });
})();
