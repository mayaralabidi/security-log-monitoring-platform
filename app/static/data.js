(() => {
  const tabs = [...document.querySelectorAll("#tabs [data-tab]")];
  const names = tabs.map(b => b.dataset.tab);
  function show(name) {
    if (!names.includes(name)) name = names[0];
    tabs.forEach(b => {
      const on = b.dataset.tab === name;
      b.className = "btn btn-sm " + (on ? "btn-primary" : "btn-outline-secondary");
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    names.forEach(n => { document.getElementById("tab-" + n).hidden = n !== name; });
  }
  tabs.forEach(b => b.addEventListener("click", () => { location.hash = b.dataset.tab; }));
  window.addEventListener("hashchange", () => show(location.hash.slice(1)));
  show(location.hash.slice(1));
})();
