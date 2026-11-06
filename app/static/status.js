(() => {
  const $ = (id) => document.getElementById(id);
  const COLOR = {
    uploaded: "secondary",
    processing: "info",
    done: "success",
    failed: "danger",
    unknown: "warning",
  };
  const LABEL = {
    uploaded: "Uploaded",
    processing: "Processing",
    done: "Done",
    failed: "Failed",
    unknown: "Unknown",
  };
  const fmt = (n) => (n == null ? "–" : n.toLocaleString());

  function td(child, cls) {
    const el = document.createElement("td");
    if (cls) el.className = cls;
    if (typeof child === "string") el.textContent = child;
    else el.appendChild(child);
    return el;
  }

  function row(u) {
    const tr = document.createElement("tr");
    const code = document.createElement("code");
    code.textContent = u.upload_id;

    const badge = document.createElement("span");
    badge.className = `badge text-bg-${COLOR[u.state] || "secondary"}`;
    badge.textContent = LABEL[u.state] || u.state;

    const prog = document.createElement("div");
    prog.className = "progress";
    prog.setAttribute("role", "progressbar");
    const bar = document.createElement("div");
    bar.className = `progress-bar bg-${COLOR[u.state] || "secondary"}`;
    bar.style.width = u.percent + "%";
    bar.textContent = u.percent + "%";
    prog.appendChild(bar);

    tr.append(
      td(u.filename),
      td(code),
      td(badge),
      td(prog),
      td(fmt(u.indexed), "text-end"),
      td(fmt(u.rejected), "text-end"),
      td(fmt(u.expected), "text-end"),
    );
    return tr;
  }

  async function tick() {
    let delay = 2000;
    try {
      const res = await fetch("/api/uploads/status");
      if (!res.ok) throw new Error();
      const { uploads } = await res.json();
      $("rows").replaceChildren(...uploads.map(row));
      $("empty").classList.toggle("d-none", uploads.length > 0);
      $("err").classList.add("d-none");
      if (uploads.every((u) => u.state === "done" || u.state === "failed"))
        delay = 8000;
    } catch (_) {
      $("err").classList.remove("d-none");
      delay = 5000;
    }
    setTimeout(tick, delay);
  }
  tick();
})();
