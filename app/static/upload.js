(() => {
  const ALLOWED = ["csv", "json", "txt", "log"];
  const MAX_BYTES = Number(document.body.dataset.maxMb) * 1024 * 1024;
  const $ = (id) => document.getElementById(id);

  const zone = $("dropzone"),
    input = $("file-input");
  const wrap = $("progress-wrap"),
    bar = $("progress-bar");
  const alertBox = $("alert"),
    preview = $("preview"),
    done = $("done");
  let currentId = null;

  const fmtSize = (n) =>
    n < 1024
      ? `${n} B`
      : n < 1048576
        ? `${(n / 1024).toFixed(1)} KB`
        : `${(n / 1048576).toFixed(1)} MB`;

  function showError(msg) {
    alertBox.textContent = msg;
    alertBox.classList.remove("d-none");
    wrap.classList.add("d-none");
  }

  function reset() {
    alertBox.classList.add("d-none");
    preview.classList.add("d-none");
    done.classList.add("d-none");
    bar.style.width = "0%";
    bar.textContent = "0%";
  }

  async function discard() {
    if (!currentId) return;
    const id = currentId;
    currentId = null;
    try {
      await fetch(`/api/uploads/${id}`, { method: "DELETE" });
    } catch (_) {}
  }

  // All log content goes through textContent: the files contain attack payloads.
  function cell(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    if (tag === "td") el.title = text;
    return el;
  }

  function renderPreview(p) {
    $("p-name").textContent = p.filename;
    $("p-format").textContent = "Format detected: " + String(p.ext || "").toUpperCase();
    $("p-summary").textContent =
      `${p.total_records.toLocaleString()} records, showing the first ${p.rows.length}`;
    $("p-note").textContent = p.note || "";
    $("p-note").classList.toggle("d-none", !p.note);

    const errs = $("p-errors");
    errs.replaceChildren(
      ...p.errors.map((m) => {
        const li = document.createElement("li");
        li.textContent = m;
        return li;
      }),
    );
    $("p-errors-wrap").classList.toggle("d-none", p.errors.length === 0);

    const warns = p.warnings || [];
    $("p-warn").replaceChildren(
      ...warns.map((m) => {
        const li = document.createElement("li");
        li.textContent = m;
        return li;
      }),
    );
    $("p-warn-wrap").classList.toggle("d-none", warns.length === 0);
    const mb = $("p-map");
    mb.replaceChildren();
    (p.mapping || []).forEach((m) => {
      const tr = document.createElement("tr");
      tr.append(cell("td", m.source), cell("td", m.field || "(ignored)"));
      mb.appendChild(tr);
    });
    $("p-map-wrap").classList.toggle("d-none", !(p.mapping || []).length);

    const head = $("p-head"),
      body = $("p-body");
    head.replaceChildren();
    body.replaceChildren();
    if (p.rows.length) {
      const hr = document.createElement("tr");
      p.columns.forEach((c) => hr.appendChild(cell("th", c)));
      head.appendChild(hr);
      p.rows.forEach((r) => {
        const tr = document.createElement("tr");
        r.forEach((v) => tr.appendChild(cell("td", v)));
        body.appendChild(tr);
      });
    }
    $("confirm-btn").disabled = !p.valid;
    wrap.classList.add("d-none");
    preview.classList.remove("d-none");
  }

  async function loadPreview(id) {
    try {
      const res = await fetch(`/api/uploads/${id}/preview`);
      const body = await res.json();
      if (!res.ok) return showError(body.error || "Could not read the file.");
      renderPreview(body);
    } catch (_) {
      showError("Network error while reading the preview.");
    }
  }

  async function upload(file) {
    await discard();
    reset();
    const ext = file.name.includes(".")
      ? file.name.split(".").pop().toLowerCase()
      : "";
    if (!ALLOWED.includes(ext))
      return showError(
        `Unsupported file type '.${ext}'. Allowed: .csv, .json, .txt, .log.`,
      );
    if (file.size === 0) return showError("The file is empty.");
    if (file.size > MAX_BYTES)
      return showError(
        `File too large (${fmtSize(file.size)}). Maximum is ${fmtSize(MAX_BYTES)}.`,
      );

    const data = new FormData();
    data.append("file", file);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/uploads");
    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      const pct = Math.round((e.loaded / e.total) * 100);
      bar.style.width = pct + "%";
      bar.textContent = pct + "%";
    };
    xhr.onload = () => {
      let body = {};
      try {
        body = JSON.parse(xhr.responseText);
      } catch (_) {}
      if (xhr.status === 201) {
        currentId = body.upload_id;
        loadPreview(currentId);
      } else {
        showError(body.error || `Upload failed (HTTP ${xhr.status}).`);
      }
    };
    xhr.onerror = () => showError("Network error. Is the server reachable?");
    wrap.classList.remove("d-none");
    xhr.send(data);
  }

  $("confirm-btn").addEventListener("click", async () => {
    const btn = $("confirm-btn");
    btn.disabled = true;
    try {
      const res = await fetch(`/api/uploads/${currentId}/confirm`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: $("source").value, tag: $("tag").value }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok) {
        currentId = null;
        preview.classList.add("d-none");
        done.textContent = `${body.filename} was sent to ingestion (${body.expected_events.toLocaleString()} records expected). Upload ID: ${body.upload_id}`;
        done.classList.remove("d-none");
        const a = document.createElement("a");
        a.href = "#ingestion"; a.className = "alert-link ms-2"; a.textContent = "Track progress";
        done.appendChild(a);
        $("tag").value = "";
        loadRecent();
      } else {
        showError(body.error || `Confirmation failed (HTTP ${res.status}).`);
        btn.disabled = false;
      }
    } catch (_) {
      showError("Network error while confirming.");
      btn.disabled = false;
    }
  });

  $("cancel-btn").addEventListener("click", async () => {
    await discard();
    reset();
  });

  const BADGE = { done: "success", processing: "warning", uploaded: "secondary", failed: "danger", unknown: "dark" };
  let timer = null;
  async function loadRecent() {
    clearTimeout(timer);
    try {
      const res = await fetch("/api/v1/files?per_page=5");
      const d = await res.json();
      if (!res.ok) throw new Error(d.error || "Request failed");
      const tb = $("recent");
      tb.replaceChildren();
      if (!d.uploads.length) {
        const tr = document.createElement("tr");
        const td = cell("td", "No uploads yet.");
        td.colSpan = 6;
        tr.appendChild(td);
        tb.appendChild(tr);
      }
      d.uploads.forEach((u) => {
        const tr = document.createElement("tr");
        const st = document.createElement("td");
        const b = document.createElement("span");
        b.className = "badge text-bg-" + (BADGE[u.state] || "secondary");
        b.textContent = u.state;
        st.appendChild(b);
        tr.append(
          cell("td", u.filename),
          cell("td", String(u.ext).toUpperCase()),
          cell("td", String(u.confirmed_at).replace("T", " ").slice(0, 16)),
          cell("td", fmtSize(u.size)),
          cell("td", `${u.indexed} / ${u.expected}` + (u.rejected ? ` (${u.rejected} rejected)` : "")),
          st,
        );
        tb.appendChild(tr);
      });
      if (d.uploads.some((u) => u.state === "uploaded" || u.state === "processing"))
        timer = setTimeout(loadRecent, 5000);
    } catch (_) {}
  }

  zone.addEventListener("click", () => input.click());
  loadRecent();
  zone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      input.click();
    }
  });
  input.addEventListener("change", () => {
    if (input.files.length) upload(input.files[0]);
    input.value = "";
  });
  ["dragenter", "dragover"].forEach((ev) =>
    zone.addEventListener(ev, (e) => {
      e.preventDefault();
      zone.classList.add("dragover");
    }),
  );
  ["dragleave", "drop"].forEach((ev) =>
    zone.addEventListener(ev, (e) => {
      e.preventDefault();
      zone.classList.remove("dragover");
    }),
  );
  zone.addEventListener("drop", (e) => {
    const files = e.dataTransfer.files;
    if (files.length > 1) return showError("Please drop one file at a time.");
    if (files.length) upload(files[0]);
  });
})();
