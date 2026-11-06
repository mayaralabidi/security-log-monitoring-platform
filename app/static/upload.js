(() => {
  const ALLOWED = ["csv", "json", "txt"];
  const MAX_BYTES = Number(document.body.dataset.maxMb) * 1024 * 1024;

  const zone = document.getElementById("dropzone");
  const input = document.getElementById("file-input");
  const wrap = document.getElementById("progress-wrap");
  const bar = document.getElementById("progress-bar");
  const alertBox = document.getElementById("alert");
  const result = document.getElementById("result");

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
    result.classList.add("d-none");
    bar.style.width = "0%";
    bar.textContent = "0%";
  }

  function upload(file) {
    reset();
    const ext = file.name.includes(".")
      ? file.name.split(".").pop().toLowerCase()
      : "";
    if (!ALLOWED.includes(ext)) {
      return showError(
        `Unsupported file type '.${ext}'. Allowed: .csv, .json, .txt.`,
      );
    }
    if (file.size === 0) return showError("The file is empty.");
    if (file.size > MAX_BYTES) {
      return showError(
        `File too large (${fmtSize(file.size)}). Maximum is ${fmtSize(MAX_BYTES)}.`,
      );
    }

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
        document.getElementById("r-name").textContent = body.filename;
        document.getElementById("r-size").textContent = fmtSize(body.size);
        document.getElementById("r-id").textContent = body.upload_id;
        result.classList.remove("d-none");
      } else {
        showError(body.error || `Upload failed (HTTP ${xhr.status}).`);
      }
    };
    xhr.onerror = () => showError("Network error. Is the server reachable?");

    wrap.classList.remove("d-none");
    xhr.send(data);
  }

  zone.addEventListener("click", () => input.click());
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
