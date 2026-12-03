// Adds the CSRF token to every same-site request that changes data, and sends the user to the login page when the session ends.
(() => {
  const meta = document.querySelector('meta[name="csrf-token"]');
  const token = meta ? meta.content : "";
  const send = window.fetch.bind(window);
  window.fetch = (input, init = {}) => {
    if (typeof input !== "string" || !input.startsWith("/")) return send(input, init);
    const method = (init.method || "GET").toUpperCase();
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const h = new Headers(init.headers || {});
      h.set("X-CSRF-Token", token);
      init = { ...init, headers: h };
    }
    return send(input, init).then((r) => {
      if (r.status === 401 && !location.pathname.startsWith("/login"))
        location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search));
      return r;
    });
  };
  const open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, ...rest) {
    this._method = String(method).toUpperCase();
    return open.call(this, method, ...rest);
  };
  const xsend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (body) {
    if (token && !["GET", "HEAD", "OPTIONS"].includes(this._method)) this.setRequestHeader("X-CSRF-Token", token);
    return xsend.call(this, body);
  };
})();
