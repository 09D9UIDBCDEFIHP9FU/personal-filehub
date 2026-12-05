"use strict";
(() => {
  const send = (event, data = {}) => {
    try {
      fetch("/api/system/client-log", {
        method: "POST", credentials: "same-origin", keepalive: true,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event, ...data })
      }).catch(() => {});
    } catch (_) {}
  };
  window.addEventListener("error", event => {
    send("CLIENT_JS_ERROR", {
      message: String(event.message || "JavaScript error").slice(0, 500),
      source: String(event.filename || "").slice(0, 180),
      line: event.lineno, column: event.colno
    });
  });
  window.addEventListener("unhandledrejection", event => {
    const reason = event.reason;
    send("CLIENT_UNHANDLED_REJECTION", {
      message: String(reason?.message || reason || "Unhandled promise rejection").slice(0, 500)
    });
  });
  const originalFetch = window.fetch.bind(window);
  window.fetch = async (...args) => {
    const response = await originalFetch(...args);
    try {
      const rawUrl = typeof args[0] === "string" ? args[0] : args[0]?.url || "";
      const url = new URL(rawUrl, window.location.href);
      const method = String(args[1]?.method || args[0]?.method || "GET").toUpperCase();
      if (url.origin === window.location.origin && url.pathname.startsWith("/api/") &&
          url.pathname !== "/api/system/client-log" && response.status >= 400) {
        send("CLIENT_API_FAILURE", {
          endpoint: url.pathname, method, statusCode: response.status,
          message: `API request returned HTTP ${response.status}`
        });
      }
    } catch (_) {}
    return response;
  };
})();
