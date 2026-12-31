"use strict";
// Routes /cs-osint/api/* on OpenCTI's own HTTP port. All other traffic is untouched,
// and a failure here must never stop OpenCTI from starting.
try {
  const http = require("node:http");
  const { isMainThread } = require("node:worker_threads");
  if (isMainThread && process.env.OSINT_ENABLED !== "false" && !http.Server.prototype.emit.__csOsint) {
    const { PREFIX, handle } = require("./api.cjs");
    const emit = http.Server.prototype.emit;
    const patched = function (event, req, res) {
      if (event === "request" && req && typeof req.url === "string" && req.url.startsWith(PREFIX)) {
        handle(req, res).catch(() => { try { res.destroy(); } catch { /* ignore */ } });
        return true;
      }
      return emit.apply(this, arguments);
    };
    patched.__csOsint = true;
    http.Server.prototype.emit = patched;
    console.log("[osint] API enabled at " + PREFIX);
  }
} catch (err) {
  console.error("[osint] disabled:", err && err.message);
}
