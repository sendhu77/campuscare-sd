"use strict";
const fs = require("fs");
const path = require("path");
const { URL } = require("url");
const cfg = require("./config");
const { verifySession } = require("./db");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon"
};

class SSEHub {
  constructor() {
    this.clients = new Set();
    this.heartbeat = setInterval(() => {
      for (const res of this.clients) {
        try {
          res.write(": ping\n\n");
        } catch {
          this.clients.delete(res);
        }
      }
    }, 25000);
    this.heartbeat.unref();
  }

  subscribe(req, res) {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive"
    });
    res.write("event: connected\ndata: {}\n\n");
    this.clients.add(res);
    req.on("close", () => this.clients.delete(res));
  }

  broadcast(event, data) {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of this.clients) {
      try {
        res.write(payload);
      } catch {
        this.clients.delete(res);
      }
    }
  }

  closeAll() {
    clearInterval(this.heartbeat);
    for (const res of this.clients) {
      try { res.end(); } catch {}
    }
    this.clients.clear();
  }
}

const hub = new SSEHub();

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
    }
  }
  return out;
}

function readJsonBody(req, limitBytes = cfg.maxUploadBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(Object.assign(new Error("Payload too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function compileRoute(pattern) {
  const keys = [];
  const regexSrc = pattern
    .split("/")
    .map((seg) => {
      if (seg.startsWith(":")) {
        keys.push(seg.slice(1));
        return "([^/]+)";
      }
      return seg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    })
    .join("/");
  return { regex: new RegExp(`^${regexSrc}$`), keys };
}

class App {
  constructor() {
    this.routes = [];
    this.publicDir = path.join(__dirname, "..", "public");
  }

  add(method, pattern, handler) {
    const { regex, keys } = compileRoute(pattern);
    this.routes.push({ method, regex, keys, handler });
  }

  get(p, h) { this.add("GET", p, h); }
  post(p, h) { this.add("POST", p, h); }
  patch(p, h) { this.add("PATCH", p, h); }
  delete(p, h) { this.add("DELETE", p, h); }

  sendJson(res, status, data, extraHeaders = {}) {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": Buffer.byteLength(body),
      ...extraHeaders
    });
    res.end(body);
  }

  serveFile(res, filePath) {
    fs.stat(filePath, (err, st) => {
      if (err || !st.isFile()) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not Found");
        return;
      }
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, {
        "Content-Type": MIME[ext] || "application/octet-stream",
        "Content-Length": st.size,
        "Cache-Control": "no-cache"
      });
      fs.createReadStream(filePath).pipe(res);
    });
  }

  async handle(req, res) {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
      const pathname = decodeURIComponent(parsedUrl.pathname);

      if (req.method === "GET" && pathname === "/api/events") {
        return hub.subscribe(req, res);
      }

      if (pathname.startsWith("/api/")) {
        const cookies = parseCookies(req.headers.cookie);
        req.user = verifySession(cookies.cc_session);
        req.query = Object.fromEntries(parsedUrl.searchParams.entries());

        for (const r of this.routes) {
          if (r.method !== req.method) continue;
          const m = pathname.match(r.regex);
          if (!m) continue;
          req.params = {};
          r.keys.forEach((k, i) => { req.params[k] = decodeURIComponent(m[i + 1]); });
          if (req.method === "POST" || req.method === "PATCH") {
            req.body = await readJsonBody(req);
          } else {
            req.body = {};
          }
          await r.handler(req, res, this);
          return;
        }
        return this.sendJson(res, 404, { error: "API route not found" });
      }

      const safePath = pathname === "/" ? "/index.html" : pathname;
      const target = path.normalize(path.join(this.publicDir, safePath));
      if (!target.startsWith(this.publicDir)) {
        res.writeHead(403);
        return res.end("Forbidden");
      }
      this.serveFile(res, target);
    } catch (err) {
      const status = err.status || 500;
      if (!res.headersSent) {
        this.sendJson(res, status, { error: err.message || "Internal Server Error" });
      }
    }
  }
}

module.exports = { App, hub };
