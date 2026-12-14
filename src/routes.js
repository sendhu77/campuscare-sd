"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const cfg = require("./config");
const { hashPassword, verifyPassword, signSession } = require("./db");
const { hub } = require("./http");

function requireAuth(req, res, app) {
  if (!req.user) {
    app.sendJson(res, 401, { error: "Please sign in first." });
    return false;
  }
  return true;
}

function requireRole(req, res, app, roles) {
  if (!requireAuth(req, res, app)) return false;
  if (!roles.includes(req.user.role)) {
    app.sendJson(res, 403, { error: "Permission denied for your role." });
    return false;
  }
  return true;
}

function saveDataUrlImage(dataUrl, uploadsDir) {
  if (!dataUrl || typeof dataUrl !== "string") return "";
  if (dataUrl.startsWith("/uploads/")) return dataUrl;
  const m = dataUrl.match(/^data:(image\/(png|jpeg|jpg|webp));base64,([A-Za-z0-9+/=]+)$/i);
  if (!m) return "";
  const ext = m[2].toLowerCase() === "jpeg" ? "jpg" : m[2].toLowerCase();
  const buf = Buffer.from(m[3], "base64");
  if (buf.length > cfg.maxUploadBytes) {
    throw Object.assign(new Error("Image exceeds 6 MB limit"), { status: 413 });
  }
  const fileName = `${Date.now()}-${crypto.randomBytes(6).toString("hex")}.${ext}`;
  fs.mkdirSync(uploadsDir, { recursive: true });
  fs.writeFileSync(path.join(uploadsDir, fileName), buf);
  return `/uploads/${fileName}`;
}

function makeCookie(token, maxAgeSec) {
  const parts = [
    `cc_session=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSec}`
  ];
  if (cfg.isProd) parts.push("Secure");
  return parts.join("; ");
}

function getTicketById(db, id) {
  return db.prepare(`
    SELECT t.*,
           b.name AS building_name,
           r.name AS room_name,
           r.floor AS floor,
           u.name AS assignee_name,
           u.specialty AS assignee_specialty
    FROM tickets t
    LEFT JOIN buildings b ON b.id = t.building_id
    LEFT JOIN rooms r ON r.code = t.room_code
    LEFT JOIN users u ON u.id = t.assigned_to
    WHERE t.id = ?
  `).get(id);
}

function getCatalog(db) {
  const buildings = db.prepare("SELECT id, name FROM buildings ORDER BY id ASC").all();
  const rooms = db.prepare("SELECT code, building_id, floor, name FROM rooms ORDER BY building_id ASC, floor ASC, code ASC").all();
  const technicians = db.prepare("SELECT id, name, email, specialty, department FROM users WHERE role = 'technician' ORDER BY name ASC").all();
  return { buildings, rooms, technicians };
}

function pickBestTechnician(db, category) {
  const techs = db.prepare("SELECT id, specialty FROM users WHERE role = 'technician'").all();
  if (!techs.length) return null;

  const openRows = db.prepare("SELECT assigned_to, COUNT(*) AS cnt FROM tickets WHERE status != 'Resolved' AND assigned_to IS NOT NULL GROUP BY assigned_to").all();
  const loadMap = new Map(openRows.map((r) => [r.assigned_to, Number(r.cnt)]));

  const catLower = String(category || "").toLowerCase();
  const keywords = catLower.split(/[^a-z0-9]+/).filter((w) => w.length >= 2);

  let best = null;
  let bestScore = Infinity;
  for (const t of techs) {
    const specLower = String(t.specialty || "").toLowerCase();
    const isMatch = keywords.some((kw) => specLower.includes(kw));
    const load = loadMap.get(t.id) || 0;
    const score = (isMatch ? 0 : 100) + load;
    if (score < bestScore) {
      bestScore = score;
      best = t;
    }
  }
  return best;
}

function registerRoutes(app, db, { dataDir }) {
  const uploadsDir = path.join(dataDir, "uploads");

  // Serve uploaded photos
  app.get("/uploads/:file", (req, res) => {
    const file = path.basename(req.params.file);
    app.serveFile(res, path.join(uploadsDir, file));
  });

  // Bootstrap current session + catalog + tickets
  app.get("/api/bootstrap", (req, res) => {
    const cat = getCatalog(db);
    let user = null;
    let tickets = [];
    if (req.user) {
      user = db.prepare("SELECT id, name, email, role, specialty, department FROM users WHERE id = ?").get(req.user.id) || null;
    }
    if (user) {
      if (user.role === "technician") {
        tickets = db.prepare(`
          SELECT t.*, b.name AS building_name, r.name AS room_name, r.floor AS floor,
                 u.name AS assignee_name, u.specialty AS assignee_specialty
          FROM tickets t
          LEFT JOIN buildings b ON b.id = t.building_id
          LEFT JOIN rooms r ON r.code = t.room_code
          LEFT JOIN users u ON u.id = t.assigned_to
          WHERE t.assigned_to = ?
          ORDER BY t.id DESC
        `).all(user.id);
      } else {
        tickets = db.prepare(`
          SELECT t.*, b.name AS building_name, r.name AS room_name, r.floor AS floor,
                 u.name AS assignee_name, u.specialty AS assignee_specialty
          FROM tickets t
          LEFT JOIN buildings b ON b.id = t.building_id
          LEFT JOIN rooms r ON r.code = t.room_code
          LEFT JOIN users u ON u.id = t.assigned_to
          ORDER BY t.id DESC
        `).all();
      }
    }
    app.sendJson(res, 200, { user, ...cat, tickets });
  });

  // --- AUTH ---
  app.post("/api/auth/login", async (req, res) => {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const expectedRole = String(req.body.role || "").trim();

    if (!email || !password) {
      return app.sendJson(res, 400, { error: "Email and password are required." });
    }
    const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return app.sendJson(res, 401, { error: "Invalid email or password." });
    }
    if (expectedRole && user.role !== expectedRole) {
      return app.sendJson(res, 403, { error: `This account is registered as ${user.role}, not ${expectedRole}.` });
    }

    const sessionPayload = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      specialty: user.specialty,
      department: user.department,
      exp: Date.now() + 7 * 24 * 3600 * 1000
    };
    const token = signSession(sessionPayload);
    app.sendJson(
      res,
      200,
      { user: sessionPayload },
      { "Set-Cookie": makeCookie(token, 7 * 24 * 3600) }
    );
  });

  app.post("/api/auth/register", async (req, res) => {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const department = String(req.body.department || "").trim();

    if (!name || !email || password.length < 4) {
      return app.sendJson(res, 400, { error: "Name, email, and a password (min 4 chars) are required." });
    }
    const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
    if (existing) {
      return app.sendJson(res, 409, { error: "An account with this email already exists." });
    }

    const hash = await hashPassword(password);
    const now = new Date().toISOString();
    const info = db.prepare(
      "INSERT INTO users (name, email, password_hash, role, specialty, department, created_at) VALUES (?, ?, ?, 'student', 'Reporter', ?, ?)"
    ).run(name, email, hash, department, now);

    const sessionPayload = {
      id: Number(info.lastInsertRowid),
      name,
      email,
      role: "student",
      specialty: "Reporter",
      department,
      exp: Date.now() + 7 * 24 * 3600 * 1000
    };
    const token = signSession(sessionPayload);
    app.sendJson(
      res,
      201,
      { user: sessionPayload },
      { "Set-Cookie": makeCookie(token, 7 * 24 * 3600) }
    );
  });

  app.post("/api/auth/logout", (req, res) => {
    app.sendJson(res, 200, { ok: true }, { "Set-Cookie": makeCookie("", 0) });
  });

  // --- ADMIN CAMPUS SETUP ---
  app.post("/api/setup/buildings", (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const id = String(req.body.id || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
    const name = String(req.body.name || "").trim();
    if (!id || !name) {
      return app.sendJson(res, 400, { error: "Short Block ID and Building Name are required." });
    }
    const exists = db.prepare("SELECT id FROM buildings WHERE id = ?").get(id);
    if (exists) {
      return app.sendJson(res, 409, { error: `Building ID "${id}" already exists.` });
    }
    db.prepare("INSERT INTO buildings (id, name) VALUES (?, ?)").run(id, name);
    const cat = getCatalog(db);
    hub.broadcast("catalog_updated", cat);
    app.sendJson(res, 201, { created_id: id, ...cat });
  });

  app.delete("/api/setup/buildings/:id", (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const id = String(req.params.id || "").trim();
    const hasTickets = db.prepare("SELECT id FROM tickets WHERE building_id = ? LIMIT 1").get(id);
    if (hasTickets) {
      return app.sendJson(res, 400, { error: "Cannot delete building with active or past tickets." });
    }
    db.prepare("DELETE FROM rooms WHERE building_id = ?").run(id);
    db.prepare("DELETE FROM buildings WHERE id = ?").run(id);
    const cat = getCatalog(db);
    hub.broadcast("catalog_updated", cat);
    app.sendJson(res, 200, cat);
  });

  app.post("/api/setup/rooms", (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const building_id = String(req.body.building_id || "").trim();
    const code = String(req.body.code || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
    const name = String(req.body.name || "").trim();
    const floor = Number(req.body.floor || 1);

    if (!building_id || !code || !name) {
      return app.sendJson(res, 400, { error: "Building, Room Code, and Room Name are required." });
    }
    const bldg = db.prepare("SELECT id FROM buildings WHERE id = ?").get(building_id);
    if (!bldg) {
      return app.sendJson(res, 404, { error: "Selected building does not exist." });
    }
    const exists = db.prepare("SELECT code FROM rooms WHERE code = ?").get(code);
    if (exists) {
      return app.sendJson(res, 409, { error: `Room code "${code}" already exists.` });
    }
    db.prepare("INSERT INTO rooms (code, building_id, floor, name) VALUES (?, ?, ?, ?)").run(code, building_id, floor, name);
    const cat = getCatalog(db);
    hub.broadcast("catalog_updated", cat);
    app.sendJson(res, 201, { created_code: code, ...cat });
  });

  app.delete("/api/setup/rooms/:code", (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const code = String(req.params.code || "").trim();
    const hasTickets = db.prepare("SELECT id FROM tickets WHERE room_code = ? LIMIT 1").get(code);
    if (hasTickets) {
      return app.sendJson(res, 400, { error: "Cannot delete room that has reported tickets." });
    }
    db.prepare("DELETE FROM rooms WHERE code = ?").run(code);
    const cat = getCatalog(db);
    hub.broadcast("catalog_updated", cat);
    app.sendJson(res, 200, cat);
  });

  app.post("/api/setup/technicians", async (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "").trim();
    const specialty = String(req.body.specialty || "General Maintenance").trim();

    if (!name || !email || password.length < 4) {
      return app.sendJson(res, 400, { error: "Name, email, and password (min 4 chars) are required." });
    }
    const exists = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
    if (exists) {
      return app.sendJson(res, 409, { error: "A user with this email already exists." });
    }
    const hash = await hashPassword(password);
    db.prepare(
      "INSERT INTO users (name, email, password_hash, role, specialty, department, created_at) VALUES (?, ?, ?, 'technician', ?, 'Campus Maintenance', ?)"
    ).run(name, email, hash, specialty, new Date().toISOString());

    const cat = getCatalog(db);
    hub.broadcast("catalog_updated", cat);
    app.sendJson(res, 201, cat);
  });

  app.delete("/api/setup/technicians/:id", (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const id = Number(req.params.id);
    db.prepare("UPDATE tickets SET assigned_to = NULL WHERE assigned_to = ? AND status != 'Resolved'").run(id);
    db.prepare("DELETE FROM users WHERE id = ? AND role = 'technician'").run(id);
    const cat = getCatalog(db);
    hub.broadcast("catalog_updated", cat);
    app.sendJson(res, 200, cat);
  });

  // --- TICKETS ---
  app.post("/api/tickets", (req, res) => {
    if (!requireAuth(req, res, app)) return;
    const building_id = String(req.body.building_id || "").trim();
    const room_code = String(req.body.room_code || "").trim();
    const category = String(req.body.category || "Electrical").trim();
    const priority = ["Low", "Medium", "High"].includes(req.body.priority) ? req.body.priority : "Medium";
    const title = String(req.body.title || "").trim();
    const description = String(req.body.description || title).trim();

    if (!building_id || !room_code || !title) {
      return app.sendJson(res, 400, { error: "Building, room, and issue title are required." });
    }
    const room = db.prepare("SELECT code, building_id FROM rooms WHERE code = ?").get(room_code);
    if (!room) {
      return app.sendJson(res, 404, { error: "Selected room does not exist." });
    }

    const photo_before = saveDataUrlImage(req.body.photo_before, uploadsDir);
    const bestTech = pickBestTechnician(db, category);
    const assigned_to = bestTech ? bestTech.id : null;
    const now = new Date().toISOString();
    const tempCode = `CC-${Date.now().toString().slice(-6)}`;

    const info = db.prepare(`
      INSERT INTO tickets
        (code, title, description, category, priority, status, room_code, building_id, reporter_id, reporter_name, assigned_to, photo_before, upvotes, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, 'Pending', ?, ?, ?, ?, ?, ?, 1, ?, ?)
    `).run(
      tempCode,
      title,
      description,
      category,
      priority,
      room.code,
      room.building_id,
      req.user.id,
      req.user.name,
      assigned_to,
      photo_before,
      now,
      now
    );

    const newId = Number(info.lastInsertRowid);
    const finalCode = `CC-${String(1000 + newId)}`;
    db.prepare("UPDATE tickets SET code = ? WHERE id = ?").run(finalCode, newId);

    const ticket = getTicketById(db, newId);
    hub.broadcast("ticket_created", { ticket });
    app.sendJson(res, 201, { ticket });
  });

  app.post("/api/tickets/:id/metoo", (req, res) => {
    if (!requireAuth(req, res, app)) return;
    const id = Number(req.params.id);
    const ticket = db.prepare("SELECT id, upvotes, priority FROM tickets WHERE id = ?").get(id);
    if (!ticket) return app.sendJson(res, 404, { error: "Ticket not found." });

    const already = db.prepare("SELECT ticket_id FROM ticket_upvotes WHERE ticket_id = ? AND user_id = ?").get(id, req.user.id);
    if (already) {
      return app.sendJson(res, 400, { error: "You have already confirmed this issue." });
    }

    db.prepare("INSERT INTO ticket_upvotes (ticket_id, user_id, created_at) VALUES (?, ?, ?)").run(id, req.user.id, new Date().toISOString());
    const nextUpvotes = Number(ticket.upvotes || 1) + 1;
    const nextPrio = nextUpvotes >= 3 ? "High" : ticket.priority;
    db.prepare("UPDATE tickets SET upvotes = ?, priority = ?, updated_at = ? WHERE id = ?").run(nextUpvotes, nextPrio, new Date().toISOString(), id);

    const updated = getTicketById(db, id);
    hub.broadcast("ticket_updated", { ticket: updated });
    app.sendJson(res, 200, { ticket: updated });
  });

  app.post("/api/tickets/auto-assign", (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const openTickets = db.prepare("SELECT id, category FROM tickets WHERE status != 'Resolved' AND assigned_to IS NULL").all();
    let count = 0;
    const now = new Date().toISOString();

    for (const t of openTickets) {
      const tech = pickBestTechnician(db, t.category);
      if (!tech) break;
      db.prepare("UPDATE tickets SET assigned_to = ?, updated_at = ? WHERE id = ?").run(tech.id, now, t.id);
      const updated = getTicketById(db, t.id);
      hub.broadcast("ticket_updated", { ticket: updated });
      count++;
    }

    app.sendJson(res, 200, { assigned_count: count });
  });

  app.patch("/api/tickets/:id", (req, res) => {
    if (!requireAuth(req, res, app)) return;
    const id = Number(req.params.id);
    const existing = db.prepare("SELECT * FROM tickets WHERE id = ?").get(id);
    if (!existing) return app.sendJson(res, 404, { error: "Ticket not found." });

    const action = req.body.action;
    const now = new Date().toISOString();

    if (action === "assign") {
      if (!requireRole(req, res, app, ["admin"])) return;
      const assigned_to = req.body.assigned_to ? Number(req.body.assigned_to) : null;
      db.prepare("UPDATE tickets SET assigned_to = ?, updated_at = ? WHERE id = ?").run(assigned_to, now, id);
    } else if (action === "start") {
      if (!requireRole(req, res, app, ["technician", "admin"])) return;
      db.prepare("UPDATE tickets SET status = 'In Progress', updated_at = ? WHERE id = ?").run(now, id);
    } else if (action === "resolve") {
      if (!requireRole(req, res, app, ["technician", "admin"])) return;
      const notes = String(req.body.resolution_notes || "Issue resolved.").trim();
      const photo_after = saveDataUrlImage(req.body.photo_after, uploadsDir);
      db.prepare(
        "UPDATE tickets SET status = 'Resolved', resolution_notes = ?, photo_after = ?, resolved_at = ?, updated_at = ? WHERE id = ?"
      ).run(notes, photo_after, now, now, id);
    } else if (action === "rate") {
      const stars = Math.min(5, Math.max(1, Number(req.body.rating || 5)));
      db.prepare("UPDATE tickets SET rating = ?, updated_at = ? WHERE id = ?").run(stars, now, id);
    } else if (req.body.priority) {
      if (!requireRole(req, res, app, ["admin"])) return;
      const prio = ["Low", "Medium", "High"].includes(req.body.priority) ? req.body.priority : existing.priority;
      db.prepare("UPDATE tickets SET priority = ?, updated_at = ? WHERE id = ?").run(prio, now, id);
    }

    const updated = getTicketById(db, id);
    hub.broadcast("ticket_updated", { ticket: updated });
    app.sendJson(res, 200, { ticket: updated });
  });

  app.delete("/api/tickets/:id", (req, res) => {
    if (!requireRole(req, res, app, ["admin"])) return;
    const id = Number(req.params.id);
    db.prepare("DELETE FROM tickets WHERE id = ?").run(id);
    hub.broadcast("ticket_deleted", { id });
    app.sendJson(res, 200, { ok: true });
  });
}

module.exports = registerRoutes;
