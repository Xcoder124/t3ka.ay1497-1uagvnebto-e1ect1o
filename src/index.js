import { Hono } from "hono";
import { cors } from "hono/cors";
import { getCookie } from "hono/cookie";
import { secureHeaders } from "hono/secure-headers";
import {
  firestoreAdd,
  firestoreDelete,
  firestoreGet,
  firestoreList,
  verifyJwtHS256
} from "./lib/firebase.js";

const app = new Hono();
const textEncoder = new TextEncoder();

// Edge-safe string sanitization (replaces jsdom + dompurify)
function sanitizeInput(val) {
  return String(val ?? "")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .replace(/[<>]/g, (ch) => (ch === "<" ? "&lt;" : "&gt;"))
    .trim();
}

// Security headers & CORS
app.use("*", secureHeaders());
app.use("*", async (c, next) => {
  const allowed = String(c.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return cors({
    origin: (origin) => (!origin || allowed.length === 0 || allowed.includes(origin) ? origin || "*" : ""),
    credentials: true,
    allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowHeaders: ["Content-Type", "Authorization", "X-CSRF-Token"]
  })(c, next);
});

// Admin Auth Middleware (reads admin_session cookie or Authorization: Bearer)
async function requireAdmin(c, next) {
  const bearer = (c.req.header("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const cookieTok = getCookie(c, "admin_session") || "";
  const token = bearer || cookieTok;
  if (!token) return c.json({ error: "Authentication required." }, 401);
  try {
    const user = await verifyJwtHS256(token, c.env.JWT_SECRET);
    const role = String(user.role || "").toLowerCase();
    if (!["admin", "superadmin", "election_officer"].includes(role) && user.admin !== true) {
      return c.json({ error: "Insufficient permissions." }, 403);
    }
    c.set("user", user);
    await next();
  } catch {
    return c.json({ error: "Invalid or expired session." }, 401);
  }
}

// Health check
app.get("/api/system/health", (c) => {
  return c.json({
    ok: true,
    runtime: "cloudflare-workers",
    r2Bound: !!c.env.BACKUP_BUCKET,
    kvBound: !!c.env.EBOTO_CACHE,
    timestamp: new Date().toISOString()
  });
});

// --- ROOM ADVISERS / CLASSROOMS ---
function normalizeClassroomKey(grade, section) {
  const g = String(grade || "").replace(/^grade\s*/i, "").trim().toLowerCase();
  const s = String(section || "").trim().toLowerCase();
  return `${g}|${s}`;
}

app.get("/admin/advisers", requireAdmin, async (c) => {
  const [advisersRaw, voters] = await Promise.all([
    firestoreList(c.env, "room_advisers"),
    firestoreList(c.env, "voters")
  ]);
  const stats = Object.create(null);
  for (const v of voters) {
    const k = normalizeClassroomKey(v.grade, v.section);
    if (!stats[k]) stats[k] = { students: 0, voted: 0 };
    stats[k].students += 1;
    if (v.hasVoted === true) stats[k].voted += 1;
  }
  const advisers = advisersRaw
    .map((d) => {
      const st = stats[normalizeClassroomKey(d.grade, d.section)] || { students: 0, voted: 0 };
      return {
        id: d._docId,
        name: d.name || "",
        grade: d.grade || "",
        section: d.section || "",
        students: st.students,
        status: st.voted > 0 ? "ACTIVE" : "INACTIVE"
      };
    })
    .sort((a, b) => a.grade.localeCompare(b.grade) || a.section.localeCompare(b.section));
  return c.json({ advisers });
});

app.post("/admin/advisers", requireAdmin, async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const name = sanitizeInput(body.name);
  const grade = sanitizeInput(body.grade);
  const section = sanitizeInput(body.section);
  if (!name || !grade || !section) {
    return c.json({ error: "Room adviser name, grade level, and section handled are required." }, 400);
  }
  const user = c.get("user");
  const created = await firestoreAdd(c.env, "room_advisers", {
    name,
    grade,
    section,
    createdBy: user.email || user.uid || "admin",
    createdAtMs: Date.now()
  });
  return c.json({ success: true, adviser: { id: created._docId, name, grade, section, students: 0, status: "INACTIVE" } }, 201);
});

app.delete("/admin/advisers/:id", requireAdmin, async (c) => {
  const id = sanitizeInput(c.req.param("id"));
  if (!id) return c.json({ error: "Adviser ID is required." }, 400);
  await firestoreDelete(c.env, `room_advisers/${encodeURIComponent(id)}`);
  return c.json({ success: true });
});

// --- 30-DAY INVESTIGATIVE BACKUPS (NATIVE R2 BINDING, NO VOTERS PER RA 10173) ---
async function encryptAesGcm(plaintext, secret) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await crypto.subtle.importKey("raw", textEncoder.encode(secret), "PBKDF2", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, textEncoder.encode(plaintext)));
  const toB64 = (u8) => btoa(String.fromCharCode(...u8));
  return `v3:${toB64(salt)}:${toB64(iv)}:${toB64(ct)}`;
}

async function sha256Hex(str) {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(str));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

app.get("/admin/backups", requireAdmin, async (c) => {
  const list = await firestoreList(c.env, "backup_history");
  const backups = list
    .map((d) => ({ ...d, id: d._docId }))
    .sort((a, b) => Number(b.createdAtMs || 0) - Number(a.createdAtMs || 0));
  return c.json({
    r2Configured: !!c.env.BACKUP_BUCKET,
    backups,
    lastBackup: backups[0] || null
  });
});

app.post("/admin/backups", requireAdmin, async (c) => {
  if (!c.env.BACKUP_BUCKET) {
    return c.json({ error: "BACKUP_BUCKET R2 binding is not configured." }, 500);
  }
  const body = await c.req.json().catch(() => ({}));
  const name = sanitizeInput(body.name) || `election-backup-${new Date().toISOString().slice(0, 10)}`;

  const [votes, shards, candidates, results, aggregates, appConfig, adminAudits, immutableAudits, securityLogs, alertLogs, systemAlerts, settings] = await Promise.all([
    firestoreList(c.env, "votes"),
    firestoreList(c.env, "_meta"),
    firestoreList(c.env, "candidates"),
    firestoreList(c.env, "results"),
    firestoreList(c.env, "aggregates"),
    firestoreList(c.env, "app_config"),
    firestoreList(c.env, "admin_audit"),
    firestoreList(c.env, "immutable_audit"),
    firestoreList(c.env, "security_logs"),
    firestoreList(c.env, "alert_logs"),
    firestoreList(c.env, "system_alerts"),
    firestoreList(c.env, "settings")
  ]);

  const votingReceipts = votes.map((v) => {
    const row = { ...v };
    delete row.voterId;
    delete row.lvn;
    delete row.hashedLVN;
    return row;
  });

  const payload = JSON.stringify({
    schemaVersion: 4,
    privacyNotice: "Voters excluded per Data Privacy Act of 2012 (RA 10173)",
    retentionDays: 30,
    timestamp: new Date().toISOString(),
    totalVotes: votes.length,
    votes: votingReceipts,
    shards,
    candidates,
    results,
    aggregates,
    appConfig,
    adminAudits,
    immutableAudits,
    securityLogs,
    alertLogs,
    systemAlerts,
    settings
  });

  const encrypted = await encryptAesGcm(payload, c.env.BACKUP_ENCRYPTION_KEY || c.env.BACKUP_SECRET);
  const hash = await sha256Hex(encrypted);
  const createdAtMs = Date.now();
  const expiresAtMs = createdAtMs + 30 * 24 * 60 * 60 * 1000;
  const key = `archives/${name.replace(/[^a-zA-Z0-9._-]+/g, "-")}-${createdAtMs}-${hash.slice(0, 8)}.enc.json`;

  await c.env.BACKUP_BUCKET.put(key, encrypted, {
    httpMetadata: { contentType: "application/json" },
    customMetadata: { sha256: hash }
  });

  const user = c.get("user");
  const saved = await firestoreAdd(c.env, "backup_history", {
    name,
    include: "Full Investigative Snapshot",
    provider: "cloudflare-r2",
    key,
    hash,
    sizeBytes: textEncoder.encode(encrypted).length,
    immutable: true,
    expiresAtMs,
    createdBy: user.email || user.uid || "admin",
    createdAtMs
  });

  return c.json({
    success: true,
    backup: { id: saved._docId, name, key, hash, sizeBytes: textEncoder.encode(encrypted).length, expiresAtMs, createdAtMs }
  }, 201);
});

app.get("/admin/backups/:id/download", requireAdmin, async (c) => {
  if (!c.env.BACKUP_BUCKET) return c.json({ error: "BACKUP_BUCKET not configured." }, 500);
  const id = sanitizeInput(c.req.param("id"));
  const doc = await firestoreGet(c.env, `backup_history/${encodeURIComponent(id)}`);
  if (!doc || !doc.key) return c.json({ error: "Backup record not found." }, 404);
  const obj = await c.env.BACKUP_BUCKET.get(doc.key);
  if (!obj) return c.json({ error: "Backup object not found in R2." }, 404);
  const filename = `${String(doc.name || "backup").replace(/[^a-zA-Z0-9._-]+/g, "-")}.enc.json`;
  return new Response(obj.body, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Disposition": `attachment; filename="${filename}"`
    }
  });
});

export default {
  fetch: app.fetch,
  async scheduled(event, env, ctx) {
    // Replaces setInterval() background jobs (e.g., periodic cleanup or health checks)
    ctx.waitUntil(Promise.resolve());
  }
};
