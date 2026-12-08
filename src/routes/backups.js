import crypto from "node:crypto";
import { firestoreAdd, firestoreGet, firestoreList } from "../lib/firebase.js";
import { encryptBackupPayload, sanitizeInput } from "../lib/crypto.js";
import { logAdminAction, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

const textEncoder = new TextEncoder();

export function registerBackupRoutes(app) {
  app.get("/admin/backups", requireAuth, requireRole("admin"), async (c) => {
    const list = await firestoreList(c.env, "backup_history");
    const backups = list.map((d) => ({ ...d, id: d._docId })).sort((a, b) => Number(b.createdAtMs || 0) - Number(a.createdAtMs || 0));
    return c.json({ r2Configured: !!c.env.BACKUP_BUCKET, backups, lastBackup: backups[0] || null });
  });

  app.post("/admin/backups", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    if (!c.env.BACKUP_BUCKET) return c.json({ error: "BACKUP_BUCKET R2 binding is not configured." }, 500);
    const body = await c.req.json().catch(() => ({}));
    const name = sanitizeInput(body.name || "") || `election-backup-${new Date().toISOString().slice(0, 10)}`;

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

    const encrypted = encryptBackupPayload(c.env, payload);
    const hash = crypto.createHash("sha256").update(encrypted).digest("hex");
    const createdAtMs = Date.now();
    const expiresAtMs = createdAtMs + 30 * 24 * 60 * 60 * 1000;
    const key = `archives/${name.replace(/[^a-zA-Z0-9._-]+/g, "-")}-${createdAtMs}-${hash.slice(0, 8)}.enc.json`;
    const sizeBytes = textEncoder.encode(encrypted).length;

    await c.env.BACKUP_BUCKET.put(key, encrypted, {
      httpMetadata: { contentType: "application/json" },
      customMetadata: { sha256: hash }
    });

    const u = c.get("user");
    const saved = await firestoreAdd(c.env, "backup_history", {
      name,
      include: "Full Investigative Snapshot",
      provider: "cloudflare-r2",
      key,
      hash,
      sizeBytes,
      immutable: true,
      expiresAtMs,
      createdBy: u?.email || u?.uid || "admin",
      createdAtMs
    });

    await logAdminAction(c, "CREATE_IMMUTABLE_BACKUP", { id: saved._docId, name, key, hash });
    return c.json({ success: true, backup: { id: saved._docId, name, key, hash, sizeBytes, expiresAtMs, createdAtMs } }, 201);
  });

  app.get("/admin/backups/:id/download", requireAuth, requireRole("admin"), async (c) => {
    if (!c.env.BACKUP_BUCKET) return c.json({ error: "BACKUP_BUCKET not configured." }, 500);
    const id = sanitizeInput(c.req.param("id") || "");
    const doc = await firestoreGet(c.env, `backup_history/${encodeURIComponent(id)}`);
    if (!doc || !doc.key) return c.json({ error: "Backup record not found." }, 404);
    const obj = await c.env.BACKUP_BUCKET.get(doc.key);
    if (!obj) return c.json({ error: "Backup object not found in R2." }, 404);
    const filename = `${String(doc.name || "backup").replace(/[^a-zA-Z0-9._-]+/g, "-")}.enc.json`;
    return new Response(obj.body, {
      headers: { "Content-Type": "application/json; charset=utf-8", "Content-Disposition": `attachment; filename="${filename}"` }
    });
  });
}
