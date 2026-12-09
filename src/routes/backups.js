import crypto from "node:crypto";
import {
  buildSetWrite,
  firestoreAdd,
  firestoreCommit,
  firestoreDeleteCollection,
  firestoreGet,
  firestoreList,
  firestoreRunQuery,
  firestoreSet,
  rtdbRemove,
  rtdbSet
} from "../lib/firebase.js";
import { coarseMillis, decryptBackupPayload, encryptBackupPayload, HEX64, sanitizeInput, timingSafeEqualString } from "../lib/crypto.js";
import { createAlert } from "../lib/alerts.js";
import { r2GetText, r2PutJson } from "../lib/r2.js";
import { getUnifiedConfig } from "./settings.js";
import { rebuildAggregates, verifyVotesArray } from "./voting.js";
import { logAdminAction, requireAdminKey, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";
import { getQrKeyring } from "./qr.js";

const textEncoder = new TextEncoder();
const BACKUP_STRIP_VOTER_FIELDS = ["lastBallotId", "receipt", "ballotCommit"];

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

  app.post("/admin/purge", requireAuth, requireRole("admin"), verifyCSRF, requireAdminKey, async (c) => {
    const unified = await getUnifiedConfig(c.env);
    if (unified.operational.isLive === true && unified.operational.isMockElection !== true) {
      return c.json({ error: "Stop the election before purging data." }, 409);
    }
    if (!c.env.BACKUP_BUCKET) {
      return c.json({ error: "BACKUP_BUCKET R2 binding is required to archive before purge." }, 500);
    }

    await logAdminAction(c, "PURGE_ELECTION_DATA", { initiated: true });

    const [votes, voters, candidates] = await Promise.all([
      firestoreList(c.env, "votes"),
      firestoreList(c.env, "voters"),
      firestoreList(c.env, "candidates")
    ]);

    const backup = {
      schemaVersion: 2,
      timestamp: new Date().toISOString(),
      totalVotes: votes.length,
      votes,
      voters: voters.map((v) => {
        const row = { ...v };
        for (const f of BACKUP_STRIP_VOTER_FIELDS) delete row[f];
        return row;
      }),
      candidates
    };

    const encrypted = encryptBackupPayload(c.env, JSON.stringify(backup));
    const hash = crypto.createHash("sha256").update(encrypted).digest("hex");
    const createdAtMs = Date.now();
    const key = `archives/purge-backup-${createdAtMs}-${hash.slice(0, 8)}.enc.json`;

    await c.env.BACKUP_BUCKET.put(key, encrypted, {
      httpMetadata: { contentType: "application/json" },
      customMetadata: { sha256: hash }
    });

    const u = c.get("user");
    const saved = await firestoreAdd(c.env, "backup_history", {
      name: `purge-backup-${new Date(createdAtMs).toISOString().slice(0, 10)}`,
      include: "Pre-Purge Election Snapshot",
      provider: "cloudflare-r2",
      key,
      hash,
      sizeBytes: textEncoder.encode(encrypted).length,
      immutable: true,
      createdBy: u?.email || u?.uid || "admin",
      createdAtMs
    });

    const downloadPath = `/admin/backups/${saved._docId}/download`;
    await createAlert(
      c.env,
      "backup",
      "minor",
      "Archive Created",
      "Election backup saved to Cloudflare R2 before purge.",
      { archiveKey: key, archiveUrl: downloadPath },
      24 * 60 * 60 * 1000
    );

    const votedVoters = await firestoreRunQuery(c.env, "voters", { where: [["hasVoted", "==", true]] });
    if (votedVoters.length > 0) {
      await firestoreCommit(
        c.env,
        votedVoters.map((v) =>
          buildSetWrite(c.env, `voters/${v._docId}`, { hasVoted: false }, {
            merge: true,
            deleteFields: ["votedAt", "votedAtMs", "lastBallotId", "receipt", "ballotCommit"]
          })
        )
      );
    }

    for (const col of ["votes", "results", "used_nonces", "receipt_recovery", "_meta", "qr_recoveries", "qr_credentials", "qr_cred_by_voter", "recovery_reviews"]) {
      await firestoreDeleteCollection(c.env, col);
    }

    const emptyDashboard = { stats: { total: voters.length, voted: 0, percentage: 0, grades: {} }, leaderboard: {}, updatedAtMs: Date.now() };
    await Promise.all([
      rtdbRemove(c.env, "voterStatus").catch(() => {}),
      rtdbRemove(c.env, "activeSessions").catch(() => {}),
      firestoreSet(c.env, "aggregates/dashboard", emptyDashboard, false),
      r2PutJson(c.env, "public/results_public.json", emptyDashboard)
    ]);

    await createAlert(
      c.env,
      "election_deleted",
      "major",
      "Election Data Reset",
      "All votes, tallies, and receipts have been purged. Voter roster preserved.",
      { archiveKey: key }
    );

    return c.json({
      success: true,
      message: "Election data reset and archived to Cloudflare R2 successfully.",
      backupHash: hash,
      backupKey: key,
      backupId: saved._docId,
      backupUrl: downloadPath
    });
  });

  app.post("/admin/restore", requireAuth, requireRole("admin"), verifyCSRF, requireAdminKey, async (c) => {
    if (c.env.ALLOW_DESTRUCTIVE_RESTORE !== "true") {
      return c.json({ error: "Restore is disabled. Set ALLOW_DESTRUCTIVE_RESTORE=true for a controlled recovery." }, 403);
    }
    const unified = await getUnifiedConfig(c.env);
    if (unified.operational.isLive === true && unified.operational.isMockElection !== true) {
      return c.json({ error: "Cannot restore while the election is live." }, 409);
    }

    const { backupId, backupKey, backupUrl, backupHash, confirmation } = await c.req.json().catch(() => ({}));
    if ((!backupId && !backupKey && !backupUrl) || !backupHash) {
      return c.json({ error: "Backup ID/Key/URL and hash required" }, 400);
    }
    if (typeof backupHash !== "string" || !HEX64.test(backupHash) || confirmation !== `RESTORE ${backupHash.slice(0, 8)}`) {
      return c.json({ error: `Type the confirmation: RESTORE ${String(backupHash || "").slice(0, 8)}` }, 400);
    }

    let rawEncrypted = null;
    if (backupId || backupKey) {
      let key = backupKey;
      if (!key && backupId) {
        const meta = await firestoreGet(c.env, `backup_history/${encodeURIComponent(backupId)}`);
        key = meta?.key;
      }
      if (!key) return c.json({ error: "Backup record not found." }, 404);
      rawEncrypted = await r2GetText(c.env, key);
      if (!rawEncrypted) return c.json({ error: "Backup object not found in R2." }, 404);
    } else if (backupUrl) {
      const repo = String(c.env.GITHUB_REPO || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const allowed = repo && (
        new RegExp(`^https://raw\\.githubusercontent\\.com/${repo}/`).test(backupUrl) ||
        new RegExp(`^https://api\\.github\\.com/repos/${repo}/`).test(backupUrl)
      );
      if (!allowed) return c.json({ error: "Untrusted backup URL" }, 400);
      const ghRes = await fetch(backupUrl, {
        headers: { Authorization: `Bearer ${c.env.GITHUB_TOKEN}`, Accept: "application/vnd.github.raw" }
      });
      if (!ghRes.ok) return c.json({ error: "Failed to fetch backup from GitHub." }, 502);
      rawEncrypted = await ghRes.text();
    }

    const actualHash = crypto.createHash("sha256").update(rawEncrypted).digest("hex");
    if (!timingSafeEqualString(actualHash, backupHash)) {
      return c.json({ error: "BACKUP_INTEGRITY_FAIL: Hash mismatch. Restore aborted." }, 400);
    }

    const data = decryptBackupPayload(c.env, rawEncrypted);
    if (!Array.isArray(data.votes) || !Array.isArray(data.voters) || !Array.isArray(data.candidates)) {
      return c.json({ error: "BACKUP_INVALID: missing votes/voters/candidates. Restore aborted." }, 400);
    }
    const chain = verifyVotesArray(data.votes);
    if (!chain.valid) {
      return c.json({ error: `BACKUP_CHAIN_INVALID: ${chain.invalidCount} broken record(s). Restore aborted.` }, 400);
    }
    for (const v of data.voters) if (!v._docId) return c.json({ error: "Voter backup is missing document ID." }, 400);
    for (const v of data.votes) if (!v._docId) return c.json({ error: "Vote backup is missing document ID." }, 400);

    await logAdminAction(c, "RESTORE_ELECTION", { initiated: true });

    for (const col of ["votes", "voters", "candidates", "_meta", "used_nonces", "receipt_recovery", "qr_recoveries", "qr_credentials", "qr_cred_by_voter"]) {
      await firestoreDeleteCollection(c.env, col);
    }

    const stripId = (row) => {
      const copy = { ...row };
      delete copy._docId;
      delete copy._updateTime;
      return copy;
    };

    await firestoreCommit(c.env, data.voters.map((v) => buildSetWrite(c.env, `voters/${v._docId}`, stripId(v), { merge: false })));
    await firestoreCommit(c.env, data.candidates.map((cand) => buildSetWrite(c.env, `candidates/${cand._docId || cand.position}`, stripId(cand), { merge: false })));
    await firestoreCommit(c.env, data.votes.map((v) => buildSetWrite(c.env, `votes/${v._docId}`, stripId(v), { merge: false })));

    const heads = {};
    for (const v of [...data.votes].sort((a, b) => Number(a.sequence || 0) - Number(b.sequence || 0))) {
      if (v.shardId) heads[v.shardId] = { hash: v.hash, count: Number(v.sequence || 0), updatedAtMs: Date.now() };
    }
    await firestoreCommit(c.env, Object.entries(heads).map(([sid, h]) => buildSetWrite(c.env, `_meta/${sid}`, h, { merge: false })));

    const status = {};
    for (const v of data.voters) {
      status[v._docId] = {
        hasVoted: v.hasVoted === true,
        isMissed: v.isMissed === true,
        integrityStatus: v.hasVoted === true ? "VALID" : "PENDING",
        updatedAt: coarseMillis()
      };
    }
    await rtdbSet(c.env, "voterStatus", status);
    await rtdbRemove(c.env, "activeSessions").catch(() => {});
    await rebuildAggregates(c.env);

    return c.json({
      success: true,
      restored: { voters: data.voters.length, votes: data.votes.length, candidates: data.candidates.length }
    });
  });
}
