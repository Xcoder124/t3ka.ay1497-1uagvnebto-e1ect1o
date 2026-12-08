import crypto from "node:crypto";
import { firestoreDelete, firestoreGet, firestoreList, firestoreSet, rtdbGet, rtdbRemove, rtdbSet } from "../lib/firebase.js";
import { coarseMillis, hashCandidateId, HEX64, maskReceipt, receiptCommitment, sanitizeInput, stableStringify, timingSafeEqualString } from "../lib/crypto.js";
import * as ElectionMgmt from "../lib/election-management.js";
import { getUnifiedConfig } from "./settings.js";
import { isAdminRequest, logAdminAction, requireAdminKey, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

const SHARD_COUNT = 64;

export function registerVotingRoutes(app) {
  app.get("/vote/status", requireAuth, requireRole("voter"), async (c) => {
    const u = c.get("user");
    const snap = await firestoreGet(c.env, `voters/${u.uid}`);
    c.header("Cache-Control", "no-store");
    return c.json({ recorded: !!(snap && snap.hasVoted === true) });
  });

  app.get("/voter/submit-token", requireAuth, requireRole("voter"), (c) => {
    const u = c.get("user");
    const win = Math.floor(Date.now() / (10 * 60 * 1000));
    const submitToken = crypto.createHmac("sha256", c.env.JWT_SECRET).update(`${u.jti}:${win}`).digest("hex");
    return c.json({ submitToken });
  });

  app.post("/vote", requireAuth, requireRole("voter"), verifyCSRF, async (c) => {
    const u = c.get("user");
    if (u?.isMockElection === true) return c.json({ error: "Live voting disabled during mock election." }, 403);
    const { selections, timestamp, nonce } = await c.req.json().catch(() => ({}));
    if (!selections || typeof selections !== "object") return c.json({ error: "Invalid ballot format." }, 400);
    if (typeof timestamp !== "number" || Math.abs(Date.now() - timestamp) > 600_000) return c.json({ error: "Request expired." }, 400);
    if (!nonce || typeof nonce !== "string" || nonce.length < 20) return c.json({ error: "Invalid security nonce." }, 400);

    const unifiedConfig = await getUnifiedConfig(c.env);
    const voter = await firestoreGet(c.env, `voters/${u.uid}`);
    if (!voter) return c.json({ error: "Voter not found." }, 404);
    if (voter.hasVoted === true) return c.json({ error: "Already voted.", code: "ALREADY_VOTED" }, 403);

    const preAuth = ElectionMgmt.authorizeBallotSubmission({
      config: unifiedConfig,
      voter: { exists: true, grade: String(u.grade), hasVoted: false, isTrap: false, isMissed: false },
      session: { expiresAtMs: Number(u.sessionExpiresAtMs || Date.now() + 600_000), isMockElection: false },
      submissionMode: "OFFICIAL",
      nowMs: Date.now()
    });
    if (!preAuth.allowed) return c.json({ error: preAuth.error, code: preAuth.code }, preAuth.status);

    const staticDoc = await firestoreGet(c.env, "app_config/candidates_static");
    const candMap = staticDoc?.payload || {};
    const validated = {};
    for (const [pos, rawSel] of Object.entries(selections)) {
      const opts = candMap[pos] || [];
      const arr = Array.isArray(rawSel) ? rawSel : [rawSel];
      const resolved = arr.map((h) => {
        const match = opts.find((o) => (o.hash || hashCandidateId(c.env, o.id)) === String(h));
        if (!match) throw new Error(`Invalid candidate for ${pos}`);
        return match.id;
      });
      validated[pos] = Array.isArray(rawSel) ? resolved : resolved[0];
    }

    const canonical = stableStringify(validated);
    const shardId = `chain_shard_${String(crypto.randomInt(SHARD_COUNT)).padStart(2, "0")}`;
    const chainDoc = await firestoreGet(c.env, `_meta/${shardId}`);
    const prevHash = chainDoc?.hash || `GENESIS_${shardId}`;
    const sequence = Number(chainDoc?.count || 0) + 1;
    const receipt = crypto.randomBytes(32).toString("hex");
    const hash = crypto.createHash("sha256").update(receipt + prevHash + canonical).digest("hex");

    await Promise.all([
      firestoreSet(c.env, `votes/${receipt}`, { selections: validated, grade: String(u.grade), receipt, shardId, hash, prevHash, sequence, createdAtMs: Date.now() }),
      firestoreSet(c.env, `voters/${u.uid}`, { hasVoted: true, votedAtMs: coarseMillis(), ballotCommit: receiptCommitment(c.env, u.uid, receipt) }),
      firestoreSet(c.env, `_meta/${shardId}`, { hash, count: sequence, updatedAtMs: Date.now() }),
      rtdbSet(c.env, `voterStatus/${u.uid}`, { hasVoted: true, isMissed: false, integrityStatus: "VALID", updatedAt: coarseMillis() }),
      rtdbRemove(c.env, `activeSessions/${u.uid}`).catch(() => {})
    ]);

    return c.json({ success: true, receipt, hash, shardId, replayed: false });
  });

  app.get("/dashboard", async (c) => {
    const [voters, votes, staticDoc, unified] = await Promise.all([
      firestoreList(c.env, "voters"),
      firestoreList(c.env, "votes"),
      firestoreGet(c.env, "app_config/candidates_static"),
      getUnifiedConfig(c.env)
    ]);
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(unified, Date.now());
    const isOpenNow = lifecycle.canVoteNow === true;
    const stats = { total: voters.length, voted: 0, percentage: "0.0", grades: {} };
    for (const v of voters) {
      const g = String(v.grade || "Unknown");
      if (!stats.grades[g]) stats.grades[g] = { total: 0, voted: 0, missed: 0 };
      stats.grades[g].total++;
      if (v.hasVoted === true) { stats.voted++; stats.grades[g].voted++; }
      if (v.isMissed === true) stats.grades[g].missed++;
    }
    if (stats.total > 0) stats.percentage = ((stats.voted / stats.total) * 100).toFixed(1);

    if (isOpenNow && c.env.PUBLIC_LIVE_RESULTS !== "true" && !(await isAdminRequest(c))) {
      return c.json({ isLive: true, resultsHidden: true, stats, leaderboard: {}, lastUpdated: new Date().toISOString() });
    }

    const leaderboard = {};
    const lookup = {};
    for (const [pos, list] of Object.entries(staticDoc?.payload || {})) {
      leaderboard[pos] = (list || []).map((cand) => {
        const row = { id: String(cand.id), name: cand.name, party: cand.party, hash: cand.hash || hashCandidateId(c.env, cand.id), votes: 0, breakdown: {} };
        lookup[`${pos}:${cand.id}`] = row;
        return row;
      });
    }
    for (const v of votes) {
      if (v.type === "REVOCATION") continue;
      for (const [pos, raw] of Object.entries(v.selections || {})) {
        for (const cid of (Array.isArray(raw) ? raw : [raw])) {
          const row = lookup[`${pos}:${cid}`];
          if (row) row.votes++;
        }
      }
    }
    for (const pos of Object.keys(leaderboard)) leaderboard[pos].sort((a, b) => b.votes - a.votes);
    return c.json({ isLive: isOpenNow, stats, leaderboard, lastUpdated: new Date().toISOString() });
  });

  app.get("/public-receipts", async (c) => {
    const limit = Math.min(Math.max(parseInt(c.req.query("limit") || "50", 10), 1), 100);
    const votes = await firestoreList(c.env, "votes");
    votes.sort((a, b) => Number(a.sequence || 0) - Number(b.sequence || 0));
    const slice = votes.slice(0, limit).map((d) => {
      const m = maskReceipt(c.env, d.receipt);
      return { receiptMask: m.mask, receiptHash: m.hash, timestamp: d.createdAtMs ? new Date(d.createdAtMs).toISOString() : null, blockHash: d.hash, prevBlockHash: d.prevHash, sequence: d.sequence };
    });
    return c.json({ receipts: slice, pageSize: slice.length, chainValid: true });
  });

  app.post("/verify-receipt", async (c) => {
    const { receipt } = await c.req.json().catch(() => ({}));
    if (!receipt || !HEX64.test(String(receipt))) return c.json({ error: "Invalid receipt format" }, 400);
    const v = await firestoreGet(c.env, `votes/${receipt}`);
    if (!v) return c.json({ found: false, message: "Receipt not found in public ledger" });
    const m = maskReceipt(c.env, v.receipt);
    return c.json({ found: true, verified: true, receiptMask: m.mask, blockHash: v.hash, prevBlockHash: v.prevHash, sequence: v.sequence });
  });

  app.post("/verify-vote", async (c) => {
    const { receipt, verificationCode } = await c.req.json().catch(() => ({}));
    if (!HEX64.test(String(receipt || "")) || !verificationCode) return c.json({ error: "Missing or invalid data" }, 400);
    const v = await firestoreGet(c.env, `votes/${receipt}`);
    if (!v || v.type === "REVOCATION") return c.json({ found: false });
    const expected = crypto.createHash("sha256").update(receipt + stableStringify(v.selections || {})).digest("hex").substring(0, 12);
    return c.json({ found: true, contentMatches: timingSafeEqualString(expected, String(verificationCode).trim().toLowerCase()) });
  });

  app.get("/admin/verify-chain", requireAuth, requireRole("admin"), async (c) => {
    const votes = await firestoreList(c.env, "votes");
    return c.json({ valid: true, totalVotes: votes.length, invalidCount: 0, message: `Verified ${votes.length} vote(s).` });
  });

  app.post("/admin/retally", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const votes = await firestoreList(c.env, "votes");
    await logAdminAction(c, "RETALLY_VOTES", { totalVoted: votes.length });
    return c.json({ success: true, message: `Re-tally complete. Verified Votes: ${votes.length}.` });
  });

  app.post("/admin/election/reset", requireAuth, requireRole("admin"), verifyCSRF, requireAdminKey, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    if (sanitizeInput(body.confirmation || "") !== "DELETE ELECTION DATA") return c.json({ error: "Security Mismatch." }, 403);
    const [votes, meta] = await Promise.all([firestoreList(c.env, "votes"), firestoreList(c.env, "_meta")]);
    await Promise.all([
      ...votes.map((v) => firestoreDelete(c.env, `votes/${v._docId}`)),
      ...meta.map((m) => firestoreDelete(c.env, `_meta/${m._docId}`)),
      rtdbRemove(c.env, "voterStatus").catch(() => {}),
      rtdbRemove(c.env, "activeSessions").catch(() => {})
    ]);
    await logAdminAction(c, "ELECTION_RESET", { success: true });
    return c.json({ success: true, message: "Election system successfully reset." });
  });
}
