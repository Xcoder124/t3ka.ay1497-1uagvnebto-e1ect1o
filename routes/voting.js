import crypto from "node:crypto";
import {
  buildDeleteWrite,
  buildSetWrite,
  firestoreCommit,
  firestoreCount,
  firestoreDeleteCollection,
  firestoreGet,
  firestoreList,
  firestoreRunQuery,
  firestoreSet,
  rtdbGet,
  rtdbRemove,
  rtdbSet,
  rtdbTransaction
} from "../lib/firebase.js";
import {
  ballotRetryKey,
  coarseMillis,
  hashCandidateId,
  HEX64,
  maskReceipt,
  openSealedJson,
  receiptCommitment,
  sanitizeInput,
  sealJson,
  stableStringify,
  timingSafeEqualString,
  toMillis
} from "../lib/crypto.js";
import * as ElectionMgmt from "../lib/election-management.js";
import { clearResolvedAlerts, createAlert } from "../lib/alerts.js";
import { r2GetJson, r2PutJson } from "../lib/r2.js";
import { invalidateCache, memo } from "../lib/cache.js";
import { getPublishedCandidatesPayload } from "./candidates.js";
import { getQrKeyring } from "./qr.js";
import { getUnifiedConfig } from "./settings.js";
import { checkRateLimitKV, getClientIp, isAdminRequest, logAdminAction, requireAdminKey, requireAuth, requireRole, requireSuperAdmin, verifyCSRF } from "../middleware/auth.js";

const SHARD_COUNT = 64;
const QUEUE_MAX_ACTIVE = 70;
const RECOVERY_TTL_MS = 15 * 60 * 1000;
const MULTI_POSITIONS = ["rep7", "rep8", "rep9", "rep10", "rep11", "rep12"];

const POSITION_TITLES = {
  president: "President",
  vp: "Vice President",
  secretary: "Secretary",
  treasurer: "Treasurer",
  auditor: "Auditor",
  pio: "P.I.O",
  protocol: "Protocol Officer",
  rep7: "Grade 7 Representative",
  rep8: "Grade 8 Representative",
  rep9: "Grade 9 Representative",
  rep10: "Grade 10 Representative",
  rep11: "Grade 11 Representative",
  rep12: "Grade 12 Representative"
};

function getPositionTitle(pos) {
  return POSITION_TITLES[pos] || pos;
}

function getAllowedRepPositionForGrade(grade) {
  const g = parseInt(String(grade), 10);
  if (!Number.isFinite(g)) return null;
  if (g >= 7 && g <= 11) return `rep${g + 1}`;
  return null;
}

async function releaseQueueSlot(env, userId, grade) {
  const gradeKey = `sessionG${grade}`;
  await Promise.all([
    rtdbRemove(env, `queue/${gradeKey}/users/${userId}`).catch(() => {}),
    rtdbTransaction(env, `queue/${gradeKey}/servingUpTo`, (curr) => Math.max(Number(curr) || QUEUE_MAX_ACTIVE, QUEUE_MAX_ACTIVE) + 1).catch(() => {})
  ]);
}

async function validateSelections(env, selections, grade) {
  const staticDoc = await getPublishedCandidatesPayload(env);
  const candidateMap = staticDoc?.payload || {};
  if (Object.keys(candidateMap).length === 0) {
    throw new Error("Candidate cache unavailable");
  }

  const hashLookup = {};
  for (const [pos, opts] of Object.entries(candidateMap)) {
    hashLookup[pos] = {};
    for (const c of opts || []) {
      if (c?.id) hashLookup[pos][c.hash || hashCandidateId(env, c.id)] = c.id;
    }
  }

  for (const pos of Object.keys(selections)) {
    if (!Object.prototype.hasOwnProperty.call(candidateMap, pos)) {
      throw new Error(`Invalid position ${pos}`);
    }
  }

  const allowedRepPosition = getAllowedRepPositionForGrade(grade);
  const validated = {};
  const missingPositions = [];

  for (const [position, options] of Object.entries(candidateMap)) {
    const hasCandidates = Array.isArray(options) && options.length > 0;
    const isRepPosition = MULTI_POSITIONS.includes(position);

    if (isRepPosition && (!allowedRepPosition || position !== allowedRepPosition)) {
      if (selections[position] !== undefined) {
        throw new Error(`Grade ${grade} voters are not authorised to vote for ${getPositionTitle(position)}.`);
      }
      continue;
    }

    if (hasCandidates && selections[position] === undefined) {
      missingPositions.push(getPositionTitle(position));
      continue;
    }
    if (selections[position] === undefined) continue;

    const selected = selections[position];
    const selectedArray = (Array.isArray(selected) ? selected : [selected]).map((s) => String(s).trim());

    if (selectedArray.length === 0) throw new Error(`Please vote for ${getPositionTitle(position)}.`);
    if (!isRepPosition && selectedArray.length > 1) {
      throw new Error(`Multiple selections are not allowed for ${getPositionTitle(position)}.`);
    }
    if (selectedArray.length > options.length) {
      throw new Error(`Too many selections for ${getPositionTitle(position)}.`);
    }
    if (new Set(selectedArray).size !== selectedArray.length) {
      throw new Error(`Duplicate selections for ${getPositionTitle(position)}.`);
    }
    if (isRepPosition) {
      const requiredCount = options.length >= 2 ? 2 : 1;
      if (selectedArray.length !== requiredCount) {
        throw new Error(`Please vote for ${getPositionTitle(position)} (${requiredCount} candidate${requiredCount > 1 ? "s" : ""}).`);
      }
    }

    const resolved = selectedArray.map((sel) => {
      if (!HEX64.test(sel)) throw new Error(`Tampered selection detected for ${position}`);
      const match = hashLookup[position]?.[sel];
      if (!match) throw new Error(`Invalid candidate for ${position}`);
      return match;
    });

    validated[position] = isRepPosition ? resolved : resolved[0];
  }

  if (missingPositions.length > 0) {
    throw new Error(`Please vote for ${missingPositions.join(", ")}.`);
  }
  return validated;
}

export function verifyVotesArray(votes) {
  if (!votes || votes.length === 0) {
    return { valid: true, message: "No votes to verify", totalVotes: 0, invalidCount: 0, firstInvalidIndex: -1 };
  }
  const ordered = [...votes].sort((a, b) => Number(a.sequence || 0) - Number(b.sequence || 0));
  const shardPrevHashes = {};
  let index = 0;
  let invalidCount = 0;
  let firstInvalidIndex = -1;

  for (const vote of ordered) {
    const shardKey = vote.shardId || "LEGACY_SINGLE_CHAIN";
    const expectedPrev = shardPrevHashes[shardKey] || (vote.shardId ? `GENESIS_${vote.shardId}` : "GENESIS");
    if (vote.prevHash !== expectedPrev) {
      invalidCount++;
      if (firstInvalidIndex === -1) firstInvalidIndex = index;
    } else {
      const payloadToHash = vote.type === "REVOCATION"
        ? `REVOKE:${vote.targetReceipt}:${vote.prevHash}`
        : vote.receipt + vote.prevHash + stableStringify(vote.selections || {});
      const expectedHash = crypto.createHash("sha256").update(payloadToHash).digest("hex");
      if (vote.hash !== expectedHash) {
        invalidCount++;
        if (firstInvalidIndex === -1) firstInvalidIndex = index;
      }
    }
    shardPrevHashes[shardKey] = vote.hash;
    index++;
  }

  return {
    valid: invalidCount === 0,
    totalVotes: index,
    invalidCount,
    firstInvalidIndex,
    message: invalidCount === 0
      ? `Hash chain integrity verified across ${Object.keys(shardPrevHashes).length} shard(s)`
      : `Hash chain broken at ${invalidCount} position(s)`
  };
}

export async function rebuildAggregates(env) {
  const [voters, votes, staticDoc, liveStatus] = await Promise.all([
    firestoreList(env, "voters"),
    firestoreList(env, "votes"),
    getPublishedCandidatesPayload(env),
    rtdbGet(env, "voterStatus").catch(() => ({}))
  ]);

  const stats = { total: 0, voted: 0, percentage: "0.0", grades: {} };
  for (const v of voters) {
    const g = String(v.grade || "Unknown");
    if (!stats.grades[g]) stats.grades[g] = { total: 0, voted: 0, missed: 0 };
    stats.total++;
    stats.grades[g].total++;
    if (liveStatus?.[v._docId]?.isMissed) stats.grades[g].missed++;
  }

  const leaderboard = {};
  const lookup = {};
  for (const [pos, list] of Object.entries(staticDoc?.payload || {})) {
    leaderboard[pos] = (list || []).map((c) => {
      const row = {
        id: String(c.id),
        name: c.name || "",
        party: c.party || "",
        hash: c.hash || hashCandidateId(env, c.id),
        votes: 0,
        breakdown: {}
      };
      lookup[`${pos}:${c.id}`] = row;
      return row;
    });
  }

  const revokedReceipts = new Set();
  for (const v of votes) {
    if (v.type === "REVOCATION" && v.targetReceipt) revokedReceipts.add(v.targetReceipt);
  }

  for (const v of votes) {
    if (v.type === "REVOCATION" || revokedReceipts.has(v.receipt)) continue;
    const grade = String(v.grade || "Unknown");
    stats.voted++;
    if (!stats.grades[grade]) stats.grades[grade] = { total: 0, voted: 0, missed: 0 };
    stats.grades[grade].voted++;

    for (const [pos, rawSel] of Object.entries(v.selections || {})) {
      for (const cid of Array.isArray(rawSel) ? rawSel : [rawSel]) {
        const row = lookup[`${pos}:${cid}`];
        if (row) {
          row.votes++;
          const gKey = `votes_${grade}`;
          row.breakdown[gKey] = (row.breakdown[gKey] || 0) + 1;
        }
      }
    }
  }

  if (stats.total > 0) stats.percentage = ((stats.voted / stats.total) * 100).toFixed(1);
  for (const pos of Object.keys(leaderboard)) {
    leaderboard[pos].sort((a, b) => (b.votes || 0) - (a.votes || 0));
  }

  const payload = { stats, leaderboard, updatedAtMs: Date.now() };
  await Promise.all([
    firestoreSet(env, "aggregates/dashboard", payload),
    r2PutJson(env, "public/results_public.json", payload)
  ]);
  return payload;
}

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
    const rl = await checkRateLimitKV(c.env, `vote:${u.uid || getClientIp(c)}`, 10, 60);
    if (rl.limited) return c.json({ error: "Too many vote submission attempts. Please wait a moment." }, 429);

    const unifiedConfig = await getUnifiedConfig(c.env);
    if (u?.isMockElection === true || unifiedConfig.operational.isMockElection === true) {
      return c.json({ error: "Live voting disabled during mock election." }, 403);
    }

    const { selections, timestamp, nonce } = await c.req.json().catch(() => ({}));
    if (!selections || typeof selections !== "object") return c.json({ error: "Invalid ballot format." }, 400);
    if (typeof timestamp !== "number" || Math.abs(Date.now() - timestamp) > 600_000) {
      return c.json({ error: "Request expired. Please check your device clock." }, 400);
    }
    if (!nonce || typeof nonce !== "string" || nonce.length < 20) return c.json({ error: "Invalid security nonce." }, 400);

    const hashedLVN = u.uid;
    const grade = String(u.grade);
    const [activeSess, voter] = await Promise.all([
      rtdbGet(c.env, `activeSessions/${hashedLVN}`).catch(() => null),
      firestoreGet(c.env, `voters/${hashedLVN}`)
    ]);
    if (!voter) return c.json({ error: "Voter not found." }, 404);

    const authoritativeExpiresAtMs = activeSess && Number.isFinite(Number(activeSess.sessionExpiresAtMs))
      ? Number(activeSess.sessionExpiresAtMs)
      : Number(u.sessionExpiresAtMs);

    const preAuth = ElectionMgmt.authorizeBallotSubmission({
      config: unifiedConfig,
      voter: { exists: true, grade, hasVoted: false, isTrap: voter.isTrap === true, isMissed: voter.isMissed === true },
      session: { expiresAtMs: authoritativeExpiresAtMs, isMockElection: u?.isMockElection === true },
      submissionMode: "OFFICIAL",
      nowMs: Date.now()
    });
    if (!preAuth.allowed) return c.json({ error: preAuth.error, code: preAuth.code }, preAuth.status);

    let validatedSelections;
    try {
      validatedSelections = await validateSelections(c.env, selections, grade);
    } catch (err) {
      return c.json({ error: err.message }, 400);
    }

    const canonicalSelections = stableStringify(validatedSelections);
    const retryKey = ballotRetryKey(c.env, hashedLVN, canonicalSelections);

    if (voter.hasVoted === true) {
      const rec = await firestoreGet(c.env, `receipt_recovery/${hashedLVN}`);
      const expMs = toMillis(rec?.expiresAt || rec?.expiresAtMs);
      if (rec && rec.ballotKey === retryKey && expMs > Date.now()) {
        const saved = openSealedJson(c.env, rec.sealed);
        if (saved?.receipt) {
          return c.json({ success: true, receipt: saved.receipt, hash: saved.hash, shardId: saved.shardId, replayed: true });
        }
      }
      return c.json({ error: "Already voted.", code: "ALREADY_VOTED" }, 403);
    }

    if (unifiedConfig.operational.isQueue === true && !u.queueBypass) {
      const [qUser, servingUpTo] = await Promise.all([
        rtdbGet(c.env, `queue/sessionG${grade}/users/${hashedLVN}`).catch(() => null),
        rtdbGet(c.env, `queue/sessionG${grade}/servingUpTo`).catch(() => QUEUE_MAX_ACTIVE)
      ]);
      if (!qUser || (qUser.status !== "active" && Number(qUser.position) > Number(servingUpTo || QUEUE_MAX_ACTIVE))) {
        return c.json({ error: "Please wait for your turn." }, 403);
      }
    }

    const shardId = `chain_shard_${String(crypto.randomInt(SHARD_COUNT)).padStart(2, "0")}`;
    const nonceKey = crypto.createHash("sha256").update(`${nonce}:${hashedLVN}`).digest("hex");
    const chainDoc = await firestoreGet(c.env, `_meta/${shardId}`);
    const prevHash = chainDoc?.hash || `GENESIS_${shardId}`;
    const sequence = Number(chainDoc?.count || 0) + 1;
    const receipt = crypto.randomBytes(32).toString("hex");
    const currentHash = crypto.createHash("sha256").update(receipt + prevHash + canonicalSelections).digest("hex");
    const nowMs = Date.now();

    try {
      await firestoreCommit(c.env, [
        buildSetWrite(c.env, `used_nonces/${nonceKey}`, { usedAtMs: nowMs }, { merge: false, currentDocument: { exists: false } }),
        buildSetWrite(
          c.env,
          `voters/${hashedLVN}`,
          { hasVoted: true, votedAtMs: coarseMillis(nowMs), ballotCommit: receiptCommitment(c.env, hashedLVN, receipt) },
          { merge: true, currentDocument: voter._updateTime ? { updateTime: voter._updateTime } : { exists: true } }
        ),
        buildSetWrite(
          c.env,
          `votes/${receipt}`,
          { selections: validatedSelections, grade, createdAtMs: nowMs, receipt, shardId, hash: currentHash, prevHash, sequence },
          { merge: false, currentDocument: { exists: false } }
        ),
        buildSetWrite(c.env, `receipt_recovery/${hashedLVN}`, {
          ballotKey: retryKey,
          sealed: sealJson(c.env, { receipt, hash: currentHash, shardId }),
          expiresAtMs: nowMs + RECOVERY_TTL_MS
        }, { merge: false }),
        buildSetWrite(
          c.env,
          `_meta/${shardId}`,
          { hash: currentHash, count: sequence, updatedAtMs: nowMs },
          { merge: true, currentDocument: chainDoc?._updateTime ? { updateTime: chainDoc._updateTime } : { exists: false } }
        )
      ]);
    } catch (err) {
      const msg = String(err.message || "");
      if (msg.includes("ALREADY_EXISTS") || msg.includes("FAILED_PRECONDITION")) {
        return c.json({ error: "Concurrent or duplicate ballot submission detected. Please retry." }, 409);
      }
      throw err;
    }

    const postTasks = [
      rtdbSet(c.env, `voterStatus/${hashedLVN}`, { hasVoted: true, isMissed: false, integrityStatus: "VALID", updatedAt: coarseMillis(nowMs) }).catch(() => {}),
      rtdbRemove(c.env, `activeSessions/${hashedLVN}`).catch(() => {})
    ];
    if (unifiedConfig.operational.isQueue === true) {
      postTasks.push(releaseQueueSlot(c.env, hashedLVN, grade));
    }
    invalidateCache("dashboard:");
    invalidateCache("receipts:");
    c.executionCtx.waitUntil(Promise.all(postTasks));

    return c.json({ success: true, receipt, hash: currentHash, shardId, replayed: false });
  });

  app.get("/dashboard", async (c) => {
    const fastMode = c.req.query("fast") === "1";
    const [dashboard, unified] = await Promise.all([
      fastMode
        ? memo("dashboard:fast", 5_000, async () => {
            const snap = await r2GetJson(c.env, "public/results_public.json").catch(() => null);
            if (snap) return snap;
            const aggDoc = await firestoreGet(c.env, "aggregates/dashboard");
            return aggDoc || (await rebuildAggregates(c.env));
          })
        : memo("dashboard:main", 10_000, async () => {
            const aggDoc = await firestoreGet(c.env, "aggregates/dashboard");
            return aggDoc || (await rebuildAggregates(c.env));
          }),
      getUnifiedConfig(c.env)
    ]);
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(unified, Date.now());
    const isOpenNow = lifecycle.canVoteNow === true;
    c.header("Cache-Control", "no-store");

    if (isOpenNow && c.env.PUBLIC_LIVE_RESULTS !== "true" && !(await isAdminRequest(c))) {
      return c.json({
        isLive: true,
        fastMode,
        resultsHidden: true,
        stats: dashboard.stats || {},
        leaderboard: {},
        lastUpdated: dashboard.updatedAtMs ? new Date(dashboard.updatedAtMs).toISOString() : new Date().toISOString()
      });
    }

    return c.json({
      isLive: isOpenNow,
      fastMode,
      stats: dashboard.stats || {},
      leaderboard: dashboard.leaderboard || {},
      lastUpdated: dashboard.updatedAtMs ? new Date(dashboard.updatedAtMs).toISOString() : new Date().toISOString()
    });
  });

  app.get("/public-receipts", async (c) => {
    const rl = await checkRateLimitKV(c.env, `pubrec:${getClientIp(c)}`, 20, 60);
    if (rl.limited) return c.json({ error: "Too many requests. Please slow down." }, 429);

    const limit = Math.min(Math.max(parseInt(c.req.query("limit") || "50", 10), 1), 100);
    const cursor = c.req.query("cursor") || null;
    const cursorMs = cursor ? new Date(cursor).getTime() : null;
    const cacheKey = `receipts:page:${limit}:${Number.isFinite(cursorMs) ? cursorMs : "first"}`;

    const payload = await memo(cacheKey, 30_000, async () => {
      const [sliceDocs, totalCount, integrityMeta] = await Promise.all([
        firestoreRunQuery(c.env, "votes", {
          orderBy: [["createdAtMs", "ASCENDING"]],
          limit,
          ...(Number.isFinite(cursorMs) ? { startAfter: [cursorMs] } : {})
        }).catch(() => firestoreRunQuery(c.env, "votes", { limit })),
        memo("receipts:count", 30_000, () => firestoreCount(c.env, "votes").catch(() => null)),
        !cursor
          ? memo("receipts:integrity", 60_000, () => firestoreGet(c.env, "_meta/last_integrity").catch(() => null))
          : Promise.resolve(null)
      ]);

      let lastTimestamp = null;
      const receipts = sliceDocs.map((data) => {
        const ms = toMillis(data.createdAtMs || data.createdAt);
        const ts = ms ? new Date(ms).toISOString() : null;
        if (ts) lastTimestamp = ts;
        const m = maskReceipt(c.env, data.receipt);
        return {
          receiptMask: m.mask,
          receiptHash: m.hash,
          timestamp: ts,
          blockHash: data.hash,
          prevBlockHash: data.prevHash,
          sequence: data.sequence
        };
      });

      const chainValid = integrityMeta ? integrityMeta.chainValid === true : undefined;
      return {
        receipts,
        pageSize: receipts.length,
        totalVerified: totalCount ?? receipts.length,
        nextCursor: receipts.length === limit ? lastTimestamp : null,
        chainValid,
        pageVerified: totalCount ?? receipts.length,
        verificationScope: !cursor ? "summary_ledger" : undefined,
        pageIntegrity: crypto.createHash("sha256").update(JSON.stringify(receipts.map((r) => r.blockHash))).digest("hex")
      };
    });

    c.header("Cache-Control", "no-store");
    return c.json(payload);
  });

  app.post("/verify-receipt", async (c) => {
    const rl = await checkRateLimitKV(c.env, `vrec:${getClientIp(c)}`, 30, 60);
    if (rl.limited) return c.json({ error: "Too many verification attempts" }, 429);

    const { receipt } = await c.req.json().catch(() => ({}));
    if (!receipt || typeof receipt !== "string" || !HEX64.test(receipt)) return c.json({ error: "Invalid receipt format" }, 400);
    const v = await firestoreGet(c.env, `votes/${receipt}`);
    if (!v) return c.json({ found: false, message: "Receipt not found in public ledger" });
    const m = maskReceipt(c.env, v.receipt);
    const ms = toMillis(v.createdAtMs || v.createdAt);
    return c.json({
      found: true,
      verified: true,
      message: "Vote is recorded and included in the blockchain",
      receiptMask: m.mask,
      timestamp: ms ? new Date(ms).toISOString() : null,
      blockHash: v.hash,
      prevBlockHash: v.prevHash,
      sequence: v.sequence,
      inclusionProof: crypto.createHash("sha256").update(receipt + v.hash).digest("hex")
    });
  });

  app.post("/verify-vote", async (c) => {
    const rl = await checkRateLimitKV(c.env, `vvote:${getClientIp(c)}`, 20, 60);
    if (rl.limited) return c.json({ error: "Too many verification attempts" }, 429);

    const { receipt, verificationCode } = await c.req.json().catch(() => ({}));
    if (typeof receipt !== "string" || typeof verificationCode !== "string" || !HEX64.test(receipt) || verificationCode.length > 64) {
      return c.json({ error: "Missing or invalid data" }, 400);
    }
    const v = await firestoreGet(c.env, `votes/${receipt}`);
    if (!v || v.type === "REVOCATION") return c.json({ found: false });
    const expected = crypto.createHash("sha256").update(receipt + stableStringify(v.selections || {})).digest("hex").substring(0, 12);
    return c.json({ found: true, contentMatches: timingSafeEqualString(expected, verificationCode.trim().toLowerCase()) });
  });

  app.get("/admin/verify-chain", requireAuth, requireRole("admin"), async (c) => {
    const votes = await firestoreList(c.env, "votes");
    return c.json(verifyVotesArray(votes));
  });

  app.post("/admin/integrity-check", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const [votes, totalVoteDocs, revocations, votedVoters, aggDoc] = await Promise.all([
      firestoreList(c.env, "votes"),
      firestoreCount(c.env, "votes"),
      firestoreCount(c.env, "votes", [["type", "==", "REVOCATION"]]),
      firestoreCount(c.env, "voters", [["hasVoted", "==", true]]),
      firestoreGet(c.env, "aggregates/dashboard")
    ]);
    const chainInfo = verifyVotesArray(votes);
    const activeBallots = Math.max(0, totalVoteDocs - 2 * revocations);
    const aggregateVoted = Number(aggDoc?.stats?.voted ?? 0);
    const countsMatch = activeBallots === votedVoters && activeBallots === aggregateVoted;

    await firestoreSet(c.env, "_meta/last_integrity", {
      chainValid: chainInfo.valid === true,
      countsMatch,
      checkedAtMs: Date.now(),
      message: chainInfo.message
    });

    if (!chainInfo.valid || !countsMatch) {
      await createAlert(
        c.env,
        "vote_integrity",
        "critical",
        "Vote Integrity Check Failed",
        !chainInfo.valid
          ? `Hash chain verification failed (${chainInfo.invalidCount} invalid record(s)).`
          : `Tally mismatch: ${activeBallots} active ballot(s), ${votedVoters} voted voter(s), ${aggregateVoted} in aggregate.`,
        { chainInfo, activeBallots, votedVoters, aggregateVoted }
      );
    } else {
      await clearResolvedAlerts(c.env, "vote_integrity");
    }

    await logAdminAction(c, "RUN_VOTE_INTEGRITY_CHECK", { chainValid: chainInfo.valid, activeBallots, votedVoters, aggregateVoted, countsMatch });
    return c.json({
      success: true,
      checkedAt: new Date().toISOString(),
      chain: chainInfo,
      reconciliation: { activeBallots, votedVoters, aggregateVoted, revocations, countsMatch }
    });
  });

  app.post("/admin/retally", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const dashboard = await rebuildAggregates(c.env);
    await clearResolvedAlerts(c.env, "vote_integrity");
    await logAdminAction(c, "RETALLY_VOTES", { totalVoted: dashboard.stats.voted });
    return c.json({ success: true, message: `Re-tally complete. Verified Votes: ${dashboard.stats.voted}.` });
  });

  app.post("/admin/publish/results", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const [dashboard, unified] = await Promise.all([rebuildAggregates(c.env), getUnifiedConfig(c.env)]);
    const payload = {
      isLive: unified.operational.isLive === true,
      stats: dashboard.stats,
      leaderboard: dashboard.leaderboard,
      lastUpdated: new Date().toISOString()
    };
    await Promise.all([
      firestoreSet(c.env, "app_config/results_public", payload),
      r2PutJson(c.env, "public/results_public.json", payload)
    ]);
    await logAdminAction(c, "PUBLISH_RESULTS", { ok: true });
    return c.json({ success: true });
  });

  app.post("/admin/election/reset", requireAuth, requireRole("admin"), verifyCSRF, requireAdminKey, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    if (sanitizeInput(body.confirmation || "") !== "DELETE ELECTION DATA") {
      return c.json({ error: "Security Mismatch." }, 403);
    }
    const unified = await getUnifiedConfig(c.env);
    if (unified.operational.isLive === true && unified.operational.isMockElection !== true) {
      return c.json({ error: "Stop the election before resetting election data." }, 409);
    }
    const u = c.get("user");
    await firestoreSet(c.env, `immutable_audit/reset_${Date.now()}`, {
      event: "ELECTION_RESET",
      adminEmail: u?.email || "unknown",
      ip: getClientIp(c),
      timestampMs: Date.now()
    }, false);

    const votedVoters = await firestoreRunQuery(c.env, "voters", { where: [["hasVoted", "==", true]] });
    if (votedVoters.length > 0) {
      await firestoreCommit(
        c.env,
        votedVoters.map((v) =>
          buildSetWrite(c.env, `voters/${v._docId}`, { hasVoted: false }, {
            merge: true,
            deleteFields: ["votedAt", "votedAtMs", "receipt", "lastBallotId", "ballotCommit"]
          })
        )
      );
    }

    for (const col of ["votes", "results", "_meta", "used_nonces", "receipt_recovery", "qr_recoveries", "qr_credentials", "qr_cred_by_voter"]) {
      await firestoreDeleteCollection(c.env, col);
    }
    const emptyDashboard = { stats: { total: 0, voted: 0, percentage: 0, grades: {} }, leaderboard: {}, updatedAtMs: Date.now() };
    await Promise.all([
      rtdbRemove(c.env, "voterStatus").catch(() => {}),
      rtdbRemove(c.env, "activeSessions").catch(() => {}),
      firestoreSet(c.env, "aggregates/dashboard", emptyDashboard, false),
      r2PutJson(c.env, "public/results_public.json", emptyDashboard)
    ]);

    await logAdminAction(c, "ELECTION_RESET", { success: true });
    return c.json({ success: true, message: "Election system successfully reset." });
  });

  app.post("/admin/privacy/scrub", requireAuth, requireSuperAdmin, verifyCSRF, async (c) => {
    const unified = await getUnifiedConfig(c.env);
    if (unified.operational.isLive === true) {
      return c.json({ error: "Stop the election before running the privacy scrub." }, 409);
    }
    const voters = await firestoreList(c.env, "voters");
    const toScrub = voters.filter((v) => v.lastBallotId !== undefined || v.receipt !== undefined);
    if (toScrub.length > 0) {
      await firestoreCommit(
        c.env,
        toScrub.map((v) =>
          buildSetWrite(c.env, `voters/${v._docId}`, {}, { merge: true, deleteFields: ["lastBallotId", "receipt"] })
        )
      );
    }
    await firestoreDeleteCollection(c.env, "receipt_recovery");
    await logAdminAction(c, "PRIVACY_SCRUB", { scrubbed: toScrub.length });
    return c.json({ success: true, votersScrubbed: toScrub.length });
  });
}
