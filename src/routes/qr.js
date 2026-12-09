import crypto from "node:crypto";
import ElectionMgmt from "../lib/election-management.js";
import {
  buildSetWrite,
  firestoreAdd,
  firestoreGet,
  firestoreList,
  rtdbRemove,
  rtdbSet
} from "../lib/firebase.js";
import {
  coarseMillis,
  hashCandidateId,
  maskReceipt,
  openSealedJson,
  receiptCommitment,
  sealJson,
  stableStringify
} from "../lib/crypto.js";
import {
  createVaultFromEnv,
  errorBody,
  QrError,
  QrKeyring,
  QrRecoveryService
} from "../lib/qr-recovery.js";
import {
  checkRateLimitKV,
  getClientIp,
  isRoleAssignedToQrScanner,
  logAdminAction,
  logSecurityEvent,
  requireAuth,
  requireRole,
  requireSuperAdmin,
  verifyCSRF
} from "../middleware/auth.js";
import { getUnifiedConfig } from "./settings.js";
import { getPublishedCandidatesPayload } from "./candidates.js";
import { rebuildAggregates } from "./voting.js";

const SHARD_COUNT = 64;
const VALID_POSITIONS = ["president", "vp", "secretary", "treasurer", "auditor", "pio", "protocol"];

function getAllowedRepPositionForGrade(grade) {
  const g = parseInt(String(grade || "").replace(/\D/g, ""), 10);
  if (g >= 7 && g <= 12) return `rep${g}`;
  return null;
}

function getPositionTitle(pos) {
  const map = {
    president: "President",
    vp: "Vice President",
    secretary: "Secretary",
    treasurer: "Treasurer",
    auditor: "Auditor",
    pio: "P.I.O.",
    protocol: "Protocol Officer"
  };
  if (map[pos]) return map[pos];
  const m = /^rep(\d+)$/.exec(String(pos || ""));
  return m ? `Grade ${m[1]} Representative` : String(pos || "");
}

export function getQrKeyring(env) {
  const vault = createVaultFromEnv(env);
  return new QrKeyring({
    env,
    vault,
    audit: async (action, meta) => {
      await firestoreAdd(env, "admin_audit", {
        action: String(action),
        adminId: null,
        adminEmail: (meta && meta.actor) || "system",
        meta: meta && typeof meta === "object" ? meta : {},
        createdAtMs: Date.now()
      }).catch(() => {});
    }
  });
}

function buildQrService(env, keyring) {
  return new QrRecoveryService({
    env,
    keyring,
    getElectionStatus: async () => {
      const cfg = await getUnifiedConfig(env);
      const isOpen = ElectionMgmt.deriveElectionLifecycle(cfg, Date.now()).canVoteNow;
      return {
        isLive: isOpen,
        isMock: cfg.operational?.isMockElection === true,
        endTimeMs: cfg.schedule?.voting?.closesAtMs || null,
        graceMs: 360 * 60 * 1000
      };
    },
    getCandidates: async () => {
      const pub = await getPublishedCandidatesPayload(env).catch(() => null);
      const candidateMap = pub?.candidates || {};
      const candidateHashMap = {};
      for (const pos of Object.keys(candidateMap)) {
        candidateHashMap[pos] = {};
        for (const cand of candidateMap[pos] || []) {
          if (cand?.id) candidateHashMap[pos][hashCandidateId(env, cand.id)] = cand.id;
        }
      }
      if (Object.keys(candidateMap).length === 0) {
        const list = await firestoreList(env, "candidates").catch(() => []);
        for (const c of list) {
          const pos = String(c.position || "").toLowerCase();
          if (!candidateMap[pos]) candidateMap[pos] = [];
          candidateMap[pos].push({ ...c, id: c._docId });
          if (!candidateHashMap[pos]) candidateHashMap[pos] = {};
          candidateHashMap[pos][hashCandidateId(env, c._docId)] = c._docId;
        }
      }
      return { candidateMap, candidateHashMap };
    },
    getAllowedRepPos: getAllowedRepPositionForGrade,
    titleOf: getPositionTitle,
    buildLedgerWrites: async ({ voterId, voterDoc, grade, selections }) => {
      const canonicalSelections = stableStringify(selections);
      const shardId = `chain_shard_${String(crypto.randomInt(SHARD_COUNT)).padStart(2, "0")}`;
      const chainDoc = await firestoreGet(env, `_meta/${shardId}`);
      const prevHash = chainDoc ? chainDoc.hash : `GENESIS_${shardId}`;
      const sequence = (chainDoc ? chainDoc.count || 0 : 0) + 1;
      const receipt = crypto.randomBytes(32).toString("hex");
      const currentHash = crypto
        .createHash("sha256")
        .update(receipt + prevHash + canonicalSelections)
        .digest("hex");
      const masked = maskReceipt(env, receipt);
      const nowMs = Date.now();
      const coarseMs = coarseMillis(nowMs);
      const auditId = crypto.randomUUID();

      const writes = [
        buildSetWrite(
          env,
          `votes/${receipt}`,
          {
            selections,
            grade,
            submissionMode: "ASSISTED_QR_RECOVERY",
            votingStatus: "ASSISTED VOTED",
            createdAtMs: nowMs,
            receipt,
            shardId,
            hash: currentHash,
            prevHash,
            sequence
          },
          { merge: false, currentDocument: { exists: false } }
        ),
        buildSetWrite(
          env,
          `voters/${voterId}`,
          {
            hasVoted: true,
            votingStatus: "ASSISTED VOTED",
            integrityStatus: "ASSISTED VOTED",
            assistedVoted: true,
            votedAtMs: coarseMs,
            ballotCommit: receiptCommitment(env, voterId, receipt)
          },
          { merge: true, currentDocument: { updateTime: voterDoc._updateTime } }
        ),
        buildSetWrite(
          env,
          `_meta/${shardId}`,
          { hash: currentHash, count: sequence, updatedAtMs: nowMs },
          { merge: false, currentDocument: chainDoc?._updateTime ? { updateTime: chainDoc._updateTime } : { exists: false } }
        ),
        buildSetWrite(
          env,
          `immutable_audit/${auditId}`,
          {
            event: "ASSISTED_VOTE_QR_RECOVERY",
            grade,
            votingStatus: "ASSISTED VOTED",
            receiptMask: masked.mask,
            blockHash: currentHash,
            shardId,
            sequence,
            timestampMs: coarseMs
          },
          { merge: false, currentDocument: { exists: false } }
        )
      ];

      return { writes, led: { receipt, hash: currentHash, shardId, masked } };
    },
    sealReceipt: (obj) => sealJson(env, obj),
    afterCommit: async ({ voterId }) => {
      const liveStatus = {
        hasVoted: true,
        isMissed: false,
        integrityStatus: "ASSISTED VOTED",
        votingStatus: "ASSISTED VOTED",
        updatedAt: coarseMillis()
      };
      await Promise.all([
        rtdbSet(env, `voterStatus/${voterId}`, liveStatus).catch(() => {}),
        rtdbRemove(env, `activeSessions/${voterId}`).catch(() => {}),
        rebuildAggregates(env).catch(() => {})
      ]);
    }
  });
}

async function requireQrRecoveryRole(c, next) {
  const u = c.get("user");
  const role = String(u?.role || "").toLowerCase();
  if (!u || !isRoleAssignedToQrScanner(role, u.canScanQr)) {
    await logSecurityEvent(c, "UNAUTHORIZED_QR_RECOVERY_ACCESS", {
      userRole: role || "none",
      userEmail: u?.email || null
    });
    return c.json(
      errorBody("UNAUTHORIZED_ADVISER", {
        error: "Forbidden: Your role is not assigned to the QR Ballot Recovery Scanner."
      }),
      403
    );
  }
  return next();
}

const publicMeta = (k) => ({
  kid: k.kid,
  label: k.label,
  version: k.version,
  status: k.status,
  alg: k.alg,
  sigPub: k.sigPub,
  encPub: k.encPub,
  createdAtMs: k.createdAtMs,
  activatesAtMs: k.activatesAtMs,
  activatedAtMs: k.activatedAtMs,
  retiredAtMs: k.retiredAtMs,
  retireCutoffMs: k.retireCutoffMs,
  revokedAtMs: k.revokedAtMs,
  revokedReason: k.revokedReason,
  vault: k.vault,
  createdBy: k.createdBy
});

export function registerQrRoutes(app) {
  const hexTx = (s) => (/^[0-9a-f]{32}$/.test(String(s || "")) ? String(s) : null);

  app.post("/recovery/credential", requireAuth, requireRole("voter"), verifyCSRF, async (c) => {
    c.header("Cache-Control", "no-store");
    const ip = getClientIp(c);
    if (!(await checkRateLimitKV(c.env, `qr_cred:${ip}`, 15, 60))) {
      return c.json(errorBody("SERVER_UNAVAILABLE"), 429);
    }
    try {
      const u = c.get("user");
      const [voter, cfg] = await Promise.all([
        firestoreGet(c.env, `voters/${u.uid}`),
        getUnifiedConfig(c.env)
      ]);
      if (!voter) return c.json({ success: false, error: "Voter record not found." }, 409);
      if (voter.hasVoted === true) return c.json({ success: false, error: "A ballot is already recorded for this voter." }, 409);
      const isMock = cfg.operational?.isMockElection === true;
      if (cfg.operational?.isLive !== true && !isMock) {
        return c.json({ success: false, error: "The election is not open." }, 409);
      }
      const keyring = getQrKeyring(c.env);
      await keyring.ensureInitialized("system:auto");
      const service = buildQrService(c.env, keyring);
      const body = await c.req.json().catch(() => ({}));
      const out = await service.issueCredential({
        voterId: u.uid,
        devicePubB64u: body?.devicePub,
        isMock
      });
      return c.json(Object.assign({ success: true }, out));
    } catch (e) {
      if (e instanceof QrError) return c.json(errorBody(e.code), e.code === "SERVER_UNAVAILABLE" ? 503 : 400);
      console.error("[QR] /recovery/credential error:", e?.message);
      return c.json(errorBody("SERVER_UNAVAILABLE"), 503);
    }
  });

  app.post("/recovery/status", requireAuth, requireRole("voter"), verifyCSRF, async (c) => {
    c.header("Cache-Control", "no-store");
    try {
      const u = c.get("user");
      const body = await c.req.json().catch(() => ({}));
      const tx = hexTx(body?.txId);
      if (!tx) return c.json({ status: "NONE" }, 400);
      const keyring = getQrKeyring(c.env);
      const service = buildQrService(c.env, keyring);
      const out = await service.studentStatus(u.uid, tx, (blob) => openSealedJson(c.env, blob));
      return c.json(out);
    } catch (e) {
      console.error("[QR] /recovery/status error:", e?.message);
      return c.json(errorBody("SERVER_UNAVAILABLE"), 503);
    }
  });

  app.post("/admin/recovery/inspect", requireAuth, requireQrRecoveryRole, verifyCSRF, async (c) => {
    c.header("Cache-Control", "no-store");
    try {
      const body = await c.req.json().catch(() => ({}));
      const keyring = getQrKeyring(c.env);
      const service = buildQrService(c.env, keyring);
      const out = await service.inspect(String(body?.qrPayload || ""));
      await logAdminAction(c, "QR_RECOVERY_INSPECT", {
        decision: out.decision || out.outcome,
        errorCode: out.errorCode || null,
        reference: out.reference || null
      }).catch(() => {});
      return c.json(out);
    } catch (e) {
      console.error("[QR] /admin/recovery/inspect error:", e?.message);
      return c.json(errorBody("SERVER_UNAVAILABLE"), 503);
    }
  });

  app.post("/admin/recovery/process", requireAuth, requireQrRecoveryRole, verifyCSRF, async (c) => {
    c.header("Cache-Control", "no-store");
    try {
      const u = c.get("user");
      const body = await c.req.json().catch(() => ({}));
      const keyring = getQrKeyring(c.env);
      const service = buildQrService(c.env, keyring);
      const out = await service.process(String(body?.qrPayload || ""), {
        adviserUid: u?.uid,
        adviserRole: u?.role
      });
      await logAdminAction(c, "QR_RECOVERY_PROCESS", {
        outcome: out.outcome,
        errorCode: out.errorCode || null,
        reference: out.reference || null,
        duplicate: !!out.duplicate
      }).catch(() => {});
      const status = out.errorCode === "SERVER_UNAVAILABLE" || out.errorCode === "STORAGE_FAILURE" ? 503 : 200;
      return c.json(out, status);
    } catch (e) {
      console.error("[QR] /admin/recovery/process error:", e?.message);
      return c.json(errorBody("SERVER_UNAVAILABLE"), 503);
    }
  });

  app.post("/admin/recovery/tx-status", requireAuth, requireQrRecoveryRole, verifyCSRF, async (c) => {
    c.header("Cache-Control", "no-store");
    try {
      const body = await c.req.json().catch(() => ({}));
      const tx = hexTx(body?.txId);
      if (!tx) return c.json(errorBody("INVALID_FORMAT"), 400);
      const keyring = getQrKeyring(c.env);
      const service = buildQrService(c.env, keyring);
      return c.json(Object.assign({ success: true }, await service.txStatus(tx)));
    } catch (e) {
      console.error("[QR] /admin/recovery/tx-status error:", e?.message);
      return c.json(errorBody("SERVER_UNAVAILABLE"), 503);
    }
  });

  const actor = (c) => {
    const u = c.get("user");
    return (u && (u.email || u.uid)) || "unknown";
  };

  const failKeyOp = (c, e) => {
    const m = String(e?.message || e);
    if (e instanceof QrError || /^(ONLY_|ACTIVATION_|ALREADY_|INVALID_SETTING|UNKNOWN_KEY)/.test(m)) {
      return c.json({ success: false, error: m }, 400);
    }
    console.error("[QR] key op error:", m);
    return c.json(errorBody("SERVER_UNAVAILABLE"), 503);
  };

  app.get("/admin/qr-keys", requireAuth, requireSuperAdmin, async (c) => {
    c.header("Cache-Control", "no-store");
    try {
      const keyring = getQrKeyring(c.env);
      await keyring.ensureInitialized("system:auto");
      const [settings, keys, events] = await Promise.all([
        keyring.getSettings(),
        keyring.listKeys(),
        keyring.listEvents(50)
      ]);
      const active = keys.find((k) => k.kid === settings.activeKid) || null;
      const prev = keys.filter((k) => k.status === "RETIRED").sort((a, b) => (b.retiredAtMs || 0) - (a.retiredAtMs || 0))[0] || null;
      return c.json({
        success: true,
        settings: {
          electionId: settings.electionId,
          rotationEnabled: settings.rotationEnabled,
          rotationIntervalMonths: settings.rotationIntervalMonths,
          strictRejection: settings.strictRejection,
          gracePeriodMinutes: settings.gracePeriodMinutes,
          credentialTtlMinutes: settings.credentialTtlMinutes,
          packageTtlMinutes: settings.packageTtlMinutes,
          activeKid: settings.activeKid,
          lastRotationAtMs: settings.lastRotationAtMs,
          nextRotationAtMs: settings.nextRotationAtMs
        },
        active: active && publicMeta(active),
        previous: prev && publicMeta(prev),
        keys: keys.map(publicMeta),
        events,
        vault: keyring.vault.name,
        serverTimeMs: Date.now()
      });
    } catch (e) {
      return failKeyOp(c, e);
    }
  });

  app.post("/admin/qr-keys/generate", requireAuth, requireSuperAdmin, verifyCSRF, async (c) => {
    try {
      const body = await c.req.json().catch(() => ({}));
      const keyring = getQrKeyring(c.env);
      const m = await keyring.generateKey({
        actor: actor(c),
        activatesAtMs: Number(body?.activatesAtMs) || null,
        reason: String(body?.reason || "")
      });
      return c.json({ success: true, key: publicMeta(m) });
    } catch (e) {
      return failKeyOp(c, e);
    }
  });

  app.post("/admin/qr-keys/schedule", requireAuth, requireSuperAdmin, verifyCSRF, async (c) => {
    try {
      const body = await c.req.json().catch(() => ({}));
      const keyring = getQrKeyring(c.env);
      await keyring.schedule(String(body?.kid || ""), Number(body?.activatesAtMs), actor(c));
      return c.json({ success: true });
    } catch (e) {
      return failKeyOp(c, e);
    }
  });

  app.post("/admin/qr-keys/rotate", requireAuth, requireSuperAdmin, verifyCSRF, async (c) => {
    try {
      const body = await c.req.json().catch(() => ({}));
      if (String(body?.confirm || "") !== "ROTATE") {
        return c.json({ success: false, error: "Type ROTATE to confirm." }, 400);
      }
      const keyring = getQrKeyring(c.env);
      const kid = body?.kid ? String(body.kid) : null;
      const out = kid
        ? await keyring.activate(kid, { actor: actor(c) })
        : await keyring.rotate({ actor: actor(c), reason: String(body?.reason || "manual rotation") });
      return c.json({ success: true, result: out });
    } catch (e) {
      return failKeyOp(c, e);
    }
  });

  app.post("/admin/qr-keys/revoke", requireAuth, requireSuperAdmin, verifyCSRF, async (c) => {
    try {
      const body = await c.req.json().catch(() => ({}));
      const kid = String(body?.kid || "");
      if (String(body?.confirm || "") !== "REVOKE " + kid) {
        return c.json({ success: false, error: `Type "REVOKE ${kid}" to confirm.` }, 400);
      }
      const reason = String(body?.reason || "").trim();
      if (reason.length < 5) {
        return c.json({ success: false, error: "A revocation reason (min 5 chars) is required." }, 400);
      }
      const keyring = getQrKeyring(c.env);
      const result = await keyring.revoke(kid, {
        actor: actor(c),
        reason,
        autoReplace: body?.autoReplace !== false
      });
      return c.json({ success: true, result });
    } catch (e) {
      return failKeyOp(c, e);
    }
  });

  app.post("/admin/qr-keys/settings", requireAuth, requireSuperAdmin, verifyCSRF, async (c) => {
    try {
      const body = await c.req.json().catch(() => ({}));
      const keyring = getQrKeyring(c.env);
      const settings = await keyring.updateSettings(body || {}, actor(c));
      return c.json({ success: true, settings });
    } catch (e) {
      return failKeyOp(c, e);
    }
  });
}
