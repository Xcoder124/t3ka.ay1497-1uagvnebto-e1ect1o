import crypto from "node:crypto";
import { setCookie } from "hono/cookie";
import {
  buildDeleteWrite,
  firestoreCount,
  buildSetWrite,
  firestoreAdd,
  firestoreCommit,
  firestoreDelete,
  firestoreGet,
  firestoreList,
  firestoreRunQuery,
  firestoreSet,
  rtdbGet,
  rtdbRemove,
  rtdbSet,
  rtdbTransaction,
  rtdbUpdate,
  signJwtHS256
} from "../lib/firebase.js";
import {
  coarseMillis,
  decryptAccessCode,
  decryptLVN,
  encryptAccessCode,
  encryptLVN,
  getAssistedDeviceFingerprint,
  hashLVN,
  hashPasswordPBKDF2,
  verifyPasswordPBKDF2,
  HEX64,
  receiptCommitment,
  sanitizeInput,
  sealJson,
  openSealedJson,
  timingSafeEqualString,
  toMillis,
  verifyCaptcha
} from "../lib/crypto.js";
import * as ElectionMgmt from "../lib/election-management.js";
import { getCacheMeta, invalidateCache, memo, setCacheValue } from "../lib/cache.js";
import { getUnifiedConfig } from "./settings.js";
import { extractFacultyDeviceNumber, getSharedPcDeviceLimit, resolveAssistedDeviceForRequest } from "./whitelist.js";
import { checkRateLimitKV, getClientIp, logAdminAction, logSecurityEvent, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

const QUEUE_MAX_ACTIVE = 70;
const SHARD_COUNT = 64;

const ROSTER_TTL_MS = 6 * 60 * 60 * 1000; // 6-hour TTL per Section 11

function toCompactRosterEntry(v) {
  return {
    _docId: v._docId,
    lvnLast4: v.lvnLast4 || (v.lvn ? String(v.lvn).slice(-4) : "????"),
    name: v.name || "",
    grade: v.grade || "",
    section: v.section || "",
    codeHash: v.codeHash || null,
    hasVoted: v.hasVoted === true,
    integrityStatus: v.integrityStatus || null,
    votingStatus: v.votingStatus || null,
    addedAt: v.addedAt || null
  };
}

export async function rebuildVoterRoster(env) {
  const allVoters = await firestoreList(env, "voters");
  const voters = allVoters.map(toCompactRosterEntry);
  const updatedAtMs = Date.now();
  const doc = { voters, count: voters.length, updatedAtMs };
  try {
    const serialized = JSON.stringify(doc);
    if (serialized.length < 900_000) {
      await firestoreSet(env, "aggregates/voter_roster", doc, false);
    }
  } catch (e) {
    console.warn("[ROSTER] Failed to persist voter_roster:", e?.message);
  }
  setCacheValue("voters:roster", doc, ROSTER_TTL_MS);
  return doc;
}

export async function getVoterRoster(env, { bypassCache = false } = {}) {
  return memo("voters:roster", ROSTER_TTL_MS, async () => {
    if (!bypassCache) {
      const doc = await firestoreGet(env, "aggregates/voter_roster").catch(() => null);
      if (doc && Array.isArray(doc.voters)) {
        return doc;
      }
    }
    return rebuildVoterRoster(env);
  }, { bypass: bypassCache, scaleWithBudget: false });
}


export async function getOrGenerateCode(env, type, key) {
  const doc = (await firestoreGet(env, "settings/meta_registry")) || {};
  const grades = doc.grades || {};
  const sections = doc.sections || {};
  if (type === "grade_prefix") {
    if (grades[key]) return grades[key];
    const val = crypto.randomInt(100, 1000).toString();
    await firestoreSet(env, "settings/meta_registry", { grades: { ...grades, [key]: val } });
    return val;
  }
  if (type === "section_data") {
    if (sections[key]) return sections[key];
    const secPrefix = crypto.randomInt(100, 1000).toString();
    const sectionName = key.split("_")[1] || "A";
    const letter = sectionName.charAt(0).toUpperCase();
    const nums = crypto.randomInt(10000, 100000);
    const val = { prefix: secPrefix, access_code: `${letter}-${nums}` };
    await firestoreSet(env, "settings/meta_registry", { sections: { ...sections, [key]: val } });
    return val;
  }
  return null;
}

async function joinQueue(env, userId, grade) {
  const gradeKey = `sessionG${grade}`;
  const existing = await rtdbGet(env, `queue/${gradeKey}/users/${userId}`).catch(() => null);
  if (existing && (existing.status === "done" || existing.position)) return existing;

  const position = await rtdbTransaction(env, `queue/${gradeKey}/lastPosition`, (curr) => (Number(curr) || 0) + 1);
  let servingUpTo = await rtdbGet(env, `queue/${gradeKey}/servingUpTo`).catch(() => null);
  if (!servingUpTo || Number(servingUpTo) < QUEUE_MAX_ACTIVE) {
    servingUpTo = await rtdbTransaction(env, `queue/${gradeKey}/servingUpTo`, (curr) =>
      Math.max(Number(curr) || 0, QUEUE_MAX_ACTIVE)
    );
  }
  const status = position <= Number(servingUpTo) ? "active" : "waiting";
  const payload = { position, status, joinedAt: Date.now(), grade };
  await rtdbSet(env, `queue/${gradeKey}/users/${userId}`, payload);
  return payload;
}

function verifySubmitToken(env, token, jti) {
  if (!token || !jti) return false;
  const now = Math.floor(Date.now() / (10 * 60 * 1000));
  for (const w of [now, now - 1]) {
    const expected = crypto.createHmac("sha256", env.JWT_SECRET).update(`${jti}:${w}`).digest("hex");
    if (timingSafeEqualString(String(token), expected)) return true;
  }
  return false;
}

async function getLoginLockKV(env, hashedLVN) {
  if (!env.EBOTO_CACHE) return 0;
  const raw = await env.EBOTO_CACHE.get(`vlock:${hashedLVN}`, "json").catch(() => null);
  if (raw && raw.lockedUntil && raw.lockedUntil > Date.now()) return raw.lockedUntil;
  return 0;
}

async function recordFailedLoginKV(env, hashedLVN) {
  if (!env.EBOTO_CACHE) return;
  const key = `vlock:${hashedLVN}`;
  const now = Date.now();
  let rec = await env.EBOTO_CACHE.get(key, "json").catch(() => null);
  if (!rec || now - rec.firstAt > 15 * 60 * 1000) rec = { count: 0, firstAt: now, lockedUntil: 0 };
  rec.count++;
  if (rec.count >= 5) rec.lockedUntil = now + 10 * 60 * 1000;
  await env.EBOTO_CACHE.put(key, JSON.stringify(rec), { expirationTtl: 900 });
}

async function clearFailedLoginKV(env, hashedLVN) {
  if (env.EBOTO_CACHE) await env.EBOTO_CACHE.delete(`vlock:${hashedLVN}`).catch(() => {});
}

export function registerVoterRoutes(app) {
  app.post("/verify", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const ip = getClientIp(c);
    const lvnTail = String(body.lvn || "anon").trim().slice(-6);
    const [ipRl, failRl] = await Promise.all([
      checkRateLimitKV(c.env, `vlogin:${ip}:${lvnTail}`, 15, 900),
      checkRateLimitKV(c.env, `vfail:${ip}`, 80, 900)
    ]);
    if (ipRl.limited) return c.json({ error: "Too many login attempts for this LVN. Please try again in 15 minutes." }, 429);
    if (failRl.limited) return c.json({ error: "Too many failed login attempts from this network. Please try again later." }, 429);

    if (!(await verifyCaptcha(c.env, body.captchaToken))) return c.json({ error: "Captcha verification failed" }, 403);

    const lvn = sanitizeInput(body.lvn || "");
    const code = sanitizeInput(body.code || "");
    if (!lvn || !code) return c.json({ error: "Missing credentials." }, 400);

    const hashedLVN = hashLVN(c.env, lvn);
    if (await getLoginLockKV(c.env, hashedLVN)) {
      return c.json({ error: "Too many failed attempts. Please wait a few minutes and try again." }, 429);
    }

    const deviceFingerprint = getAssistedDeviceFingerprint(c);
    const [deviceDoc, unifiedConfig, assistedSession, voter] = await Promise.all([
      firestoreGet(c.env, `device_tracking/${deviceFingerprint}`).catch(() => null),
      getUnifiedConfig(c.env),
      resolveAssistedDeviceForRequest(c).catch(() => null),
      firestoreGet(c.env, `voters/${hashedLVN}`)
    ]);

    if (deviceDoc) {
      const usedLvns = Array.isArray(deviceDoc.lvns) ? deviceDoc.lvns : [];
      if (!usedLvns.includes(hashedLVN) && usedLvns.length >= 10) {
        return c.json({ error: "Device Limit Reached: Maximum 10 voters allowed per device." }, 403);
      }
    }

    if (!voter) {
      await recordFailedLoginKV(c.env, hashedLVN);
      return c.json({ error: "Invalid Credentials." }, 401);
    }

    const ok = await verifyPasswordPBKDF2(code.toUpperCase(), String(voter.code || ""));
    if (!ok) {
      await recordFailedLoginKV(c.env, hashedLVN);
      await logSecurityEvent(c, "FAILED_LOGIN", { reason: "Invalid code" });
      return c.json({ error: "Invalid Credentials." }, 401);
    }
    await clearFailedLoginKV(c.env, hashedLVN);

    if (voter.isMissed === true) return c.json({ error: "Voting Session Expired: You missed the cutoff time." }, 403);

    const isMockElectionLogin = unifiedConfig.operational.isMockElection === true;
    if (voter.isTrap === true) {
      await logSecurityEvent(c, "HONEYTOKEN_USED", { method: "LOGIN_ATTEMPT" });
      if (isMockElectionLogin) {
        const csrfToken = crypto.randomBytes(32).toString("hex");
        const jti = crypto.randomBytes(16).toString("hex");
        const sessionToken = await signJwtHS256(
          { uid: hashedLVN, grade: voter.grade, role: "voter", csrfToken, jti, isMockElection: true },
          c.env.JWT_SECRET,
          3600
        );
        setCookie(c, "__session", sessionToken, { httpOnly: true, secure: true, sameSite: "None", path: "/", maxAge: 3600 });
        return c.json({ success: true, name: voter.name, grade: voter.grade, section: voter.section || "", csrfToken, isQueue: false, isMockElection: true });
      }
      const fakeToken = await signJwtHS256({ uid: hashedLVN, grade: "12", role: "shadow_realm" }, c.env.JWT_SECRET, 3600);
      return c.json({ name: "JOHN DOE (TEST)", grade: "12", section: "TEST", token: fakeToken, csrfToken: "" });
    }

    const nowMs = Date.now();
    const isQueue = unifiedConfig.operational.isQueue === true;
    const loginAuth = ElectionMgmt.authorizeVoterLogin({ config: unifiedConfig, voter: { exists: true, ...voter }, nowMs });
    if (!loginAuth.allowed) {
      if (loginAuth.code === "ALREADY_VOTED") {
        if (isQueue && (voter.grade || unifiedConfig.operational.activeGrade)) {
          await rtdbRemove(c.env, `queue/sessionG${voter.grade || unifiedConfig.operational.activeGrade}/users/${hashedLVN}`).catch(() => {});
        }
        await logSecurityEvent(c, "DUPLICATE_VOTE_ATTEMPT", { hashedLVN });
      }
      return c.json({ error: loginAuth.error, code: loginAuth.code }, loginAuth.status);
    }

    const hasQueueBypassDevice = !!(assistedSession?.data?.queueBypass === true);
    if (isQueue && !hasQueueBypassDevice) {
      await joinQueue(c.env, hashedLVN, voter.grade || unifiedConfig.operational.activeGrade);
    }

    const existingLvns = Array.isArray(deviceDoc?.lvns) ? deviceDoc.lvns : [];
    if (!existingLvns.includes(hashedLVN)) {
      await firestoreSet(c.env, `device_tracking/${deviceFingerprint}`, {
        lvns: [...existingLvns, hashedLVN],
        lastLoginMs: nowMs
      });
    }

    const existingSession = await rtdbGet(c.env, `activeSessions/${hashedLVN}`).catch(() => null);
    const limitMinutes = unifiedConfig.operational.votingTimeLimitMinutes || ElectionMgmt.DEFAULT_VOTING_TIME_LIMIT_MINUTES;
    let sessionStartedAtMs = nowMs;
    let sessionExpiresAtMs = nowMs + limitMinutes * 60 * 1000;
    if (existingSession && Number.isFinite(Number(existingSession.sessionExpiresAtMs))) {
      if (nowMs > Number(existingSession.sessionExpiresAtMs)) {
        return c.json({ error: "Your individual voting session time limit has expired.", code: "SESSION_EXPIRED" }, 403);
      }
      sessionStartedAtMs = Number(existingSession.startedAt) || nowMs;
      sessionExpiresAtMs = Number(existingSession.sessionExpiresAtMs);
    }
    await rtdbSet(c.env, `activeSessions/${hashedLVN}`, { startedAt: sessionStartedAtMs, lastSeenAt: nowMs, sessionExpiresAtMs });

    const csrfToken = crypto.randomBytes(32).toString("hex");
    const jti = crypto.randomBytes(16).toString("hex");
    const ttl = Math.max(60, Math.ceil((sessionExpiresAtMs - nowMs) / 1000) + 300);
    const sessionToken = await signJwtHS256(
      { uid: hashedLVN, grade: voter.grade, role: "voter", csrfToken, jti, sessionExpiresAtMs, queueBypass: hasQueueBypassDevice },
      c.env.JWT_SECRET,
      ttl
    );

    setCookie(c, "__session", sessionToken, { httpOnly: true, secure: true, sameSite: "None", path: "/", maxAge: 3600 });
    const ad = assistedSession?.data || null;
    return c.json({
      success: true,
      name: voter.name,
      grade: voter.grade,
      section: voter.section || "",
      csrfToken,
      isQueue: isQueue && !hasQueueBypassDevice,
      queueBypass: hasQueueBypassDevice,
      assistedDevice: hasQueueBypassDevice,
      assistedDeviceExpiresAt: hasQueueBypassDevice ? new Date(assistedSession.expiresAtMs).toISOString() : null,
      assistedDeviceTokenPreview: hasQueueBypassDevice ? (ad.tokenPreview || "----...----") : null,
      assistedDeviceName: hasQueueBypassDevice ? (ad.deviceName || "Representative Device") : null,
      assistedDeviceRepresentativeName: hasQueueBypassDevice ? (ad.representativeName || "Unknown Representative") : null,
      assistedDeviceFacultyDeviceNumber: hasQueueBypassDevice ? extractFacultyDeviceNumber(ad) : null,
      assistedDeviceBadgeType: hasQueueBypassDevice ? (ad.badgeType || "trusted_student_device") : null,
      assistedDeviceUseFor: hasQueueBypassDevice ? (ad.useFor || "") : null,
      assistedDeviceSharedPcLimit: hasQueueBypassDevice && ad.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(ad) : null,
      ...(isQueue && !hasQueueBypassDevice ? { queueKey: hashedLVN } : {})
    });
  });

  app.get("/admin/voters", requireAuth, requireRole("admin"), async (c) => {
    const bypass = c.req.query("refresh") === "1";
    const [roster, liveStatus] = await Promise.all([
      getVoterRoster(c.env, { bypassCache: bypass }),
      rtdbGet(c.env, "voterStatus").catch(() => ({}))
    ]);
    const allVoters = roster.voters || [];
    const rosterMeta = getCacheMeta("voters:roster");
    const page = Math.max(1, parseInt(c.req.query("page") || "1", 10));
    const limit = Math.min(100, Math.max(1, parseInt(c.req.query("limit") || "50", 10)));
    const gradeFilter = sanitizeInput(c.req.query("grade") || "ALL");
    const search = sanitizeInput((c.req.query("search") || "").toLowerCase());

    let filtered = allVoters;
    if (gradeFilter !== "ALL") filtered = filtered.filter((v) => String(v.grade) === String(gradeFilter));
    if (search) {
      filtered = filtered.filter((v) =>
        (v.name || "").toLowerCase().includes(search) ||
        (v.lvnLast4 || "").toLowerCase().includes(search) ||
        (v.section || "").toLowerCase().includes(search)
      );
    }
    filtered.sort((a, b) => (parseInt(a.grade) - parseInt(b.grade)) || String(a.name || "").localeCompare(String(b.name || "")));

    const total = filtered.length;
    const totalPages = Math.ceil(total / limit) || 1;
    const safePage = Math.min(page, totalPages);
    const slice = filtered.slice((safePage - 1) * limit, safePage * limit);

    const voters = slice.map((v) => {
      const s = liveStatus?.[v._docId] || {};
      const last4 = v.lvnLast4 || (v.lvn ? String(v.lvn).slice(-4) : "????");
      return {
        id: v._docId,
        lvnMasked: `••••${last4}`,
        name: v.name || "",
        grade: v.grade || "",
        section: v.section || "",
        code: v.codeHash ? decryptAccessCode(c.env, v.codeHash) || "ERROR" : null,
        hasVoted: s.hasVoted === true || v.hasVoted === true,
        isMissed: s.isMissed === true,
        integrityStatus: s.integrityStatus || v.integrityStatus || "PENDING",
        votingStatus: s.votingStatus || v.votingStatus || (s.integrityStatus === "ASSISTED VOTED" ? "ASSISTED VOTED" : (s.hasVoted || v.hasVoted ? "VOTED" : "PENDING")),
        addedAt: v.addedAt || null
      };
    });

    return c.json({
      voters,
      pagination: { page: safePage, limit, total, totalPages, hasNext: safePage < totalPages, hasPrev: safePage > 1 },
      cacheAge: roster.updatedAtMs ? new Date(roster.updatedAtMs).toISOString() : new Date().toISOString(),
      rosterUpdatedAtMs: roster.updatedAtMs || Date.now(),
      cacheAgeMs: rosterMeta.ageMs ?? 0
    });
  });

  app.post("/admin/voters/cache-refresh", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    invalidateCache("voters:roster");
    const [roster, liveCount] = await Promise.all([
      rebuildVoterRoster(c.env),
      firestoreCount(c.env, "voters").catch(() => null)
    ]);
    const countMatch = liveCount === null ? null : liveCount === roster.count;
    await logAdminAction(c, "VOTER_CACHE_REFRESH", { count: roster.count, liveCount, countMatch });
    return c.json({
      success: true,
      count: roster.count,
      liveCount,
      countMatch,
      cachedAt: new Date(roster.updatedAtMs).toISOString(),
      updatedAtMs: roster.updatedAtMs
    });
  });

  app.get("/api/admin/voters/validation", requireAuth, requireRole("admin"), async (c) => {
    const [roster, liveStatus] = await Promise.all([
      getVoterRoster(c.env),
      rtdbGet(c.env, "voterStatus").catch(() => ({}))
    ]);
    const voters = roster.voters || [];
    const norm = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9\s]/g, " ").replace(/\s+/g, " ").trim();
    const byName = new Map();
    const incomplete = [];
    const issueIds = new Set();

    for (const v of voters) {
      const live = liveStatus?.[v._docId] || {};
      const hasVoted = live.hasVoted === true || v.hasVoted === true;
      const key = norm(v.name);
      if (key) {
        if (!byName.has(key)) byName.set(key, []);
        byName.get(key).push({ ...v, hasVoted });
      }
      const missing = [];
      if (!v.name || !String(v.name).trim()) missing.push("Missing name");
      const g = parseInt(String(v.grade || ""), 10);
      if (!Number.isFinite(g) || g < 7 || g > 12) missing.push("Missing grade");
      if (!v.section || !String(v.section).trim()) missing.push("Missing section");
      if (!v.codeHash) missing.push("Missing access code");
      if (!v.lvnLast4 || v.lvnLast4 === "????" || String(v.lvnLast4).length < 4) missing.push("Missing LVN");
      if (missing.length > 0) {
        issueIds.add(v._docId);
        incomplete.push({ id: v._docId, name: v.name || "Unknown", lvnMasked: `••••${v.lvnLast4 || "????"}`, grade: v.grade || "", section: v.section || "", hasVoted, missing });
      }
    }
    const duplicates = [];
    let duplicateGroups = 0;
    for (const [, group] of byName.entries()) {
      if (group.length < 2) continue;
      duplicateGroups++;
      for (const v of group) {
        issueIds.add(v._docId);
        duplicates.push({ id: v._docId, name: v.name || "Unknown", lvnMasked: `••••${v.lvnLast4 || "????"}`, grade: v.grade || "—", section: v.section || "—", hasVoted: v.hasVoted, match: `Exact Name (${group.length} records)` });
      }
    }
    c.header("Cache-Control", "no-store");
    return c.json({
      success: true,
      checkedAt: new Date().toISOString(),
      summary: { recordsChecked: voters.length, issuesFound: issueIds.size, duplicateGroups, duplicateCount: duplicates.length, incompleteCount: incomplete.length },
      duplicates,
      incomplete
    });
  });

  app.post("/admin/voters/add", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const electionConfig = await getUnifiedConfig(c.env);
    const regAuth = ElectionMgmt.authorizeRegistrationAction({
      config: electionConfig,
      adminOverride: body.adminOverride === true,
      overrideReason: body.overrideReason || "",
      nowMs: Date.now()
    });
    if (!regAuth.allowed) return c.json({ error: regAuth.error, code: regAuth.code }, regAuth.status);
    if (regAuth.overridden) {
      await logAdminAction(c, "REGISTRATION_OVERRIDE_BULK_ADD", {
        reason: sanitizeInput(body.overrideReason || "Admin override"),
        electionId: electionConfig.electionId
      });
    }

    const grade = sanitizeInput(body.grade || "");
    const section = sanitizeInput(body.section || "").toUpperCase();
    const names = Array.isArray(body.names) ? body.names.map((n) => sanitizeInput(n)).filter(Boolean) : [];
    if (!grade || Number.isNaN(parseInt(grade))) return c.json({ error: "Invalid grade value." }, 400);
    if (!section) return c.json({ error: "Section is required." }, 400);
    if (names.length === 0) return c.json({ error: "At least one student name is required." }, 400);

    const targetGrade = String(parseInt(grade));
    const sectionKey = `${targetGrade}_${section}`;
    const [sectionData, gradePrefix, existingVoters] = await Promise.all([
      getOrGenerateCode(c.env, "section_data", sectionKey),
      getOrGenerateCode(c.env, "grade_prefix", targetGrade),
      getVoterRoster(c.env).then((r) => r.voters || [])
    ]);

    const accessCode = sectionData.access_code;
    const sectionPrefix = sectionData.prefix;
    const hashedCode = await hashPasswordPBKDF2(accessCode.toUpperCase());
    const encCode = encryptAccessCode(c.env, accessCode);

    const existingByName = new Map();
    for (const v of existingVoters) {
      if (v.name) existingByName.set(String(v.name).toUpperCase().trim(), v);
    }

    const writes = [];
    let added = 0;
    let updated = 0;

    for (const rawName of names) {
      const cleanName = rawName.toUpperCase().trim();
      const existing = existingByName.get(cleanName);
      if (existing) {
        writes.push(
          buildSetWrite(c.env, `voters/${existing._docId}`, {
            grade: targetGrade,
            section,
            code: hashedCode,
            codeHash: encCode,
            updatedAtMs: Date.now()
          })
        );
        updated++;
      } else {
        const lvn = `${gradePrefix}${sectionPrefix}${crypto.randomInt(1000000, 9999999)}`;
        const hashedLVN = hashLVN(c.env, lvn);
        writes.push(
          buildSetWrite(c.env, `voters/${hashedLVN}`, {
            lvnEncrypted: encryptLVN(c.env, lvn),
            lvnLast4: lvn.slice(-4),
            name: cleanName,
            nameKey: cleanName,
            grade: targetGrade,
            section,
            code: hashedCode,
            codeHash: encCode,
            hasVoted: false,
            addedAt: new Date().toISOString()
          }, { merge: false })
        );
        added++;
      }
    }

    await firestoreCommit(c.env, writes);
    invalidateCache("voters:roster");
    c.executionCtx.waitUntil(rebuildVoterRoster(c.env).catch(() => {}));
    await logAdminAction(c, "VOTERS_UPSERT", { grade: targetGrade, section, added, updated });
    return c.json({ success: true, message: `Processed ${names.length}. Promoted/Updated: ${updated}, New: ${added}`, accessCode });
  });

  app.get("/admin/voters/reveal-lvn/:id", requireAuth, requireRole("admin"), async (c) => {
    const rl = await checkRateLimitKV(c.env, `reveal:${getClientIp(c)}`, 10, 60);
    if (rl.limited) return c.json({ error: "Too many LVN reveal requests. Please slow down." }, 429);

    const id = sanitizeInput(c.req.param("id") || "");
    if (!HEX64.test(id)) return c.json({ error: "Invalid voter ID." }, 400);
    const data = await firestoreGet(c.env, `voters/${id}`);
    if (!data) return c.json({ error: "Voter not found." }, 404);
    const lvn = data.lvnEncrypted ? decryptLVN(c.env, data.lvnEncrypted) : data.lvn;
    if (!lvn) return c.json({ error: "LVN not available for this voter." }, 404);
    await logAdminAction(c, "ADMIN_REVEAL_LVN", { voterId: id, voterName: data.name || "Unknown" });
    return c.json({ lvn });
  });

  app.post("/admin/voters/delete", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const rawId = sanitizeInput(body.id || "");
    const rawLvn = sanitizeInput(body.lvn || "");
    const docId = HEX64.test(rawId) ? rawId : (rawLvn ? hashLVN(c.env, rawLvn) : "");
    if (!docId) return c.json({ error: "Voter ID required." }, 400);
    const [v, live] = await Promise.all([
      firestoreGet(c.env, `voters/${docId}`),
      rtdbGet(c.env, `voterStatus/${docId}`).catch(() => ({}))
    ]);
    if (!v) return c.json({ error: "Voter not found." }, 404);
    if (v.hasVoted === true || live?.hasVoted === true) {
      return c.json({ error: "Cannot remove a voter that has already voted." }, 409);
    }
    await Promise.all([firestoreDelete(c.env, `voters/${docId}`), rtdbRemove(c.env, `voterStatus/${docId}`).catch(() => {})]);
    invalidateCache("voters:roster");
    c.executionCtx.waitUntil(rebuildVoterRoster(c.env).catch(() => {}));
    await logAdminAction(c, "VOTER_DELETE", { voterId: docId, voterName: v.name || "Unknown" });
    return c.json({ success: true });
  });

  app.post("/admin/voters/reset", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const rawId = sanitizeInput(body.id || "");
    const rawLvn = sanitizeInput(body.lvn || "");
    const providedReceipt = sanitizeInput(body.receipt || "").toLowerCase();
    const docId = HEX64.test(rawId) ? rawId : (rawLvn ? hashLVN(c.env, rawLvn) : "");
    if (!docId) return c.json({ error: "Voter ID required." }, 400);
    if (providedReceipt && !HEX64.test(providedReceipt)) return c.json({ error: "Invalid receipt format." }, 400);

    const u = c.get("user");
    const keyHeader = c.req.header("x-admin-key") || "";
    const breakGlass = String(u?.role || "").toLowerCase() === "superadmin" ||
      (keyHeader && c.env.ADMIN_KEY && timingSafeEqualString(String(keyHeader), String(c.env.ADMIN_KEY)));

    const [voterData, recoveryDoc] = await Promise.all([
      firestoreGet(c.env, `voters/${docId}`),
      firestoreGet(c.env, `receipt_recovery/${docId}`)
    ]);
    if (!voterData) return c.json({ error: "Voter not found." }, 404);

    const writes = [];
    let revoked = false;
    if (voterData.hasVoted === true) {
      let targetReceipt = providedReceipt || null;
      if (!targetReceipt && recoveryDoc) {
        const expMs = toMillis(recoveryDoc.expiresAt || recoveryDoc.expiresAtMs);
        if (expMs > Date.now()) {
          const sealed = openSealedJson(c.env, recoveryDoc.sealed);
          targetReceipt = sealed?.receipt || null;
        }
      }
      if (!targetReceipt) {
        return c.json({ error: "Cannot reset: this voter's ballot could not be identified. Provide the receipt the voter was given." }, 409);
      }
      if (voterData.ballotCommit) {
        if (!timingSafeEqualString(voterData.ballotCommit, receiptCommitment(c.env, docId, targetReceipt))) {
          return c.json({ error: "That receipt does not belong to this voter." }, 403);
        }
      } else if (!breakGlass) {
        return c.json({ error: "This voter was recorded before ownership proofs existed. A superadmin (or X-Admin-Key) is required." }, 403);
      }

      const revokeId = `revoke_${crypto.createHash("sha256").update(targetReceipt).digest("hex")}`;
      const [voteData, existingRevoke] = await Promise.all([
        firestoreGet(c.env, `votes/${targetReceipt}`),
        firestoreGet(c.env, `votes/${revokeId}`)
      ]);
      if (!voteData || voteData.type === "REVOCATION") return c.json({ error: "No active ballot found for that receipt." }, 404);
      if (existingRevoke) return c.json({ error: "That ballot was already revoked." }, 409);

      const shardId = voteData.shardId || `chain_shard_${String(parseInt(docId.slice(0, 4), 16) % SHARD_COUNT).padStart(2, "0")}`;
      const chainDoc = await firestoreGet(c.env, `_meta/${shardId}`);
      const prevHash = chainDoc?.hash || `GENESIS_${shardId}`;
      const sequence = Number(chainDoc?.count || 0) + 1;
      const revocationHash = crypto.createHash("sha256").update(`REVOKE:${targetReceipt}:${prevHash}`).digest("hex");

      writes.push(
        buildSetWrite(c.env, `votes/${revokeId}`, {
          type: "REVOCATION",
          targetReceipt,
          shardId,
          hash: revocationHash,
          prevHash,
          sequence,
          createdAtMs: Date.now()
        }, { merge: false, currentDocument: { exists: false } }),
        buildSetWrite(c.env, `_meta/${shardId}`, { hash: revocationHash, count: sequence, updatedAtMs: Date.now() })
      );
      revoked = true;
    }

    writes.push(
      buildSetWrite(
        c.env,
        `voters/${docId}`,
        { hasVoted: false },
        { merge: true, deleteFields: ["receipt", "lastBallotId", "ballotCommit", "votedAt", "votedAtMs"] }
      )
    );
    if (recoveryDoc) writes.push(buildDeleteWrite(c.env, `receipt_recovery/${docId}`));

    await firestoreCommit(c.env, writes);
    await rtdbSet(c.env, `voterStatus/${docId}`, { hasVoted: false, isMissed: false, integrityStatus: "PENDING", updatedAt: coarseMillis() });
    invalidateCache("voters:roster");
    invalidateCache("dashboard:");
    invalidateCache("receipts:");
    c.executionCtx.waitUntil(rebuildVoterRoster(c.env).catch(() => {}));
    await logAdminAction(c, "VOTER_RESET", { voterId: docId, ballotRevoked: revoked });
    return c.json({ success: true, ballotRevoked: revoked });
  });

  app.post("/admin/voters/reset-missed", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const lvn = sanitizeInput(body.lvn || "");
    if (!lvn) return c.json({ error: "LVN required" }, 400);
    const hashedLVN = hashLVN(c.env, lvn);
    await firestoreCommit(c.env, [
      buildSetWrite(c.env, `voters/${hashedLVN}`, { isMissed: false }, { merge: true, deleteFields: ["missedAt", "missedAtMs"] })
    ]);
    await rtdbUpdate(c.env, `voterStatus/${hashedLVN}`, { isMissed: false }).catch(() => {});
    await logAdminAction(c, "RESET_MISSED", { lvn: "***" });
    return c.json({ success: true });
  });

  app.post("/admin/session/end", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const statusDoc = await firestoreGet(c.env, "settings/electionStatus");
    const activeGrade = statusDoc?.activeGrade || "ALL";
    const where = [["hasVoted", "==", false]];
    if (activeGrade && activeGrade !== "ALL" && activeGrade !== 0) {
      where.push(["grade", "==", String(activeGrade)]);
    }
    const unvoted = await firestoreRunQuery(c.env, "voters", { where });
    const nowMs = Date.now();
    const writes = [];
    const rtdbMissed = {};
    for (const v of unvoted) {
      if (!v.isMissed) {
        rtdbMissed[`${v._docId}/isMissed`] = true;
        writes.push(buildSetWrite(c.env, `voters/${v._docId}`, { isMissed: true, missedAtMs: nowMs }));
      }
    }
    if (writes.length > 0) await firestoreCommit(c.env, writes);
    if (Object.keys(rtdbMissed).length > 0) {
      await rtdbUpdate(c.env, "voterStatus", rtdbMissed).catch(() => {});
    }
    await logAdminAction(c, "SESSION_END", { count: writes.length });
    return c.json({ success: true, count: writes.length });
  });

  app.post("/admin/correct-name", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const { lvn, id, newName, reason, adminOverride, overrideReason } = body;
    const electionConfig = await getUnifiedConfig(c.env);
    const regAuth = ElectionMgmt.authorizeRegistrationAction({
      config: electionConfig,
      adminOverride: adminOverride === true,
      overrideReason: overrideReason || reason || "",
      nowMs: Date.now()
    });
    if (!regAuth.allowed) return c.json({ error: regAuth.error, code: regAuth.code }, regAuth.status);
    if (regAuth.overridden) {
      await logAdminAction(c, "REGISTRATION_OVERRIDE_CORRECTION", {
        reason: sanitizeInput(overrideReason || reason || "Admin override"),
        electionId: electionConfig.electionId
      });
    }
    if ((!lvn && !id) || !newName) return c.json({ error: "Voter LVN/ID and newName are required." }, 400);
    const docId = HEX64.test(String(id || "")) ? String(id) : hashLVN(c.env, String(lvn));
    const v = await firestoreGet(c.env, `voters/${docId}`);
    if (!v) return c.json({ error: "Voter not found." }, 404);
    const cleanName = sanitizeInput(newName).toUpperCase().replace(/\s+/g, " ");
    if ((v.name || "") === cleanName) return c.json({ error: "Name is already the same." }, 409);

    const u = c.get("user");
    await firestoreSet(c.env, `voters/${docId}`, { name: cleanName, nameKey: cleanName, nameCorrectedAtMs: Date.now() });
    await firestoreAdd(c.env, "nameCorrections", {
      voterId: docId,
      lvnLast4: v.lvnLast4 || "????",
      oldName: v.name || "",
      newName: cleanName,
      reason: sanitizeInput(reason || "Manual correction"),
      correctedBy: u?.email || "admin",
      createdAtMs: Date.now()
    });
    invalidateCache("voters:roster");
    c.executionCtx.waitUntil(rebuildVoterRoster(c.env).catch(() => {}));
    return c.json({ success: true, voterId: docId, oldName: v.name || "", newName: cleanName });
  });

  app.get("/admin/manual-verifications", requireAuth, requireRole("admin"), async (c) => {
    const status = sanitizeInput(c.req.query("status") || "PENDING").toUpperCase();
    const list = await firestoreRunQuery(c.env, "manual_verifications", {
      where: [["status", "==", status]],
      limit: 100
    });
    const items = list.map((x) => {
      const ms = toMillis(x.submittedAtMs || x.submittedAt);
      return { ...x, id: x._docId, submittedAt: ms ? new Date(ms).toISOString() : null };
    });
    items.sort((a, b) => new Date(b.submittedAt || 0) - new Date(a.submittedAt || 0));
    return c.json({ success: true, items });
  });

  app.post("/admin/manual-verifications/:id/approve", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const reqId = sanitizeInput(c.req.param("id") || "");
    const data = await firestoreGet(c.env, `manual_verifications/${encodeURIComponent(reqId)}`);
    if (!data) return c.json({ error: "Verification request not found." }, 404);
    if (data.status === "APPROVED") {
      return c.json({
        success: true,
        alreadyApproved: true,
        lvn: decryptLVN(c.env, data.issuedLvnEncrypted),
        accessCode: decryptAccessCode(c.env, data.issuedAccessCodeEncrypted)
      });
    }
    const body = await c.req.json().catch(() => ({}));
    const targetGrade = String(parseInt(data.grade));
    const upperSection = String(data.section || "").toUpperCase().trim();
    const cleanName = sanitizeInput(String(body.correctedName || data.name || "")).toUpperCase().trim();

    const [sectionData, gradePrefix] = await Promise.all([
      getOrGenerateCode(c.env, "section_data", `${targetGrade}_${upperSection}`),
      getOrGenerateCode(c.env, "grade_prefix", targetGrade)
    ]);

    const lvn = `${gradePrefix}${sectionData.prefix}${crypto.randomInt(1000000, 9999999)}`;
    const hashedLVN = hashLVN(c.env, lvn);
    const hashedCode = await hashPasswordPBKDF2(sectionData.access_code.toUpperCase());
    const encryptedCode = encryptAccessCode(c.env, sectionData.access_code);
    const encryptedLvn = encryptLVN(c.env, lvn);
    const u = c.get("user");

    await firestoreCommit(c.env, [
      buildSetWrite(c.env, `voters/${hashedLVN}`, {
        lvnEncrypted: encryptedLvn,
        lvnLast4: lvn.slice(-4),
        name: cleanName,
        nameKey: cleanName,
        grade: targetGrade,
        section: upperSection,
        code: hashedCode,
        codeHash: encryptedCode,
        hasVoted: false,
        addedAt: new Date().toISOString()
      }, { merge: false }),
      buildSetWrite(c.env, `manual_verifications/${encodeURIComponent(reqId)}`, {
        status: "APPROVED",
        approvedBy: u?.email || "admin",
        approvedAtMs: Date.now(),
        voterId: hashedLVN,
        issuedLvnEncrypted: encryptedLvn,
        issuedAccessCodeEncrypted: encryptedCode
      })
    ]);

    await logAdminAction(c, "APPROVE_MANUAL_VERIFICATION", { verificationId: reqId, voterId: hashedLVN });
    return c.json({
      success: true,
      voterId: hashedLVN,
      name: cleanName,
      grade: targetGrade,
      section: upperSection,
      lvn,
      accessCode: sectionData.access_code
    });
  });

  app.post("/submit-review", requireAuth, async (c) => {
    const rl = await checkRateLimitKV(c.env, `subrev:${getClientIp(c)}`, 10, 900);
    if (rl.limited) return c.json({ error: "Too many submission attempts. Please wait." }, 429);

    const body = await c.req.json().catch(() => ({}));
    const u = c.get("user");
    const submitToken = c.req.header("x-submit-token") || body._submitToken;
    if (!verifySubmitToken(c.env, submitToken, u?.jti)) {
      return c.json({ error: "Unauthorized: Invalid session token." }, 403);
    }

    const grade = sanitizeInput(body.grade || "");
    const section = sanitizeInput(body.section || "");
    const encoder = sanitizeInput(body.encoder || "");
    const names = Array.isArray(body.names) ? body.names.map((n) => sanitizeInput(n)) : [];
    if (!grade || Number.isNaN(parseInt(grade))) return c.json({ error: "Invalid grade value." }, 400);
    if (!section.trim()) return c.json({ error: "Section is required." }, 400);
    if (!encoder.trim()) return c.json({ error: "Encoder name is required." }, 400);

    const settingsDoc = await firestoreGet(c.env, "settings/electionStatus");
    if (settingsDoc?.submissionTimer) {
      const deadlineMs = toMillis(settingsDoc.submissionTimer);
      if (deadlineMs && Date.now() > deadlineMs) {
        return c.json({ error: "SESSION_EXPIRED", message: "The submission deadline has passed." }, 403);
      }
    }

    const now = new Date();
    const currentYear = now.getFullYear();
    const startYear = now.getMonth() < 5 ? currentYear - 1 : currentYear;
    const sy = `${startYear}-${startYear + 1}`;
    const cleanSection = section.toUpperCase();
    await firestoreAdd(c.env, `forms/${sy}/submissions`, {
      grade: String(grade),
      section: cleanSection,
      encoder,
      names: names.map((n) => n.toUpperCase()),
      status: "PENDING",
      submittedAtMs: Date.now(),
      schoolYear: sy
    });
    return c.json({ success: true, message: `List for Grade ${grade} - ${cleanSection} (S.Y. ${sy}) submitted for verification.` });
  });
}
