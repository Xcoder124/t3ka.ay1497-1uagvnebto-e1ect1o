import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import { setCookie } from "hono/cookie";
import { firestoreAdd, firestoreDelete, firestoreGet, firestoreList, firestoreSet, rtdbGet, rtdbRemove, rtdbSet, rtdbUpdate, signJwtHS256 } from "../lib/firebase.js";
import { coarseMillis, decryptAccessCode, decryptLVN, encryptAccessCode, encryptLVN, hashLVN, HEX64, sanitizeInput, verifyCaptcha } from "../lib/crypto.js";
import * as ElectionMgmt from "../lib/election-management.js";
import { getUnifiedConfig } from "./settings.js";
import { checkRateLimitKV, getClientIp, logAdminAction, logSecurityEvent, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

export function registerVoterRoutes(app) {
  app.post("/verify", async (c) => {
    const rl = await checkRateLimitKV(c.env, `vfail:${getClientIp(c)}`, 80, 900);
    if (rl.limited) return c.json({ error: "Too many login attempts from this network. Please try again later." }, 429);

    const body = await c.req.json().catch(() => ({}));
    if (!(await verifyCaptcha(c.env, body.captchaToken))) return c.json({ error: "Captcha verification failed" }, 403);

    const lvn = sanitizeInput(body.lvn || "");
    const code = sanitizeInput(body.code || "");
    if (!lvn || !code) return c.json({ error: "Missing credentials." }, 400);

    const hashedLVN = hashLVN(c.env, lvn);
    const voter = await firestoreGet(c.env, `voters/${hashedLVN}`);
    if (!voter) return c.json({ error: "Invalid Credentials." }, 401);

    const ok = await bcrypt.compare(code.toUpperCase(), String(voter.code || ""));
    if (!ok) {
      await logSecurityEvent(c, "FAILED_LOGIN", { reason: "Invalid code" });
      return c.json({ error: "Invalid Credentials." }, 401);
    }
    if (voter.isMissed === true) return c.json({ error: "Voting Session Expired: You missed the cutoff time." }, 403);

    const unifiedConfig = await getUnifiedConfig(c.env);
    const nowMs = Date.now();
    const loginAuth = ElectionMgmt.authorizeVoterLogin({ config: unifiedConfig, voter: { exists: true, ...voter }, nowMs });
    if (!loginAuth.allowed) return c.json({ error: loginAuth.error, code: loginAuth.code }, loginAuth.status);

    const limitMinutes = unifiedConfig.operational.votingTimeLimitMinutes || ElectionMgmt.DEFAULT_VOTING_TIME_LIMIT_MINUTES;
    const sessionExpiresAtMs = nowMs + limitMinutes * 60 * 1000;
    await rtdbSet(c.env, `activeSessions/${hashedLVN}`, { startedAt: nowMs, lastSeenAt: nowMs, sessionExpiresAtMs });

    const csrfToken = crypto.randomBytes(32).toString("hex");
    const jti = crypto.randomBytes(16).toString("hex");
    const ttl = Math.max(60, Math.ceil((sessionExpiresAtMs - nowMs) / 1000) + 300);
    const sessionToken = await signJwtHS256({ uid: hashedLVN, grade: voter.grade, role: "voter", csrfToken, jti, sessionExpiresAtMs }, c.env.JWT_SECRET, ttl);

    setCookie(c, "__session", sessionToken, { httpOnly: true, secure: true, sameSite: "None", path: "/", maxAge: 3600 });
    return c.json({
      success: true,
      name: voter.name,
      grade: voter.grade,
      section: voter.section || "",
      csrfToken,
      isQueue: false,
      queueBypass: true
    });
  });

  app.get("/admin/voters", requireAuth, requireRole("admin"), async (c) => {
    const [allVoters, liveStatus] = await Promise.all([
      firestoreList(c.env, "voters"),
      rtdbGet(c.env, "voterStatus").catch(() => ({}))
    ]);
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
      const last4 = v.lvnLast4 || "????";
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
        votingStatus: s.votingStatus || v.votingStatus || (s.hasVoted || v.hasVoted ? "VOTED" : "PENDING"),
        addedAt: v.addedAt || null
      };
    });

    return c.json({
      voters,
      pagination: { page: safePage, limit, total, totalPages, hasNext: safePage < totalPages, hasPrev: safePage > 1 },
      cacheAge: new Date().toISOString()
    });
  });

  app.post("/admin/voters/cache-refresh", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const voters = await firestoreList(c.env, "voters");
    return c.json({ success: true, count: voters.length, cachedAt: new Date().toISOString() });
  });

  app.get("/api/admin/voters/validation", requireAuth, requireRole("admin"), async (c) => {
    const voters = await firestoreList(c.env, "voters");
    const norm = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9\s]/g, " ").replace(/\s+/g, " ").trim();
    const byName = new Map();
    const incomplete = [];
    const issueIds = new Set();

    for (const v of voters) {
      const key = norm(v.name);
      if (key) {
        if (!byName.has(key)) byName.set(key, []);
        byName.get(key).push(v);
      }
      const missing = [];
      if (!v.name || !String(v.name).trim()) missing.push("Missing name");
      const g = parseInt(String(v.grade || ""), 10);
      if (!Number.isFinite(g) || g < 7 || g > 12) missing.push("Missing grade");
      if (!v.section || !String(v.section).trim()) missing.push("Missing section");
      if (!v.codeHash) missing.push("Missing access code");
      if (missing.length > 0) {
        issueIds.add(v._docId);
        incomplete.push({ id: v._docId, name: v.name || "Unknown", lvnMasked: `••••${v.lvnLast4 || "????"}`, grade: v.grade || "", section: v.section || "", hasVoted: v.hasVoted === true, missing });
      }
    }
    const duplicates = [];
    let duplicateGroups = 0;
    for (const [, group] of byName.entries()) {
      if (group.length < 2) continue;
      duplicateGroups++;
      for (const v of group) {
        issueIds.add(v._docId);
        duplicates.push({ id: v._docId, name: v.name || "Unknown", lvnMasked: `••••${v.lvnLast4 || "????"}`, grade: v.grade || "—", section: v.section || "—", hasVoted: v.hasVoted === true, match: `Exact Name (${group.length} records)` });
      }
    }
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
    const grade = sanitizeInput(body.grade || "");
    const section = sanitizeInput(body.section || "").toUpperCase();
    const names = Array.isArray(body.names) ? body.names.map((n) => sanitizeInput(n)).filter(Boolean) : [];
    if (!grade || Number.isNaN(parseInt(grade))) return c.json({ error: "Invalid grade value." }, 400);
    if (!section) return c.json({ error: "Section is required." }, 400);
    if (names.length === 0) return c.json({ error: "At least one student name is required." }, 400);

    const targetGrade = String(parseInt(grade));
    const accessCode = `${section.charAt(0)}-${crypto.randomInt(10000, 99999)}`;
    const bcryptCode = await bcrypt.hash(accessCode, 10);
    const encCode = encryptAccessCode(c.env, accessCode);
    const gradePrefix = String(crypto.randomInt(100, 999));
    const secPrefix = String(crypto.randomInt(100, 999));

    let added = 0;
    for (const rawName of names) {
      const cleanName = rawName.toUpperCase().trim();
      const lvn = `${gradePrefix}${secPrefix}${crypto.randomInt(1000000, 9999999)}`;
      const hashedLVN = hashLVN(c.env, lvn);
      await firestoreSet(c.env, `voters/${hashedLVN}`, {
        lvnEncrypted: encryptLVN(c.env, lvn),
        lvnLast4: lvn.slice(-4),
        name: cleanName,
        nameKey: cleanName,
        grade: targetGrade,
        section,
        code: bcryptCode,
        codeHash: encCode,
        hasVoted: false,
        addedAt: new Date().toISOString()
      });
      added++;
    }
    await logAdminAction(c, "VOTERS_UPSERT", { grade: targetGrade, section, added });
    return c.json({ success: true, message: `Added ${added} voter(s).`, accessCode });
  });

  app.get("/admin/voters/reveal-lvn/:id", requireAuth, requireRole("admin"), async (c) => {
    const id = sanitizeInput(c.req.param("id") || "");
    if (!HEX64.test(id)) return c.json({ error: "Invalid voter ID." }, 400);
    const data = await firestoreGet(c.env, `voters/${id}`);
    if (!data) return c.json({ error: "Voter not found." }, 404);
    const lvn = data.lvnEncrypted ? decryptLVN(c.env, data.lvnEncrypted) : data.lvn;
    if (!lvn) return c.json({ error: "LVN not available for this voter." }, 404);
    await logAdminAction(c, "ADMIN_REVEAL_LVN", { voterId: id });
    return c.json({ lvn });
  });

  app.post("/admin/voters/delete", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const rawId = sanitizeInput(body.id || "");
    const rawLvn = sanitizeInput(body.lvn || "");
    const docId = HEX64.test(rawId) ? rawId : (rawLvn ? hashLVN(c.env, rawLvn) : "");
    if (!docId) return c.json({ error: "Voter ID required." }, 400);
    const v = await firestoreGet(c.env, `voters/${docId}`);
    if (!v) return c.json({ error: "Voter not found." }, 404);
    if (v.hasVoted === true) return c.json({ error: "Cannot remove a voter that has already voted." }, 409);
    await Promise.all([firestoreDelete(c.env, `voters/${docId}`), rtdbRemove(c.env, `voterStatus/${docId}`).catch(() => {})]);
    await logAdminAction(c, "VOTER_DELETE", { voterId: docId });
    return c.json({ success: true });
  });

  app.post("/admin/correct-name", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const { lvn, id, newName, reason } = await c.req.json().catch(() => ({}));
    if ((!lvn && !id) || !newName) return c.json({ error: "Voter LVN/ID and newName are required." }, 400);
    const docId = HEX64.test(String(id || "")) ? String(id) : hashLVN(c.env, String(lvn));
    const v = await firestoreGet(c.env, `voters/${docId}`);
    if (!v) return c.json({ error: "Voter not found." }, 404);
    const cleanName = sanitizeInput(newName).toUpperCase().replace(/\s+/g, " ");
    await firestoreSet(c.env, `voters/${docId}`, { name: cleanName, nameKey: cleanName });
    await firestoreAdd(c.env, "nameCorrections", { voterId: docId, oldName: v.name || "", newName: cleanName, reason: sanitizeInput(reason || "Manual correction"), createdAtMs: Date.now() });
    return c.json({ success: true, voterId: docId, oldName: v.name || "", newName: cleanName });
  });

  app.get("/admin/manual-verifications", requireAuth, requireRole("admin"), async (c) => {
    const status = sanitizeInput(c.req.query("status") || "PENDING").toUpperCase();
    const list = await firestoreList(c.env, "manual_verifications");
    const items = list.filter((x) => (x.status || "PENDING").toUpperCase() === status).map((x) => ({ ...x, id: x._docId }));
    return c.json({ success: true, items });
  });
}
