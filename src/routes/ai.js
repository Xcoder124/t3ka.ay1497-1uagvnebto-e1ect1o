import crypto from "node:crypto";
import ElectionMgmt from "../lib/election-management.js";
import {
  buildSetWrite,
  firestoreAdd,
  firestoreCommit,
  firestoreGet,
  firestoreList,
  firestoreRunQuery
} from "../lib/firebase.js";
import { encryptAccessCode, encryptLVN, hashLVN, hashPasswordPBKDF2, sanitizeInput, toMillis } from "../lib/crypto.js";
import { createAlert } from "../lib/alerts.js";
import {
  checkRateLimitKV,
  getClientIp,
  logSecurityEvent,
  requireAIService,
  requireAuth,
  requireRole
} from "../middleware/auth.js";
import { getUnifiedConfig } from "./settings.js";
import { getOrGenerateCode } from "./voters.js";

const AI_VALIDATION_LIMIT = 2;
const fallbackDeviceAttempts = new Map();

async function getAiDeviceKey(c) {
  const explicitId = sanitizeInput(c.req.header("x-device-id") || "");
  const raw = explicitId || `${getClientIp(c)}|${(c.req.header("user-agent") || "").slice(0, 120)}`;
  const hash = crypto.createHash("sha256").update(raw).digest("hex").slice(0, 24);
  return `ai_val_dev:${hash}`;
}

async function checkDeviceLimitKV(c) {
  const key = await getAiDeviceKey(c);
  let attempts = 0;
  if (c.env.EBOTO_CACHE) {
    const raw = await c.env.EBOTO_CACHE.get(key);
    attempts = Number(raw || 0) || 0;
  } else {
    const entry = fallbackDeviceAttempts.get(key);
    if (entry && entry.expiresAt > Date.now()) attempts = entry.attempts;
  }
  return {
    key,
    attempts,
    remaining: Math.max(0, AI_VALIDATION_LIMIT - attempts),
    limited: attempts >= AI_VALIDATION_LIMIT
  };
}

async function trackDeviceAttemptKV(c, key, currentAttempts) {
  const nextAttempts = currentAttempts + 1;
  if (c.env.EBOTO_CACHE) {
    await c.env.EBOTO_CACHE.put(key, String(nextAttempts), { expirationTtl: 86400 });
  } else {
    fallbackDeviceAttempts.set(key, { attempts: nextAttempts, expiresAt: Date.now() + 86400_000 });
  }
  return nextAttempts;
}

export function registerAiRoutes(app) {
  app.post("/ai/voters/add", requireAIService, async (c) => {
    const ip = getClientIp(c);
    if (!(await checkRateLimitKV(c.env, `ai_mut:${ip}`, 30, 60))) {
      return c.json({ error: "Too many AI registration requests. Please slow down." }, 429);
    }

    const config = await getUnifiedConfig(c.env);
    if (config.operational?.isLive === true && c.env.AI_ADD_VOTERS_WHILE_LIVE !== "true") {
      return c.json({ error: "Voter registration is closed while the election is live." }, 409);
    }
    const regAuth = ElectionMgmt.authorizeRegistrationAction({ config, nowMs: Date.now() });
    if (!regAuth.allowed) {
      return c.json({ error: regAuth.error, code: regAuth.code }, regAuth.status);
    }

    const body = await c.req.json().catch(() => ({}));
    const grade = sanitizeInput(body.grade || "");
    const section = sanitizeInput(body.section || "");
    const names = Array.isArray(body.names) ? body.names.map((n) => sanitizeInput(n)) : [];

    if (!grade || Number.isNaN(parseInt(grade, 10))) {
      return c.json({ error: "Invalid grade value." }, 400);
    }
    if (!section.trim()) {
      return c.json({ error: "Section is required." }, 400);
    }
    if (names.length === 0) {
      return c.json({ error: "At least one name is required." }, 400);
    }
    if (names.length > 10) {
      return c.json({ error: "Maximum 10 names per request." }, 400);
    }

    try {
      const targetGrade = String(parseInt(grade, 10));
      const upperSection = section.toUpperCase().trim();

      for (const rawName of names) {
        if (!rawName || !rawName.trim()) continue;
        const cleanName = rawName.toUpperCase().trim();
        const existing = await firestoreRunQuery(c.env, "voters", {
          where: [{ field: "nameKey", op: "EQUAL", value: cleanName }],
          limit: 1
        });
        if (existing.length > 0) {
          return c.json({ status: "exist" });
        }
      }

      const [sectionData, gradePrefix] = await Promise.all([
        getOrGenerateCode(c.env, "section_data", `${targetGrade}_${upperSection}`),
        getOrGenerateCode(c.env, "grade_prefix", targetGrade)
      ]);

      const accessCode = sectionData.access_code;
      const sectionPrefix = sectionData.prefix;
      const encryptedCode = encryptAccessCode(c.env, accessCode);
      const bcryptCode = await hashPasswordPBKDF2(accessCode.toUpperCase());

      const writes = [];
      const addedLVNs = [];
      const nowMs = Date.now();

      for (const rawName of names) {
        if (!rawName || !rawName.trim()) continue;
        const cleanName = rawName.toUpperCase().trim();
        const randomSuffix = crypto.randomInt(1000000, 10000000).toString();
        const lvn = `${gradePrefix}${sectionPrefix}${randomSuffix}`;
        const hashedLVN = hashLVN(c.env, lvn);

        writes.push(
          buildSetWrite(
            c.env,
            `voters/${hashedLVN}`,
            {
              lvnEncrypted: encryptLVN(c.env, lvn),
              lvnLast4: lvn.slice(-4),
              name: cleanName,
              nameKey: cleanName,
              grade: targetGrade,
              section: upperSection,
              code: bcryptCode,
              codeHash: encryptedCode,
              hasVoted: false,
              addedAtMs: nowMs
            },
            { merge: false, currentDocument: { exists: false } }
          )
        );
        addedLVNs.push(lvn);
      }

      if (writes.length > 0) {
        await firestoreCommit(c.env, writes);
        if (c.env.EBOTO_CACHE) {
          await c.env.EBOTO_CACHE.delete("voters_static_cache").catch(() => {});
        }
      }

      await logSecurityEvent(c, "AI_SERVICE_ADD_VOTERS", {
        grade: targetGrade,
        section: upperSection,
        count: addedLVNs.length
      });

      return c.json({
        success: true,
        status: "added",
        count: addedLVNs.length,
        accessCode,
        lvns: addedLVNs
      });
    } catch (err) {
      console.error("AI Service /ai/voters/add error:", err?.message);
      return c.json({ error: "Failed to process voters." }, 500);
    }
  });

  app.get("/ai/validation-status", requireAIService, async (c) => {
    const status = await checkDeviceLimitKV(c);
    return c.json({
      success: true,
      attempts_used: status.attempts,
      attempts_remaining: status.remaining,
      limit: AI_VALIDATION_LIMIT,
      can_validate: !status.limited,
      message: status.limited
        ? "You have used both validation attempts. Manual verification required."
        : `You have ${status.remaining} validation ${status.remaining === 1 ? "attempt" : "attempts"} remaining.`
    });
  });

  app.post("/ai/validate-name", requireAIService, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const rawName = body?.name;
    if (!rawName || typeof rawName !== "string" || !rawName.trim()) {
      return c.json(
        {
          error: "Name is required",
          requires_facilitator: true,
          facilitator_message: "No name provided. Please try again or request manual verification."
        },
        400
      );
    }

    const limitCheck = await checkDeviceLimitKV(c);
    if (limitCheck.limited) {
      return c.json(
        {
          error: "Validation limit reached",
          requires_facilitator: true,
          attempts_used: limitCheck.attempts,
          facilitator_message:
            "You've used both validation attempts on this device. Your request will be forwarded to a technical facilitator for manual verification."
        },
        429
      );
    }

    const nextAttempts = await trackDeviceAttemptKV(c, limitCheck.key, limitCheck.attempts);
    const remaining = Math.max(0, AI_VALIDATION_LIMIT - nextAttempts);

    if (!c.env.NVIDIA_API_KEY) {
      return c.json(
        {
          error: "Validation service unavailable",
          requires_facilitator: true,
          attempts_used: nextAttempts,
          attempts_remaining: remaining,
          facilitator_message:
            "The AI validation service is currently unavailable. Your request will be forwarded to a technical facilitator for manual verification."
        },
        503
      );
    }

    const cleanName = sanitizeInput(rawName);
    try {
      const res = await fetch("https://integrate.api.nvidia.com/v1/chat/completions", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${c.env.NVIDIA_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          model: "moonshotai/kimi-k2.6",
          messages: [
            {
              role: "system",
              content:
                "You are an expert in Global Onomastics and Filipino student names. Respond ONLY in valid JSON with keys: { \"confidence_score\": number (0-100), \"classification\": string, \"reasoning\": string, \"is_culturally_valid\": boolean }."
            },
            { role: "user", content: `Analyze name: "${cleanName}"` }
          ],
          max_tokens: 256,
          temperature: 0.1
        })
      });

      if (!res.ok) throw new Error(`NVIDIA API returned ${res.status}`);
      const data = await res.json();
      const raw = data?.choices?.[0]?.message?.content || "";
      const match = raw.match(/\{[\s\S]*\}/);
      if (!match) throw new Error("Malformed AI JSON response");
      const parsed = JSON.parse(match[0]);
      const score = Number(parsed.confidence_score || 0);
      const reasoning = String(parsed.reasoning || "Automated onomastic assessment");
      const requiresFacilitator = score < 85;

      return c.json({
        success: true,
        validation: {
          name: cleanName,
          confidence_score: score,
          classification: String(parsed.classification || "UNKNOWN"),
          reasoning,
          is_culturally_valid: Boolean(parsed.is_culturally_valid),
          requires_facilitator: requiresFacilitator,
          attempts_used: nextAttempts,
          attempts_remaining: remaining,
          facilitator_message: requiresFacilitator
            ? `Since the likelihood of your name being legitimate is ${score}% because ${reasoning.toLowerCase()} I have to direct the verification to a technical facilitator.`
            : `Following a successful validation with a ${score}% match probability regarding ${reasoning.toLowerCase()} your profile has been formally registered in the system.`
        }
      });
    } catch (err) {
      console.error("[AI] Validation failed, directing to facilitator:", err?.message);
      return c.json(
        {
          error: "Validation service unavailable",
          requires_facilitator: true,
          attempts_used: nextAttempts,
          attempts_remaining: remaining,
          facilitator_message:
            "The AI validation service is currently unavailable. Your request will be forwarded to a technical facilitator for manual verification."
        },
        503
      );
    }
  });

  app.post("/ai/manual-verification", requireAIService, async (c) => {
    const config = await getUnifiedConfig(c.env);
    const regAuth = ElectionMgmt.authorizeRegistrationAction({ config, nowMs: Date.now() });
    if (!regAuth.allowed) {
      return c.json({ error: regAuth.error, code: regAuth.code }, regAuth.status);
    }

    const body = await c.req.json().catch(() => ({}));
    const { name, grade, section, reason, validationScore, geminiReasoning } = body;
    if (!name || !grade || !section) {
      return c.json({ error: "Name, grade, and section are required" }, 400);
    }

    const cleanName = sanitizeInput(name);
    const cleanGrade = sanitizeInput(grade);
    const cleanSection = sanitizeInput(section);
    const cleanReason = sanitizeInput(reason || "AI flagged for manual review");

    const ref = await firestoreAdd(c.env, "manual_verifications", {
      name: cleanName,
      grade: cleanGrade,
      section: cleanSection,
      reason: cleanReason,
      validationScore: validationScore ?? null,
      geminiReasoning: geminiReasoning ? sanitizeInput(geminiReasoning) : null,
      status: "PENDING",
      submittedAtMs: Date.now(),
      source: "AI_ASSISTANT"
    });

    await createAlert(
      c.env,
      "script_error",
      "minor",
      "📋 Manual Verification Requested",
      `${cleanName} (Grade ${cleanGrade}-${cleanSection}) requires manual verification.`,
      { verificationId: ref._docId, reason: cleanReason, validationScore: validationScore ?? null },
      24 * 60 * 60 * 1000
    ).catch(() => {});

    return c.json({
      success: true,
      message: "Your request has been forwarded to a technical facilitator for manual verification.",
      verificationId: ref._docId
    });
  });

  app.get("/ai/manual-verification/:id/status", requireAIService, async (c) => {
    const doc = await firestoreGet(c.env, `manual_verifications/${encodeURIComponent(c.req.param("id"))}`);
    if (!doc) return c.json({ error: "Not found" }, 404);
    if (doc.status !== "APPROVED") {
      return c.json({ status: doc.status || "PENDING" });
    }
    const { decryptLVN, decryptAccessCode } = await import("../lib/crypto.js");
    return c.json({
      status: "APPROVED",
      name: doc.name,
      grade: doc.grade,
      section: doc.section,
      lvn: doc.issuedLvnEncrypted ? decryptLVN(c.env, doc.issuedLvnEncrypted) : null,
      accessCode: doc.issuedAccessCodeEncrypted ? decryptAccessCode(c.env, doc.issuedAccessCodeEncrypted) : null
    });
  });

  app.get("/admin/forms/submissions", requireAuth, requireRole("admin"), async (c) => {
    const now = new Date();
    const currentYear = now.getFullYear();
    const startYear = now.getMonth() < 5 ? currentYear - 1 : currentYear;
    const sy = `${startYear}-${startYear + 1}`;
    const list = await firestoreList(c.env, `forms/${sy}/submissions`).catch(() => []);
    list.sort((a, b) => toMillis(b.submittedAt || b.submittedAtMs) - toMillis(a.submittedAt || a.submittedAtMs));
    const sliced = list.slice(0, 50);
    let lastUpdated = null;
    const submissions = sliced.map((data) => {
      const ms = toMillis(data.submittedAt || data.submittedAtMs);
      const submittedAt = ms > 0 ? new Date(ms).toISOString() : null;
      if (!lastUpdated && submittedAt) lastUpdated = submittedAt;
      return {
        id: data._docId,
        grade: data.grade,
        section: data.section,
        count: Array.isArray(data.names) ? data.names.length : 0,
        submittedAt,
        encoder: data.encoder
      };
    });
    return c.json({ sy, lastUpdated, submissions });
  });
}
