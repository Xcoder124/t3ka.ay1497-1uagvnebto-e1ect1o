import { getCookie } from "hono/cookie";
import { firestoreAdd, firestoreGet, firestoreSet, verifyJwtHS256 } from "../lib/firebase.js";
import { deriveSubkey, normalizeClientIp, timingSafeEqualString } from "../lib/crypto.js";
import { memo, setCacheValue } from "../lib/cache.js";

const PORTAL_ROLES = ["admin", "superadmin", "election_officer", "adviser", "advisor", "encoder"];
const QR_SCAN_ASSIGNED_ROLES = new Set(["superadmin", "super", "admin", "election_officer", "adviser", "advisor"]);

export function isRoleAssignedToQrScanner(role, explicitFlag) {
  if (explicitFlag === false) return false;
  if (explicitFlag === true) return true;
  return QR_SCAN_ASSIGNED_ROLES.has(String(role || "").trim().toLowerCase());
}

export function getClientIp(c) {
  return normalizeClientIp(
    c.req.header("cf-connecting-ip") ||
    c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ||
    ""
  );
}

export async function isJtiRevoked(env, jti, { live = false } = {}) {
  if (!jti) return false;
  if (live) {
    if (env.EBOTO_CACHE) {
      const kv = await env.EBOTO_CACHE.get(`revoked_jti:${jti}`);
      if (kv) return true;
    }
    const doc = await firestoreGet(env, `revoked_jtis/${encodeURIComponent(jti)}`);
    return !!doc;
  }
  // Cache revocation check in isolate memory for 60s; super-admin actions still check live.
  return memo(`jti_revoked:${jti}`, 60_000, async () => {
    if (env.EBOTO_CACHE) {
      const kv = await env.EBOTO_CACHE.get(`revoked_jti:${jti}`);
      if (kv) return true;
    }
    const doc = await firestoreGet(env, `revoked_jtis/${encodeURIComponent(jti)}`);
    return !!doc;
  }, { scaleWithBudget: false });
}

export async function revokeJti(env, jti) {
  if (!jti) return;
  setCacheValue(`jti_revoked:${jti}`, true, 86400_000);
  if (env.EBOTO_CACHE) await env.EBOTO_CACHE.put(`revoked_jti:${jti}`, "1", { expirationTtl: 86400 });
  await firestoreSet(env, `revoked_jtis/${encodeURIComponent(jti)}`, {
    revokedAtMs: Date.now(),
    expiresAtMs: Date.now() + 86400_000
  });
}

export async function requireAuth(c, next) {
  const bearer = (c.req.header("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const token = bearer || getCookie(c, "__session") || "";
  if (!token || token === "undefined" || token === "null") return c.json({ error: "Authentication required." }, 401);
  try {
    const decoded = await verifyJwtHS256(token, c.env.JWT_SECRET);
    if (!decoded.jti || (await isJtiRevoked(c.env, decoded.jti))) {
      return c.json({ error: "Session revoked." }, 401);
    }
    c.set("user", decoded);
    await next();
  } catch {
    return c.json({ error: "Invalid or expired session." }, 401);
  }
}

export function requireRole(role) {
  return async (c, next) => {
    const user = c.get("user");
    const userRole = String(user?.role || "").toLowerCase();
    if (user?.roleExpiresAt && Date.now() > Number(user.roleExpiresAt)) {
      return c.json({ error: "Administrator access has expired." }, 403);
    }
    const ok =
      userRole === role ||
      (role === "admin" && (userRole === "superadmin" || user?.admin === true)) ||
      (role === "portal_staff" && PORTAL_ROLES.includes(userRole));
    if (!user || !ok) {
      await logSecurityEvent(c, "UNAUTHORIZED_ACCESS", { requiredRole: role, userRole, userEmail: user?.email });
      return c.json({ error: "Forbidden: Insufficient privileges" }, 403);
    }
    await next();
  };
}

export async function requireSuperAdmin(c, next) {
  const user = c.get("user");
  const role = String(user?.role || "").toLowerCase();
  if (!user || !(role === "superadmin" || role === "super")) {
    await logSecurityEvent(c, "UNAUTHORIZED_SUPERADMIN_ACCESS", { userRole: role || "none", path: c.req.path });
    return c.json({ error: "Forbidden: Super Admin only." }, 403);
  }
  if (!user.jti || (await isJtiRevoked(c.env, user.jti, { live: true }))) {
    return c.json({ error: "Session revoked." }, 401);
  }
  await next();
}

export async function requireSuperReauth(c, next) {
  const user = c.get("user");
  if (String(user?.role || "").toLowerCase() !== "superadmin") {
    return c.json({ error: "Only Super Admins can perform this action." }, 403);
  }
  const proof = c.req.header("x-reauth-token") || "";
  if (!proof) {
    return c.json({ error: "Password confirmation required." }, 403);
  }
  try {
    const reauthKey = deriveSubkey(c.env.JWT_SECRET, "admin-reauth").toString("hex");
    const d = await verifyJwtHS256(String(proof), reauthKey);
    if (d.purpose !== "admin_reauth" || d.uid !== user.uid || d.sid !== user.jti) {
      throw new Error("proof mismatch");
    }
    await next();
  } catch {
    return c.json({ error: "Password confirmation expired. Please confirm your password again." }, 403);
  }
}

export async function gateMockElectionToggle(c, next) {
  const body = c.get("parsedBody") || (await c.req.json().catch(() => ({})));
  c.set("parsedBody", body);
  if (body && typeof body.isMockElection === "boolean") {
    return requireSuperReauth(c, next);
  }
  await next();
}

export async function verifyCSRF(c, next) {
  const user = c.get("user");
  const csrf = c.req.header("x-csrf-token") || "";
  if (!csrf || !user?.csrfToken || !timingSafeEqualString(csrf, user.csrfToken)) {
    return c.json({ error: "Invalid CSRF token" }, 403);
  }
  await next();
}

export async function requireAdminKey(c, next) {
  const user = c.get("user");
  const key = c.req.header("x-admin-key") || "";
  const isKeyValid = key && c.env.ADMIN_KEY && timingSafeEqualString(String(key), String(c.env.ADMIN_KEY));
  const isSuper = String(user?.role || "").toLowerCase() === "superadmin" || user?.admin === true;
  if (!isKeyValid && !isSuper) {
    await logSecurityEvent(c, "ADMIN_KEY_FAILED", { hasKey: !!key, path: c.req.path });
    return c.json({ error: "Forbidden: Invalid admin key or insufficient role privileges." }, 403);
  }
  await next();
}

function originOf(val) {
  if (!val) return null;
  try { return new URL(val).origin; } catch { return null; }
}

export async function requireAIService(c, next) {
  const key = c.req.header("x-ai-service-key") || "";
  if (!key || !c.env.AI_SERVICE_KEY || !timingSafeEqualString(String(key), String(c.env.AI_SERVICE_KEY))) {
    return c.json({ error: "Invalid or missing AI Service key" }, 401);
  }
  const rawOrigins = c.env.ALLOWED_AI_ORIGINS || c.env.ALLOWED_ORIGINS || "";
  const allowedSet = new Set(
    String(rawOrigins).split(",").map((o) => originOf(o.trim())).filter(Boolean)
  );
  const reqOrigin = originOf(c.req.header("origin")) || originOf(c.req.header("referer"));
  if (c.env.NODE_ENV === "production" && allowedSet.size > 0 && (!reqOrigin || !allowedSet.has(reqOrigin))) {
    return c.json({ error: "Forbidden: Invalid origin" }, 403);
  }
  c.set("user", { uid: "AI_SERVICE", role: "ai_service", isAIService: true });
  await next();
}

export async function isAdminRequest(c) {
  try {
    const bearer = (c.req.header("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
    const token = bearer || getCookie(c, "__session") || "";
    if (!token) return false;
    const d = await verifyJwtHS256(token, c.env.JWT_SECRET);
    if (!d.jti || (await isJtiRevoked(c.env, d.jti))) return false;
    return d.role === "admin" || d.role === "superadmin" || d.admin === true;
  } catch {
    return false;
  }
}

const rlMem = new Map();

export async function checkRateLimitKV(env, key, maxHits, windowSeconds) {
  const now = Date.now();
  const bucket = Math.floor(now / (windowSeconds * 1000));
  const k = `rl:${key}:${bucket}`;

  let entry = rlMem.get(k);
  if (!entry) {
    // Cleanup stale entries occasionally to bound memory
    if (rlMem.size > 5000) {
      for (const [ek, ev] of rlMem.entries()) {
        if (ev.expiresAt <= now) rlMem.delete(ek);
      }
    }
    let blockedInKv = false;
    if (env.EBOTO_CACHE) {
      const kvVal = await env.EBOTO_CACHE.get(k).catch(() => null);
      if (kvVal === "blocked") blockedInKv = true;
    }
    entry = { count: blockedInKv ? maxHits : 0, kvStruck: blockedInKv, expiresAt: (bucket + 1) * windowSeconds * 1000 };
    rlMem.set(k, entry);
  }

  if (entry.count >= maxHits) {
    if (!entry.kvStruck && env.EBOTO_CACHE) {
      entry.kvStruck = true;
      await env.EBOTO_CACHE.put(k, "blocked", { expirationTtl: Math.max(60, windowSeconds) }).catch(() => {});
    }
    return { limited: true, count: entry.count };
  }

  entry.count += 1;
  if (entry.count >= maxHits && !entry.kvStruck && env.EBOTO_CACHE) {
    entry.kvStruck = true;
    await env.EBOTO_CACHE.put(k, "blocked", { expirationTtl: Math.max(60, windowSeconds) }).catch(() => {});
  }
  return { limited: false, count: entry.count };
}

export async function logAdminAction(c, action, meta = {}) {
  try {
    const u = c.get("user") || {};
    await firestoreAdd(c.env, "admin_audit", {
      action: String(action || "UNKNOWN"),
      adminId: u.uid || null,
      adminEmail: u.email || null,
      path: c.req.path,
      method: c.req.method,
      ip: getClientIp(c),
      userAgent: c.req.header("user-agent") || null,
      meta: meta && typeof meta === "object" ? meta : { value: meta },
      createdAtMs: Date.now()
    });
  } catch {}
}

export async function logSecurityEvent(c, type, meta = {}) {
  try {
    await firestoreAdd(c.env, "security_logs", {
      type,
      ip: getClientIp(c),
      userAgent: c.req.header("user-agent") || "Unknown",
      timestampMs: Date.now(),
      meta: meta && typeof meta === "object" ? meta : { value: meta }
    });
  } catch {}
}
