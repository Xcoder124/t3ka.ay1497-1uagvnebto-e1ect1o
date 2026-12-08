import { getCookie } from "hono/cookie";
import { firestoreAdd, firestoreGet, firestoreSet, verifyJwtHS256 } from "../lib/firebase.js";
import { timingSafeEqualString } from "../lib/crypto.js";

const PORTAL_ROLES = ["admin", "superadmin", "election_officer", "adviser", "advisor", "encoder"];

export function getClientIp(c) {
  return c.req.header("cf-connecting-ip") || c.req.header("x-forwarded-for")?.split(",")[0]?.trim() || "Unknown";
}

export async function isJtiRevoked(env, jti) {
  if (!jti) return false;
  if (env.EBOTO_CACHE) {
    const kv = await env.EBOTO_CACHE.get(`revoked_jti:${jti}`);
    if (kv) return true;
  }
  const doc = await firestoreGet(env, `revoked_jtis/${encodeURIComponent(jti)}`);
  return !!doc;
}

export async function revokeJti(env, jti) {
  if (!jti) return;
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
    const ok =
      userRole === role ||
      (role === "admin" && (userRole === "superadmin" || user?.admin === true)) ||
      (role === "portal_staff" && PORTAL_ROLES.includes(userRole));
    if (!user || !ok) return c.json({ error: "Forbidden: Insufficient privileges" }, 403);
    await next();
  };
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
  if (!isKeyValid && !isSuper) return c.json({ error: "Forbidden: Invalid admin key or insufficient role privileges." }, 403);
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
  } catch { return false; }
}

export async function checkRateLimitKV(env, key, maxHits, windowSeconds) {
  if (!env.EBOTO_CACHE) return { limited: false };
  const k = `rl:${key}`;
  const cur = Number((await env.EBOTO_CACHE.get(k)) || 0);
  if (cur >= maxHits) return { limited: true, count: cur };
  await env.EBOTO_CACHE.put(k, String(cur + 1), { expirationTtl: windowSeconds });
  return { limited: false, count: cur + 1 };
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
      meta,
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
      meta
    });
  } catch {}
}
