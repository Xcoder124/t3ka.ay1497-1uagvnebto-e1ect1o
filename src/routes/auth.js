import crypto from "node:crypto";
import { setCookie, deleteCookie, getCookie } from "hono/cookie";
import {
  firebaseCreateUser,
  firebaseDeleteUser,
  firebaseListUsers,
  firebaseSetCustomClaims,
  firestoreGet,
  firestoreSet,
  rtdbRemove,
  signJwtHS256,
  verifyFirebaseIdToken,
  verifyJwtHS256
} from "../lib/firebase.js";
import { deriveSubkey, sanitizeInput, sendEmailViaEmailJS, timingSafeEqualString, verifyCaptcha } from "../lib/crypto.js";
import { checkRateLimitKV, getClientIp, logAdminAction, logSecurityEvent, requireAuth, requireRole, revokeJti, verifyCSRF } from "../middleware/auth.js";

const PORTAL_ROLES = ["admin", "superadmin", "election_officer", "adviser", "advisor", "encoder"];
const ASSIGNABLE_ROLES = ["admin", "superadmin", "election_officer"];

export function registerAuthRoutes(app) {
  app.get("/api/firebase-config", (c) => {
    const pid = c.env.FIREBASE_PROJECT_ID || "";
    return c.json({
      projectId: pid,
      apiKey: c.env.FIREBASE_API_KEY || "",
      authDomain: `${pid}.firebaseapp.com`,
      databaseURL: c.env.FIREBASE_DATABASE_URL || `https://${pid}-default-rtdb.asia-southeast1.firebasedatabase.app`
    });
  });

  app.post("/admin/login", async (c) => {
    const rl = await checkRateLimitKV(c.env, `admlogin:${getClientIp(c)}`, 10, 900);
    if (rl.limited) return c.json({ error: "Too many login attempts. Please try again later." }, 429);

    const { idToken, captchaToken } = await c.req.json().catch(() => ({}));
    if (!captchaToken) return c.json({ error: "Complete security verification first" }, 400);
    if (!(await verifyCaptcha(c.env, captchaToken))) return c.json({ error: "Security verification failed" }, 403);
    if (!idToken) return c.json({ error: "Authentication token required." }, 400);

    let decoded;
    try {
      decoded = await verifyFirebaseIdToken(c.env, idToken);
    } catch (err) {
      await logSecurityEvent(c, "ADMIN_LOGIN_FAILED", { reason: err.message });
      return c.json({ error: "Invalid credentials." }, 401);
    }
    if (decoded.disabled) return c.json({ error: "Account disabled." }, 403);

    const email = (decoded.email || "").trim().toLowerCase();
    let role = decoded.role || (decoded.admin === true ? "admin" : null);
    if (!role) {
      const admDoc = await firestoreGet(c.env, `admins/${decoded.uid}`);
      if (admDoc) role = admDoc.role || "admin";
    }
    if (!role && c.env.ADMIN_EMAIL) {
      const allowed = String(c.env.ADMIN_EMAIL).split(",").map((e) => e.trim().toLowerCase()).filter(Boolean);
      if (allowed.includes(email)) role = "admin";
    }
    if (!role || !PORTAL_ROLES.includes(String(role).toLowerCase())) {
      await logSecurityEvent(c, "UNAUTHORIZED_ADMIN_LOGIN", { uid: decoded.uid, email });
      return c.json({ error: "Forbidden: Account does not have an administrative role assigned." }, 403);
    }

    const jti = crypto.randomBytes(16).toString("hex");
    const csrfToken = crypto.randomBytes(32).toString("hex");
    const token = await signJwtHS256({ uid: decoded.uid, email: decoded.email, role, canScanQr: true, jti, csrfToken }, c.env.JWT_SECRET, 7200);

    setCookie(c, "__session", token, { httpOnly: true, secure: true, sameSite: "None", path: "/", maxAge: 7200 });
    await logSecurityEvent(c, "ADMIN_LOGIN_SUCCESS", { email: decoded.email, uid: decoded.uid });
    return c.json({
      success: true,
      role,
      canScanQr: true,
      csrfToken,
      ...(c.env.ADMIN_TOKEN_IN_BODY === "true" ? { token } : {})
    });
  });

  app.get("/admin/verify", requireAuth, requireRole("portal_staff"), (c) => {
    const u = c.get("user");
    return c.json({
      success: true,
      role: u.role,
      canScanQr: true,
      csrfToken: u.csrfToken,
      user: { email: u.email, uid: u.uid, role: u.role, canScanQr: true }
    });
  });

  app.post("/admin/verify-key", requireAuth, requireRole("admin"), async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const key = body.key || c.req.header("x-admin-key") || "";
    const u = c.get("user");
    const isKeyValid = key && c.env.ADMIN_KEY && timingSafeEqualString(String(key), String(c.env.ADMIN_KEY));
    if (isKeyValid || String(u?.role || "").toLowerCase() === "superadmin") {
      return c.json({ success: true, verified: true });
    }
    return c.json({ success: false, error: "Invalid administrator key." }, 403);
  });

  app.post("/admin/reauth", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const u = c.get("user");
    if (String(u?.role || "").toLowerCase() !== "superadmin") {
      return c.json({ success: false, error: "Only Super Admins can perform this action." }, 403);
    }
    const { idToken } = await c.req.json().catch(() => ({}));
    if (!idToken) return c.json({ success: false, error: "Password confirmation failed." }, 400);
    let decoded;
    try { decoded = await verifyFirebaseIdToken(c.env, idToken); } catch {
      return c.json({ success: false, error: "Password confirmation failed. Please try again." }, 400);
    }
    if (decoded.uid !== u.uid) {
      return c.json({ success: false, error: "Password confirmation was not accepted for this account." }, 403);
    }
    const reauthKey = deriveSubkey(c.env.JWT_SECRET, "admin-reauth").toString("hex");
    const reauthToken = await signJwtHS256({ purpose: "admin_reauth", uid: u.uid, sid: u.jti }, reauthKey, 120);
    return c.json({ success: true, reauthToken, expiresIn: 120 });
  });

  app.post("/logout", async (c) => {
    const bearer = (c.req.header("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
    const token = bearer || getCookie(c, "__session") || "";
    if (token) {
      try {
        const d = await verifyJwtHS256(token, c.env.JWT_SECRET);
        if (d?.jti) await revokeJti(c.env, d.jti);
        if (d?.uid) await rtdbRemove(c.env, `activeSessions/${d.uid}`).catch(() => {});
      } catch {}
    }
    deleteCookie(c, "__session", { path: "/" });
    return c.json({ success: true });
  });

  app.post("/admin/logout", requireAuth, async (c) => {
    const u = c.get("user");
    if (u?.jti) await revokeJti(c.env, u.jti);
    deleteCookie(c, "__session", { path: "/" });
    return c.json({ success: true });
  });

  app.get("/admin/users", requireAuth, requireRole("admin"), async (c) => {
    const users = await firebaseListUsers(c.env, 100);
    return c.json({ users: users.filter((u) => u.email && (u.customClaims?.admin === true || u.customClaims?.role)) });
  });

  app.post("/admin/users/create", requireAuth, requireRole("superadmin"), verifyCSRF, async (c) => {
    const { email, password, role } = await c.req.json().catch(() => ({}));
    if (!email || !password) return c.json({ error: "Email and password are required." }, 400);
    if (role && !ASSIGNABLE_ROLES.includes(role)) return c.json({ error: "Invalid role." }, 400);
    const created = await firebaseCreateUser(c.env, { email, password });
    await firebaseSetCustomClaims(c.env, created.uid, { role: role || "admin", admin: role === "admin" || role === "superadmin" });
    await logAdminAction(c, "CREATE_ADMIN_USER", { email, role });
    return c.json({ success: true, uid: created.uid });
  });

  app.post("/admin/users/set-role", requireAuth, requireRole("superadmin"), verifyCSRF, async (c) => {
    const { uid, role } = await c.req.json().catch(() => ({}));
    const u = c.get("user");
    if (!uid) return c.json({ error: "User UID is required." }, 400);
    if (uid === u.uid) return c.json({ error: "You cannot change your own role." }, 400);
    if (role !== "revoke" && !ASSIGNABLE_ROLES.includes(role)) return c.json({ error: "Invalid role." }, 400);
    await firebaseSetCustomClaims(c.env, uid, role === "revoke" ? {} : { role, admin: role === "admin" || role === "superadmin" });
    await logAdminAction(c, "UPDATE_USER_ROLE", { uid, role });
    return c.json({ success: true });
  });

  app.post("/admin/users/delete", requireAuth, requireRole("superadmin"), verifyCSRF, async (c) => {
    const { uid } = await c.req.json().catch(() => ({}));
    const u = c.get("user");
    if (!uid) return c.json({ error: "User UID is required." }, 400);
    if (uid === u.uid) return c.json({ error: "You cannot delete your own account." }, 400);
    await firebaseDeleteUser(c.env, uid);
    await logAdminAction(c, "DELETE_ADMIN_USER", { uid });
    return c.json({ success: true });
  });

  app.get("/invite/verify", async (c) => {
    const rawToken = sanitizeInput(c.req.query("token") || "");
    if (!rawToken || rawToken.length < 32) return c.json({ valid: false, error: "Missing or malformed invitation token." }, 400);
    const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
    const data = await firestoreGet(c.env, `admin_invitations/${tokenHash}`);
    if (!data) return c.json({ valid: false, error: "This invitation link is invalid." }, 404);
    if (data.used === true || data.status === "ACCEPTED") return c.json({ valid: false, error: "Invitation already used." }, 410);
    const expMs = new Date(data.expiresAt || 0).getTime();
    if (!expMs || Date.now() > expMs) return c.json({ valid: false, error: "Invitation expired." }, 410);
    return c.json({ valid: true, name: data.name || "", email: data.email || "", role: data.role || "admin", schoolName: data.schoolName || "", organization: data.organization || "", expiresAt: new Date(expMs).toISOString() });
  });
}
