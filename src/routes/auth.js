import crypto from "node:crypto";
import { setCookie, deleteCookie, getCookie } from "hono/cookie";
import {
  buildSetWrite,
  firebaseCreateUser,
  firebaseDeleteUser,
  firebaseGetUserByEmail,
  firebaseListUsers,
  firebaseSetCustomClaims,
  firebaseUpdateUser,
  firestoreCommit,
  firestoreGet,
  rtdbRemove,
  signJwtHS256,
  verifyFirebaseIdToken,
  verifyJwtHS256
} from "../lib/firebase.js";
import { deriveSubkey, sanitizeInput, sendEmailViaEmailJS, timingSafeEqualString, toMillis, verifyCaptcha } from "../lib/crypto.js";
import {
  checkRateLimitKV,
  getClientIp,
  isRoleAssignedToQrScanner,
  logAdminAction,
  logSecurityEvent,
  requireAuth,
  requireRole,
  revokeJti,
  verifyCSRF
} from "../middleware/auth.js";

const PORTAL_ROLES = ["admin", "superadmin", "election_officer", "adviser", "advisor", "encoder"];
const ASSIGNABLE_ROLES = ["admin", "superadmin", "election_officer"];

function formatRoleLabel(role) {
  if (role === "superadmin") return "Super Administrator";
  if (role === "election_officer") return "Encoder";
  return "Election Administrator";
}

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
    const rl = await checkRateLimitKV(c.env, `admlogin:${getClientIp(c)}`, 5, 900);
    if (rl.limited) return c.json({ error: "Too many login attempts. Please try again later." }, 429);

    const { idToken, captchaToken } = await c.req.json().catch(() => ({}));
    if (!c.req.header("user-agent")) return c.text("", 403);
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
      await logSecurityEvent(c, "UNAUTHORIZED_ADMIN_LOGIN", { uid: decoded.uid, email, role: role || "none" });
      return c.json({ error: "Forbidden: Account does not have an administrative role assigned in Firebase." }, 403);
    }

    const jti = crypto.randomBytes(16).toString("hex");
    const csrfToken = crypto.randomBytes(32).toString("hex");
    const canScanQr = isRoleAssignedToQrScanner(role, decoded.qrScanAssigned);
    const token = await signJwtHS256(
      {
        uid: decoded.uid,
        email: decoded.email,
        role,
        canScanQr,
        roleExpiresAt: decoded.roleExpiresAt || null,
        jti,
        csrfToken
      },
      c.env.JWT_SECRET,
      7200
    );

    setCookie(c, "__session", token, { httpOnly: true, secure: true, sameSite: "None", path: "/", maxAge: 7200 });
    await logSecurityEvent(c, "ADMIN_LOGIN_SUCCESS", { email: decoded.email, uid: decoded.uid });
    return c.json({
      success: true,
      role,
      canScanQr,
      csrfToken,
      ...(c.env.ADMIN_TOKEN_IN_BODY === "true" ? { token } : {})
    });
  });

  app.get("/admin/verify", requireAuth, requireRole("portal_staff"), (c) => {
    const u = c.get("user");
    const canScanQr = isRoleAssignedToQrScanner(u.role, u.canScanQr);
    return c.json({
      success: true,
      role: u.role,
      canScanQr,
      csrfToken: u.csrfToken,
      user: { email: u.email, uid: u.uid, role: u.role, canScanQr }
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
    const rl = await checkRateLimitKV(c.env, `reauth:${getClientIp(c)}`, 10, 900);
    if (rl.limited) return c.json({ success: false, error: "Too many failed confirmations. Try again later." }, 429);

    const { idToken } = await c.req.json().catch(() => ({}));
    if (!idToken || typeof idToken !== "string") {
      return c.json({ success: false, error: "Password confirmation failed." }, 400);
    }
    let decoded;
    try {
      decoded = await verifyFirebaseIdToken(c.env, idToken);
    } catch (err) {
      await logSecurityEvent(c, "ADMIN_REAUTH_FAILED", { reason: "invalid_id_token", error: err.message });
      return c.json({ success: false, error: "Password confirmation failed. Please try again." }, 400);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const isSamePerson = decoded.uid === u.uid;
    const usedPassword = decoded.firebase?.sign_in_provider === "password";
    const isFresh = typeof decoded.auth_time === "number" && (nowSec - decoded.auth_time) <= 180;

    if (!isSamePerson || !usedPassword || !isFresh) {
      await logSecurityEvent(c, "ADMIN_REAUTH_FAILED", { uid: u.uid, isSamePerson, usedPassword, isFresh });
      return c.json({ success: false, error: "Password confirmation was not accepted for this account." }, 403);
    }

    const reauthKey = deriveSubkey(c.env.JWT_SECRET, "admin-reauth").toString("hex");
    const reauthToken = await signJwtHS256({ purpose: "admin_reauth", uid: u.uid, sid: u.jti }, reauthKey, 120);
    await logSecurityEvent(c, "ADMIN_REAUTH_SUCCESS", { uid: u.uid, email: u.email });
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
    deleteCookie(c, "__session", { path: "/", secure: true, sameSite: "None" });
    return c.json({ success: true });
  });

  app.post("/admin/logout", requireAuth, async (c) => {
    const u = c.get("user");
    if (u?.jti) await revokeJti(c.env, u.jti);
    deleteCookie(c, "__session", { path: "/", secure: true, sameSite: "None" });
    return c.json({ success: true });
  });

  app.get("/admin/users", requireAuth, requireRole("admin"), async (c) => {
    const users = await firebaseListUsers(c.env, 100);
    return c.json({ users: users.filter((u) => u.email && (u.customClaims?.admin === true || u.customClaims?.role)) });
  });

  app.post("/admin/users/invite-batch", requireAuth, requireRole("superadmin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const list = Array.isArray(body.invitations) ? body.invitations : [];
    if (list.length === 0) return c.json({ error: "Provide at least 1 admin invitation." }, 400);
    if (list.length > 10) return c.json({ error: "Maximum of 10 invitations per batch." }, 400);

    const roleMap = {
      superadmin: "superadmin",
      "super admin": "superadmin",
      admin: "admin",
      "election admin": "admin",
      election_officer: "election_officer",
      "election officer": "election_officer",
      encoder: "election_officer"
    };

    const seenEmails = new Set();
    const cleaned = [];
    for (let i = 0; i < list.length; i++) {
      const item = list[i] || {};
      const name = sanitizeInput(String(item.name || "")).trim();
      const email = String(item.email || "").trim().toLowerCase();
      const role = roleMap[String(item.role || "admin").trim().toLowerCase()];
      if (name.length < 2) return c.json({ error: `Row ${i + 1}: Name must be at least 2 characters.` }, 400);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return c.json({ error: `Row ${i + 1}: Invalid email address.` }, 400);
      if (!role || !ASSIGNABLE_ROLES.includes(role)) return c.json({ error: `Row ${i + 1}: Invalid role.` }, 400);
      if (seenEmails.has(email)) return c.json({ error: `Duplicate email in batch: ${email}` }, 400);
      seenEmails.add(email);
      cleaned.push({ name, email, role });
    }

    const instInfo = await firestoreGet(c.env, "settings/institutionProfile").catch(() => null);
    const origin = c.req.header("origin") || new URL(c.req.url).origin;
    const u = c.get("user");
    const results = [];
    let createdCount = 0;
    let skippedCount = 0;

    for (const inv of cleaned) {
      try {
        const existing = await firebaseGetUserByEmail(c.env, inv.email);
        if (existing) {
          skippedCount++;
          results.push({ email: inv.email, name: inv.name, role: inv.role, status: "already_exists" });
          continue;
        }
        const rawToken = crypto.randomBytes(32).toString("hex");
        const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
        const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
        const inviteUrl = `${origin}/accept-invite.html?token=${encodeURIComponent(rawToken)}`;

        await firestoreCommit(c.env, [
          buildSetWrite(c.env, `admin_invitations/${tokenHash}`, {
            uid: null,
            name: inv.name,
            email: inv.email,
            role: inv.role,
            schoolName: instInfo?.profile?.schoolName || "",
            organization: instInfo?.profile?.orgName || "",
            tokenHash,
            status: "PENDING",
            used: false,
            expiresAt: expiresAt.toISOString(),
            invitedBy: u?.email || u?.uid || "superadmin",
            createdAtMs: Date.now()
          }, { merge: false, currentDocument: { exists: false } })
        ]);

        let emailSent = false;
        try {
          const curYear = String(new Date().getFullYear());
          const orgLabel = instInfo?.profile?.orgName || instInfo?.profile?.schoolName || "E-Boto";
          const mailRes = await sendEmailViaEmailJS(
            c.env,
            {
              year: curYear,
              fullName: inv.name,
              email: inv.email,
              to_email: inv.email,
              role: formatRoleLabel(inv.role),
              organization: orgLabel,
              expiration_timer: "30 minutes from the time this email was sent",
              INVITATION_TOKEN: rawToken,
              invite_url: inviteUrl
            },
            c.env.EMAILJS_INVITE_TEMPLATE_ID || c.env.EMAILJS_TEMPLATE_ID
          );
          emailSent = mailRes.sent === true;
        } catch {}

        createdCount++;
        results.push({ email: inv.email, name: inv.name, role: inv.role, status: "created", emailSent, expiresAt: expiresAt.toISOString() });
      } catch (rowErr) {
        skippedCount++;
        results.push({ email: inv.email, name: inv.name, role: inv.role, status: "error", error: rowErr.message });
      }
    }

    await logAdminAction(c, "BATCH_INVITE_ADMINS", { createdCount, skippedCount, emails: cleaned.map((x) => x.email) });
    return c.json({ success: true, createdCount, skippedCount, results });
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

  app.get("/invite/accept", (c) => {
    const t = String(c.req.query("token") || "").trim();
    return c.redirect("/accept-invite.html" + (t ? `?token=${encodeURIComponent(t)}` : ""));
  });

  app.get("/invite/verify", async (c) => {
    const rawToken = sanitizeInput(c.req.query("token") || "");
    if (!rawToken || rawToken.length < 32) return c.json({ valid: false, code: "INVALID_TOKEN", error: "Missing or malformed invitation token." }, 400);
    const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
    const data = await firestoreGet(c.env, `admin_invitations/${tokenHash}`);
    if (!data) return c.json({ valid: false, code: "NOT_FOUND", error: "This invitation link is invalid or does not exist." }, 404);
    if (data.used === true || data.status === "ACCEPTED") return c.json({ valid: false, code: "ALREADY_USED", error: "This one-time invitation link has already been used." }, 410);
    const expMs = toMillis(data.expiresAt || data.expiresAtMs);
    if (!expMs || Date.now() > expMs) return c.json({ valid: false, code: "EXPIRED", error: "This invitation link has expired. Ask a Super Admin to send a new invitation." }, 410);
    c.header("Cache-Control", "no-store");
    return c.json({
      valid: true,
      name: data.name || "",
      email: data.email || "",
      role: data.role || "admin",
      schoolName: data.schoolName || "",
      organization: data.organization || "",
      expiresAt: new Date(expMs).toISOString()
    });
  });

  app.post("/invite/accept", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const rawToken = String(body.token || "").trim();
    const password = String(body.password || "");
    const captchaToken = String(body.captchaToken || "").trim();
    if (!rawToken || rawToken.length < 32) return c.json({ error: "Missing or malformed invitation token." }, 400);
    if (password.length < 8) return c.json({ error: "Password must be at least 8 characters long." }, 400);
    if (!captchaToken || !(await verifyCaptcha(c.env, captchaToken))) {
      return c.json({ error: "Please complete the Cloudflare verification challenge." }, 400);
    }

    const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
    const invData = await firestoreGet(c.env, `admin_invitations/${tokenHash}`);
    if (!invData) return c.json({ error: "This invitation link is invalid." }, 404);
    if (invData.used === true || invData.status === "ACCEPTED") {
      return c.json({ error: "This one-time invitation link has already been used." }, 410);
    }
    const expMs = toMillis(invData.expiresAt || invData.expiresAtMs);
    if (!expMs || Date.now() > expMs) return c.json({ error: "This invitation link has expired." }, 410);

    // Optimistic concurrency lock via Firestore updateTime precondition
    try {
      await firestoreCommit(c.env, [
        buildSetWrite(
          c.env,
          `admin_invitations/${tokenHash}`,
          { used: true, status: "ACCEPTED", usedAtMs: Date.now(), usedIp: getClientIp(c) },
          { merge: true, currentDocument: invData._updateTime ? { updateTime: invData._updateTime } : { exists: true } }
        )
      ]);
    } catch {
      return c.json({ error: "This one-time invitation link has already been used." }, 410);
    }

    let userRecord = await firebaseGetUserByEmail(c.env, invData.email);
    if (userRecord) {
      await firebaseUpdateUser(c.env, userRecord.uid, {
        password,
        emailVerified: true,
        displayName: invData.name || userRecord.displayName || undefined
      });
    } else {
      userRecord = await firebaseCreateUser(c.env, {
        email: invData.email,
        password,
        displayName: invData.name || undefined
      });
    }

    const roleExpiresAt = Date.now() + 365 * 24 * 60 * 60 * 1000;
    await firebaseSetCustomClaims(c.env, userRecord.uid, {
      role: invData.role || "admin",
      admin: invData.role === "admin" || invData.role === "superadmin",
      roleExpiresAt
    });

    await firestoreCommit(c.env, [
      buildSetWrite(c.env, `admin_invitations/${tokenHash}`, { uid: userRecord.uid, roleExpiresAtMs: roleExpiresAt }, { merge: true })
    ]).catch(() => {});

    const origin = c.req.header("origin") || new URL(c.req.url).origin;
    let emailResult = { sent: false };
    try {
      emailResult = await sendEmailViaEmailJS(
        c.env,
        {
          to_email: invData.email,
          to_name: invData.name || "Administrator",
          assigned_role: formatRoleLabel(invData.role),
          organization: invData.organization || "",
          school_name: invData.schoolName || "",
          login_url: `${origin}/admin-1%20copy.html`,
          subject: "Your E-Boto Administrator Account is Active",
          message: `Your administrator account (${invData.email}) is now active as ${formatRoleLabel(invData.role)}.`
        },
        c.env.EMAILJS_WELCOME_TEMPLATE_ID || c.env.EMAILJS_TEMPLATE_ID
      );
    } catch {}

    await logAdminAction(c, "ACCEPT_ADMIN_INVITE", { uid: userRecord.uid, email: invData.email, role: invData.role, emailSent: emailResult.sent === true });
    return c.json({ success: true, uid: userRecord.uid, email: invData.email, role: invData.role, emailSent: emailResult.sent === true });
  });
}
