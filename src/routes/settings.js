import crypto from "node:crypto";
import { firestoreGet, firestoreList, firestoreSet, rtdbGet, rtdbUpdate } from "../lib/firebase.js";
import { sanitizeInput } from "../lib/crypto.js";
import * as ElectionMgmt from "../lib/election-management.js";
import { logAdminAction, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

export async function getUnifiedConfig(env) {
  const [statusDoc, configDoc, rtdbStatus] = await Promise.all([
    firestoreGet(env, "settings/electionStatus"),
    firestoreGet(env, "settings/config"),
    rtdbGet(env, "status").catch(() => ({}))
  ]);
  return ElectionMgmt.migrateLegacyConfig({
    electionStatusDoc: statusDoc || {},
    configDoc: configDoc || {},
    rtdbStatus: rtdbStatus || {}
  });
}

export function registerSettingsRoutes(app) {
  app.get("/settings", async (c) => {
    const [unified, strictProtocols] = await Promise.all([
      getUnifiedConfig(c.env),
      firestoreGet(c.env, "settings/strictProtocols")
    ]);
    const nowMs = Date.now();
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(unified, nowMs);
    c.header("Cache-Control", "no-store");
    return c.json({
      configVersion: unified.configVersion,
      electionId: unified.electionId,
      timezone: unified.timezone,
      serverTimeMs: nowMs,
      isLive: unified.operational.isLive,
      isPaused: unified.operational.isPaused,
      isQueue: unified.operational.isQueue,
      isMockElection: unified.operational.isMockElection,
      activeGrade: unified.operational.activeGrade,
      gradeSessions: unified.operational.gradeSessions,
      votingTimeLimitMinutes: unified.operational.votingTimeLimitMinutes,
      voterTimeoutMinutes: unified.operational.votingTimeLimitMinutes,
      schedule: unified.schedule,
      lifecycle,
      strictProtocols: strictProtocols || { maxDevices: 30 }
    });
  });

  app.get("/admin/election/state", requireAuth, requireRole("admin"), async (c) => {
    const [config, inst, sessions] = await Promise.all([
      getUnifiedConfig(c.env),
      firestoreGet(c.env, "settings/institutionProfile"),
      rtdbGet(c.env, "activeSessions").catch(() => ({}))
    ]);
    const nowMs = Date.now();
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(config, nowMs);
    return c.json({
      success: true,
      serverTimeMs: nowMs,
      activeSessionCount: sessions ? Object.keys(sessions).length : 0,
      config,
      lifecycle,
      institutionProfile: inst || {}
    });
  });

  app.get("/admin/settings/institution", requireAuth, requireRole("admin"), async (c) => {
    const doc = await firestoreGet(c.env, "settings/institutionProfile");
    return c.json({ success: true, ...(doc || {}) });
  });

  app.post("/admin/settings/institution", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const current = (await firestoreGet(c.env, "settings/institutionProfile")) || {};
    const u = c.get("user");
    const next = {
      profile: { ...(current.profile || {}), ...(body.profile || {}) },
      branding: { ...(current.branding || {}), ...(body.branding || {}) },
      organizations: Array.isArray(body.organizations) ? body.organizations : (current.organizations || []),
      setupWizard: body.setupWizard ? { ...(current.setupWizard || {}), ...body.setupWizard } : (current.setupWizard || null),
      updatedAt: new Date().toISOString(),
      updatedBy: u?.email || u?.uid || "admin"
    };
    await firestoreSet(c.env, "settings/institutionProfile", next);
    await logAdminAction(c, "UPDATE_INSTITUTION_PROFILE", { schoolName: next.profile?.schoolName });
    return c.json({ success: true, ...next });
  });

  app.post("/admin/settings/session", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const current = await getUnifiedConfig(c.env);
    if (body.expectedConfigVersion != null && Number(body.expectedConfigVersion) !== current.configVersion) {
      return c.json({ error: "Configuration was modified by another administrator.", code: "STALE_CONFIG", currentVersion: current.configVersion }, 409);
    }
    const sessions = await rtdbGet(c.env, "activeSessions").catch(() => ({}));
    const activeSessionCount = sessions ? Object.keys(sessions).length : 0;
    const check = ElectionMgmt.validateOperationalUpdate(current, body, { activeSessionCount, nowMs: Date.now() });
    if (!check.ok) return c.json({ error: Object.values(check.errors)[0], errors: check.errors }, 400);

    const nextVersion = current.configVersion + 1;
    const nextConfig = { ...current, operational: check.nextOperational, configVersion: nextVersion };
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(nextConfig, Date.now());
    const u = c.get("user");

    await Promise.all([
      firestoreSet(c.env, "settings/electionStatus", {
        configVersion: nextVersion,
        electionId: nextConfig.electionId,
        timezone: nextConfig.timezone,
        isPaused: nextConfig.operational.isPaused === true,
        activeGrade: nextConfig.operational.activeGrade,
        gradeSessions: nextConfig.operational.gradeSessions,
        votingTimeLimitMinutes: nextConfig.operational.votingTimeLimitMinutes,
        schedule: nextConfig.schedule,
        updatedBy: u?.email || "admin"
      }),
      rtdbUpdate(c.env, "status", {
        isLive: nextConfig.operational.isLive === true,
        isPaused: nextConfig.operational.isPaused === true,
        isQueue: nextConfig.operational.isQueue === true,
        isMockElection: nextConfig.operational.isMockElection === true,
        lifecycleState: lifecycle.state,
        configVersion: nextVersion
      })
    ]);
    await logAdminAction(c, "SET_ELECTION_OPERATIONAL_STATE", { reason: sanitizeInput(body.reason || "") });
    return c.json({ success: true, configVersion: nextVersion, operational: nextConfig.operational, lifecycle, ...nextConfig.operational });
  });

  app.post("/admin/settings/schedule", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const current = await getUnifiedConfig(c.env);
    if (body.expectedConfigVersion != null && Number(body.expectedConfigVersion) !== current.configVersion) {
      return c.json({ error: "Configuration was modified by another administrator.", code: "STALE_CONFIG", currentVersion: current.configVersion }, 409);
    }
    const check = ElectionMgmt.validateScheduleUpdate(current, { registration: body.registration, voting: body.voting }, Date.now());
    if (!check.ok) return c.json({ error: Object.values(check.errors)[0], errors: check.errors }, 400);

    const nextVersion = current.configVersion + 1;
    const nextConfig = { ...current, schedule: check.nextSchedule, configVersion: nextVersion };
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(nextConfig, Date.now());
    await firestoreSet(c.env, "settings/electionStatus", { configVersion: nextVersion, schedule: nextConfig.schedule });
    await logAdminAction(c, "UPDATE_ELECTION_SCHEDULE", { reason: sanitizeInput(body.reason || "") });
    return c.json({ success: true, configVersion: nextVersion, schedule: nextConfig.schedule, lifecycle });
  });

  app.get("/admin/election/audit", requireAuth, requireRole("admin"), async (c) => {
    const logs = await firestoreList(c.env, "admin_audit");
    logs.sort((a, b) => Number(b.createdAtMs || 0) - Number(a.createdAtMs || 0));
    return c.json({ success: true, logs: logs.slice(0, 30) });
  });

  app.post("/admin/strict-protocols/settings", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const { maxDevices } = await c.req.json().catch(() => ({}));
    const n = Math.floor(Number(maxDevices));
    if (!Number.isFinite(n) || n < 1 || n > 60) return c.json({ error: "Maximum devices must be between 1 and 60." }, 400);
    await firestoreSet(c.env, "settings/strictProtocols", { maxDevices: n });
    await logAdminAction(c, "UPDATE_STRICT_PROTOCOLS", { maxDevices: n });
    return c.json({ success: true, maxDevices: n });
  });

  app.get("/assisted-device/status", (c) => c.json({ active: false }));
}
