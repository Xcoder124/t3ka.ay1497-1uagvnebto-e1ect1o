import { firestoreGet, firestoreRunQuery, firestoreSet, rtdbGet, rtdbUpdate } from "../lib/firebase.js";
import { sanitizeInput, toMillis } from "../lib/crypto.js";
import * as ElectionMgmt from "../lib/election-management.js";
import { invalidateCache, memo } from "../lib/cache.js";
import { gateMockElectionToggle, logAdminAction, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";
import { buildAssistedDeviceStatusPayload, resolveAssistedDeviceForRequest } from "./whitelist.js";

export async function getUnifiedConfig(env, { bypassCache = false } = {}) {
  return memo("config:unified", 30_000, async () => {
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
  }, { bypass: bypassCache });
}

async function getActiveSessionCount(env) {
  const sessions = await rtdbGet(env, "activeSessions").catch(() => ({}));
  if (!sessions || typeof sessions !== "object") return 0;
  const now = Date.now();
  let count = 0;
  for (const data of Object.values(sessions)) {
    const startedAt = Number(data?.startedAt || data?.createdAt || data?.lastSeenAt || now);
    if (now - startedAt <= 15 * 60 * 1000) count++;
  }
  return count;
}

export function registerSettingsRoutes(app) {
  app.get("/settings", async (c) => {
    const bypass = c.req.query("refresh") === "1";
    const [unified, strictProtocols] = await Promise.all([
      getUnifiedConfig(c.env, { bypassCache: bypass }),
      memo("config:strictProtocols", 60_000, () => firestoreGet(c.env, "settings/strictProtocols"), { bypass })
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

  app.get("/assisted-device/status", async (c) => {
    const session = await resolveAssistedDeviceForRequest(c);
    if (session) {
      return c.json(buildAssistedDeviceStatusPayload(session.data, session.expiresAtMs));
    }
    return c.json({ active: false });
  });

  app.get("/admin/election/state", requireAuth, requireRole("admin"), async (c) => {
    const [config, inst, activeSessionCount] = await Promise.all([
      getUnifiedConfig(c.env),
      memo("config:institutionProfile", 60_000, () => firestoreGet(c.env, "settings/institutionProfile")),
      getActiveSessionCount(c.env)
    ]);
    const nowMs = Date.now();
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(config, nowMs);
    return c.json({
      success: true,
      serverTimeMs: nowMs,
      activeSessionCount,
      config,
      lifecycle,
      institutionProfile: inst || {}
    });
  });

  app.get("/admin/settings/institution", requireAuth, requireRole("admin"), async (c) => {
    const doc = await memo("config:institutionProfile", 60_000, () => firestoreGet(c.env, "settings/institutionProfile"));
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
    invalidateCache("config:institutionProfile");
    await logAdminAction(c, "UPDATE_INSTITUTION_PROFILE", { schoolName: next.profile?.schoolName });
    return c.json({ success: true, ...next });
  });

  app.post("/admin/system/status", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const { isLive, isPaused, isQueue, expectedConfigVersion, reason } = body;
    if (typeof isLive !== "boolean" && typeof isPaused !== "boolean" && typeof isQueue !== "boolean") {
      return c.json({ error: "Invalid status values" }, 400);
    }
    const current = await getUnifiedConfig(c.env, { bypassCache: true });
    if (expectedConfigVersion != null && Number(expectedConfigVersion) !== current.configVersion) {
      return c.json({ error: "Configuration was modified by another administrator.", code: "STALE_CONFIG", currentVersion: current.configVersion }, 409);
    }
    const activeSessionCount = await getActiveSessionCount(c.env);
    const check = ElectionMgmt.validateOperationalUpdate(current, { isLive, isPaused, isQueue }, { activeSessionCount, nowMs: Date.now() });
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
    invalidateCache("config:");
    await logAdminAction(c, "UPDATE_SYSTEM_STATUS", { reason: sanitizeInput(reason || "") });
    return c.json({ success: true, message: "System status updated", configVersion: nextVersion, operational: nextConfig.operational, lifecycle });
  });

  app.post("/admin/settings/session", requireAuth, requireRole("admin"), verifyCSRF, gateMockElectionToggle, async (c) => {
    const body = c.get("parsedBody") || (await c.req.json().catch(() => ({})));
    const current = await getUnifiedConfig(c.env, { bypassCache: true });
    if (body.expectedConfigVersion != null && Number(body.expectedConfigVersion) !== current.configVersion) {
      return c.json({ error: "Configuration was modified by another administrator.", code: "STALE_CONFIG", currentVersion: current.configVersion }, 409);
    }
    const resolvedTimeLimit = body.votingTimeLimitMinutes !== undefined
      ? body.votingTimeLimitMinutes
      : (body.voterTime !== undefined && body.voterTime !== "" ? Number(body.voterTime) : undefined);

    const activeSessionCount = await getActiveSessionCount(c.env);
    const check = ElectionMgmt.validateOperationalUpdate(
      current,
      {
        isLive: body.isLive,
        isPaused: body.isPaused,
        isQueue: body.isQueue,
        isMockElection: body.isMockElection,
        activeGrade: body.activeGrade,
        gradeSessions: body.gradeSessions,
        votingTimeLimitMinutes: resolvedTimeLimit
      },
      { activeSessionCount, nowMs: Date.now() }
    );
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
      firestoreSet(c.env, "settings/config", { voterTimeoutMinutes: nextConfig.operational.votingTimeLimitMinutes }),
      rtdbUpdate(c.env, "status", {
        isLive: nextConfig.operational.isLive === true,
        isPaused: nextConfig.operational.isPaused === true,
        isQueue: nextConfig.operational.isQueue === true,
        isMockElection: nextConfig.operational.isMockElection === true,
        lifecycleState: lifecycle.state,
        configVersion: nextVersion
      })
    ]);
    invalidateCache("config:");
    await logAdminAction(c, "SET_ELECTION_OPERATIONAL_STATE", { reason: sanitizeInput(body.reason || "") });
    return c.json({
      success: true,
      configVersion: nextVersion,
      operational: nextConfig.operational,
      lifecycle,
      ...nextConfig.operational
    });
  });

  app.post("/admin/settings/schedule", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const current = await getUnifiedConfig(c.env, { bypassCache: true });
    if (body.expectedConfigVersion != null && Number(body.expectedConfigVersion) !== current.configVersion) {
      return c.json({ error: "Configuration was modified by another administrator.", code: "STALE_CONFIG", currentVersion: current.configVersion }, 409);
    }
    const check = ElectionMgmt.validateScheduleUpdate(current, { registration: body.registration, voting: body.voting }, Date.now());
    if (!check.ok) return c.json({ error: Object.values(check.errors)[0], errors: check.errors }, 400);

    const nextVersion = current.configVersion + 1;
    const nextConfig = { ...current, schedule: check.nextSchedule, configVersion: nextVersion };
    const lifecycle = ElectionMgmt.deriveElectionLifecycle(nextConfig, Date.now());
    await Promise.all([
      firestoreSet(c.env, "settings/electionStatus", { configVersion: nextVersion, schedule: nextConfig.schedule }),
      rtdbUpdate(c.env, "status", { configVersion: nextVersion, lifecycleState: lifecycle.state, schedule: nextConfig.schedule }).catch(() => {})
    ]);
    invalidateCache("config:");
    await logAdminAction(c, "UPDATE_ELECTION_SCHEDULE", { reason: sanitizeInput(body.reason || "") });
    return c.json({ success: true, configVersion: nextVersion, schedule: nextConfig.schedule, lifecycle });
  });

  app.get("/admin/election/audit", requireAuth, requireRole("admin"), async (c) => {
    const logs = await firestoreRunQuery(c.env, "admin_audit", {
      orderBy: [["createdAtMs", "DESCENDING"]],
      limit: 30
    }).catch(async () => {
      return firestoreRunQuery(c.env, "admin_audit", {
        orderBy: [["createdAt", "DESCENDING"]],
        limit: 30
      });
    });
    const out = logs.map((d) => {
      const ms = toMillis(d.createdAtMs || d.createdAt);
      return {
        id: d._docId,
        action: d.action || "UNKNOWN",
        adminEmail: d.adminEmail || "system",
        electionId: d.electionId || null,
        reason: d.reason || null,
        createdAt: ms ? new Date(ms).toISOString() : null
      };
    });
    return c.json({ success: true, logs: out });
  });

  app.post("/admin/strict-protocols/settings", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const { maxDevices } = await c.req.json().catch(() => ({}));
    const n = Math.floor(Number(maxDevices));
    if (!Number.isFinite(n) || n < 1 || n > 60) return c.json({ error: "Maximum devices must be between 1 and 60." }, 400);
    await firestoreSet(c.env, "settings/strictProtocols", { maxDevices: n });
    invalidateCache("config:strictProtocols");
    await logAdminAction(c, "UPDATE_STRICT_PROTOCOLS", { maxDevices: n });
    return c.json({ success: true, maxDevices: n });
  });

  app.all("/admin/settings/submission-timer", (c) =>
    c.json({ error: "Not implemented on this server.", code: "NOT_IMPLEMENTED", delivered: false }, 501)
  );
  app.all("/admin/activate-queue", (c) =>
    c.json({ error: "Not implemented on this server.", code: "NOT_IMPLEMENTED", delivered: false }, 501)
  );
}
