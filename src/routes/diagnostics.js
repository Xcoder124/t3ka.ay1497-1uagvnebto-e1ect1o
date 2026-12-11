import {
  firestoreAdd,
  firestoreCount,
  firestoreGet,
  firestoreList,
  getGoogleAccessToken,
  rtdbGet
} from "../lib/firebase.js";
import { sanitizeInput, toMillis } from "../lib/crypto.js";
import {
  acknowledgeAlert,
  createAlert,
  detectSystemHealth,
  dismissAlert,
  getActiveAlerts,
  getAlertLogs
} from "../lib/alerts.js";
import { getCacheMeta, getReadMeterSnapshot, isQuotaExhausted, markQuotaExhausted, memo } from "../lib/cache.js";
import { getClientIp, isAdminRequest, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";
import { getUnifiedConfig } from "./settings.js";
import { rebuildAggregates } from "./voting.js";

const WORKER_STARTED_AT = Date.now();
const MAX_REQUEST_LOG = 500;
const requestLog = [];
const failedRequests = [];

export function recordWorkerTelemetry(route, status, ms) {
  const ts = Date.now();
  requestLog.push({ ts, route, status, ms });
  if (requestLog.length > MAX_REQUEST_LOG) requestLog.shift();
  if (status >= 500) {
    failedRequests.push({ ts, route, status, ms });
    if (failedRequests.length > 50) failedRequests.shift();
  }
}

async function getUsdToPhpRate(env) {
  if (env.EBOTO_CACHE) {
    const cached = await env.EBOTO_CACHE.get("fx_usd_php", "json").catch(() => null);
    if (cached && Number.isFinite(cached.rate)) return cached.rate;
  }
  try {
    const res = await fetch("https://open.er-api.com/v6/latest/USD");
    const data = await res.json();
    const rate = Number(data?.rates?.PHP);
    if (Number.isFinite(rate) && rate > 0) {
      if (env.EBOTO_CACHE) {
        await env.EBOTO_CACHE.put("fx_usd_php", JSON.stringify({ rate }), { expirationTtl: 21600 }).catch(() => {});
      }
      return rate;
    }
  } catch {
    // Fallback below
  }
  return 64.17;
}

async function getCloudflareProviderStatus(env) {
  if (env.EBOTO_CACHE) {
    const cached = await env.EBOTO_CACHE.get("cf_status_summary", "json").catch(() => null);
    if (cached) return cached;
  }
  const fallback = { indicator: "none", description: "All Systems Operational", updatedAt: Date.now() };
  try {
    const res = await fetch("https://www.cloudflarestatus.com/api/v2/status.json");
    if (res.ok) {
      const data = await res.json();
      if (data?.status) {
        const out = {
          indicator: data.status.indicator || "none",
          description: data.status.description || "Operational",
          updatedAt: Date.now()
        };
        if (env.EBOTO_CACHE) {
          await env.EBOTO_CACHE.put("cf_status_summary", JSON.stringify(out), { expirationTtl: 300 }).catch(() => {});
        }
        return out;
      }
    }
  } catch {
    // Use fallback
  }
  return fallback;
}

async function queryCloudMonitoringMetric(token, projectId, filter, startTime, endTime) {
  const url = new URL(`https://monitoring.googleapis.com/v3/projects/${encodeURIComponent(projectId)}/timeSeries`);
  url.searchParams.set("filter", filter);
  url.searchParams.set("interval.startTime", startTime);
  url.searchParams.set("interval.endTime", endTime);
  url.searchParams.set("aggregation.alignmentPeriod", "3600s");
  url.searchParams.set("aggregation.perSeriesAligner", "ALIGN_SUM");
  const res = await fetch(url.toString(), { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) return null;
  const data = await res.json();
  let total = 0;
  for (const series of data.timeSeries || []) {
    for (const pt of series.points || []) {
      const v = pt.value?.int64Value ?? pt.value?.doubleValue ?? 0;
      total += Number(v) || 0;
    }
  }
  return total;
}

export function registerDiagnosticsRoutes(app) {
  app.get("/api/system/quota-status", async (c) => {
    c.header("Cache-Control", "no-store");
    if (isQuotaExhausted()) {
      return c.json({
        quotaExceeded: true,
        code: "QUOTA_EXCEEDED",
        error: "Database daily quota reached. Service will resume after the 4:00 PM PHT quota reset."
      }, 503);
    }
    try {
      await memo("health:quota_probe", 60_000, () => firestoreGet(c.env, "settings/electionStatus"), {
        allowStaleOnEmergency: false
      });
      return c.json({ quotaExceeded: false });
    } catch (err) {
      if (err?.code === "QUOTA_EXCEEDED" || /quota\s*exceeded|resource_exhausted/i.test(String(err?.message || ""))) {
        markQuotaExhausted(60_000);
        return c.json({
          quotaExceeded: true,
          code: "QUOTA_EXCEEDED",
          error: "Database daily quota reached. Service will resume after the 4:00 PM PHT quota reset."
        }, 503);
      }
      return c.json({ quotaExceeded: false });
    }
  });

  app.get("/api/system/health", async (c) => {
    if (!(await isAdminRequest(c))) {
      return c.json({ status: "ok", runtime: "cloudflare-workers", time: new Date().toISOString() });
    }
    const health = await detectSystemHealth(c.env);
    return c.json({ ...health, runtime: "cloudflare-workers", r2Bound: !!c.env.BACKUP_BUCKET, kvBound: !!c.env.EBOTO_CACHE });
  });

  app.get("/admin/alerts", requireAuth, requireRole("admin"), async (c) => {
    const alerts = await getActiveAlerts(c.env);
    return c.json(alerts);
  });

  app.get("/admin/alerts/logs", requireAuth, requireRole("admin"), async (c) => {
    const limit = Math.min(200, Math.max(1, parseInt(c.req.query("limit") || "50", 10) || 50));
    const bypass = c.req.query("refresh") === "1";
    const logs = await getAlertLogs(c.env, limit, { bypassCache: bypass });
    return c.json(logs);
  });

  app.get("/admin/alerts/status", requireAuth, requireRole("admin"), async (c) => {
    const activeAlerts = await getActiveAlerts(c.env);
    return c.json({
      totalActive: activeAlerts.length,
      hasCritical: activeAlerts.some((a) => a.level === "critical"),
      hasMajor: activeAlerts.some((a) => a.level === "major"),
      hasUnacknowledged: activeAlerts.some((a) => !a.acknowledged),
      alertsByLevel: {
        critical: activeAlerts.filter((a) => a.level === "critical").length,
        major: activeAlerts.filter((a) => a.level === "major").length,
        minor: activeAlerts.filter((a) => a.level === "minor").length,
        normal: activeAlerts.filter((a) => a.level === "normal").length
      }
    });
  });

  app.post("/admin/test-alert", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    await createAlert(c.env, "api_error", "major", "Test Alert", "If you see this, alerts are working.", {}, null);
    return c.json({ ok: true });
  });

  app.post("/admin/alerts/:id/dismiss", requireAuth, requireRole("admin"), async (c) => {
    const id = sanitizeInput(c.req.param("id") || "");
    const u = c.get("user");
    const adminId = u?.uid || u?.email || "unknown";
    const result = await dismissAlert(c.env, id, adminId, u?.role || "admin");
    if (!result.success) {
      return c.json({ error: result.error }, result.error === "Alert not found" ? 404 : 400);
    }
    return c.json({ success: true, message: "Alert dismissed and logged" });
  });

  app.post("/admin/alerts/:id/acknowledge", requireAuth, requireRole("admin"), async (c) => {
    const id = sanitizeInput(c.req.param("id") || "");
    const result = await acknowledgeAlert(c.env, id);
    if (!result.success) {
      return c.json({ error: result.error }, result.error === "Alert not found" ? 404 : 400);
    }
    return c.json({ success: true, message: "Alert acknowledged" });
  });

  app.post("/client-error-report", requireAuth, requireRole("admin"), async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const { type, message, stack, url, line, column, userAgent } = body;
    let level = "minor";
    let alertType = "script_error";
    if (type === "API_ERROR" || String(message || "").includes("fetch") || String(message || "").includes("network")) {
      level = "major";
      alertType = "client_api_error";
    } else if (type === "RENDER_ERROR" || String(message || "").includes("render") || String(message || "").includes("React")) {
      level = "major";
      alertType = "render_error";
    }
    await createAlert(
      c.env,
      alertType,
      level,
      `Client ${sanitizeInput(type || "Error")}`,
      sanitizeInput(message || "Unknown client-side error"),
      {
        stack: stack ? String(stack).slice(0, 1000) : null,
        url: url ? String(url).slice(0, 500) : null,
        line: line ?? null,
        column: column ?? null,
        userAgent: userAgent ? String(userAgent).slice(0, 500) : null,
        ip: getClientIp(c)
      },
      60 * 60 * 1000
    );
    return c.json({ success: true });
  });

  app.get("/api/admin/report-data", requireAuth, requireRole("admin"), async (c) => {
    let agg = await firestoreGet(c.env, "aggregates/dashboard");
    if (!agg || !agg.stats) {
      agg = await rebuildAggregates(c.env);
    }
    const stats = agg?.stats || { total: 0, voted: 0, grades: {} };
    const totalRegistered = Number(stats.total) || 0;
    const totalVotes = Number(stats.voted) || 0;
    const turnoutRate = totalRegistered === 0 ? 0 : (totalVotes / totalRegistered) * 100;
    const gradeStats = {};
    for (const [g, s] of Object.entries(stats.grades || {})) {
      const total = Number(s.total) || 0;
      const voted = Number(s.voted) || 0;
      gradeStats[g] = { total, voted, turnout: total === 0 ? 0 : (voted / total) * 100 };
    }
    const systemHealth = await detectSystemHealth(c.env);
    return c.json({
      REG_USR: totalRegistered,
      VT_CST: totalVotes,
      TN_RT: `${turnoutRate.toFixed(2)}%`,
      RG_VT: totalRegistered - totalVotes,
      CURRENTDATEANDTIME: new Date().toLocaleString(),
      gradeStats,
      systemHealth
    });
  });

  app.get("/api/admin/system-health/readings", requireAuth, requireRole("admin"), async (c) => {
    const bypass = c.req.query("refresh") === "1";
    const [config, fsProbe, rtdbSessions, cfStatus] = await Promise.all([
      getUnifiedConfig(c.env, { bypassCache: bypass }).catch(() => ({ operational: {} })),
      memo("health:fs_probe", 60_000, async () => {
        const t0 = Date.now();
        return firestoreGet(c.env, "settings/electionStatus")
          .then(() => ({ ok: true, ms: Date.now() - t0 }))
          .catch(() => ({ ok: false, ms: Date.now() - t0 }));
      }, { bypass }),
      rtdbGet(c.env, "activeSessions").catch(() => null),
      getCloudflareProviderStatus(c.env)
    ]);
    const readMeter = getReadMeterSnapshot();

    const oneHourAgo = Date.now() - 3600_000;
    const recent = requestLog.filter((r) => r.ts >= oneHourAgo);
    const latencies = recent.map((r) => r.ms).sort((a, b) => a - b);
    const medianApiMs = latencies.length > 0 ? Math.round(latencies[Math.floor(latencies.length / 2)]) : fsProbe.ms;
    const failPct = recent.length > 0 ? Math.round((recent.filter((r) => r.status >= 500).length / recent.length) * 1000) / 10 : 0;
    const slowCount = recent.filter((r) => r.ms >= 1000).length;
    const rtdbOk = rtdbSessions !== null || !c.env.FIREBASE_DATABASE_URL;
    const activeCount = rtdbSessions && typeof rtdbSessions === "object" ? Object.keys(rtdbSessions).length : 0;

    c.header("Cache-Control", "no-store");
    return c.json({
      app: { s: [true], age: 0, voter: true, admin: true },
      server: { s: [true], age: 0 },
      fb: { s: [fsProbe.ok], age: 0 },
      auth: { s: [true], age: 0 },
      dbr: { s: [fsProbe.ok], age: 0 },
      dbw: { s: [fsProbe.ok], age: 0 },
      dbl: { s: [fsProbe.ms], age: 0 },
      dbu: { s: [activeCount], age: 0 },
      api: { s: [medianApiMs], age: 0 },
      fail: { s: [failPct], age: 0 },
      cpu: { s: [0], age: 0 },
      mem: { s: [0], age: 0 },
      queue: { on: config.operational?.isQueue === true, s: [activeCount], age: 0 },
      vote: { live: config.operational?.isLive === true, submitted: 0, confirmed: 0, stuck: 0, age: 0 },
      perf: {
        slowRequestsLastHour: slowCount,
        slowdownsLastHour: slowCount,
        uptimeSec: Math.round((Date.now() - WORKER_STARTED_AT) / 1000)
      },
      conn: { rtdbConnected: rtdbOk, incidentsLast24h: 0 },
      providers: {
        cloudflare: cfStatus,
        r2: { indicator: c.env.BACKUP_BUCKET ? "none" : "major", description: c.env.BACKUP_BUCKET ? "Bound" : "Unbound" }
      },
      readMeter
    });
  });

  app.get("/api/admin/diagnostics", requireAuth, requireRole("admin"), async (c) => {
    const oneHourAgo = Date.now() - 3600_000;
    const recent = requestLog.filter((r) => r.ts >= oneHourAgo);
    const total = recent.length;
    const okCount = recent.filter((r) => r.status < 500).length;
    const successRatePct = total > 0 ? Math.round((okCount / total) * 1000) / 10 : 100;
    const avgReplyMs = total > 0 ? Math.round(recent.reduce((s, r) => s + r.ms, 0) / total) : 0;

    const byRoute = new Map();
    for (const r of recent) {
      const entry = byRoute.get(r.route) || { route: r.route, totalMs: 0, count: 0 };
      entry.totalMs += r.ms;
      entry.count++;
      byRoute.set(r.route, entry);
    }
    const slowest = Array.from(byRoute.values())
      .map((e) => ({ route: e.route, avgMs: Math.round(e.totalMs / e.count), count: e.count }))
      .sort((a, b) => b.avgMs - a.avgMs)
      .slice(0, 6);

    const bypass = c.req.query("refresh") === "1";
    const [activeAlerts, alertLogs] = await Promise.all([
      getActiveAlerts(c.env, { bypassCache: bypass }).catch(() => []),
      getAlertLogs(c.env, 30, { bypassCache: bypass }).catch(() => [])
    ]);

    const notifications = [
      ...activeAlerts.map((a) => ({
        id: a.id,
        time: toMillis(a.createdAt || a.createdAtMs) ? new Date(toMillis(a.createdAt || a.createdAtMs)).toISOString() : null,
        title: a.title || a.type || "Alert",
        message: a.message || "",
        level: a.level || "minor",
        status: a.acknowledged ? "Acknowledged" : "Active",
        active: true
      })),
      ...alertLogs.slice(0, 30).map((l) => ({
        id: l.originalAlertId || l._docId,
        time: toMillis(l.dismissedAtMs || l.loggedAt || l.createdAt) ? new Date(toMillis(l.dismissedAtMs || l.loggedAt || l.createdAt)).toISOString() : null,
        title: l.title || l.type || "Alert",
        message: l.message || "",
        level: l.level || "minor",
        status: "Dismissed",
        active: false
      }))
    ];

    c.header("Cache-Control", "no-store");
    return c.json({
      api: { successRatePct, avgReplyMs, requestsLastHour: total, slowest },
      failed: failedRequests.slice(-25),
      notifications,
      readMeter: getReadMeterSnapshot(),
      updatedAtMs: Date.now()
    });
  });

  app.get("/api/admin/read-meter", requireAuth, requireRole("admin"), (c) => {
    c.header("Cache-Control", "no-store");
    return c.json(getReadMeterSnapshot());
  });

  app.get("/api/admin/firebase-usage", requireAuth, requireRole("admin"), async (c) => {
    const forceRefresh = c.req.query("refresh") === "1";
    if (!forceRefresh && c.env.EBOTO_CACHE) {
      const cached = await c.env.EBOTO_CACHE.get("firebase_usage_cache", "json").catch(() => null);
      if (cached) {
        c.header("Cache-Control", "no-store");
        return c.json(cached);
      }
    }

    const GB = 1024 * 1024 * 1024;
    const now = new Date();
    const dayStart = new Date(Date.now() - 24 * 3600_000).toISOString();
    const endTime = now.toISOString();

    const [fxRate, rtdbSessions, votersCnt, votesCnt, candsCnt, auditCnt] = await Promise.all([
      getUsdToPhpRate(c.env),
      rtdbGet(c.env, "activeSessions").catch(() => ({})),
      firestoreCount(c.env, "voters").catch(() => 0),
      firestoreCount(c.env, "votes").catch(() => 0),
      firestoreCount(c.env, "candidates").catch(() => 0),
      firestoreCount(c.env, "admin_audit").catch(() => 0)
    ]);

    const activeConns = rtdbSessions && typeof rtdbSessions === "object" ? Object.keys(rtdbSessions).length : 0;
    const totalDocs = votersCnt + votesCnt + candsCnt + auditCnt;

    let fsReads = Math.max(totalDocs, requestLog.length * 3);
    let fsWrites = votesCnt + auditCnt;
    let fsDeletes = 0;
    let source = "Cloudflare Worker + Firebase REST Telemetry";

    try {
      const token = await getGoogleAccessToken(c.env, [
        "https://www.googleapis.com/auth/monitoring.read"
      ]);
      const [mReads, mWrites, mDeletes] = await Promise.all([
        queryCloudMonitoringMetric(token, c.env.FIREBASE_PROJECT_ID, 'metric.type="firestore.googleapis.com/document/read_count"', dayStart, endTime),
        queryCloudMonitoringMetric(token, c.env.FIREBASE_PROJECT_ID, 'metric.type="firestore.googleapis.com/document/write_count"', dayStart, endTime),
        queryCloudMonitoringMetric(token, c.env.FIREBASE_PROJECT_ID, 'metric.type="firestore.googleapis.com/document/delete_count"', dayStart, endTime)
      ]);
      if (mReads !== null) {
        fsReads = mReads;
        fsWrites = mWrites ?? fsWrites;
        fsDeletes = mDeletes ?? 0;
        source = "Google Cloud Monitoring + Cloudflare R2";
      }
    } catch {
      // Monitoring API scope optional; use REST counts
    }

    let r2Bytes = 0;
    let r2Objects = 0;
    if (c.env.BACKUP_BUCKET) {
      const listed = await c.env.BACKUP_BUCKET.list({ limit: 500 }).catch(() => ({ objects: [] }));
      for (const obj of listed.objects || []) {
        r2Bytes += Number(obj.size || 0);
        r2Objects++;
      }
    }

    const payload = {
      success: true,
      plan: "Spark",
      source,
      fxRate,
      billingEnabled: false,
      metrics: {
        rtdb_store: 0,
        rtdb_dl: 0,
        rtdb_conn: activeConns,
        rtdb_rules: requestLog.length,
        fs_store: Number(((totalDocs * 1024) / GB).toFixed(5)),
        fs_reads: fsReads,
        fs_writes: fsWrites,
        fs_deletes: fsDeletes,
        fs_load: Math.round((requestLog.length / 3600) * 10) / 10,
        fs_rules: fsReads,
        fn_inv: requestLog.length,
        fn_gbs: 0,
        fn_egress: 0,
        fn_load: 0,
        fn_rules: requestLog.length,
        st_store: Number((r2Bytes / GB).toFixed(5)),
        st_dl: 0,
        st_ops: r2Objects,
        st_rules: 0
      },
      syncedAt: new Date().toISOString()
    };

    if (c.env.EBOTO_CACHE) {
      await c.env.EBOTO_CACHE.put("firebase_usage_cache", JSON.stringify(payload), { expirationTtl: 60 }).catch(() => {});
    }

    c.header("Cache-Control", "no-store");
    return c.json(payload);
  });

  app.post("/adviser-alerts", async (c) => {
    const body = await c.req.json().catch(() => ({}));
    await firestoreAdd(c.env, "adviser_alerts", {
      ...body,
      ip: getClientIp(c),
      createdAtMs: Date.now()
    });
    return c.json({ delivered: true });
  });
}
