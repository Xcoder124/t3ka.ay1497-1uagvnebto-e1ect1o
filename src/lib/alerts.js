import { firestoreAdd, firestoreCommit, firestoreGet, firestoreRunQuery, firestoreSet, buildSetWrite, rtdbSet } from "./firebase.js";
import { invalidateCache, memo } from "./cache.js";
import { toMillis } from "./crypto.js";

export const ALERT_FIX_INSTRUCTIONS = {
  candidate_sync: {
    fixSteps: [
      "Navigate to Settings tab",
      "Click 'Publish Candidates' button",
      "Verify candidates appear on voting page"
    ],
    developerFix: false,
    contactMessage: null
  },
  tamper: {
    fixSteps: [
      "DO NOT proceed with election",
      "Document the issue",
      "Contact developer immediately"
    ],
    developerFix: true,
    contactMessage: "CRITICAL SECURITY ALERT: Potential vote tampering detected. STOP all election activities and contact developer IMMEDIATELY."
  },
  vote_integrity: {
    fixSteps: [
      "STOP election immediately",
      "Run 'Re-Tally Votes'",
      "Contact developer if issue persists"
    ],
    developerFix: true,
    contactMessage: "CRITICAL: Vote integrity check failed. There might be some issues on votes, follow the instructions and contact developer if the issue still persist."
  },
  database_error: {
    fixSteps: ["Check Firebase connection", "Verify database permissions", "Restart worker if needed"],
    developerFix: true,
    contactMessage: "CRITICAL: Database connection failed. Contact developer immediately."
  },
  firebase_error: {
    fixSteps: ["Check Firebase console for outages", "Verify service account credentials", "Check Firebase project status"],
    developerFix: true,
    contactMessage: "CRITICAL: Firebase service error. Contact developer immediately."
  },
  high_load: {
    fixSteps: ["Monitor active users in real-time", "If users exceed 300, prepare queue system", "Activate Queue System to control traffic"],
    developerFix: false,
    contactMessage: null,
    action: "activate_queue"
  },
  backup: {
    fixSteps: ["Verify backup was created successfully", "Check backup archive link", "No action needed - informational only"],
    developerFix: false,
    contactMessage: null
  },
  election_deleted: {
    fixSteps: ["Access the backup archive using the provided link", "Navigate to System Log panel", "Enter restore command or use R2 restore"],
    developerFix: false,
    contactMessage: null
  }
};


async function pushActiveAlertsToRtdb(env) {
  try {
    invalidateCache("alerts:");
    const active = await getActiveAlerts(env, { bypassCache: true });
    await rtdbSet(env, "alerts/active", {
      items: active,
      totalActive: active.length,
      updatedAtMs: Date.now()
    });
  } catch (e) {
    console.warn("[ALERT] RTDB push failed:", e?.message);
  }
}

export async function createAlert(env, type, level, title, message, meta = {}, expiresInMs = null) {
  try {
    const now = Date.now();
    const alertData = {
      type,
      level,
      title,
      message,
      meta: meta || {},
      createdAtMs: now,
      updatedAtMs: now,
      active: true,
      dismissed: false,
      dismissedAtMs: null,
      dismissedBy: null,
      occurrenceCount: 1,
      acknowledged: false,
      fixInstructions: ALERT_FIX_INSTRUCTIONS[type] || null
    };
    if (expiresInMs) alertData.expiresAtMs = now + expiresInMs;
    await firestoreSet(env, `system_alerts/${encodeURIComponent(type)}`, alertData, false);
    await pushActiveAlertsToRtdb(env);
    return type;
  } catch (e) {
    console.error("[ALERT] createAlert failed:", e.message);
    return null;
  }
}

export async function clearResolvedAlerts(env, type) {
  try {
    const docs = await firestoreRunQuery(env, "system_alerts", {
      where: [["type", "==", type], ["active", "==", true]]
    });
    if (docs.length === 0) return 0;
    const now = Date.now();
    const writes = docs.map((d) =>
      buildSetWrite(env, `system_alerts/${d._docId}`, {
        active: false,
        resolved: true,
        resolvedAtMs: now,
        resolutionType: "auto"
      })
    );
    await firestoreCommit(env, writes);
    await pushActiveAlertsToRtdb(env);
    return docs.length;
  } catch (e) {
    console.error("[ALERT] clearResolvedAlerts failed:", e.message);
    return 0;
  }
}

export async function getActiveAlerts(env, { bypassCache = false } = {}) {
  return memo("alerts:active", 30_000, async () => {
    const docs = await firestoreRunQuery(env, "system_alerts", {
      where: [["active", "==", true]],
      limit: 50
    });
    const priority = { critical: 4, major: 3, minor: 2, normal: 1 };
    return docs
      .map((d) => ({ ...d, id: d._docId }))
      .sort((a, b) => {
        const pDiff = (priority[b.level] || 0) - (priority[a.level] || 0);
        if (pDiff !== 0) return pDiff;
        return (toMillis(b.createdAtMs || b.createdAt) || 0) - (toMillis(a.createdAtMs || a.createdAt) || 0);
      })
      .slice(0, 20);
  }, { bypass: bypassCache });
}

export async function getAlertLogs(env, limit = 50, { bypassCache = false } = {}) {
  const safeLimit = Math.min(200, Math.max(1, Number(limit) || 50));
  return memo(`alerts:logs:${safeLimit}`, 30_000, async () => {
    let list;
    try {
      list = await firestoreRunQuery(env, "alert_logs", {
        orderBy: [["loggedAtMs", "DESCENDING"]],
        limit: safeLimit
      });
    } catch {
      // Fallback if composite/field index is missing: still strictly bounded by limit!
      list = await firestoreRunQuery(env, "alert_logs", { limit: safeLimit });
    }
    list.sort((a, b) => toMillis(b.dismissedAtMs || b.loggedAtMs || b.loggedAt || b.createdAt) - toMillis(a.dismissedAtMs || a.loggedAtMs || a.loggedAt || a.createdAt));
    return list.slice(0, safeLimit).map((a) => ({ ...a, id: a._docId }));
  }, { bypass: bypassCache });
}

export async function dismissAlert(env, alertId, adminId = "system", actorRole = "system") {
  const doc = await firestoreGet(env, `system_alerts/${encodeURIComponent(alertId)}`);
  if (!doc) return { success: false, error: "Alert not found" };
  if (doc.level === "critical" && actorRole !== "system" && String(actorRole).toLowerCase() !== "superadmin") {
    return { success: false, error: "Critical alerts can only be dismissed by a superadmin after investigation." };
  }
  const now = Date.now();
  await Promise.all([
    firestoreAdd(env, "alert_logs", {
      ...doc,
      originalAlertId: alertId,
      dismissedAtMs: now,
      dismissedBy: adminId,
      loggedAtMs: now
    }),
    firestoreSet(env, `system_alerts/${encodeURIComponent(alertId)}`, {
      active: false,
      dismissed: true,
      dismissedAtMs: now,
      dismissedBy: adminId
    })
  ]);
  await pushActiveAlertsToRtdb(env);
  return { success: true };
}

export async function acknowledgeAlert(env, alertId) {
  const doc = await firestoreGet(env, `system_alerts/${encodeURIComponent(alertId)}`);
  if (!doc) return { success: false, error: "Alert not found" };
  await firestoreSet(env, `system_alerts/${encodeURIComponent(alertId)}`, {
    acknowledged: true,
    acknowledgedAtMs: Date.now()
  });
  await pushActiveAlertsToRtdb(env);
  return { success: true };
}

export async function detectSystemHealth(env) {
  let critical = 0;
  let warnings = 0;
  const indicators = {
    database: true,
    auth: true,
    voteChain: null,
    antiMultipleVote: null,
    tamperDetection: null,
    replayProtection: null,
    backups: !!env.BACKUP_BUCKET,
    anomalyDetection: null,
    tallyVerification: null,
    voteConsistency: null
  };

  try {
    const start = Date.now();
    await firestoreGet(env, "settings/config");
    const latency = Date.now() - start;
    if (latency > 1000) warnings++;

    const requiredEnv = ["FIREBASE_PROJECT_ID", "FIREBASE_CLIENT_EMAIL", "FIREBASE_PRIVATE_KEY", "JWT_SECRET", "ADMIN_KEY"];
    const missingEnv = requiredEnv.filter((k) => !env[k]);
    if (missingEnv.length > 0) {
      critical++;
      indicators.auth = false;
    }

    const integrityMeta = await firestoreGet(env, "_meta/last_integrity").catch(() => null);
    let hashStatus = "not measured";
    let anomalies = 0;
    if (integrityMeta) {
      indicators.voteChain = integrityMeta.chainValid === true;
      indicators.tamperDetection = integrityMeta.chainValid === true;
      indicators.tallyVerification = integrityMeta.countsMatch === true;
      indicators.voteConsistency = integrityMeta.countsMatch === true;
      hashStatus = integrityMeta.chainValid ? "verified" : "broken";
      if (!integrityMeta.chainValid || integrityMeta.countsMatch === false) {
        anomalies++;
        critical++;
      }
    }

    let overallStatus = "ACTIVE";
    if (critical > 0) overallStatus = "CRITICAL";
    else if (warnings > 0) overallStatus = "WARNING";

    return {
      success: true,
      status: overallStatus,
      trust: critical > 0 ? "cannot" : (warnings > 0 || !integrityMeta ? "can be" : "can"),
      hashStatus,
      anomalies,
      critical,
      warnings,
      runtime: "cloudflare-workers",
      r2Bound: !!env.BACKUP_BUCKET,
      kvBound: !!env.EBOTO_CACHE,
      indicators,
      lastCheckScan: new Date().toLocaleString()
    };
  } catch (e) {
    return {
      success: false,
      status: "CRITICAL",
      trust: "cannot",
      error: e.message,
      critical: 1,
      warnings: 0,
      indicators: {},
      lastCheckScan: new Date().toLocaleString()
    };
  }
}
