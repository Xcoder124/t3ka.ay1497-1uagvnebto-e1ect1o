import { Hono } from "hono";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import { registerAuthRoutes } from "./routes/auth.js";
import { registerSettingsRoutes } from "./routes/settings.js";
import { registerCandidateRoutes } from "./routes/candidates.js";
import { registerVoterRoutes } from "./routes/voters.js";
import { registerVotingRoutes } from "./routes/voting.js";
import { registerAdviserRoutes } from "./routes/advisers.js";
import { registerBackupRoutes } from "./routes/backups.js";
import { registerAiRoutes } from "./routes/ai.js";
import { registerDiagnosticsRoutes, recordWorkerTelemetry } from "./routes/diagnostics.js";
import { runWithRouteContext } from "./lib/cache.js";
import { registerWhitelistRoutes } from "./routes/whitelist.js";
import { getQrKeyring, registerQrRoutes } from "./routes/qr.js";
import {
  buildDeleteWrite,
  buildSetWrite,
  firestoreCommit,
  firestoreRunQuery,
  rtdbGet,
  rtdbRemove
} from "./lib/firebase.js";

const app = new Hono();

app.use("*", secureHeaders());
app.use("*", async (c, next) => {
  const envOrigins = String(c.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const isProd = c.env.NODE_ENV === "production" || c.env.ENVIRONMENT === "production";
  const devDefaults = ["http://127.0.0.1:5500", "http://localhost:3000", "http://localhost:5500"];
  const allowed = Array.from(new Set(isProd ? envOrigins : [...devDefaults, ...envOrigins]));

  return cors({
    origin: (origin) => {
      if (!origin) return "*";
      const clean = origin.trim();
      if (allowed.includes("*") || allowed.includes(clean)) return clean;
      if (!isProd && allowed.length === 0) return clean;
      return "";
    },
    credentials: true,
    allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowHeaders: [
      "Content-Type",
      "Authorization",
      "X-CSRF-Token",
      "x-csrf-token",
      "X-Admin-Key",
      "X-Reauth-Token",
      "x-ai-service-key",
      "x-tsf-Client-Surface",
      "x-tsf-Device-Class",
      "x-tsf-PC-Device-ID",
      "x-submit-token"
    ]
  })(c, next);
});

app.use("*", async (c, next) => {
  const start = Date.now();
  await runWithRouteContext(c.req.path, () => next());
  recordWorkerTelemetry(c.req.path, c.res?.status || 200, Date.now() - start);
});

registerAuthRoutes(app);
registerSettingsRoutes(app);
registerWhitelistRoutes(app);
registerQrRoutes(app);
registerCandidateRoutes(app);
registerVoterRoutes(app);
registerVotingRoutes(app);
registerAdviserRoutes(app);
registerBackupRoutes(app);
registerAiRoutes(app);
registerDiagnosticsRoutes(app);

app.onError((err, c) => {
  console.error("[WORKER ERROR]", c.req.method, c.req.path, err?.message);
  if (err?.code === "QUOTA_EXCEEDED" || /quota\s*exceeded|resource_exhausted/i.test(String(err?.message || ""))) {
    return c.json({
      error: "Database daily quota reached. Service will resume after the 4:00 PM PHT quota reset.",
      code: "QUOTA_EXCEEDED",
      quotaExceeded: true
    }, 503);
  }
  return c.json({ error: "Internal server error" }, 500);
});

async function runScheduledCleanup(env) {
  const now = Date.now();
  const writes = [];

  for (const col of ["used_nonces", "receipt_recovery", "revoked_jtis"]) {
    const expired = await firestoreRunQuery(env, col, {
      where: [{ field: "expiresAtMs", op: "LESS_THAN", value: now }],
      limit: 100
    }).catch(() => []);
    for (const doc of expired) {
      writes.push(buildDeleteWrite(env, `${col}/${doc._docId}`));
    }
  }

  const activeAlerts = await firestoreRunQuery(env, "system_alerts", {
    where: [{ field: "active", op: "EQUAL", value: true }],
    limit: 100
  }).catch(() => []);
  for (const alert of activeAlerts) {
    if (alert.expiresAtMs && Number(alert.expiresAtMs) < now) {
      writes.push(buildSetWrite(env, `system_alerts/${alert._docId}`, { active: false, expiredAtMs: now }, { merge: true }));
    }
  }

  if (writes.length > 0) {
    for (let i = 0; i < writes.length; i += 400) {
      await firestoreCommit(env, writes.slice(i, i + 400)).catch((e) =>
        console.error("[CRON] Cleanup commit error:", e?.message)
      );
    }
  }

  try {
    await getQrKeyring(env).tick();
  } catch (e) {
    console.error("[CRON] QR keyring tick error:", e?.message);
  }

  // Heal abandoned RTDB queue slots (>15 minutes old)
  const queue = await rtdbGet(env, "queue").catch(() => null);
  if (queue && typeof queue === "object") {
    const maxAgeMs = 15 * 60 * 1000;
    for (const [slotId, entry] of Object.entries(queue)) {
      const joinedAt = Number(entry?.joinedAt || entry?.updatedAt || 0);
      if (joinedAt > 0 && now - joinedAt > maxAgeMs) {
        await rtdbRemove(env, `queue/${slotId}`).catch(() => {});
      }
    }
  }
}

export default {
  fetch: app.fetch,
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runScheduledCleanup(env));
  }
};
