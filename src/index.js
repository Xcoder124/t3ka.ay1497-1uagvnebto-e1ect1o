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
import { registerDiagnosticsRoutes } from "./routes/diagnostics.js";

const app = new Hono();

app.use("*", secureHeaders());
app.use("*", async (c, next) => {
  const allowed = String(c.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return cors({
    origin: (origin) => (!origin || allowed.length === 0 || allowed.includes(origin) ? origin || "*" : ""),
    credentials: true,
    allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowHeaders: ["Content-Type", "Authorization", "X-CSRF-Token", "X-Admin-Key", "X-Reauth-Token", "x-ai-service-key"]
  })(c, next);
});

registerAuthRoutes(app);
registerSettingsRoutes(app);
registerCandidateRoutes(app);
registerVoterRoutes(app);
registerVotingRoutes(app);
registerAdviserRoutes(app);
registerBackupRoutes(app);
registerAiRoutes(app);
registerDiagnosticsRoutes(app);

app.onError((err, c) => {
  console.error("[WORKER ERROR]", c.req.method, c.req.path, err?.message);
  return c.json({ error: "Internal server error" }, 500);
});

export default {
  fetch: app.fetch,
  async scheduled(event, env, ctx) {
    // Runs every minute (configured in wrangler.toml [triggers])
    ctx.waitUntil(Promise.resolve());
  }
};
