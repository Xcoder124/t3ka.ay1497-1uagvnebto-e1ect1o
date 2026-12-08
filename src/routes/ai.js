import { firestoreAdd, firestoreGet, firestoreList } from "../lib/firebase.js";
import { sanitizeInput, timingSafeEqualString } from "../lib/crypto.js";
import { requireAuth } from "../middleware/auth.js";

export function registerAiRoutes(app) {
  function requireAIService(c, next) {
    const key = c.req.header("x-ai-service-key") || "";
    if (!key || !c.env.AI_SERVICE_KEY || !timingSafeEqualString(String(key), String(c.env.AI_SERVICE_KEY))) {
      return c.json({ error: "Invalid or missing AI Service key" }, 401);
    }
    return next();
  }

  app.post("/ai/validate-name", requireAIService, async (c) => {
    if (!c.env.NVIDIA_API_KEY) return c.json({ error: "Validation service unavailable", requires_facilitator: true }, 503);
    const { name } = await c.req.json().catch(() => ({}));
    if (!name) return c.json({ error: "Name is required", requires_facilitator: true }, 400);
    const cleanName = sanitizeInput(name);
    const res = await fetch("https://integrate.api.nvidia.com/v1/chat/completions", {
      method: "POST",
      headers: { Authorization: `Bearer ${c.env.NVIDIA_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "moonshotai/kimi-k2.6",
        messages: [
          { role: "system", content: "You are an expert in Global Onomastics. Respond only in JSON: { confidence_score, classification, reasoning, is_culturally_valid }." },
          { role: "user", content: `Analyze name: "${cleanName}"` }
        ],
        max_tokens: 256,
        temperature: 0.1
      })
    });
    const data = await res.json();
    const raw = data?.choices?.[0]?.message?.content || "";
    const match = raw.match(/\{[\s\S]*\}/);
    if (!match) return c.json({ error: "Invalid AI response", requires_facilitator: true }, 503);
    const parsed = JSON.parse(match[0]);
    return c.json({ success: true, validation: { ...parsed, name: cleanName, requires_facilitator: Number(parsed.confidence_score || 0) < 85 } });
  });

  app.post("/ai/manual-verification", requireAIService, async (c) => {
    const { name, grade, section, reason, validationScore } = await c.req.json().catch(() => ({}));
    if (!name || !grade || !section) return c.json({ error: "Name, grade, and section are required" }, 400);
    const ref = await firestoreAdd(c.env, "manual_verifications", {
      name: sanitizeInput(name),
      grade: sanitizeInput(grade),
      section: sanitizeInput(section),
      reason: sanitizeInput(reason || "AI flagged"),
      validationScore: validationScore || null,
      status: "PENDING",
      submittedAtMs: Date.now()
    });
    return c.json({ success: true, verificationId: ref._docId });
  });

  app.get("/ai/manual-verification/:id/status", requireAIService, async (c) => {
    const doc = await firestoreGet(c.env, `manual_verifications/${encodeURIComponent(c.req.param("id"))}`);
    if (!doc) return c.json({ error: "Not found" }, 404);
    return c.json({ status: doc.status || "PENDING" });
  });

  app.get("/admin/forms/submissions", requireAuth, async (c) => {
    const list = await firestoreList(c.env, "forms").catch(() => []);
    return c.json({ sy: "current", submissions: list });
  });
}
