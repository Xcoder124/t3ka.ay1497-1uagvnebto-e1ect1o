import { firestoreGet, firestoreList, firestoreSet, rtdbGet } from "../lib/firebase.js";
import { hashCandidateId, sanitizeInput } from "../lib/crypto.js";
import { logAdminAction, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

const ALL_POSITIONS = ["president", "vp", "secretary", "treasurer", "auditor", "pio", "protocol", "rep7", "rep8", "rep9", "rep10", "rep11", "rep12"];
const MULTI_POSITIONS = ["rep7", "rep8", "rep9", "rep10", "rep11", "rep12"];

export function registerCandidateRoutes(app) {
  app.get("/candidates", async (c) => {
    const staticDoc = await firestoreGet(c.env, "app_config/candidates_static");
    const payload = staticDoc?.payload || {};
    const showAll = c.req.query("all") === "1";
    let activeOrg = String(c.req.query("organization") || "").trim();
    if (!showAll && !activeOrg) {
      const inst = await firestoreGet(c.env, "settings/institutionProfile").catch(() => null);
      activeOrg = String(inst?.profile?.orgName || "").trim();
    }
    const orgLower = activeOrg.toLowerCase();
    const out = Object.entries(payload).map(([position, options]) => ({
      position,
      options: (options || [])
        .filter((o) => showAll || !orgLower || String(o.organization || "").trim().toLowerCase() === orgLower)
        .map((o) => ({
          name: o.name || "",
          party: o.party || "",
          organization: o.organization || "",
          image: o.img || "",
          hash: o.hash || hashCandidateId(c.env, o.id)
        }))
    })).filter((p) => p.options.length > 0);
    c.header("Cache-Control", "no-store");
    return c.json(out);
  });

  app.get("/admin/candidates", requireAuth, requireRole("admin"), async (c) => {
    const [docs, staticDoc] = await Promise.all([
      firestoreList(c.env, "candidates"),
      firestoreGet(c.env, "app_config/candidates_static")
    ]);
    const pubIds = new Set();
    Object.values(staticDoc?.payload || {}).forEach((opts) => (opts || []).forEach((x) => x?.id && pubIds.add(String(x.id))));
    const published = [];
    const unpublished = [];
    for (const d of docs) {
      const pos = d._docId;
      for (const o of d.options || []) {
        const isPub = !!(o?.id && pubIds.has(String(o.id)));
        const item = { id: o.id || "", position: pos, name: o.name || "", party: o.party || "Independent", organization: o.organization || "", img: o.img || "none", hash: o.hash || (o.id ? hashCandidateId(c.env, o.id) : ""), isPublished: isPub };
        (isPub ? published : unpublished).push(item);
      }
    }
    return c.json({ success: true, published, unpublished });
  });

  app.post("/admin/add-party", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const raw = Array.isArray(body.candidates) ? body.candidates : [];
    const fallbackOrg = sanitizeInput(body.organization || "");
    const existingDocs = await firestoreList(c.env, "candidates");
    const byPos = Object.fromEntries(ALL_POSITIONS.map((p) => [p, []]));
    for (const d of existingDocs) if (byPos[d._docId]) byPos[d._docId] = d.options || [];

    const changed = new Set();
    for (const item of raw) {
      const pos = sanitizeInput(item.position || "");
      const id = sanitizeInput(item.id || "");
      const name = sanitizeInput(item.name || "").toUpperCase();
      const party = sanitizeInput(item.party || "").toUpperCase();
      const organization = sanitizeInput(item.organization || fallbackOrg || "");
      if (!ALL_POSITIONS.includes(pos) || !id || !name || !party) continue;
      const limit = MULTI_POSITIONS.includes(pos) ? 2 : 1;
      const count = byPos[pos].filter((x) => String(x.party || "").toUpperCase() === party && String(x.organization || "").toUpperCase() === organization.toUpperCase()).length;
      if (count >= limit) return c.json({ error: `Party '${party}' already has ${limit} candidate(s) for ${pos}.` }, 400);
      byPos[pos].push({ id, name, party, organization, img: item.img || "none" });
      changed.add(pos);
    }
    await Promise.all([...changed].map((pos) => firestoreSet(c.env, `candidates/${pos}`, { options: byPos[pos] })));
    await logAdminAction(c, "ADD_PARTY", { positions: [...changed] });
    return c.json({ success: true });
  });

  app.post("/admin/delete", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const position = sanitizeInput(body.position || "");
    const candidateId = sanitizeInput(body.candidateId || "");
    const partyName = sanitizeInput(body.partyName || "").toUpperCase();
    if (partyName) {
      const docs = await firestoreList(c.env, "candidates");
      await Promise.all(docs.map((d) => {
        const next = (d.options || []).filter((x) => String(x.party || "").toUpperCase() !== partyName);
        return next.length !== (d.options || []).length ? firestoreSet(c.env, `candidates/${d._docId}`, { options: next }) : Promise.resolve();
      }));
      await logAdminAction(c, "DELETE_PARTY", { partyName });
      return c.json({ success: true });
    }
    if (position && candidateId) {
      const doc = await firestoreGet(c.env, `candidates/${position}`);
      const next = (doc?.options || []).filter((x) => String(x.id) !== candidateId);
      await firestoreSet(c.env, `candidates/${position}`, { options: next });
      await logAdminAction(c, "DELETE_CANDIDATE", { position, candidateId });
      return c.json({ success: true });
    }
    return c.json({ error: "Bad Params" }, 400);
  });

  app.post("/admin/publish/candidates", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const rtdbStatus = await rtdbGet(c.env, "status").catch(() => ({}));
    const body = await c.req.json().catch(() => ({}));
    if (rtdbStatus?.isLive === true && body.allowWhileLive !== true) {
      return c.json({ error: "Candidates are locked while the election is live." }, 409);
    }
    const docs = await firestoreList(c.env, "candidates");
    const payload = Object.fromEntries(ALL_POSITIONS.map((p) => [p, []]));
    for (const d of docs) if (payload[d._docId]) payload[d._docId] = d.options || [];
    await firestoreSet(c.env, "app_config/candidates_static", { payload, lastUpdated: new Date().toISOString() });
    await logAdminAction(c, "PUBLISH_CANDIDATES", { success: true });
    return c.json({ success: true, message: "Candidates published successfully." });
  });

  app.get("/admin/status", requireAuth, requireRole("admin"), async (c) => {
    const staticDoc = await firestoreGet(c.env, "app_config/candidates_static");
    return c.json({ candidates: staticDoc?.lastUpdated || "Not yet loaded", results: new Date().toISOString() });
  });
}
