import { firestoreGet, firestoreList, firestoreSet, rtdbGet } from "../lib/firebase.js";
import { hashCandidateId, sanitizeInput } from "../lib/crypto.js";
import { clearResolvedAlerts, createAlert } from "../lib/alerts.js";
import { r2GetJson, r2PutJson } from "../lib/r2.js";
import { logAdminAction, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";
import { invalidateCache, memo } from "../lib/cache.js";

const ALL_POSITIONS = ["president", "vp", "secretary", "treasurer", "auditor", "pio", "protocol", "rep7", "rep8", "rep9", "rep10", "rep11", "rep12"];
const MULTI_POSITIONS = ["rep7", "rep8", "rep9", "rep10", "rep11", "rep12"];

const MOCK_CANDIDATES = [
  { position: "president", options: [{ name: "Juan Dela Cruz", party: "UNITY", image: "", hash: "mock_president_aabbcc11" }, { name: "Maria Santos", party: "VISION", image: "", hash: "mock_president_ddeeff22" }] },
  { position: "vp", options: [{ name: "Carlos Reyes", party: "UNITY", image: "", hash: "mock_vp_aabbcc11" }, { name: "Ana Villanueva", party: "VISION", image: "", hash: "mock_vp_ddeeff22" }] },
  { position: "secretary", options: [{ name: "Liza Bautista", party: "UNITY", image: "", hash: "mock_sec_aabbcc11" }, { name: "Jose Torres", party: "VISION", image: "", hash: "mock_sec_ddeeff22" }] },
  { position: "treasurer", options: [{ name: "Grace Manalo", party: "UNITY", image: "", hash: "mock_tre_aabbcc11" }, { name: "Ben Flores", party: "VISION", image: "", hash: "mock_tre_ddeeff22" }] },
  { position: "auditor", options: [{ name: "Nina Cruz", party: "UNITY", image: "", hash: "mock_aud_aabbcc11" }, { name: "Ramon Soriano", party: "VISION", image: "", hash: "mock_aud_ddeeff22" }] },
  { position: "pio", options: [{ name: "Ella Mendoza", party: "UNITY", image: "", hash: "mock_pio_aabbcc11" }, { name: "Mark Tan", party: "VISION", image: "", hash: "mock_pio_ddeeff22" }] },
  { position: "protocol", options: [{ name: "Cleo Santos", party: "UNITY", image: "", hash: "mock_pro_aabbcc11" }, { name: "Felix Aquino", party: "VISION", image: "", hash: "mock_pro_ddeeff22" }] },
  { position: "rep7", options: [{ name: "Kim Ramos", party: "UNITY", image: "", hash: "mock_rep7_aabbcc11" }, { name: "Leo Garcia", party: "VISION", image: "", hash: "mock_rep7_ddeeff22" }] },
  { position: "rep8", options: [{ name: "Mia Dela Rosa", party: "UNITY", image: "", hash: "mock_rep8_aabbcc11" }, { name: "Sam Navarro", party: "VISION", image: "", hash: "mock_rep8_ddeeff22" }] },
  { position: "rep9", options: [{ name: "Jay Domingo", party: "UNITY", image: "", hash: "mock_rep9_aabbcc11" }, { name: "Rosa Pascual", party: "VISION", image: "", hash: "mock_rep9_ddeeff22" }] },
  { position: "rep10", options: [{ name: "Pia Castillo", party: "UNITY", image: "", hash: "mock_rep10_aabbcc11" }, { name: "Noel Esguerra", party: "VISION", image: "", hash: "mock_rep10_ddeeff22" }] },
  { position: "rep11", options: [{ name: "Ria Evangelista", party: "UNITY", image: "", hash: "mock_rep11_aabbcc11" }, { name: "Dave Pangan", party: "VISION", image: "", hash: "mock_rep11_ddeeff22" }] },
  { position: "rep12", options: [{ name: "Ara Dizon", party: "UNITY", image: "", hash: "mock_rep12_aabbcc11" }, { name: "Ivan Lozano", party: "VISION", image: "", hash: "mock_rep12_ddeeff22" }] }
];

export async function getPublishedCandidatesPayload(env) {
  return memo("candidates:static", 60_000, async () => {
    if (env.EBOTO_CACHE) {
      const kv = await env.EBOTO_CACHE.get("candidates_static", "json").catch(() => null);
      if (kv?.payload) return kv;
    }
    const r2 = await r2GetJson(env, "public/candidates_static.json").catch(() => null);
    if (r2?.payload) return r2;
    const doc = await firestoreGet(env, "app_config/candidates_static");
    return doc || { payload: {}, lastUpdated: null };
  });
}

export function registerCandidateRoutes(app) {
  app.get("/candidates", async (c) => {
    const staticDoc = await getPublishedCandidatesPayload(c.env);
    const payload = staticDoc?.payload || {};
    const showAll = c.req.query("all") === "1";
    let activeOrg = String(c.req.query("organization") || "").trim();
    if (!showAll && !activeOrg) {
      const inst = await memo("config:institutionProfile", 60_000, () => firestoreGet(c.env, "settings/institutionProfile")).catch(() => null);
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

  app.get("/mock/candidates", async (c) => {
    const rtdbStatus = await rtdbGet(c.env, "status").catch(() => ({}));
    if (rtdbStatus?.isMockElection !== true) {
      return c.json({ error: "Mock mode is not currently active." }, 403);
    }
    c.header("Cache-Control", "no-store");
    return c.json(MOCK_CANDIDATES);
  });

  app.get("/admin/candidates", requireAuth, requireRole("admin"), async (c) => {
    const [docs, staticDoc] = await Promise.all([
      firestoreList(c.env, "candidates"),
      getPublishedCandidatesPayload(c.env)
    ]);
    const pubIds = new Set();
    Object.values(staticDoc?.payload || {}).forEach((opts) => (opts || []).forEach((x) => x?.id && pubIds.add(String(x.id))));
    const published = [];
    const unpublished = [];
    for (const d of docs) {
      const pos = d._docId;
      for (const o of d.options || []) {
        const isPub = !!(o?.id && pubIds.has(String(o.id)));
        const item = {
          id: o.id || "",
          position: pos,
          name: o.name || "",
          party: o.party || "Independent",
          organization: o.organization || "",
          img: o.img || "none",
          hash: o.hash || (o.id ? hashCandidateId(c.env, o.id) : ""),
          isPublished: isPub
        };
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
    const globalNames = new Set();
    const idByPos = Object.fromEntries(ALL_POSITIONS.map((p) => [p, new Set()]));

    for (const d of existingDocs) {
      if (!byPos[d._docId]) continue;
      const list = d.options || [];
      byPos[d._docId] = list;
      for (const item of list) {
        const orgKey = String(item.organization || "").toUpperCase().trim();
        const nameKey = String(item.name || "").toUpperCase().trim();
        if (nameKey) globalNames.add(`${orgKey}::${nameKey}`);
        if (item.id) idByPos[d._docId].add(String(item.id));
      }
    }

    const changed = new Set();
    for (const item of raw) {
      if (!item || !item.position || !item.id || !item.name) continue;
      const pos = sanitizeInput(item.position || "");
      const id = sanitizeInput(item.id || "");
      const name = sanitizeInput(item.name || "").toUpperCase().trim();
      const orgStr = sanitizeInput(item.organization || fallbackOrg || "").trim();
      const orgKey = orgStr.toUpperCase();
      const party = sanitizeInput(item.party || "").toUpperCase().trim();
      if (!ALL_POSITIONS.includes(pos)) return c.json({ error: `Invalid position '${pos}'.` }, 400);
      if (!party) return c.json({ error: `Missing party name for ${pos}.` }, 400);
      if (idByPos[pos].has(id)) return c.json({ error: `Candidate ID '${id}' already exists for ${pos}.` }, 400);
      if (globalNames.has(`${orgKey}::${name}`)) return c.json({ error: `ERROR: '${item.name}' is already a candidate${orgStr ? " in " + orgStr : ""}.` }, 400);

      const limit = MULTI_POSITIONS.includes(pos) ? 2 : 1;
      const count = byPos[pos].filter((x) => String(x.party || "").toUpperCase() === party && String(x.organization || "").toUpperCase() === orgKey).length;
      if (count >= limit) return c.json({ error: `Party '${party}' already has ${limit} candidate(s) for ${pos}${orgStr ? " in " + orgStr : ""}.` }, 400);

      globalNames.add(`${orgKey}::${name}`);
      idByPos[pos].add(id);
      byPos[pos].push({ id, name, party, organization: orgStr, img: item.img || "none" });
      changed.add(pos);
    }

    await Promise.all([...changed].map((pos) => firestoreSet(c.env, `candidates/${pos}`, { options: byPos[pos] })));
    await logAdminAction(c, "ADD_PARTY", { positions: [...changed] });
    await createAlert(c.env, "candidate_sync", "minor", "📢 Candidate Update Needed", "New candidates added but not published.", {}, 24 * 60 * 60 * 1000);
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
      return c.json({ error: "Candidates are locked while the election is live. Send allowWhileLive:true to override." }, 409);
    }
    const docs = await firestoreList(c.env, "candidates");
    const payload = Object.fromEntries(ALL_POSITIONS.map((p) => [p, []]));
    for (const d of docs) if (payload[d._docId]) payload[d._docId] = d.options || [];
    const lastUpdated = new Date().toISOString();
    const snapshot = { payload, lastUpdated };

    await Promise.all([
      firestoreSet(c.env, "app_config/candidates_static", snapshot),
      r2PutJson(c.env, "public/candidates_static.json", snapshot),
      c.env.EBOTO_CACHE ? c.env.EBOTO_CACHE.put("candidates_static", JSON.stringify(snapshot), { expirationTtl: 3600 }) : Promise.resolve()
    ]);
    await clearResolvedAlerts(c.env, "candidate_sync");
    await logAdminAction(c, "PUBLISH_CANDIDATES", { success: true, allowWhileLive: rtdbStatus?.isLive === true });
    return c.json({ success: true, message: "Candidates published successfully." });
  });

  app.get("/admin/status", requireAuth, requireRole("admin"), async (c) => {
    const staticDoc = await getPublishedCandidatesPayload(c.env);
    return c.json({ candidates: staticDoc?.lastUpdated || "Not yet loaded", results: new Date().toISOString() });
  });
}
