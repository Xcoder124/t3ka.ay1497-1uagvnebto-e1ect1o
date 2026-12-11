import { firestoreAdd, firestoreDelete, firestoreList, rtdbGet } from "../lib/firebase.js";
import { getVoterRoster } from "./voters.js";
import { sanitizeInput } from "../lib/crypto.js";
import { logAdminAction, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

function normalizeClassroomKey(grade, section) {
  const g = String(grade || "").replace(/^grade\s*/i, "").trim().toLowerCase();
  const s = String(section || "").trim().toLowerCase();
  return `${g}|${s}`;
}

export function registerAdviserRoutes(app) {
  app.get("/admin/advisers", requireAuth, requireRole("admin"), async (c) => {
    const [advisersRaw, voters, liveStatus] = await Promise.all([
      firestoreList(c.env, "room_advisers"),
      getVoterRoster(c.env).then((r) => r.voters || []),
      rtdbGet(c.env, "voterStatus").catch(() => ({}))
    ]);
    const stats = Object.create(null);
    for (const v of voters) {
      const k = normalizeClassroomKey(v.grade, v.section);
      if (!stats[k]) stats[k] = { students: 0, voted: 0 };
      stats[k].students += 1;
      const live = liveStatus?.[v._docId] || {};
      if (live.hasVoted === true || v.hasVoted === true) stats[k].voted += 1;
    }
    const advisers = advisersRaw
      .map((d) => {
        const st = stats[normalizeClassroomKey(d.grade, d.section)] || { students: 0, voted: 0 };
        return { id: d._docId, name: d.name || "", grade: d.grade || "", section: d.section || "", students: st.students, status: st.voted > 0 ? "ACTIVE" : "INACTIVE" };
      })
      .sort((a, b) => a.grade.localeCompare(b.grade) || a.section.localeCompare(b.section) || a.name.localeCompare(b.name));
    return c.json({ advisers });
  });

  app.post("/admin/advisers", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const name = sanitizeInput(body.name || "");
    const grade = sanitizeInput(body.grade || "");
    const section = sanitizeInput(body.section || "");
    if (!name || !grade || !section) return c.json({ error: "Room adviser name, grade level, and section handled are required." }, 400);
    const u = c.get("user");
    const created = await firestoreAdd(c.env, "room_advisers", { name, grade, section, createdBy: u?.email || u?.uid || "admin", createdAtMs: Date.now() });
    await logAdminAction(c, "REGISTER_CLASSROOM_ADVISER", { id: created._docId, name, grade, section });
    return c.json({ success: true, adviser: { id: created._docId, name, grade, section, students: 0, status: "INACTIVE" } }, 201);
  });

  app.delete("/admin/advisers/:id", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const id = sanitizeInput(c.req.param("id") || "");
    if (!id) return c.json({ error: "Adviser ID is required." }, 400);
    await firestoreDelete(c.env, `room_advisers/${encodeURIComponent(id)}`);
    await logAdminAction(c, "DELETE_CLASSROOM_ADVISER", { id });
    return c.json({ success: true });
  });
}
