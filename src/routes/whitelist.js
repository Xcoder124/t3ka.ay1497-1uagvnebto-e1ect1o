import {
  buildSetWrite,
  firestoreCommit,
  firestoreGet,
  firestoreRunQuery,
  firestoreSet
} from "../lib/firebase.js";
import {
  buildWhitelistToken,
  getAssistedDeviceFingerprint,
  getAssistedDeviceFingerprintCandidates,
  getManilaDateKey,
  getVotingPcDeviceId,
  hashWhitelistToken,
  isLikelyPcDeviceRequest,
  isVotingPcDeviceRequest,
  normalizeClientIp,
  sanitizeInput,
  toMillis
} from "../lib/crypto.js";
import { getClientIp, logAdminAction, requireAuth, requireRole, verifyCSRF } from "../middleware/auth.js";

export const STRICT_PROTOCOLS_DEFAULT_MAX_DEVICES = 30;
export const STRICT_PROTOCOLS_MAX_LIMIT = 60;
export const WHITELIST_USE_EXTRA_DEVICES = "extra_devices";
export const WHITELIST_USE_PC_VOTING_SESSION = "pc_voting_session";
export const BADGE_TRUSTED_STUDENT_DEVICE = "trusted_student_device";
export const BADGE_FACILITY_VOTING_DEVICE = "facility_voting_device";
export const FACULTY_GRADE_LEVEL = "Faculty";
export const FACULTY_DEVICE_NAME_PREFIX = "Faculty Device";
export const WHITELIST_TOKEN_ACTIVATION_TTL_MS = 2 * 60 * 60 * 1000;

export function getRepresentativeFirstName(name = "") {
  return String(name || "").trim().split(/\s+/).filter(Boolean)[0] || "Representative";
}

export function isFacultyGradeLevel(value = "") {
  return String(value || "").trim().toLowerCase() === FACULTY_GRADE_LEVEL.toLowerCase();
}

export function buildFacultyDeviceName(number) {
  return `${FACULTY_DEVICE_NAME_PREFIX} ${number}`;
}

export function extractFacultyDeviceNumber(data = {}) {
  const numeric = Number(data.facultyDeviceNumber);
  if (Number.isInteger(numeric) && numeric > 0) return numeric;
  const label = `${data.representativeName || ""} ${data.deviceName || ""}`;
  const match = label.match(/Faculty Device\s+(\d+)/i);
  return match ? Number(match[1]) : null;
}

export function isPcVotingSessionRecord(data = {}) {
  return data.badgeType === BADGE_FACILITY_VOTING_DEVICE && data.useFor === WHITELIST_USE_PC_VOTING_SESSION;
}

export function getSharedPcDeviceLimit(data = {}) {
  const rawLimit = Number(data.sharedPcDeviceLimit);
  if (data.applyToOtherPcDevicesOnSameIp !== true || !Number.isFinite(rawLimit)) return 1;
  return Math.max(1, Math.floor(rawLimit));
}

export function getNextFacultyDeviceNumberFromDevices(devices = []) {
  const used = new Set();
  for (const device of devices) {
    const looksFaculty =
      isFacultyGradeLevel(device.representativeGradeLevel || device.gradeLevel) ||
      /Faculty Device\s+\d+/i.test(String(device.representativeName || device.deviceName || ""));
    if (!looksFaculty) continue;
    const n = extractFacultyDeviceNumber(device);
    if (Number.isInteger(n) && n > 0) used.add(n);
  }
  let next = 1;
  while (used.has(next)) next += 1;
  return next;
}

export function isActiveAssistedDeviceData(data, expiresAtMs, c) {
  if (!data || data.revoked === true) return false;
  if (!expiresAtMs || expiresAtMs <= Date.now()) return false;
  if (!isPcVotingSessionRecord(data)) return true;

  const recordIp = normalizeClientIp(data.deviceIp || data.sharedIpScope || "");
  const requestIp = getClientIp(c);
  const recognizedVotingPc =
    data.pcVotingDevice === true ||
    data.source === "whitelist_token" ||
    data.source === "shared_pc_ip_session";

  return (
    recognizedVotingPc &&
    isVotingPcDeviceRequest(c) &&
    recordIp !== "Unknown" &&
    requestIp !== "Unknown" &&
    recordIp === requestIp
  );
}

export function buildAssistedDeviceStatusPayload(data, expiresAtMs) {
  return {
    active: true,
    queueBypass: data.queueBypass === true,
    tokenPreview: data.tokenPreview || "----...----",
    representativeName: data.representativeName || "Unknown Representative",
    gradeLevel: data.representativeGradeLevel || "",
    facultyDeviceNumber: extractFacultyDeviceNumber(data),
    badgeType: data.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
    useFor: data.useFor || "",
    deviceName: data.deviceName || "Representative Device",
    pcVotingSession: isPcVotingSessionRecord(data),
    applyToOtherPcDevicesOnSameIp: data.applyToOtherPcDevicesOnSameIp === true,
    sharedPcDeviceLimit: data.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(data) : null,
    expiresAt: new Date(expiresAtMs).toISOString()
  };
}

export async function getStrictProtocolSettings(env) {
  const doc = await firestoreGet(env, "settings/strictProtocols").catch(() => null);
  const raw = Number(doc?.maxDevices);
  const maxDevices = Number.isFinite(raw)
    ? Math.min(STRICT_PROTOCOLS_MAX_LIMIT, Math.max(1, raw))
    : STRICT_PROTOCOLS_DEFAULT_MAX_DEVICES;
  return { maxDevices };
}

export async function getActiveWhitelistedDevices(env) {
  const docs = await firestoreRunQuery(env, "activated_devices", {
    where: [["revoked", "==", false]]
  });
  const nowMs = Date.now();
  const devices = [];
  for (const data of docs) {
    const expiresAtMs = toMillis(data.expiresAt || data.expiresAtMs);
    if (!expiresAtMs || expiresAtMs <= nowMs) continue;
    devices.push({
      id: data._docId,
      deviceName: data.deviceName || "Representative Device",
      representativeName: data.representativeName || "Unknown Representative",
      representativeGradeLevel: data.representativeGradeLevel || "",
      facultyDeviceNumber: extractFacultyDeviceNumber(data),
      tokenHash: data.tokenHash || "",
      tokenPreview: data.tokenPreview || "----...----",
      deviceIp: data.deviceIp || "Unknown",
      badgeType: data.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
      useFor: data.useFor || WHITELIST_USE_EXTRA_DEVICES,
      queueBypass: data.queueBypass === true,
      pcVotingDevice: data.pcVotingDevice === true,
      applyToOtherPcDevicesOnSameIp: data.applyToOtherPcDevicesOnSameIp === true,
      sharedPcDeviceLimit: data.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(data) : null,
      source: data.source || "whitelist_token",
      activatedAt: toMillis(data.activatedAt || data.activatedAtMs) ? new Date(toMillis(data.activatedAt || data.activatedAtMs)).toISOString() : null,
      expiresAt: new Date(expiresAtMs).toISOString()
    });
  }
  devices.sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt));
  return devices;
}

export async function getPendingWhitelistTokens(env) {
  const docs = await firestoreRunQuery(env, "whitelist_tokens", {
    where: [["revoked", "==", false]]
  });
  const nowMs = Date.now();
  const tokens = [];
  for (const data of docs) {
    const expiresAtMs = toMillis(data.expiresAt || data.expiresAtMs);
    const activationLimit = Number(data.activationLimit || 1);
    const activationCount = Number(data.activationCount || 0);
    if (!expiresAtMs || expiresAtMs <= nowMs || activationCount >= activationLimit) continue;
    tokens.push({
      id: data._docId,
      tokenHash: data._docId,
      tokenPreview: data.tokenPreview || "----...----",
      representativeName: data.representativeName || "Unknown Representative",
      representativeFirstName: data.representativeFirstName || getRepresentativeFirstName(data.representativeName),
      gradeLevel: data.gradeLevel || "",
      facultyDeviceNumber: Number.isInteger(Number(data.facultyDeviceNumberPreview)) && Number(data.facultyDeviceNumberPreview) > 0
        ? Number(data.facultyDeviceNumberPreview)
        : extractFacultyDeviceNumber(data),
      badgeType: data.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
      useFor: data.useFor || WHITELIST_USE_EXTRA_DEVICES,
      privilegeDurationMs: Number(data.privilegeDurationMs || 0),
      applyToOtherPcDevicesOnSameIp: data.applyToOtherPcDevicesOnSameIp === true,
      sharedPcDeviceLimit: data.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(data) : null,
      activationLimit,
      activationCount,
      expiresAt: new Date(expiresAtMs).toISOString(),
      tokenExpiresAt: new Date(expiresAtMs).toISOString()
    });
  }
  tokens.sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt));
  return tokens;
}

export async function resolveAssistedDeviceForRequest(c) {
  const fingerprints = getAssistedDeviceFingerprintCandidates(c);
  for (const fp of fingerprints) {
    const data = await firestoreGet(c.env, `activated_devices/${fp}`).catch(() => null);
    if (!data) continue;
    const expMs = toMillis(data.expiresAt || data.expiresAtMs);
    if (isActiveAssistedDeviceData(data, expMs, c)) {
      return { id: fp, data, expiresAtMs: expMs };
    }
  }

  if (!isVotingPcDeviceRequest(c)) return null;
  const deviceIp = getClientIp(c);
  if (!deviceIp || deviceIp === "Unknown") return null;

  const ipDocs = await firestoreRunQuery(c.env, "activated_devices", {
    where: [["deviceIp", "==", deviceIp]]
  }).catch(() => []);

  const nowMs = Date.now();
  const candidates = [];
  for (const data of ipDocs) {
    const expMs = toMillis(data.expiresAt || data.expiresAtMs);
    if (
      data.revoked !== true &&
      data.applyToOtherPcDevicesOnSameIp === true &&
      getSharedPcDeviceLimit(data) >= 2 &&
      isPcVotingSessionRecord(data) &&
      data.pcVotingDevice !== false &&
      expMs > nowMs
    ) {
      candidates.push({ id: data._docId, data, expiresAtMs: expMs });
    }
  }
  candidates.sort((a, b) => b.expiresAtMs - a.expiresAtMs);
  const sourceSession = candidates[0];
  if (!sourceSession || !sourceSession.data.tokenHash) return null;

  const targetFp = getAssistedDeviceFingerprint(c);
  if (targetFp === sourceSession.id) return sourceSession;

  const [strictSettings, activeDevices, tokenDoc] = await Promise.all([
    getStrictProtocolSettings(c.env),
    getActiveWhitelistedDevices(c.env),
    firestoreGet(c.env, `whitelist_tokens/${sourceSession.data.tokenHash}`)
  ]);
  if (!tokenDoc || tokenDoc.revoked === true) return null;
  if (!activeDevices.some((d) => d.id === targetFp) && activeDevices.length >= strictSettings.maxDevices) return null;

  const sharedLimit = getSharedPcDeviceLimit(tokenDoc);
  const activeForToken = activeDevices.filter(
    (d) =>
      d.tokenHash === sourceSession.data.tokenHash &&
      normalizeClientIp(d.deviceIp || "") === deviceIp &&
      isPcVotingSessionRecord(d)
  ).length;
  if (activeForToken >= sharedLimit) return null;

  const repGrade = sourceSession.data.representativeGradeLevel || sourceSession.data.gradeLevel || "";
  const isFac = isFacultyGradeLevel(repGrade);
  const facNum = isFac ? getNextFacultyDeviceNumberFromDevices(activeDevices) : null;
  const repName = isFac ? buildFacultyDeviceName(facNum) : (sourceSession.data.representativeName || "Unknown Representative");
  const devName = isFac ? repName : `${getRepresentativeFirstName(repName)} Shared Voting PC`;

  const sharedData = {
    deviceFingerprint: targetFp,
    deviceName: devName,
    deviceIp,
    representativeName: repName,
    representativeGradeLevel: repGrade,
    facultyDeviceNumber: facNum,
    tokenHash: sourceSession.data.tokenHash,
    tokenPreview: sourceSession.data.tokenPreview || "----...----",
    badgeType: BADGE_FACILITY_VOTING_DEVICE,
    useFor: WHITELIST_USE_PC_VOTING_SESSION,
    queueBypass: true,
    revoked: false,
    pcVotingDevice: true,
    clientSurface: "votePC",
    source: "shared_pc_ip_session",
    parentDeviceFingerprint: sourceSession.id,
    sharedIpScope: deviceIp,
    applyToOtherPcDevicesOnSameIp: true,
    sharedPcDeviceLimit: sharedLimit,
    activatedAtMs: Date.now(),
    lastValidatedAtMs: Date.now(),
    expiresAt: new Date(sourceSession.expiresAtMs).toISOString(),
    expiresAtMs: sourceSession.expiresAtMs
  };
  await firestoreSet(c.env, `activated_devices/${targetFp}`, sharedData);
  return { id: targetFp, data: sharedData, expiresAtMs: sourceSession.expiresAtMs };
}

export function registerWhitelistRoutes(app) {
  app.post("/admin/whitelist-tokens", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    let representativeName = sanitizeInput(body.representativeName || "");
    let representativeFirstName = getRepresentativeFirstName(representativeName);
    const gradeLevel = sanitizeInput(String(body.gradeLevel || ""));
    const useFor = sanitizeInput(body.useFor || "");
    const badgeType = sanitizeInput(body.badgeType || "");
    const applyToOtherPcDevicesOnSameIp = body.applyToOtherPcDevicesOnSameIp === true;
    const sharedPcDeviceLimitRaw = Number(body.sharedPcDeviceLimit);
    const isFacultyDeviceToken = isFacultyGradeLevel(gradeLevel);

    const allowedGrades = new Set(["7", "8", "9", "10", "11", "12", FACULTY_GRADE_LEVEL]);
    const allowedBadgeTypes = new Set([BADGE_TRUSTED_STUDENT_DEVICE, BADGE_FACILITY_VOTING_DEVICE]);
    const allowedUseFor = new Set([WHITELIST_USE_EXTRA_DEVICES, WHITELIST_USE_PC_VOTING_SESSION]);

    if (!representativeName && !isFacultyDeviceToken) return c.json({ error: "Representative name is required." }, 400);
    if (!allowedGrades.has(gradeLevel)) return c.json({ error: "A valid grade level from G7 to G12 or Faculty is required." }, 400);
    if (!allowedUseFor.has(useFor)) return c.json({ error: "A valid whitelist privilege is required." }, 400);
    if (!allowedBadgeTypes.has(badgeType)) return c.json({ error: "A valid badge type is required." }, 400);
    if (useFor === WHITELIST_USE_PC_VOTING_SESSION && badgeType !== BADGE_FACILITY_VOTING_DEVICE) {
      return c.json({ error: "PC Voting Session privilege is only allowed for Facility Voting Device tokens." }, 400);
    }
    if (applyToOtherPcDevicesOnSameIp && (useFor !== WHITELIST_USE_PC_VOTING_SESSION || badgeType !== BADGE_FACILITY_VOTING_DEVICE)) {
      return c.json({ error: "Shared school Wi-Fi/IP access is only allowed for Facility Voting Device PC Voting Session tokens." }, 400);
    }

    const requestedPrivilegeExpiresAt = new Date(body.expiresAt);
    if (Number.isNaN(requestedPrivilegeExpiresAt.getTime())) {
      return c.json({ error: "A valid privilege expiration time is required." }, 400);
    }

    const now = new Date();
    const maxExpiry = new Date(now.getTime() + 5 * 60 * 60 * 1000);
    const tokenExpiresAt = new Date(now.getTime() + WHITELIST_TOKEN_ACTIVATION_TTL_MS);
    const hasExtendedPcSessionExpiry = useFor === WHITELIST_USE_PC_VOTING_SESSION && badgeType === BADGE_FACILITY_VOTING_DEVICE;

    if (requestedPrivilegeExpiresAt <= now) return c.json({ error: "Privilege expiration must be in the future." }, 400);
    if (!hasExtendedPcSessionExpiry && requestedPrivilegeExpiresAt > maxExpiry) {
      return c.json({ error: "Privilege expiration cannot exceed a 5-hour validity window." }, 400);
    }
    if (!hasExtendedPcSessionExpiry && getManilaDateKey(requestedPrivilegeExpiresAt) !== getManilaDateKey(now)) {
      return c.json({ error: "Privilege expiration must remain within the current calendar day." }, 400);
    }

    const privilegeDurationMs = requestedPrivilegeExpiresAt.getTime() - now.getTime();
    const [strictSettings, activeDevices, pendingTokens] = await Promise.all([
      getStrictProtocolSettings(c.env),
      getActiveWhitelistedDevices(c.env),
      getPendingWhitelistTokens(c.env)
    ]);

    const sharedPcDeviceLimit = applyToOtherPcDevicesOnSameIp ? Math.floor(sharedPcDeviceLimitRaw) : 1;
    if (
      applyToOtherPcDevicesOnSameIp &&
      (!Number.isInteger(sharedPcDeviceLimit) || sharedPcDeviceLimit < 2 || sharedPcDeviceLimit > strictSettings.maxDevices)
    ) {
      return c.json({ error: `Shared PC device limit must be a whole number from 2 to ${strictSettings.maxDevices}.` }, 400);
    }

    const reservedPendingSlots = pendingTokens.reduce((sum, t) => sum + getSharedPcDeviceLimit(t), 0);
    if (activeDevices.length + reservedPendingSlots + sharedPcDeviceLimit > strictSettings.maxDevices) {
      return c.json({ error: `Whitelist limit reached. Maximum assisted-device capacity is ${strictSettings.maxDevices}.` }, 400);
    }

    const facultyDeviceNumberPreview = isFacultyDeviceToken ? getNextFacultyDeviceNumberFromDevices(activeDevices) : null;
    if (isFacultyDeviceToken) {
      representativeName = buildFacultyDeviceName(facultyDeviceNumberPreview);
      representativeFirstName = "e-boto";
    }

    const rawToken = buildWhitelistToken();
    const tokenHash = hashWhitelistToken(rawToken);
    const tokenPreview = `${rawToken.slice(0, 4)}...${rawToken.slice(-4)}`;
    const u = c.get("user");

    await firestoreSet(c.env, `whitelist_tokens/${tokenHash}`, {
      tokenHash,
      tokenPreview,
      representativeName,
      representativeFirstName,
      gradeLevel,
      facultyDeviceToken: isFacultyDeviceToken,
      facultyDeviceNumberPreview,
      useFor,
      badgeType,
      status: "active",
      revoked: false,
      queueBypass: true,
      queueBypassOnly: true,
      pcVotingSession: useFor === WHITELIST_USE_PC_VOTING_SESSION,
      applyToOtherPcDevicesOnSameIp,
      sharedPcDeviceLimit,
      privilegeDurationMs,
      requestedPrivilegeExpiresAt: requestedPrivilegeExpiresAt.toISOString(),
      activationLimit: 1,
      activationCount: 0,
      createdBy: u?.uid || "admin",
      createdAtMs: Date.now(),
      expiresAt: tokenExpiresAt.toISOString(),
      expiresAtMs: tokenExpiresAt.getTime()
    }, false);

    await logAdminAction(c, "CREATE_WHITELIST_TOKEN", { tokenPreview, representativeName, gradeLevel, useFor, badgeType });
    return c.json({
      success: true,
      token: rawToken,
      tokenPreview,
      representativeName,
      representativeFirstName,
      gradeLevel,
      facultyDeviceToken: isFacultyDeviceToken,
      facultyDeviceNumberPreview,
      useFor,
      badgeType,
      applyToOtherPcDevicesOnSameIp,
      sharedPcDeviceLimit,
      expiresAt: tokenExpiresAt.toISOString(),
      tokenExpiresAt: tokenExpiresAt.toISOString(),
      requestedPrivilegeExpiresAt: requestedPrivilegeExpiresAt.toISOString(),
      privilegeDurationMs,
      activationLimit: 1
    });
  });

  app.get("/admin/whitelist-devices", requireAuth, requireRole("admin"), async (c) => {
    const [strictSettings, devices, pendingTokens] = await Promise.all([
      getStrictProtocolSettings(c.env),
      getActiveWhitelistedDevices(c.env),
      getPendingWhitelistTokens(c.env)
    ]);

    const entries = [
      ...pendingTokens.map((t) => ({
        type: "token",
        id: t.id,
        representativeName: t.representativeName,
        representativeFirstName: t.representativeFirstName,
        gradeLevel: t.gradeLevel,
        facultyDeviceNumber: t.facultyDeviceNumber || null,
        deviceName: isFacultyGradeLevel(t.gradeLevel) ? t.representativeName : `${t.representativeFirstName} Device`,
        tokenPreview: t.tokenPreview,
        deviceIp: "Awaiting activation",
        badgeType: t.badgeType,
        useFor: t.useFor,
        applyToOtherPcDevicesOnSameIp: t.applyToOtherPcDevicesOnSameIp === true,
        sharedPcDeviceLimit: t.sharedPcDeviceLimit || null,
        expiresAt: t.expiresAt,
        status: "Pending Activation"
      })),
      ...devices.map((d) => ({
        type: "device",
        id: d.id,
        representativeName: d.representativeName,
        representativeGradeLevel: d.representativeGradeLevel,
        gradeLevel: d.representativeGradeLevel,
        facultyDeviceNumber: d.facultyDeviceNumber || null,
        deviceName: d.deviceName,
        tokenPreview: d.tokenPreview,
        deviceIp: d.deviceIp,
        badgeType: d.badgeType,
        useFor: d.useFor,
        applyToOtherPcDevicesOnSameIp: d.applyToOtherPcDevicesOnSameIp === true,
        sharedPcDeviceLimit: d.sharedPcDeviceLimit || null,
        pcVotingDevice: d.pcVotingDevice === true,
        source: d.source || "whitelist_token",
        expiresAt: d.expiresAt,
        status: "Active"
      }))
    ].sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt));

    const activeFacultyDeviceCount = devices.filter((d) =>
      isFacultyGradeLevel(d.representativeGradeLevel) || /Faculty Device\s+\d+/i.test(String(d.representativeName || d.deviceName || ""))
    ).length;

    return c.json({
      success: true,
      maxDevices: strictSettings.maxDevices,
      activeCount: devices.length,
      activeFacultyDeviceCount,
      nextFacultyDeviceNumber: getNextFacultyDeviceNumberFromDevices(devices),
      entries
    });
  });

  app.post("/admin/whitelist/revoke", requireAuth, requireRole("admin"), verifyCSRF, async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const kind = sanitizeInput(body.kind || "");
    const id = sanitizeInput(body.id || "");
    if (!kind || !id || !["token", "device"].includes(kind)) {
      return c.json({ error: "A valid whitelist record is required." }, 400);
    }
    const u = c.get("user");
    const revokedAtMs = Date.now();
    const revokedBy = u?.uid || "admin";

    if (kind === "token") {
      const tokenDoc = await firestoreGet(c.env, `whitelist_tokens/${encodeURIComponent(id)}`);
      if (!tokenDoc) return c.json({ error: "Whitelist token not found." }, 404);
      await firestoreSet(c.env, `whitelist_tokens/${encodeURIComponent(id)}`, { revoked: true, status: "revoked", revokedAtMs, revokedBy });
      await logAdminAction(c, "REVOKE_WHITELIST_TOKEN", { tokenHash: id });
    } else {
      const devDoc = await firestoreGet(c.env, `activated_devices/${encodeURIComponent(id)}`);
      if (!devDoc) return c.json({ error: "Activated device not found." }, 404);
      const writes = [buildSetWrite(c.env, `activated_devices/${encodeURIComponent(id)}`, { revoked: true, revokedAtMs, revokedBy })];
      const isSharedPc = !!devDoc.tokenHash && devDoc.applyToOtherPcDevicesOnSameIp === true && isPcVotingSessionRecord(devDoc);
      if (devDoc.tokenHash && !isSharedPc) {
        writes.push(buildSetWrite(c.env, `whitelist_tokens/${devDoc.tokenHash}`, { revoked: true, status: "revoked", revokedAtMs, revokedBy }));
      }
      await firestoreCommit(c.env, writes);
      await logAdminAction(c, "REVOKE_WHITELIST_DEVICE", { deviceId: id, tokenHash: devDoc.tokenHash || null });
    }
    return c.json({ success: true });
  });

  app.post("/activate/:token", async (c) => {
    const rawToken = String(c.req.param("token") || "").trim();
    if (!rawToken) return c.json({ error: "Token not found." }, 404);

    const tokenHash = hashWhitelistToken(rawToken);
    const deviceFingerprint = getAssistedDeviceFingerprint(c);
    const deviceIp = getClientIp(c);
    const [tokenData, existingDevice] = await Promise.all([
      firestoreGet(c.env, `whitelist_tokens/${tokenHash}`),
      firestoreGet(c.env, `activated_devices/${deviceFingerprint}`)
    ]);

    if (!tokenData) return c.json({ error: "Token not found." }, 404);
    const nowMs = Date.now();
    const tokenExpiresAtMs = toMillis(tokenData.expiresAt || tokenData.expiresAtMs);
    const tokenIsPcVotingSession = isPcVotingSessionRecord(tokenData);
    const tokenGradeLevel = tokenData.gradeLevel || "";
    const tokenIsFacultyDevice = isFacultyGradeLevel(tokenGradeLevel);

    if (tokenIsPcVotingSession && (!isLikelyPcDeviceRequest(c) || !getVotingPcDeviceId(c))) {
      return c.json({ error: "PC Voting Session tokens can only be activated from a recognized PC voting device." }, 403);
    }

    const existingExpiryMs = toMillis(existingDevice?.expiresAt || existingDevice?.expiresAtMs);
    const isExistingActive = existingDevice && existingDevice.revoked !== true && existingExpiryMs > nowMs;

    if (isExistingActive && existingDevice.tokenHash === tokenHash) {
      if (tokenIsPcVotingSession && normalizeClientIp(existingDevice.deviceIp || "") !== deviceIp) {
        return c.json({ error: "This PC Voting Session token is restricted to the school Wi-Fi/IP address where it was activated." }, 403);
      }
      return c.json({
        success: true,
        activated: true,
        alreadyActive: true,
        queueBypass: existingDevice.queueBypass === true,
        tokenPreview: tokenData.tokenPreview,
        representativeName: existingDevice.representativeName || tokenData.representativeName,
        gradeLevel: existingDevice.representativeGradeLevel || tokenGradeLevel,
        facultyDeviceNumber: extractFacultyDeviceNumber(existingDevice),
        badgeType: tokenData.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
        useFor: tokenData.useFor || WHITELIST_USE_EXTRA_DEVICES,
        applyToOtherPcDevicesOnSameIp: tokenData.applyToOtherPcDevicesOnSameIp === true,
        sharedPcDeviceLimit: tokenData.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(tokenData) : null,
        expiresAt: new Date(existingExpiryMs).toISOString(),
        deviceIp: existingDevice.deviceIp || deviceIp,
        deviceName: existingDevice.deviceName || "Representative Device"
      });
    }

    if (isExistingActive) {
      return c.json({ error: "This device already has an active activation token. Wait until the current privilege expires or revoke it before activating another token." }, 403);
    }
    if (tokenData.revoked === true) return c.json({ error: "This activation token has been revoked." }, 403);
    if (!tokenExpiresAtMs || tokenExpiresAtMs <= nowMs) {
      return c.json({ error: "This activation token has expired because it was not activated within 2 hours." }, 410);
    }

    const activationLimit = Number(tokenData.activationLimit || 1);
    const activationCount = Number(tokenData.activationCount || 0);
    const privilegeDurationMs = Number(tokenData.privilegeDurationMs || 0);
    if (!Number.isFinite(privilegeDurationMs) || privilegeDurationMs <= 0) return c.json({ error: "Token is no longer valid." }, 410);
    if (activationCount >= activationLimit) return c.json({ error: "This activation token has already reached its activation limit." }, 403);

    const activeDevices = tokenIsFacultyDevice ? await getActiveWhitelistedDevices(c.env) : [];
    const facultyDeviceNumber = tokenIsFacultyDevice ? getNextFacultyDeviceNumberFromDevices(activeDevices) : null;
    const activatedRepresentativeName = tokenIsFacultyDevice
      ? buildFacultyDeviceName(facultyDeviceNumber)
      : (tokenData.representativeName || "Unknown Representative");
    const deviceName = tokenIsFacultyDevice
      ? activatedRepresentativeName
      : `${getRepresentativeFirstName(tokenData.representativeFirstName || activatedRepresentativeName)} Device`;

    const deviceExpiresAtMs = nowMs + privilegeDurationMs;
    const nextActivationCount = activationCount + 1;

    await firestoreCommit(c.env, [
      buildSetWrite(c.env, `activated_devices/${deviceFingerprint}`, {
        deviceFingerprint,
        deviceName,
        deviceIp,
        representativeName: activatedRepresentativeName,
        representativeGradeLevel: tokenGradeLevel,
        facultyDeviceNumber,
        tokenHash,
        tokenPreview: tokenData.tokenPreview,
        badgeType: tokenData.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
        useFor: tokenData.useFor || WHITELIST_USE_EXTRA_DEVICES,
        applyToOtherPcDevicesOnSameIp: tokenData.applyToOtherPcDevicesOnSameIp === true,
        sharedPcDeviceLimit: tokenData.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(tokenData) : null,
        pcVotingDevice: tokenIsPcVotingSession,
        clientSurface: tokenIsPcVotingSession ? "activate" : "activation",
        sharedIpScope: tokenIsPcVotingSession && tokenData.applyToOtherPcDevicesOnSameIp === true ? deviceIp : null,
        queueBypass: true,
        revoked: false,
        activatedAtMs: nowMs,
        lastValidatedAtMs: nowMs,
        expiresAt: new Date(deviceExpiresAtMs).toISOString(),
        expiresAtMs: deviceExpiresAtMs,
        source: "whitelist_token"
      }, { merge: true }),
      buildSetWrite(c.env, `whitelist_tokens/${tokenHash}`, {
        activationCount: nextActivationCount,
        activatedAtMs: nowMs,
        lastUsedAtMs: nowMs,
        status: nextActivationCount >= activationLimit ? "consumed" : "active",
        representativeName: activatedRepresentativeName,
        facultyDeviceNumberPreview: facultyDeviceNumber
      }, { merge: true, currentDocument: tokenData._updateTime ? { updateTime: tokenData._updateTime } : { exists: true } })
    ]);

    return c.json({
      success: true,
      activated: true,
      alreadyActive: false,
      queueBypass: true,
      tokenPreview: tokenData.tokenPreview,
      representativeName: activatedRepresentativeName,
      gradeLevel: tokenGradeLevel,
      facultyDeviceNumber,
      badgeType: tokenData.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
      useFor: tokenData.useFor || WHITELIST_USE_EXTRA_DEVICES,
      applyToOtherPcDevicesOnSameIp: tokenData.applyToOtherPcDevicesOnSameIp === true,
      sharedPcDeviceLimit: tokenData.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(tokenData) : null,
      activatedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(deviceExpiresAtMs).toISOString(),
      deviceIp,
      deviceName
    });
  });
}
