// Edge-compatible crypto, sanitization, device fingerprinting, and external fetch helpers (nodejs_compat)
import crypto from "node:crypto";

export const TIME_BUCKET_MS = 15 * 60 * 1000;
export const HEX64 = /^[a-f0-9]{64}$/;

export function sanitizeInput(input) {
  if (typeof input !== "string") return "";
  return input
    .replace(/[<>]/g, "")
    .replace(/javascript:/gi, "")
    .replace(/data:/gi, "")
    .replace(/vbscript:/gi, "")
    .replace(/on\w+\s*=/gi, "")
    .replace(/&#x0*[0-9a-f]+;/gi, "")
    .replace(/&#0*[0-9]+;/g, "")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
    .trim();
}

export function coarseMillis(ms = Date.now()) {
  return Math.floor(ms / TIME_BUCKET_MS) * TIME_BUCKET_MS;
}

export function toMillis(val) {
  if (val == null) return 0;
  if (typeof val === "number") return Number.isFinite(val) ? val : 0;
  if (typeof val === "string") {
    const t = new Date(val).getTime();
    return Number.isFinite(t) ? t : 0;
  }
  if (typeof val === "object") {
    if (typeof val._seconds === "number") return val._seconds * 1000 + Math.floor((val._nanoseconds || 0) / 1e6);
    if (typeof val.seconds === "number") return val.seconds * 1000 + Math.floor((val.nanoseconds || 0) / 1e6);
  }
  return 0;
}

export function timingSafeEqualString(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function deriveSubkey(secret, label) {
  return Buffer.from(
    crypto.hkdfSync("sha256", Buffer.from(String(secret)), Buffer.from("e-boto-tcihs/v1"), Buffer.from(label), 32)
  );
}

// Isolate-level scrypt key cache so per-request/per-voter loops never re-run scryptSync
const _scryptCache = new Map();
function getCachedScryptKey(secret, salt) {
  const cacheKey = `${salt}:${secret}`;
  let key = _scryptCache.get(cacheKey);
  if (!key) {
    key = crypto.scryptSync(secret, salt, 32);
    _scryptCache.set(cacheKey, key);
    if (_scryptCache.size > 16) _scryptCache.delete(_scryptCache.keys().next().value);
  }
  return key;
}

export function hashLVN(env, lvn) {
  return crypto.createHmac("sha256", env.LVN_SECRET).update(String(lvn).trim().toUpperCase()).digest("hex");
}

export function encryptLVN(env, lvn) {
  if (!lvn || !env.LVN_ENCRYPTION_KEY) return null;
  const key = getCachedScryptKey(env.LVN_ENCRYPTION_KEY, "e-boto-lvn-enc-salt-v1");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(String(lvn).trim(), "utf8"), cipher.final()]);
  return [iv.toString("hex"), cipher.getAuthTag().toString("hex"), ct.toString("hex")].join(":");
}

export function decryptLVN(env, blob) {
  if (!blob || typeof blob !== "string" || !env.LVN_ENCRYPTION_KEY) return null;
  try {
    const [ivHex, tagHex, ctHex] = blob.split(":");
    const key = getCachedScryptKey(env.LVN_ENCRYPTION_KEY, "e-boto-lvn-enc-salt-v1");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    return Buffer.concat([decipher.update(Buffer.from(ctHex, "hex")), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}

export function encryptAccessCode(env, code) {
  if (!code) return null;
  const key = getCachedScryptKey(env.BACKUP_SECRET || "", "e-boto-access-code-kdf-salt-v1");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(code.toUpperCase(), "utf8"), cipher.final()]);
  return `gcm2:${iv.toString("hex")}:${cipher.getAuthTag().toString("hex")}:${ct.toString("hex")}`;
}

export function decryptAccessCode(env, enc) {
  if (!enc || !enc.includes(":")) return null;
  try {
    if (enc.startsWith("gcm2:")) {
      const [, ivHex, tagHex, ctHex] = enc.split(":");
      const key = getCachedScryptKey(env.BACKUP_SECRET || "", "e-boto-access-code-kdf-salt-v1");
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
      decipher.setAuthTag(Buffer.from(tagHex, "hex"));
      return Buffer.concat([decipher.update(Buffer.from(ctHex, "hex")), decipher.final()]).toString("utf8");
    }
    const legacyKey = crypto.createHash("sha256").update(env.BACKUP_SECRET || "").digest();
    if (enc.startsWith("gcm:")) {
      const [, ivHex, tagHex, ctHex] = enc.split(":");
      const decipher = crypto.createDecipheriv("aes-256-gcm", legacyKey, Buffer.from(ivHex, "hex"));
      decipher.setAuthTag(Buffer.from(tagHex, "hex"));
      return Buffer.concat([decipher.update(Buffer.from(ctHex, "hex")), decipher.final()]).toString("utf8");
    }
    const [ivHex, ctHex] = enc.split(":");
    const decipher = crypto.createDecipheriv("aes-256-cbc", legacyKey, Buffer.from(ivHex, "hex"));
    return decipher.update(ctHex, "hex", "utf8") + decipher.final("utf8");
  } catch {
    return null;
  }
}

export function hashCandidateId(env, id) {
  return crypto.createHmac("sha256", env.CANDIDATE_SECRET).update(String(id)).digest("hex");
}

export function stableStringify(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(stableStringify).join(",") + "]";
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableStringify(obj[k])).join(",") + "}";
}

export function maskReceipt(env, receipt) {
  if (!receipt || typeof receipt !== "string" || receipt.length < 16) return { mask: "***", hash: null };
  const key = deriveSubkey(env.JWT_SECRET, "receipt-mask");
  return {
    mask: receipt.substring(0, 4) + "⋯" + receipt.substring(receipt.length - 4),
    hash: crypto.createHmac("sha256", key).update(receipt).digest("hex").substring(0, 16)
  };
}

export function ballotRetryKey(env, hashedLVN, canonicalSelections) {
  const key = deriveSubkey(env.VOTE_SIGN_SECRET, "ballot-retry");
  return crypto.createHmac("sha256", key).update(`${hashedLVN}:${canonicalSelections}`).digest("hex");
}

export function receiptCommitment(env, hashedLVN, receipt) {
  const key = deriveSubkey(env.VOTE_SIGN_SECRET, "receipt-commit");
  return crypto.createHmac("sha256", key).update(`${hashedLVN}:${receipt}`).digest("hex");
}

export function sealJson(env, obj) {
  const key = deriveSubkey(env.VOTE_SIGN_SECRET, "recovery-seal");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
  return [iv.toString("hex"), cipher.getAuthTag().toString("hex"), ct.toString("hex")].join(":");
}

export function openSealedJson(env, blob) {
  try {
    if (typeof blob !== "string") return null;
    const key = deriveSubkey(env.VOTE_SIGN_SECRET, "recovery-seal");
    const [ivHex, tagHex, ctHex] = blob.split(":");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    return JSON.parse(Buffer.concat([decipher.update(Buffer.from(ctHex, "hex")), decipher.final()]).toString("utf8"));
  } catch {
    return null;
  }
}

export function encryptBackupPayload(env, raw) {
  const secret = env.BACKUP_ENCRYPTION_KEY || env.BACKUP_SECRET;
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(secret, salt, 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(raw, "utf8"), cipher.final()]);
  return ["v2", salt.toString("base64"), iv.toString("base64"), cipher.getAuthTag().toString("base64"), ct.toString("base64")].join(":");
}

export function decryptBackupPayload(env, jsonData) {
  if (typeof jsonData === "string" && jsonData.startsWith("v2:")) {
    const secret = env.BACKUP_ENCRYPTION_KEY || env.BACKUP_SECRET;
    const [, saltB, ivB, tagB, ctB] = jsonData.split(":");
    const key = crypto.scryptSync(secret, Buffer.from(saltB, "base64"), 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB, "base64"));
    decipher.setAuthTag(Buffer.from(tagB, "base64"));
    return JSON.parse(Buffer.concat([decipher.update(Buffer.from(ctB, "base64")), decipher.final()]).toString("utf8"));
  }
  const key = crypto.createHash("sha256").update(env.BACKUP_SECRET || "").digest();
  const [ivHex, encrypted] = String(jsonData).split(":");
  const decipher = crypto.createDecipheriv("aes-256-cbc", key, Buffer.from(ivHex, "hex"));
  return JSON.parse(decipher.update(encrypted, "hex", "utf8") + decipher.final("utf8"));
}

export function toBase64Url(buffer) {
  return buffer.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function hashWhitelistToken(rawToken) {
  return crypto.createHash("sha256").update(String(rawToken)).digest("hex");
}

export function buildWhitelistToken() {
  return toBase64Url(crypto.randomBytes(32));
}

export function getManilaDateKey(date) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Manila",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).format(date);
}

export function normalizeClientIp(value = "") {
  const raw = String(value || "").split(",")[0].trim();
  if (!raw) return "Unknown";
  return raw.replace(/^::ffff:/, "");
}

export function getVotingPcDeviceId(c) {
  const raw = String(c.req.header("x-tsf-pc-device-id") || "").trim();
  return /^[A-Za-z0-9_-]{16,96}$/.test(raw) ? raw : "";
}

export function buildAssistedDeviceFingerprint(c, pcDeviceId = "") {
  const ua = (c.req.header("user-agent") || "").replace(/\s+/g, " ").trim().toLowerCase();
  const secChUa = c.req.header("sec-ch-ua") || "";
  return crypto.createHash("sha256")
    .update(`${ua}|${secChUa}|${pcDeviceId ? `pc:${pcDeviceId}` : "legacy"}`)
    .digest("hex");
}

export function getAssistedDeviceFingerprint(c) {
  return buildAssistedDeviceFingerprint(c, getVotingPcDeviceId(c));
}

export function getAssistedDeviceFingerprintCandidates(c) {
  const primary = getAssistedDeviceFingerprint(c);
  const legacy = buildAssistedDeviceFingerprint(c);
  return Array.from(new Set([primary, legacy]));
}

export function isLikelyPcDeviceRequest(c) {
  const ua = String(c.req.header("user-agent") || "");
  const platform = String(c.req.header("sec-ch-ua-platform") || "");
  const mobileHint = String(c.req.header("sec-ch-ua-mobile") || "").includes("?1");
  const mobileUa = /iphone|ipad|ipod|android|mobile|tablet|silk|kindle|playbook|windows phone/i.test(ua);
  const desktopUa = /windows nt|macintosh|x11|linux x86_64|cros|chrome os/i.test(ua);
  const desktopPlatform = /windows|macos|macintosh|linux|chrome os/i.test(platform);
  return !mobileHint && !mobileUa && (desktopUa || desktopPlatform);
}

export function isVotingPcDeviceRequest(c) {
  return (
    String(c.req.header("x-tsf-client-surface") || "").trim().toLowerCase() === "votepc" &&
    String(c.req.header("x-tsf-device-class") || "").trim().toLowerCase() === "pc" &&
    !!getVotingPcDeviceId(c) &&
    isLikelyPcDeviceRequest(c)
  );
}

export async function verifyCaptcha(env, token) {
  if (!token || typeof token !== "string") return false;
  try {
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token })
    });
    const data = await res.json();
    return data?.success === true;
  } catch {
    return false;
  }
}

export async function sendEmailViaEmailJS(env, templateParams, templateIdOverride = null) {
  const serviceId = env.EMAILJS_SERVICE_ID;
  const templateId = templateIdOverride || env.EMAILJS_TEMPLATE_ID;
  const publicKey = env.EMAILJS_PUBLIC_KEY;
  if (!serviceId || !templateId || !publicKey) return { sent: false, skipped: true };
  const payload = { service_id: serviceId, template_id: templateId, user_id: publicKey, template_params: templateParams || {} };
  if (env.EMAILJS_PRIVATE_KEY) payload.accessToken = env.EMAILJS_PRIVATE_KEY;
  await fetch("https://api.emailjs.com/api/v1/email/send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  return { sent: true };
}

const PBKDF2_DEFAULT_ITERATIONS = 100000;

export async function hashPasswordPBKDF2(password, iterations = PBKDF2_DEFAULT_ITERATIONS) {
  const iter = Math.min(310000, Math.max(10000, Number(iterations) || PBKDF2_DEFAULT_ITERATIONS));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(password)),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" },
    keyMaterial,
    256
  );
  const saltB64 = Buffer.from(salt).toString("base64");
  const hashB64 = Buffer.from(bits).toString("base64");
  return `$pbkdf2-sha256$${iter}$${saltB64}$${hashB64}`;
}

export async function verifyPasswordPBKDF2(password, storedHash) {
  const stored = String(storedHash || "");
  if (stored.startsWith("$pbkdf2-sha256$")) {
    const parts = stored.split("$");
    if (parts.length !== 5) return false;
    const iter = parseInt(parts[2], 10);
    if (!Number.isFinite(iter) || iter < 1000 || iter > 1000000) return false;
    const salt = Buffer.from(parts[3], "base64");
    const expected = Buffer.from(parts[4], "base64");
    if (salt.length < 8 || expected.length !== 32) return false;
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(String(password)),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" },
      keyMaterial,
      256
    );
    const actual = Buffer.from(bits);
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  }
  if (/^\$2[aby]\$/.test(stored)) {
    const { default: bcrypt } = await import("bcryptjs");
    return bcrypt.compare(String(password), stored);
  }
  return false;
}
