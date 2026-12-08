// Edge-compatible crypto, sanitization, and external fetch helpers (nodejs_compat)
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

export function hashLVN(env, lvn) {
  return crypto.createHmac("sha256", env.LVN_SECRET).update(String(lvn).trim().toUpperCase()).digest("hex");
}

export function encryptLVN(env, lvn) {
  if (!lvn || !env.LVN_ENCRYPTION_KEY) return null;
  const key = crypto.scryptSync(env.LVN_ENCRYPTION_KEY, "e-boto-lvn-enc-salt-v1", 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(String(lvn).trim(), "utf8"), cipher.final()]);
  return [iv.toString("hex"), cipher.getAuthTag().toString("hex"), ct.toString("hex")].join(":");
}

export function decryptLVN(env, blob) {
  if (!blob || typeof blob !== "string" || !env.LVN_ENCRYPTION_KEY) return null;
  try {
    const [ivHex, tagHex, ctHex] = blob.split(":");
    const key = crypto.scryptSync(env.LVN_ENCRYPTION_KEY, "e-boto-lvn-enc-salt-v1", 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    return Buffer.concat([decipher.update(Buffer.from(ctHex, "hex")), decipher.final()]).toString("utf8");
  } catch { return null; }
}

export function encryptAccessCode(env, code) {
  if (!code) return null;
  const key = crypto.scryptSync(env.BACKUP_SECRET || "", "e-boto-access-code-kdf-salt-v1", 32);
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
      const key = crypto.scryptSync(env.BACKUP_SECRET || "", "e-boto-access-code-kdf-salt-v1", 32);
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
  } catch { return null; }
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
  } catch { return null; }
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
  } catch { return false; }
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
