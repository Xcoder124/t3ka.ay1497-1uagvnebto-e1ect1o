import crypto from "node:crypto";
import {
  buildDeleteWrite,
  buildSetWrite,
  firestoreAdd,
  firestoreCommit,
  firestoreGet,
  firestoreList,
  firestoreSet
} from "./firebase.js";

export const SCHEMA_VERSION = 3;
export const PREFIX = "EBOTO-RECOVERY:";
export const MAGIC = 0xeb;
export const CRED_VER = 1;
export const CRED_LEN = 54;
export const SIG_LEN = 64;
export const CRED_DOMAIN = Buffer.from("EBOTO-QR-CRED-v1\0", "latin1");
export const HKDF_SALT = crypto.createHash("sha256").update("EBOTO-QR-v3").digest();
const MAX_TEXT_LEN = 1500;
const MIN_PKG_LEN = 2 + CRED_LEN + SIG_LEN + 16 + 4 + 4 + 33 + 12 + 2 + 16 + 64;
const MAX_PKG_LEN = 700;
export const POS_ORDER = ["president", "vp", "secretary", "treasurer", "auditor", "pio", "protocol"];
export const REP_BASE = 0x10;

export const DEFAULT_SETTINGS = Object.freeze({
  rotationEnabled: true,
  rotationIntervalMonths: 12,
  strictRejection: true,
  gracePeriodMinutes: 360,
  credentialTtlMinutes: 360,
  packageTtlMinutes: 15,
  maxClockSkewSec: 180,
  assistedReceiptTtlMinutes: 120
});

export const ERRORS = {
  INVALID_FORMAT: {
    title: "Invalid QR format",
    message: "This QR code is not a correctly structured E-Boto recovery package.",
    retryable: false,
    action: "Ask the student to open the recovery screen and show a freshly generated recovery QR code."
  },
  UNSUPPORTED_VERSION: {
    title: "Unsupported package version",
    message: "This recovery package was created by an older or newer version of E-Boto than this server accepts.",
    retryable: false,
    action: "Ask the student to reload E-Boto and generate a new recovery package."
  },
  INVALID_SIGNATURE: {
    title: "Signature verification failed",
    message: "The cryptographic signature on this package could not be verified. It may have been altered or forged.",
    retryable: false,
    action: "Do not accept this package. Ask the student to generate a new one; report repeated failures to the election committee."
  },
  UNKNOWN_KEY_ID: {
    title: "Unknown signing key",
    message: "The signing key identifier in this package is not recognized by this election server.",
    retryable: false,
    action: "Ask the student to reload E-Boto (to obtain current recovery authorization) and generate a new package."
  },
  EXPIRED_KEY: {
    title: "Expired signing key",
    message: "This recovery package was generated using a signing key that is no longer accepted by the current election security configuration.",
    retryable: false,
    action: "Generate a new recovery package using the current authorized recovery process."
  },
  REVOKED_KEY: {
    title: "Revoked signing key",
    message: "The signing key for this package was revoked by an administrator and can no longer be trusted.",
    retryable: false,
    action: "Ask the student to reload E-Boto and generate a new package. Notify the election committee."
  },
  EXPIRED_PACKAGE: {
    title: "Recovery package expired",
    message: "This recovery package or its recovery authorization is past its validity window.",
    retryable: false,
    action: "Ask the student to open the recovery screen and generate a new QR code, then scan again."
  },
  INVALID_TIMESTAMP: {
    title: "Invalid timestamp",
    message: "The package timestamps are invalid or outside the allowed limits (the student device clock may be wrong).",
    retryable: false,
    action: "Ask the student to correct their device date and time, then generate a new package."
  },
  INTEGRITY_FAILURE: {
    title: "Package integrity check failed",
    message: "The package contents failed authenticated-encryption or device-binding verification and may have been modified.",
    retryable: false,
    action: "Do not accept this package. Ask the student to generate a new one."
  },
  INVALID_ELECTION: {
    title: "Wrong election",
    message: "This package belongs to a different election or election mode (practice vs. live) than the one currently running.",
    retryable: false,
    action: "Ask the student to sign in again for the current election and generate a new package."
  },
  ELECTION_CLOSED: {
    title: "Election not accepting recoveries",
    message: "The election is closed or paused, so recovery submissions cannot be processed right now.",
    retryable: true,
    action: "Wait until the election is open (or within its grace period), then scan again."
  },
  DUPLICATE_TRANSACTION: {
    title: "Already processed",
    message: "A ballot for this recovery authorization was already processed. No second ballot was recorded.",
    retryable: false,
    action: "No action is needed. Do not scan this student again; the first result stands."
  },
  UNAUTHORIZED_ADVISER: {
    title: "Not authorized to scan",
    message: "This account is not permitted to process recovery packages.",
    retryable: false,
    action: "Sign in with an account assigned to the QR Ballot Recovery Scanner or contact a Super Admin."
  },
  INVALID_CREDENTIAL: {
    title: "Invalid recovery authorization",
    message: "The recovery authorization inside this package is unknown, superseded, or does not match the student device.",
    retryable: false,
    action: "Ask the student to sign in again so a new recovery authorization is issued, then generate a new package."
  },
  SERVER_UNAVAILABLE: {
    title: "Server temporarily unavailable",
    message: "The election server could not process this request right now.",
    retryable: true,
    action: "The package is saved on this device. It will be retried automatically; you may also retry manually."
  },
  STORAGE_FAILURE: {
    title: "Storage operation failed",
    message: "A required storage operation failed before the result could be confirmed.",
    retryable: true,
    action: "Retry in a moment. The server checks the transaction status first, so no duplicate ballot can result."
  },
  REVIEW_REQUIRED: {
    title: "Needs committee review",
    message: "The package is authentic but its ballot could not be fully reconciled with the candidate list.",
    retryable: false,
    action: "The package was logged for committee review. The student may generate a new package."
  }
};

export function errorBody(code, extra = {}) {
  const e = ERRORS[code] || ERRORS.SERVER_UNAVAILABLE;
  return Object.assign(
    {
      success: false,
      ok: false,
      outcome: "rejected",
      state: "REJECTED",
      errorCode: code,
      title: "Package rejected — " + e.title,
      message: e.message,
      retryable: !!e.retryable,
      recommendedAction: e.action,
      reference: null
    },
    extra
  );
}

export class QrError extends Error {
  constructor(code, extra) {
    super(code);
    this.code = code;
    this.extra = extra || {};
  }
}

const b64u = (buf) => Buffer.from(buf).toString("base64url");
function b64uStrict(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  const buf = Buffer.from(s, "base64url");
  return buf.toString("base64url") === s ? buf : null;
}
const hex = (buf) => Buffer.from(buf).toString("hex");
const sec = (ms) => Math.floor(ms / 1000);
const kidToHex = (kidBuf) => Buffer.from(kidBuf).toString("hex");
const kidLabel = (kidHex) => "qk-" + kidHex;
const pick = (o, keys) => {
  const r = {};
  for (const k of keys) r[k] = o[k];
  return r;
};

export function eidFor(electionId) {
  return crypto.createHash("sha256").update("eboto-election:" + String(electionId)).digest().subarray(0, 8);
}

export function addMonths(ms, months) {
  const d = new Date(ms);
  d.setUTCMonth(d.getUTCMonth() + months);
  return d.getTime();
}

function coarse(ms, bucket = 15 * 60 * 1000) {
  return Math.floor(ms / bucket) * bucket;
}

function p256JwkFromRaw(raw) {
  return { kty: "EC", crv: "P-256", x: b64u(raw.subarray(1, 33)), y: b64u(raw.subarray(33, 65)) };
}

// P-256 curve constants for compressed (33B) -> uncompressed (65B) point decompression
const P256_P = BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
const P256_A = P256_P - 3n;
const P256_B = BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
const P256_EXP = (P256_P + 1n) >> 2n;

function modPow(base, exp, mod) {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

function decompressP256(compressed) {
  if (!Buffer.isBuffer(compressed) || compressed.length !== 33) return null;
  const prefix = compressed[0];
  if (prefix !== 0x02 && prefix !== 0x03) return null;
  const x = BigInt("0x" + compressed.subarray(1).toString("hex"));
  if (x >= P256_P) return null;
  const rhs = (x * x * x + P256_A * x + P256_B) % P256_P;
  let y = modPow(rhs, P256_EXP, P256_P);
  if ((y * y) % P256_P !== rhs) return null;
  const isOdd = (y & 1n) === 1n;
  if ((prefix === 0x03) !== isOdd) y = P256_P - y;
  const out = Buffer.alloc(65);
  out[0] = 0x04;
  compressed.subarray(1).copy(out, 1);
  Buffer.from(y.toString(16).padStart(64, "0"), "hex").copy(out, 33);
  return out;
}

async function validateRawP256(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== 65 || raw[0] !== 0x04) return false;
  try {
    await crypto.subtle.importKey("jwk", p256JwkFromRaw(raw), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return true;
  } catch {
    return false;
  }
}

/* ---------------------------------------------------------------- key vaults */
const memoryVaultStore = new Map();
export class MemoryVault {
  constructor() {
    this.name = "memory";
    this.m = memoryVaultStore;
  }
  async put(kidHex, secret) {
    if (this.m.has(kidHex)) throw new Error("VAULT_EXISTS");
    this.m.set(kidHex, JSON.stringify(secret));
  }
  async get(kidHex) {
    const v = this.m.get(kidHex);
    return v ? JSON.parse(v) : null;
  }
}

async function deriveVaultAesKey(wrapSecret) {
  const baseKey = await crypto.subtle.importKey("raw", Buffer.from(String(wrapSecret), "utf8"), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: Buffer.from("e-boto-qr-vault/v1", "utf8"),
      info: Buffer.from("wrap-aes-256-gcm", "utf8")
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export class EncryptedFirestoreVault {
  constructor(env, collection = "qr_keyvault") {
    const wrapSecret = env.QR_KEY_WRAP_SECRET;
    if (!wrapSecret || String(wrapSecret).length < 32) {
      throw new Error("QR_KEY_WRAP_SECRET must be at least 32 characters");
    }
    this.name = "firestore-wrapped";
    this.env = env;
    this.col = collection;
    this.wrapSecret = wrapSecret;
  }
  async put(kidHex, secret) {
    const key = await deriveVaultAesKey(this.wrapSecret);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = Buffer.from("qrvault:" + kidHex, "utf8");
    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        key,
        Buffer.from(JSON.stringify(secret), "utf8")
      )
    );
    const ct = encrypted.subarray(0, encrypted.length - 16);
    const tag = encrypted.subarray(encrypted.length - 16);
    await firestoreCommit(this.env, [
      buildSetWrite(
        this.env,
        `${this.col}/${kidHex}`,
        { alg: "A256GCM", iv: hex(iv), tag: hex(tag), ct: hex(ct), createdAtMs: Date.now() },
        { merge: false, currentDocument: { exists: false } }
      )
    ]);
  }
  async get(kidHex) {
    const d = await firestoreGet(this.env, `${this.col}/${kidHex}`);
    if (!d) return null;
    const key = await deriveVaultAesKey(this.wrapSecret);
    const aad = Buffer.from("qrvault:" + kidHex, "utf8");
    const combined = Buffer.concat([Buffer.from(d.ct, "hex"), Buffer.from(d.tag, "hex")]);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(d.iv, "hex"), additionalData: aad, tagLength: 128 },
      key,
      combined
    );
    return JSON.parse(Buffer.from(pt).toString("utf8"));
  }
}

export class R2EncryptedVault {
  constructor(env, prefix = "qr_keyvault/") {
    const wrapSecret = env.QR_KEY_WRAP_SECRET;
    if (!wrapSecret || String(wrapSecret).length < 32) {
      throw new Error("QR_KEY_WRAP_SECRET must be at least 32 characters");
    }
    if (!env.BACKUP_BUCKET) throw new Error("BACKUP_BUCKET R2 binding is required");
    this.name = "r2-wrapped";
    this.bucket = env.BACKUP_BUCKET;
    this.prefix = prefix;
    this.wrapSecret = wrapSecret;
  }
  async put(kidHex, secret) {
    const key = await deriveVaultAesKey(this.wrapSecret);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = Buffer.from("qrvault:" + kidHex, "utf8");
    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        key,
        Buffer.from(JSON.stringify(secret), "utf8")
      )
    );
    const ct = encrypted.subarray(0, encrypted.length - 16);
    const tag = encrypted.subarray(encrypted.length - 16);
    const body = JSON.stringify({ alg: "A256GCM", iv: hex(iv), tag: hex(tag), ct: hex(ct), createdAtMs: Date.now() });
    await this.bucket.put(`${this.prefix}${kidHex}.json`, body, {
      httpMetadata: { contentType: "application/json" },
      onlyIf: { etagDoesNotMatch: "*" }
    });
  }
  async get(kidHex) {
    const obj = await this.bucket.get(`${this.prefix}${kidHex}.json`);
    if (!obj) return null;
    const d = await obj.json();
    const key = await deriveVaultAesKey(this.wrapSecret);
    const aad = Buffer.from("qrvault:" + kidHex, "utf8");
    const combined = Buffer.concat([Buffer.from(d.ct, "hex"), Buffer.from(d.tag, "hex")]);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(d.iv, "hex"), additionalData: aad, tagLength: 128 },
      key,
      combined
    );
    return JSON.parse(Buffer.from(pt).toString("utf8"));
  }
}

export function createVaultFromEnv(env) {
  if (env.QR_KEY_VAULT === "r2" && env.BACKUP_BUCKET && env.QR_KEY_WRAP_SECRET) {
    return new R2EncryptedVault(env);
  }
  if (env.QR_KEY_WRAP_SECRET && String(env.QR_KEY_WRAP_SECRET).length >= 32) {
    return new EncryptedFirestoreVault(env);
  }
  const isProd = env.NODE_ENV === "production" || env.ENVIRONMENT === "production";
  if (isProd) {
    throw new Error("QR_KEY_WRAP_SECRET (>=32 chars) is required in production.");
  }
  return new MemoryVault();
}

/* ------------------------------------------------------------------- keyring */
export class QrKeyring {
  constructor({ env, vault, now = () => Date.now(), audit = async () => {} }) {
    this.env = env;
    this.vault = vault;
    this.now = now;
    this.audit = audit;
    this.priv = new Map();
    this.PRIV_TTL = 5 * 60 * 1000;
  }

  async getSettings() {
    const s = await firestoreGet(this.env, "settings/qrSecurity");
    return Object.assign({}, DEFAULT_SETTINGS, s || {});
  }

  async getKey(kidHex) {
    if (!/^[0-9a-f]{8}$/.test(kidHex || "")) return null;
    return firestoreGet(this.env, `qr_keys/${kidHex}`);
  }

  async listKeys() {
    const out = await firestoreList(this.env, "qr_keys").catch(() => []);
    return out.sort((a, b) => (a.version || 0) - (b.version || 0));
  }

  async listEvents(limit = 50) {
    const out = await firestoreList(this.env, "qr_key_events").catch(() => []);
    return out.sort((a, b) => (b.atMs || 0) - (a.atMs || 0)).slice(0, limit);
  }

  async _event(type, actor, details) {
    const atMs = this.now();
    const id = `${atMs}-${crypto.randomBytes(4).toString("hex")}`;
    await firestoreSet(
      this.env,
      `qr_key_events/${id}`,
      { id, type, actor: actor || "system", atMs, details: details || {} },
      false
    ).catch(() => {});
    try {
      await this.audit(type, Object.assign({ actor: actor || "system" }, details || {}));
    } catch {}
  }

  async ensureInitialized(actor = "system") {
    let s = await firestoreGet(this.env, "settings/qrSecurity");
    if (!s) {
      const now = this.now();
      const init = Object.assign({}, DEFAULT_SETTINGS, {
        electionId: "el-" + crypto.randomBytes(8).toString("hex"),
        activeKid: null,
        lastRotationAtMs: null,
        nextRotationAtMs: addMonths(now, DEFAULT_SETTINGS.rotationIntervalMonths),
        createdAtMs: now,
        updatedAtMs: now
      });
      await firestoreCommit(this.env, [
        buildSetWrite(this.env, "settings/qrSecurity", init, { merge: false, currentDocument: { exists: false } })
      ]).catch(() => {});
    }
    const settings = await this.getSettings();
    if (!settings.activeKid) {
      const meta = await this.generateKey({ actor, reason: "initial key" });
      await this.activate(meta.kid, { actor });
    }
    return this.getSettings();
  }

  async generateKey({ actor = "system", activatesAtMs = null, reason = "" } = {}) {
    const keys = await this.listKeys();
    let kidHexVal;
    for (let i = 0; i < 8; i++) {
      const k = crypto.randomBytes(4);
      if (k.readUInt32BE(0) === 0) continue;
      const h = kidToHex(k);
      if (!keys.some((x) => x.kid === h)) {
        kidHexVal = h;
        break;
      }
    }
    if (!kidHexVal) throw new Error("KID_ALLOCATION_FAILED");

    const sigPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const sigPkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", sigPair.privateKey)).toString("base64");
    const sigPub = Buffer.from(await crypto.subtle.exportKey("spki", sigPair.publicKey)).toString("base64");

    const ecdhPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const encPubRaw = Buffer.from(await crypto.subtle.exportKey("raw", ecdhPair.publicKey));
    const encJwk = await crypto.subtle.exportKey("jwk", ecdhPair.privateKey);
    const encPrivHex = Buffer.from(encJwk.d, "base64url").toString("hex");

    await this.vault.put(kidHexVal, {
      v: 1,
      sigPkcs8,
      encPriv: encPrivHex,
      encJwk
    });

    const meta = {
      kid: kidHexVal,
      label: kidLabel(kidHexVal),
      version: keys.reduce((m, k) => Math.max(m, k.version || 0), 0) + 1,
      alg: { sig: "Ed25519", enc: "ECDH-P256+HKDF-SHA256+AES-256-GCM" },
      sigPub,
      encPub: encPubRaw.toString("hex"),
      status: "PENDING",
      createdAtMs: this.now(),
      activatesAtMs: activatesAtMs || null,
      activatedAtMs: null,
      retiredAtMs: null,
      retireCutoffMs: null,
      revokedAtMs: null,
      revokedReason: null,
      vault: this.vault.name,
      createdBy: actor
    };

    await firestoreCommit(this.env, [
      buildSetWrite(this.env, `qr_keys/${kidHexVal}`, meta, { merge: false, currentDocument: { exists: false } })
    ]);
    await this._event("QR_KEY_GENERATED", actor, { kid: kidHexVal, version: meta.version, activatesAtMs, reason });
    return meta;
  }

  async schedule(kidHexVal, activatesAtMs, actor) {
    const k = await this.getKey(kidHexVal);
    if (!k) throw new QrError("UNKNOWN_KEY_ID");
    if (k.status !== "PENDING") throw new Error("ONLY_PENDING_KEYS_CAN_BE_SCHEDULED");
    if (!Number.isFinite(activatesAtMs) || activatesAtMs < this.now() - 1000) throw new Error("ACTIVATION_MUST_BE_IN_FUTURE");
    await firestoreSet(this.env, `qr_keys/${kidHexVal}`, { activatesAtMs }, true);
    await this._event("QR_KEY_ACTIVATION_SCHEDULED", actor, { kid: kidHexVal, activatesAtMs });
  }

  async activate(kidHexVal, { actor = "system" } = {}) {
    const now = this.now();
    const [sDoc, kDoc] = await Promise.all([
      firestoreGet(this.env, "settings/qrSecurity"),
      firestoreGet(this.env, `qr_keys/${kidHexVal}`)
    ]);
    if (!kDoc) throw new QrError("UNKNOWN_KEY_ID");
    if (kDoc.status !== "PENDING") throw new Error("ONLY_PENDING_KEYS_CAN_BE_ACTIVATED");
    const s = Object.assign({}, DEFAULT_SETTINGS, sDoc || {});
    const writes = [];
    let retired = null;
    let cutoff = null;

    if (s.activeKid && s.activeKid !== kidHexVal) {
      const prev = await firestoreGet(this.env, `qr_keys/${s.activeKid}`);
      if (prev && prev.status === "ACTIVE") {
        cutoff = now + s.gracePeriodMinutes * 60000;
        retired = prev.kid;
        writes.push(
          buildSetWrite(
            this.env,
            `qr_keys/${prev.kid}`,
            { status: "RETIRED", retiredAtMs: now, retireCutoffMs: cutoff },
            { merge: true, currentDocument: { updateTime: prev._updateTime } }
          )
        );
      }
    }

    writes.push(
      buildSetWrite(
        this.env,
        `qr_keys/${kidHexVal}`,
        { status: "ACTIVE", activatedAtMs: now, activatesAtMs: kDoc.activatesAtMs || now },
        { merge: true, currentDocument: { updateTime: kDoc._updateTime } }
      )
    );
    writes.push(
      buildSetWrite(
        this.env,
        "settings/qrSecurity",
        Object.assign({}, s, {
          activeKid: kidHexVal,
          lastRotationAtMs: now,
          nextRotationAtMs: addMonths(now, s.rotationIntervalMonths),
          updatedAtMs: now
        }),
        { merge: false, currentDocument: sDoc?._updateTime ? { updateTime: sDoc._updateTime } : { exists: false } }
      )
    );

    await firestoreCommit(this.env, writes);
    await this._event(retired ? "QR_KEY_ROTATED" : "QR_KEY_ACTIVATED", actor, {
      kid: kidHexVal,
      retiredKid: retired,
      retireCutoffMs: cutoff
    });
    return { kid: kidHexVal, retiredKid: retired, retireCutoffMs: cutoff };
  }

  async rotate({ actor = "system", reason = "manual rotation" } = {}) {
    const meta = await this.generateKey({ actor, reason });
    return this.activate(meta.kid, { actor });
  }

  async revoke(kidHexVal, { actor = "system", reason = "", autoReplace = true } = {}) {
    const now = this.now();
    const [sDoc, kDoc] = await Promise.all([
      firestoreGet(this.env, "settings/qrSecurity"),
      firestoreGet(this.env, `qr_keys/${kidHexVal}`)
    ]);
    if (!kDoc) throw new QrError("UNKNOWN_KEY_ID");
    if (kDoc.status === "REVOKED") throw new Error("ALREADY_REVOKED");
    const s = Object.assign({}, DEFAULT_SETTINGS, sDoc || {});
    const wasActive = s.activeKid === kidHexVal;
    const writes = [
      buildSetWrite(
        this.env,
        `qr_keys/${kidHexVal}`,
        { status: "REVOKED", revokedAtMs: now, revokedReason: String(reason).slice(0, 300) },
        { merge: true, currentDocument: { updateTime: kDoc._updateTime } }
      )
    ];
    if (wasActive) {
      writes.push(
        buildSetWrite(
          this.env,
          "settings/qrSecurity",
          Object.assign({}, s, { activeKid: null, updatedAtMs: now }),
          { merge: false }
        )
      );
    }
    await firestoreCommit(this.env, writes);
    this.priv.delete(kidHexVal);
    await this._event("QR_KEY_REVOKED", actor, { kid: kidHexVal, reason: String(reason).slice(0, 300), wasActive });
    let replacement = null;
    if (wasActive && autoReplace) {
      replacement = await this.rotate({ actor, reason: "emergency replacement for revoked " + kidHexVal });
    }
    return { kid: kidHexVal, wasActive, replacement };
  }

  async newElection(actor = "system") {
    const before = await this.getSettings();
    const electionId = "el-" + crypto.randomBytes(8).toString("hex");
    await firestoreSet(this.env, "settings/qrSecurity", Object.assign({}, before, { electionId, updatedAtMs: this.now() }), false);
    await this._event("QR_ELECTION_ID_CHANGED", actor, {
      note: "election id regenerated; outstanding recovery credentials are no longer valid"
    });
    return electionId;
  }

  async updateSettings(patch, actor) {
    const allowed = [
      "rotationEnabled",
      "rotationIntervalMonths",
      "strictRejection",
      "gracePeriodMinutes",
      "nextRotationAtMs",
      "credentialTtlMinutes",
      "packageTtlMinutes"
    ];
    const clean = {};
    for (const k of allowed) if (patch[k] !== undefined) clean[k] = patch[k];
    if ("rotationEnabled" in clean) clean.rotationEnabled = !!clean.rotationEnabled;
    if ("strictRejection" in clean) clean.strictRejection = !!clean.strictRejection;
    const rng = {
      rotationIntervalMonths: [1, 36],
      gracePeriodMinutes: [0, 10080],
      credentialTtlMinutes: [10, 1440],
      packageTtlMinutes: [1, 60]
    };
    for (const [k, [lo, hi]] of Object.entries(rng)) {
      if (k in clean) {
        const n = Number(clean[k]);
        if (!Number.isInteger(n) || n < lo || n > hi) throw new Error(`INVALID_SETTING_${k}`);
        clean[k] = n;
      }
    }
    if ("nextRotationAtMs" in clean) {
      clean.nextRotationAtMs = Number(clean.nextRotationAtMs);
      if (!Number.isFinite(clean.nextRotationAtMs)) throw new Error("INVALID_SETTING_nextRotationAtMs");
    }
    const before = await this.getSettings();
    if (!("nextRotationAtMs" in clean) && clean.rotationIntervalMonths && before.lastRotationAtMs) {
      clean.nextRotationAtMs = addMonths(before.lastRotationAtMs, clean.rotationIntervalMonths);
    }
    clean.updatedAtMs = this.now();
    await firestoreSet(this.env, "settings/qrSecurity", Object.assign({}, before, clean), false);
    await this._event("QR_KEY_SETTINGS_CHANGED", actor, { before: pick(before, Object.keys(clean)), after: clean });
    return this.getSettings();
  }

  async tick() {
    const now = this.now();
    const out = [];
    const settings = await this.getSettings();
    if (!settings.activeKid) return out;
    const keys = await this.listKeys();
    for (const k of keys) {
      if (k.status === "PENDING" && k.activatesAtMs && k.activatesAtMs <= now) {
        try {
          out.push(await this.activate(k.kid, { actor: "system:scheduler" }));
        } catch {}
      }
    }
    const fresh = await this.getSettings();
    if (fresh.rotationEnabled && fresh.nextRotationAtMs && fresh.nextRotationAtMs <= now) {
      try {
        out.push(await this.rotate({ actor: "system:scheduler", reason: "annual rotation" }));
      } catch {}
    }
    return out;
  }

  async _privateFor(kidHexVal) {
    const hit = this.priv.get(kidHexVal);
    if (hit && this.now() - hit.at < this.PRIV_TTL) return hit;
    const [secret, meta] = await Promise.all([this.vault.get(kidHexVal), this.getKey(kidHexVal)]);
    if (!secret) throw new QrError("UNKNOWN_KEY_ID");

    const sigKey = await crypto.subtle.importKey(
      "pkcs8",
      Buffer.from(secret.sigPkcs8, "base64"),
      { name: "Ed25519" },
      false,
      ["sign"]
    );

    let ecdhJwk = secret.encJwk;
    if (!ecdhJwk && meta?.encPub && secret.encPriv) {
      const pubRaw = Buffer.from(meta.encPub, "hex");
      ecdhJwk = {
        kty: "EC",
        crv: "P-256",
        d: b64u(Buffer.from(secret.encPriv, "hex")),
        x: b64u(pubRaw.subarray(1, 33)),
        y: b64u(pubRaw.subarray(33, 65))
      };
    }
    const ecdhKey = await crypto.subtle.importKey("jwk", ecdhJwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const entry = { sigKey, ecdhKey, at: this.now() };
    this.priv.set(kidHexVal, entry);
    return entry;
  }

  async sign(kidHexVal, message) {
    const entry = await this._privateFor(kidHexVal);
    return Buffer.from(await crypto.subtle.sign("Ed25519", entry.sigKey, message));
  }

  async ecdhSecret(kidHexVal, peerCompressedPub) {
    const uncompressed = decompressP256(peerCompressedPub);
    if (!uncompressed) throw new QrError("INTEGRITY_FAILURE");
    const entry = await this._privateFor(kidHexVal);
    const peerKey = await crypto.subtle.importKey("raw", uncompressed, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, entry.ecdhKey, 256);
    return Buffer.from(bits);
  }
}

export function keyVerificationError(meta, settings, nowMs) {
  if (!meta) return "UNKNOWN_KEY_ID";
  switch (meta.status) {
    case "REVOKED":
      return "REVOKED_KEY";
    case "ACTIVE":
      return null;
    case "RETIRED":
      if (settings.strictRejection && nowMs > (meta.retireCutoffMs || 0)) return "EXPIRED_KEY";
      return null;
    default:
      return "UNKNOWN_KEY_ID";
  }
}

export function parsePackage(text) {
  if (typeof text !== "string" || text.length === 0 || text.length > MAX_TEXT_LEN) return { err: "INVALID_FORMAT" };
  const t = text.trim();
  if (!t.startsWith(PREFIX)) return { err: "INVALID_FORMAT" };
  const rest = t.slice(PREFIX.length);
  if (/^[A-Za-z0-9_-]{140,170}$/.test(rest)) return { err: "UNSUPPORTED_VERSION", detail: "legacy-v2" };
  const m = /^(\d{1,3})\.([A-Za-z0-9_-]+)$/.exec(rest);
  if (!m) return { err: "INVALID_FORMAT" };
  if (Number(m[1]) !== SCHEMA_VERSION) return { err: "UNSUPPORTED_VERSION", detail: "v" + m[1] };
  const buf = b64uStrict(m[2]);
  if (!buf || buf.length < MIN_PKG_LEN || buf.length > MAX_PKG_LEN) return { err: "INVALID_FORMAT" };
  if (buf[0] !== MAGIC) return { err: "INVALID_FORMAT" };
  if (buf[1] !== SCHEMA_VERSION) return { err: "UNSUPPORTED_VERSION", detail: "inner" };
  let o = 2;
  const cred = buf.subarray(o, o + CRED_LEN);
  o += CRED_LEN;
  if (cred[0] !== CRED_VER) return { err: "UNSUPPORTED_VERSION", detail: "cred" };
  const credSig = buf.subarray(o, o + SIG_LEN);
  o += SIG_LEN;
  const txId = buf.subarray(o, o + 16);
  o += 16;
  const pkgIat = buf.readUInt32BE(o);
  o += 4;
  const pkgExp = buf.readUInt32BE(o);
  o += 4;
  const eph = buf.subarray(o, o + 33);
  o += 33;
  const iv = buf.subarray(o, o + 12);
  o += 12;
  const ctLen = buf.readUInt16BE(o);
  o += 2;
  const aadEnd = o;
  if (ctLen < 16 + 2 || ctLen > 16 + 2 + 9 * 9 + 8 || o + ctLen + SIG_LEN !== buf.length) return { err: "INVALID_FORMAT" };
  const ct = buf.subarray(o, o + ctLen);
  o += ctLen;
  const devSig = buf.subarray(o, o + SIG_LEN);
  if (eph[0] !== 0x02 && eph[0] !== 0x03) return { err: "INVALID_FORMAT" };
  return {
    bytes: buf,
    cred,
    credSig,
    txId,
    pkgIat,
    pkgExp,
    eph,
    iv,
    ct,
    devSig,
    aadEnd,
    f: {
      kid: kidToHex(cred.subarray(1, 5)),
      eid: hex(cred.subarray(5, 13)),
      cid: hex(cred.subarray(13, 29)),
      devh: hex(cred.subarray(29, 45)),
      credIat: cred.readUInt32BE(45),
      credExp: cred.readUInt32BE(49),
      flags: cred[53],
      txIdHex: hex(txId)
    }
  };
}

export function deriveAesKey(sharedSecret, kidBuf, txId) {
  return Buffer.from(
    crypto.hkdfSync("sha256", sharedSecret, HKDF_SALT, Buffer.concat([Buffer.from("aes-256-gcm|"), kidBuf, txId]), 32)
  );
}

export function parseBallotPlaintext(pt) {
  if (pt.length < 2 || pt[0] !== 1) return null;
  const n = pt[1];
  if (n > 9 || pt.length !== 2 + n * 9) return null;
  const entries = [];
  for (let i = 0; i < n; i++) {
    const code = pt[2 + i * 9];
    const h = hex(pt.subarray(3 + i * 9, 11 + i * 9));
    let pos;
    if (code < POS_ORDER.length) pos = POS_ORDER[code];
    else if (code >= REP_BASE + 7 && code <= REP_BASE + 12) pos = "rep" + (code - REP_BASE);
    else return null;
    entries.push({ pos, hash8: h });
  }
  return entries;
}

export function resolveBallot(entries, { candidateMap, candidateHashMap, allowedRepPos, titleOf = (p) => p }) {
  const issues = [];
  const anomalies = [];
  const selections = {};
  const byPos = {};
  for (const e of entries) (byPos[e.pos] = byPos[e.pos] || []).push(e);
  const find = (pos, h8) => {
    const keys = Object.keys((candidateHashMap && candidateHashMap[pos]) || {}).filter((k) => k.startsWith(h8));
    return keys.length === 1 ? candidateHashMap[pos][keys[0]] : null;
  };
  for (const pos of POS_ORDER) {
    const opts = Array.isArray(candidateMap[pos]) ? candidateMap[pos] : [];
    if (!opts.length) {
      if (byPos[pos]) anomalies.push(`Selection for ${titleOf(pos)} but no candidates are registered.`);
      continue;
    }
    const e = byPos[pos];
    if (!e || e.length !== 1) {
      issues.push(`Missing or duplicate selection for ${titleOf(pos)}.`);
      continue;
    }
    const id = find(pos, e[0].hash8);
    if (!id) anomalies.push(`Unrecognized candidate for ${titleOf(pos)}.`);
    else selections[pos] = id;
  }
  for (const pos of Object.keys(byPos)) {
    if (/^rep\d+$/.test(pos) && pos !== allowedRepPos) {
      anomalies.push(`Selection for ${titleOf(pos)} is not allowed for this voter's grade.`);
    }
  }
  if (allowedRepPos) {
    const opts = Array.isArray(candidateMap[allowedRepPos]) ? candidateMap[allowedRepPos] : [];
    if (opts.length) {
      const need = opts.length >= 2 ? 2 : 1;
      const e = byPos[allowedRepPos] || [];
      if (e.length !== need) issues.push(`Expected ${need} selection(s) for ${titleOf(allowedRepPos)}, found ${e.length}.`);
      else {
        const ids = e.map((x) => find(allowedRepPos, x.hash8));
        if (ids.some((x) => !x)) anomalies.push(`Unrecognized candidate for ${titleOf(allowedRepPos)}.`);
        else if (new Set(ids).size !== ids.length) anomalies.push(`Duplicate candidate for ${titleOf(allowedRepPos)}.`);
        else selections[allowedRepPos] = ids;
      }
    }
  }
  return { selections, issues, anomalies };
}

export class QrRecoveryService {
  constructor(deps) {
    this.d = deps;
    this.now = deps.now || (() => Date.now());
  }
  get env() {
    return this.d.env;
  }

  async issueCredential({ voterId, devicePubB64u, isMock }) {
    const raw = b64uStrict(devicePubB64u);
    if (!(await validateRawP256(raw))) throw new QrError("INVALID_CREDENTIAL", { message: "Device key is invalid." });
    const settings = await this.d.keyring.getSettings();
    if (!settings.activeKid) throw new QrError("SERVER_UNAVAILABLE");
    const meta = await this.d.keyring.getKey(settings.activeKid);
    if (!meta || meta.status !== "ACTIVE") throw new QrError("SERVER_UNAVAILABLE");
    const now = this.now();
    const devh = crypto.createHash("sha256").update(raw).digest().subarray(0, 16);

    const existing = await firestoreGet(this.env, `qr_cred_by_voter/${voterId}`);
    if (existing?.cid) {
      const c = await firestoreGet(this.env, `qr_credentials/${existing.cid}`);
      if (c && c.status === "ISSUED" && c.devh === hex(devh) && c.kid === meta.kid && c.expMs > now + 60000 && !!c.isMock === !!isMock) {
        return this._credResponse(c, meta, settings);
      }
    }

    const cid = crypto.randomBytes(16);
    const credIat = sec(now);
    const credExp = sec(now + settings.credentialTtlMinutes * 60000);
    const cred = Buffer.alloc(CRED_LEN);
    cred[0] = CRED_VER;
    Buffer.from(meta.kid, "hex").copy(cred, 1);
    eidFor(settings.electionId).copy(cred, 5);
    cid.copy(cred, 13);
    devh.copy(cred, 29);
    cred.writeUInt32BE(credIat, 45);
    cred.writeUInt32BE(credExp, 49);
    cred[53] = isMock ? 1 : 0;

    const sig = await this.d.keyring.sign(meta.kid, Buffer.concat([CRED_DOMAIN, cred]));
    const rec = {
      cid: hex(cid),
      kid: meta.kid,
      devPub: b64u(raw),
      devh: hex(devh),
      iatMs: credIat * 1000,
      expMs: credExp * 1000,
      status: "ISSUED",
      isMock: !!isMock,
      credential: b64u(Buffer.concat([cred, sig])),
      voterId
    };

    const writes = [];
    if (existing?.cid) {
      const old = await firestoreGet(this.env, `qr_credentials/${existing.cid}`);
      if (old && old.status === "ISSUED") {
        writes.push(buildSetWrite(this.env, `qr_credentials/${existing.cid}`, { status: "SUPERSEDED" }, { merge: true }));
      }
    }
    writes.push(buildSetWrite(this.env, `qr_credentials/${rec.cid}`, rec, { merge: false, currentDocument: { exists: false } }));
    writes.push(buildSetWrite(this.env, `qr_cred_by_voter/${voterId}`, { cid: rec.cid, updatedAtMs: now }, { merge: false }));
    await firestoreCommit(this.env, writes);

    return this._credResponse(rec, meta, settings);
  }

  _credResponse(rec, meta, settings) {
    return {
      credential: rec.credential,
      kid: meta.kid,
      encPub: meta.encPub,
      eid: hex(eidFor(settings.electionId)),
      expiresAtMs: rec.expMs,
      packageTtlMs: settings.packageTtlMinutes * 60000,
      serverTimeMs: this.now(),
      schema: SCHEMA_VERSION
    };
  }

  async verify(text) {
    const now = this.now();
    const nowSec = sec(now);
    const checks = {
      format: "pend",
      signature: "pend",
      key: "pend",
      timing: "pend",
      election: "pend",
      integrity: "pend",
      duplicate: "pend"
    };
    const fail = (code, extra) => ({ ok: false, code, checks: Object.assign({}, checks), extra: extra || {} });

    const P = parsePackage(text);
    if (P.err) {
      checks.format = "bad";
      return fail(P.err);
    }
    checks.format = "ok";
    const F = P.f;

    const settings = await this.d.keyring.getSettings();
    const meta = await this.d.keyring.getKey(F.kid);
    if (!meta || meta.status === "PENDING") {
      checks.key = "bad";
      return fail("UNKNOWN_KEY_ID");
    }

    let sigOk = false;
    try {
      const pub = await crypto.subtle.importKey("spki", Buffer.from(meta.sigPub, "base64"), { name: "Ed25519" }, false, ["verify"]);
      sigOk = await crypto.subtle.verify("Ed25519", pub, P.credSig, Buffer.concat([CRED_DOMAIN, P.cred]));
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      checks.signature = "bad";
      return fail("INVALID_SIGNATURE");
    }
    checks.signature = "ok";

    const ke = keyVerificationError(meta, settings, now);
    const ref = F.txIdHex.slice(0, 8).toUpperCase();
    if (ke) {
      checks.key = "bad";
      return fail(ke, { reference: ref });
    }
    checks.key = "ok";

    const skew = settings.maxClockSkewSec;
    if (F.credExp <= F.credIat || P.pkgExp <= P.pkgIat) {
      checks.timing = "bad";
      return fail("INVALID_TIMESTAMP", { reference: ref });
    }
    if (P.pkgIat > nowSec + skew || F.credIat > nowSec + skew) {
      checks.timing = "bad";
      return fail("INVALID_TIMESTAMP", { reference: ref });
    }
    if (P.pkgExp - P.pkgIat > settings.packageTtlMinutes * 60 + skew) {
      checks.timing = "bad";
      return fail("INVALID_TIMESTAMP", { reference: ref });
    }
    if (P.pkgIat + skew < F.credIat || P.pkgIat > F.credExp) {
      checks.timing = "bad";
      return fail("INVALID_TIMESTAMP", { reference: ref });
    }
    if (nowSec > P.pkgExp || nowSec > F.credExp) {
      checks.timing = "bad";
      return fail("EXPIRED_PACKAGE", { reference: ref });
    }
    checks.timing = "ok";

    const st = await this.d.getElectionStatus();
    if (F.eid !== hex(eidFor(settings.electionId)) || !!(F.flags & 1) !== !!st.isMock) {
      checks.election = "bad";
      return fail("INVALID_ELECTION", { reference: ref });
    }
    const open = st.isMock || (st.isLive === true && !(st.endTimeMs && now > st.endTimeMs + (st.graceMs || 0)));
    if (!open) {
      checks.election = "bad";
      return fail("ELECTION_CLOSED", { reference: ref });
    }
    checks.election = "ok";

    const credRec = await firestoreGet(this.env, `qr_credentials/${F.cid}`);
    if (!credRec) {
      checks.integrity = "bad";
      return fail("INVALID_CREDENTIAL", { reference: ref });
    }
    if (credRec.status === "REDEEMED") {
      const prior = await firestoreGet(this.env, `qr_recoveries/${F.txIdHex}`);
      checks.duplicate = "bad";
      const replay = prior && prior.outcome === "confirmed";
      return {
        ok: false,
        code: "DUPLICATE_TRANSACTION",
        checks,
        extra: Object.assign(
          { reference: ref },
          replay ? { replay: true, previousOutcome: "confirmed", processedAtMs: prior.processedAtMs } : {}
        )
      };
    }
    if (credRec.kid !== F.kid || credRec.devh !== F.devh || credRec.expMs !== F.credExp * 1000) {
      checks.integrity = "bad";
      return fail("INVALID_CREDENTIAL", { reference: ref });
    }

    let devOk = false;
    try {
      const pk = await crypto.subtle.importKey(
        "jwk",
        p256JwkFromRaw(Buffer.from(credRec.devPub, "base64url")),
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
      devOk = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        pk,
        P.devSig,
        P.bytes.subarray(0, P.bytes.length - SIG_LEN)
      );
    } catch {
      devOk = false;
    }
    if (!devOk) {
      checks.integrity = "bad";
      return fail("INTEGRITY_FAILURE", { reference: ref });
    }

    let pt;
    try {
      const shared = await this.d.keyring.ecdhSecret(F.kid, P.eph);
      const aesKeyBytes = deriveAesKey(shared, Buffer.from(F.kid, "hex"), P.txId);
      const aesKey = await crypto.subtle.importKey("raw", aesKeyBytes, "AES-GCM", false, ["decrypt"]);
      const decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: P.iv, additionalData: P.bytes.subarray(0, P.aadEnd), tagLength: 128 },
        aesKey,
        P.ct
      );
      pt = Buffer.from(decrypted);
    } catch (e) {
      if (e instanceof QrError) throw e;
      checks.integrity = "bad";
      return fail("INTEGRITY_FAILURE", { reference: ref });
    }

    const entries = parseBallotPlaintext(pt);
    if (!entries) {
      checks.integrity = "bad";
      return fail("INTEGRITY_FAILURE", { reference: ref });
    }
    checks.integrity = "ok";

    const tx = await firestoreGet(this.env, `qr_recoveries/${F.txIdHex}`);
    if (tx) {
      checks.duplicate = tx.outcome === "confirmed" ? "bad" : "pend";
      if (tx.outcome === "confirmed") {
        return {
          ok: false,
          code: "DUPLICATE_TRANSACTION",
          checks,
          extra: { reference: ref, replay: true, previousOutcome: "confirmed", processedAtMs: tx.processedAtMs }
        };
      }
    }
    if (credRec.status !== "ISSUED") {
      checks.integrity = "bad";
      return fail("INVALID_CREDENTIAL", { reference: ref });
    }
    checks.duplicate = "ok";
    return { ok: true, checks, ctx: { P, F, entries, credRec, ref, settings, isMock: !!(F.flags & 1) } };
  }

  async reconcile(ctx) {
    const voter = await firestoreGet(this.env, `voters/${ctx.credRec.voterId}`);
    if (!voter) return { decision: "REJECT", code: "INVALID_CREDENTIAL" };
    if (voter.hasVoted === true) return { decision: "REJECT", code: "DUPLICATE_TRANSACTION" };
    const { candidateMap, candidateHashMap } = await this.d.getCandidates();
    const r = resolveBallot(ctx.entries, {
      candidateMap,
      candidateHashMap,
      allowedRepPos: this.d.getAllowedRepPos(voter.grade),
      titleOf: this.d.titleOf
    });
    const problems = [...r.issues, ...r.anomalies];
    if (voter.isTrap === true) problems.push("Voter account flagged for committee attention.");
    if (problems.length) return { decision: "REVIEW", issues: r.issues, anomalies: r.anomalies, reasons: problems };
    return { decision: "CONFIRM_READY", selections: r.selections, grade: String(voter.grade), voter };
  }

  async inspect(text) {
    const v = await this.verify(text);
    if (!v.ok) return this._rejection(v);
    const rc = await this.reconcile(v.ctx);
    if (rc.decision === "REJECT") return this._rejection({ code: rc.code, checks: v.checks, extra: { reference: v.ctx.ref } });
    const base = {
      success: true,
      ok: true,
      valid: rc.decision === "CONFIRM_READY",
      decision: rc.decision === "REVIEW" ? "REQUIRES_REVIEW" : rc.decision,
      reference: v.ctx.ref,
      txRef: v.ctx.ref,
      mode: v.ctx.isMock ? "MOCK" : "LIVE",
      checks: v.checks
    };
    if (rc.decision === "REVIEW") {
      return Object.assign(base, {
        outcome: "review",
        state: "REJECTED",
        title: "Package needs committee review",
        message: "The package is authentic, but its ballot could not be fully reconciled with the candidate list.",
        retryable: false,
        recommendedAction: ERRORS.REVIEW_REQUIRED.action,
        reasons: rc.reasons
      });
    }
    return Object.assign(base, {
      outcome: "confirm_ready",
      state: "VERIFYING",
      title: "Verified eligible voter",
      message: "Package authenticated. Ready to record the ballot."
    });
  }

  _rejection(v) {
    const body = errorBody(
      v.code,
      Object.assign({ checks: v.checks, reference: (v.extra && v.extra.reference) || null }, v.extra || {})
    );
    if (v.code === "DUPLICATE_TRANSACTION" && v.extra && v.extra.replay) {
      body.state = "SUCCESSFULLY_SUBMITTED";
      body.message = "This exact package was already recorded earlier. No second ballot was created.";
    }
    return body;
  }

  async process(text, { adviserUid, adviserRole } = {}) {
    const v = await this.verify(text);
    if (!v.ok) return this._rejection(v);
    const ctx = v.ctx;
    const { F } = ctx;
    const rc = await this.reconcile(ctx);
    const processedAtMs = coarse(this.now());

    if (rc.decision === "REJECT") return this._rejection({ code: rc.code, checks: v.checks, extra: { reference: ctx.ref } });
    if (rc.decision === "REVIEW") {
      await firestoreSet(
        this.env,
        `qr_recoveries/${F.txIdHex}`,
        {
          txId: F.txIdHex,
          outcome: "review",
          kid: F.kid,
          reasons: rc.reasons.slice(0, 10),
          adviserUid: adviserUid || null,
          processedAtMs
        },
        false
      );
      return errorBody("REVIEW_REQUIRED", {
        outcome: "review",
        state: "REJECTED",
        reference: ctx.ref,
        reasons: rc.reasons,
        title: "Package needs committee review",
        checks: v.checks
      });
    }

    const voterId = ctx.credRec.voterId;
    const [txDoc, credDoc, voterDoc] = await Promise.all([
      firestoreGet(this.env, `qr_recoveries/${F.txIdHex}`),
      firestoreGet(this.env, `qr_credentials/${F.cid}`),
      firestoreGet(this.env, `voters/${voterId}`)
    ]);

    if (txDoc && txDoc.outcome === "confirmed") {
      return {
        success: true,
        ok: true,
        outcome: "confirmed",
        state: "SUCCESSFULLY_SUBMITTED",
        duplicate: true,
        idempotentReplay: true,
        reference: ctx.ref,
        title: "Already recorded",
        message: "This package was already recorded. No second ballot was created.",
        checks: v.checks
      };
    }
    if (!credDoc || credDoc.status !== "ISSUED") return errorBody("DUPLICATE_TRANSACTION", { reference: ctx.ref, checks: v.checks });
    if (!voterDoc) return errorBody("INVALID_CREDENTIAL", { reference: ctx.ref, checks: v.checks });
    if (voterDoc.hasVoted === true) return errorBody("DUPLICATE_TRANSACTION", { reference: ctx.ref, checks: v.checks });

    try {
      const { writes, led } = await this.d.buildLedgerWrites({
        voterId,
        voterDoc,
        grade: rc.grade,
        selections: rc.selections,
        mock: ctx.isMock
      });

      writes.push(
        buildSetWrite(
          this.env,
          `qr_credentials/${F.cid}`,
          { cid: F.cid, kid: F.kid, status: "REDEEMED", redeemedAtMs: processedAtMs },
          { merge: false, currentDocument: { updateTime: credDoc._updateTime } }
        )
      );
      writes.push(buildDeleteWrite(this.env, `qr_cred_by_voter/${voterId}`));
      writes.push(
        buildSetWrite(
          this.env,
          `qr_recoveries/${F.txIdHex}`,
          {
            txId: F.txIdHex,
            outcome: "confirmed",
            kid: F.kid,
            adviserUid: adviserUid || null,
            adviserRole: adviserRole || null,
            processedAtMs
          },
          { merge: false, currentDocument: txDoc?._updateTime ? { updateTime: txDoc._updateTime } : { exists: false } }
        )
      );
      writes.push(
        buildSetWrite(
          this.env,
          `receipt_recovery/${voterId}`,
          {
            ballotKey: "assisted:" + F.txIdHex,
            sealed: this.d.sealReceipt({ receipt: led.receipt, hash: led.hash, shardId: led.shardId }),
            expiresAtMs: this.now() + ctx.settings.assistedReceiptTtlMinutes * 60000
          },
          { merge: false }
        )
      );

      await firestoreCommit(this.env, writes);

      if (this.d.afterCommit) {
        try {
          await this.d.afterCommit({ voterId, grade: rc.grade, selections: rc.selections });
        } catch {}
      }

      return {
        success: true,
        ok: true,
        outcome: "confirmed",
        state: "SUCCESSFULLY_SUBMITTED",
        reference: ctx.ref,
        title: "Ballot recorded",
        message: "The election server verified and recorded this ballot. The voter will be notified automatically.",
        receiptMask: led.masked && led.masked.mask,
        checks: v.checks
      };
    } catch (e) {
      const msg = String(e?.message || e);
      if (/FAILED_PRECONDITION|ALREADY_EXISTS/i.test(msg)) {
        return errorBody("DUPLICATE_TRANSACTION", { reference: ctx.ref, checks: v.checks });
      }
      const code = /unavailable|deadline|aborted|contention/i.test(msg) ? "SERVER_UNAVAILABLE" : "STORAGE_FAILURE";
      return errorBody(code, { reference: ctx.ref });
    }
  }

  async txStatus(txIdHex) {
    if (!/^[0-9a-f]{32}$/.test(txIdHex || "")) return { found: false };
    const d = await firestoreGet(this.env, `qr_recoveries/${txIdHex}`);
    if (!d) return { found: false };
    return {
      found: true,
      outcome: d.outcome,
      processedAtMs: d.processedAtMs,
      state: d.outcome === "confirmed" ? "SUCCESSFULLY_SUBMITTED" : "REJECTED",
      reference: txIdHex.slice(0, 8).toUpperCase()
    };
  }

  async studentStatus(voterId, txIdHex, openSealed) {
    const t = await this.txStatus(txIdHex);
    if (!t.found) return { status: "NONE" };
    if (t.outcome === "review") return { status: "REVIEW" };
    if (t.outcome !== "confirmed") return { status: "REJECTED" };
    const r = await firestoreGet(this.env, `receipt_recovery/${voterId}`);
    if (!r || r.ballotKey !== "assisted:" + txIdHex) return { status: "CONFIRMED" };
    const saved = openSealed(r.sealed);
    return saved
      ? { status: "CONFIRMED", receipt: saved.receipt, hash: saved.hash, votingStatus: "ASSISTED VOTED" }
      : { status: "CONFIRMED" };
  }
}
