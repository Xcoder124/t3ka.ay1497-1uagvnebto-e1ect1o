// Zero-dependency Firebase REST + Web Crypto helper for Cloudflare Workers
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function b64url(input) {
  const bytes = input instanceof Uint8Array ? input : textEncoder.encode(String(input));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToArrayBuffer(pem) {
  const clean = String(pem || "")
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

export async function signJwtHS256(payload, secret, expiresInSeconds = 3600) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify({ ...payload, iat: now, exp: now + expiresInSeconds }));
  const data = `${header}.${body}`;
  const key = await crypto.subtle.importKey("raw", textEncoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(data));
  return `${data}.${b64url(new Uint8Array(sig))}`;
}

export async function verifyJwtHS256(token, secret) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) throw new Error("Malformed token");
  const [header, body, sig] = parts;
  const key = await crypto.subtle.importKey("raw", textEncoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("HMAC", key, b64urlDecode(sig), textEncoder.encode(`${header}.${body}`));
  if (!ok) throw new Error("Invalid token signature");
  const payload = JSON.parse(textDecoder.decode(b64urlDecode(body)));
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) throw new Error("Token expired");
  return payload;
}

export async function getGoogleAccessToken(env, extraScopes = []) {
  const cacheKey = extraScopes.length ? `google_oauth_${extraScopes.join("_")}` : "google_oauth_access_token";
  if (env.EBOTO_CACHE) {
    const cached = await env.EBOTO_CACHE.get(cacheKey);
    if (cached) return cached;
  }
  const scopes = [
    "https://www.googleapis.com/auth/datastore",
    "https://www.googleapis.com/auth/firebase.database",
    "https://www.googleapis.com/auth/identitytoolkit",
    ...extraScopes
  ];
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64url(JSON.stringify({
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: scopes.join(" "),
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));
  const unsigned = `${header}.${claim}`;
  const privateKey = await crypto.subtle.importKey("pkcs8", pemToArrayBuffer(env.FIREBASE_PRIVATE_KEY), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, textEncoder.encode(unsigned));
  const assertion = `${unsigned}.${b64url(new Uint8Array(sig))}`;
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion })
  });
  const data = await res.json();
  if (!res.ok || !data.access_token) throw new Error(`Google OAuth failed: ${data.error_description || data.error || res.status}`);
  if (env.EBOTO_CACHE) await env.EBOTO_CACHE.put(cacheKey, data.access_token, { expirationTtl: 3000 });
  return data.access_token;
}

// --- Firebase Auth REST Helpers ---
export async function verifyFirebaseIdToken(env, idToken) {
  const apiKey = env.FIREBASE_API_KEY;
  if (!apiKey) throw new Error("FIREBASE_API_KEY is required");
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idToken })
  });
  const data = await res.json();
  const user = data?.users?.[0];
  if (!res.ok || !user) throw new Error(data?.error?.message || "Invalid Firebase ID token");
  let claims = {};
  try { claims = user.customAttributes ? JSON.parse(user.customAttributes) : {}; } catch {}
  return {
    uid: user.localId,
    email: user.email || "",
    emailVerified: user.emailVerified === true,
    disabled: user.disabled === true,
    displayName: user.displayName || "",
    ...claims
  };
}

export async function firebaseListUsers(env, maxResults = 100) {
  const token = await getGoogleAccessToken(env);
  const url = `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}/accounts:batchGet?maxResults=${maxResults}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.error?.message || "Failed to list Firebase users");
  return (data.users || []).map((u) => {
    let customClaims = {};
    try { customClaims = u.customAttributes ? JSON.parse(u.customAttributes) : {}; } catch {}
    return { uid: u.localId, email: u.email || "", displayName: u.displayName || "", disabled: u.disabled === true, customClaims };
  });
}

export async function firebaseSetCustomClaims(env, uid, claims) {
  const token = await getGoogleAccessToken(env);
  const url = `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}/accounts:update`;
  const res = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ localId: uid, customAttributes: JSON.stringify(claims || {}) })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.error?.message || "Failed to set custom claims");
  return data;
}

export async function firebaseCreateUser(env, { email, password, displayName }) {
  const token = await getGoogleAccessToken(env);
  const url = `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}/accounts`;
  const res = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ email, password, displayName, emailVerified: true })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.error?.message || "Failed to create user");
  return { uid: data.localId, email: data.email };
}

export async function firebaseDeleteUser(env, uid) {
  const token = await getGoogleAccessToken(env);
  const url = `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}/accounts:delete`;
  const res = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ localId: uid })
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data?.error?.message || "Failed to delete user");
  }
}

// --- Firestore REST Value Conversion ---
export function toFirestoreValue(val) {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === "boolean") return { booleanValue: val };
  if (typeof val === "number") return Number.isInteger(val) ? { integerValue: String(val) } : { doubleValue: val };
  if (typeof val === "string") return { stringValue: val };
  if (val instanceof Date) return { timestampValue: val.toISOString() };
  if (Array.isArray(val)) return { arrayValue: { values: val.map(toFirestoreValue) } };
  if (typeof val === "object") {
    const fields = {};
    for (const [k, v] of Object.entries(val)) {
      if (v !== undefined) fields[k] = toFirestoreValue(v);
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

export function fromFirestoreValue(v) {
  if (!v || typeof v !== "object") return null;
  if ("nullValue" in v) return null;
  if ("booleanValue" in v) return v.booleanValue;
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return Number(v.doubleValue);
  if ("stringValue" in v) return v.stringValue;
  if ("timestampValue" in v) return v.timestampValue;
  if ("arrayValue" in v) return (v.arrayValue.values || []).map(fromFirestoreValue);
  if ("mapValue" in v) return fromFirestoreDoc({ fields: v.mapValue.fields || {} });
  return null;
}

export function fromFirestoreDoc(doc) {
  const out = {};
  const fields = doc?.fields || {};
  for (const [k, v] of Object.entries(fields)) out[k] = fromFirestoreValue(v);
  if (doc?.name) out._docId = doc.name.split("/").pop();
  return out;
}

function firestoreBase(env) {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}/databases/(default)/documents`;
}

export async function firestoreList(env, collection, pageSize = 500) {
  const token = await getGoogleAccessToken(env);
  const docs = [];
  let pageToken = "";
  do {
    const url = `${firestoreBase(env)}/${collection}?pageSize=${pageSize}${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`;
    const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
    const data = await res.json();
    if (!res.ok) throw new Error(data?.error?.message || `Firestore list ${collection} failed`);
    for (const d of data.documents || []) docs.push(fromFirestoreDoc(d));
    pageToken = data.nextPageToken || "";
  } while (pageToken);
  return docs;
}

export async function firestoreGet(env, docPath) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${firestoreBase(env)}/${docPath}`, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 404) return null;
  const data = await res.json();
  if (!res.ok) throw new Error(data?.error?.message || `Firestore get ${docPath} failed`);
  return fromFirestoreDoc(data);
}

export async function firestoreAdd(env, collection, obj) {
  const token = await getGoogleAccessToken(env);
  const fields = {};
  for (const [k, v] of Object.entries(obj || {})) if (v !== undefined) fields[k] = toFirestoreValue(v);
  const res = await fetch(`${firestoreBase(env)}/${collection}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ fields })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.error?.message || `Firestore add ${collection} failed`);
  return fromFirestoreDoc(data);
}

export async function firestoreSet(env, docPath, obj, merge = true) {
  const token = await getGoogleAccessToken(env);
  const fields = {};
  const maskParams = [];
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined) {
      fields[k] = toFirestoreValue(v);
      maskParams.push(`updateMask.fieldPaths=${encodeURIComponent(k)}`);
    }
  }
  const qs = merge && maskParams.length ? `?${maskParams.join("&")}` : "";
  const res = await fetch(`${firestoreBase(env)}/${docPath}${qs}`, {
    method: "PATCH",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ fields })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data?.error?.message || `Firestore set ${docPath} failed`);
  return fromFirestoreDoc(data);
}

export async function firestoreDelete(env, docPath) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${firestoreBase(env)}/${docPath}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` }
  });
  if (!res.ok && res.status !== 404) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data?.error?.message || `Firestore delete ${docPath} failed`);
  }
}

function rtdbUrl(env, path) {
  const base = String(env.FIREBASE_DATABASE_URL || `https://${env.FIREBASE_PROJECT_ID}-default-rtdb.asia-southeast1.firebasedatabase.app`).replace(/\/+$/, "");
  return `${base}/${String(path || "").replace(/^\/+/, "")}.json`;
}

export async function rtdbGet(env, path) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${rtdbUrl(env, path)}?access_token=${encodeURIComponent(token)}`);
  if (!res.ok) throw new Error(`RTDB get ${path} failed (${res.status})`);
  return res.json();
}

export async function rtdbSet(env, path, data) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${rtdbUrl(env, path)}?access_token=${encodeURIComponent(token)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  });
  if (!res.ok) throw new Error(`RTDB set ${path} failed (${res.status})`);
  return res.json();
}

export async function rtdbUpdate(env, path, data) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${rtdbUrl(env, path)}?access_token=${encodeURIComponent(token)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  });
  if (!res.ok) throw new Error(`RTDB update ${path} failed (${res.status})`);
  return res.json();
}

export async function rtdbRemove(env, path) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${rtdbUrl(env, path)}?access_token=${encodeURIComponent(token)}`, { method: "DELETE" });
  if (!res.ok) throw new Error(`RTDB delete ${path} failed (${res.status})`);
}
