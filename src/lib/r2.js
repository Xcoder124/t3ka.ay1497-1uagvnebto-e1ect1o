// Cloudflare R2 bucket helpers (gracefully no-ops if BACKUP_BUCKET is not bound)
const textEncoder = new TextEncoder();

export async function r2PutJson(env, key, data, customMetadata = {}) {
  if (!env.BACKUP_BUCKET) return null;
  const body = typeof data === "string" ? data : JSON.stringify(data);
  await env.BACKUP_BUCKET.put(key, body, {
    httpMetadata: { contentType: "application/json; charset=utf-8" },
    customMetadata
  });
  return { key, sizeBytes: textEncoder.encode(body).length };
}

export async function r2GetJson(env, key) {
  if (!env.BACKUP_BUCKET) return null;
  const obj = await env.BACKUP_BUCKET.get(key);
  if (!obj) return null;
  try {
    return await obj.json();
  } catch {
    return null;
  }
}

export async function r2GetText(env, key) {
  if (!env.BACKUP_BUCKET) return null;
  const obj = await env.BACKUP_BUCKET.get(key);
  if (!obj) return null;
  return obj.text();
}
