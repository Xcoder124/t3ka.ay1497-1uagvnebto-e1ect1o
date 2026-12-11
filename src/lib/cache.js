import { AsyncLocalStorage } from "node:async_hooks";

const DAILY_QUOTA_DEFAULT = 50000;
const PHT_RESET_OFFSET_MS = 8 * 3600 * 1000; // 4:00 PM PHT == 08:00 UTC

const cacheMap = new Map();
const inFlight = new Map();
const routeStorage = new AsyncLocalStorage();

let meterDayKey = getQuotaDayKey(Date.now());
let totalReadsToday = 0;
const readsByRoute = new Map();

function getQuotaDayKey(nowMs = Date.now()) {
  return Math.floor((nowMs - PHT_RESET_OFFSET_MS) / 86400_000);
}

function ensureCurrentDay() {
  const key = getQuotaDayKey(Date.now());
  if (key !== meterDayKey) {
    meterDayKey = key;
    totalReadsToday = 0;
    readsByRoute.clear();
  }
}

export function runWithRouteContext(route, fn) {
  return routeStorage.run(route || "_unknown", fn);
}

export function recordFirestoreRead(count = 1, explicitRoute = null) {
  const n = Number(count) || 0;
  if (n <= 0) return;
  ensureCurrentDay();
  totalReadsToday += n;
  const route = explicitRoute || routeStorage.getStore() || "_background";
  readsByRoute.set(route, (readsByRoute.get(route) || 0) + n);
}

export function getBudgetMode(dailyQuota = DAILY_QUOTA_DEFAULT) {
  ensureCurrentDay();
  const quota = Math.max(1, Number(dailyQuota) || DAILY_QUOTA_DEFAULT);
  const pct = (totalReadsToday / quota) * 100;
  let mode = "normal";
  if (pct >= 95) mode = "emergency";
  else if (pct >= 80) mode = "conserve";
  else if (pct >= 60) mode = "elevated";

  const nextResetMs = (meterDayKey + 1) * 86400_000 + PHT_RESET_OFFSET_MS;
  return {
    mode,
    totalReads: totalReadsToday,
    dailyQuota: quota,
    pct: Math.round(pct * 100) / 100,
    nextResetAt: new Date(nextResetMs).toISOString()
  };
}

export function getReadMeterSnapshot(dailyQuota = DAILY_QUOTA_DEFAULT) {
  const budget = getBudgetMode(dailyQuota);
  const routes = Array.from(readsByRoute.entries())
    .map(([route, reads]) => ({ route, reads }))
    .sort((a, b) => b.reads - a.reads);
  return {
    ...budget,
    routes,
    cacheKeys: cacheMap.size
  };
}

function getTtlMultiplier(mode) {
  if (mode === "emergency") return 8;
  if (mode === "conserve") return 4;
  if (mode === "elevated") return 2;
  return 1;
}

/**
 * Single-flight isolate-memory cache.
 * Caches resolved values only (never unresolved or rejected promises).
 */
export async function memo(key, ttlMs, loader, options = {}) {
  const {
    bypass = false,
    allowStaleOnEmergency = true,
    scaleWithBudget = true,
    dailyQuota = DAILY_QUOTA_DEFAULT
  } = options;

  const now = Date.now();
  const budget = getBudgetMode(dailyQuota);
  const effectiveTtl = scaleWithBudget ? ttlMs * getTtlMultiplier(budget.mode) : ttlMs;
  const existing = cacheMap.get(key);

  if (!bypass && existing) {
    const age = now - existing.storedAt;
    if (age < effectiveTtl) {
      return existing.value;
    }
    if (allowStaleOnEmergency && budget.mode === "emergency") {
      return existing.value;
    }
  }

  if (!bypass && inFlight.has(key)) {
    return inFlight.get(key);
  }

  const p = (async () => {
    try {
      const value = await loader();
      cacheMap.set(key, {
        value,
        storedAt: Date.now(),
        expiresAt: Date.now() + effectiveTtl
      });
      return value;
    } finally {
      inFlight.delete(key);
    }
  })();

  if (!bypass) {
    inFlight.set(key, p);
  }
  return p;
}

export function getCacheMeta(key) {
  const entry = cacheMap.get(key);
  if (!entry) return { cached: false, ageMs: null, storedAt: null };
  return {
    cached: true,
    ageMs: Math.max(0, Date.now() - entry.storedAt),
    storedAt: entry.storedAt
  };
}

export function setCacheValue(key, value, ttlMs) {
  const now = Date.now();
  cacheMap.set(key, {
    value,
    storedAt: now,
    expiresAt: now + ttlMs
  });
}

export function invalidateCache(prefixOrKey) {
  if (!prefixOrKey) return;
  if (cacheMap.has(prefixOrKey)) cacheMap.delete(prefixOrKey);
  if (inFlight.has(prefixOrKey)) inFlight.delete(prefixOrKey);
  for (const k of cacheMap.keys()) {
    if (k.startsWith(prefixOrKey)) cacheMap.delete(k);
  }
}

let quotaExhaustedUntilMs = 0;

export function markQuotaExhausted(ttlMs = 60_000) {
  quotaExhaustedUntilMs = Math.max(quotaExhaustedUntilMs, Date.now() + ttlMs);
}

export function isQuotaExhausted() {
  return Date.now() < quotaExhaustedUntilMs;
}
