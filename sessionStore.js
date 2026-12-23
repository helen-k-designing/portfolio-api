import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SESSIONS_PATH = path.join(__dirname, 'session.json');

const ACCESS_TTL_MS = 15 * 60 * 1000;
const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const OTP_TTL_MS = 15 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const RESET_TTL_MS = 15 * 60 * 1000;
const RESET_MAX_ATTEMPTS = 5;
const CLEANUP_INTERVAL_MS = 15 * 60 * 1000;

const sessions = new Map();
const rateBuckets = new Map();

let refreshTokens = [];
let emailVerifications = [];
let passwordResetTokens = [];
let writeQueue = Promise.resolve();
let cleanupTimer = null;

function hashSecretCode(code, salt) {
  return crypto.scryptSync(String(code), salt, 32).toString('hex');
}

function verifySecretCode(code, salt, expectedHex) {
  if (!code || !salt || !expectedHex) return false;
  const expected = Buffer.from(expectedHex, 'hex');
  const actual = Buffer.from(hashSecretCode(code, salt), 'hex');
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function pruneExpired(now = Date.now()) {
  let changedPersistent = false;

  for (const [token, session] of sessions.entries()) {
    if (!session || session.expiresAt <= now) {
      sessions.delete(token);
    }
  }

  const nextRefresh = refreshTokens.filter((item) => item && item.expiresAt > now);
  if (nextRefresh.length !== refreshTokens.length) {
    refreshTokens = nextRefresh;
    changedPersistent = true;
  }

  const nextVerifications = emailVerifications.filter(
    (item) => item && item.expiresAt > now
  );
  if (nextVerifications.length !== emailVerifications.length) {
    emailVerifications = nextVerifications;
    changedPersistent = true;
  }

  const nextResets = passwordResetTokens.filter(
    (item) => item && item.expiresAt > now
  );
  if (nextResets.length !== passwordResetTokens.length) {
    passwordResetTokens = nextResets;
    changedPersistent = true;
  }

  for (const [key, bucket] of rateBuckets.entries()) {
    const fresh = bucket.filter((entry) => entry.expiresAt > now);
    if (fresh.length === 0) {
      rateBuckets.delete(key);
    } else {
      rateBuckets.set(key, fresh);
    }
  }

  return changedPersistent;
}

async function persistToDisk() {
  const payload = JSON.stringify(
    {
      refreshTokens,
      emailVerifications,
      passwordResetTokens,
    },
    null,
    2
  );
  const tempPath = `${SESSIONS_PATH}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  await fs.writeFile(tempPath, payload, 'utf8');
  await fs.rename(tempPath, SESSIONS_PATH);
}

function enqueueStoreWrite(mutator) {
  writeQueue = writeQueue.then(async () => {
    pruneExpired(Date.now());
    const result = await mutator();
    await persistToDisk();
    return result;
  });
  return writeQueue;
}

export function startSessionCleanup() {
  if (cleanupTimer) return;

  cleanupTimer = setInterval(() => {
    writeQueue = writeQueue
      .then(async () => {
        const changedPersistent = pruneExpired(Date.now());
        if (changedPersistent) {
          await persistToDisk();
        }
      })
      .catch((err) => {
        console.warn('[SESSION_STORE] Cleanup error:', err?.message || err);
      });
  }, CLEANUP_INTERVAL_MS);

  cleanupTimer.unref?.();
}

export function stopSessionCleanup() {
  if (cleanupTimer) {
    clearInterval(cleanupTimer);
    cleanupTimer = null;
  }
}

export async function initSessionStore() {
  try {
    const raw = await fs.readFile(SESSIONS_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    refreshTokens = Array.isArray(parsed.refreshTokens) ? parsed.refreshTokens : [];
    emailVerifications = Array.isArray(parsed.emailVerifications)
      ? parsed.emailVerifications
      : [];
    passwordResetTokens = Array.isArray(parsed.passwordResetTokens)
      ? parsed.passwordResetTokens
      : [];
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      throw err;
    }
    refreshTokens = [];
    emailVerifications = [];
    passwordResetTokens = [];
    await persistToDisk();
  }

  const changedPersistent = pruneExpired(Date.now());
  if (changedPersistent) {
    await persistToDisk();
  }

  startSessionCleanup();
}

export function createRateLimiter(windowMs, maxRequests) {
  return (req, res, next) => {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const key = `${req.path}:${ip}`;
    const now = Date.now();
    const bucket = (rateBuckets.get(key) || []).filter((entry) => entry.expiresAt > now);

    if (bucket.length >= maxRequests) {
      return res.status(429).json({ message: 'Забагато запитів. Спробуйте пізніше.' });
    }

    bucket.push({ ts: now, expiresAt: now + windowMs });
    rateBuckets.set(key, bucket);
    next();
  };
}

export function issueAccessSession(userId, now = Date.now()) {
  const accessToken = crypto.randomBytes(24).toString('hex');
  sessions.set(accessToken, {
    userId,
    expiresAt: now + ACCESS_TTL_MS,
  });
  return accessToken;
}

export function getAccessSession(accessToken, now = Date.now()) {
  if (!accessToken) return null;
  const session = sessions.get(accessToken);
  if (!session || session.expiresAt <= now) {
    sessions.delete(accessToken);
    return null;
  }
  return session;
}

export function deleteAccessSession(accessToken) {
  if (accessToken) {
    sessions.delete(accessToken);
  }
}

export async function saveRefreshToken(userId, refreshToken = null, now = Date.now()) {
  const token = refreshToken || crypto.randomBytes(32).toString('hex');
  const expiresAt = now + REFRESH_TTL_MS;

  await enqueueStoreWrite(() => {
    refreshTokens.push({ token, userId, expiresAt });
  });

  return { token, expiresAt };
}

export function findRefreshToken(token, now = Date.now()) {
  if (!token) return null;
  pruneExpired(now);
  return refreshTokens.find((item) => item.token === token) || null;
}

export async function consumeRefreshToken(token, now = Date.now()) {
  return enqueueStoreWrite(() => {
    const record = refreshTokens.find((item) => item.token === token);
    refreshTokens = refreshTokens.filter((item) => item.token !== token);
    if (!record || record.expiresAt <= now) {
      return null;
    }
    return record;
  });
}

export async function revokeRefreshToken(token) {
  if (!token) return;
  await enqueueStoreWrite(() => {
    refreshTokens = refreshTokens.filter((item) => item.token !== token);
  });
}

export async function revokeAllUserSessions(userId) {
  if (!userId) return;
  for (const [token, session] of sessions.entries()) {
    if (session?.userId === userId) {
      sessions.delete(token);
    }
  }
  await enqueueStoreWrite(() => {
    refreshTokens = refreshTokens.filter((item) => item.userId !== userId);
  });
}

export function getOtpCooldownRemainingMs(email, now = Date.now()) {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  if (!normalizedEmail) return 0;
  pruneExpired(now);
  const existing = emailVerifications.find(
    (item) => item.email.toLowerCase() === normalizedEmail
  );
  if (!existing || existing.resendAvailableAt <= now) return 0;
  return existing.resendAvailableAt - now;
}

export async function createOtpRecord(email, now = Date.now()) {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const code = String(crypto.randomInt(100000, 1000000));
  const salt = crypto.randomBytes(16).toString('hex');
  const codeHash = hashSecretCode(code, salt);
  const expiresAt = now + OTP_TTL_MS;
  const resendAvailableAt = now + OTP_RESEND_COOLDOWN_MS;

  await enqueueStoreWrite(() => {
    emailVerifications = emailVerifications.filter(
      (item) => item.email.toLowerCase() !== normalizedEmail
    );
    emailVerifications.push({
      email: normalizedEmail,
      salt,
      codeHash,
      expiresAt,
      attempts: 0,
      resendAvailableAt,
    });
  });

  return { code, expiresAt, resendAvailableAt };
}

export async function verifyAndConsumeOtp(
  email,
  code,
  mode,
  now = Date.now(),
  options = {}
) {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const normalizedCode = String(code || '').trim();
  const allowStubBypass = Boolean(options.allowStubBypass);

  pruneExpired(now);
  const record = emailVerifications.find(
    (item) => item.email.toLowerCase() === normalizedEmail
  );

  if (!record || record.expiresAt <= now) {
    return { ok: false, status: 400, message: 'Код підтвердження відсутній або прострочений.' };
  }

  if (record.attempts >= OTP_MAX_ATTEMPTS) {
    return { ok: false, status: 429, message: 'Перевищено ліміт спроб. Запитайте новий код.' };
  }

  const isCodeValid =
    mode === 'stub' && allowStubBypass
      ? /^\d{6}$/.test(normalizedCode) || normalizedCode === 'stub-demo'
      : verifySecretCode(normalizedCode, record.salt, record.codeHash);

  if (!isCodeValid) {
    await enqueueStoreWrite(() => {
      const target = emailVerifications.find(
        (item) => item.email.toLowerCase() === normalizedEmail
      );
      if (target) target.attempts += 1;
    });
    return { ok: false, status: 400, message: 'Невірний код підтвердження.' };
  }

  await enqueueStoreWrite(() => {
    emailVerifications = emailVerifications.filter(
      (item) => item.email.toLowerCase() !== normalizedEmail
    );
  });

  return { ok: true };
}

export async function createPasswordResetRecord(email, now = Date.now()) {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const code = String(crypto.randomInt(100000, 1000000));
  const salt = crypto.randomBytes(16).toString('hex');
  const codeHash = hashSecretCode(code, salt);
  const expiresAt = now + RESET_TTL_MS;

  await enqueueStoreWrite(() => {
    passwordResetTokens = passwordResetTokens.filter(
      (item) => item.email.toLowerCase() !== normalizedEmail
    );
    passwordResetTokens.push({
      email: normalizedEmail,
      salt,
      codeHash,
      expiresAt,
      attempts: 0,
    });
  });

  return { code, expiresAt };
}

export async function verifyAndConsumePasswordReset(email, code, now = Date.now()) {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const normalizedCode = String(code || '').trim();

  pruneExpired(now);
  const record = passwordResetTokens.find(
    (item) => item.email.toLowerCase() === normalizedEmail
  );

  if (!record || record.expiresAt <= now) {
    return { ok: false, status: 400, message: 'Код відновлення відсутній або прострочений.' };
  }

  if (record.attempts >= RESET_MAX_ATTEMPTS) {
    return { ok: false, status: 429, message: 'Перевищено ліміт спроб. Запитайте новий код.' };
  }

  if (!verifySecretCode(normalizedCode, record.salt, record.codeHash)) {
    await enqueueStoreWrite(() => {
      const target = passwordResetTokens.find(
        (item) => item.email.toLowerCase() === normalizedEmail
      );
      if (target) target.attempts += 1;
    });
    return { ok: false, status: 400, message: 'Невірний код відновлення.' };
  }

  await enqueueStoreWrite(() => {
    passwordResetTokens = passwordResetTokens.filter(
      (item) => item.email.toLowerCase() !== normalizedEmail
    );
  });

  return { ok: true };
}
