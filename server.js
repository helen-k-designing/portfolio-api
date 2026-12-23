import express from 'express';
import cors from 'cors';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import multer from 'multer';
import {
  consumeRefreshToken,
  createOtpRecord,
  createRateLimiter,
  deleteAccessSession,
  findRefreshToken,
  getAccessSession,
  getOtpCooldownRemainingMs,
  initSessionStore,
  issueAccessSession,
  revokeRefreshToken,
  saveRefreshToken,
  stopSessionCleanup,
  verifyAndConsumeOtp,
} from './sessionStore.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DB_PATH = path.join(__dirname, 'db.json');
const UPLOADS_DIR = path.join(__dirname, 'uploads', 'covers');
const PORT = Number(process.env.PORT) || 3000;

const ALLOWED_ROLES = ['user', 'admin', 'developer'];
const MANAGER_ROLES = ['admin', 'developer'];
const ALLOWED_CATEGORIES = ['frontend', 'design', 'career'];
const CATEGORY_LABELS = new Map([
  ['frontend', 'Frontend'],
  ['design', 'Дизайн та UI'],
  ['career', 'Кар’єрний шлях'],
]);

const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_COVER_BYTES = 5 * 1024 * 1024;
const ALLOWED_COVER_MIMES = new Map([
  ['image/jpeg', '.jpg'],
  ['image/png', '.png'],
  ['image/webp', '.webp'],
  ['image/gif', '.gif'],
]);

const REFRESH_COOKIE_NAME = 'helen_k_refresh_token';
const IS_PROD = process.env.NODE_ENV === 'production';
const COOKIE_SAMESITE = ['strict', 'lax', 'none'].includes(
  String(process.env.COOKIE_SAMESITE || '').toLowerCase()
)
  ? String(process.env.COOKIE_SAMESITE).toLowerCase()
  : 'lax';
const COOKIE_SECURE =
  process.env.COOKIE_SECURE !== undefined
    ? String(process.env.COOKIE_SECURE).toLowerCase() === 'true'
    : IS_PROD || COOKIE_SAMESITE === 'none';

const EMAIL_VERIFICATION_MODE = ['stub', 'disabled', 'live'].includes(
  String(process.env.EMAIL_VERIFICATION_MODE || '').toLowerCase()
)
  ? String(process.env.EMAIL_VERIFICATION_MODE).toLowerCase()
  : 'stub';

const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const MAIL_FROM = process.env.MAIL_FROM || 'Onboarding <onboarding@resend.dev>';

const DEFAULT_DEV_ORIGINS = ['http://localhost:4200', 'http://127.0.0.1:4200'];
const ALLOWED_ORIGINS = (() => {
  const raw = String(process.env.CORS_ORIGINS || '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
  if (raw.length > 0) return raw;
  return IS_PROD ? [] : DEFAULT_DEV_ORIGINS;
})();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

function isOriginAllowed(origin) {
  if (!origin) return false;
  return ALLOWED_ORIGINS.includes(origin);
}

function extractOriginFromReferer(referer) {
  if (!referer || typeof referer !== 'string') return null;
  try {
    const parsed = new URL(referer);
    return parsed.origin;
  } catch {
    return null;
  }
}

function verifyCookieCsrfOrigin(req, res, next) {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return next();
  }

  const hasCookieHeader = Boolean(req.headers?.cookie);
  const isCookieAuthRoute =
    req.path === '/api/auth/refresh' || req.path === '/api/auth/logout';

  if (!hasCookieHeader && !isCookieAuthRoute) {
    return next();
  }

  const requestedWith = String(req.headers?.['x-requested-with'] || '').trim();
  if (isCookieAuthRoute && requestedWith !== 'XMLHttpRequest') {
    return res.status(403).json({ message: 'Відсутній коректний CSRF-заголовок.' });
  }

  const originHeader = req.headers?.origin;
  const effectiveOrigin = originHeader || extractOriginFromReferer(req.headers?.referer);

  if (!effectiveOrigin) {
    if (!IS_PROD && !hasCookieHeader) {
      return next();
    }
    return res.status(403).json({ message: 'Відсутній Origin для cookie-запиту.' });
  }

  if (!isOriginAllowed(effectiveOrigin)) {
    return res.status(403).json({ message: 'Запит з недозволеного джерела (CSRF).' });
  }

  next();
}

app.use((req, res, next) => {
  res.setHeader('Vary', 'Origin');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

app.use(
  cors({
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
    origin(origin, callback) {
      if (!origin) {
        return callback(null, !IS_PROD);
      }
      return callback(null, isOriginAllowed(origin));
    },
  })
);
app.use(verifyCookieCsrfOrigin);
app.use(express.json({ limit: '512kb' }));

app.use(
  '/uploads',
  express.static(path.join(__dirname, 'uploads'), {
    fallthrough: false,
    maxAge: '7d',
    setHeaders(res) {
      res.setHeader('X-Content-Type-Options', 'nosniff');
    },
  })
);

let writeQueue = Promise.resolve();

function parseCookies(req) {
  const header = req.headers?.cookie;
  if (!header || typeof header !== 'string') return {};
  const result = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

function setRefreshCookie(res, refreshToken, maxAgeMs = REFRESH_TTL_MS) {
  const parts = [
    `${REFRESH_COOKIE_NAME}=${encodeURIComponent(refreshToken)}`,
    'HttpOnly',
    'Path=/api/auth',
    `Max-Age=${Math.max(0, Math.floor(maxAgeMs / 1000))}`,
    `SameSite=${COOKIE_SAMESITE.charAt(0).toUpperCase()}${COOKIE_SAMESITE.slice(1)}`,
  ];
  if (COOKIE_SECURE) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearRefreshCookie(res) {
  const parts = [
    `${REFRESH_COOKIE_NAME}=`,
    'HttpOnly',
    'Path=/api/auth',
    'Max-Age=0',
    `SameSite=${COOKIE_SAMESITE.charAt(0).toUpperCase()}${COOKIE_SAMESITE.slice(1)}`,
  ];
  if (COOKIE_SECURE) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') {
    return { valid: false, needsMigration: false };
  }

  const parts = storedHash.split('$');
  if (parts.length === 3 && parts[0] === 'scrypt') {
    const [, salt, expectedHex] = parts;
    const expected = Buffer.from(expectedHex, 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length);
    if (expected.length !== actual.length) {
      return { valid: false, needsMigration: false };
    }
    return {
      valid: crypto.timingSafeEqual(expected, actual),
      needsMigration: false,
    };
  }

  const plainBuf = Buffer.from(storedHash, 'utf8');
  const inputBuf = Buffer.from(password, 'utf8');
  if (plainBuf.length !== inputBuf.length) {
    return { valid: false, needsMigration: false };
  }
  return {
    valid: crypto.timingSafeEqual(plainBuf, inputBuf),
    needsMigration: true,
  };
}

function normalizeBirthDate(rawBirthDate) {
  if (rawBirthDate === undefined) {
    return { provided: false, valid: true, value: undefined };
  }
  if (rawBirthDate === null) {
    return { provided: true, valid: true, value: undefined };
  }
  if (typeof rawBirthDate !== 'string') {
    return { provided: true, valid: false, value: undefined };
  }

  const trimmed = rawBirthDate.trim();
  if (!trimmed) {
    return { provided: true, valid: true, value: undefined };
  }

  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
  if (!match) {
    return { provided: true, valid: false, value: undefined };
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));

  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return { provided: true, valid: false, value: undefined };
  }

  const now = new Date();
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const minUtc = Date.UTC(1900, 0, 1);
  const valueUtc = date.getTime();

  if (valueUtc < minUtc || valueUtc > todayUtc) {
    return { provided: true, valid: false, value: undefined };
  }

  return { provided: true, valid: true, value: trimmed };
}

async function readDb() {
  try {
    const raw = await fs.readFile(DB_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      posts: Array.isArray(parsed.posts) ? parsed.posts : [],
    };
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return { users: [], posts: [] };
    }
    throw err;
  }
}

async function writeDbAtomic(db) {
  const payload = JSON.stringify(db, null, 2);
  const tempPath = `${DB_PATH}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  await fs.writeFile(tempPath, payload, 'utf8');
  await fs.rename(tempPath, DB_PATH);
}

function updateDb(mutator) {
  const nextWrite = writeQueue.then(async () => {
    const db = await readDb();
    const result = await mutator(db);
    await writeDbAtomic(db);
    return result;
  });
  writeQueue = nextWrite.catch(() => {});
  return nextWrite;
}

function normalizeContentParagraphs(rawContent, fallbackExcerpt = '') {
  if (Array.isArray(rawContent)) {
    const cleaned = rawContent
      .map((item) => String(item ?? '').trim())
      .filter(Boolean);
    if (cleaned.length > 0) return cleaned;
  } else if (typeof rawContent === 'string') {
    const cleaned = rawContent
      .split(/\n\s*\n/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (cleaned.length > 0) return cleaned;
  }
  return fallbackExcerpt ? [fallbackExcerpt] : [];
}

function normalizeCategory(rawCategory) {
  const value = String(rawCategory || 'frontend').trim().toLowerCase();
  return ALLOWED_CATEGORIES.includes(value) ? value : 'frontend';
}

function normalizeTags(rawTags) {
  if (Array.isArray(rawTags)) {
    return rawTags
      .map((tag) => String(tag ?? '').replace(/^#/, '').trim())
      .filter(Boolean);
  }
  if (typeof rawTags === 'string') {
    return rawTags
      .split(',')
      .map((tag) => tag.replace(/^#/, '').trim())
      .filter(Boolean);
  }
  return [];
}

function calculateReadTime(paragraphs, rawReadTime) {
  if (typeof rawReadTime === 'string' && rawReadTime.trim()) {
    return rawReadTime.trim();
  }
  const wordsCount = paragraphs
    .join(' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean).length;
  const minutes = Math.max(1, Math.round(wordsCount / 180));
  return `${minutes} хв`;
}

function formatUkDate(isoOrDate) {
  const parsed = isoOrDate ? new Date(isoOrDate) : new Date();
  if (Number.isNaN(parsed.getTime())) {
    return new Intl.DateTimeFormat('uk-UA', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
    }).format(new Date());
  }
  return new Intl.DateTimeFormat('uk-UA', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  }).format(parsed);
}

function normalizePostRecord(post) {
  const excerpt = String(post?.excerpt || '').trim();
  const content = normalizeContentParagraphs(post?.content, excerpt);
  const category = normalizeCategory(post?.category);
  const categoryLabel =
    String(post?.categoryLabel || '').trim() ||
    CATEGORY_LABELS.get(category) ||
    'Frontend';
  const tags = normalizeTags(post?.tags);
  const likes = Math.max(0, Number(post?.likes) || 0);
  const createdAt = post?.createdAt || new Date().toISOString();

  return {
    id: post.id,
    title: String(post?.title || '').trim(),
    excerpt: excerpt || content[0] || '',
    content,
    codeSnippet:
      typeof post?.codeSnippet === 'string' && post.codeSnippet.trim()
        ? post.codeSnippet
        : undefined,
    category,
    categoryLabel,
    date: String(post?.date || '').trim() || formatUkDate(createdAt),
    readTime: calculateReadTime(content, post?.readTime),
    imageUrl:
      typeof post?.imageUrl === 'string' && post.imageUrl.trim()
        ? post.imageUrl.trim()
        : undefined,
    tags: tags.length > 0 ? tags : ['Блог'],
    likes,
    authorId: post?.authorId,
    author: post?.author,
    createdAt,
    updatedAt: post?.updatedAt || createdAt,
  };
}

function toPublicUser(user) {
  const { password, passwordHash, ...safeUser } = user;
  const emailVerified =
    EMAIL_VERIFICATION_MODE === 'disabled' ? true : Boolean(user.emailVerified);
  return {
    ...safeUser,
    emailVerified,
    verificationMode: EMAIL_VERIFICATION_MODE,
  };
}

async function issueTokens(user) {
  const now = Date.now();
  const accessToken = issueAccessSession(user.id, now);
  const refresh = await saveRefreshToken(user.id, null, now);

  return {
    accessToken,
    refreshToken: refresh.token,
    refreshExpiresAt: refresh.expiresAt,
  };
}

function extractBearerToken(req) {
  const authHeader = req.headers.authorization || '';
  const [scheme, token] = authHeader.split(' ');
  return scheme === 'Bearer' && token ? token : null;
}

async function verifyAccessToken(req, res, next) {
  const token = extractBearerToken(req);
  if (!token) {
    return res.status(401).json({ message: 'Потрібен Bearer токен.' });
  }

  const session = getAccessSession(token);
  if (!session) {
    return res.status(401).json({ message: 'Токен недійсний або прострочений.' });
  }

  const db = await readDb();
  const user = db.users.find((u) => u.id === session.userId);
  if (!user) {
    deleteAccessSession(token);
    return res.status(401).json({ message: 'Користувача не знайдено.' });
  }

  req.user = user;
  req.accessToken = token;
  next();
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ message: 'Не авторизовано.' });
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ message: 'Недостатньо прав.' });
    }
    next();
  };
}

function isSafeImageUrl(value) {
  if (!value) return true;
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('/uploads/covers/')) return true;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function detectImageMime(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return 'image/png';
  }
  if (
    buffer.subarray(0, 6).toString('ascii') === 'GIF87a' ||
    buffer.subarray(0, 6).toString('ascii') === 'GIF89a'
  ) {
    return 'image/gif';
  }
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  return null;
}

const coverUpload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_COVER_BYTES,
    files: 1,
  },
  fileFilter(_req, file, cb) {
    if (!ALLOWED_COVER_MIMES.has(file.mimetype)) {
      cb(new Error('Дозволені лише зображення JPG, PNG, WEBP або GIF.'));
      return;
    }
    cb(null, true);
  },
});

function handleCoverUploadMiddleware(req, res, next) {
  coverUpload.single('cover')(req, res, (err) => {
    if (!err) return next();
    if (err?.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ message: 'Файл завеликий. Максимум 5 МБ.' });
    }
    return res.status(400).json({ message: err.message || 'Помилка завантаження файлу.' });
  });
}

async function createAndDispatchOtp(email) {
  const normalizedEmail = email.trim().toLowerCase();
  const now = Date.now();

  if (EMAIL_VERIFICATION_MODE === 'disabled') {
    return { sent: false, mode: 'disabled', resendAvailableAt: now };
  }

  const { code, resendAvailableAt } = await createOtpRecord(normalizedEmail, now);

  if (EMAIL_VERIFICATION_MODE === 'stub' || !RESEND_API_KEY) {
    return {
      sent: false,
      mode: 'stub',
      reason: !RESEND_API_KEY ? 'missing_api_key' : 'domain_pending',
      resendAvailableAt,
    };
  }

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: MAIL_FROM,
      to: [normalizedEmail],
      subject: 'Код підтвердження email',
      text: `Ваш код підтвердження: ${code}`,
    }),
  });

  if (!response.ok) {
    const details = await response.text().catch(() => '');
    console.warn(`[MAIL] Resend error (${response.status}): ${details}`);
    return {
      sent: false,
      mode: 'stub',
      reason: 'provider_rejected',
      resendAvailableAt,
    };
  }

  return { sent: true, mode: 'live', resendAvailableAt };
}

// --- Posts & Covers ---

app.get('/api/posts', async (_req, res) => {
  const db = await readDb();
  const normalized = (db.posts || []).map(normalizePostRecord);
  res.json(normalized);
});

app.get('/api/posts/mine', verifyAccessToken, async (req, res) => {
  const db = await readDb();
  const mine = (db.posts || [])
    .filter((post) => post.authorId === req.user.id)
    .map(normalizePostRecord);
  res.json(mine);
});

app.post(
  '/api/posts/upload-cover',
  verifyAccessToken,
  requireRole(...MANAGER_ROLES),
  createRateLimiter(60_000, 20),
  handleCoverUploadMiddleware,
  async (req, res) => {
    if (!req.file?.buffer) {
      return res.status(400).json({ message: 'Файл обкладинки не передано.' });
    }

    const detectedMime = detectImageMime(req.file.buffer);
    const ext = ALLOWED_COVER_MIMES.get(detectedMime);
    if (!detectedMime || !ext) {
      return res
        .status(400)
        .json({ message: 'Вміст файлу не відповідає дозволеному формату зображення.' });
    }

    await fs.mkdir(UPLOADS_DIR, { recursive: true });
    const filename = `${crypto.randomUUID()}${ext}`;
    const targetPath = path.join(UPLOADS_DIR, filename);
    await fs.writeFile(targetPath, req.file.buffer);

    const imageUrl = `/uploads/covers/${filename}`;
    res.status(201).json({
      imageUrl,
      mimeType: detectedMime,
      size: req.file.size,
    });
  }
);

app.post(
  '/api/posts',
  verifyAccessToken,
  requireRole(...MANAGER_ROLES),
  async (req, res) => {
    const title = String(req.body?.title || '').trim();
    const excerpt = String(req.body?.excerpt || '').trim();
    const content = normalizeContentParagraphs(req.body?.content, excerpt);
    const imageUrl = req.body?.imageUrl ? String(req.body.imageUrl).trim() : '';

    if (!title || !excerpt) {
      return res.status(400).json({ message: 'Заголовок та короткий опис обов’язкові.' });
    }
    if (!isSafeImageUrl(imageUrl)) {
      return res.status(400).json({ message: 'Недопустиме посилання на обкладинку.' });
    }

    const category = normalizeCategory(req.body?.category);
    const categoryLabel =
      String(req.body?.categoryLabel || '').trim() ||
      CATEGORY_LABELS.get(category) ||
      'Frontend';
    const tags = normalizeTags(req.body?.tags);
    const codeSnippet =
      typeof req.body?.codeSnippet === 'string' && req.body.codeSnippet.trim()
        ? req.body.codeSnippet
        : undefined;

    const nowIso = new Date().toISOString();
    const newPost = normalizePostRecord({
      id: `post_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      title,
      excerpt,
      content,
      codeSnippet,
      category,
      categoryLabel,
      date: String(req.body?.date || '').trim() || formatUkDate(nowIso),
      readTime: calculateReadTime(content, req.body?.readTime),
      imageUrl: imageUrl || undefined,
      tags: tags.length > 0 ? tags : ['Блог'],
      likes: Math.max(0, Number(req.body?.likes) || 0),
      authorId: req.user.id,
      author: req.user.name || req.user.email,
      createdAt: nowIso,
      updatedAt: nowIso,
    });

    await updateDb((draft) => {
      draft.posts.unshift(newPost);
    });

    res.status(201).json({ post: newPost });
  }
);

app.post(
  '/api/posts/:id/like',
  createRateLimiter(60_000, 60),
  async (req, res) => {
    const delta = Number(req.body?.delta) === -1 ? -1 : 1;
    let updatedPost = null;

    await updateDb((draft) => {
      const target = (draft.posts || []).find((p) => String(p.id) === String(req.params.id));
      if (!target) return;
      const currentLikes = Math.max(0, Number(target.likes) || 0);
      target.likes = Math.max(0, currentLikes + delta);
      target.updatedAt = new Date().toISOString();
      updatedPost = normalizePostRecord(target);
    });

    if (!updatedPost) {
      return res.status(404).json({ message: 'Пост не знайдено.' });
    }

    res.json({ post: updatedPost, likes: updatedPost.likes });
  }
);

app.patch('/api/posts/:id', verifyAccessToken, async (req, res) => {
  const db = await readDb();
  const existing = (db.posts || []).find((p) => String(p.id) === String(req.params.id));
  if (!existing) {
    return res.status(404).json({ message: 'Пост не знайдено.' });
  }

  const isOwner = existing.authorId === req.user.id;
  const isManager = MANAGER_ROLES.includes(req.user.role);
  if (!isOwner && !isManager) {
    return res.status(403).json({ message: 'Недостатньо прав для редагування поста.' });
  }

  const nextImageUrl =
    req.body?.imageUrl !== undefined ? String(req.body.imageUrl).trim() : existing.imageUrl;
  if (!isSafeImageUrl(nextImageUrl)) {
    return res.status(400).json({ message: 'Недопустиме посилання на обкладинку.' });
  }

  let updatedPost = null;
  await updateDb((draft) => {
    const target = draft.posts.find((p) => String(p.id) === String(req.params.id));
    if (!target) return;

    if (req.body?.title !== undefined) {
      const title = String(req.body.title).trim();
      if (title) target.title = title;
    }
    if (req.body?.excerpt !== undefined) {
      const excerpt = String(req.body.excerpt).trim();
      if (excerpt) target.excerpt = excerpt;
    }
    if (req.body?.content !== undefined) {
      target.content = normalizeContentParagraphs(req.body.content, target.excerpt);
    }
    if (req.body?.codeSnippet !== undefined) {
      const snippet = String(req.body.codeSnippet || '');
      target.codeSnippet = snippet.trim() ? snippet : undefined;
    }
    if (req.body?.category !== undefined) {
      const category = normalizeCategory(req.body.category);
      target.category = category;
      target.categoryLabel =
        String(req.body?.categoryLabel || '').trim() ||
        CATEGORY_LABELS.get(category) ||
        'Frontend';
    } else if (req.body?.categoryLabel !== undefined) {
      const label = String(req.body.categoryLabel || '').trim();
      if (label) target.categoryLabel = label;
    }
    if (req.body?.tags !== undefined) {
      const tags = normalizeTags(req.body.tags);
      target.tags = tags.length > 0 ? tags : ['Блог'];
    }
    if (req.body?.readTime !== undefined) {
      target.readTime = calculateReadTime(
        normalizeContentParagraphs(target.content, target.excerpt),
        req.body.readTime
      );
    }
    if (req.body?.likes !== undefined) {
      target.likes = Math.max(0, Number(req.body.likes) || 0);
    }
    if (req.body?.imageUrl !== undefined) {
      target.imageUrl = nextImageUrl || undefined;
    }

    target.updatedAt = new Date().toISOString();
    updatedPost = normalizePostRecord(target);
  });

  res.json({ post: updatedPost });
});

app.delete('/api/posts/:id', verifyAccessToken, async (req, res) => {
  const db = await readDb();
  const existing = (db.posts || []).find((p) => String(p.id) === String(req.params.id));
  if (!existing) {
    return res.status(404).json({ message: 'Пост не знайдено.' });
  }

  const isOwner = existing.authorId === req.user.id;
  const isManager = MANAGER_ROLES.includes(req.user.role);
  if (!isOwner && !isManager) {
    return res.status(403).json({ message: 'Недостатньо прав для видалення поста.' });
  }

  await updateDb((draft) => {
    draft.posts = draft.posts.filter((p) => String(p.id) !== String(req.params.id));
  });

  res.json({ ok: true, id: req.params.id });
});

// --- Auth & Profile ---

app.post('/api/auth/register', createRateLimiter(60_000, 10), async (req, res) => {
  const name = String(req.body?.name || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (!name || !email || password.length < 6) {
    return res.status(400).json({ message: 'Некоректні дані реєстрації.' });
  }

  const db = await readDb();
  if (db.users.some((u) => u.email.toLowerCase() === email)) {
    return res.status(409).json({ message: 'Email уже зайнятий.' });
  }

  const parts = name.split(/\s+/);
  const autoVerified = EMAIL_VERIFICATION_MODE === 'disabled';

  const newUser = {
    id: `u_${Date.now()}`,
    name,
    firstName: parts[0] || name,
    lastName: parts.slice(1).join(' ') || undefined,
    email,
    passwordHash: hashPassword(password),
    role: 'user',
    emailVerified: autoVerified,
    bio: '',
  };

  await updateDb((draft) => {
    draft.users.push(newUser);
  });

  const tokens = await issueTokens(newUser);
  setRefreshCookie(res, tokens.refreshToken, REFRESH_TTL_MS);
  const delivery = await createAndDispatchOtp(email);

  res.status(201).json({
    user: toPublicUser(newUser),
    accessToken: tokens.accessToken,
    requiresEmailVerification: EMAIL_VERIFICATION_MODE !== 'disabled',
    verificationMode: delivery.mode,
    verificationReason: delivery.reason || null,
    resendAvailableAt: delivery.resendAvailableAt,
  });
});

app.post('/api/auth/resend-verification', createRateLimiter(60_000, 5), async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!email) {
    return res.status(400).json({ message: 'Вкажіть email.' });
  }

  const now = Date.now();
  const remainingMs = getOtpCooldownRemainingMs(email, now);
  if (remainingMs > 0) {
    const retryAfterSec = Math.ceil(remainingMs / 1000);
    return res.status(429).json({
      message: `Повторно надіслати код можна через ${retryAfterSec} с.`,
      resendAvailableAt: now + remainingMs,
    });
  }

  const delivery = await createAndDispatchOtp(email);
  res.json({
    ok: true,
    sent: delivery.sent,
    verificationMode: delivery.mode,
    verificationReason: delivery.reason || null,
    resendAvailableAt: delivery.resendAvailableAt,
    message:
      delivery.mode === 'stub'
        ? 'Надсилання листів тимчасово на паузі (очікується підключення домену).'
        : 'Код підтвердження надіслано.',
  });
});

app.post('/api/auth/verify-email', createRateLimiter(60_000, 10), async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const code = String(req.body?.code || '').trim();

  if (!email) {
    return res.status(400).json({ message: 'Вкажіть email.' });
  }

  if (EMAIL_VERIFICATION_MODE === 'disabled') {
    let updatedUser = null;
    await updateDb((draft) => {
      const target = draft.users.find((u) => u.email.toLowerCase() === email);
      if (!target) return;
      target.emailVerified = true;
      updatedUser = target;
    });
    if (!updatedUser) {
      return res.status(404).json({ message: 'Користувача не знайдено.' });
    }
    return res.json({ ok: true, user: toPublicUser(updatedUser), verificationMode: 'disabled' });
  }

  if (EMAIL_VERIFICATION_MODE === 'stub') {
    const normalizedCode = code || 'stub-demo';
    const check = await verifyAndConsumeOtp(
      email,
      normalizedCode,
      EMAIL_VERIFICATION_MODE,
      Date.now(),
      { allowStubBypass: true }
    );

    if (!check.ok && check.status === 429) {
      return res.status(check.status).json({ message: check.message });
    }

    let updatedUser = null;
    await updateDb((draft) => {
      const target = draft.users.find((u) => u.email.toLowerCase() === email);
      if (!target) return;
      target.emailVerified = true;
      updatedUser = target;
    });

    if (!updatedUser) {
      return res.status(404).json({ message: 'Користувача не знайдено.' });
    }

    return res.json({
      ok: true,
      user: toPublicUser(updatedUser),
      verificationMode: 'stub',
    });
  }

  const check = await verifyAndConsumeOtp(email, code, EMAIL_VERIFICATION_MODE);
  if (!check.ok) {
    return res.status(check.status).json({ message: check.message });
  }

  let updatedUser = null;
  await updateDb((draft) => {
    const target = draft.users.find((u) => u.email.toLowerCase() === email);
    if (!target) return;
    target.emailVerified = true;
    updatedUser = target;
  });

  if (!updatedUser) {
    return res.status(404).json({ message: 'Користувача не знайдено.' });
  }

  res.json({
    ok: true,
    user: toPublicUser(updatedUser),
    verificationMode: EMAIL_VERIFICATION_MODE,
  });
});

app.post('/api/auth/login', createRateLimiter(60_000, 15), async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  const db = await readDb();
  const user = db.users.find((u) => u.email.toLowerCase() === email);
  const storedSecret = user?.passwordHash ?? user?.password ?? '';
  const check = verifyPassword(password, storedSecret);

  if (!user || !check.valid) {
    return res.status(401).json({ message: 'Невірний email або пароль.' });
  }

  if (check.needsMigration) {
    await updateDb((draft) => {
      const target = draft.users.find((u) => u.id === user.id);
      if (!target) return;
      target.passwordHash = hashPassword(password);
      delete target.password;
    });
  }

  const tokens = await issueTokens(user);
  setRefreshCookie(res, tokens.refreshToken, REFRESH_TTL_MS);

  res.json({
    user: toPublicUser(user),
    accessToken: tokens.accessToken,
    verificationMode: EMAIL_VERIFICATION_MODE,
  });
});

app.post('/api/auth/refresh', async (req, res) => {
  const cookies = parseCookies(req);
  const refreshToken = String(cookies[REFRESH_COOKIE_NAME] || req.body?.refreshToken || '');
  if (!refreshToken) {
    clearRefreshCookie(res);
    return res.status(401).json({ message: 'Відсутній refresh токен.' });
  }

  const now = Date.now();
  const record = findRefreshToken(refreshToken, now);
  if (!record) {
    await revokeRefreshToken(refreshToken);
    clearRefreshCookie(res);
    return res.status(401).json({ message: 'Refresh токен недійсний.' });
  }

  const db = await readDb();
  const user = db.users.find((u) => u.id === record.userId);
  if (!user) {
    await revokeRefreshToken(refreshToken);
    clearRefreshCookie(res);
    return res.status(401).json({ message: 'Користувача не знайдено.' });
  }

  await consumeRefreshToken(refreshToken, now);

  const previousAccessToken = extractBearerToken(req);
  if (previousAccessToken) {
    deleteAccessSession(previousAccessToken);
  }

  const tokens = await issueTokens(user);
  setRefreshCookie(res, tokens.refreshToken, REFRESH_TTL_MS);

  res.json({
    user: toPublicUser(user),
    accessToken: tokens.accessToken,
  });
});

app.post('/api/auth/logout', async (req, res) => {
  const accessToken = extractBearerToken(req);
  if (accessToken) {
    deleteAccessSession(accessToken);
  }

  const cookies = parseCookies(req);
  const refreshToken = String(cookies[REFRESH_COOKIE_NAME] || req.body?.refreshToken || '');
  if (refreshToken) {
    await revokeRefreshToken(refreshToken);
  }

  clearRefreshCookie(res);
  res.json({ ok: true });
});

app.get('/api/profile', verifyAccessToken, (req, res) => {
  res.json({ user: toPublicUser(req.user) });
});

app.patch('/api/profile', verifyAccessToken, async (req, res) => {
  const firstName = String(req.body?.firstName || '').trim();
  const lastName = String(req.body?.lastName || '').trim();
  const birthDateCheck = normalizeBirthDate(req.body?.birthDate);
  const bio = req.body?.bio !== undefined ? String(req.body.bio).trim() : undefined;

  if (!firstName) {
    return res.status(400).json({ message: 'Ім’я обов’язкове.' });
  }
  if (!birthDateCheck.valid) {
    return res
      .status(400)
      .json({ message: 'Некоректна дата народження. Використовуйте формат РРРР-ММ-ДД.' });
  }

  let updatedPublicUser = null;
  await updateDb((draft) => {
    const target = draft.users.find((u) => u.id === req.user.id);
    if (!target) return;
    target.firstName = firstName;
    target.lastName = lastName || undefined;
    target.name = [firstName, lastName].filter(Boolean).join(' ');
    if (birthDateCheck.provided) target.birthDate = birthDateCheck.value;
    if (bio !== undefined) target.bio = bio;
    updatedPublicUser = toPublicUser(target);
  });

  res.json({ user: updatedPublicUser });
});

app.patch('/api/profile/password', verifyAccessToken, async (req, res) => {
  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');

  const storedSecret = req.user.passwordHash ?? req.user.password ?? '';
  if (!verifyPassword(currentPassword, storedSecret).valid) {
    return res.status(400).json({ message: 'Невірний поточний пароль.' });
  }
  if (newPassword.length < 6) {
    return res.status(400).json({ message: 'Новий пароль має бути від 6 символів.' });
  }

  await updateDb((draft) => {
    const target = draft.users.find((u) => u.id === req.user.id);
    if (target) {
      target.passwordHash = hashPassword(newPassword);
      delete target.password;
    }
  });

  res.json({ ok: true });
});

app.get(
  '/api/admin/users',
  verifyAccessToken,
  requireRole(...MANAGER_ROLES),
  async (_req, res) => {
    const db = await readDb();
    res.json({
      users: db.users.map(toPublicUser),
    });
  }
);

app.patch(
  '/api/admin/users/:id/role',
  verifyAccessToken,
  requireRole(...MANAGER_ROLES),
  async (req, res) => {
    const role = String(req.body?.role || '');
    if (!ALLOWED_ROLES.includes(role)) {
      return res.status(400).json({ message: 'Недопустима роль.' });
    }

    if (role === 'developer' && req.user.role !== 'developer') {
      return res.status(403).json({ message: 'Лише розробник може призначати роль developer.' });
    }

    let updatedUser = null;
    await updateDb((draft) => {
      const target = draft.users.find((u) => u.id === req.params.id);
      if (target) {
        target.role = role;
        updatedUser = toPublicUser(target);
      }
    });

    if (!updatedUser) {
      return res.status(404).json({ message: 'Користувача не знайдено.' });
    }

    res.json({ user: updatedUser });
  }
);

await initSessionStore();

const server = app.listen(PORT, () => {
  console.log(
    `API server running on http://localhost:${PORT} (email verification: ${EMAIL_VERIFICATION_MODE})`
  );
});

function shutdown(signal) {
  console.log(`[SERVER] Received ${signal}, shutting down...`);
  stopSessionCleanup();
  server.close(() => {
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));