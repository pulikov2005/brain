const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'communities.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const VKID_FILE = path.join(DATA_DIR, 'vkid.json');
const VKAPI_FILE = path.join(DATA_DIR, 'vkapi.json');
const ANALYTICS_FILE = path.join(DATA_DIR, 'analytics.json');
const APP_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY;
const VK_API_VERSION = '5.199';
const APP_VERSION = '0.6.4';
const VKID_CLIENT_ID = process.env.VKID_CLIENT_ID || '';
const VKID_REDIRECT_URI = process.env.VKID_REDIRECT_URI || '';
const VKID_SCOPE = process.env.VKID_SCOPE || 'vkid.personal_info';
const VK_API_CLIENT_ID = process.env.VK_API_CLIENT_ID || '';
const VK_API_CLIENT_SECRET = process.env.VK_API_CLIENT_SECRET || '';
const VK_API_REDIRECT_URI = process.env.VK_API_REDIRECT_URI || '';
const VK_API_SCOPE = process.env.VK_API_SCOPE || 'wall,groups,stats,offline';
// VK Callback API: one shared secret, plus per-community confirmation codes as JSON.
const VK_CALLBACK_SECRET = process.env.VK_CALLBACK_SECRET || '';
let VK_CALLBACK_CONFIRMATIONS = {};
try { VK_CALLBACK_CONFIRMATIONS = JSON.parse(process.env.VK_CALLBACK_CONFIRMATIONS || '{}'); } catch { console.warn('[VK Callback] VK_CALLBACK_CONFIRMATIONS is not valid JSON; confirmation will fail.'); }
const ANALYTICS_INTERVAL_HOURS = Math.max(6, Number(process.env.ANALYTICS_INTERVAL_HOURS) || 24);
const oauthPending = new Map();
let analyticsInProgress = false;
let lastAnalyticsAt = null;
const SYNC_INTERVAL_MINUTES = Math.max(5, Number(process.env.SYNC_INTERVAL_MINUTES) || 15);
let syncInProgress = false;
let lastAutoSyncAt = null;
let lastAutoSyncSummary = null;

app.disable('x-powered-by');
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
fs.mkdirSync(DATA_DIR, { recursive: true });

function readDb() {
  try { const data = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); return Array.isArray(data.communities) ? data : { communities: [] }; }
  catch { return { communities: [] }; }
}
function writeDb(db) {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE);
}
function readJsonFile(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJsonFile(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
function readVkId() { return readJsonFile(VKID_FILE, { connected: false }); }
function writeVkId(data) { writeJsonFile(VKID_FILE, data); }
function readVkApiAuth() { return readJsonFile(VKAPI_FILE, { connected: false }); }
function writeVkApiAuth(data) { writeJsonFile(VKAPI_FILE, data); }
function readAnalytics() { const d = readJsonFile(ANALYTICS_FILE, { snapshots: [] }); return Array.isArray(d.snapshots) ? d : { snapshots: [] }; }
function writeAnalytics(data) { writeJsonFile(ANALYTICS_FILE, data); }
function keyBytes() {
  if (!ENCRYPTION_KEY || ENCRYPTION_KEY.length < 32) throw new Error('ENCRYPTION_KEY must be at least 32 characters');
  return crypto.createHash('sha256').update(ENCRYPTION_KEY).digest();
}
function encrypt(value) {
  const iv = crypto.randomBytes(12); const cipher = crypto.createCipheriv('aes-256-gcm', keyBytes(), iv);
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return [iv.toString('base64'), cipher.getAuthTag().toString('base64'), encrypted.toString('base64')].join('.');
}
function decrypt(value) {
  const [iv, tag, body] = value.split('.'); const decipher = crypto.createDecipheriv('aes-256-gcm', keyBytes(), Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(body, 'base64')), decipher.final()]).toString('utf8');
}
function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return body + '.' + sig;
}
function session(req, res, next) {
  const raw = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('kit_session='));
  if (raw && SESSION_SECRET) {
    try {
      const token = raw.slice('kit_session='.length); const [body, sig] = token.split('.');
      const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest();
      const actual = Buffer.from(sig, 'base64url');
      if (expected.length === actual.length && crypto.timingSafeEqual(expected, actual)) {
        const p = JSON.parse(Buffer.from(body, 'base64url').toString());
        if (p.exp > Date.now()) {
          const user = readUsers().users.find(u => u.id === p.userId);
          if (user) req.user = publicUser(user);
        }
      }
    } catch {}
  }
  next();
}
app.use(session);
function requireAuth(req, res, next) { if (!req.user) return res.status(401).json({ error: 'Требуется авторизация' }); next(); }
function requireAdmin(req, res, next) { if (!req.user) return res.status(401).json({ error: 'Требуется авторизация' }); if (req.user.role !== 'admin') return res.status(403).json({ error: 'Недостаточно прав' }); next(); }
function requireEditor(req, res, next) { if (!req.user) return res.status(401).json({ error: 'Требуется авторизация' }); if (!['admin','editor'].includes(req.user.role)) return res.status(403).json({ error: 'У вас права только на просмотр' }); next(); }

function readUsers() {
  try { const data = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); return Array.isArray(data.users) ? data : { users: [] }; }
  catch { return { users: [] }; }
}
function writeUsers(db) {
  const tmp = USERS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, USERS_FILE);
}
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
}
function verifyPassword(password, user) {
  const actual = crypto.scryptSync(password, user.salt, 64);
  const expected = Buffer.from(user.passwordHash, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
function publicUser(user) { return { id: user.id, username: user.username, role: user.role, createdAt: user.createdAt }; }
function bootstrapAdmin() {
  const db = readUsers();
  if (db.users.length === 0 && APP_PASSWORD) {
    const h = hashPassword(APP_PASSWORD);
    db.users.push({ id: crypto.randomUUID(), username: 'admin', role: 'admin', salt: h.salt, passwordHash: h.hash, createdAt: Date.now() });
    writeUsers(db);
    console.log('Initial admin account created from ADMIN_PASSWORD.');
  }
}
function safeCommunity(c) {
  return { id: c.id, name: c.name, url: c.url, groupId: c.groupId, lastPostAt: c.lastPostAt || null,
    lastPostText: c.lastPostText || '', lastPostSource: c.lastPostSource || null, queuedCount: c.queuedCount || 0, nextPostAt: c.nextPostAt || null,
    checkedAt: c.checkedAt || null, error: c.error || null };
}
function safeEqualText(a, b) {
  const aa = Buffer.from(String(a || ''), 'utf8'); const bb = Buffer.from(String(b || ''), 'utf8');
  return aa.length === bb.length && aa.length > 0 && crypto.timingSafeEqual(aa, bb);
}
// VK pushes new wall posts to this endpoint. No wall.get call or user token is needed.
app.post('/vk/callback', (req, res) => {
  const body = req.body || {};
  const groupId = String(body.group_id || '');
  if (!groupId || !VK_CALLBACK_SECRET || !safeEqualText(body.secret, VK_CALLBACK_SECRET)) {
    return res.status(403).type('text').send('forbidden');
  }
  if (body.type === 'confirmation') {
    const confirmation = VK_CALLBACK_CONFIRMATIONS[groupId];
    if (!confirmation) return res.status(503).type('text').send('confirmation_not_configured');
    return res.status(200).type('text').send(String(confirmation));
  }
  if (body.type === 'wall_post_new') {
    const db = readDb();
    const community = db.communities.find(c => Number(c.groupId) === Number(groupId));
    if (community) {
      const post = body.object && (body.object.post || body.object);
      const dateMs = Number(post?.date) > 0 ? Number(post.date) * 1000 : Date.now();
      // Do not move the saved date backwards if VK retries an older event.
      if (!community.lastPostAt || dateMs >= community.lastPostAt) {
        community.lastPostAt = dateMs;
        community.lastPostText = String(post?.text || '').slice(0, 180);
        community.lastPostSource = 'callback';
      }
      community.checkedAt = Date.now();
      community.error = null;
      writeDb(db);
    }
  }
  return res.status(200).type('text').send('ok');
});
async function vk(method, token, params = {}) {
  // Send access_token in the POST body, never in the URL (URLs are commonly logged by proxies).
  const endpoint = `https://api.vk.com/method/${method}`;
  const body = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...params, access_token: token, v: VK_API_VERSION })) body.set(k, String(v));
  let response;
  try {
    response = await fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body, signal: AbortSignal.timeout(15000) });
  } catch (error) {
    const e = new Error(`Не удалось связаться с VK API (${error.name === 'TimeoutError' ? 'тайм-аут 15 секунд' : 'сетевая ошибка'}).`);
    e.code = 'VK_NETWORK_ERROR'; throw e;
  }
  let data;
  try { data = await response.json(); }
  catch { const e = new Error(`VK API вернул не JSON (HTTP ${response.status}).`); e.code = 'VK_INVALID_RESPONSE'; throw e; }
  if (!response.ok) { const e = new Error(`VK API: HTTP ${response.status}.`); e.code = `VK_HTTP_${response.status}`; throw e; }
  if (data.error) {
    const code = Number(data.error.error_code) || 0;
    const message = String(data.error.error_msg || 'Неизвестная ошибка VK API').replace(/[\r\n]+/g, ' ').slice(0, 240);
    const e = new Error(`VK API ошибка ${code || 'без кода'}: ${message}`);
    e.code = code ? `VK_${code}` : 'VK_API_ERROR';
    e.vkCode = code;
    throw e;
  }
  if (!Object.prototype.hasOwnProperty.call(data, 'response')) {
    const e = new Error('VK API ответил без поля response. Проверь тип токена и права доступа.');
    e.code = 'VK_EMPTY_RESPONSE'; throw e;
  }
  return data.response;
}

function vkidConfigured() { return Boolean(VKID_CLIENT_ID && VKID_REDIRECT_URI && /^https:\/\//i.test(VKID_REDIRECT_URI)); }
function safeVkIdStatus() {
  const d = readVkId();
  return { configured: vkidConfigured(), connected: Boolean(d.connected && d.accessToken), userId: d.userId || null,
    profile: d.profile || null, connectedAt: d.connectedAt || null, expiresAt: d.expiresAt || null,
    lastAnalyticsAt, intervalHours: ANALYTICS_INTERVAL_HOURS };
}
function pkceChallenge(verifier) { return crypto.createHash('sha256').update(verifier).digest('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, ''); }
async function exchangeVkIdCode(code, deviceId, verifier, state) {
  const endpoint = new URL('https://id.vk.ru/oauth2/auth');
  for (const [k,v] of Object.entries({ grant_type: 'authorization_code', client_id: VKID_CLIENT_ID, redirect_uri: VKID_REDIRECT_URI,
    code_verifier: verifier, state, device_id: deviceId })) endpoint.searchParams.set(k, v);
  const response = await fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ code }), signal: AbortSignal.timeout(20000) });
  const data = await response.json();
  if (!response.ok || data.error) throw new Error(data.error_description || data.error || 'VK ID не принял код авторизации');
  if (data.state && data.state !== state) throw new Error('Проверка state не пройдена');
  if (!data.access_token) throw new Error('VK ID не вернул access_token');
  return data;
}
async function getVkIdProfile(accessToken) {
  const endpoint = new URL('https://id.vk.ru/oauth2/user_info'); endpoint.searchParams.set('client_id', VKID_CLIENT_ID);
  const response = await fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ access_token: accessToken }), signal: AbortSignal.timeout(15000) });
  const data = await response.json();
  if (!response.ok || data.error) throw new Error(data.error_description || data.error || 'Не удалось получить профиль VK ID');
  return data.user || data;
}
async function refreshVkIdToken(record) {
  if (!record.refreshToken || !record.deviceId) throw new Error('VK ID-токен истёк. Переподключи аккаунт.');
  const state = crypto.randomBytes(24).toString('base64url');
  const endpoint = new URL('https://id.vk.ru/oauth2/auth');
  for (const [k,v] of Object.entries({ grant_type: 'refresh_token', client_id: VKID_CLIENT_ID, redirect_uri: VKID_REDIRECT_URI,
    device_id: record.deviceId, state })) endpoint.searchParams.set(k, v);
  const response = await fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ refresh_token: record.refreshToken }), signal: AbortSignal.timeout(20000) });
  const data = await response.json();
  if (!response.ok || data.error || !data.access_token) throw new Error(data.error_description || data.error || 'Не удалось обновить VK ID-токен');
  if (data.state && data.state !== state) throw new Error('Проверка state при обновлении токена не пройдена');
  record.accessToken = encrypt(data.access_token);
  if (data.refresh_token) record.refreshToken = encrypt(data.refresh_token);
  record.expiresAt = Date.now() + (Number(data.expires_in) || 3600) * 1000;
  writeVkId(record);
  return data.access_token;
}
async function getVkIdAccessToken() {
  const record = readVkId();
  if (!record.connected || !record.accessToken) throw new Error('Сначала подключи VK ID');
  if (record.expiresAt && record.expiresAt < Date.now() + 60000) return refreshVkIdToken(record);
  try { return decrypt(record.accessToken); } catch { throw new Error('Не удалось расшифровать VK ID-токен. Проверь ENCRYPTION_KEY.'); }
}
function vkApiOAuthConfigured() {
  return Boolean(VK_API_CLIENT_ID && VK_API_CLIENT_SECRET && VK_API_REDIRECT_URI && /^https:\/\//i.test(VK_API_REDIRECT_URI));
}
function safeVkApiStatus() {
  const d = readVkApiAuth();
  const expired = Boolean(d.expiresAt && d.expiresAt <= Date.now());
  return { configured: vkApiOAuthConfigured(), connected: Boolean(d.connected && d.accessToken && !expired),
    expired, userId: d.userId || null, connectedAt: d.connectedAt || null, expiresAt: d.expiresAt || null,
    lastAnalyticsAt, intervalHours: ANALYTICS_INTERVAL_HOURS };
}
async function exchangeVkApiCode(code) {
  const endpoint = new URL('https://oauth.vk.com/access_token');
  for (const [k,v] of Object.entries({ client_id: VK_API_CLIENT_ID, client_secret: VK_API_CLIENT_SECRET, redirect_uri: VK_API_REDIRECT_URI, code })) endpoint.searchParams.set(k, v);
  const response = await fetch(endpoint, { method: 'GET', signal: AbortSignal.timeout(20000) });
  let data; try { data = await response.json(); } catch { throw new Error('VK OAuth вернул некорректный ответ при обмене code на токен.'); }
  if (!response.ok || data.error || !data.access_token) throw new Error(String(data.error_description || data.error || 'VK не выдал пользовательский API-токен').slice(0, 240));
  return data;
}
async function getVkApiUserToken() {
  const record = readVkApiAuth();
  if (!record.connected || !record.accessToken) { const e = new Error('Для синхронизации стены подключи пользовательский VK API в разделе «Аналитика VK».'); e.code = 'VK_USER_AUTH_REQUIRED'; throw e; }
  if (record.expiresAt && record.expiresAt <= Date.now()) { const e = new Error('Срок пользовательского VK API-токена истёк. Переподключи VK в разделе «Аналитика VK».'); e.code = 'VK_USER_TOKEN_EXPIRED'; throw e; }
  try { return decrypt(record.accessToken); } catch { const e = new Error('Не удалось расшифровать пользовательский VK API-токен. Проверь ENCRYPTION_KEY.'); e.code = 'VK_TOKEN_DECRYPT_FAILED'; throw e; }
}
function normalizeStats(groupId, row) {
  const visitors = row.visitors || {}; const reach = row.reach || {}; const activity = row.activity || {};
  return { groupId: Number(groupId), date: Number(row.period_from || row.period_to || 0) * 1000,
    visitors: { views: visitors.views ?? null, visitors: visitors.visitors ?? null, mobileViews: visitors.mobile_views ?? null },
    reach: { reach: reach.reach ?? null, reachSubscribers: reach.reach_subscribers ?? null, reachViral: reach.reach_viral ?? null },
    activity: { likes: activity.likes ?? null, comments: activity.comments ?? null, shares: activity.shares ?? null,
      subscribed: activity.subscribed ?? null, unsubscribed: activity.unsubscribed ?? null }, raw: row };
}
async function syncCommunityAnalytics(community, token) {
  const now = new Date(); const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const from = Math.floor((todayUtc - 30 * 86400000) / 1000); const to = Math.floor((todayUtc - 1000) / 1000);
  const rows = await vk('stats.get', token, { group_id: community.groupId, timestamp_from: from, timestamp_to: to, interval: 'day' });
  const db = readAnalytics();
  for (const row of (Array.isArray(rows) ? rows : [])) {
    const snap = normalizeStats(community.groupId, row);
    if (!snap.date) continue;
    const key = `${snap.groupId}:${new Date(snap.date).toISOString().slice(0,10)}`;
    const idx = db.snapshots.findIndex(x => x.key === key);
    snap.key = key; snap.communityName = community.name; snap.updatedAt = Date.now();
    if (idx >= 0) db.snapshots[idx] = snap; else db.snapshots.push(snap);
  }
  db.snapshots.sort((a,b) => a.date - b.date);
  if (db.snapshots.length > 20000) db.snapshots = db.snapshots.slice(-20000);
  writeAnalytics(db);
  return rows.length;
}
async function runAnalyticsSync() {
  if (analyticsInProgress) return { skipped: true };
  const vkapi = readVkApiAuth(); if (!vkapi.connected || !vkapi.accessToken) return { skipped: true, reason: 'Пользовательский VK API не подключён' };
  analyticsInProgress = true;
  try {
    const token = await getVkApiUserToken(); const communities = readDb().communities; const results = [];
    for (const community of communities) {
      try { const count = await syncCommunityAnalytics(community, token); results.push({ id: community.id, ok: true, rows: count }); }
      catch (e) { results.push({ id: community.id, ok: false, error: String(e.message || 'Ошибка статистики').slice(0,250) }); }
    }
    lastAnalyticsAt = Date.now();
    return { results, lastAnalyticsAt };
  } finally { analyticsInProgress = false; }
}
function parseGroup(url) {
  let u; try { u = new URL(url); } catch { throw new Error('Укажи полную ссылку на сообщество, например https://vk.com/community'); }
  const host = u.hostname.toLowerCase().replace(/^www\./, '').replace(/^m\./, '');
  if (!['vk.com', 'vk.ru'].includes(host)) throw new Error('Ссылка должна вести на vk.com или vk.ru');
  const first = decodeURIComponent(u.pathname.split('/').filter(Boolean)[0] || '');
  if (!first || ['feed', 'video', 'photo', 'groups', 'id'].includes(first.toLowerCase())) throw new Error('Не удалось определить адрес сообщества из ссылки. Нужна ссылка на саму группу, например https://vk.com/meowkyit');
  const numeric = first.match(/^(?:club|public)(\d+)$/i);
  if (numeric) return { lookup: numeric[1], slug: first };
  if (/^id\d+$/i.test(first)) throw new Error('Это ссылка на личную страницу, а не на сообщество VK.');
  return { lookup: first, slug: first };
}
app.get('/health', (_req, res) => res.json({ ok: true, app: 'kit-content-dispatcher', version: APP_VERSION }));
app.get('/api/config', (_req, res) => res.json({ passwordConfigured: Boolean(SESSION_SECRET && ENCRYPTION_KEY && readUsers().users.length) }));
app.get('/api/vkapi/status', requireAuth, (_req, res) => res.json(safeVkApiStatus()));
app.post('/api/vkapi/disconnect', requireAdmin, (_req, res) => { writeVkApiAuth({ connected: false }); res.json({ ok: true }); });
app.get('/api/vkapi/start', requireAdmin, (req, res) => {
  if (!vkApiOAuthConfigured()) return res.status(503).send('Для пользовательского VK API задайте VK_API_CLIENT_ID, VK_API_CLIENT_SECRET и VK_API_REDIRECT_URI.');
  const state = crypto.randomBytes(32).toString('base64url');
  oauthPending.set(`vkapi:${state}`, { userId: req.user.id, createdAt: Date.now() });
  for (const [key, value] of oauthPending) if (Date.now() - value.createdAt > 10 * 60 * 1000) oauthPending.delete(key);
  const url = new URL('https://oauth.vk.com/authorize');
  for (const [k,v] of Object.entries({ client_id: VK_API_CLIENT_ID, display: 'page', redirect_uri: VK_API_REDIRECT_URI, scope: VK_API_SCOPE, response_type: 'code', state, v: VK_API_VERSION })) url.searchParams.set(k, v);
  res.redirect(url.toString());
});
app.get('/auth/vkapi/callback', async (req, res) => {
  try {
    const { code, state, error, error_description: errorDescription } = req.query;
    if (error) throw new Error(String(errorDescription || error));
    const key = `vkapi:${String(state || '')}`; const pending = oauthPending.get(key); oauthPending.delete(key);
    if (!pending || Date.now() - pending.createdAt > 10 * 60 * 1000) throw new Error('Сессия VK API авторизации истекла. Начни подключение заново.');
    if (!code) throw new Error('VK не вернул authorization code.');
    const tokens = await exchangeVkApiCode(String(code)); const expiresIn = Number(tokens.expires_in) || 0;
    writeVkApiAuth({ connected: true, userId: tokens.user_id || null, accessToken: encrypt(tokens.access_token), connectedAt: Date.now(),
      expiresAt: expiresIn > 0 ? Date.now() + expiresIn * 1000 : null, scope: VK_API_SCOPE, connectedBy: pending.userId });
    console.info(`[VK API] user authorization connected${tokens.user_id ? ` for user ${String(tokens.user_id).slice(0, 24)}` : ''}.`);
    res.redirect('/?vkapi=connected');
  } catch (e) {
    console.warn('VK API OAuth callback failed:', String(e.message || 'unknown').slice(0, 240));
    res.status(400).send(`<meta charset="utf-8"><title>КИТЬ — VK API</title><h2>Не удалось подключить VK API</h2><p>${String(e.message || 'Ошибка авторизации').replace(/[<>&"']/g, '')}</p><p><a href="/">Вернуться в КИТЬ</a></p>`);
  }
});
app.get('/api/vkid/status', requireAuth, (_req, res) => res.json(safeVkIdStatus()));
app.post('/api/vkid/disconnect', requireAdmin, (_req, res) => { writeVkId({ connected: false }); res.json({ ok: true }); });
app.get('/api/vkid/start', requireAdmin, (req, res) => {
  if (!vkidConfigured()) return res.status(503).send('Для VK ID задайте VKID_CLIENT_ID и VKID_REDIRECT_URI в переменных окружения.');
  const state = crypto.randomBytes(32).toString('base64url');
  const verifier = crypto.randomBytes(48).toString('base64url');
  oauthPending.set(state, { verifier, userId: req.user.id, createdAt: Date.now() });
  for (const [key, value] of oauthPending) if (Date.now() - value.createdAt > 10 * 60 * 1000) oauthPending.delete(key);
  const url = new URL('https://id.vk.ru/authorize');
  for (const [k,v] of Object.entries({ response_type: 'code', client_id: VKID_CLIENT_ID, redirect_uri: VKID_REDIRECT_URI,
    scope: VKID_SCOPE, state, code_challenge: pkceChallenge(verifier), code_challenge_method: 's256' })) url.searchParams.set(k, v);
  res.redirect(url.toString());
});
app.get('/auth/vkid/callback', async (req, res) => {
  try {
    const { code, state, device_id: deviceId, error, error_description: errorDescription } = req.query;
    if (error) throw new Error(String(errorDescription || error));
    const pending = oauthPending.get(String(state || '')); oauthPending.delete(String(state || ''));
    if (!pending || Date.now() - pending.createdAt > 10 * 60 * 1000) throw new Error('Сессия авторизации истекла. Начни подключение заново.');
    if (!code || !deviceId) throw new Error('VK ID не вернул code или device_id.');
    const tokens = await exchangeVkIdCode(String(code), String(deviceId), pending.verifier, String(state));
    let profile = null; try { const fullProfile = await getVkIdProfile(tokens.access_token); profile = { user_id: fullProfile.user_id || null, first_name: fullProfile.first_name || '', last_name: fullProfile.last_name || '', avatar: fullProfile.avatar || null }; } catch (e) { console.warn('VK ID profile lookup:', e.message); }
    writeVkId({ connected: true, userId: tokens.user_id || profile?.user_id || null, profile,
      accessToken: encrypt(tokens.access_token), refreshToken: tokens.refresh_token ? encrypt(tokens.refresh_token) : null,
      deviceId: String(deviceId), connectedAt: Date.now(), expiresAt: Date.now() + (Number(tokens.expires_in) || 3600) * 1000,
      scope: tokens.scope || VKID_SCOPE, connectedBy: pending.userId });
    res.redirect('/?vkid=connected');
  } catch (e) {
    console.error('VK ID callback failed:', e.message);
    res.status(400).send(`<meta charset="utf-8"><title>КИТЬ — VK ID</title><h2>Не удалось подключить VK ID</h2><p>${String(e.message || 'Ошибка авторизации').replace(/[<>&"']/g, '')}</p><p><a href="/">Вернуться в КИТЬ</a></p>`);
  }
});
app.get('/api/analytics', requireAuth, (_req, res) => {
  const db = readAnalytics(); const communities = readDb().communities;
  const names = Object.fromEntries(communities.map(c => [Number(c.groupId), c.name]));
  const snapshots = db.snapshots.slice(-500).map(s => ({ ...s, communityName: names[s.groupId] || s.communityName }));
  res.json({ snapshots, vkapi: safeVkApiStatus(), vkid: safeVkIdStatus(), inProgress: analyticsInProgress });
});
app.post('/api/analytics/sync', requireEditor, async (_req, res) => {
  try { const result = await runAnalyticsSync(); if (result.skipped) return res.status(409).json({ error: result.reason || 'Синхронизация аналитики уже выполняется.' }); res.json(result); }
  catch (e) { res.status(400).json({ error: e.message || 'Не удалось загрузить статистику VK' }); }
});

app.post('/api/login', (req, res) => {
  if (!SESSION_SECRET || !ENCRYPTION_KEY || !readUsers().users.length) return res.status(503).json({ error: 'Не настроена первоначальная учётная запись или секреты на хостинге.' });
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = readUsers().users.find(u => u.username.toLowerCase() === username);
  if (!user || !verifyPassword(password, user)) return res.status(401).json({ error: 'Неверный логин или пароль' });
  const cookie = sign({ userId: user.id, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 });
  res.setHeader('Set-Cookie', `kit_session=${cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
  res.json({ ok: true, user: publicUser(user) });
});
app.post('/api/logout', (_req, res) => { res.setHeader('Set-Cookie', 'kit_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'); res.json({ ok: true }); });
app.get('/api/me', (req, res) => res.json({ authenticated: Boolean(req.user), user: req.user || null }));
app.get('/api/users', requireAdmin, (_req, res) => res.json({ users: readUsers().users.map(publicUser) }));
app.post('/api/users', requireAdmin, (req, res) => {
  const username = String(req.body.username || '').trim(); const password = String(req.body.password || ''); const role = String(req.body.role || 'editor');
  if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) return res.status(400).json({ error: 'Логин: 3–32 символа, латиница, цифры, точка, дефис или подчёркивание.' });
  if (password.length < 12) return res.status(400).json({ error: 'Пароль должен содержать минимум 12 символов.' });
  if (role !== 'editor') return res.status(400).json({ error: 'В этой рабочей области новые учётные записи создаются с ролью редактора. Администратор только владелец проекта.' });
  const db = readUsers();
  if (db.users.some(u => u.username.toLowerCase() === username.toLowerCase())) return res.status(409).json({ error: 'Такой логин уже существует.' });
  const h = hashPassword(password); const user = { id: crypto.randomUUID(), username, role, salt: h.salt, passwordHash: h.hash, createdAt: Date.now() };
  db.users.push(user); writeUsers(db); res.status(201).json({ user: publicUser(user) });
});
app.delete('/api/users/:id', requireAdmin, (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'Нельзя удалить собственную учётную запись.' });
  const db = readUsers(); const target = db.users.find(u => u.id === req.params.id);
  if (!target) return res.status(404).json({ error: 'Пользователь не найден.' });
  if (target.role === 'admin' && db.users.filter(u => u.role === 'admin').length === 1) return res.status(400).json({ error: 'Нельзя удалить последнего администратора.' });
  db.users = db.users.filter(u => u.id !== req.params.id); writeUsers(db); res.json({ ok: true });
});
app.use('/api', (req, res, next) => {
  if (['/login','/logout','/me','/config'].includes(req.path)) return next();
  return requireAuth(req, res, next);
});
app.get('/api/communities', (_req, res) => res.json({ communities: readDb().communities.map(safeCommunity) }));
app.post('/api/communities', requireEditor, async (req, res) => {
  try {
    const url = String(req.body.url || '').trim(); const token = String(req.body.token || '').trim();
    if (!url || !token) return res.status(400).json({ error: 'Нужны ссылка на сообщество и API-токен VK.' });
    if (!ENCRYPTION_KEY || ENCRYPTION_KEY.length < 32) return res.status(503).json({ error: 'Не настроен ENCRYPTION_KEY на хостинге.' });
    const parsed = parseGroup(url);
    console.info(`[VK] add-community: validating ${parsed.slug}`);
    const groups = await vk('groups.getById', token, { group_ids: parsed.lookup });
    const group = Array.isArray(groups) ? groups[0] : (groups?.groups?.[0] || groups?.[0]);
    if (!group || !group.id) {
      const e = new Error('VK API не нашёл сообщество по этой ссылке. Проверь адрес группы и доступ токена.');
      e.code = 'VK_GROUP_NOT_FOUND'; throw e;
    }
    const db = readDb();
    if (db.communities.some(c => Number(c.groupId) === Number(group.id))) return res.status(409).json({ error: 'Это сообщество уже добавлено.' });
    const item = { id: crypto.randomUUID(), name: group.name, url: `https://vk.com/${group.screen_name || parsed.slug}`, groupId: group.id,
      token: encrypt(token), lastPostAt: null, lastPostText: '', lastPostSource: null, queuedCount: 0, nextPostAt: null, checkedAt: null, error: null };
    db.communities.push(item); writeDb(db);
    res.status(201).json({ community: safeCommunity(item) });
  } catch (e) {
    // Never log or return the submitted token. Keep diagnostics limited to method, code and safe message.
    console.warn(`[VK] add-community failed (${e.code || 'APP_ERROR'}): ${String(e.message || 'unknown').slice(0, 240)}`);
    res.status(400).json({ error: e.message || 'Не удалось добавить сообщество', code: e.code || 'APP_ERROR' });
  }
});
app.delete('/api/communities/:id', requireEditor, (req, res) => {
  const db = readDb(); const before = db.communities.length; db.communities = db.communities.filter(c => c.id !== req.params.id);
  if (db.communities.length === before) return res.status(404).json({ error: 'Сообщество не найдено' });
  writeDb(db); res.json({ ok: true });
});
async function syncCommunity(c) {
  // wall.get accepts user/service authorization, not a community token.
  const token = await getVkApiUserToken();
  const ownerId = -Math.abs(Number(c.groupId));
  // Fetch two newest own posts so a pinned post does not hide the latest regular post.
  const wall = await vk('wall.get', token, { owner_id: ownerId, count: 2, filter: 'owner' });
  const posts = (wall.items || []).filter(p => !p.is_pinned).sort((a, b) => b.date - a.date);
  const latest = posts[0];

  // VK returns at most 100 records per request. Page through the scheduled queue
  // so the count and next publication are not limited to the first page.
  const firstPage = await vk('wall.get', token, { owner_id: ownerId, count: 100, offset: 0, filter: 'postponed' });
  const scheduled = [...(firstPage.items || [])];
  const total = Math.min(Number(firstPage.count) || scheduled.length, 1000);
  for (let offset = 100; offset < total; offset += 100) {
    const page = await vk('wall.get', token, { owner_id: ownerId, count: 100, offset, filter: 'postponed' });
    scheduled.push(...(page.items || []));
  }
  scheduled.sort((a, b) => a.date - b.date);

  c.lastPostAt = latest ? latest.date * 1000 : null;
  c.lastPostText = latest ? String(latest.text || '').slice(0, 180) : '';
  c.queuedCount = Number(firstPage.count) || scheduled.length;
  c.nextPostAt = scheduled[0] ? scheduled[0].date * 1000 : null;
  c.checkedAt = Date.now();
  c.error = null;
  return c;
}

async function runSync({ automatic = false } = {}) {
  if (syncInProgress) return { skipped: true, results: [], communities: readDb().communities.map(safeCommunity) };
  syncInProgress = true;
  const results = [];
  try {
    const snapshot = readDb();
    for (const original of snapshot.communities) {
      const c = { ...original };
      try {
        await syncCommunity(c);
        results.push({ id: c.id, ok: true });
      } catch (e) {
        c.error = String(e.message || 'Ошибка VK API').slice(0, 300);
        console.warn(`[VK] sync failed for group ${c.groupId} (${e.code || 'APP_ERROR'}): ${c.error}`);
        c.checkedAt = Date.now();
        results.push({ id: c.id, ok: false, error: c.error });
      }
      // Merge against the latest file so a community deleted during sync is not restored.
      const current = readDb();
      const index = current.communities.findIndex(x => x.id === c.id);
      if (index !== -1) current.communities[index] = { ...current.communities[index], ...c };
      writeDb(current);
    }
    if (automatic) {
      lastAutoSyncAt = Date.now();
      lastAutoSyncSummary = { total: results.length, success: results.filter(x => x.ok).length, failed: results.filter(x => !x.ok).length };
    }
    return { results, communities: readDb().communities.map(safeCommunity) };
  } finally {
    syncInProgress = false;
  }
}

app.get('/api/sync-status', requireAuth, (_req, res) => res.json({
  automatic: true,
  intervalMinutes: SYNC_INTERVAL_MINUTES,
  inProgress: syncInProgress,
  lastAutoSyncAt,
  lastAutoSyncSummary
}));
app.post('/api/communities/:id/sync', requireEditor, async (req, res) => {
  const db = readDb(); const c = db.communities.find(x => x.id === req.params.id);
  if (!c) return res.status(404).json({ error: 'Сообщество не найдено' });
  if (syncInProgress) return res.status(409).json({ error: 'Синхронизация уже выполняется. Попробуй немного позже.' });
  syncInProgress = true;
  try {
    await syncCommunity(c);
    const current = readDb(); const index = current.communities.findIndex(x => x.id === c.id);
    if (index !== -1) current.communities[index] = { ...current.communities[index], ...c };
    writeDb(current);
    res.json({ community: safeCommunity(c) });
  } catch (e) {
    c.error = String(e.message || 'Ошибка VK API').slice(0, 300); console.warn(`[VK] sync failed for group ${c.groupId} (${e.code || 'APP_ERROR'}): ${c.error}`); c.checkedAt = Date.now();
    const current = readDb(); const index = current.communities.findIndex(x => x.id === c.id);
    if (index !== -1) current.communities[index] = { ...current.communities[index], ...c };
    writeDb(current); res.status(400).json({ error: c.error });
  } finally { syncInProgress = false; }
});
app.post('/api/sync', requireEditor, async (_req, res) => {
  try {
    if (syncInProgress) return res.status(409).json({ error: 'Синхронизация уже выполняется.' });
    const result = await runSync();
    res.json(result);
  } catch (e) { res.status(500).json({ error: e.message || 'Не удалось выполнить синхронизацию' }); }
});

app.use(express.static(path.join(__dirname, 'public'), { maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0 }));
bootstrapAdmin();
app.listen(PORT, '0.0.0.0', () => {
  console.log(`КИТЬ listening on 0.0.0.0:${PORT}; automatic VK sync every ${SYNC_INTERVAL_MINUTES} minutes.`);
  // First background sync shortly after startup, then on the configured interval.
  setTimeout(() => runSync({ automatic: true }).catch(e => console.error('Initial automatic sync failed:', e.message)), 20000).unref?.();
  setInterval(() => runSync({ automatic: true }).catch(e => console.error('Automatic sync failed:', e.message)), SYNC_INTERVAL_MINUTES * 60 * 1000).unref?.();
  setTimeout(() => runAnalyticsSync().catch(e => console.error('Initial analytics sync failed:', e.message)), 45000).unref?.();
  setInterval(() => runAnalyticsSync().catch(e => console.error('Analytics sync failed:', e.message)), ANALYTICS_INTERVAL_HOURS * 60 * 60 * 1000).unref?.();
});
