const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const Database = require('better-sqlite3');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const SQLITE_FILE = path.join(DATA_DIR, 'kit.db');
const APP_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY;
const VK_API_VERSION = '5.199';
const APP_VERSION = '0.8.6';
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

// Единое хранилище v0.8. Старые JSON-файлы импортируются один раз и не удаляются.
const sql = new Database(SQLITE_FILE);
sql.pragma('journal_mode = WAL');
sql.pragma('synchronous = NORMAL');
sql.pragma('foreign_keys = ON');
sql.pragma('busy_timeout = 5000');
sql.exec(`
  CREATE TABLE IF NOT EXISTS app_data (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key TEXT NOT NULL,
    group_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    event_at INTEGER,
    community_id TEXT,
    payload_json TEXT NOT NULL,
    UNIQUE(group_id, event_key, event_type)
  );
  CREATE INDEX IF NOT EXISTS idx_events_received_at ON events(received_at DESC);
  CREATE INDEX IF NOT EXISTS idx_events_group_received ON events(group_id, received_at DESC);
  CREATE INDEX IF NOT EXISTS idx_events_type_received ON events(event_type, received_at DESC);
  CREATE INDEX IF NOT EXISTS idx_events_community_received ON events(community_id, received_at DESC);
`);
const getDataStmt = sql.prepare('SELECT value_json FROM app_data WHERE key = ?');
const putDataStmt = sql.prepare(`INSERT INTO app_data(key,value_json,updated_at) VALUES(?,?,?)
  ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at`);
function getData(key, fallback) {
  const row = getDataStmt.get(key);
  if (!row) return fallback;
  try { return JSON.parse(row.value_json); } catch { return fallback; }
}
function setData(key, value) { putDataStmt.run(key, JSON.stringify(value), Date.now()); }
function importLegacyJson(key, filename) {
  if (getDataStmt.get(key)) return;
  const file = path.join(DATA_DIR, filename);
  if (!fs.existsSync(file)) return;
  try { setData(key, JSON.parse(fs.readFileSync(file, 'utf8'))); console.log(`[Storage] Imported ${filename} into SQLite.`); }
  catch (error) { console.error(`[Storage] Could not import ${filename}: ${error.message}`); }
}
const eventInsert = sql.prepare(`INSERT OR IGNORE INTO events(event_key,group_id,event_type,received_at,event_at,community_id,payload_json)
  VALUES(@event_key,@group_id,@event_type,@received_at,@event_at,@community_id,@payload_json)`);
const eventCount = sql.prepare('SELECT COUNT(*) FROM events').pluck();
const eventInsertTx = sql.transaction((event) => {
  const result = eventInsert.run({ event_key: event.id, group_id: Number(event.groupId), event_type: event.type,
    received_at: Number(event.receivedAt), event_at: Number(event.eventAt) || null, community_id: event.communityId || null,
    payload_json: JSON.stringify(event) });
  const stats = getData('event_stats', { totalReceived: 0, totalDuplicates: 0 });
  if (result.changes) stats.totalReceived = (stats.totalReceived || 0) + 1;
  else stats.totalDuplicates = (stats.totalDuplicates || 0) + 1;
  setData('event_stats', stats);
  return { inserted: Boolean(result.changes), stats };
});
function insertCallbackEvent(event) { return eventInsertTx(event); }
function readDb() { const data = getData('communities', { communities: [] }); return Array.isArray(data.communities) ? data : { communities: [] }; }
function writeDb(data) { setData('communities', data); }
function readVkId() { return getData('vkid', { connected: false }); }
function writeVkId(data) { setData('vkid', data); }
function readVkApiAuth() { return getData('vkapi', { connected: false }); }
function writeVkApiAuth(data) { setData('vkapi', data); }
function readAnalytics() { const data = getData('analytics', { snapshots: [] }); return Array.isArray(data.snapshots) ? data : { snapshots: [] }; }
function writeAnalytics(data) { setData('analytics', data); }
function queryEvents({ since = null, groupId = null, type = null, limit = null, newestFirst = false } = {}) {
  const where = []; const params = {};
  if (since != null) { where.push('received_at >= @since'); params.since = Number(since); }
  if (groupId != null) { where.push('group_id = @groupId'); params.groupId = Number(groupId); }
  if (type != null) { where.push('event_type = @type'); params.type = String(type); }
  let query = 'SELECT payload_json FROM events' + (where.length ? ' WHERE ' + where.join(' AND ') : '') + ' ORDER BY id ' + (newestFirst ? 'DESC' : 'ASC');
  if (limit != null) { query += ' LIMIT @limit'; params.limit = Math.max(1, Number(limit)); }
  return sql.prepare(query).all(params).map(row => { try { return JSON.parse(row.payload_json); } catch { return null; } }).filter(Boolean);
}
function eventStoreStats() { return { totalStored: eventCount.get(), ...getData('event_stats', { totalReceived: 0, totalDuplicates: 0 }) }; }
function readUsers() { const data = getData('users', { users: [] }); return Array.isArray(data.users) ? data : { users: [] }; }
function writeUsers(data) { setData('users', data); }
const migrateLegacy = sql.transaction(() => {
  importLegacyJson('communities', 'communities.json');
  importLegacyJson('users', 'users.json');
  importLegacyJson('vkid', 'vkid.json');
  importLegacyJson('vkapi', 'vkapi.json');
  importLegacyJson('analytics', 'analytics.json');
  if (!getDataStmt.get('event_stats')) {
    const file = path.join(DATA_DIR, 'events.json');
    if (fs.existsSync(file)) {
      try {
        const legacy = JSON.parse(fs.readFileSync(file, 'utf8'));
        for (const event of (Array.isArray(legacy.events) ? legacy.events : [])) {
          if (!event || !event.id || !event.groupId || !event.type) continue;
          eventInsert.run({ event_key: event.id, group_id: Number(event.groupId), event_type: event.type,
            received_at: Number(event.receivedAt) || Date.now(), event_at: Number(event.eventAt) || null,
            community_id: event.communityId || null, payload_json: JSON.stringify(event) });
        }
        setData('event_stats', { totalReceived: legacy.totalReceived || 0, totalDuplicates: legacy.totalDuplicates || 0 });
        console.log('[Storage] Imported events.json into SQLite.');
      } catch (error) { console.error(`[Storage] Could not import events.json: ${error.message}`); }
    }
  }
});
migrateLegacy();

function compactCallbackEvent(body, community) {
  const object = body.object && typeof body.object === 'object' ? body.object : {};
  const post = object.post && typeof object.post === 'object' ? object.post : object;
  const eventAt = Number(post.date || object.date || 0) > 0 ? Number(post.date || object.date) * 1000 : Date.now();
  const text = typeof post.text === 'string' ? post.text.slice(0, 500) : '';
  const attachments = Array.isArray(post.attachments) ? post.attachments.slice(0, 12).map(a => ({ type: String(a.type || 'unknown').slice(0, 40) })) : [];
  const eventId = String(body.event_id || '');
  const fallback = crypto.createHash('sha256').update(JSON.stringify({ group_id: body.group_id, type: body.type, object })).digest('hex');
  const counters = post && typeof post === 'object' ? (post.likes || post.comments || post.reposts || post.views ? { likes: Number(post.likes?.count) || null, comments: Number(post.comments?.count) || null, reposts: Number(post.reposts?.count) || null, views: Number(post.views?.count) || null } : {}) : {};
  return { id: eventId || fallback, communityId: community?.id || null, communityName: community?.name || 'Неизвестное сообщество', groupId: Number(body.group_id), type: String(body.type || 'unknown'), eventAt, receivedAt: Date.now(), objectId: Number(object.id || post.id) || null, postId: Number(post.id) || null, text, attachments, counters, eventId: eventId || null };
}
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
    checkedAt: c.checkedAt || null, error: c.error || null, callbackLastEventAt: c.callbackLastEventAt || null, callbackLastEventType: c.callbackLastEventType || null, callbackEventCount: c.callbackEventCount || 0, callbackStatus: c.callbackStatus || 'waiting', tokenConfigured: Boolean(c.token || c.tokenConfigured) };
}
function safeEqualText(a, b) {
  const aa = Buffer.from(String(a || ''), 'utf8'); const bb = Buffer.from(String(b || ''), 'utf8');
  return aa.length === bb.length && aa.length > 0 && crypto.timingSafeEqual(aa, bb);
}
// VK Callback is the primary event source. It works without a user OAuth token.
app.post('/vk/callback', (req, res) => {
  const body = req.body || {};
  const groupId = String(body.group_id || '');
  if (!groupId || !VK_CALLBACK_SECRET || !safeEqualText(body.secret, VK_CALLBACK_SECRET)) return res.status(403).type('text').send('forbidden');
  if (body.type === 'confirmation') {
    const confirmation = VK_CALLBACK_CONFIRMATIONS[groupId];
    if (!confirmation) return res.status(503).type('text').send('confirmation_not_configured');
    return res.status(200).type('text').send(String(confirmation));
  }
  const db = readDb();
  const community = db.communities.find(c => Number(c.groupId) === Number(groupId));
  if (!community) return res.status(200).type('text').send('ok');
  const event = compactCallbackEvent(body, community);
  const saved = insertCallbackEvent(event);
  if (!saved.inserted) return res.status(200).type('text').send('ok');
  community.callbackLastEventAt = event.receivedAt;
  community.callbackLastEventType = event.type;
  community.callbackEventCount = (community.callbackEventCount || 0) + 1;
  community.callbackStatus = 'active';
  if (body.type === 'wall_post_new') {
    const post = body.object && (body.object.post || body.object);
    const dateMs = Number(post?.date) > 0 ? Number(post.date) * 1000 : event.receivedAt;
    if (!community.lastPostAt || dateMs >= community.lastPostAt) {
      community.lastPostAt = dateMs;
      community.lastPostText = String(post?.text || '').slice(0, 180);
      community.lastPostSource = 'callback';
    }
  }
  community.checkedAt = event.receivedAt;
  // API sync errors are separate from Callback health; do not clear them here.
  writeDb(db);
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
async function syncCommunityPosts(community, token) {
  // Wall metrics are sampled over time; VK does not expose a guaranteed recommendation-source flag.
  const ownerId = -Math.abs(Number(community.groupId));
  const response = await vk('wall.get', token, { owner_id: ownerId, count: 100, filter: 'owner' });
  const items = Array.isArray(response?.items) ? response.items : [];
  const store = getData('post_tracking', { posts: [] });
  const now = Date.now();
  for (const post of items) {
    const postId = Number(post.id); if (!postId) continue;
    const key = `${community.groupId}:${postId}`;
    let record = store.posts.find(x => x.key === key);
    if (!record) { record = { key, groupId: Number(community.groupId), communityId: community.id, communityName: community.name, postId, date: Number(post.date || 0) * 1000, text: String(post.text || '').slice(0, 500), url: `https://vk.com/wall${ownerId}_${postId}`, samples: [] }; store.posts.push(record); }
    const c = post.likes?.count, cm = post.comments?.count, r = post.reposts?.count, v = post.views?.count;
    record.text = String(post.text || record.text || '').slice(0,500);
    record.samples.push({ at: now, likes: Number.isFinite(c)?c:null, comments:Number.isFinite(cm)?cm:null, reposts:Number.isFinite(r)?r:null, views:Number.isFinite(v)?v:null });
    // Keep every sample for recent posts; thin older history to one sample per day.
    if (record.samples.length > 300) record.samples = record.samples.filter((x,i,a)=>i===0 || i===a.length-1 || new Date(x.at).toDateString()!==new Date(a[i-1].at).toDateString());
  }
  store.posts = store.posts.slice(-12000); setData('post_tracking', store);
  return items.length;
}
async function runAnalyticsSync() {
  if (analyticsInProgress) return { skipped: true };
  analyticsInProgress = true;
  try {
    const communities = readDb().communities; const results = [];
    for (const community of communities) {
      try {
        if (!community.token) throw new Error('Для расширенной аналитики не добавлен индивидуальный VK API-токен.');
        const token = decrypt(community.token);
        let statsRows = 0, posts = 0, statsError = null;
        try { statsRows = await syncCommunityAnalytics(community, token); } catch (e) { statsError = e.message; }
        try { posts = await syncCommunityPosts(community, token); } catch (e) { statsError = [statsError, e.message].filter(Boolean).join(' · '); }
        if (statsError && !statsRows && !posts) throw new Error(statsError);
        results.push({ id: community.id, ok: true, rows: statsRows, posts, warning: statsError || null });
      } catch (e) { results.push({ id: community.id, ok: false, error: String(e.message || 'Ошибка статистики').slice(0,250) }); }
    }
    lastAnalyticsAt = Date.now();
    return { results, lastAnalyticsAt };
  } finally { analyticsInProgress = false; }
}
function parseGroup(input) {
  const raw = String(input || '').trim();
  // Accept a numeric group ID and VK's club/public forms without requiring a URL.
  const direct = raw.match(/^(?:(?:club|public))?(\d+)$/i);
  if (direct) return { lookup: direct[1], slug: `public${direct[1]}`, numericId: Number(direct[1]) };
  let u;
  try { u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`); }
  catch { throw new Error('Вставь ссылку на сообщество VK или его числовой ID.'); }
  const host = u.hostname.toLowerCase().replace(/^www\./, '').replace(/^m\./, '');
  if (!['vk.com', 'vk.ru'].includes(host)) throw new Error('Ссылка должна вести на vk.com или vk.ru');
  const first = decodeURIComponent(u.pathname.split('/').filter(Boolean)[0] || '');
  if (!first || ['feed', 'video', 'photo', 'groups'].includes(first.toLowerCase())) throw new Error('Не удалось определить адрес сообщества. Вставь ссылку непосредственно на страницу группы.');
  const numeric = first.match(/^(?:club|public)(\d+)$/i);
  if (numeric) return { lookup: numeric[1], slug: first, numericId: Number(numeric[1]) };
  if (/^id\d+$/i.test(first)) throw new Error('Это ссылка на личную страницу, а не на сообщество VK.');
  return { lookup: first, slug: first, numericId: null };
}

async function resolvePublicVkCommunity(slug) {
  // Public VK page metadata lets us resolve a custom short address without an API token.
  // VK may change its markup or block server requests; fail clearly instead of inventing an ID/name.
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const response = await fetch(`https://vk.com/${encodeURIComponent(slug)}`, {
      redirect: 'follow', signal: controller.signal,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; KIT-CommunityResolver/1.0)', 'Accept': 'text/html,application/xhtml+xml' }
    });
    if (!response.ok) throw new Error(`VK не открыл страницу сообщества (HTTP ${response.status}).`);
    const html = await response.text();
    const titleMatch = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)/i)
      || html.match(/<title[^>]*>([^<]+)<\/title>/i);
    const decode = value => String(value || '').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/&nbsp;/g, ' ').trim();
    const name = decode(titleMatch?.[1]).replace(/\s*[|—-]\s*ВКонтакте\s*$/i, '').trim();
    const idPatterns = [
      /["'](?:group_id|public_id|groupId|publicId)["']\s*:\s*["']?(\d+)/i,
      /(?:group_id|public_id|groupId|publicId)\s*[=:]\s*["']?(\d+)/i,
      /(?:club|public)(\d+)/i
    ];
    let groupId = null;
    for (const re of idPatterns) { const m = html.match(re); if (m) { groupId = Number(m[1]); break; } }
    if (!groupId || !Number.isSafeInteger(groupId) || groupId <= 0) throw new Error('VK открыл ссылку, но не удалось определить числовой ID сообщества. Попробуй ссылку вида https://vk.com/public123456 или добавь API-токен.');
    if (!name || /вконтакте/i.test(name) && name.length < 12) throw new Error('Не удалось получить название сообщества со страницы VK. Попробуй позже или добавь API-токен.');
    return { id: groupId, name, screen_name: slug };
  } catch (e) {
    if (e.name === 'AbortError') throw new Error('VK не ответил за 12 секунд. Попробуй ещё раз или используй числовую ссылку.');
    throw e;
  } finally { clearTimeout(timer); }
}
app.get('/health', (_req, res) => res.json({ ok: true, app: 'kit-content-dispatcher', version: APP_VERSION, storage: 'sqlite', database: 'kit.db' }));
app.get('/api/storage/status', requireAuth, (_req, res) => { const pageCount = sql.prepare('PRAGMA page_count').get().page_count; const pageSize = sql.prepare('PRAGMA page_size').get().page_size; res.json({ engine: 'SQLite', database: 'kit.db', sizeBytes: pageCount * pageSize, eventCount: eventCount.get(), retention: 'unlimited', journalMode: sql.pragma('journal_mode', { simple: true }) }); });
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
app.get('/api/events', requireAuth, (req, res) => {
  const limit = Math.max(1, Math.min(200, Number(req.query.limit) || 50));
  const groupId = req.query.groupId ? Number(req.query.groupId) : null;
  const type = req.query.type ? String(req.query.type) : null;
  const since = req.query.since ? Number(req.query.since) : null;
  res.json({ events: queryEvents({ groupId, type, since, limit, newestFirst: true }), ...eventStoreStats(), retention: 'unlimited' });
});
app.get('/api/callback/status', requireAuth, (_req, res) => {
  res.json({ configured: Boolean(VK_CALLBACK_SECRET), communities: readDb().communities.map(c => ({ id: c.id, name: c.name, groupId: c.groupId, status: c.callbackStatus || 'waiting', lastEventAt: c.callbackLastEventAt || null, lastEventType: c.callbackLastEventType || null, eventCount: c.callbackEventCount || 0 })), ...eventStoreStats(), retention: 'unlimited' });
});
app.get('/api/analytics/events-summary', requireAuth, (req, res) => {
  const days = Math.max(1, Math.min(365, Number(req.query.days) || 30));
  const cutoff = Date.now() - days * 86400000;
  const events = queryEvents({ since: cutoff });
  const byType = {}; const byCommunity = {};
  for (const e of events) { byType[e.type] = (byType[e.type] || 0) + 1; const k = e.communityId || String(e.groupId); byCommunity[k] = (byCommunity[k] || 0) + 1; }
  res.json({ days, total: events.length, byType, byCommunity, publications: events.filter(e => e.type === 'wall_post_new').length, comments: events.filter(e => /^wall_reply_/.test(e.type)).length, joins: events.filter(e => e.type === 'group_join').length, leaves: events.filter(e => e.type === 'group_leave').length });
});
app.get('/api/analytics/derived', requireAuth, (req, res) => {
  const days = Math.max(1, Math.min(365, Number(req.query.days) || 30));
  const now = Date.now(); const cutoff = now - days * 86400000;
  const communities = readDb().communities;
  const source = queryEvents({ since: cutoff });
  const byCommunity = communities.map(c => {
    const events = source.filter(e => Number(e.groupId) === Number(c.groupId));
    const posts = events.filter(e => e.type === 'wall_post_new').sort((a,b) => a.eventAt - b.eventAt);
    const comments = events.filter(e => /^wall_reply_(new|edit|restore)$/.test(e.type)).length;
    const reposts = events.filter(e => e.type === 'wall_repost').length;
    const joins = events.filter(e => e.type === 'group_join').length;
    const leaves = events.filter(e => e.type === 'group_leave').length;
    const gaps = posts.slice(1).map((p,i) => Math.max(0, (p.eventAt - posts[i].eventAt) / 3600000));
    const sortedGaps = [...gaps].sort((a,b)=>a-b);
    const medianGapHours = sortedGaps.length ? (sortedGaps.length % 2 ? sortedGaps[(sortedGaps.length-1)/2] : (sortedGaps[sortedGaps.length/2-1]+sortedGaps[sortedGaps.length/2])/2) : null;
    const avgGapHours = gaps.length ? gaps.reduce((a,b)=>a+b,0)/gaps.length : null;
    const hours = {}; const daily = {};
    for (const p of posts) { const d = new Date(p.eventAt); const key = d.toISOString().slice(0,10); daily[key]=(daily[key]||0)+1; const h=String(d.getHours()).padStart(2,'0'); hours[h]=(hours[h]||0)+1; }
    const counters = posts.reduce((a,p)=>{ for (const k of ['likes','comments','reposts','views']) if (p.counters?.[k] != null) a[k] += p.counters[k]; return a; }, {likes:0,comments:0,reposts:0,views:0});
    const knownCounters = Object.fromEntries(['likes','comments','reposts','views'].map(k=>[k,posts.some(p=>p.counters?.[k]!=null)]));
    return { communityId:c.id, communityName:c.name, groupId:c.groupId, posts:posts.length, comments, reposts, joins, leaves, netGrowth:joins-leaves, avgGapHours, medianGapHours, hours, daily, counters, knownCounters, lastPublicationAt:posts.length?posts[posts.length-1].eventAt:null, recentPosts:posts.slice(-10).reverse().map(p=>({date:p.eventAt,text:p.text,postId:p.postId,attachments:p.attachments,counters:p.counters})) };
  });
  const total = byCommunity.reduce((a,c)=>({posts:a.posts+c.posts,comments:a.comments+c.comments,reposts:a.reposts+c.reposts,joins:a.joins+c.joins,leaves:a.leaves+c.leaves,netGrowth:a.netGrowth+c.netGrowth}),{posts:0,comments:0,reposts:0,joins:0,leaves:0,netGrowth:0});
  const dailyTotals = {}; for (const c of byCommunity) for (const [d,n] of Object.entries(c.daily)) dailyTotals[d]=(dailyTotals[d]||0)+n;
  res.json({days,from:cutoff,to:now,total,communities:byCommunity,daily:Object.entries(dailyTotals).sort((a,b)=>a[0].localeCompare(b[0])).map(([date,count])=>({date,count})),eventsAvailable:source.length,retainedEvents:eventCount.get()});
});
app.get('/api/analytics/posts', requireAuth, (req, res) => {
  const store = getData('post_tracking', { posts: [] });
  const groupId = req.query.groupId ? Number(req.query.groupId) : null;
  const posts = store.posts.filter(p => groupId == null || Number(p.groupId) === groupId).map(p => {
    const samples = p.samples || []; const first = samples[0] || {}; const last = samples[samples.length-1] || {};
    const views = samples.filter(x => x.views != null); let peak = null;
    for (let i=1;i<views.length;i++) { const delta = views[i].views - views[i-1].views; if (!peak || delta > peak.delta) peak = { delta, at: views[i].at, intervalStart: views[i-1].at }; }
    const ageHours = p.date ? Math.max(0, (Date.now()-p.date)/3600000) : null;
    const er = last.views > 0 && last.likes != null && last.comments != null && last.reposts != null ? (last.likes+last.comments+last.reposts)/last.views*100 : null;
    return { ...p, first, last, peak, er, ageHours, samples: samples.slice(-80) };
  });
  posts.sort((a,b)=>(b.last.likes||0)-(a.last.likes||0));
  res.json({ posts: posts.slice(0,500), sampledAt: Date.now(), note: 'Резкий рост просмотров — индикатор всплеска, а не подтверждение попадания в рекомендации.' });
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
app.put('/api/me/password', requireAuth, (req, res) => {
  const currentPassword = String(req.body.currentPassword || '');
  const newPassword = String(req.body.newPassword || '');
  if (newPassword.length < 12) return res.status(400).json({ error: 'Новый пароль должен содержать минимум 12 символов.' });
  if (newPassword.length > 256) return res.status(400).json({ error: 'Новый пароль слишком длинный.' });
  const db = readUsers();
  const user = db.users.find(u => u.id === req.user.id);
  if (!user || !verifyPassword(currentPassword, user)) return res.status(401).json({ error: 'Текущий пароль указан неверно.' });
  if (currentPassword === newPassword) return res.status(400).json({ error: 'Новый пароль должен отличаться от текущего.' });
  const h = hashPassword(newPassword);
  user.salt = h.salt;
  user.passwordHash = h.hash;
  user.passwordChangedAt = Date.now();
  writeUsers(db);
  const cookie = sign({ userId: user.id, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 });
  res.setHeader('Set-Cookie', `kit_session=${cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
  res.json({ ok: true });
});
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
    if (!url) return res.status(400).json({ error: 'Укажи ссылку на сообщество VK.' });
    const parsed = parseGroup(url);
    let group = null;
    if (token) {
      if (!ENCRYPTION_KEY || ENCRYPTION_KEY.length < 32) return res.status(503).json({ error: 'Не настроен ENCRYPTION_KEY на хостинге.' });
      console.info(`[VK] add-community: validating ${parsed.slug}`);
      const groups = await vk('groups.getById', token, { group_ids: parsed.lookup });
      group = Array.isArray(groups) ? groups[0] : (groups?.groups?.[0] || groups?.[0]);
      if (!group || !group.id) { const e = new Error('VK API не нашёл сообщество по этой ссылке. Проверь адрес группы и токен.'); e.code = 'VK_GROUP_NOT_FOUND'; throw e; }
    } else {
      if (parsed.numericId) {
        // Numeric VK links have a known group ID; keep a neutral fallback name until metadata is available.
        group = { id: parsed.numericId, name: `Сообщество ${parsed.numericId}`, screen_name: parsed.slug };
      } else {
        group = await resolvePublicVkCommunity(parsed.slug);
      }
    }
    const db = readDb();
    if (db.communities.some(c => Number(c.groupId) === Number(group.id))) return res.status(409).json({ error: 'Это сообщество уже добавлено.' });
    const item = { id: crypto.randomUUID(), name: group.name, url: `https://vk.com/${group.screen_name || parsed.slug}`, groupId: group.id,
      token: token ? encrypt(token) : null, tokenConfigured: Boolean(token), lastPostAt: null, lastPostText: '', lastPostSource: null, queuedCount: 0, nextPostAt: null, checkedAt: null, error: null };
    db.communities.push(item); writeDb(db);
    res.status(201).json({ community: safeCommunity(item) });
  } catch (e) {
    console.warn(`[VK] add-community failed (${e.code || 'APP_ERROR'}): ${String(e.message || 'unknown').slice(0, 240)}`);
    res.status(400).json({ error: e.message || 'Не удалось добавить сообщество', code: e.code || 'APP_ERROR' });
  }
});
app.put('/api/communities/:id/token', requireEditor, async (req, res) => {
  try {
    const token = String(req.body.token || '').trim();
    if (!token) return res.status(400).json({ error: 'Введи токен сообщества.' });
    if (!ENCRYPTION_KEY || ENCRYPTION_KEY.length < 32) return res.status(503).json({ error: 'Не настроен ENCRYPTION_KEY на хостинге.' });
    const db = readDb(); const community = db.communities.find(c => c.id === req.params.id);
    if (!community) return res.status(404).json({ error: 'Сообщество не найдено.' });
    const groups = await vk('groups.getById', token, { group_ids: String(community.groupId) });
    const group = Array.isArray(groups) ? groups[0] : (groups?.groups?.[0] || groups?.[0]);
    if (!group || Number(group.id) !== Number(community.groupId)) return res.status(400).json({ error: 'Токен не подтвердил доступ к этому сообществу.' });
    community.token = encrypt(token); community.tokenConfigured = true; writeDb(db);
    res.json({ ok: true, community: safeCommunity(community) });
  } catch (e) { res.status(400).json({ error: e.message || 'Не удалось сохранить токен.' }); }
});
app.get('/api/communities/:id/backup', requireEditor, (req, res) => {
  const community = readDb().communities.find(c => c.id === req.params.id);
  if (!community) return res.status(404).json({ error: 'Сообщество не найдено' });
  const events = sql.prepare('SELECT payload_json FROM events WHERE group_id = ? ORDER BY id').all(Number(community.groupId))
    .map(row => { try { return JSON.parse(row.payload_json); } catch { return null; } }).filter(Boolean);
  const analytics = readAnalytics();
  const snapshots = analytics.snapshots.filter(x => Number(x.groupId) === Number(community.groupId));
  // Export does not include access tokens or other credentials.
  const backup = { format: 'kit-community-backup', version: 1, exportedAt: new Date().toISOString(),
    community: { id: community.id, name: community.name, url: community.url, groupId: community.groupId }, events, analyticsSnapshots: snapshots };
  const filename = `kit-community-${community.groupId}-backup-${new Date().toISOString().slice(0,10)}.json`;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename=\"${filename}\"`);
  res.send(JSON.stringify(backup, null, 2));
});
app.delete('/api/communities/:id', requireEditor, (req, res) => {
  const db = readDb();
  const community = db.communities.find(c => c.id === req.params.id);
  if (!community) return res.status(404).json({ error: 'Сообщество не найдено' });
  const groupId = Number(community.groupId);
  const analytics = readAnalytics();
  const removedSnapshots = analytics.snapshots.filter(x => Number(x.groupId) === groupId).length;
  let removedEvents = 0;
  const removeTx = sql.transaction(() => {
    removedEvents = sql.prepare('DELETE FROM events WHERE group_id = ?').run(groupId).changes;
    analytics.snapshots = analytics.snapshots.filter(x => Number(x.groupId) !== groupId);
    writeAnalytics(analytics);
    db.communities = db.communities.filter(c => c.id !== req.params.id);
    writeDb(db);
  });
  removeTx();
  res.json({ ok: true, deleted: { communityId: community.id, groupId, events: removedEvents, analyticsSnapshots: removedSnapshots } });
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
