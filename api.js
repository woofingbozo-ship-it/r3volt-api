require('dotenv').config();
const express = require('express');
const https = require('https');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const API_SECRET = process.env.API_SECRET || 'r3volt-secret-change-me';
const JSONBIN_KEY = process.env.JSONBIN_KEY || '$2a$10$od.UZgfwWgsBJzxrYCoK8./ldgAKDpbBPO7Y4e7/2W.bfpF6bU/62';
const JSONBIN_BIN = process.env.JSONBIN_BIN || '6a065028c0954111d82520dc';

// ── JSONBin helpers ────────────────────────────────────────────────────────
function jsonbinRequest(method, data) {
  return new Promise((resolve, reject) => {
    const body = data ? JSON.stringify(data) : null;
    const options = {
      hostname: 'api.jsonbin.io',
      path: `/v3/b/${JSONBIN_BIN}`,
      method,
      headers: {
        'X-Master-Key': JSONBIN_KEY,
        'Content-Type': 'application/json',
        ...(body ? { 'Content-Length': Buffer.byteLength(body) } : {})
      }
    };
    const req = https.request(options, res => {
      let raw = '';
      res.on('data', d => raw += d);
      res.on('end', () => {
        try { resolve(JSON.parse(raw)); } catch { resolve({}); }
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function loadKeys() {
  try {
    const res = await jsonbinRequest('GET');
    return res.record?.keys || {};
  } catch { return {}; }
}

async function saveKeys(keys) {
  try {
    await jsonbinRequest('PUT', { keys });
  } catch(e) { console.error('saveKeys error:', e.message); }
}

// ── Generate key ───────────────────────────────────────────────────────────
function generateKey(product) {
  const rand = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `R3VOLT-${product.toUpperCase().slice(0,4)}-${rand}`;
}

function getDurationMs(duration) {
  switch (duration) {
    case '1day':     return 1 * 24 * 60 * 60 * 1000;
    case '1week':    return 7 * 24 * 60 * 60 * 1000;
    case '1month':   return 30 * 24 * 60 * 60 * 1000;
    case 'lifetime': return null;
    default:         return null;
  }
}

// ── Routes ─────────────────────────────────────────────────────────────────
app.post('/keys/create', async (req, res) => {
  const { secret, product, duration, userId, username } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  const keys = await loadKeys();
  const key = generateKey(product);
  const durationMs = getDurationMs(duration);
  const now = Date.now();
  keys[key] = {
    product, duration,
    createdAt: now,
    expiresAt: durationMs ? now + durationMs : null,
    userId, username, hwid: null,
  };
  await saveKeys(keys);
  console.log(`[KEY CREATED] ${key} | ${product} | ${duration} | ${username}`);
  res.json({ key, product, duration, expiresAt: keys[key].expiresAt });
});

app.post('/keys/verify', async (req, res) => {
  const { key, hwid } = req.body;
  if (!key || !hwid) return res.status(400).json({ valid: false, reason: 'Missing key or hwid' });
  const keys = await loadKeys();
  const entry = keys[key];
  if (!entry) return res.json({ valid: false, reason: 'Invalid key' });
  if (entry.frozen) return res.json({ valid: false, reason: 'Key frozen' });
  if (entry.expiresAt && Date.now() > entry.expiresAt) return res.json({ valid: false, reason: 'Key expired' });
  if (!entry.hwid) {
    entry.hwid = hwid;
    keys[key] = entry;
    await saveKeys(keys);
    console.log(`[HWID LOCKED] ${key} → ${hwid}`);
  } else if (entry.hwid !== hwid) {
    return res.json({ valid: false, reason: 'HWID mismatch' });
  }
  console.log(`[KEY VALID] ${key} | ${entry.product}`);
  res.json({ valid: true, product: entry.product, duration: entry.duration, expiresAt: entry.expiresAt });
});

app.post('/keys/login-log', async (req, res) => {
  const { key, hwid, ip, product } = req.body;
  const TOKEN = process.env.TOKEN;
  const DISCORD_LOG_CHANNEL = process.env.LOG_CHANNEL_ID || '1504558554256769164';
  const keys = await loadKeys();
  const entry = keys[key];
  const payload = {
    embeds: [{
      title: '🔐 Nouvelle connexion R3VOLT',
      color: 0x7c3aed,
      fields: [
        { name: '🔑 Clé', value: `\`${key}\``, inline: false },
        { name: '📦 Produit', value: product || '—', inline: true },
        { name: '👤 User', value: entry?.username || '—', inline: true },
        { name: '🌐 IP', value: `\`${ip}\``, inline: true },
        { name: '💻 HWID', value: `\`${hwid}\``, inline: true },
      ],
      footer: { text: 'R3VOLT Auth System' },
      timestamp: new Date().toISOString()
    }]
  };
  try {
    const data = JSON.stringify(payload);
    const options = {
      hostname: 'discord.com',
      path: `/api/v10/channels/${DISCORD_LOG_CHANNEL}/messages`,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bot ${TOKEN}`, 'Content-Length': Buffer.byteLength(data) }
    };
    const r = https.request(options, () => {});
    r.on('error', () => {});
    r.write(data); r.end();
  } catch {}
  res.json({ ok: true });
});

app.get('/keys/list', async (req, res) => {
  const { secret } = req.query;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  res.json(await loadKeys());
});

app.post('/keys/resethwid', async (req, res) => {
  const { secret, key } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  const keys = await loadKeys();
  if (!keys[key]) return res.status(404).json({ error: 'Key not found' });
  keys[key].hwid = null;
  await saveKeys(keys);
  res.json({ success: true });
});

app.post('/keys/revoke', async (req, res) => {
  const { secret, key } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  const keys = await loadKeys();
  if (!keys[key]) return res.status(404).json({ error: 'Key not found' });
  delete keys[key];
  await saveKeys(keys);
  res.json({ success: true });
});

const PORT = process.env.PORT || process.env.API_PORT || 3000;
app.listen(PORT, () => console.log(`🔑 R3VOLT Key API running on port ${PORT}`));

// ── Route : lister toutes les clés (pour bot) ──────────────────────────────
app.post('/keys/list-all', async (req, res) => {
  const { secret } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  res.json({ keys: await loadKeys() });
});

// ── Route : geler une clé ─────────────────────────────────────────────────
app.post('/keys/freeze', async (req, res) => {
  const { secret, key } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  const keys = await loadKeys();
  if (!keys[key]) return res.status(404).json({ success: false });
  keys[key].frozen = true;
  await saveKeys(keys);
  console.log(`[KEY FROZEN] ${key}`);
  res.json({ success: true });
});
