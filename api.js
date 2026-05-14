require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
 
const app = express();
app.use(express.json());
 
const KEYS_FILE = path.join(__dirname, 'keys.json');
const API_SECRET = process.env.API_SECRET || 'r3volt-secret-change-me';
 
function loadKeys() {
  try {
    if (fs.existsSync(KEYS_FILE)) return JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8'));
  } catch (e) {}
  return {};
}
 
function saveKeys(keys) {
  fs.writeFileSync(KEYS_FILE, JSON.stringify(keys, null, 2));
}
 
// ── Générer une clé unique ─────────────────────────────────────────────────
function generateKey(product, duration) {
  const rand = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `R3VOLT-${product.toUpperCase().slice(0,4)}-${rand}`;
}
 
function getDurationMs(duration) {
  switch (duration) {
    case '1day':     return 1 * 24 * 60 * 60 * 1000;
    case '1week':    return 7 * 24 * 60 * 60 * 1000;
    case '1month':   return 30 * 24 * 60 * 60 * 1000;
    case 'lifetime': return null; // null = pas d'expiration
    default:         return null;
  }
}
 
// ── Route : créer une clé (appelée par le bot) ─────────────────────────────
app.post('/keys/create', (req, res) => {
  const { secret, product, duration, userId, username } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
 
  const keys = loadKeys();
  const key = generateKey(product, duration);
  const durationMs = getDurationMs(duration);
  const now = Date.now();
 
  keys[key] = {
    product,
    duration,
    createdAt: now,
    expiresAt: durationMs ? now + durationMs : null,
    userId,
    username,
    hwid: null, // sera rempli au premier login sur l'exe
  };
 
  saveKeys(keys);
  console.log(`[KEY CREATED] ${key} | ${product} | ${duration} | ${username}`);
  res.json({ key, product, duration, expiresAt: keys[key].expiresAt });
});
 
// ── Route : vérifier une clé (appelée par l'exe) ───────────────────────────
app.post('/keys/verify', (req, res) => {
  const { key, hwid } = req.body;
  if (!key || !hwid) return res.status(400).json({ valid: false, reason: 'Missing key or hwid' });
 
  const keys = loadKeys();
  const entry = keys[key];
 
  if (!entry) return res.json({ valid: false, reason: 'Invalid key' });
 
  // Vérif expiration
  if (entry.expiresAt && Date.now() > entry.expiresAt) {
    return res.json({ valid: false, reason: 'Key expired' });
  }
 
  // HWID lock : si première connexion, on enregistre le HWID
  if (!entry.hwid) {
    entry.hwid = hwid;
    keys[key] = entry;
    saveKeys(keys);
    console.log(`[HWID LOCKED] ${key} → ${hwid}`);
  } else if (entry.hwid !== hwid) {
    return res.json({ valid: false, reason: 'HWID mismatch' });
  }
 
  console.log(`[KEY VALID] ${key} | ${entry.product} | ${entry.username}`);
  res.json({ valid: true, product: entry.product, duration: entry.duration, expiresAt: entry.expiresAt });
});
 
// ── Route : liste des clés (dev only) ─────────────────────────────────────
app.get('/keys/list', (req, res) => {
  const { secret } = req.query;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  res.json(loadKeys());
});
 
// ── Route : réinitialiser le HWID d'une clé ───────────────────────────────
app.post('/keys/resethwid', (req, res) => {
  const { secret, key } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  const keys = loadKeys();
  if (!keys[key]) return res.status(404).json({ error: 'Key not found' });
  keys[key].hwid = null;
  saveKeys(keys);
  console.log(`[HWID RESET] ${key}`);
  res.json({ success: true });
});
 
// ── Route : révoquer une clé ───────────────────────────────────────────────
app.post('/keys/revoke', (req, res) => {
  const { secret, key } = req.body;
  if (secret !== API_SECRET) return res.status(403).json({ error: 'Forbidden' });
  const keys = loadKeys();
  if (!keys[key]) return res.status(404).json({ error: 'Key not found' });
  delete keys[key];
  saveKeys(keys);
  console.log(`[KEY REVOKED] ${key}`);
  res.json({ success: true });
});
 
const PORT = process.env.PORT || process.env.API_PORT || 3000;
app.listen(PORT, () => {
  console.log(`🔑 R3VOLT Key API running on port ${PORT}`);
});
 
// ── Route : log connexion exe → Discord ────────────────────────────────────
app.post('/keys/login-log', async (req, res) => {
  const { key, hwid, ip, product } = req.body;
  const keys = loadKeys();
  const entry = keys[key];
  if (!entry) return res.json({ ok: false });
 
  const DISCORD_LOG_CHANNEL = process.env.LOG_CHANNEL_ID || '1504558554256769164';
  const TOKEN = process.env.TOKEN;
 
  const payload = {
    embeds: [{
      title: '🔐 Nouvelle connexion R3VOLT',
      color: 0x7c3aed,
      fields: [
        { name: '🔑 Clé',     value: `\`${key}\``,      inline: false },
        { name: '📦 Produit', value: product || '—',     inline: true  },
        { name: '👤 User',    value: entry.username || '—', inline: true },
        { name: '🌐 IP',      value: `\`${ip}\``,        inline: true  },
        { name: '💻 HWID',    value: `\`${hwid}\``,      inline: true  },
      ],
      footer: { text: 'R3VOLT Auth System' },
      timestamp: new Date().toISOString()
    }]
  };
 
  try {
    const https = require('https');
    const data = JSON.stringify(payload);
    const options = {
      hostname: 'discord.com',
      path: `/api/v10/channels/${DISCORD_LOG_CHANNEL}/messages`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bot ${TOKEN}`,
        'Content-Length': Buffer.byteLength(data)
      }
    };
    const r = https.request(options, () => {});
    r.on('error', () => {});
    r.write(data); r.end();
  } catch {}
 
  res.json({ ok: true });
});
 
