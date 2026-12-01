'use strict';
/* Shared server helpers: Redis (Upstash REST, no dependencies), sessions, password hashing, validation. */
const crypto = require('crypto');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

const REDIS_URL = () => process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = () => process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const SESSION_DAYS = 30;
const COOKIE = 'fpw_session';

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function redis(cmd) {
  const url = REDIS_URL(), token = REDIS_TOKEN();
  if (!url || !token) throw new HttpError(500, 'Server storage is not configured');
  const r = await fetch(url, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error('Redis error: ' + (j.error || r.status));
  return j.result;
}

/* ---------- sessions (HMAC-signed, stored in an HttpOnly cookie) ---------- */
function secret() {
  const s = process.env.SESSION_SECRET;
  if (!s || s.length < 16) throw new HttpError(500, 'SESSION_SECRET is not configured');
  return s;
}
const b64u = (b) => Buffer.from(b).toString('base64url');
function sign(payload) {
  const body = b64u(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret()).update(body).digest('base64url');
  return body + '.' + sig;
}
function verify(token) {
  if (typeof token !== 'string') return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const want = crypto.createHmac('sha256', secret()).update(body).digest();
  let got;
  try { got = Buffer.from(sig, 'base64url'); } catch (e) { return null; }
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p && p.exp > Date.now() ? p : null;
  } catch (e) { return null; }
}
function parseCookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  });
  return out;
}
function isHttps(req) { return (req.headers['x-forwarded-proto'] || '').split(',')[0] === 'https'; }
function setSession(req, res, key, name) {
  const exp = Date.now() + SESSION_DAYS * 864e5;
  const token = sign({ u: key, n: name, exp });
  res.setHeader('Set-Cookie', `${COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}${isHttps(req) ? '; Secure' : ''}`);
}
function clearSession(req, res) {
  res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${isHttps(req) ? '; Secure' : ''}`);
}
function getSession(req) { return verify(parseCookies(req)[COOKIE]); }
function requireSession(req) {
  const s = getSession(req);
  if (!s) throw new HttpError(401, 'Not signed in');
  return s;
}

/* ---------- passwords ---------- */
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scrypt(pw, salt, 64);
  return salt.toString('hex') + ':' + h.toString('hex');
}
async function checkPassword(pw, stored) {
  const [s, h] = String(stored || '0:0').split(':');
  const want = Buffer.from(h, 'hex');
  const got = await scrypt(pw, Buffer.from(s, 'hex'), 64);
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

/* ---------- validation ---------- */
function cleanUsername(u) {
  if (typeof u !== 'string' || !/^[A-Za-z0-9_]{3,20}$/.test(u)) {
    throw new HttpError(400, 'Username must be 3-20 letters, numbers or underscores');
  }
  return u;
}
function cleanPassword(p) {
  if (typeof p !== 'string' || p.length < 8 || p.length > 72) {
    throw new HttpError(400, 'Password must be 8-72 characters');
  }
  return p;
}

const SETTING_IDS = ['mode', 'chs', 'cbf', 'mini', 'mgs', 'prac', 'ncl', 'fps', 'spd', 'ramp', 'rr', 'flat', 'sld', 'tsz', 'dens', 'gap', 'turn', 'shr', 'seed', 'trl', 'hit', 'cen'];
function sanitizeSave(raw) {
  const out = { v: 1, bests: {}, cleared: {}, settings: {} };
  if (!raw || typeof raw !== 'object') return out;
  if (raw.bests && typeof raw.bests === 'object') {
    Object.keys(raw.bests).slice(0, 200).forEach((k) => {
      const v = raw.bests[k];
      if (/^[a-z]{1,2}\d{2,3}$/.test(k) && Number.isInteger(v) && v >= 0 && v <= 1e7) out.bests[k] = v;
    });
  }
  if (raw.cleared && typeof raw.cleared === 'object') {
    ['0', '1', '2'].forEach((k) => { if (raw.cleared[k]) out.cleared[k] = 1; });
  }
  if (raw.settings && typeof raw.settings === 'object') {
    SETTING_IDS.forEach((k) => {
      const v = raw.settings[k];
      if (typeof v === 'boolean' || (typeof v === 'string' && /^[a-z0-9]{0,10}$/.test(v))) out.settings[k] = v;
    });
  }
  return out;
}

/* ---------- request plumbing ---------- */
function readBody(req) {
  let b = req.body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch (e) { b = null; } }
  return b && typeof b === 'object' ? b : {};
}
function clientIp(req) {
  return String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown').split(',')[0].trim();
}
async function rateLimit(key, max, windowSec) {
  const n = await redis(['INCR', key]);
  if (n === 1) await redis(['EXPIRE', key, windowSec]);
  if (n > max) throw new HttpError(429, 'Too many attempts, try again later');
}

/* wraps a handler: method check, same-origin + JSON checks for writes, uniform errors */
function route(methods, fn) {
  return async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      if (!methods.includes(req.method)) {
        res.setHeader('Allow', methods.join(', '));
        throw new HttpError(405, 'Method not allowed');
      }
      if (req.method !== 'GET') {
        const origin = req.headers.origin;
        if (origin) {
          let host = '';
          try { host = new URL(origin).host; } catch (e) { /* bad origin */ }
          if (host !== req.headers.host) throw new HttpError(403, 'Cross-origin request blocked');
        }
        if (!String(req.headers['content-type'] || '').includes('application/json')) {
          throw new HttpError(415, 'Expected JSON');
        }
      }
      const out = await fn(req, res);
      res.status(200).json(out === undefined ? { ok: true } : out);
    } catch (e) {
      const status = e.status || 500;
      if (status === 500) console.error(e);
      res.status(status).json({ error: status === 500 && !(e instanceof HttpError) ? 'Server error' : e.message });
    }
  };
}

module.exports = {
  HttpError, redis, route, readBody, clientIp, rateLimit,
  setSession, clearSession, getSession, requireSession,
  hashPassword, checkPassword, cleanUsername, cleanPassword, sanitizeSave,
};
