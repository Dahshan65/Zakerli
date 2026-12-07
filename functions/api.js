import { googleAuthHandler } from '../cloudflare/google-sign-in.mjs';

const encoder = new TextEncoder();
const asHex = bytes => Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2, '0')).join('');
const random = size => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(size))))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const digest = async value => asHex(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
const safeEqual = (a, b) => a.length === b.length && [...a].reduce((diff, char, i) => diff | (char.charCodeAt(0) ^ b.charCodeAt(i)), 0) === 0;

async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  return asHex(await crypto.subtle.deriveBits({
    name: 'PBKDF2', salt: encoder.encode(salt), iterations: 100000, hash: 'SHA-256'
  }, key, 256));
}

async function getAccount(env, username) {
  const row = await env.PAYMENTS_DB.prepare('SELECT data FROM student_accounts WHERE username=?').bind(username).first();
  return row?.data ? JSON.parse(row.data) : null;
}

async function issueSession(env, kind, username, lifetime) {
  const token = random(32);
  const hash = await digest(token);
  await env.PAYMENTS_DB.prepare('INSERT INTO preview_sessions (hash, username, expires) VALUES (?, ?, ?)')
    .bind(hash, username, Date.now() + Math.min(lifetime, 86400000)).run();
  return token;
}

async function readSession(env, token, kinds) {
  if (!kinds.includes('s') || typeof token !== 'string' || !/^[\w-]{43}$/.test(token)) return null;
  return env.PAYMENTS_DB.prepare('SELECT username AS u FROM preview_sessions WHERE hash=? AND expires>?')
    .bind(await digest(token), Date.now()).first();
}

function accountView(env, account) {
  const active = Boolean(account.active && (!account.until || account.until > Date.now()));
  return {
    u: account.u, name: account.name, active, plan: account.plan, until: account.until || 0,
    bal: account.bal || 0, bt: account.bal || 0, left: Math.max(0, 3 - account.uses), free: 3,
    devices: account.devices?.length || 0, maxDevices: 0
  };
}

async function newAccount(u, name, password) {
  const salt = random(12);
  return {
    u, name: String(name || '').slice(0, 40), salt, hash: await passwordHash(password, salt),
    created: Date.now(), active: false, until: 0, uses: 0, devices: []
  };
}

const googleAuth = googleAuthHandler({
  getAcc: getAccount,
  makeToken: issueSession,
  readToken: readSession,
  hmac: (_, value) => digest(value),
  rand: random,
  me: accountView,
  prepareGoogleAccount: (_, env, body, { u, claims }) => newAccount(u, claims.name, random(32)),
  openAccount: async () => null
});

export async function onRequestPost({ request, env }) {
  const reply = (body, status = 200) => Response.json(
    body.diagnostic ? { error: body.error + ':' + body.diagnostic } : body,
    { status, headers: { 'Cache-Control': 'no-store' } }
  );
  const origin = new URL(request.url).origin;
  if (origin !== 'https://zakerlee-google-preview.pages.dev' ||
      request.headers.get('Origin') !== origin || env.GOOGLE_AUTH_ORIGINS !== origin ||
      !env.PAYMENTS_DB) return reply({ error: 'preview_origin' }, 403);
  if (Number(request.headers.get('Content-Length')) > 12000) return reply({ error: 'preview_payload' }, 413);
  const raw = await request.text();
  if (raw.length > 12000) return reply({ error: 'preview_payload' }, 413);
  let body;
  try { body = JSON.parse(raw); } catch { return reply({ error: 'bad_request' }, 400); }
  if (!body || typeof body !== 'object') return reply({ error: 'bad_request' }, 400);
  const { action, token } = body;
  if (['google_challenge', 'google_link', 'google_login', 'google_register'].includes(action)) {
    return googleAuth(request, env, body, reply);
  }
  if (action === 'me') {
    const session = await readSession(env, token, ['s']);
    const account = session && await getAccount(env, session.u);
    return account ? reply({ me: accountView(env, account) }) : reply({ error: 'auth' }, 401);
  }
  if (action !== 'register' && action !== 'login') return reply({ error: 'preview_only' }, 404);
  const u = String(body.u || '').trim().toLowerCase();
  const password = String(body.p || '');
  if (!/^test\.[a-z0-9_]{3,15}$/.test(u)) return reply({ error: 'bad_user' }, 400);
  if (password.length < 6 || password.length > 128) return reply({ error: 'short_pass' }, 400);
  let account;
  if (action === 'register') {
    account = await newAccount(u, body.name, password);
    const saved = await env.PAYMENTS_DB.prepare('INSERT INTO student_accounts (username,data,revision) VALUES (?,?,?) ON CONFLICT(username) DO NOTHING')
      .bind(u, JSON.stringify(account), crypto.randomUUID()).run();
    if (saved.meta.changes !== 1) return reply({ error: 'exists' }, 409);
  } else {
    account = await getAccount(env, u);
    if (!account || !safeEqual(account.hash, await passwordHash(password, account.salt))) return reply({ error: 'wrong' }, 401);
  }
  return reply({ token: await issueSession(env, 's', u, 86400000), me: accountView(env, account) });
}
