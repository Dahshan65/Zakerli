const keyUrls = [
  'https://www.googleapis.com/oauth2/v3/certs',
  'https://www.googleapis.com/oauth2/v2/certs'
];
const encoder = new TextEncoder();
const decoder = new TextDecoder();
let keyCache;

function decode(value) {
  return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=')), c => c.charCodeAt(0));
}

async function googleKey(kid) {
  if (!keyCache || keyCache.expires <= Date.now()) {
    let error;
    for (const url of keyUrls) {
      try {
        const response = await fetch(url, { headers: { Accept: 'application/json' }, redirect: 'manual' });
        if (!response.ok) throw new Error('keys_http_' + response.status);
        const { keys } = await response.json();
        if (!Array.isArray(keys) || !keys.length) throw new Error('keys_response');
        const age = /(?:^|,\s*)max-age=(\d+)/i.exec(response.headers.get('cache-control') || '');
        keyCache = { keys, expires: Date.now() + Math.min(Number(age?.[1] || 60), 3600) * 1000 };
        break;
      } catch (e) {
        error = e;
      }
    }
    if (!keyCache || keyCache.expires <= Date.now()) throw error || new Error('keys_unavailable');
  }
  const jwk = keyCache.keys.find(key => key.kid === kid && key.kty === 'RSA' && key.use === 'sig');
  if (!jwk) return null;
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
}

export async function verifyGoogleCredential(credential, clientId, nonce, loadKey = googleKey, diagnostic = () => {}) {
  const reject = reason => { diagnostic(reason); return null; };
  if (typeof credential !== 'string' || credential.length > 8192 ||
      !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(credential)) return reject('format');
  const [header, payload, signature] = credential.split('.');
  let phase = 'header';
  try {
    const { alg, kid } = JSON.parse(decoder.decode(decode(header)));
    if (alg !== 'RS256' || typeof kid !== 'string' || !kid) return reject('header');
    phase = 'keys';
    const key = await loadKey(kid);
    if (!key) return reject('key_missing');
    phase = 'signature';
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decode(signature),
      encoder.encode(header + '.' + payload))) return reject('signature');
    phase = 'claims';
    const claims = JSON.parse(decoder.decode(decode(payload)));
    const now = Math.floor(Date.now() / 1000);
    if (!['accounts.google.com', 'https://accounts.google.com'].includes(claims.iss)) return reject('issuer');
    if (claims.aud !== clientId || (claims.azp && claims.azp !== clientId)) return reject('audience');
    if (!Number.isSafeInteger(claims.exp) || claims.exp <= now ||
        !Number.isSafeInteger(claims.iat) || claims.iat > now + 60) return reject('time');
    if (claims.nonce !== nonce) return reject('nonce');
    if (claims.email_verified !== true) return reject('email_verified');
    if (typeof claims.sub !== 'string' || !/^[\w-]{1,255}$/.test(claims.sub)) return reject('subject');
    return claims;
  } catch (error) {
    const safeReason = phase === 'keys' && /^keys_(?:http_\d{3}|response|unavailable)$/.test(error?.message);
    return reject(safeReason ? error.message : phase);
  }
}

export function googleAuthHandler({ getAcc, makeToken, readToken, hmac, rand, me, prepareGoogleAccount, openAccount }) {
  return async function googleAuth(request, env, body, reply) {
    const origin = request.headers.get('Origin');
    const origins = (env.GOOGLE_AUTH_ORIGINS || '').split(',').map(value => value.trim());
    if (!env.GOOGLE_CLIENT_ID || !origin || !origins.includes(origin)) return reply({}, 404);
    const db = env.PAYMENTS_DB;
    const sessionToken = typeof body.token === 'string' ? body.token : '';
    const session = sessionToken ? await readToken(env, sessionToken, ['s']) : null;
    if (sessionToken && !session) return reply({ error: 'auth' }, 401);
    const sessionHash = session ? await hmac(env.ACT_SECRET, 'google-session:' + sessionToken) : '';
    const now = Date.now();

    if (body.action === 'google_challenge') {
      const nonce = rand(32);
      await db.batch([
        db.prepare('DELETE FROM google_sign_in_challenges WHERE expires <= ?').bind(now),
        db.prepare('INSERT INTO google_sign_in_challenges(nonce, origin, session_hash, expires) VALUES (?, ?, ?, ?)')
          .bind(nonce, origin, sessionHash, now + 300000)
      ]);
      return reply({ clientId: env.GOOGLE_CLIENT_ID, nonce });
    }

    const link = body.action === 'google_link';
    if (link !== Boolean(session)) return reply({ error: 'auth' }, 401);
    const nonce = typeof body.nonce === 'string' ? body.nonce : '';
    if (!/^[\w-]{43}$/.test(nonce)) return reply({ error: 'google_challenge' }, 400);
    const challenge = await db.prepare('SELECT 1 AS valid FROM google_sign_in_challenges WHERE nonce = ? AND origin = ? AND session_hash = ? AND expires > ?')
      .bind(nonce, origin, sessionHash, now).first();
    if (!challenge) return reply({ error: 'google_challenge' }, 409);
    let invalidReason;
    const claims = await verifyGoogleCredential(body.credential, env.GOOGLE_CLIENT_ID, nonce, undefined,
      reason => { invalidReason = reason; });
    if (!claims) return reply({ error: 'google_credential', ...(origin === 'https://zakerlee-google-preview.pages.dev' && { diagnostic: invalidReason }) }, 401);
    const consumed = await db.prepare('DELETE FROM google_sign_in_challenges WHERE nonce = ? AND origin = ? AND session_hash = ? AND expires > ?')
      .bind(nonce, origin, sessionHash, Date.now()).run();
    if (consumed.meta.changes !== 1) return reply({ error: 'google_challenge' }, 409);

    const identity = await db.prepare('SELECT username, account_salt FROM google_identities WHERE subject = ?')
      .bind(claims.sub).first();
    if (link) {
      const account = await getAcc(env, session.u);
      if (!account?.salt) return reply({ error: 'auth' }, 401);
      if (identity?.username === account.u && identity.account_salt === account.salt) return reply({ linked: true });
      const inserted = await db.prepare('INSERT INTO google_identities(subject, username, account_salt) VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
        .bind(claims.sub, account.u, account.salt).run();
      return inserted.meta.changes === 1 ? reply({ linked: true }) : reply({ error: 'google_already_linked' }, 409);
    }

    if (identity) {
      const account = await getAcc(env, identity.username);
      if (!account || account.salt !== identity.account_salt) return reply({ error: 'google_link_stale' }, 409);
      const error = await openAccount(env, account, body.device);
      if (error) return reply(error, 403);
      return reply({ token: await makeToken(env, 's', account.u, 365 * 864e5), me: me(env, account) });
    }

    if (body.action !== 'google_register') return reply({ error: 'google_unlinked' }, 404);
    const u = 'g.' + rand(12).toLowerCase().replace(/-/g, '0');
    if (await getAcc(env, u)) return reply({ error: 'account_conflict' }, 409);
    const account = await prepareGoogleAccount(request, env, body, { u, claims });
    if (!account.salt) return reply({ error: 'google_registration' }, 400);
    try {
      await db.batch([
        db.prepare('INSERT INTO student_accounts(username, data, revision) VALUES (?, ?, ?)')
          .bind(u, JSON.stringify(account), crypto.randomUUID()),
        db.prepare('INSERT INTO google_identities(subject, username, account_salt) VALUES (?, ?, ?)')
          .bind(claims.sub, u, account.salt)
      ]);
    } catch (error) {
      if (/constraint/i.test(String(error))) return reply({ error: 'account_conflict' }, 409);
      throw error;
    }
    return reply({ token: await makeToken(env, 's', u, 365 * 864e5), me: me(env, account), created: true });
  };
}
