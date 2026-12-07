import { readFile, writeFile } from 'node:fs/promises';

const [input, output] = process.argv.slice(2);
if (!input || !output || input === output) {
  throw new Error('Provide a Worker source export and a separate output path.');
}

const source = await readFile(input, 'utf8');
const module = await readFile(new URL('./google-sign-in.mjs', import.meta.url), 'utf8');
const anchor = "    if (A === 'register') {";
if (source.includes('const handleGoogleSignIn') || source.split(anchor).length !== 2) {
  throw new Error('The expected registration handler could not be identified uniquely.');
}
for (const name of ['getAcc', 'getRes', 'makeToken', 'readToken', 'hmac', 'rand', 'me', 'lim', 'refill', 'putAcc', 'hashPass']) {
  if (!new RegExp('(?:function|const)\\s+' + name + '\\b').test(source)) {
    throw new Error('The Worker export is missing ' + name);
  }
}

const adapter = `
return googleAuthHandler({
  getAcc, makeToken, readToken, hmac, rand, me,
  async openAccount(env, account, device) {
    const d = String(device || '').slice(0, 40);
    account.devices = account.devices || [];
    let changed = false;
    if (d && !account.devices.includes(d)) {
      const max = lim(env).dev;
      if (max && account.devices.length >= max) return { error: 'devices', max };
      account.devices = [...account.devices, d].slice(-50);
      changed = true;
    }
    if (refill(account) || changed) await putAcc(env, account);
    return null;
  },
  async prepareGoogleAccount(request, env, body, { u, claims }) {
    const salt = rand(12);
    const account = {
      u, name: String(claims.name || '').slice(0, 40), phone: '', salt,
      hash: await hashPass(rand(32), salt), created: Date.now(),
      active: false, until: 0, uses: 0, chats: 0,
      devices: body.device ? [String(body.device).slice(0, 40)] : []
    };
    const dv = String(body.device || '').replace(/[^\\w-]/g, '').slice(0, 40);
    const fp = String(body.fp || '').replace(/[^\\w-]/g, '').slice(0, 40);
    if (dv && await env.DB.get('gdv:' + dv + (fp ? ':' + fp : ''))) {
      const dk = 'dv:' + dv;
      account.uses = 1;
      account.tdk = dk;
      if (!(+(await env.DB.get(dk)))) await env.DB.put(dk, '1', { expirationTtl: 90 * 86400 });
    }
    const ref = String(body.ref || '').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 15);
    if (ref && (await getRes(env, ref))?.active) {
      account.refBy = ref;
      account.refSales = 0;
    }
    return account;
  }
});
`;

const patched = source.replace(anchor, `    if (['google_challenge', 'google_link', 'google_login', 'google_register'].includes(A)) {
      return handleGoogleSignIn(request, env, body, reply);
    }
${anchor}`);
await writeFile(output, patched + '\nconst handleGoogleSignIn = (() => {\n' + module.replace(/^export /gm, '') + '\n' + adapter + '\n})();\n', { flag: 'wx' });
