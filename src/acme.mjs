// A small ACME client (RFC 8555, HTTP-01) so the proxy can get and renew the
// browser-trusted certificate from Let's Encrypt on its own.
import https from 'node:https';
import http from 'node:http';
import { createPublicKey, sign } from 'node:crypto';
import { b64u, fail, sha256, SlpqError, utf8 } from './bytes.mjs';
import { ecKeyPem, ecRequest, newEcKey } from './classical.mjs';

export const LETS_ENCRYPT = 'https://acme-v02.api.letsencrypt.org/directory';
export const LETS_ENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const request = (url, { method = 'GET', body, headers = {}, insecure = false }) =>
  new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(u, { method, headers: { 'user-agent': 'slpq-acme', ...headers }, rejectUnauthorized: !insecure, timeout: 30000 }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => reject(new SlpqError('acme_unreachable', `Could not reach the certificate authority: ${e.code ?? e.message}`)));
    if (body) req.write(body);
    req.end();
  });

/**
 * @param {object} o
 * @param {string} o.directory   ACME directory address
 * @param {KeyObject} [o.accountKey] reuse an account key (P-256)
 * @param {boolean} [o.insecure] accept a self-signed authority (test servers only)
 */
export const createAcme = async ({ directory = LETS_ENCRYPT, accountKey = newEcKey(), email, insecure = false }) => {
  const dirRes = await request(directory, { insecure });
  if (dirRes.status !== 200) fail('acme_failed', `The certificate authority answered ${dirRes.status}`);
  const dir = JSON.parse(dirRes.text);
  const jwkFull = createPublicKey(accountKey).export({ format: 'jwk' });
  const jwk = { crv: jwkFull.crv, kty: jwkFull.kty, x: jwkFull.x, y: jwkFull.y };
  const thumbprint = b64u(sha256(utf8(JSON.stringify(jwk))));
  let nonce = null;
  let kid = null;

  const freshNonce = async () => (await request(dir.newNonce, { method: 'HEAD', insecure })).headers['replay-nonce'];

  const post = async (url, payload, attempt = 0) => {
    const protectedHeader = b64u(utf8(JSON.stringify({ alg: 'ES256', nonce: nonce ?? (await freshNonce()), url, ...(kid ? { kid } : { jwk }) })));
    nonce = null;
    const body = payload === '' ? '' : b64u(utf8(JSON.stringify(payload)));
    const signature = b64u(sign('sha256', utf8(`${protectedHeader}.${body}`), { key: accountKey, dsaEncoding: 'ieee-p1363' }));
    const res = await request(url, { method: 'POST', headers: { 'content-type': 'application/jose+json' }, body: JSON.stringify({ protected: protectedHeader, payload: body, signature }), insecure });
    nonce = res.headers['replay-nonce'] ?? null;
    if (res.status >= 400) {
      let problem = {};
      try {
        problem = JSON.parse(res.text);
      } catch {
        // Not JSON.
      }
      if (problem.type === 'urn:ietf:params:acme:error:badNonce' && attempt < 3) return post(url, payload, attempt + 1);
      fail('acme_failed', `The certificate authority refused: ${problem.detail ?? res.status}`);
    }
    let json = null;
    try {
      json = JSON.parse(res.text);
    } catch {
      // Certificates come back as PEM.
    }
    return { status: res.status, headers: res.headers, json, text: res.text };
  };

  const account = await post(dir.newAccount, { termsOfServiceAgreed: true, ...(email ? { contact: [`mailto:${email}`] } : {}) });
  kid = account.headers.location;

  const poll = async (url, done, what) => {
    for (let i = 0; i < 40; i++) {
      const res = await post(url, '');
      if (done(res.json)) return res.json;
      if (res.json.status === 'invalid') fail('acme_failed', `The certificate authority could not confirm ${what}: ${res.json.challenges?.find((c) => c.error)?.error?.detail ?? 'invalid'}`);
      await sleep(Math.min(1500 + i * 500, 5000));
    }
    return fail('acme_failed', `The certificate authority took too long to confirm ${what}`);
  };

  /**
   * Get a certificate for the names. `publish(path, content)` must make the
   * content available at http://<name><path>; `unpublish(path)` removes it.
   */
  const order = async ({ names, publish, unpublish = () => {}, key = newEcKey() }) => {
    const created = await post(dir.newOrder, { identifiers: names.map((value) => ({ type: 'dns', value })) });
    const orderUrl = created.headers.location;
    const published = [];
    try {
      for (const authUrl of created.json.authorizations) {
        const auth = (await post(authUrl, '')).json;
        if (auth.status === 'valid') continue;
        const challenge = auth.challenges.find((c) => c.type === 'http-01') ?? fail('acme_failed', 'The certificate authority offers no HTTP proof for this name');
        const path = `/.well-known/acme-challenge/${challenge.token}`;
        await publish(path, `${challenge.token}.${thumbprint}`);
        published.push(path);
        await post(challenge.url, {});
        await poll(authUrl, (a) => a.status === 'valid', auth.identifier.value);
      }
      await poll(orderUrl, (o) => o.status === 'ready' || o.status === 'valid', 'the order');
      await post(created.json.finalize, { csr: b64u(ecRequest({ names, key })) });
      const finished = await poll(orderUrl, (o) => o.status === 'valid', 'the order');
      const cert = await post(finished.certificate, '');
      return { certificate: cert.text, key: ecKeyPem(key), names };
    } finally {
      for (const path of published) await unpublish(path);
    }
  };

  return { order, thumbprint, accountKey, accountUrl: kid };
};
