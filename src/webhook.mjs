// SLWebhook: hybrid-signed webhooks and requests with replay protection.
//
//   SL-Signature: v1;t=<unix seconds>;n=<nonce>;k=<key id>;s=<signature>
//
// The signature covers the time, the nonce and the exact body bytes (and, for
// requests, the method and path). The receiver rejects anything older than the
// tolerance and any nonce it has already seen, so a captured message cannot be
// sent again. A forger needs to break both Ed25519 and ML-DSA-65.
import { randomBytes } from 'node:crypto';
import { b64u, buf, concat, fail, sha256, unb64u, utf8 } from './bytes.mjs';
import { hybridSign, hybridVerify, parsePublic } from './keys.mjs';

export const HEADER = 'SL-Signature';
const KEY_ID = /^sl1[a-z2-7]{32}$/;

const webhookMessage = (t, n, body) => concat(utf8(`${t}.${n}.`), buf(body));
const requestMessage = (t, n, method, path, body) => concat(utf8(`${t}.${n}.${method.toUpperCase()}.${path}.`), sha256(buf(body ?? '')));

const format = (t, n, id, sig) => `v1;t=${t};n=${n};k=${id};s=${b64u(sig)}`;
const stamp = (options) => ({
  t: Math.floor((options.now ?? Date.now()) / 1000),
  n: options.nonce ?? b64u(randomBytes(16)),
});

/** Header value for a webhook body. Sign the exact bytes you send. */
export const signWebhook = (identity, body, options = {}) => {
  const { t, n } = stamp(options);
  return format(t, n, identity.id, hybridSign(identity, 'webhook', webhookMessage(t, n, body)));
};

/** Header value for a request: binds method and path as well as the body. */
export const signRequest = (identity, { method, path, body }, options = {}) => {
  const { t, n } = stamp(options);
  return format(t, n, identity.id, hybridSign(identity, 'request', requestMessage(t, n, method, path, body)));
};

const parseHeader = (value) => {
  if (typeof value !== 'string' || value.length > 8192) fail('missing_signature', `No ${HEADER} header`);
  const parts = value.split(';');
  if (parts[0] !== 'v1') fail('bad_signature', 'Unsupported signature version');
  const fields = {};
  for (const part of parts.slice(1)) {
    const i = part.indexOf('=');
    if (i > 0) fields[part.slice(0, i)] = part.slice(i + 1);
  }
  if (!/^\d{1,12}$/.test(fields.t ?? '') || !/^[A-Za-z0-9_-]{16,64}$/.test(fields.n ?? '') || !KEY_ID.test(fields.k ?? '') || !fields.s) fail('bad_signature', 'Malformed signature header');
  return { t: Number(fields.t), n: fields.n, k: fields.k, s: unb64u(fields.s) };
};

/**
 * Remembers nonces for as long as a signature stays valid. In-memory by
 * default; pass your own `seen(key, ttlSeconds)` (returning true if the key
 * was already there) to share it between processes, for example on Redis.
 */
export const createReplayGuard = ({ max = 100000 } = {}) => {
  const seen = new Map();
  return {
    seen(key, ttlSeconds, now = Date.now()) {
      for (const [k, expires] of seen) {
        if (expires > now && seen.size <= max) break;
        seen.delete(k);
      }
      if (seen.has(key)) return true;
      seen.set(key, now + ttlSeconds * 1000);
      return false;
    },
  };
};

const verify = async (context, message, { header, keys, tolerance = 300, replay, now = Date.now() }) => {
  const h = parseHeader(header);
  const age = Math.floor(now / 1000) - h.t;
  if (Math.abs(age) > tolerance) fail('expired', 'The signature is too old or its clock is too far off');
  const found = typeof keys === 'function' ? await keys(h.k) : (keys ?? []).map((k) => (k.signPublic ? k : parsePublic(k))).find((k) => k.id === h.k);
  if (!found) fail('unknown_key', `No trusted key with id ${h.k}`);
  const key = found.signPublic ? found : parsePublic(found);
  if (key.id !== h.k) fail('unknown_key', `No trusted key with id ${h.k}`);
  if (!hybridVerify(key.signPublic, context, message(h), h.s)) fail('bad_signature', 'The signature does not match');
  // Checked after the signature, so an attacker cannot burn nonces.
  if (replay && (await replay.seen(`${h.k}:${h.n}`, tolerance * 2, now))) fail('replayed', 'This message was already received');
  return { keyId: h.k, name: key.name, time: new Date(h.t * 1000) };
};

/** Throws SlpqError (missing_signature, bad_signature, expired, unknown_key, replayed) or returns who signed. */
export const verifyWebhook = (options) => verify('webhook', (h) => webhookMessage(h.t, h.n, options.body), options);
export const verifyRequest = (options) => verify('request', (h) => requestMessage(h.t, h.n, options.method, options.path, options.body), options);
