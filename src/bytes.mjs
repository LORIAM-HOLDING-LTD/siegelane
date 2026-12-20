// Small byte helpers shared by every module. Everything is a Buffer inside slpq.
import { createHash, timingSafeEqual, hkdfSync } from 'node:crypto';

export const utf8 = (s) => Buffer.from(String(s), 'utf8');
export const buf = (x) => (Buffer.isBuffer(x) ? x : Buffer.from(x.buffer ? new Uint8Array(x.buffer, x.byteOffset, x.byteLength) : x));
export const concat = (...parts) => Buffer.concat(parts.map(buf));
export const b64u = (x) => buf(x).toString('base64url');
export const unb64u = (s) => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new SlpqError('bad_encoding', 'Not base64url text');
  return Buffer.from(s, 'base64url');
};
export const hex = (x) => buf(x).toString('hex');
export const sha256 = (...parts) => {
  const h = createHash('sha256');
  for (const p of parts) h.update(buf(p));
  return h.digest();
};
export const equal = (a, b) => {
  const x = buf(a);
  const y = buf(b);
  return x.length === y.length && timingSafeEqual(x, y);
};
export const hkdf = (secret, salt, info, length = 32) => Buffer.from(hkdfSync('sha256', buf(secret), buf(salt), utf8(info), length));

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
export const base32 = (x) => {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf(x)) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
};

/** JSON with sorted keys and no spaces: the form every slpq signature is made over. */
export const canonical = (value) => {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
};

/** An error with a stable machine code; the CLI prints the message and exits 1. */
export class SlpqError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SlpqError';
    this.code = code;
  }
}
export const fail = (code, message) => {
  throw new SlpqError(code, message);
};
