// Encrypted envelope used by backup, drop and vault.
//
//   "SLPQ" 01 "E" | u32 header length | header JSON | chunk | chunk | ... | last chunk
//
// A random 32-byte file key encrypts the payload in 64 KiB chunks with
// AES-256-GCM. The nonce of each chunk is its counter plus a "last" flag, so
// chunks cannot be reordered, dropped or the stream cut short. The file key is
// wrapped once per recipient: for a public key with X-Wing (X25519 +
// ML-KEM-768), for a passphrase with scrypt. The header is bound into the
// payload key, so changing it makes decryption fail.
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { Transform } from 'node:stream';
import { b64u, buf, canonical, concat, fail, hkdf, sha256, unb64u, utf8 } from './bytes.mjs';
import { KEM_CIPHERTEXT, kemDecapsulate, kemEncapsulate, parsePublic } from './keys.mjs';

const MAGIC = Buffer.from([0x53, 0x4c, 0x50, 0x51, 0x01, 0x45]);
const CHUNK = 65536;
const TAG = 16;
const MAX_HEADER = 1 << 20;
const SCRYPT = { N: 1 << 17, r: 8, p: 1 };
const ZERO_NONCE = Buffer.alloc(12);

const seal = (key, nonce, plaintext, aad) => {
  const c = createCipheriv('aes-256-gcm', key, nonce);
  if (aad) c.setAAD(aad);
  return concat(c.update(plaintext), c.final(), c.getAuthTag());
};
const open = (key, nonce, sealed, aad) => {
  if (sealed.length < TAG) fail('decrypt_failed', 'Data is damaged or was changed');
  const d = createDecipheriv('aes-256-gcm', key, nonce);
  if (aad) d.setAAD(aad);
  d.setAuthTag(sealed.subarray(sealed.length - TAG));
  try {
    return concat(d.update(sealed.subarray(0, sealed.length - TAG)), d.final());
  } catch {
    return fail('decrypt_failed', 'Data is damaged, was changed, or the key is wrong');
  }
};

const chunkNonce = (counter, last) => {
  const n = Buffer.alloc(12);
  n.writeBigUInt64BE(BigInt(counter), 3);
  n[11] = last ? 1 : 0;
  return n;
};

const scryptKey = (passphrase, salt, params) => scryptSync(utf8(passphrase), salt, 32, { ...params, maxmem: 512 * 1024 * 1024 });

const buildHeader = ({ recipients = [], passphrase, context }) => {
  if (!recipients.length && !passphrase) fail('no_recipient', 'Give at least one recipient public key or a passphrase');
  const fileKey = randomBytes(32);
  const salt = randomBytes(16);
  const slots = recipients.map((input) => {
    const pub = input.kemPublic ? input : parsePublic(input);
    const { ciphertext, secret } = kemEncapsulate(pub.kemPublic);
    return { t: 'x', id: pub.id, ct: b64u(ciphertext), wrap: b64u(seal(hkdf(secret, salt, `wrap/${pub.id}`), ZERO_NONCE, fileKey)) };
  });
  if (passphrase) {
    const psalt = randomBytes(16);
    slots.push({ t: 'p', salt: b64u(psalt), ...SCRYPT, wrap: b64u(seal(scryptKey(passphrase, psalt, SCRYPT), ZERO_NONCE, fileKey)) });
  }
  const header = utf8(canonical({ v: 1, alg: 'x-wing+aes-256-gcm', chunk: CHUNK, salt: b64u(salt), recipients: slots, ...(context ? { context } : {}) }));
  const length = Buffer.alloc(4);
  length.writeUInt32BE(header.length);
  return { prefix: concat(MAGIC, length, header), payloadKey: hkdf(fileKey, sha256(header), 'payload') };
};

const openHeader = (headerBytes, { identity, identities, passphrase, context }) => {
  let header;
  try {
    header = JSON.parse(headerBytes.toString('utf8'));
  } catch {
    fail('bad_envelope', 'Not an slpq envelope');
  }
  if (header.v !== 1 || header.chunk !== CHUNK || !Array.isArray(header.recipients)) fail('bad_envelope', 'Unsupported slpq envelope version');
  if ((header.context ?? null) !== (context ?? null)) fail('wrong_context', 'This envelope was made for something else');
  const salt = unb64u(header.salt);
  const keys = [...(identities ?? []), ...(identity ? [identity] : [])];
  let fileKey;
  for (const slot of header.recipients) {
    if (slot.t === 'x') {
      const mine = keys.find((k) => k.id === slot.id);
      if (!mine) continue;
      const ct = unb64u(slot.ct);
      if (ct.length !== KEM_CIPHERTEXT) fail('bad_envelope', 'Malformed recipient');
      fileKey = open(hkdf(kemDecapsulate(mine, ct), salt, `wrap/${slot.id}`), ZERO_NONCE, unb64u(slot.wrap));
      break;
    }
    if (slot.t === 'p' && passphrase) {
      if (slot.N > 1 << 20 || slot.r > 16 || slot.p > 4) fail('bad_envelope', 'Passphrase settings are out of range');
      fileKey = open(scryptKey(passphrase, unb64u(slot.salt), { N: slot.N, r: slot.r, p: slot.p }), ZERO_NONCE, unb64u(slot.wrap));
      break;
    }
  }
  if (!fileKey) fail('not_a_recipient', 'None of your keys can open this');
  return hkdf(fileKey, sha256(headerBytes), 'payload');
};

/** Stream transform: plaintext in, envelope out. */
export const encryptStream = (options) => {
  const { prefix, payloadKey } = buildHeader(options);
  let pending = Buffer.alloc(0);
  let counter = 0;
  let started = false;
  return new Transform({
    transform(data, _enc, done) {
      if (!started) {
        this.push(prefix);
        started = true;
      }
      pending = pending.length ? concat(pending, data) : data;
      // Keep at least one byte back so the final chunk is always sealed as "last".
      while (pending.length > CHUNK) {
        this.push(seal(payloadKey, chunkNonce(counter++, false), pending.subarray(0, CHUNK)));
        pending = pending.subarray(CHUNK);
      }
      done();
    },
    flush(done) {
      if (!started) this.push(prefix);
      this.push(seal(payloadKey, chunkNonce(counter, true), pending));
      done();
    },
  });
};

/** Stream transform: envelope in, plaintext out. Emits an error if anything was changed. */
export const decryptStream = (options) => {
  let pending = Buffer.alloc(0);
  let payloadKey = null;
  let counter = 0;
  const SEALED = CHUNK + TAG;
  return new Transform({
    transform(data, _enc, done) {
      try {
        pending = pending.length ? concat(pending, data) : data;
        if (!payloadKey) {
          if (pending.length < MAGIC.length + 4) return done();
          if (!pending.subarray(0, MAGIC.length).equals(MAGIC)) fail('bad_envelope', 'Not an slpq envelope');
          const length = pending.readUInt32BE(MAGIC.length);
          if (length > MAX_HEADER) fail('bad_envelope', 'Header too large');
          if (pending.length < MAGIC.length + 4 + length) return done();
          payloadKey = openHeader(pending.subarray(MAGIC.length + 4, MAGIC.length + 4 + length), options);
          pending = pending.subarray(MAGIC.length + 4 + length);
        }
        while (pending.length > SEALED) {
          this.push(open(payloadKey, chunkNonce(counter++, false), pending.subarray(0, SEALED)));
          pending = pending.subarray(SEALED);
        }
        done();
      } catch (e) {
        done(e);
      }
    },
    flush(done) {
      try {
        if (!payloadKey) fail('bad_envelope', 'Not an slpq envelope, or it is cut short');
        this.push(open(payloadKey, chunkNonce(counter, true), pending));
        done();
      } catch (e) {
        done(e);
      }
    },
  });
};

/** One-shot forms for small values (vault entries, drop metadata). */
export const encryptBytes = (plaintext, options) => {
  const { prefix, payloadKey } = buildHeader(options);
  const data = buf(plaintext);
  const out = [prefix];
  let counter = 0;
  let offset = 0;
  while (data.length - offset > CHUNK) {
    out.push(seal(payloadKey, chunkNonce(counter++, false), data.subarray(offset, offset + CHUNK)));
    offset += CHUNK;
  }
  out.push(seal(payloadKey, chunkNonce(counter, true), data.subarray(offset)));
  return concat(...out);
};

export const decryptBytes = (envelope, options) => {
  const data = buf(envelope);
  if (data.length < MAGIC.length + 4 || !data.subarray(0, MAGIC.length).equals(MAGIC)) fail('bad_envelope', 'Not an slpq envelope');
  const length = data.readUInt32BE(MAGIC.length);
  if (length > MAX_HEADER || data.length < MAGIC.length + 4 + length) fail('bad_envelope', 'Not an slpq envelope, or it is cut short');
  const payloadKey = openHeader(data.subarray(MAGIC.length + 4, MAGIC.length + 4 + length), options);
  const SEALED = CHUNK + TAG;
  const out = [];
  let counter = 0;
  let offset = MAGIC.length + 4 + length;
  while (data.length - offset > SEALED) {
    out.push(open(payloadKey, chunkNonce(counter++, false), data.subarray(offset, offset + SEALED)));
    offset += SEALED;
  }
  out.push(open(payloadKey, chunkNonce(counter, true), data.subarray(offset)));
  return concat(...out);
};

/** Who an envelope is for, without opening it. */
export const envelopeRecipients = (envelopeStart) => {
  const data = buf(envelopeStart);
  if (data.length < MAGIC.length + 4 || !data.subarray(0, MAGIC.length).equals(MAGIC)) fail('bad_envelope', 'Not an slpq envelope');
  const length = data.readUInt32BE(MAGIC.length);
  if (length > MAX_HEADER || data.length < MAGIC.length + 4 + length) fail('bad_envelope', 'Not an slpq envelope, or it is cut short');
  const header = JSON.parse(data.subarray(MAGIC.length + 4, MAGIC.length + 4 + length).toString('utf8'));
  return header.recipients.map((s) => (s.t === 'x' ? s.id : 'passphrase'));
};
