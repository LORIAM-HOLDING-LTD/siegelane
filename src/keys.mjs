// One 32-byte seed is a whole slpq identity. From it we derive:
//   - an ML-DSA-65 key (FIPS 204): X.509 certificates, TLS, attestations
//   - an Ed25519 key: the classical half of hybrid signatures
//   - an X-Wing key (X25519 + ML-KEM-768, FIPS 203): receiving encrypted data
// Hybrid means an attacker has to break both the classical and the post-quantum
// scheme. The seed never leaves the key file.
import { createPrivateKey, createPublicKey, randomBytes, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { dirname } from 'node:path';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { b64u, base32, buf, concat, equal, fail, hkdf, sha256, unb64u, utf8 } from './bytes.mjs';
import { pem, unpem } from './der.mjs';

export const ED_PUBLIC = 32;
export const ED_SIGNATURE = 64;
export const MLDSA_PUBLIC = ml_dsa65.lengths.publicKey; // 1952
export const MLDSA_SIGNATURE = ml_dsa65.lengths.signature; // 3309
export const KEM_PUBLIC = xwing.lengths.publicKey; // 1216
export const KEM_CIPHERTEXT = xwing.lengths.cipherText; // 1120
export const SIGN_PUBLIC = ED_PUBLIC + MLDSA_PUBLIC;
export const SIGNATURE = ED_SIGNATURE + MLDSA_SIGNATURE;

const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const SALT = utf8('slpq/v1');
const NAME = /^[a-z0-9][a-z0-9._-]{0,62}$/;

export const newSeed = () => randomBytes(32);

/** Derive every key of an identity from its seed. Derivation is lazy and cached. */
export const identityFromSeed = (seedInput, name = 'default') => {
  const seed = buf(seedInput);
  if (seed.length !== 32) fail('bad_key', 'An slpq key is exactly 32 bytes');
  if (!NAME.test(name)) fail('bad_name', 'Names use a-z, 0-9, dot, dash and underscore');
  const cache = {};
  const once = (key, make) => (key in cache ? cache[key] : (cache[key] = make()));
  const identity = {
    name,
    seed,
    get mldsaSeed() {
      return once('mldsaSeed', () => hkdf(seed, SALT, 'ml-dsa-65'));
    },
    get mldsa() {
      return once('mldsa', () => {
        const k = ml_dsa65.keygen(identity.mldsaSeed);
        return { publicKey: buf(k.publicKey), secretKey: buf(k.secretKey) };
      });
    },
    get ed() {
      return once('ed', () => {
        const privateKey = createPrivateKey({ key: concat(ED_PKCS8, hkdf(seed, SALT, 'ed25519')), format: 'der', type: 'pkcs8' });
        const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(ED_SPKI.length);
        return { privateKey, publicKey };
      });
    },
    get kem() {
      return once('kem', () => {
        const k = xwing.keygen(hkdf(seed, SALT, 'x-wing'));
        return { publicKey: buf(k.publicKey), secretKey: buf(k.secretKey) };
      });
    },
    get signPublic() {
      return once('signPublic', () => concat(identity.ed.publicKey, identity.mldsa.publicKey));
    },
    get id() {
      return once('id', () => identityId(identity.signPublic, identity.kem.publicKey));
    },
    get public() {
      return once('public', () => ({ v: 1, name, id: identity.id, sign: b64u(identity.signPublic), kem: b64u(identity.kem.publicKey) }));
    },
  };
  return identity;
};

export const identityId = (signPublic, kemPublic) => `sl1${base32(sha256(utf8('slpq/v1/id'), signPublic, kemPublic)).slice(0, 32)}`;

/** Check and normalise a public identity (object, JSON text or one-line form). */
export const parsePublic = (input) => {
  let doc = input;
  if (typeof input === 'string') {
    const text = input.trim();
    if (text.startsWith('slpq1.')) {
      const [, name, sign, kem] = text.split('.');
      doc = { v: 1, name, sign, kem };
    } else {
      try {
        doc = JSON.parse(text);
      } catch {
        fail('bad_public_key', 'Not an slpq public key');
      }
    }
  }
  if (!doc || doc.v !== 1 || typeof doc.sign !== 'string' || typeof doc.kem !== 'string') fail('bad_public_key', 'Not an slpq public key');
  const signPublic = unb64u(doc.sign);
  const kemPublic = unb64u(doc.kem);
  if (signPublic.length !== SIGN_PUBLIC || kemPublic.length !== KEM_PUBLIC) fail('bad_public_key', 'Public key has the wrong size');
  const id = identityId(signPublic, kemPublic);
  if (doc.id && doc.id !== id) fail('bad_public_key', 'Public key id does not match its keys');
  const name = typeof doc.name === 'string' && NAME.test(doc.name) ? doc.name : 'unnamed';
  return { v: 1, name, id, sign: doc.sign, kem: doc.kem, signPublic, kemPublic, mldsaPublic: signPublic.subarray(ED_PUBLIC) };
};

export const publicLine = (pub) => `slpq1.${pub.name}.${pub.sign}.${pub.kem}`;

const framed = (context, message) => concat(utf8(`slpq/v1/${context}`), [0], message);

/** Hybrid signature: Ed25519 and ML-DSA-65 over the same framed message. */
export const hybridSign = (identity, context, message) => {
  const m = framed(context, buf(message));
  return concat(nodeSign(null, m, identity.ed.privateKey), ml_dsa65.sign(m, identity.mldsa.secretKey));
};

/** Both halves must verify. Returns false on any malformed input, never throws. */
export const hybridVerify = (signPublic, context, message, signature) => {
  try {
    const pub = buf(signPublic);
    const sig = buf(signature);
    if (pub.length !== SIGN_PUBLIC || sig.length !== SIGNATURE) return false;
    const m = framed(context, buf(message));
    const edKey = createPublicKey({ key: concat(ED_SPKI, pub.subarray(0, ED_PUBLIC)), format: 'der', type: 'spki' });
    const edOk = nodeVerify(null, m, edKey, sig.subarray(0, ED_SIGNATURE));
    const mlOk = ml_dsa65.verify(sig.subarray(ED_SIGNATURE), m, pub.subarray(ED_PUBLIC));
    return edOk && mlOk;
  } catch {
    return false;
  }
};

/** Plain ML-DSA-65 with a FIPS 204 context string: used where the verifier holds an X.509 key. */
export const mldsaSign = (secretKey, context, message) => buf(ml_dsa65.sign(buf(message), secretKey, { context: utf8(`slpq/v1/${context}`) }));
export const mldsaVerify = (publicKey, context, message, signature) => {
  try {
    if (buf(publicKey).length !== MLDSA_PUBLIC || buf(signature).length !== MLDSA_SIGNATURE) return false;
    return ml_dsa65.verify(buf(signature), buf(message), buf(publicKey), { context: utf8(`slpq/v1/${context}`) });
  } catch {
    return false;
  }
};

/** Raw ML-DSA-65 with an empty context: what X.509 and TLS use. */
export const mldsaSignRaw = (secretKey, message) => buf(ml_dsa65.sign(buf(message), secretKey));
export const mldsaVerifyRaw = (publicKey, message, signature) => {
  try {
    if (buf(publicKey).length !== MLDSA_PUBLIC || buf(signature).length !== MLDSA_SIGNATURE) return false;
    return ml_dsa65.verify(buf(signature), buf(message), buf(publicKey));
  } catch {
    return false;
  }
};

export const kemEncapsulate = (kemPublic) => {
  const r = xwing.encapsulate(buf(kemPublic));
  return { ciphertext: buf(r.cipherText), secret: buf(r.sharedSecret) };
};
export const kemDecapsulate = (identity, ciphertext) => buf(xwing.decapsulate(buf(ciphertext), identity.kem.secretKey));

const KEY_LABEL = 'SLPQ PRIVATE KEY';

export const keyToPem = (identity) => `${pem(KEY_LABEL, concat([1], identity.seed))}name: ${identity.name}\nid: ${identity.id}\n`;

export const keyFromPem = (text, fallbackName = 'default') => {
  const [der] = unpem(text, KEY_LABEL);
  if (!der || der.length !== 33 || der[0] !== 1) fail('bad_key', 'Not an slpq private key file');
  const m = /^name: ([a-z0-9._-]+)$/m.exec(String(text));
  return identityFromSeed(der.subarray(1), m ? m[1] : fallbackName);
};

export const saveKey = (path, identity, { overwrite = false } = {}) => {
  if (!overwrite && existsSync(path)) fail('exists', `${path} already exists; refusing to overwrite a key`);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, keyToPem(identity), { mode: 0o600 });
};

export const loadKey = (path) => {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    fail('no_key', `No key file at ${path}`);
  }
  return keyFromPem(text);
};

export const loadPublic = (pathOrText) => {
  if (typeof pathOrText === 'string' && !pathOrText.trim().startsWith('{') && !pathOrText.startsWith('slpq1.')) {
    let text;
    try {
      text = readFileSync(pathOrText, 'utf8');
    } catch {
      fail('no_public_key', `No public key file at ${pathOrText}`);
    }
    return parsePublic(text);
  }
  return parsePublic(pathOrText);
};

export { equal };
