// SLSign: detached hybrid signatures (Ed25519 + ML-DSA-65) for files, releases
// and container image digests. The signature is a small JSON file next to the
// artifact. Verifying needs the signer's public key or id from a trusted place.
import { createHash } from 'node:crypto';
import { createReadStream, statSync } from 'node:fs';
import { basename } from 'node:path';
import { b64u, canonical, fail, SlpqError, unb64u, utf8 } from './bytes.mjs';
import { hybridSign, hybridVerify, parsePublic } from './keys.mjs';

const ALG = 'ed25519+ml-dsa-65';

export const digestFile = (path) =>
  new Promise((resolve, reject) => {
    const hash = createHash('sha512');
    let size = 0;
    createReadStream(path)
      .on('data', (d) => {
        hash.update(d);
        size += d.length;
      })
      .on('error', () => reject(new SlpqError('no_file', `Cannot read ${path}`)))
      .on('end', () => resolve({ digest: hash.digest('hex'), size }));
  });

const statement = (doc) => utf8(canonical({ v: 1, type: 'slpq-signature', alg: doc.alg, hash: doc.hash, digest: doc.digest, size: doc.size, name: doc.name, time: doc.time, signer: doc.signer.id }));

/** Sign a digest you computed elsewhere (for example a container image "sha256:..."). */
export const signDigest = (identity, { hash, digest, size, name, now = new Date() }) => {
  if (!/^(sha256|sha384|sha512)$/.test(hash) || !/^[0-9a-f]+$/.test(digest) || digest.length !== { sha256: 64, sha384: 96, sha512: 128 }[hash]) {
    fail('bad_digest', 'Digest must be lower-case hex of sha256, sha384 or sha512');
  }
  const doc = { v: 1, type: 'slpq-signature', alg: ALG, hash, digest, size, name, time: now.toISOString(), signer: identity.public };
  doc.sig = b64u(hybridSign(identity, 'sign', statement(doc)));
  return doc;
};

export const signFile = async (identity, path, options = {}) => {
  const { digest, size } = await digestFile(path);
  return signDigest(identity, { hash: 'sha512', digest, size, name: basename(path), now: options.now });
};

export const signBytes = (identity, bytes, options = {}) => {
  const data = Buffer.from(bytes);
  return signDigest(identity, { hash: 'sha512', digest: createHash('sha512').update(data).digest('hex'), size: data.length, name: options.name, now: options.now });
};

const checkDoc = (doc, trusted) => {
  if (!doc || doc.v !== 1 || doc.type !== 'slpq-signature' || doc.alg !== ALG) fail('bad_signature_file', 'Not an slpq signature file');
  const signer = parsePublic(doc.signer);
  const allowed = (trusted ?? []).map((t) => (typeof t === 'string' && /^sl1[a-z2-7]{32}$/.test(t) ? t : parsePublic(t).id));
  if (!allowed.length) fail('no_trusted_signer', 'Say whose signature you expect: a public key file or a key id');
  if (!allowed.includes(signer.id)) fail('untrusted_signer', `Signed by ${signer.id} (${signer.name}), which is not a signer you named`);
  if (!hybridVerify(signer.signPublic, 'sign', statement({ ...doc, signer }), unb64u(doc.sig))) fail('bad_signature', 'The signature does not match');
  return signer;
};

/** Verify a signature document against a known digest. Throws SlpqError if anything is off. */
export const verifyDigest = (doc, { hash, digest }, trusted) => {
  const signer = checkDoc(doc, trusted);
  if (doc.hash !== hash || doc.digest !== digest) fail('digest_mismatch', 'The content is not what was signed');
  return { signer: { id: signer.id, name: signer.name }, time: doc.time, name: doc.name };
};

export const verifyFile = async (path, doc, trusted) => {
  const signer = checkDoc(doc, trusted);
  if (doc.hash !== 'sha512') fail('bad_signature_file', 'File signatures use sha512');
  const { digest, size } = await digestFile(path);
  if (digest !== doc.digest || size !== doc.size) fail('digest_mismatch', `${basename(path)} is not the file that was signed`);
  return { signer: { id: signer.id, name: signer.name }, time: doc.time, name: doc.name };
};

export const verifyBytes = (bytes, doc, trusted) => {
  const data = Buffer.from(bytes);
  return verifyDigest(doc, { hash: 'sha512', digest: createHash('sha512').update(data).digest('hex') }, trusted);
};

export const fileSize = (path) => statSync(path).size;
