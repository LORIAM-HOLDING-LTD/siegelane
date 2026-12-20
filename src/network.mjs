// The SiegeLane Quantum Trust Network: the rules every participant checks.
//
// There is no single certificate authority. A network is a signed list of
// independent validators (the manifest). A certificate is only valid when a
// quorum of them each checked, from their own servers, that the requester
// controls the names, and each signed the certificate body. Those signatures
// (attestations) travel inside the certificate, so anyone can check the quorum
// offline, with nothing but the manifest.
import { isIP } from 'node:net';
import { b64u, base32, buf, canonical, concat, equal, fail, hex, sha256, unb64u, utf8 } from './bytes.mjs';
import * as der from './der.mjs';
import { MLDSA_SIGNATURE, mldsaSign, mldsaVerify } from './keys.mjs';
import { OID, certificatePem, parseCertificate, parseTbs, tbsWithout, verifyCertificateSignature } from './x509.mjs';

export const MAX_NAMES = 20;
const DAY = 86400e3;

export const validatorId = (mldsaPublic) => `slv1${base32(sha256(utf8('slpq/v1/validator'), mldsaPublic)).slice(0, 32)}`;

/** Names the public network will certify: ordinary public DNS names, no wildcards, no addresses. */
export const isPublicName = (input) => {
  const name = String(input).toLowerCase();
  if (name.length > 253 || isIP(name)) return false;
  const labels = name.split('.');
  if (labels.length < 2) return false;
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return false;
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/.test(tld) && !/^xn--[a-z0-9-]+$/.test(tld)) return false;
  return !['local', 'localhost', 'internal', 'test', 'example', 'invalid', 'onion', 'lan', 'home', 'corp', 'arpa'].includes(tld);
};

// ---- manifest ---------------------------------------------------------------

const manifestCore = (m) => ({
  v: 1,
  type: 'slpq-network',
  name: m.name,
  epoch: m.epoch,
  quorum: m.quorum,
  maxDays: m.maxDays,
  created: m.created,
  previous: m.previous ?? null,
  validators: m.validators.map((v) => ({ id: v.id, name: v.name, operator: v.operator, url: v.url, cert: v.cert })),
});

export const manifestHash = (m) => sha256(utf8(canonical(manifestCore(m))));

export const validatorEntry = ({ name, operator, url, rootCert }) => {
  const cert = parseCertificate(rootCert);
  if (!cert.isCA || !verifyCertificateSignature(cert, cert.publicKey)) fail('bad_validator', 'A validator certificate must be a self-signed authority certificate');
  return { id: validatorId(cert.publicKey), name, operator, url: String(url).replace(/\/+$/, ''), cert: buf(rootCert).toString('base64') };
};

export const buildManifest = ({ name, quorum, validators, maxDays = 30, previous = null, now = new Date() }) => {
  const m = { ...manifestCore({ name, epoch: previous ? previous.epoch + 1 : 1, quorum, maxDays, created: now.toISOString(), previous: previous ? hex(manifestHash(previous)) : null, validators }), signatures: [] };
  checkManifestShape(m);
  return m;
};

export const signManifest = (manifest, identity) => {
  const id = validatorId(identity.mldsa.publicKey);
  const sig = b64u(mldsaSign(identity.mldsa.secretKey, 'manifest', manifestHash(manifest)));
  return { ...manifest, signatures: [...manifest.signatures.filter((s) => s.id !== id), { id, sig }] };
};

const checkManifestShape = (m) => {
  if (!m || m.v !== 1 || m.type !== 'slpq-network' || !Array.isArray(m.validators) || !Array.isArray(m.signatures)) fail('bad_manifest', 'Not a network manifest');
  if (typeof m.name !== 'string' || !/^[a-z0-9][a-z0-9.-]{1,62}$/.test(m.name)) fail('bad_manifest', 'Bad network name');
  if (!Number.isInteger(m.epoch) || m.epoch < 1) fail('bad_manifest', 'Bad epoch');
  const n = m.validators.length;
  if (n < 1 || n > 64) fail('bad_manifest', 'A network has 1 to 64 validators');
  // More than half must agree, so two disjoint groups can never both issue.
  if (!Number.isInteger(m.quorum) || m.quorum < Math.floor(n / 2) + 1 || m.quorum > n) fail('bad_manifest', 'The quorum must be more than half of the validators');
  if (!Number.isInteger(m.maxDays) || m.maxDays < 1 || m.maxDays > 90) fail('bad_manifest', 'Certificates may last 1 to 90 days');
  const ids = new Set();
  for (const v of m.validators) {
    const cert = parseCertificate(Buffer.from(v.cert, 'base64'));
    if (!cert.isCA || !verifyCertificateSignature(cert, cert.publicKey)) fail('bad_manifest', `Validator ${v.name} has a bad certificate`);
    if (v.id !== validatorId(cert.publicKey) || ids.has(v.id)) fail('bad_manifest', `Validator ${v.name} has a bad id`);
    if (!/^https?:\/\/[^\s/]+(\/[^\s]*)?$/.test(v.url)) fail('bad_manifest', `Validator ${v.name} has a bad address`);
    ids.add(v.id);
  }
};

/** A parsed manifest with keys ready to use. Does not check signatures: see verifyGenesis / verifyUpdate. */
export const loadManifest = (input) => {
  const m = typeof input === 'string' ? JSON.parse(input) : input;
  checkManifestShape(m);
  const validators = m.validators.map((v) => {
    const cert = parseCertificate(Buffer.from(v.cert, 'base64'));
    return { ...v, certDer: cert.raw, publicKey: cert.publicKey, subjectRaw: cert.subjectRaw, keyHash: sha256(cert.publicKey) };
  });
  return { ...m, validators, hash: manifestHash(m), hashHex: hex(manifestHash(m)) };
};

const signedBy = (manifest, signers) => {
  const hash = manifestHash(manifest);
  const ok = new Set();
  for (const s of manifest.signatures) {
    const v = signers.find((x) => x.id === s.id);
    if (v && typeof s.sig === 'string' && mldsaVerify(v.publicKey, 'manifest', hash, unb64u(s.sig))) ok.add(v.id);
  }
  return ok;
};

/** A first manifest must be signed by every validator in it. You still have to trust its hash. */
export const verifyGenesis = (input) => {
  const m = loadManifest(input);
  if (m.epoch !== 1 || m.previous !== null) fail('bad_manifest', 'Not a first manifest');
  if (signedBy(m, m.validators).size !== m.validators.length) fail('bad_manifest', 'A first manifest must be signed by all its validators');
  return m;
};

/**
 * A new manifest is accepted when a quorum of the previous validators signed
 * it and every newly added validator signed it too (proof it holds its key).
 */
export const verifyUpdate = (previousInput, nextInput) => {
  const prev = previousInput.hash ? previousInput : loadManifest(previousInput);
  const next = loadManifest(nextInput);
  if (next.name !== prev.name || next.epoch !== prev.epoch + 1 || next.previous !== prev.hashHex) fail('bad_manifest', 'This manifest does not follow the one you trust');
  if (signedBy(next, prev.validators).size < prev.quorum) fail('bad_manifest', 'Not enough of the current validators approved this manifest');
  const added = next.validators.filter((v) => !prev.validators.some((p) => p.id === v.id));
  const own = signedBy(next, added);
  if (added.some((v) => !own.has(v.id))) fail('bad_manifest', 'A new validator did not sign the manifest');
  return next;
};

/** PEM bundle of the validators' authority certificates: the trust store for plain TLS clients. */
export const trustBundle = (manifest) => loadManifestOnce(manifest).validators.map((v) => certificatePem(v.certDer)).join('');
const loadManifestOnce = (m) => (m.hash ? m : loadManifest(m));

// ---- attestations -----------------------------------------------------------

const attestMessage = (coreHash, manifestHashBytes, timeSeconds) => {
  const t = Buffer.alloc(8);
  t.writeBigUInt64BE(BigInt(timeSeconds));
  return concat(coreHash, manifestHashBytes, t);
};

/** A validator's signature over a certificate body: "I checked these names for this key". */
export const attest = (identity, manifest, tbsCore, now = new Date()) => {
  const time = Math.floor(now.getTime() / 1000);
  return {
    id: validatorId(identity.mldsa.publicKey),
    time,
    sig: b64u(mldsaSign(identity.mldsa.secretKey, 'attest', attestMessage(sha256(tbsCore), manifest.hash, time))),
  };
};

export const checkAttestation = (manifest, tbsCore, attestation) => {
  const v = manifest.validators.find((x) => x.id === attestation.id);
  if (!v || !Number.isInteger(attestation.time)) return false;
  let sig;
  try {
    sig = unb64u(attestation.sig);
  } catch {
    return false;
  }
  return mldsaVerify(v.publicKey, 'attest', attestMessage(sha256(tbsCore), manifest.hash, attestation.time), sig);
};

/** The certificate extension that carries the attestations. */
export const attestationExtension = (manifest, attestations) => ({
  oid: OID.attestations,
  critical: false,
  value: der.seq(
    der.int(1),
    der.octets(manifest.hash),
    der.seq(
      ...attestations.map((a) => {
        const v = manifest.validators.find((x) => x.id === a.id);
        return der.seq(der.octets(v.keyHash), der.int(a.time), der.octets(unb64u(a.sig)));
      }),
    ),
  ),
});

const readAttestations = (value) => {
  try {
    const [version, hashNode, list] = der.children(der.parse(value));
    if (version.value.length !== 1 || version.value[0] !== 1 || hashNode.value.length !== 32) return null;
    const items = der.children(list).map((item) => {
      const [keyHash, time, sig] = der.children(item);
      if (keyHash.value.length !== 32 || sig.value.length !== MLDSA_SIGNATURE || time.value.length > 6) return null;
      return { keyHash: keyHash.value, time: Number(BigInt(`0x${hex(time.value)}`)), sig: sig.value };
    });
    return items.includes(null) ? null : { manifestHash: hashNode.value, items };
  } catch {
    return null;
  }
};

const nameMatches = (certNames, wanted) => certNames.includes(String(wanted).toLowerCase());

/**
 * Full check of a network certificate. `manifests` are the manifests you trust
 * (the current one and, for a month after a change, the one before).
 * Throws SlpqError; returns what was established.
 */
export const verifyNetworkCertificate = (certInput, { manifests, name, now = new Date() }) => {
  const cert = certInput.tbs ? certInput : parseCertificate(certInput);
  const trusted = (Array.isArray(manifests) ? manifests : [manifests]).map(loadManifestOnce);
  if (cert.isCA) fail('not_a_leaf', 'This is an authority certificate, not a site certificate');
  const ext = cert.extensions.get(OID.attestations);
  const parsed = ext && readAttestations(ext.value);
  if (!parsed) fail('no_attestations', 'This certificate carries no validator attestations: it was not issued by the network');
  const manifest = trusted.find((m) => equal(m.hash, parsed.manifestHash));
  if (!manifest) fail('unknown_network', 'This certificate was issued under a manifest you do not trust');

  const issuer = manifest.validators.find((v) => v.subjectRaw.equals(cert.issuerRaw));
  if (!issuer || !verifyCertificateSignature(cert, issuer.publicKey)) fail('bad_issuer', 'The certificate is not signed by a validator of this network');

  if (now < cert.notBefore) fail('not_yet_valid', 'The certificate is not valid yet');
  if (now > cert.notAfter) fail('expired', `The certificate expired on ${cert.notAfter.toISOString().slice(0, 10)}`);
  if (cert.notAfter - cert.notBefore > manifest.maxDays * DAY + 3600e3) fail('too_long', 'The certificate lasts longer than the network allows');
  if (!cert.names.length || cert.names.length > MAX_NAMES) fail('bad_names', 'The certificate has no names or too many');

  const core = tbsWithout(cert, OID.attestations);
  const coreHash = sha256(core);
  const attestedBy = new Map();
  for (const item of parsed.items) {
    const v = manifest.validators.find((x) => equal(x.keyHash, item.keyHash));
    if (!v || attestedBy.has(v.id)) continue;
    if (mldsaVerify(v.publicKey, 'attest', attestMessage(coreHash, manifest.hash, item.time), item.sig)) attestedBy.set(v.id, v);
  }
  if (attestedBy.size < manifest.quorum) fail('no_quorum', `Only ${attestedBy.size} of the required ${manifest.quorum} validators attested this certificate`);
  if (name !== undefined && !nameMatches(cert.names, name)) fail('wrong_name', `The certificate is for ${cert.names.join(', ')}, not ${name}`);

  return {
    names: cert.names,
    serial: cert.serial,
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
    network: manifest.name,
    epoch: manifest.epoch,
    quorum: manifest.quorum,
    issuer: { id: issuer.id, name: issuer.name, operator: issuer.operator },
    attestedBy: [...attestedBy.values()].map((v) => ({ id: v.id, name: v.name, operator: v.operator })),
    core: hex(coreHash),
    fingerprint: cert.fingerprint,
    manifest,
  };
};

// ---- what a validator checks before it attests ------------------------------

/**
 * Policy check of a certificate body against the request that asked for it.
 * `allowName` is the name rule (isPublicName on a public network).
 */
export const checkBody = (tbsInput, request, manifestInput, { now = new Date(), allowName = isPublicName } = {}) => {
  const manifest = loadManifestOnce(manifestInput);
  const body = parseTbs(tbsInput);
  if (body.isCA) fail('policy', 'The network never issues authority certificates');
  if (!manifest.validators.some((v) => v.subjectRaw.equals(body.issuerRaw))) fail('policy', 'The issuer is not a validator of this network');
  if (!equal(body.publicKey, request.publicKey)) fail('policy', 'The certificate key is not the key that asked');
  const names = [...body.names].sort();
  if (!names.length || names.length > MAX_NAMES) fail('policy', `A certificate covers 1 to ${MAX_NAMES} names`);
  if (new Set(names).size !== names.length || canonical(names) !== canonical([...request.names].sort())) fail('policy', 'The names differ from the names asked for');
  for (const n of names) if (!allowName(n)) fail('policy', `${n} is not a name this network certifies`);
  if (body.subject.commonName !== body.names[0]) fail('policy', 'The subject must be the first name');
  if (Math.abs(body.notBefore - now) > 3600e3) fail('policy', 'The start time is not now');
  if (body.notAfter - body.notBefore > manifest.maxDays * DAY + 3600e3 || body.notAfter <= now) fail('policy', `Certificates last at most ${manifest.maxDays} days`);
  if (Buffer.from(body.serial, 'hex').length < 16) fail('policy', 'The serial number is too short');
  const allowed = [OID.basic, OID.keyUsage, OID.eku, OID.san, OID.ski, OID.aki];
  const present = [...body.extensions.keys()];
  if (present.length !== allowed.length || !allowed.every((o) => present.includes(o))) fail('policy', 'Unexpected certificate extensions');
  if (!body.extensions.get(OID.basic).value.equals(der.seq())) fail('policy', 'Bad basic constraints');
  if (!body.extensions.get(OID.keyUsage).value.equals(der.bits(Buffer.from([0x80]), 7))) fail('policy', 'Bad key usage');
  if (!body.extensions.get(OID.eku).value.equals(der.seq(der.oid(OID.serverAuth), der.oid(OID.clientAuth)))) fail('policy', 'Bad extended key usage');
  return body;
};

// ---- domain control challenge -----------------------------------------------

/** Where the proof goes and what it must say. It is bound to the key, so nobody else can use it. */
export const challengeFor = (spkiHash) => {
  const token = b64u(spkiHash);
  return {
    token,
    path: `/.well-known/slpq-challenge/${token}`,
    content: b64u(sha256(utf8('slpq/v1/challenge'), spkiHash)),
    dnsName: (domain) => `_slpq-challenge.${domain}`,
  };
};

export { certificatePem, hex };
