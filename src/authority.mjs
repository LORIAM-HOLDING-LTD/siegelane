// A private post-quantum authority for one organisation: certificates for
// internal servers, services and AI agents (SLIdentity), used by the mesh and
// by mutual TLS. Unlike the public network there is one root, kept by you.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { b64u, canonical, equal, fail, hex, sha256, unb64u, utf8 } from './bytes.mjs';
import { hybridSign, hybridVerify, identityFromSeed, loadKey, newSeed, parsePublic, saveKey } from './keys.mjs';
import { certificatePem, certificatesFromPem, leafTbs, parseCertificate, privateKeyPem, rootCertificate, signTbs, verifyCertificateSignature } from './x509.mjs';

const AGENT = /^slpq:\/\/[a-z0-9][a-z0-9.-]*\/[a-z0-9][a-z0-9._/-]*$/;

/** The name an identity carries in its certificate, for example slpq://acme/agents/billing-7. */
export const identityUri = (organization, name) => {
  const uri = `slpq://${organization}/${name}`.toLowerCase();
  return AGENT.test(uri) ? uri : fail('bad_name', 'Identity names use a-z, 0-9, dot, dash, underscore and slash');
};

export const authorityInit = (dir, { name, organization, validDays = 3650 }) => {
  if (existsSync(join(dir, 'ca.key'))) fail('exists', `There is already an authority in ${dir}`);
  mkdirSync(dir, { recursive: true });
  const identity = identityFromSeed(newSeed(), 'authority');
  const root = rootCertificate({ commonName: name, organization, mldsa: identity.mldsa, validDays });
  saveKey(join(dir, 'ca.key'), identity);
  writeFileSync(join(dir, 'ca.pem'), certificatePem(root));
  return { dir, fingerprint: parseCertificate(root).fingerprint };
};

const loadAuthority = (dir) => {
  const identity = loadKey(join(dir, 'ca.key'));
  const [root] = certificatesFromPem(readFileSync(join(dir, 'ca.pem'), 'utf8'));
  if (!root) fail('no_authority', `No authority certificate in ${dir}`);
  return { identity, root };
};

/**
 * Issue a certificate. `names` may be DNS names, IP addresses and slpq:// identity names.
 * A new key is made unless `identity` is given. Short lives are the point: default 30 days,
 * `hours` for workloads and agents that should hold a credential only briefly.
 */
export const authorityIssue = (dir, { names, identity = identityFromSeed(newSeed(), 'certificate'), days = 30, hours, now = new Date() }) => {
  const ca = loadAuthority(dir);
  const life = hours ? hours * 3600e3 : days * 86400e3;
  const tbs = leafTbs({ issuerCert: ca.root, publicKey: identity.mldsa.publicKey, names, notBefore: new Date(now.getTime() - 300e3), notAfter: new Date(now.getTime() + life) });
  const cert = signTbs(tbs, ca.identity.mldsa.secretKey);
  return { identity, certificate: certificatePem(cert), chain: certificatePem(ca.root), privateKey: privateKeyPem(identity.mldsaSeed), parsed: parseCertificate(cert) };
};

// What an identity signs about itself: its key id, both public keys and the certificate that names it.
const bundleStatement = (pub, certificate) => {
  const [der] = certificatesFromPem(certificate);
  if (!der) fail('bad_identity', 'The bundle holds no certificate');
  return utf8(canonical({ v: 1, type: 'slpq-identity', id: pub.id, sign: pub.sign, kem: pub.kem, certificate: hex(sha256(der)) }));
};

/**
 * The public part of an identity: its keys, the certificate that names it, and a proof signed by the identity
 * itself that these belong together. The certificate holds only the ML-DSA key; the proof ties the Ed25519 half
 * and the encryption key to it, so nobody can attach their own encryption key to somebody else's certificate.
 */
export const identityBundle = (identity, certificate) => ({ public: identity.public, certificate, proof: b64u(hybridSign(identity, 'identity', bundleStatement(identity.public, certificate))) });

/** Write an issued certificate the way servers expect it. */
export const writeIssued = (dir, issued) => {
  mkdirSync(dir, { recursive: true });
  saveKey(join(dir, 'identity.key'), issued.identity, { overwrite: true });
  writeFileSync(join(dir, 'privkey.pem'), issued.privateKey, { mode: 0o600 });
  writeFileSync(join(dir, 'cert.pem'), issued.certificate);
  writeFileSync(join(dir, 'chain.pem'), issued.chain);
  writeFileSync(join(dir, 'fullchain.pem'), issued.certificate + issued.chain);
  writeFileSync(join(dir, 'identity.json'), `${JSON.stringify(identityBundle(issued.identity, issued.certificate), null, 2)}\n`);
  return dir;
};

/** Check a certificate against your own authority. Returns its names. */
export const verifyPrivateCertificate = (certInput, rootInput, { name, now = new Date() } = {}) => {
  const cert = certInput.tbs ? certInput : parseCertificate(certInput);
  const root = rootInput.tbs ? rootInput : parseCertificate(rootInput);
  if (cert.isCA) fail('not_a_leaf', 'This is an authority certificate');
  if (!cert.issuerRaw.equals(root.subjectRaw) || !verifyCertificateSignature(cert, root.publicKey)) fail('bad_issuer', 'Not issued by this authority');
  if (now < cert.notBefore || now > cert.notAfter) fail('expired', 'The certificate is not valid now');
  if (name !== undefined && !cert.names.includes(name)) fail('wrong_name', `The certificate is for ${cert.names.join(', ')}, not ${name}`);
  return { names: cert.names, serial: cert.serial, notAfter: cert.notAfter, publicKey: cert.publicKey };
};

/**
 * An identity bundle is a public key plus the certificate that names it.
 * Checking it tells you the hybrid signing key really belongs to that name,
 * so signatures made with it (requests, webhooks, files) can be attributed.
 */
export const verifyIdentityBundle = (bundle, rootInput, options = {}) => {
  const pub = parsePublic(bundle.public);
  const [certDer] = certificatesFromPem(bundle.certificate);
  if (!certDer) fail('bad_identity', 'The bundle holds no certificate');
  const info = verifyPrivateCertificate(certDer, rootInput, options);
  if (!equal(info.publicKey, pub.mldsaPublic)) fail('bad_identity', 'The certificate is for another key');
  if (typeof bundle.proof !== 'string' || !hybridVerify(pub.signPublic, 'identity', bundleStatement(pub, bundle.certificate), unb64u(bundle.proof))) fail('bad_identity', 'The bundle does not prove that its keys belong together');
  return { ...pub, names: info.names, notAfter: info.notAfter };
};
