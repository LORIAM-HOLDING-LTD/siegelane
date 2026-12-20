// X.509 certificates, requests and private keys with ML-DSA-65 (RFC 9881).
// The certificates are ordinary X.509 v3: OpenSSL 3.5 and anything built on it
// (Node 22.20+, curl, nginx, HAProxy) verifies them and uses them in TLS 1.3.
import { randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import { buf, concat, fail, hex, sha256 } from './bytes.mjs';
import * as der from './der.mjs';
import { MLDSA_PUBLIC, MLDSA_SIGNATURE, mldsaSignRaw, mldsaVerifyRaw } from './keys.mjs';

export const OID = {
  mldsa65: '2.16.840.1.101.3.4.3.18',
  cn: '2.5.4.3',
  org: '2.5.4.10',
  san: '2.5.29.17',
  basic: '2.5.29.19',
  keyUsage: '2.5.29.15',
  eku: '2.5.29.37',
  ski: '2.5.29.14',
  aki: '2.5.29.35',
  serverAuth: '1.3.6.1.5.5.7.3.1',
  clientAuth: '1.3.6.1.5.5.7.3.2',
  extensionRequest: '1.2.840.113549.1.9.14',
  // SiegeLane arc: a UUID-based OID (ITU-T X.667), so it needs no registry.
  // .1 = validator attestations carried inside a certificate.
  attestations: `2.25.${BigInt('0x7b1e5c1a93f44d2e8a6b5d0c2f9e4a17')}.1`,
};

const ALG = der.seq(der.oid(OID.mldsa65));

export const name = (commonName, organization) => {
  const parts = [];
  if (organization) parts.push(der.set(der.seq(der.oid(OID.org), der.utf8String(organization))));
  parts.push(der.set(der.seq(der.oid(OID.cn), der.utf8String(commonName))));
  return der.seq(...parts);
};

export const spki = (publicKey) => {
  if (buf(publicKey).length !== MLDSA_PUBLIC) fail('bad_public_key', 'Not an ML-DSA-65 public key');
  return der.seq(ALG, der.bits(buf(publicKey)));
};

/** PKCS#8 private key in the seed form of RFC 9881: the 32-byte seed is the key. */
export const privateKeyPem = (mldsaSeed) => der.pem('PRIVATE KEY', der.seq(der.int(0), ALG, der.octets(der.ctx(0, buf(mldsaSeed), true))));

const ipBytes = (text) => {
  if (isIP(text) === 4) return Buffer.from(text.split('.').map(Number));
  const [head, tail = ''] = text.split('::');
  const expand = (part) => (part ? part.split(':') : []);
  const a = expand(head);
  const b = text.includes('::') ? expand(tail) : [];
  const groups = [...a, ...Array(8 - a.length - b.length).fill('0'), ...b];
  return Buffer.concat(groups.map((g) => Buffer.from(g.padStart(4, '0'), 'hex')));
};

const extension = (oid, critical, value) => der.seq(der.oid(oid), ...(critical ? [der.bool(true)] : []), der.octets(value));

/** Subject alternative names from plain strings: DNS names, IP addresses and URIs. */
export const sanExtension = (names) => {
  const items = names.map((n) => {
    if (isIP(n)) return der.ctx(7, ipBytes(n), true);
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(n)) return der.ctx(6, Buffer.from(n, 'latin1'), true);
    return der.ctx(2, Buffer.from(n.toLowerCase(), 'latin1'), true);
  });
  return { oid: OID.san, critical: false, value: der.seq(...items) };
};

const KEY_USAGE = {
  leaf: Buffer.from([0x07, 0x80]), // digitalSignature
  ca: Buffer.from([0x01, 0x06]), // keyCertSign, cRLSign
};

export const keyId = (publicKey) => sha256(buf(publicKey)).subarray(0, 20);

export const buildTbs = ({ serial, issuer, subject, notBefore, notAfter, publicKey, extensions }) =>
  der.seq(
    der.ctx(0, der.int(2)),
    der.int(serial),
    ALG,
    issuer,
    der.seq(der.time(notBefore), der.time(notAfter)),
    subject,
    spki(publicKey),
    der.ctx(3, der.seq(...extensions.map((e) => extension(e.oid, e.critical, e.value)))),
  );

export const signTbs = (tbs, issuerSecretKey) => der.seq(tbs, ALG, der.bits(mldsaSignRaw(issuerSecretKey, tbs)));

/** A positive 16-byte random serial number. */
export const newSerial = () => {
  const s = randomBytes(16);
  s[0] = (s[0] & 0x7f) | 0x40;
  return s;
};

const days = (n) => n * 86400e3;

/** Self-signed authority certificate for a key that will sign other certificates. */
export const rootCertificate = ({ commonName, organization, mldsa, validDays = 3650, now = new Date() }) => {
  const dn = name(commonName, organization);
  const tbs = buildTbs({
    serial: newSerial(),
    issuer: dn,
    subject: dn,
    notBefore: new Date(now.getTime() - 300e3),
    notAfter: new Date(now.getTime() + days(validDays)),
    publicKey: mldsa.publicKey,
    extensions: [
      { oid: OID.basic, critical: true, value: der.seq(der.bool(true), der.int(0)) },
      { oid: OID.keyUsage, critical: true, value: der.bits(KEY_USAGE.ca.subarray(1), KEY_USAGE.ca[0]) },
      { oid: OID.ski, critical: false, value: der.octets(keyId(mldsa.publicKey)) },
    ],
  });
  return signTbs(tbs, mldsa.secretKey);
};

/** A certificate that vouches only for itself: for pinned peers (tunnels), where no authority is involved. */
export const selfSignedLeaf = ({ commonName, names = [commonName], mldsa, validDays = 365, now = new Date() }) => {
  const dn = name(commonName);
  const tbs = buildTbs({
    serial: newSerial(),
    issuer: dn,
    subject: dn,
    notBefore: new Date(now.getTime() - 300e3),
    notAfter: new Date(now.getTime() + days(validDays)),
    publicKey: mldsa.publicKey,
    extensions: [
      { oid: OID.basic, critical: true, value: der.seq() },
      { oid: OID.keyUsage, critical: true, value: der.bits(KEY_USAGE.leaf.subarray(1), KEY_USAGE.leaf[0]) },
      { oid: OID.eku, critical: false, value: der.seq(der.oid(OID.serverAuth), der.oid(OID.clientAuth)) },
      sanExtension(names),
    ],
  });
  return signTbs(tbs, mldsa.secretKey);
};

/** The unsigned body of an end-entity certificate. `extra` adds extensions (for example attestations). */
export const leafTbs = ({ issuerCert, publicKey, names, commonName, validDays = 30, now = new Date(), serial = newSerial(), extra = [], notBefore, notAfter }) => {
  const issuer = parseCertificate(issuerCert);
  if (!names?.length) fail('no_names', 'A certificate needs at least one name');
  return buildTbs({
    serial,
    issuer: issuer.subjectRaw,
    subject: name(commonName ?? names[0]),
    notBefore: notBefore ?? new Date(now.getTime() - 300e3),
    notAfter: notAfter ?? new Date(now.getTime() + days(validDays)),
    publicKey,
    extensions: [
      { oid: OID.basic, critical: true, value: der.seq() },
      { oid: OID.keyUsage, critical: true, value: der.bits(KEY_USAGE.leaf.subarray(1), KEY_USAGE.leaf[0]) },
      { oid: OID.eku, critical: false, value: der.seq(der.oid(OID.serverAuth), der.oid(OID.clientAuth)) },
      sanExtension(names),
      { oid: OID.ski, critical: false, value: der.octets(keyId(publicKey)) },
      { oid: OID.aki, critical: false, value: der.seq(der.ctx(0, keyId(issuer.publicKey), true)) },
      ...extra,
    ],
  });
};

const parseName = (node) => {
  const out = {};
  for (const rdn of der.children(node)) {
    for (const atv of der.children(rdn)) {
      const [type, value] = der.children(atv);
      const key = der.oidText(type);
      if (key === OID.cn) out.commonName = value.value.toString('utf8');
      if (key === OID.org) out.organization = value.value.toString('utf8');
    }
  }
  return out;
};

const ipText = (b) => (b.length === 4 ? [...b].join('.') : b.toString('hex').match(/.{4}/g).join(':'));

const parseSan = (value) => {
  const names = [];
  for (const item of der.children(der.parse(value))) {
    if (item.tag === 0x82) names.push(item.value.toString('latin1').toLowerCase());
    else if (item.tag === 0x86) names.push(item.value.toString('latin1'));
    else if (item.tag === 0x87) names.push(ipText(item.value));
  }
  return names;
};

const parseExtensions = (listNode) => {
  const map = new Map();
  for (const ext of der.children(listNode)) {
    const parts = der.children(ext);
    const key = der.oidText(parts[0]);
    const critical = parts.length === 3 && parts[1].tag === 0x01 && parts[1].value[0] !== 0;
    const value = parts[parts.length - 1];
    if (value.tag !== 0x04) fail('bad_certificate', 'Malformed extension');
    if (map.has(key)) fail('bad_certificate', 'Duplicate extension');
    map.set(key, { critical, value: value.value, raw: ext.raw });
  }
  return map;
};

const readSpki = (node) => {
  const [alg, key] = der.children(node);
  const algParts = der.children(alg);
  if (der.oidText(algParts[0]) !== OID.mldsa65 || algParts.length !== 1) fail('unsupported_key', 'Only ML-DSA-65 keys are supported');
  if (key.tag !== 0x03 || key.value[0] !== 0 || key.value.length !== MLDSA_PUBLIC + 1) fail('bad_public_key', 'Malformed ML-DSA-65 public key');
  return key.value.subarray(1);
};

const readSignature = (algNode, sigNode) => {
  const algParts = der.children(algNode);
  if (der.oidText(algParts[0]) !== OID.mldsa65 || algParts.length !== 1) fail('unsupported_signature', 'Only ML-DSA-65 signatures are supported');
  if (sigNode.tag !== 0x03 || sigNode.value[0] !== 0 || sigNode.value.length !== MLDSA_SIGNATURE + 1) fail('bad_signature', 'Malformed ML-DSA-65 signature');
  return sigNode.value.subarray(1);
};

/** Parse the unsigned body of a certificate (what validators are asked to attest). */
export const parseTbs = (input) => {
  let tbsNode;
  try {
    tbsNode = der.parse(buf(input));
  } catch (e) {
    fail('bad_certificate', `Not a certificate body: ${e.message}`);
  }
  return readTbs(tbsNode);
};

const readTbs = (tbsNode) => {
  let f;
  try {
    f = der.children(tbsNode);
  } catch (e) {
    fail('bad_certificate', `Not a certificate: ${e.message}`);
  }
  if (tbsNode.tag !== 0x30 || f.length !== 8 || f[0].tag !== 0xa0 || f[7].tag !== 0xa3) fail('bad_certificate', 'Only X.509 v3 certificates with extensions are supported');
  if (!f[0].value.equals(der.int(2)) || f[1].tag !== 0x02) fail('bad_certificate', 'Only X.509 v3 certificates are supported');
  const algParts = der.children(f[2]);
  if (der.oidText(algParts[0]) !== OID.mldsa65 || algParts.length !== 1) fail('unsupported_signature', 'Only ML-DSA-65 signatures are supported');
  const [nb, na] = der.children(f[4]);
  const extensions = parseExtensions(der.children(f[7])[0]);
  const basic = extensions.get(OID.basic);
  const isCA = basic ? der.children(der.parse(basic.value)).some((n) => n.tag === 0x01 && n.value[0] !== 0) : false;
  const san = extensions.get(OID.san);
  return {
    tbs: tbsNode.raw,
    tbsFields: f,
    serial: hex(f[1].value),
    issuerRaw: f[3].raw,
    issuer: parseName(f[3]),
    subjectRaw: f[5].raw,
    subject: parseName(f[5]),
    notBefore: der.readTime(nb),
    notAfter: der.readTime(na),
    spkiRaw: f[6].raw,
    publicKey: readSpki(f[6]),
    extensions,
    names: san ? parseSan(san.value) : [],
    isCA,
  };
};

/** Parse a DER certificate. Throws SlpqError on anything unexpected. */
export const parseCertificate = (input) => {
  const raw = buf(input);
  let top;
  try {
    top = der.children(der.parse(raw));
  } catch (e) {
    fail('bad_certificate', `Not a certificate: ${e.message}`);
  }
  if (top.length !== 3) fail('bad_certificate', 'Not a certificate');
  const [tbsNode, algNode, sigNode] = top;
  const body = readTbs(tbsNode);
  const signature = readSignature(algNode, sigNode);
  if (!body.tbsFields[2].raw.equals(algNode.raw)) fail('bad_certificate', 'Signature algorithm mismatch');
  return { raw, ...body, signature, fingerprint: hex(sha256(raw)) };
};

/** The certificate body with one extension removed: what validators attest to. */
export const tbsWithout = (cert, oid) => {
  const f = cert.tbsFields;
  const kept = [...cert.extensions].filter(([key]) => key !== oid).map(([, e]) => e.raw);
  return der.seq(...f.slice(0, 7).map((n) => n.raw), der.ctx(3, der.seq(...kept)));
};

export const verifyCertificateSignature = (cert, issuerPublicKey) => mldsaVerifyRaw(issuerPublicKey, cert.tbs, cert.signature);

export const certificatePem = (certDer) => der.pem('CERTIFICATE', buf(certDer));
export const certificatesFromPem = (text) => der.unpem(text, 'CERTIFICATE');

/** PKCS#10 request: proves the requester holds the private key for the names asked. */
export const buildRequest = ({ names, mldsa }) => {
  if (!names?.length) fail('no_names', 'A request needs at least one name');
  const san = sanExtension(names);
  const info = der.seq(
    der.int(0),
    name(names[0]),
    spki(mldsa.publicKey),
    der.ctx(0, der.seq(der.oid(OID.extensionRequest), der.set(der.seq(extension(san.oid, false, san.value))))),
  );
  return der.seq(info, ALG, der.bits(mldsaSignRaw(mldsa.secretKey, info)));
};

/** Parse a request and check its self-signature (proof of possession). */
export const parseRequest = (input) => {
  let top;
  try {
    top = der.children(der.parse(buf(input)));
  } catch (e) {
    fail('bad_request', `Not a certificate request: ${e.message}`);
  }
  if (top.length !== 3) fail('bad_request', 'Not a certificate request');
  const [infoNode, algNode, sigNode] = top;
  const f = der.children(infoNode);
  if (f.length !== 4 || f[3].tag !== 0xa0) fail('bad_request', 'Malformed certificate request');
  const publicKey = readSpki(f[2]);
  const signature = readSignature(algNode, sigNode);
  if (!mldsaVerifyRaw(publicKey, infoNode.raw, signature)) fail('bad_request', 'The request is not signed by its own key');
  let names = [];
  for (const attr of der.children(f[3])) {
    const [type, values] = der.children(attr);
    if (der.oidText(type) !== OID.extensionRequest) continue;
    const exts = parseExtensions(der.children(values)[0]);
    if (exts.has(OID.san)) names = parseSan(exts.get(OID.san).value);
  }
  if (!names.length) fail('bad_request', 'The request names nothing');
  return { publicKey, names, spkiHash: sha256(f[2].raw) };
};

export const requestPem = (reqDer) => der.pem('CERTIFICATE REQUEST', buf(reqDer));
export { concat };
