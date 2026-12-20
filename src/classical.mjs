// Classical (ECDSA P-256) certificates. Browsers cannot verify post-quantum
// certificates yet, so the proxy serves two certificates side by side: this
// kind for browsers and an ML-DSA one for clients that understand it. The key
// exchange is post-quantum for both.
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import * as der from './der.mjs';
import { name, newSerial, sanExtension } from './x509.mjs';

const ECDSA_SHA256 = der.seq(der.oid('1.2.840.10045.4.3.2'));
const ext = (oid, critical, value) => der.seq(der.oid(oid), ...(critical ? [der.bool(true)] : []), der.octets(value));

export const newEcKey = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
export const ecKeyPem = (key) => key.export({ type: 'pkcs8', format: 'pem' });
export const ecKeyFromPem = (pem) => createPrivateKey(pem);
const spki = (key) => createPublicKey(key).export({ type: 'spki', format: 'der' });

/** For local use and first start only: browsers will warn about it. */
export const ecSelfSigned = ({ names, key, validDays = 30, now = new Date() }) => {
  const dn = name(names[0]);
  const san = sanExtension(names);
  const tbs = der.seq(
    der.ctx(0, der.int(2)),
    der.int(newSerial()),
    ECDSA_SHA256,
    dn,
    der.seq(der.time(new Date(now.getTime() - 300e3)), der.time(new Date(now.getTime() + validDays * 86400e3))),
    dn,
    spki(key),
    der.ctx(3, der.seq(ext('2.5.29.19', true, der.seq()), ext('2.5.29.15', true, der.bits(Buffer.from([0x80]), 7)), ext(san.oid, false, san.value))),
  );
  return der.pem('CERTIFICATE', der.seq(tbs, ECDSA_SHA256, der.bits(sign('sha256', tbs, key))));
};

/** PKCS#10 request for an ECDSA key: what an ACME authority (Let's Encrypt) signs. */
export const ecRequest = ({ names, key }) => {
  const san = sanExtension(names);
  const info = der.seq(der.int(0), name(names[0]), spki(key), der.ctx(0, der.seq(der.oid('1.2.840.113549.1.9.14'), der.set(der.seq(ext(san.oid, false, san.value))))));
  return der.seq(info, ECDSA_SHA256, der.bits(sign('sha256', info, key)));
};
