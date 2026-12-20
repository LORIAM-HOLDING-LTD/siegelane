// Runs only when an ACME test server is available:
//   docker run -d -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 -p 127.0.0.1:14000:14000 ghcr.io/letsencrypt/pebble:latest
//   SLPQ_ACME_TEST_DIRECTORY=https://127.0.0.1:14000/dir node --test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createAcme } from '../src/acme.mjs';
import { serveProxy } from '../src/proxy.mjs';
import { handshake } from '../src/tlsutil.mjs';

const directory = process.env.SLPQ_ACME_TEST_DIRECTORY;

test('acme: order a certificate for two names', { skip: !directory }, async () => {
  const published = new Map();
  const acme = await createAcme({ directory, insecure: true, email: 'ops@example.test' });
  const got = await acme.order({ names: ['shop.example.test', 'www.shop.example.test'], publish: (path, content) => published.set(path, content), unpublish: (path) => published.delete(path) });
  const cert = new X509Certificate(got.certificate);
  assert.match(cert.subjectAltName, /DNS:shop\.example\.test/);
  assert.match(cert.subjectAltName, /DNS:www\.shop\.example\.test/);
  assert.equal(cert.publicKey.asymmetricKeyType, 'ec');
  assert.match(got.key, /BEGIN PRIVATE KEY/);
  assert.equal(published.size, 0, 'proofs are removed afterwards');
  assert.ok(got.certificate.split('BEGIN CERTIFICATE').length >= 3, 'the chain is included');
});

test('acme: the proxy gets and serves a browser certificate by itself', { skip: !directory }, async () => {
  const upstream = http.createServer((_q, s) => s.end('ok'));
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const events = [];
  const served = await serveProxy({ stateDir: mkdtempSync(join(tmpdir(), 'slpq-acme-')), routes: [{ domain: 'shop.example.test', upstream: `127.0.0.1:${upstream.address().port}` }], classical: 'acme', acmeDirectory: directory, acmeInsecure: true, postQuantum: 'self', listen: '127.0.0.1:0', httpListen: '127.0.0.1:0', onEvent: (e) => events.push(e) });
  try {
    assert.deepEqual(events.filter((e) => e.type === 'certificate_failed'), []);
    assert.equal(served.certificates().browserTrusted, 'issued');
    const seen = await handshake({ host: '127.0.0.1', port: served.ports.https, servername: 'shop.example.test', groups: 'X25519MLKEM768', sigalgs: 'ecdsa_secp256r1_sha256' });
    const cert = new X509Certificate(seen.certificate);
    assert.match(cert.subjectAltName, /DNS:shop\.example\.test/);
    assert.notEqual(cert.issuer, cert.subject, 'issued by the authority, not self-signed');
  } finally {
    await served.close();
    upstream.close();
  }
});
