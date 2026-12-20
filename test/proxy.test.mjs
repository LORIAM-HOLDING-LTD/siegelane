import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import net from 'node:net';
import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { authorityInit, authorityIssue } from '../src/authority.mjs';
import { ecKeyPem, ecSelfSigned, newEcKey } from '../src/classical.mjs';
import { serveProxy, startProxy } from '../src/proxy.mjs';
import { handshake } from '../src/tlsutil.mjs';
import { startDevNetwork } from '../src/devnet.mjs';
import * as client from '../src/client.mjs';
import * as x509 from '../src/x509.mjs';

const dir = mkdtempSync(join(tmpdir(), 'slpq-proxy-'));
const DOMAIN = 'app.example.test';
let upstream;
let proxy;
let sets;

const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

before(async () => {
  upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (d) => chunks.push(d));
    req.on('end', () => {
      res.writeHead(req.url === '/missing' ? 404 : 200, { 'content-type': 'application/json', 'x-app': 'demo', connection: 'keep-alive' });
      res.end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() }));
    });
  });
  upstream.on('upgrade', (req, socket) => {
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n');
    socket.on('data', (d) => socket.write(Buffer.concat([Buffer.from('up:'), d])));
    socket.on('error', () => {});
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  authorityInit(join(dir, 'ca'), { name: 'Test Authority', organization: 'Test' });
  const pq = authorityIssue(join(dir, 'ca'), { names: [DOMAIN] });
  const key = newEcKey();
  sets = [{ key: ecKeyPem(key), cert: ecSelfSigned({ names: [DOMAIN], key }) }, { key: pq.privateKey, cert: pq.certificate + pq.chain }];
  proxy = await startProxy({ routes: [{ domain: DOMAIN, upstream: `127.0.0.1:${upstream.address().port}` }], certificates: sets, listen: '127.0.0.1:0', httpListen: '127.0.0.1:0', admin: '127.0.0.1:0' });
});
after(async () => {
  await proxy.close();
  upstream.close();
});

const get = (options) =>
  new Promise((resolve, reject) => {
    const req = https.request({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, headers: { host: DOMAIN }, rejectUnauthorized: false, agent: false, ...options }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString();
        resolve({ status: res.statusCode, headers: res.headers, text, json: text.startsWith('{') ? JSON.parse(text) : null });
      });
    });
    req.on('error', reject);
    req.end(options.body);
  });

test('proxy: HTTP/1.1 over a post-quantum handshake reaches the application and is marked', async () => {
  const res = await get({ path: '/orders?id=7', method: 'POST', body: 'hello', ecdhCurve: 'X25519MLKEM768:X25519' });
  assert.equal(res.status, 200);
  assert.equal(res.headers['x-app'], 'demo');
  assert.equal(res.json.method, 'POST');
  assert.equal(res.json.url, '/orders?id=7');
  assert.equal(res.json.body, 'hello');
  assert.equal(res.json.headers.host, DOMAIN);
  assert.equal(res.json.headers['x-forwarded-proto'], 'https');
  assert.equal(res.json.headers['x-sl-post-quantum'], '1');
  assert.ok(res.json.headers['x-forwarded-for']);
  const classical = await get({ path: '/', ecdhCurve: 'X25519' });
  assert.equal(classical.json.headers['x-sl-post-quantum'], '0');
  assert.equal((await get({ path: '/missing', ecdhCurve: 'X25519MLKEM768' })).status, 404);
  assert.equal((await get({ path: '/', headers: { host: 'unknown.example.test' } })).status, 421);
});

test('proxy: HTTP/2 works', async () => {
  const session = http2.connect(`https://127.0.0.1:${proxy.ports.https}`, { servername: DOMAIN, rejectUnauthorized: false, ecdhCurve: 'X25519MLKEM768' });
  try {
    const body = await new Promise((resolve, reject) => {
      const stream = session.request({ ':method': 'GET', ':path': '/h2', ':authority': DOMAIN });
      const chunks = [];
      let status;
      stream.on('response', (h) => (status = h[':status']));
      stream.on('data', (d) => chunks.push(d));
      stream.on('end', () => resolve({ status, json: JSON.parse(Buffer.concat(chunks).toString()) }));
      stream.on('error', reject);
      stream.end();
    });
    assert.equal(body.status, 200);
    assert.equal(body.json.url, '/h2');
    assert.equal(body.json.headers['x-sl-post-quantum'], '1');
    assert.equal(session.alpnProtocol, 'h2');
  } finally {
    session.close();
  }
});

test('proxy: the hybrid group wins when the client offers it, and each client gets a certificate it can verify', async () => {
  // A client that lists the hybrid group is moved to it even when it led with a classical key share.
  // (Node reports no classical group when the hybrid one was agreed.)
  for (const groups of ['X25519:X25519MLKEM768', 'X25519MLKEM768:X25519', 'prime256v1:X25519MLKEM768']) {
    const both = await handshake({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, groups });
    assert.equal(both.classicalGroup, null, groups);
  }
  const onlyClassical = await handshake({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, groups: 'X25519' });
  assert.equal(onlyClassical.classicalGroup, 'X25519');
  // A client that understands ML-DSA gets the post-quantum certificate; a browser-like client gets the ECDSA one.
  const modern = await handshake({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, groups: 'X25519MLKEM768', sigalgs: 'mldsa65' });
  assert.deepEqual(x509.parseCertificate(modern.certificate).names, [DOMAIN]);
  const browser = await handshake({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, groups: 'X25519MLKEM768', sigalgs: 'ecdsa_secp256r1_sha256' });
  assert.equal(new X509Certificate(browser.certificate).publicKey.asymmetricKeyType, 'ec');
});

test('proxy: WebSocket-style upgrades pass through', async () => {
  const answer = await new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] }, () => {
      s.write(`GET /socket HTTP/1.1\r\nHost: ${DOMAIN}\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n`);
    });
    let text = '';
    let sent = false;
    s.on('data', (d) => {
      text += d.toString();
      if (text.includes('\r\n\r\n') && !sent) {
        sent = true;
        s.write('ping');
      }
      if (text.includes('up:ping')) {
        s.destroy();
        resolve(text);
      }
    });
    s.on('error', reject);
    setTimeout(() => reject(new Error(`no upgrade answer: ${text}`)), 4000).unref();
  });
  assert.match(answer, /^HTTP\/1\.1 101/);
});

test('proxy: port 80 answers proofs and redirects the rest; stats count post-quantum connections', async () => {
  proxy.challenges.set('/.well-known/acme-challenge/tok', 'tok.thumb');
  const plain = (path, host = DOMAIN) =>
    new Promise((resolve, reject) => {
      http.get({ host: '127.0.0.1', port: proxy.ports.http, path, headers: { host }, agent: false }, (res) => {
        let text = '';
        res.on('data', (d) => (text += d));
        res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location, text }));
      }).on('error', reject);
    });
  assert.deepEqual(await plain('/.well-known/acme-challenge/tok'), { status: 200, location: undefined, text: 'tok.thumb' });
  const redirect = await plain('/a?b=1');
  assert.equal(redirect.status, 301);
  assert.equal(redirect.location, `https://${DOMAIN}/a?b=1`);
  assert.equal((await plain('/', 'other.example.test')).status, 404);

  const stats = await (await fetch(`http://127.0.0.1:${proxy.ports.admin}/stats`)).json();
  assert.ok(stats.connections.postQuantum >= 3, JSON.stringify(stats.connections));
  assert.ok(stats.connections.classical >= 2);
  assert.equal(stats.connections.total, stats.connections.postQuantum + stats.connections.classical + 0);
  assert.ok(stats.requests.postQuantum >= 2);
  assert.ok(stats.routes[DOMAIN].requests >= 3);
  const metrics = await (await fetch(`http://127.0.0.1:${proxy.ports.admin}/metrics`)).text();
  assert.match(metrics, /slproxy_connections_total\{kind="post_quantum"\} \d+/);
});

test('proxy: "require post-quantum" turns classical clients away', async () => {
  const strict = await startProxy({ routes: [{ domain: DOMAIN, upstream: `127.0.0.1:${upstream.address().port}` }], certificates: sets, listen: '127.0.0.1:0', httpListen: null, requirePostQuantum: true });
  try {
    await assert.rejects(handshake({ host: '127.0.0.1', port: strict.ports.https, servername: DOMAIN, groups: 'X25519' }));
    const ok = await handshake({ host: '127.0.0.1', port: strict.ports.https, servername: DOMAIN, groups: 'X25519MLKEM768' });
    assert.equal(ok.protocol, 'TLSv1.3');
    assert.ok(strict.stats.connections.refused >= 1);
    assert.equal(strict.stats.connections.classical, 0);
  } finally {
    await strict.close();
  }
});

test('proxy: certificates can be replaced while running, and a dead application gives 502', async () => {
  const pq2 = authorityIssue(join(dir, 'ca'), { names: [DOMAIN] });
  const before = x509.parseCertificate((await handshake({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, groups: 'X25519MLKEM768', sigalgs: 'mldsa65' })).certificate).serial;
  proxy.setCertificates([sets[0], { key: pq2.privateKey, cert: pq2.certificate + pq2.chain }]);
  const afterSerial = x509.parseCertificate((await handshake({ host: '127.0.0.1', port: proxy.ports.https, servername: DOMAIN, groups: 'X25519MLKEM768', sigalgs: 'mldsa65' })).certificate).serial;
  assert.notEqual(before, afterSerial);
  assert.equal(afterSerial, pq2.parsed.serial);
  const dead = await startProxy({ routes: [{ domain: DOMAIN, upstream: `127.0.0.1:${await freePort()}` }], certificates: sets, listen: '127.0.0.1:0', httpListen: null });
  try {
    const res = await new Promise((resolve, reject) => {
      https.get({ host: '127.0.0.1', port: dead.ports.https, servername: DOMAIN, headers: { host: DOMAIN }, rejectUnauthorized: false, agent: false }, (r) => { r.resume(); r.on('end', () => resolve(r.statusCode)); }).on('error', reject);
    });
    assert.equal(res, 502);
  } finally {
    await dead.close();
  }
});

test('proxy + network: the proxy gets its post-quantum certificate from the validators by itself', async () => {
  const httpPort = await freePort();
  const home = join(dir, 'home');
  const net3 = await startDevNetwork({ count: 3, quorum: 2, challengePort: httpPort });
  client.trustNetwork(home, net3.manifestDocument);
  const events = [];
  const served = await serveProxy({ stateDir: join(dir, 'state'), home, routes: [{ domain: 'shop.example.test', upstream: `127.0.0.1:${upstream.address().port}` }, { domain: 'www.shop.example.test', upstream: `127.0.0.1:${upstream.address().port}` }], classical: 'self', postQuantum: 'network', listen: '127.0.0.1:0', httpListen: `127.0.0.1:${httpPort}`, onEvent: (e) => events.push(e) });
  try {
    assert.deepEqual(events.filter((e) => e.type === 'certificate_failed'), []);
    assert.equal(served.certificates().postQuantum, 'issued');
    assert.equal(served.certificates().browserTrusted, 'self-signed');
    const seen = await client.verifyHost({ manifests: [net3.manifest], host: 'shop.example.test', address: '127.0.0.1', port: served.ports.https });
    assert.equal(seen.postQuantumKeyExchange, true);
    assert.ok(seen.attestedBy.length >= 2);
    assert.deepEqual(seen.names, ['shop.example.test', 'www.shop.example.test']);
    assert.equal(seen.status.revoked, false);
  } finally {
    await served.close();
    await net3.close();
  }
});
