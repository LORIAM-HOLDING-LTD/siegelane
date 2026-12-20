import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { identityFromSeed, newSeed } from '../src/keys.mjs';
import { dropReceive, dropSend, dropServe } from '../src/drop.mjs';
import { auditPath, auditReport, checkHost, checkSsh, toCbom } from '../src/audit.mjs';
import { ecKeyPem, ecSelfSigned, newEcKey } from '../src/classical.mjs';
import { authorityInit, authorityIssue } from '../src/authority.mjs';
import { PQ_PREFERRED } from '../src/tlsutil.mjs';

const code = (c) => (e) => e.code === c;
const dir = mkdtempSync(join(tmpdir(), 'slpq-tools-'));

test('drop: link and public-key delivery, one download, relay sees only ciphertext', async () => {
  const store = join(dir, 'relay');
  const relay = await dropServe({ dir: store, port: 0, maxBytes: 400000 });
  const base = `http://127.0.0.1:${relay.port}`;
  try {
    const file = join(dir, 'contract final.pdf');
    const content = Buffer.concat([Buffer.from('TOP-SECRET-MARKER '), randomBytes(150000)]);
    writeFileSync(file, content);

    const sent = await dropSend({ file, relay: base });
    assert.match(sent.link, /^http:\/\/127\.0\.0\.1:\d+\/d\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/);
    const stored = readdirSync(store).filter((f) => f.endsWith('.bin'));
    assert.equal(stored.length, 1);
    const onDisk = readFileSync(join(store, stored[0]));
    assert.ok(!onDisk.includes('TOP-SECRET-MARKER') && !onDisk.includes('contract'), 'the relay holds no plaintext and no file name');
    const got = await dropReceive({ link: sent.link, outDir: join(dir, 'in') });
    assert.equal(got.name, 'contract final.pdf');
    assert.ok(readFileSync(got.file).equals(content));
    await assert.rejects(dropReceive({ link: sent.link, outDir: join(dir, 'in') }), code('gone'));

    // Wrong secret in the link: nothing is written.
    const again = await dropSend({ file, relay: base, downloads: 2 });
    const wrong = `${again.link.split('#')[0]}#${Buffer.from(randomBytes(32)).toString('base64url')}`;
    await assert.rejects(dropReceive({ link: wrong, outDir: join(dir, 'wrong') }), code('not_a_recipient'));
    assert.deepEqual(readdirSync(join(dir, 'wrong')), []);
    const second = await dropReceive({ link: again.link, outDir: join(dir, 'in') });
    assert.equal(second.name, '1-contract final.pdf');

    // To a person's public key: the link alone is useless.
    const bob = identityFromSeed(newSeed(), 'bob');
    const forBob = await dropSend({ file, relay: base, to: [bob.public] });
    assert.ok(!forBob.link.includes('#'));
    await assert.rejects(dropReceive({ link: forBob.link, outDir: join(dir, 'x') }), code('no_key'));
    const bobGot = await dropReceive({ link: forBob.link, identity: bob, outDir: join(dir, 'bob') });
    assert.ok(readFileSync(bobGot.file).equals(content));

    const big = join(dir, 'big.bin');
    writeFileSync(big, randomBytes(500000));
    await assert.rejects(dropSend({ file: big, relay: base }));
    await assert.rejects(dropReceive({ link: `${base}/d/nope`, outDir: dir }), code('bad_link'));
  } finally {
    await relay.close();
  }
});

test('drop: the upload limit counts each sender, also behind a proxy', async () => {
  const upload = (port, forwarded) => fetch(`http://127.0.0.1:${port}/d`, { method: 'POST', headers: forwarded ? { 'x-forwarded-for': forwarded } : {}, body: 'x' }).then((r) => r.status);
  const direct = await dropServe({ dir: join(dir, 'relay-direct'), port: 0, perAddressPerHour: 2 });
  const proxied = await dropServe({ dir: join(dir, 'relay-proxied'), port: 0, perAddressPerHour: 2, behindProxy: true });
  try {
    // Without a proxy the header is ignored: a sender cannot talk their way past the limit.
    assert.deepEqual([await upload(direct.port, '203.0.113.1'), await upload(direct.port, '203.0.113.2'), await upload(direct.port, '203.0.113.3')], [201, 201, 429]);
    // Behind a proxy, each sender has their own count, and only the entry the proxy added is believed.
    assert.deepEqual([await upload(proxied.port, '203.0.113.1'), await upload(proxied.port, '203.0.113.1'), await upload(proxied.port, '203.0.113.1')], [201, 201, 429]);
    assert.equal(await upload(proxied.port, '203.0.113.2'), 201);
    assert.equal(await upload(proxied.port, '198.51.100.9, 203.0.113.1'), 429);
  } finally {
    await direct.close();
    await proxied.close();
  }
});

test('check: a hybrid server is post-quantum, a classical one is told what to change', async () => {
  const key = newEcKey();
  const cert = ecSelfSigned({ names: ['localhost'], key });
  const start = (options) =>
    new Promise((resolve) => {
      const s = tls.createServer({ key: ecKeyPem(key), cert, ...options }, (c) => c.end());
      s.on('tlsClientError', () => {});
      s.listen(0, '127.0.0.1', () => resolve(s));
    });
  const hybrid = await start({ minVersion: 'TLSv1.3', ecdhCurve: PQ_PREFERRED });
  const classical = await start({ minVersion: 'TLSv1.2', ecdhCurve: 'X25519:prime256v1' });
  const old = await start({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ecdhCurve: 'prime256v1' });
  authorityInit(join(dir, 'ca'), { name: 'T', organization: 'T' });
  const pq = authorityIssue(join(dir, 'ca'), { names: ['localhost'] });
  const full = await new Promise((resolve) => {
    const s = tls.createServer({ key: pq.privateKey, cert: pq.certificate, minVersion: 'TLSv1.3', ecdhCurve: PQ_PREFERRED }, (c) => c.end());
    s.listen(0, '127.0.0.1', () => resolve(s));
  });
  try {
    const a = await checkHost('localhost', { address: '127.0.0.1', port: hybrid.address().port });
    assert.equal(a.grade, 'post_quantum');
    assert.equal(a.postQuantumKeyExchange, true);
    assert.equal(a.certificate.key, 'ECDSA prime256v1');
    assert.deepEqual(a.legacyProtocols, []);
    const b = await checkHost('localhost', { address: '127.0.0.1', port: classical.address().port });
    assert.equal(b.grade, 'tls13');
    assert.deepEqual(b.legacyProtocols, ['TLSv1.2']);
    assert.ok(b.findings.some((f) => f.severity === 'migrate' && /X25519MLKEM768/.test(f.fix)));
    const c = await checkHost('localhost', { address: '127.0.0.1', port: old.address().port });
    assert.equal(c.grade, 'tls12');
    assert.ok(c.findings.some((f) => f.severity === 'fix-now'));
    const d = await checkHost('localhost', { address: '127.0.0.1', port: full.address().port });
    assert.equal(d.postQuantumCertificate, true);
    assert.equal(d.certificate.key, 'ML-DSA-65');
    const closedPort = hybrid.address().port;
    hybrid.close();
    const e = await checkHost('localhost', { address: '127.0.0.1', port: closedPort });
    assert.equal(e.grade, 'no_tls');
    assert.ok(e.error);
    const report = auditReport({ hosts: [a, b, c] });
    assert.match(report, /\| localhost:\d+ \| TLS \| Yes \|/);
    assert.match(report, /\*\*Fix now\*\*/);
  } finally {
    classical.close();
    old.close();
    full.close();
  }
});

test('ssh check: reads the offer of a server without logging in', async () => {
  const kexinit = (kex, hostKeys) => {
    const list = (items) => {
      const b = Buffer.from(items.join(','));
      const n = Buffer.alloc(4);
      n.writeUInt32BE(b.length);
      return Buffer.concat([n, b]);
    };
    const payload = Buffer.concat([Buffer.from([20]), randomBytes(16), list(kex), list(hostKeys), ...Array(8).fill(list(['x'])), Buffer.from([0, 0, 0, 0, 0])]);
    const padding = 8 - ((payload.length + 5) % 8) + 4;
    const head = Buffer.alloc(5);
    head.writeUInt32BE(payload.length + padding + 1);
    head[4] = padding;
    return Buffer.concat([head, payload, Buffer.alloc(padding)]);
  };
  const fake = (kex, hostKeys) =>
    new Promise((resolve) => {
      const s = net.createServer((c) => {
        c.on('error', () => {});
        c.write('SSH-2.0-OpenSSH_9.9\r\n');
        c.write(kexinit(kex, hostKeys));
      });
      s.listen(0, '127.0.0.1', () => resolve(s));
    });
  const modern = await fake(['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'curve25519-sha256'], ['ssh-ed25519']);
  const dated = await fake(['curve25519-sha256', 'diffie-hellman-group14-sha1'], ['ssh-rsa', 'rsa-sha2-512']);
  try {
    const a = await checkSsh('127.0.0.1', { port: modern.address().port });
    assert.equal(a.banner, 'SSH-2.0-OpenSSH_9.9');
    assert.equal(a.postQuantumKeyExchange, true);
    const b = await checkSsh('127.0.0.1', { port: dated.address().port });
    assert.equal(b.postQuantumKeyExchange, false);
    assert.equal(b.findings.filter((f) => f.severity === 'fix-now').length, 2);
    const closedPort = modern.address().port;
    modern.close();
    const c = await checkSsh('127.0.0.1', { port: closedPort, timeout: 2000 });
    assert.ok(c.error);
  } finally {
    dated.close();
  }
});

test('audit: finds broken, quantum-vulnerable and post-quantum cryptography in a project', () => {
  const root = join(dir, 'project');
  mkdirSync(join(root, 'src'), { recursive: true });
  mkdirSync(join(root, 'node_modules', 'dep'), { recursive: true });
  mkdirSync(join(root, 'deploy'), { recursive: true });
  writeFileSync(join(root, 'src', 'auth.js'), "const crypto = require('crypto');\nconst h = crypto.createHash('md5').update(p).digest('hex');\nconst { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\njwt.sign(payload, key, { algorithm: 'RS256' });\n");
  writeFileSync(join(root, 'src', 'pay.py'), 'import hashlib\nsig = hashlib.sha1(body).hexdigest()\nfrom cryptography.hazmat.primitives.asymmetric import ec\nkey = ec.generate_private_key(ec.SECP256R1())\n');
  writeFileSync(join(root, 'src', 'modern.go'), 'package main\n// uses crypto/mlkem for the session key\nimport "crypto/mlkem"\n');
  writeFileSync(join(root, 'src', 'clean.js'), 'export const add = (a, b) => a + b;\n');
  writeFileSync(join(root, 'node_modules', 'dep', 'index.js'), "crypto.createHash('md5')\n");
  writeFileSync(join(root, 'deploy', 'nginx.conf'), 'server {\n  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n  ssl_ciphers HIGH:RC4:!aNULL;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n');
  writeFileSync(join(root, 'deploy', 'good.conf'), 'server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n');
  writeFileSync(join(root, 'deploy', 'sshd_config'), 'KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n');
  const key = newEcKey();
  writeFileSync(join(root, 'deploy', 'site.pem'), ecSelfSigned({ names: ['example.com'], key }) + ecKeyPem(key));

  const audit = auditPath(root);
  const names = audit.inventory.map((i) => i.algorithm);
  for (const expected of ['MD5', 'SHA-1', 'RSA', 'Elliptic curve (ECDSA / ECDH)', 'JWT signed with RSA or elliptic curve', 'TLS 1.0 / 1.1 / SSLv3 enabled', 'Weak TLS ciphers enabled', 'TLS key exchange without ML-KEM', 'SSH key exchange without post-quantum', 'Post-quantum (ML-KEM / ML-DSA / SLH-DSA)', 'ECDSA prime256v1 certificate', 'PKCS#8 private key in a file']) {
    assert.ok(names.includes(expected), `missing ${expected}: ${names.join(' | ')}`);
  }
  const md5 = audit.inventory.find((i) => i.algorithm === 'MD5');
  assert.equal(md5.count, 1, 'node_modules is skipped');
  assert.deepEqual(md5.locations[0], { file: 'src/auth.js', line: 2, snippet: "const h = crypto.createHash('md5').update(p).digest('hex');" });
  const tlsOld = audit.inventory.find((i) => i.algorithm === 'TLS 1.0 / 1.1 / SSLv3 enabled');
  assert.deepEqual(tlsOld.locations.map((l) => l.file), ['deploy/nginx.conf']);
  const kex = audit.inventory.find((i) => i.algorithm === 'TLS key exchange without ML-KEM');
  assert.deepEqual(kex.locations.map((l) => l.file), ['deploy/nginx.conf'], 'the config that already lists MLKEM is not flagged');
  assert.equal(audit.inventory[0].category, 'broken');
  assert.ok(audit.summary.fixNow >= 4 && audit.summary.migrate >= 5 && audit.summary.postQuantum >= 1);

  const cbom = toCbom(audit);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.components.length, audit.inventory.length);
  assert.ok(cbom.components.every((c) => c.type === 'cryptographic-asset'));
  const report = auditReport({ path: audit });
  assert.match(report, /### Fix now: MD5 \(1\)/);
  assert.match(report, /src\/auth\.js:2/);
  assert.throws(() => auditPath(join(root, 'nope')), code('no_path'));
});
