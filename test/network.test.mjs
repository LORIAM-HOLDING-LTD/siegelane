import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { identityFromSeed, newSeed } from '../src/keys.mjs';
import { MerkleLog, leafHash, verifyConsistency, verifyInclusion } from '../src/log.mjs';
import { canonical, hex, utf8 } from '../src/bytes.mjs';
import { attestationExtension, attest, buildManifest, isPublicName, loadManifest, signManifest, validatorEntry, verifyGenesis, verifyNetworkCertificate, verifyUpdate, trustBundle } from '../src/network.mjs';
import { serveValidator, validatorRootCertificate } from '../src/validator.mjs';
import { startDevNetwork } from '../src/devnet.mjs';
import { isPublicAddress } from '../src/validate.mjs';
import * as client from '../src/client.mjs';
import * as x509 from '../src/x509.mjs';

const code = (c) => (e) => e.code === c;
const home = mkdtempSync(join(tmpdir(), 'slpq-home-'));
let net;
let challengePort;

before(async () => {
  // Pick a free port for the proof server, then start three validators that look for proofs there.
  const probe = await client.serveChallenge({ path: '/x', content: 'x' }, { port: 0, host: '127.0.0.1' });
  challengePort = probe.port;
  await probe.close();
  net = await startDevNetwork({ count: 3, quorum: 2, dir: join(home, 'devnet'), challengePort });
  client.trustNetwork(home, net.manifestDocument);
});
after(() => net.close());

test('merkle log: inclusion and consistency proofs for every size', () => {
  const log = new MerkleLog();
  const roots = [];
  for (let n = 1; n <= 33; n++) {
    log.append({ n });
    roots.push(hex(log.root()));
    for (let i = 0; i < n; i++) {
      const leaf = leafHash(utf8(canonical({ n: i + 1 })));
      assert.ok(verifyInclusion({ leaf, index: i, size: n, proof: log.inclusion(i, n), root: roots[n - 1] }), `inclusion ${i}/${n}`);
    }
    for (let m = 1; m <= n; m++) {
      assert.ok(verifyConsistency({ first: m, second: n, firstRoot: roots[m - 1], secondRoot: roots[n - 1], proof: log.consistency(m, n) }), `consistency ${m}->${n}`);
    }
  }
  const leaf = leafHash(utf8(canonical({ n: 5 })));
  assert.ok(!verifyInclusion({ leaf, index: 5, size: 33, proof: log.inclusion(4, 33), root: roots[32] }));
  assert.ok(!verifyInclusion({ leaf: leafHash(utf8('{"n":99}')), index: 4, size: 33, proof: log.inclusion(4, 33), root: roots[32] }));
  assert.ok(!verifyConsistency({ first: 7, second: 33, firstRoot: roots[5], secondRoot: roots[32], proof: log.consistency(7, 33) }));
});

test('merkle log: survives a restart from its file', () => {
  const path = join(home, 'restart.jsonl');
  const a = new MerkleLog(path);
  for (let i = 0; i < 10; i++) a.append({ i });
  const b = new MerkleLog(path);
  assert.equal(b.size, 10);
  assert.equal(hex(b.root()), hex(a.root()));
});

test('name and address rules', () => {
  for (const ok of ['example.com', 'a.b.example.co.uk', 'xn--bcher-kva.example']) assert.equal(isPublicName(ok), ok !== 'xn--bcher-kva.example', ok);
  for (const bad of ['localhost', 'example', '10.0.0.1', '*.example.com', 'a..b.com', 'host.local', 'db.internal', '-a.com', 'a_b.com']) assert.ok(!isPublicName(bad), bad);
  for (const pub of ['8.8.8.8', '2a01:4f8::1']) assert.ok(isPublicAddress(pub), pub);
  for (const priv of ['127.0.0.1', '10.1.1.1', '192.168.1.1', '172.16.0.1', '169.254.169.254', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '0.0.0.0']) assert.ok(!isPublicAddress(priv), priv);
});

test('manifest: genesis needs every signature, an update needs a quorum and the newcomer', () => {
  const ids = [1, 2, 3, 4].map((i) => identityFromSeed(newSeed(), `v${i}`));
  const entry = (identity, i) => validatorEntry({ name: `v${i}`, operator: `op${i}`, url: `https://v${i}.example.org`, rootCert: validatorRootCertificate(identity, { name: `v${i}`, operator: `op${i}` }) });
  let genesis = buildManifest({ name: 'testnet', quorum: 2, validators: ids.slice(0, 3).map(entry) });
  assert.throws(() => verifyGenesis(genesis), code('bad_manifest'));
  genesis = signManifest(signManifest(genesis, ids[0]), ids[1]);
  assert.throws(() => verifyGenesis(genesis), code('bad_manifest'));
  genesis = signManifest(genesis, ids[2]);
  const g = verifyGenesis(genesis);
  assert.throws(() => buildManifest({ name: 'testnet', quorum: 1, validators: ids.slice(0, 3).map(entry) }), code('bad_manifest'));

  let next = buildManifest({ name: 'testnet', quorum: 3, validators: ids.map(entry), previous: g });
  next = signManifest(next, ids[0]);
  assert.throws(() => verifyUpdate(g, next), code('bad_manifest'));
  next = signManifest(next, ids[1]);
  assert.throws(() => verifyUpdate(g, next), code('bad_manifest')); // the new validator has not signed
  next = signManifest(next, ids[3]);
  assert.equal(verifyUpdate(g, next).epoch, 2);
  assert.throws(() => verifyUpdate(g, { ...next, quorum: 4 }), code('bad_manifest'));
  // Two outsiders cannot take a network over.
  const outsiders = [5, 6, 7].map((i) => identityFromSeed(newSeed(), `x${i}`));
  let hostile = buildManifest({ name: 'testnet', quorum: 2, validators: outsiders.map(entry), previous: g });
  for (const o of outsiders) hostile = signManifest(hostile, o);
  assert.throws(() => verifyUpdate(g, hostile), code('bad_manifest'));
});

test('issue: a certificate attested by the quorum, verified offline, served over fully post-quantum TLS', async () => {
  const done = await client.issueCertificate({ home, names: ['shop.example.test', 'www.shop.example.test'], how: { mode: 'standalone', port: challengePort } });
  assert.deepEqual(done.names, ['shop.example.test', 'www.shop.example.test']);
  assert.ok(done.attestedBy.length >= 2);
  assert.equal(done.network, 'devnet');
  const dir = done.dir;
  const cert = readFileSync(join(dir, 'cert.pem'), 'utf8');
  const verified = verifyNetworkCertificate(x509.certificatesFromPem(cert)[0], { manifests: [net.manifest], name: 'www.shop.example.test' });
  assert.equal(verified.serial, done.serial);
  assert.throws(() => verifyNetworkCertificate(x509.certificatesFromPem(cert)[0], { manifests: [net.manifest], name: 'evil.example.test' }), code('wrong_name'));
  assert.throws(() => verifyNetworkCertificate(x509.certificatesFromPem(cert)[0], { manifests: [net.manifest], now: new Date(Date.now() + 40 * 86400e3) }), code('expired'));

  const server = tls.createServer({ key: readFileSync(join(dir, 'privkey.pem')), cert: readFileSync(join(dir, 'fullchain.pem')), minVersion: 'TLSv1.3' }, (s) => s.end('hello'));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const seen = await client.verifyHost({ home, host: 'shop.example.test', address: '127.0.0.1', port: server.address().port });
    assert.equal(seen.postQuantumKeyExchange, true);
    assert.equal(seen.postQuantumCertificate, true);
    assert.equal(seen.status.revoked, false);
    assert.equal(seen.status.answered, 3);
    assert.ok(seen.logs.logged.length >= 2, JSON.stringify(seen.logs));
    assert.deepEqual(seen.logs.problems, []);

    // A plain Node TLS client with the network options: accepts this site, refuses another name.
    const connect = (servername) =>
      new Promise((resolve, reject) => {
        const s = tls.connect({ host: '127.0.0.1', port: server.address().port, servername, ...client.networkTlsOptions(net.manifest) }, () => {
          s.end();
          resolve(s.authorized);
        });
        s.on('error', reject);
      });
    assert.equal(await connect('shop.example.test'), true);
    await assert.rejects(connect('other.example.test'), code('wrong_name'));
  } finally {
    server.close();
  }
});

test('issue: refused when the requester does not control the name', async () => {
  // Nothing answers the proof: no validator confirms.
  const order = client.newOrder(['victim.example.test']);
  await assert.rejects(client.submitOrder(order, net.manifest), code('validation_failed'));
  // A proof for someone else's key does not help.
  const other = client.newOrder(['victim.example.test']);
  const proof = await client.serveChallenge(other.challenge, { port: challengePort, host: '127.0.0.1' });
  try {
    await assert.rejects(client.submitOrder(order, net.manifest), code('validation_failed'));
  } finally {
    await proof.close();
  }
});

test('issue: the DNS proof works without any web server', async () => {
  const order = client.newOrder(['mail.example.test']);
  net.txt.set(order.challenge.dnsName('mail.example.test'), order.challenge.content);
  const answer = await client.submitOrder(order, net.manifest);
  assert.deepEqual(answer.verified.names, ['mail.example.test']);
});

test('a single validator cannot issue alone, and tampering breaks the certificate', async () => {
  const rogue = net.nodes[0];
  const me = net.manifest.validators.find((v) => v.id === rogue.validator.id);
  const key = identityFromSeed(newSeed(), 'k');
  const tbs = x509.leafTbs({ issuerCert: me.certDer, publicKey: key.mldsa.publicKey, names: ['bank.example.test'] });
  const one = attest(rogue.identity, net.manifest, tbs);
  const alone = x509.signTbs(x509.leafTbs({ issuerCert: me.certDer, publicKey: key.mldsa.publicKey, names: ['bank.example.test'], serial: Buffer.from(x509.parseTbs(tbs).serial, 'hex'), notBefore: x509.parseTbs(tbs).notBefore, notAfter: x509.parseTbs(tbs).notAfter, extra: [attestationExtension(net.manifest, [one, one])] }), rogue.identity.mldsa.secretKey);
  assert.throws(() => verifyNetworkCertificate(alone, { manifests: [net.manifest] }), code('no_quorum'));
  const bare = x509.signTbs(tbs, rogue.identity.mldsa.secretKey);
  assert.throws(() => verifyNetworkCertificate(bare, { manifests: [net.manifest] }), code('no_attestations'));
  // A certificate signed by a key outside the network.
  const outsider = identityFromSeed(newSeed(), 'o');
  const fakeRoot = validatorRootCertificate(outsider, { name: 'validator-1', operator: 'Local operator 1' });
  const fake = x509.signTbs(x509.leafTbs({ issuerCert: fakeRoot, publicKey: key.mldsa.publicKey, names: ['bank.example.test'], extra: [attestationExtension(net.manifest, [one])] }), outsider.mldsa.secretKey);
  assert.throws(() => verifyNetworkCertificate(fake, { manifests: [net.manifest] }), code('bad_issuer'));
  // Another network's manifest is not trusted.
  const good = x509.certificatesFromPem(readFileSync(join(client.findCertificate(home, 'shop.example.test').dir, 'cert.pem'), 'utf8'))[0];
  const elsewhere = await startDevNetwork({ count: 1, quorum: 1, challengePort });
  try {
    assert.throws(() => verifyNetworkCertificate(good, { manifests: [elsewhere.manifest] }), code('unknown_network'));
  } finally {
    await elsewhere.close();
  }
  assert.ok(trustBundle(net.manifest).split('BEGIN CERTIFICATE').length === 4);
});

test('validators refuse bodies that break policy', async () => {
  const v = net.nodes[1].validator;
  const issuer = net.manifest.validators[0];
  const key = identityFromSeed(newSeed(), 'k');
  const csr = x509.buildRequest({ names: ['a.example.test'], mldsa: key.mldsa });
  const body = (o) => x509.leafTbs({ issuerCert: issuer.certDer, publicKey: key.mldsa.publicKey, names: ['a.example.test'], ...o });
  await assert.rejects(v.attestBody(body({ validDays: 365 }), csr), code('policy'));
  await assert.rejects(v.attestBody(body({ names: ['a.example.test', 'b.example.test'] }), csr), code('policy'));
  await assert.rejects(v.attestBody(body({ publicKey: identityFromSeed(newSeed(), 'z').mldsa.publicKey }), csr), code('policy'));
  await assert.rejects(v.attestBody(body({ extra: [{ oid: '2.5.29.19.1', critical: false, value: Buffer.from([0x05, 0x00]) }] }), csr), code('policy'));
  await assert.rejects(v.attestBody(body({ now: new Date(Date.now() - 5 * 3600e3) }), csr), code('policy'));
  const outsider = identityFromSeed(newSeed(), 'o');
  await assert.rejects(v.attestBody(x509.leafTbs({ issuerCert: validatorRootCertificate(outsider, { name: 'x', operator: 'y' }), publicKey: key.mldsa.publicKey, names: ['a.example.test'] }), csr), code('policy'));
});

test('revoke: by the holder, known to every validator, and renewal makes a new key', async () => {
  const before = client.findCertificate(home, 'shop.example.test');
  const [certDer] = x509.certificatesFromPem(readFileSync(join(before.dir, 'cert.pem'), 'utf8'));
  const beforeCheck = await client.verifyCertificateFile({ home, path: join(before.dir, 'cert.pem'), online: true });
  assert.equal(beforeCheck.status.revoked, false);

  // A stranger cannot revoke it.
  const stranger = identityFromSeed(newSeed(), 's');
  const { mldsaSign } = await import('../src/keys.mjs');
  const { b64u } = await import('../src/bytes.mjs');
  const res = await fetch(`${net.manifest.validators[0].url}/v1/revoke`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ certificate: certDer.toString('base64'), sig: b64u(mldsaSign(stranger.mldsa.secretKey, 'revoke', utf8(`revoke:${before.serial}`))), by: 'holder' }) });
  assert.equal(res.status, 400);

  const revoked = await client.revokeCertificate({ home, name: 'shop.example.test' });
  assert.equal(revoked.serial, before.serial);
  for (const node of net.nodes) assert.equal(node.validator.status(before.serial).status, 'revoked');
  await assert.rejects(client.verifyCertificateFile({ home, path: join(before.dir, 'cert.pem'), online: true }), code('revoked'));

  const proofs = [];
  const results = await client.renewCertificates({ home, force: true, only: 'shop.example.test', onProof: (c) => proofs.push(c) });
  assert.equal(results.length, 1);
  assert.equal(results[0].renewed, true, JSON.stringify(results));
  const after = client.findCertificate(home, 'shop.example.test');
  assert.notEqual(after.serial, before.serial);
  const fresh = await client.verifyCertificateFile({ home, path: join(after.dir, 'cert.pem'), online: true });
  assert.equal(fresh.status.revoked, false);
  const notDue = await client.renewCertificates({ home, only: 'shop.example.test' });
  assert.equal(notDue[0].renewed, false);
});

test('logs: every issuance is in the public log of each attesting validator', async () => {
  const head = await (await fetch(`${net.manifest.validators[0].url}/v1/log/head`)).json();
  assert.ok(head.size >= 2);
  const page = await (await fetch(`${net.manifest.validators[0].url}/v1/log/entries?from=0&count=1000`)).json();
  assert.equal(page.entries.length, head.size);
  assert.ok(page.entries.some((e) => e.type === 'issue' || e.type === 'attest'));
  assert.ok(page.entries.some((e) => e.type === 'revoke'));
  const info = await (await fetch(`${net.manifest.validators[2].url}/v1/info`)).json();
  assert.equal(info.network, 'devnet');
  const manifest = await client.fetchManifest(net.manifest.validators[2].url);
  assert.equal(loadManifest(manifest).hashHex, net.manifest.hashHex);
});

test('the public network: the manifest shipped with the toolkit is a first manifest signed by every validator in it', () => {
  const m = verifyGenesis(JSON.parse(readFileSync(new URL('../src/public-network.json', import.meta.url), 'utf8')));
  assert.equal(m.name, 'siegelane');
  // the fingerprint the website publishes (siegelane.com/quantum/network)
  assert.equal(m.hashHex, 'c874fb005f6b75fdca89c59760e1d8b1581951e76788557d8a2aec34c96734cd');
  assert.deepEqual([m.quorum, m.validators.length, m.maxDays], [2, 3, 30]);
  assert.ok(m.validators.every((v) => /^https:\/\/[a-z]+\.qtn\.siegelane\.com$/.test(v.url)));
});

test('behind a proxy a validator counts requests by the address the proxy reports; other validators have a limit of their own', async () => {
  const post = (url, forwarded) => fetch(`${url}/v1/revoke`, { method: 'POST', headers: { 'content-type': 'application/json', ...(forwarded ? { 'x-forwarded-for': forwarded } : {}) }, body: '{}' }).then((r) => r.status);
  const options = { identity: net.identities[0], manifest: () => net.manifest, dataDir: null, limits: { perAddress: 2, perPeer: 4 }, resolveHost: async () => [{ address: '203.0.113.9', family: 4 }] };
  const proxied = await serveValidator({ ...options, behindProxy: true }, { port: 0 });
  const direct = await serveValidator(options, { port: 0 });
  try {
    const p = `http://127.0.0.1:${proxied.port}`;
    // two requests an hour for one address, and another address is not held up by the first
    assert.notEqual(await post(p, '198.51.100.7'), 429);
    assert.notEqual(await post(p, '198.51.100.7'), 429);
    assert.equal(await post(p, '198.51.100.7'), 429);
    assert.notEqual(await post(p, '198.51.100.8'), 429);
    // only the last address counts: the one the proxy itself wrote
    assert.equal(await post(p, '198.51.100.8, 198.51.100.7'), 429);
    // another validator of the manifest (203.0.113.9, says the stand-in resolver) has the peers' limit
    for (let i = 0; i < 4; i++) assert.notEqual(await post(p, '203.0.113.9'), 429);
    assert.equal(await post(p, '203.0.113.9'), 429);
    // without behindProxy the header is not believed: every request is the one address that connected
    const d = `http://127.0.0.1:${direct.port}`;
    assert.notEqual(await post(d, '198.51.100.1'), 429);
    assert.notEqual(await post(d, '198.51.100.2'), 429);
    assert.equal(await post(d, '198.51.100.3'), 429);
  } finally {
    await proxied.close();
    await direct.close();
  }
});
