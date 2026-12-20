import { test } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Readable, Writable } from 'node:stream';
import { randomBytes } from 'node:crypto';
import { identityFromSeed, newSeed, hybridSign, hybridVerify, keyToPem, keyFromPem, parsePublic, publicLine, SIGNATURE } from '../src/keys.mjs';
import * as x509 from '../src/x509.mjs';
import { encryptBytes, decryptBytes, encryptStream, decryptStream, envelopeRecipients } from '../src/envelope.mjs';
import { signFile, verifyFile, signBytes, verifyBytes, signDigest, verifyDigest } from '../src/sign.mjs';
import { signWebhook, verifyWebhook, signRequest, verifyRequest, createReplayGuard } from '../src/webhook.mjs';
import { vaultInit, vaultSet, vaultGet, vaultList, vaultEnv, vaultSetRecipients, vaultRemove } from '../src/vault.mjs';

const alice = identityFromSeed(newSeed(), 'alice');
const bob = identityFromSeed(newSeed(), 'bob');
const dir = mkdtempSync(join(tmpdir(), 'slpq-test-'));
const code = (c) => (e) => e.code === c;

test('identity: same seed gives the same keys, key file round trip', () => {
  const again = keyFromPem(keyToPem(alice));
  assert.equal(again.id, alice.id);
  assert.equal(again.name, 'alice');
  assert.match(alice.id, /^sl1[a-z2-7]{32}$/);
  assert.equal(parsePublic(publicLine(alice.public)).id, alice.id);
  assert.equal(parsePublic(JSON.stringify(alice.public)).id, alice.id);
  assert.throws(() => parsePublic({ ...alice.public, id: bob.id }), code('bad_public_key'));
});

test('hybrid signature: both halves are needed', () => {
  const sig = hybridSign(alice, 'test', 'hello');
  assert.equal(sig.length, SIGNATURE);
  assert.ok(hybridVerify(alice.signPublic, 'test', 'hello', sig));
  assert.ok(!hybridVerify(alice.signPublic, 'other', 'hello', sig));
  assert.ok(!hybridVerify(alice.signPublic, 'test', 'hellO', sig));
  assert.ok(!hybridVerify(bob.signPublic, 'test', 'hello', sig));
  const brokenEd = Buffer.from(sig);
  brokenEd[5] ^= 1;
  assert.ok(!hybridVerify(alice.signPublic, 'test', 'hello', brokenEd));
  const brokenMl = Buffer.from(sig);
  brokenMl[200] ^= 1;
  assert.ok(!hybridVerify(alice.signPublic, 'test', 'hello', brokenMl));
  assert.ok(!hybridVerify(alice.signPublic, 'test', 'hello', sig.subarray(0, 64)));
});

test('x509: root, request, leaf, parse, tamper', () => {
  const root = x509.rootCertificate({ commonName: 'Test Root', organization: 'Test', mldsa: alice.mldsa });
  const parsedRoot = x509.parseCertificate(root);
  assert.equal(parsedRoot.subject.commonName, 'Test Root');
  assert.ok(parsedRoot.isCA);
  assert.ok(x509.verifyCertificateSignature(parsedRoot, alice.mldsa.publicKey));

  const req = x509.parseRequest(x509.buildRequest({ names: ['example.com', 'www.example.com'], mldsa: bob.mldsa }));
  assert.deepEqual(req.names, ['example.com', 'www.example.com']);
  const forged = Buffer.from(x509.buildRequest({ names: ['example.com'], mldsa: bob.mldsa }));
  forged[forged.length - 10] ^= 1;
  assert.throws(() => x509.parseRequest(forged), code('bad_request'));

  const tbs = x509.leafTbs({ issuerCert: root, publicKey: req.publicKey, names: [...req.names, '10.1.2.3', '2001:db8::1', 'slpq://acme/agent-7'] });
  const leaf = x509.parseCertificate(x509.signTbs(tbs, alice.mldsa.secretKey));
  assert.deepEqual(leaf.names, ['example.com', 'www.example.com', '10.1.2.3', '2001:0db8:0000:0000:0000:0000:0000:0001', 'slpq://acme/agent-7']);
  assert.ok(!leaf.isCA);
  assert.ok(x509.verifyCertificateSignature(leaf, alice.mldsa.publicKey));
  assert.ok(!x509.verifyCertificateSignature(leaf, bob.mldsa.publicKey));
  assert.ok(leaf.tbs.equals(tbs));
  assert.ok(x509.tbsWithout(leaf, 'none').equals(tbs));
  assert.ok(!x509.tbsWithout(leaf, x509.OID.san).equals(tbs));
});

test('x509: a real TLS 1.3 handshake with post-quantum key exchange and an ML-DSA certificate', async () => {
  const root = x509.rootCertificate({ commonName: 'Test Root', mldsa: alice.mldsa });
  const leaf = x509.signTbs(x509.leafTbs({ issuerCert: root, publicKey: bob.mldsa.publicKey, names: ['localhost'] }), alice.mldsa.secretKey);
  const server = tls.createServer({ key: x509.privateKeyPem(bob.mldsaSeed), cert: x509.certificatePem(leaf), minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' }, (s) => s.end('ok'));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const info = await new Promise((resolve, reject) => {
      const c = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: 'localhost', ca: x509.certificatePem(root), minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' }, () => {
        resolve({ authorized: c.authorized, protocol: c.getProtocol(), peer: x509.parseCertificate(c.getPeerCertificate(true).raw).names });
        c.end();
      });
      c.on('error', reject);
    });
    assert.deepEqual(info, { authorized: true, protocol: 'TLSv1.3', peer: ['localhost'] });
    // A classical-only client is refused when the server only offers the hybrid group.
    await assert.rejects(
      new Promise((resolve, reject) => {
        const c = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: 'localhost', ca: x509.certificatePem(root), ecdhCurve: 'X25519' }, resolve);
        c.on('error', reject);
      }),
    );
  } finally {
    server.close();
  }
});

test('envelope: bytes, wrong key, tamper, passphrase, context', () => {
  const secret = randomBytes(200000);
  const env = encryptBytes(secret, { recipients: [alice.public, bob.public] });
  assert.ok(decryptBytes(env, { identity: alice }).equals(secret));
  assert.ok(decryptBytes(env, { identity: bob }).equals(secret));
  assert.deepEqual(envelopeRecipients(env), [alice.id, bob.id]);
  const carol = identityFromSeed(newSeed(), 'carol');
  assert.throws(() => decryptBytes(env, { identity: carol }), code('not_a_recipient'));
  for (const at of [20, 400, env.length - 70000, env.length - 1]) {
    const bad = Buffer.from(env);
    bad[at] ^= 1;
    assert.throws(() => decryptBytes(bad, { identity: alice }));
  }
  assert.throws(() => decryptBytes(env.subarray(0, env.length - 65552), { identity: alice }), code('decrypt_failed'));
  const withPass = encryptBytes('hi', { passphrase: 'correct horse' });
  assert.equal(decryptBytes(withPass, { passphrase: 'correct horse' }).toString(), 'hi');
  assert.throws(() => decryptBytes(withPass, { passphrase: 'wrong' }), code('decrypt_failed'));
  const bound = encryptBytes('x', { recipients: [alice.public], context: 'vault/A' });
  assert.throws(() => decryptBytes(bound, { identity: alice, context: 'vault/B' }), code('wrong_context'));
  assert.equal(decryptBytes(encryptBytes('', { recipients: [alice.public] }), { identity: alice }).length, 0);
});

test('envelope: streams of awkward sizes match the one-shot form', async () => {
  for (const size of [0, 1, 65535, 65536, 65537, 131072, 300001]) {
    const data = randomBytes(size);
    const sealed = [];
    await pipeline(Readable.from([data.subarray(0, 7), data.subarray(7, 70000), data.subarray(70000)]), encryptStream({ recipients: [alice.public] }), new Writable({ write(c, _e, d) { sealed.push(c); d(); } }));
    const env = Buffer.concat(sealed);
    assert.ok(decryptBytes(env, { identity: alice }).equals(data), `one-shot ${size}`);
    const plain = [];
    const pieces = [];
    for (let i = 0; i < env.length; i += 9973) pieces.push(env.subarray(i, i + 9973));
    await pipeline(Readable.from(pieces.length ? pieces : [Buffer.alloc(0)]), decryptStream({ identity: alice }), new Writable({ write(c, _e, d) { plain.push(c); d(); } }));
    assert.ok(Buffer.concat(plain).equals(data), `stream ${size}`);
  }
  const env = encryptBytes(randomBytes(200000), { recipients: [alice.public] });
  await assert.rejects(pipeline(Readable.from([env.subarray(0, env.length - 30)]), decryptStream({ identity: alice }), new Writable({ write(_c, _e, d) { d(); } })));
});

test('sign: file, bytes, digest, untrusted signer, changed file', async () => {
  const file = join(dir, 'release.tar');
  writeFileSync(file, randomBytes(100000));
  const sig = JSON.parse(JSON.stringify(await signFile(alice, file)));
  const ok = await verifyFile(file, sig, [alice.public]);
  assert.equal(ok.signer.id, alice.id);
  await verifyFile(file, sig, [alice.id]);
  await assert.rejects(verifyFile(file, sig, [bob.public]), code('untrusted_signer'));
  await assert.rejects(verifyFile(file, sig, []), code('no_trusted_signer'));
  await assert.rejects(verifyFile(file, { ...sig, time: '2020-01-01T00:00:00.000Z' }, [alice.id]), code('bad_signature'));
  await assert.rejects(verifyFile(file, { ...sig, signer: bob.public }, [bob.id]), code('bad_signature'));
  writeFileSync(file, Buffer.concat([readFileSync(file), Buffer.from('x')]));
  await assert.rejects(verifyFile(file, sig, [alice.id]), code('digest_mismatch'));
  verifyBytes('abc', signBytes(alice, 'abc'), [alice.id]);
  assert.throws(() => verifyBytes('abd', signBytes(alice, 'abc'), [alice.id]), code('digest_mismatch'));
  const image = { hash: 'sha256', digest: 'a'.repeat(64) };
  verifyDigest(signDigest(alice, { ...image, name: 'registry/app:1.2' }), image, [alice.id]);
  assert.throws(() => signDigest(alice, { hash: 'sha256', digest: 'xyz' }), code('bad_digest'));
});

test('webhook: valid, forged, expired, replayed, unknown key; request binding', async () => {
  const body = Buffer.from('{"event":"payment.paid","id":"p_1"}');
  const replay = createReplayGuard();
  const header = signWebhook(alice, body);
  const ok = await verifyWebhook({ header, body, keys: [alice.public], replay });
  assert.equal(ok.keyId, alice.id);
  await assert.rejects(verifyWebhook({ header, body, keys: [alice.public], replay }), code('replayed'));
  await assert.rejects(verifyWebhook({ header: signWebhook(alice, body), body: Buffer.from('{"event":"payment.paid","id":"p_2"}'), keys: [alice.public] }), code('bad_signature'));
  await assert.rejects(verifyWebhook({ header: signWebhook(alice, body), body, keys: [bob.public] }), code('unknown_key'));
  await assert.rejects(verifyWebhook({ header: signWebhook(alice, body, { now: Date.now() - 301e3 }), body, keys: [alice.public] }), code('expired'));
  await assert.rejects(verifyWebhook({ header: undefined, body, keys: [alice.public] }), code('missing_signature'));
  await assert.rejects(verifyWebhook({ header: signWebhook(alice, body).replace(/t=\d+/, 't=1'), body, keys: [alice.public] }), code('expired'));
  const viaLookup = await verifyWebhook({ header: signWebhook(alice, body), body, keys: async (id) => (id === alice.id ? alice.public : null) });
  assert.equal(viaLookup.name, 'alice');
  const req = { method: 'POST', path: '/v1/pay', body: 'x' };
  await verifyRequest({ header: signRequest(alice, req), ...req, keys: [alice.public] });
  await assert.rejects(verifyRequest({ header: signRequest(alice, req), ...req, path: '/v1/refund', keys: [alice.public] }), code('bad_signature'));
  await assert.rejects(verifyWebhook({ header: signRequest(alice, req), body: 'x', keys: [alice.public] }), code('bad_signature'));
});

test('vault: set, get, list, env, recipients, remove', () => {
  const path = join(dir, 'secrets.slpq.json');
  vaultInit(path, [alice.public]);
  assert.throws(() => vaultInit(path, [alice.public]), code('exists'));
  vaultSet(path, 'DATABASE_URL', 'postgres://secret');
  vaultSet(path, 'API_KEY', 'k-123');
  assert.equal(vaultGet(path, 'API_KEY', alice).toString(), 'k-123');
  assert.ok(!readFileSync(path, 'utf8').includes('k-123'));
  assert.throws(() => vaultGet(path, 'API_KEY', bob), code('not_a_recipient'));
  assert.throws(() => vaultGet(path, 'NOPE', alice), code('no_secret'));
  assert.deepEqual(vaultList(path).secrets.map((s) => s.name), ['API_KEY', 'DATABASE_URL']);
  // A value moved under another name does not open.
  const doc = JSON.parse(readFileSync(path, 'utf8'));
  doc.secrets.API_KEY.data = doc.secrets.DATABASE_URL.data;
  writeFileSync(path, JSON.stringify(doc));
  assert.throws(() => vaultGet(path, 'API_KEY', alice), code('wrong_context'));
  vaultSet(path, 'API_KEY', 'k-456');
  vaultSetRecipients(path, alice, (list) => [...list, parsePublic(bob.public)]);
  assert.equal(vaultGet(path, 'API_KEY', bob).toString(), 'k-456');
  vaultSetRecipients(path, bob, (list) => list.filter((r) => r.id !== alice.id));
  assert.throws(() => vaultGet(path, 'API_KEY', alice), code('not_a_recipient'));
  assert.deepEqual(vaultEnv(path, bob), { API_KEY: 'k-456', DATABASE_URL: 'postgres://secret' });
  vaultRemove(path, 'API_KEY');
  assert.deepEqual(Object.keys(vaultEnv(path, bob)), ['DATABASE_URL']);
});
