import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { identityFromSeed, newSeed } from '../src/keys.mjs';
import { decodeTunnelId, encodeTunnelId, tunnelConnect, tunnelDial, tunnelExpose } from '../src/tunnel.mjs';
import { startMesh } from '../src/mesh.mjs';
import { authorityInit, authorityIssue, identityBundle, identityUri, verifyIdentityBundle, verifyPrivateCertificate, writeIssued } from '../src/authority.mjs';
import { handshake, parseAddress, parseClientHello } from '../src/tlsutil.mjs';
import { signRequest, verifyRequest } from '../src/webhook.mjs';
import * as x509 from '../src/x509.mjs';

const code = (c) => (e) => e.code === c;
const dir = mkdtempSync(join(tmpdir(), 'slpq-tls-'));

const echoServer = () =>
  new Promise((resolve) => {
    const server = net.createServer((s) => s.on('data', (d) => s.write(Buffer.concat([Buffer.from('echo:'), d]))).on('error', () => {}));
    server.listen(0, '127.0.0.1', () => resolve({ port: server.address().port, close: () => new Promise((r) => server.close(r)) }));
  });

const roundTrip = (port, message) =>
  new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(message));
    const timer = setTimeout(() => {
      s.destroy();
      reject(new Error('no answer'));
    }, 4000);
    s.on('data', (d) => {
      clearTimeout(timer);
      s.destroy();
      resolve(d.toString());
    });
    s.on('error', reject);
    s.on('close', () => {
      clearTimeout(timer);
      reject(new Error('closed'));
    });
  });

test('addresses and connection ids', () => {
  assert.deepEqual(parseAddress('localhost:3306'), { host: 'localhost', port: 3306 });
  assert.deepEqual(parseAddress('8080'), { host: '127.0.0.1', port: 8080 });
  assert.deepEqual(parseAddress('[::1]:53'), { host: '::1', port: 53 });
  assert.throws(() => parseAddress('nope'), code('bad_address'));
  const secret = randomBytes(32);
  const decoded = decodeTunnelId(encodeTunnelId(secret, 'db.example.com:7443'));
  assert.ok(decoded.secret.equals(secret));
  assert.equal(decoded.host, 'db.example.com');
  assert.equal(decoded.port, 7443);
  assert.throws(() => decodeTunnelId('sltun1.short.x'), code('bad_tunnel_id'));
});

test('tunnel: data flows end to end, strangers and classical clients are refused', async () => {
  const echo = await echoServer();
  const events = [];
  const exposed = await tunnelExpose({ target: `127.0.0.1:${echo.port}`, listen: '127.0.0.1:0', onEvent: (e) => events.push(e.type) });
  const local = await tunnelConnect({ id: exposed.id });
  try {
    assert.equal(await roundTrip(local.port, 'select 1'), 'echo:select 1');
    assert.equal(await roundTrip(local.port, 'again'), 'echo:again');

    // The wire really is TLS 1.3 with the hybrid group and an ML-DSA certificate.
    const seen = await handshake({ host: '127.0.0.1', port: exposed.port, groups: 'X25519MLKEM768' });
    assert.equal(seen.protocol, 'TLSv1.3');
    assert.equal(x509.parseCertificate(seen.certificate).subject.commonName, 'slpq-tunnel-server');
    await assert.rejects(handshake({ host: '127.0.0.1', port: exposed.port, groups: 'X25519' }));

    // Someone with a different secret but the right address gets nowhere.
    const before = exposed.stats.refused;
    const wrong = encodeTunnelId(randomBytes(32), `127.0.0.1:${exposed.port}`);
    await assert.rejects(tunnelDial(wrong), code('wrong_peer'));
    await assert.rejects(tunnelConnect({ id: wrong }), code('wrong_peer'));
    // A client with no certificate at all is dropped by the server.
    await new Promise((resolve) => {
      const s = tls.connect({ host: '127.0.0.1', port: exposed.port, rejectUnauthorized: false, ecdhCurve: 'X25519MLKEM768' });
      s.on('close', resolve);
      s.on('error', () => {});
      s.write('hello');
    });
    assert.ok(exposed.stats.refused > before, 'refusals are counted');
    assert.ok(events.includes('open') && events.includes('refused'));
  } finally {
    await local.close();
    await exposed.close();
    await echo.close();
  }
});

test('private authority, identities and the mesh', async () => {
  const caDir = join(dir, 'ca');
  authorityInit(caDir, { name: 'Acme Internal Authority', organization: 'Acme' });
  assert.throws(() => authorityInit(caDir, { name: 'x', organization: 'y' }), code('exists'));
  const payments = identityUri('acme', 'payments');
  const checkout = identityUri('acme', 'checkout');
  const intruder = identityUri('acme', 'reporting');
  assert.throws(() => identityUri('acme', 'Bad Name!'), code('bad_name'));
  const dirs = {};
  for (const [name, uri] of [['payments', payments], ['checkout', checkout], ['reporting', intruder]]) {
    dirs[name] = writeIssued(join(dir, name), authorityIssue(caDir, { names: [uri, '127.0.0.1'], hours: 12 }));
  }
  const files = (name) => ({ ca: join(dirs[name], 'chain.pem'), cert: join(dirs[name], 'cert.pem'), key: join(dirs[name], 'privkey.pem') });

  // Certificates and identity bundles check out against the authority and nothing else.
  const issued = authorityIssue(caDir, { names: [identityUri('acme', 'agents/billing-7')], hours: 1 });
  const root = x509.certificatesFromPem(issued.chain)[0];
  const info = verifyPrivateCertificate(x509.certificatesFromPem(issued.certificate)[0], root, { name: 'slpq://acme/agents/billing-7' });
  assert.ok(info.notAfter - Date.now() < 3700e3);
  assert.throws(() => verifyPrivateCertificate(x509.certificatesFromPem(issued.certificate)[0], root, { now: new Date(Date.now() + 2 * 3600e3) }), code('expired'));
  const otherCa = join(dir, 'other-ca');
  authorityInit(otherCa, { name: 'Other', organization: 'Other' });
  const otherRoot = x509.certificatesFromPem(authorityIssue(otherCa, { names: ['x.internal'] }).chain)[0];
  assert.throws(() => verifyPrivateCertificate(x509.certificatesFromPem(issued.certificate)[0], otherRoot), code('bad_issuer'));
  const bundle = identityBundle(issued.identity, issued.certificate);
  const agent = verifyIdentityBundle(bundle, root);
  assert.deepEqual(agent.names, ['slpq://acme/agents/billing-7']);
  // An agent signs a request; the receiver attributes it through the bundle.
  const req = { method: 'POST', path: '/v1/transfers', body: '{"amount":5}' };
  const who = await verifyRequest({ header: signRequest(issued.identity, req), ...req, keys: [agent] });
  assert.equal(who.keyId, issued.identity.id);
  const thief = identityFromSeed(newSeed(), 'thief');
  assert.throws(() => verifyIdentityBundle({ public: thief.public, certificate: issued.certificate }, root), code('bad_identity'));
  // Somebody else's encryption key under this certificate: the signing key is right, the proof is not.
  const swapped = { ...bundle, public: { v: 1, name: bundle.public.name, sign: bundle.public.sign, kem: thief.public.kem } };
  assert.throws(() => verifyIdentityBundle(swapped, root), code('bad_identity'));
  assert.throws(() => verifyIdentityBundle({ public: bundle.public, certificate: bundle.certificate }, root), code('bad_identity'));

  // Mesh: checkout -> payments is allowed, reporting -> payments is not.
  const echo = await echoServer();
  const paymentsMesh = await startMesh({ ...files('payments'), inbound: [{ listen: '127.0.0.1:0', target: `127.0.0.1:${echo.port}`, allow: [checkout] }] });
  const to = `127.0.0.1:${paymentsMesh.inbound[0].port}`;
  const checkoutMesh = await startMesh({ ...files('checkout'), outbound: [{ listen: '127.0.0.1:0', to, expect: payments }] });
  const reportingMesh = await startMesh({ ...files('reporting'), outbound: [{ listen: '127.0.0.1:0', to, expect: payments }] });
  const wrongExpect = await startMesh({ ...files('checkout'), outbound: [{ listen: '127.0.0.1:0', to, expect: identityUri('acme', 'ledger') }] });
  try {
    assert.equal(await roundTrip(checkoutMesh.outbound[0].port, 'charge'), 'echo:charge');
    await assert.rejects(roundTrip(reportingMesh.outbound[0].port, 'peek'));
    await assert.rejects(roundTrip(wrongExpect.outbound[0].port, 'charge'));
    assert.equal(paymentsMesh.stats.inbound.accepted >= 1, true);
    assert.equal(paymentsMesh.stats.inbound.refused >= 1, true);
    // A certificate from another authority cannot even finish the handshake.
    const stranger = writeIssued(join(dir, 'stranger'), authorityIssue(otherCa, { names: [checkout] }));
    const strangerMesh = await startMesh({ ca: files('checkout').ca, cert: join(stranger, 'cert.pem'), key: join(stranger, 'privkey.pem'), outbound: [{ listen: '127.0.0.1:0', to, expect: payments }] });
    try {
      await assert.rejects(roundTrip(strangerMesh.outbound[0].port, 'charge'));
    } finally {
      await strangerMesh.close();
    }
    // Classical key exchange is refused on the mesh port.
    await assert.rejects(handshake({ host: '127.0.0.1', port: paymentsMesh.inbound[0].port, groups: 'X25519' }));
    await assert.rejects(startMesh({ ...files('payments'), inbound: [{ listen: '127.0.0.1:0', target: '127.0.0.1:1' }] }), code('bad_config'));
  } finally {
    await Promise.all([paymentsMesh, checkoutMesh, reportingMesh, wrongExpect].map((m) => m.close()));
    await echo.close();
  }
});

test('client hello: a real handshake is recognised as post-quantum or classical', async () => {
  const seen = [];
  const server = net.createServer((s) => {
    s.once('data', (d) => {
      seen.push(parseClientHello(d));
      s.destroy();
    });
    s.on('error', () => {});
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const knock = (groups) => handshake({ host: '127.0.0.1', port: server.address().port, servername: 'app.example.com', groups }).catch(() => {});
  await knock('X25519MLKEM768:X25519');
  await knock('X25519');
  server.close();
  assert.equal(seen[0].sni, 'app.example.com');
  assert.equal(seen[0].postQuantumShare, true);
  assert.equal(seen[0].tls13, true);
  assert.equal(seen[1].postQuantumShare, false);
  assert.equal(seen[1].postQuantumCapable, false);
  assert.equal(parseClientHello(Buffer.from('GET / HTTP/1.1\r\n')), false);
  assert.equal(parseClientHello(Buffer.from([0x16, 0x03])), null);
  writeFileSync(join(dir, 'done'), '');
});
