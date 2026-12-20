import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import { startDevNetwork } from '../src/devnet.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const home = mkdtempSync(join(tmpdir(), 'slpq-cli-'));
const work = mkdtempSync(join(tmpdir(), 'slpq-cli-work-'));
const env = { ...process.env, SLPQ_HOME: home };
const children = [];
after(() => children.forEach((c) => c.kill()));
const run = (bin, args, options = {}) => {
  const input = options.binary && typeof options.input === 'string' ? Buffer.from(options.input) : options.input;
  const r = spawnSync(process.execPath, [join(root, 'bin', `${bin}.mjs`), ...args], { env: { ...env, ...options.env }, cwd: work, input, encoding: options.binary ? 'buffer' : 'utf8', timeout: 60000 });
  return { code: r.status, out: r.stdout, err: r.stderr };
};
const slpq = (args, options) => run('slpq', args, options);
// For commands that talk to servers running inside this test process: the event loop must stay free.
const slpqAsync = (args) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [join(root, 'bin', 'slpq.mjs'), ...args], { env, cwd: work });
    children.push(child);
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('exit', (code) => resolve({ code, out, err }));
  });
const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

test('cli: help, init, key', () => {
  assert.match(slpq(['help']).out, /SiegeLane Post-Quantum/);
  assert.match(slpq(['version']).out, /^\d+\.\d+\.\d+/);
  const init = slpq(['init', '--name', 'alice']);
  assert.equal(init.code, 0, init.err);
  assert.match(init.err, /Back the key file up/);
  assert.ok(existsSync(join(home, 'key')) && existsSync(join(home, 'key.pub')));
  const again = slpq(['init']);
  assert.equal(again.code, 0);
  assert.doesNotMatch(again.err, /Created your key/, 'a second init keeps the key');
  assert.match(slpq(['key', 'show']).out, /^alice {2}sl1[a-z2-7]{32}/);
  assert.match(slpq(['key', 'public']).out, /^slpq1\.alice\./);
  assert.equal(slpq(['key', 'new']).code, 1, 'never overwrites a key');
  const bad = slpq(['frobnicate']);
  assert.equal(bad.code, 1);
  assert.match(bad.err, /Unknown command/);
  assert.match(slpq(['issue', '--help']).out, /--webroot/);
  assert.equal(slpq(['proxy', 'serve', '--bogus']).code, 1);
});

test('cli: sign and verify a file and an image digest', () => {
  writeFileSync(join(work, 'release.tgz'), randomBytes(50000));
  assert.match(slpq(['sign', 'release.tgz']).out, /Signed release\.tgz as alice/);
  const ok = run('slsign', ['verify', 'release.tgz', '--signer', join(home, 'key.pub')]);
  assert.equal(ok.code, 0, ok.err);
  assert.match(ok.out, /Valid\. release\.tgz was signed by alice/);
  writeFileSync(join(work, 'release.tgz'), randomBytes(50000));
  const changed = slpq(['sign', 'verify', 'release.tgz', '--signer', join(home, 'key.pub')]);
  assert.equal(changed.code, 1);
  assert.match(changed.err, /not the file that was signed/);
  assert.equal(slpq(['sign', 'verify', 'release.tgz']).code, 1, 'a signer must be named');
  const digest = `sha256:${'ab'.repeat(32)}`;
  assert.equal(slpq(['sign', '--digest', digest, '--name', 'registry.example/app:1.4', '--out', 'image.slsig']).code, 0);
  assert.match(slpq(['sign', 'verify', '--digest', digest, '--sig', 'image.slsig', '--signer', join(home, 'key.pub')]).out, /Valid\. Signed by alice/);
  assert.equal(slpq(['sign', 'verify', '--digest', `sha256:${'cd'.repeat(32)}`, '--sig', 'image.slsig', '--signer', join(home, 'key.pub')]).code, 1);
});

test('cli: backup through pipes, to yourself, to someone else, with a passphrase', () => {
  const dump = randomBytes(300000);
  const sealed = run('slbackup', ['encrypt'], { input: dump, binary: true });
  assert.equal(sealed.code, 0, String(sealed.err));
  assert.ok(!sealed.out.includes(dump.subarray(0, 32)));
  const opened = run('slbackup', ['decrypt'], { input: sealed.out, binary: true });
  assert.ok(opened.out.equals(dump));
  writeFileSync(join(work, 'dump.slq'), sealed.out);
  assert.ok(run('slpq', ['backup', 'decrypt', 'dump.slq'], { binary: true }).out.equals(dump));

  const bobHome = mkdtempSync(join(tmpdir(), 'slpq-bob-'));
  assert.equal(slpq(['init', '--name', 'bob'], { env: { SLPQ_HOME: bobHome } }).code, 0);
  const forBob = slpq(['backup', 'encrypt', '--to', join(bobHome, 'key.pub')], { input: dump, binary: true });
  assert.ok(slpq(['backup', 'decrypt'], { input: forBob.out, binary: true, env: { SLPQ_HOME: bobHome } }).out.equals(dump));
  const notMine = slpq(['backup', 'decrypt'], { input: forBob.out, binary: true });
  assert.equal(notMine.code, 1);
  assert.match(String(notMine.err), /None of your keys can open this/);

  writeFileSync(join(work, 'pass.txt'), 'correct horse battery\n');
  const withPass = slpq(['backup', 'encrypt', '--passphrase-file', 'pass.txt'], { input: 'small secret', binary: true });
  assert.equal(slpq(['backup', 'decrypt', '--passphrase-file', 'pass.txt'], { input: withPass.out, binary: true }).out.toString(), 'small secret');
  const cut = slpq(['backup', 'decrypt'], { input: sealed.out.subarray(0, sealed.out.length - 100), binary: true });
  assert.equal(cut.code, 1);
});

test('cli: webhook sign and verify', () => {
  const body = '{"event":"payment.paid"}';
  const header = slpq(['webhook', 'sign'], { input: body }).out.trim();
  assert.match(header, /^SL-Signature: v1;t=\d+;n=/);
  const ok = slpq(['webhook', 'verify', '--header', header, '--signer', join(home, 'key.pub')], { input: body });
  assert.equal(ok.code, 0, ok.err);
  assert.match(ok.out, /Valid\. Sent by alice/);
  const forged = slpq(['webhook', 'verify', '--header', header, '--signer', join(home, 'key.pub')], { input: '{"event":"payment.refunded"}' });
  assert.equal(forged.code, 1);
});

test('cli: vault set, get, list, run', () => {
  assert.equal(slpq(['vault', 'init']).code, 0);
  assert.equal(slpq(['vault', 'set', 'API_KEY'], { input: 'k-live-123\n' }).code, 0);
  assert.equal(slpq(['vault', 'set', 'DB_URL', 'postgres://u:p@db/shop']).code, 0);
  assert.equal(slpq(['vault', 'get', 'API_KEY']).out, 'k-live-123');
  assert.ok(!readFileSync(join(work, 'secrets.slpq.json'), 'utf8').includes('k-live-123'));
  assert.match(slpq(['vault', 'list']).out, /API_KEY[\s\S]*DB_URL/);
  const ran = slpq(['vault', 'run', '--', process.execPath, '-e', 'console.log(process.env.API_KEY + "|" + process.env.DB_URL)']);
  assert.equal(ran.out.trim(), 'k-live-123|postgres://u:p@db/shop');
  assert.equal(slpq(['vault', 'rm', 'API_KEY']).code, 0);
  assert.equal(slpq(['vault', 'get', 'API_KEY']).code, 1);
});

test('cli: own authority, identity for an agent, audit of a folder', () => {
  const ca = join(work, 'ca');
  assert.match(slpq(['ca', 'init', '--org', 'Acme', '--dir', ca]).out, /Authority created/);
  assert.match(slpq(['ca', 'issue', 'db.internal', '10.0.0.5', '--dir', ca, '--out', join(work, 'db')]).out, /Issued for db\.internal, 10\.0\.0\.5/);
  assert.ok(existsSync(join(work, 'db', 'fullchain.pem')) && existsSync(join(work, 'db', 'privkey.pem')));
  const id = slpq(['identity', 'new', 'agents/billing-7', '--org', 'acme', '--dir', ca, '--out', join(work, 'agent')]);
  assert.match(id.out, /slpq:\/\/acme\/agents\/billing-7/);
  assert.match(slpq(['identity', 'verify', join(work, 'agent', 'identity.json'), '--dir', ca]).out, /Valid: slpq:\/\/acme\/agents\/billing-7/);

  writeFileSync(join(work, 'legacy.js'), "require('crypto').createHash('md5');\n");
  const audit = slpq(['audit', '--path', work, '--report', 'report.md', '--cbom', 'cbom.json']);
  assert.equal(audit.code, 0, audit.err);
  assert.match(audit.out, /to fix now/);
  assert.match(readFileSync(join(work, 'report.md'), 'utf8'), /Fix now: MD5/);
  assert.equal(JSON.parse(readFileSync(join(work, 'cbom.json'), 'utf8')).bomFormat, 'CycloneDX');
});

test('cli: trust a network, issue, list, verify, revoke', async () => {
  const challengePort = await freePort();
  const net3 = await startDevNetwork({ count: 3, quorum: 2, dir: join(work, 'devnet'), challengePort });
  try {
    const peek = slpq(['network', 'trust', net3.manifestPath]);
    assert.match(peek.err, /Manifest fingerprint: [0-9a-f]{64}/);
    assert.equal(slpq(['network', 'show']).code, 1, 'nothing is trusted without --yes');
    assert.equal(slpq(['network', 'trust', net3.manifestPath, '--yes']).code, 0);
    assert.match(slpq(['network', 'show']).out, /2 of 3 validators must agree/);
    assert.match(slpq(['network', 'bundle']).out, /BEGIN CERTIFICATE/);

    const issued = await slpqAsync(['issue', 'shop.example.test', '--port', String(challengePort)]);
    assert.equal(issued.code, 0, issued.err);
    assert.match(issued.out, /Certificate issued for shop\.example\.test/);
    assert.match(issued.out, /Confirmed by [23] validators/);
    assert.match(slpq(['certs']).out, /shop\.example\.test\n {2}(29|30) days left/);
    const cert = join(home, 'certs', 'shop.example.test', 'cert.pem');
    const verified = (await slpqAsync(['verify', '--cert', cert, '--name', 'shop.example.test']));
    assert.equal(verified.code, 0, verified.err);
    assert.match(verified.out, /valid post-quantum certificate/);
    assert.match(verified.out, /Revocation: not revoked \(3 of 3 validators answered\)/);
    assert.match(verified.out, /Public logs: found in [23] validator log/);
    assert.equal((await slpqAsync(['verify', '--cert', cert, '--name', 'other.example.test'])).code, 1);
    assert.match((await slpqAsync(['renew'])).out, /shop\.example\.test: (29|30) days left, nothing to do/);
    assert.match((await slpqAsync(['revoke', 'shop.example.test'])).out, /Revoked the certificate/);
    const after = (await slpqAsync(['verify', '--cert', cert]));
    assert.equal(after.code, 1);
    assert.match(after.err, /was revoked/);
    assert.match(slpq(['certs']).out, /REVOKED/);
  } finally {
    await net3.close();
  }
});

test('cli: tunnel between two processes', async () => {
  const echo = net.createServer((s) => s.on('data', (d) => s.write(`echo:${d}`)).on('error', () => {}));
  await new Promise((r) => echo.listen(0, '127.0.0.1', r));
  const start = (args, pattern) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [join(root, 'bin', 'sltunnel.mjs'), ...args], { env, cwd: work });
      children.push(child);
      let text = '';
      const onData = (d) => {
        text += d;
        const m = pattern.exec(text);
        if (m) resolve(m[1]);
      };
      child.stdout.on('data', onData);
      child.stderr.on('data', onData);
      child.on('exit', () => reject(new Error(`exited early: ${text}`)));
      setTimeout(() => reject(new Error(`timeout: ${text}`)), 15000).unref();
    });
  try {
    const id = await start(['expose', `127.0.0.1:${echo.address().port}`, '--listen', '127.0.0.1:0'], /slpq tunnel connect (sltun1\.\S+)/);
    const port = await start(['connect', id], /Use 127\.0\.0\.1:(\d+)/);
    const answer = await new Promise((resolve, reject) => {
      const s = net.connect(Number(port), '127.0.0.1', () => s.write('ping'));
      s.on('data', (d) => {
        s.destroy();
        resolve(d.toString());
      });
      s.on('error', reject);
    });
    assert.equal(answer, 'echo:ping');
  } finally {
    echo.close();
  }
});
