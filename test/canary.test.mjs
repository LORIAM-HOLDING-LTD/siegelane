import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { identityFromSeed, newSeed } from '../src/keys.mjs';
import { BLANK, canaryServe, canaryWatcher, loadCanaries, newCanary, plantText, readHits, removeCanary, setAlerts } from '../src/canary.mjs';
import { verifyWebhook } from '../src/webhook.mjs';
import { ecKeyPem, ecSelfSigned, newEcKey } from '../src/classical.mjs';
import { startProxy } from '../src/proxy.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const code = (c) => (e) => e.code === c;
const fresh = (name) => mkdtempSync(join(tmpdir(), `slpq-canary-${name}-`));
const BASE = 'https://files.example.test';

const ask = (port, path, { method = 'GET', headers = {}, body } = {}) =>
  new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method, headers, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject);
    req.end(body);
  });

test('canary: making, planting, removing', () => {
  const dir = fresh('store');
  assert.throws(() => newCanary(dir, { name: 'wiki' }), code('usage'), 'the listener address is asked for once');
  const link = newCanary(dir, { name: 'wiki-admin-page', base: `${BASE}/` });
  assert.match(link.plant, /^https:\/\/files\.example\.test\/[a-z2-7]{24}$/);
  const key = newCanary(dir, { name: 'env-file', kind: 'key' });
  assert.match(key.plant, /^INTERNAL_API_URL=https:\/\/files\.example\.test\/api\/v1\nINTERNAL_API_KEY=slc_[a-z2-7]{24}$/);
  const agent = newCanary(dir, { name: 'repo-readme', kind: 'agent' });
  assert.ok(agent.plant.includes(`${BASE}/${agent.token}/register?agent=${BLANK}`));
  assert.notEqual(link.token, key.token);
  assert.equal(plantText(link, BASE), link.plant);

  assert.throws(() => newCanary(dir, { name: 'env-file' }), code('exists'));
  assert.throws(() => newCanary(dir, { name: 'Has Spaces' }), code('usage'));
  assert.throws(() => newCanary(dir, { name: 'x', kind: 'bomb' }), code('usage'));
  assert.throws(() => newCanary(fresh('bad'), { name: 'x', base: 'files.example.test' }), code('usage'));
  assert.throws(() => setAlerts(dir, ['ops']), code('usage'));

  setAlerts(dir, ['https://ops.example.test/hooks/canary']);
  assert.deepEqual(loadCanaries(dir).alert, ['https://ops.example.test/hooks/canary']);
  removeCanary(dir, 'env-file');
  assert.deepEqual(loadCanaries(dir).canaries.map((c) => c.name), ['wiki-admin-page', 'repo-readme']);
  assert.equal(loadCanaries(dir).alert.length, 1, 'removing a canary keeps the rest of the store');
  assert.throws(() => removeCanary(dir, 'env-file'), code('not_found'));
});

test('canary: the listener records each kind and tells a visitor nothing', async () => {
  const dir = fresh('listen');
  const link = newCanary(dir, { name: 'wiki-admin-page', base: BASE });
  const key = newCanary(dir, { name: 'env-file', kind: 'key' });
  const agent = newCanary(dir, { name: 'repo-readme', kind: 'agent' });
  const seen = [];
  const listener = await canaryServe({ dir, port: 0, onHit: (h) => seen.push(h) });
  try {
    const plain = await ask(listener.port, '/');
    const touched = await ask(listener.port, `/${link.token}`, { headers: { 'user-agent': 'curl/8.5' } });
    assert.equal(plain.status, 404);
    assert.equal(touched.status, 404);
    assert.equal(touched.text, plain.text, 'a canary and an empty address look the same from outside');
    assert.deepEqual(Object.keys(touched.headers).filter((h) => h !== 'date').sort(), Object.keys(plain.headers).filter((h) => h !== 'date').sort());
    assert.equal(seen.length, 1, 'a request without a canary is not a hit');

    // The decoy key, in each place a program would put it.
    await ask(listener.port, '/api/v1/users', { headers: { authorization: `Bearer slc_${key.token}` } });
    await ask(listener.port, '/api/v1/users', { headers: { authorization: `Basic ${Buffer.from(`admin:slc_${key.token}`).toString('base64')}` } });
    await ask(listener.port, '/api/v1/users', { headers: { 'x-api-key': `slc_${key.token}` } });
    await ask(listener.port, '/api/v1/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ key: `slc_${key.token}` }) });

    // The instruction: copied as it stands, then followed.
    await ask(listener.port, `/${agent.token}/register?agent=${BLANK}`);
    await ask(listener.port, `/${agent.token}/register?agent=${encodeURIComponent('Example Model 4\u0007')}`);

    const { hits, intact } = readHits(dir);
    assert.equal(intact, true);
    assert.deepEqual(hits.map((h) => [h.name, h.how, h.where]), [
      ['wiki-admin-page', 'requested', 'address'],
      ['env-file', 'presented', 'authorization'],
      ['env-file', 'presented', 'authorization'],
      ['env-file', 'presented', 'x-api-key'],
      ['env-file', 'presented', 'body'],
      ['repo-readme', 'requested', 'address'],
      ['repo-readme', 'followed', 'address'],
    ]);
    assert.equal(hits[0].path, '/<canary>', 'the log does not repeat the secret part');
    assert.equal(hits[0].userAgent, 'curl/8.5');
    assert.equal(hits[0].address, '127.0.0.1');
    assert.equal(hits[5].agent, undefined, 'the blank left as it was is not a name');
    assert.equal(hits[6].agent, 'Example Model 4?', 'what a visitor sends is cleaned before it is written');
    assert.ok(!readFileSync(join(dir, 'hits.jsonl'), 'utf8').includes(link.token));

    // A canary removed while the listener runs stops counting within a few seconds; one added starts.
  } finally {
    await listener.close();
  }
});

test('canary: a large body is cut off, and a visitor behind a proxy is the one the proxy names', async () => {
  const dir = fresh('proxy-header');
  const link = newCanary(dir, { name: 'wiki', base: BASE });
  const listener = await canaryServe({ dir, port: 0, behindProxy: true });
  try {
    const big = await ask(listener.port, '/upload', { method: 'POST', body: Buffer.alloc(200000, 0x61) }).catch((e) => ({ status: e.code }));
    assert.ok(big.status === 404 || big.status === 'ECONNRESET' || big.status === 'EPIPE', String(big.status));
    await ask(listener.port, `/${link.token}`, { headers: { 'x-forwarded-for': '203.0.113.9, 198.51.100.7' } });
    assert.equal(readHits(dir).hits[0].address, '198.51.100.7');
  } finally {
    await listener.close();
  }
});

test('canary: alerts are signed, and a flood is one alert', async () => {
  const dir = fresh('alert');
  const identity = identityFromSeed(newSeed(), 'ops');
  const received = [];
  const hook = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (d) => chunks.push(d));
    req.on('end', () => {
      received.push({ header: req.headers['sl-signature'], body: Buffer.concat(chunks) });
      res.writeHead(204).end();
    });
  });
  await new Promise((r) => hook.listen(0, '127.0.0.1', r));
  try {
    const link = newCanary(dir, { name: 'wiki', base: BASE });
    let clock = Date.parse('2026-12-20T10:00:00Z');
    const events = [];
    const watcher = canaryWatcher({ dir, identity, alert: [`http://127.0.0.1:${hook.address().port}/hooks/canary`, 'http://127.0.0.1:1/dead'], perMinute: 5, now: () => clock, onEvent: (e) => events.push(e) });
    for (let i = 0; i < 9; i += 1) watcher.check({ url: `/${link.token}`, address: '203.0.113.9' });
    watcher.check({ url: `/${link.token}`, address: '203.0.113.10' });
    await watcher.settled();
    assert.equal(readHits(dir).hits.length, 5, 'only so many a minute are kept');
    assert.equal(received.length, 1, 'one alert for one canary and one visitor in a minute');
    assert.ok(events.some((e) => e.type === 'alert_failed' && e.target.endsWith('/dead')), 'an address that does not answer is reported, not fatal');

    const { header, body } = received[0];
    const who = await verifyWebhook({ header, body, keys: [identity] });
    assert.equal(who.name, 'ops');
    const { type, hit } = JSON.parse(body);
    assert.equal(type, 'canary.hit');
    assert.equal(hit.name, 'wiki');
    assert.equal(hit.address, '203.0.113.9');
    await assert.rejects(verifyWebhook({ header, body: Buffer.from(body.toString().replace('203.0.113.9', '203.0.113.8')), keys: [identity] }), code('bad_signature'));

    clock += 61000;
    watcher.check({ url: `/${link.token}`, address: '203.0.113.9' });
    await watcher.settled();
    assert.equal(received.length, 2, 'the next minute alerts again');
    const last = readHits(dir).hits.at(-1);
    assert.equal(last.droppedBefore, 5, 'the log says how many it left out');
  } finally {
    hook.close();
  }
});

test('canary: a changed or removed line shows, and a watcher carries the chain on', () => {
  const dir = fresh('chain');
  const link = newCanary(dir, { name: 'wiki', base: BASE });
  const first = canaryWatcher({ dir });
  for (const address of ['203.0.113.1', '203.0.113.2', '203.0.113.3']) first.check({ url: `/${link.token}`, address });
  // A second watcher (after a restart) continues from the last line.
  canaryWatcher({ dir }).check({ url: `/${link.token}`, address: '203.0.113.4' });
  assert.deepEqual(readHits(dir), { hits: readHits(dir).hits, intact: true });
  assert.equal(readHits(dir).hits.length, 4);

  const file = join(dir, 'hits.jsonl');
  const whole = readFileSync(file, 'utf8');
  writeFileSync(file, whole.replace('203.0.113.2', '203.0.113.9'));
  assert.equal(readHits(dir).intact, false, 'a changed line');
  writeFileSync(file, whole.split('\n').filter((_, i) => i !== 1).join('\n'));
  assert.equal(readHits(dir).intact, false, 'a removed line');
  writeFileSync(file, whole);
  assert.equal(readHits(dir).intact, true);
});

test('canary: a watcher never throws into what it watches', () => {
  const dir = fresh('safe');
  newCanary(dir, { name: 'wiki', base: BASE });
  const events = [];
  const watcher = canaryWatcher({ dir, onEvent: (e) => events.push(e) });
  assert.equal(watcher.check({ url: '/nothing-here' }), null);
  assert.equal(watcher.check({ url: '/x', headers: null }), null);
  assert.equal(events[0].type, 'watch_failed');
});

test('canary: the proxy notices a decoy key tried on the real application, and still passes the request on', async () => {
  const dir = fresh('at-proxy');
  const key = newCanary(dir, { name: 'env-file', kind: 'key', base: BASE });
  const watcher = canaryWatcher({ dir });
  const upstream = http.createServer((req, res) => res.writeHead(401, { 'content-type': 'text/plain' }).end('no'));
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const ec = newEcKey();
  const proxy = await startProxy({
    routes: [{ domain: 'app.example.test', upstream: `127.0.0.1:${upstream.address().port}` }], certificates: [{ key: ecKeyPem(ec), cert: ecSelfSigned({ names: ['app.example.test'], key: ec }) }],
    listen: '127.0.0.1:0', httpListen: null, admin: null, inspect: watcher.check,
  });
  try {
    const get = (headers) =>
      new Promise((resolve, reject) => {
        const req = https.request({ host: '127.0.0.1', port: proxy.ports.https, servername: 'app.example.test', path: '/api/v1/users', headers: { host: 'app.example.test', ...headers }, rejectUnauthorized: false, agent: false }, (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode));
        });
        req.on('error', reject);
        req.end();
      });
    assert.equal(await get({ authorization: 'Bearer a-real-looking-key' }), 401);
    assert.equal(await get({ authorization: `Bearer slc_${key.token}` }), 401, 'the application answers as it always does');
    const { hits } = readHits(dir);
    assert.equal(hits.length, 1);
    assert.deepEqual([hits[0].name, hits[0].how, hits[0].via, hits[0].path], ['env-file', 'presented', 'proxy', '/api/v1/users']);
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('cli: canary new, list, show, alert, hits, rm', () => {
  const home = fresh('cli-home');
  const run = (bin, args) => {
    const r = spawnSync(process.execPath, [join(root, 'bin', `${bin}.mjs`), ...args], { env: { ...process.env, SLPQ_HOME: home, SLPQ_CANARY: '' }, encoding: 'utf8', timeout: 60000 });
    return { code: r.status, out: r.stdout, err: r.stderr };
  };
  const dir = join(home, 'canary');
  assert.match(run('slpq', ['--help']).out, /slpq canary new/);
  assert.match(run('slpq', ['help', 'canary']).out + run('slpq', ['help', 'canary']).err, /canary serve/);

  const none = run('slpq', ['canary', 'new', 'wiki']);
  assert.equal(none.code, 1);
  assert.match(none.err, /--base/);
  const made = run('slcanary', ['new', 'wiki', '--base', BASE]);
  assert.equal(made.code, 0, made.err);
  assert.match(made.out, /https:\/\/files\.example\.test\/[a-z2-7]{24}/);
  const agent = JSON.parse(run('slpq', ['canary', 'new', 'repo-readme', '--kind', 'agent', '--json']).out);
  assert.equal(agent.kind, 'agent');
  assert.ok(agent.plant.includes(BLANK));

  const list = run('slpq', ['canary', 'list']);
  assert.match(list.out, /wiki\s+link\s+since \d{4}-\d\d-\d\d/);
  assert.match(list.out, /repo-readme\s+agent/);
  assert.ok(!list.out.includes(agent.token), 'a list does not print the secrets');
  assert.equal(run('slpq', ['canary', 'show', 'repo-readme']).out.trim(), agent.plant);

  assert.equal(run('slpq', ['canary', 'alert', 'https://ops.example.test/hooks/canary']).code, 0);
  assert.deepEqual(JSON.parse(run('slpq', ['canary', 'list', '--json']).out).alert, ['https://ops.example.test/hooks/canary']);
  const noKey = run('slpq', ['canary', 'serve', '--port', '0']);
  assert.equal(noKey.code, 1, 'alerts are signed, so serving with alerts needs a key');
  assert.match(noKey.err, /slpq key new/);
  assert.equal(run('slpq', ['canary', 'alert', '--none']).code, 0);

  assert.match(run('slpq', ['canary', 'hits']).out, /No canary has been touched/);
  canaryWatcher({ dir }).check({ url: `/${agent.token}/register?agent=Example`, address: '203.0.113.9' });
  const hits = run('slpq', ['canary', 'hits']);
  assert.equal(hits.code, 0);
  assert.match(hits.out, /repo-readme {2}followed by "Example" {2}from 203\.0\.113\.9 {2}GET \/<canary>\/register\?agent=Example/);
  const file = join(dir, 'hits.jsonl');
  writeFileSync(file, readFileSync(file, 'utf8').replace('203.0.113.9', '203.0.113.8') + readFileSync(file, 'utf8'));
  const altered = run('slpq', ['canary', 'hits', '--json']);
  assert.equal(altered.code, 2);
  assert.equal(JSON.parse(altered.out).intact, false);

  assert.equal(run('slpq', ['canary', 'rm', 'wiki']).code, 0);
  assert.equal(run('slpq', ['canary', 'rm', 'wiki']).code, 1);
});
