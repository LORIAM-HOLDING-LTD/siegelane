// SLDrop: end-to-end encrypted file sharing.
//
// The sender encrypts on their own machine and uploads only ciphertext to a
// relay. The relay cannot read anything: not the content, not the file name.
// Two ways to address a file:
//   - to a person's public key (X-Wing: X25519 + ML-KEM-768), or
//   - as a link whose secret part (after "#") never reaches the relay.
// A drop expires, and by default can be downloaded once.
import http from 'node:http';
import https from 'node:https';
import { randomBytes } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import { b64u, fail, SlpqError, unb64u } from './bytes.mjs';
import { decryptStream, encryptStream } from './envelope.mjs';
import { identityFromSeed, newSeed } from './keys.mjs';

const ID = /^[A-Za-z0-9_-]{22}$/;

/**
 * A relay: stores opaque blobs until they expire or are fetched. Run it behind TLS (for example `slpq proxy`).
 * With `behindProxy`, the sender's address is the last entry of x-forwarded-for, which is the one the proxy
 * directly in front added; set it only when every connection really comes through that proxy.
 */
export const dropServe = ({ dir, port = 8450, host = '127.0.0.1', maxBytes = 2 * 1024 ** 3, maxTotalBytes = 50 * 1024 ** 3, perAddressPerHour = 30, defaultHours = 24, maxHours = 168, behindProxy = false, onEvent = () => {} }) =>
  new Promise((resolve, reject) => {
    mkdirSync(dir, { recursive: true });
    const meta = (id) => join(dir, `${id}.json`);
    const blob = (id) => join(dir, `${id}.bin`);
    const remove = (id) => {
      rmSync(meta(id), { force: true });
      rmSync(blob(id), { force: true });
    };
    const sweep = () => {
      for (const f of readdirSync(dir)) {
        if (!f.endsWith('.json')) continue;
        try {
          if (JSON.parse(readFileSync(join(dir, f), 'utf8')).expires < Date.now()) remove(f.slice(0, -5));
        } catch {
          // Half-written entry: the next sweep takes it.
        }
      }
    };
    // Uploads are open to anyone, so the relay protects its disk: a total cap and a per-address rate.
    const stored = () => readdirSync(dir).filter((f) => f.endsWith('.bin') || f.endsWith('.part')).reduce((n, f) => n + (statSync(join(dir, f), { throwIfNoEntry: false })?.size ?? 0), 0);
    const uploads = new Map();
    const allowed = (address) => {
      const now = Date.now();
      const recent = (uploads.get(address) ?? []).filter((t) => now - t < 3600e3);
      if (uploads.size > 20000) uploads.clear();
      uploads.set(address, [...recent, now]);
      return recent.length < perAddressPerHour;
    };
    const senderOf = (req) => (behindProxy && String(req.headers['x-forwarded-for'] ?? '').split(',').pop().trim()) || req.socket.remoteAddress || 'unknown';
    const timer = setInterval(sweep, 600e3);
    timer.unref();
    const send = (res, code, body) => {
      res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
      res.end(JSON.stringify(body));
    };
    const server = http.createServer(async (req, res) => {
      const url = new URL(req.url, 'http://relay');
      try {
        if (req.method === 'POST' && url.pathname === '/d') {
          if (!allowed(senderOf(req))) return send(res, 429, { error: { code: 'rate_limited', message: 'Too many uploads from this address; try again in an hour' } });
          sweep();
          if (stored() >= maxTotalBytes) return send(res, 507, { error: { code: 'relay_full', message: 'This relay is full at the moment' } });
          const hours = Math.min(maxHours, Math.max(1, Number(url.searchParams.get('hours')) || defaultHours));
          const downloads = Math.min(100, Math.max(1, Number(url.searchParams.get('downloads')) || 1));
          const id = b64u(randomBytes(16));
          let size = 0;
          const limit = new Transform({
            transform(chunk, _e, done) {
              size += chunk.length;
              done(size > maxBytes ? new SlpqError('too_large', 'The file is larger than this relay accepts') : null, chunk);
            },
          });
          try {
            await pipeline(req, limit, createWriteStream(`${blob(id)}.part`));
          } catch (e) {
            rmSync(`${blob(id)}.part`, { force: true });
            return send(res, e.code === 'too_large' ? 413 : 400, { error: { code: e.code ?? 'upload_failed', message: e.message } });
          }
          renameSync(`${blob(id)}.part`, blob(id));
          writeFileSync(meta(id), JSON.stringify({ expires: Date.now() + hours * 3600e3, downloads, size }));
          onEvent({ type: 'stored', id, size });
          return send(res, 201, { id, expires: new Date(Date.now() + hours * 3600e3).toISOString(), downloads });
        }
        const m = /^\/d\/([A-Za-z0-9_-]{22})$/.exec(url.pathname);
        if (req.method === 'GET' && m && existsSync(meta(m[1]))) {
          const id = m[1];
          const info = JSON.parse(readFileSync(meta(id), 'utf8'));
          if (info.expires < Date.now() || info.downloads < 1) {
            remove(id);
            return send(res, 404, { error: { code: 'gone', message: 'This drop has expired or was already collected' } });
          }
          // Count the download before sending, so two people cannot both collect a one-time drop.
          writeFileSync(meta(id), JSON.stringify({ ...info, downloads: info.downloads - 1 }));
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': info.size, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
          await pipeline(createReadStream(blob(id)), res).catch(() => {});
          if (info.downloads - 1 < 1) remove(id);
          onEvent({ type: 'collected', id });
          return undefined;
        }
        return send(res, 404, { error: { code: 'gone', message: 'This drop has expired or was already collected' } });
      } catch {
        return send(res, 500, { error: { code: 'internal', message: 'The relay hit an unexpected error' } });
      }
    });
    server.on('error', reject);
    server.listen(port, host, () =>
      resolve({
        port: server.address().port,
        sweep,
        close: () => {
          clearInterval(timer);
          server.closeAllConnections?.();
          return new Promise((r) => server.close(r));
        },
      }),
    );
  });

const libFor = (url) => (url.protocol === 'https:' ? https : http);

// The file name travels inside the encryption: 2 bytes length, JSON, then the content.
const withName = (name) => {
  const info = Buffer.from(JSON.stringify({ name }), 'utf8');
  const head = Buffer.alloc(2);
  head.writeUInt16BE(info.length);
  let first = true;
  return new Transform({
    transform(chunk, _e, done) {
      if (first) {
        first = false;
        this.push(Buffer.concat([head, info]));
      }
      done(null, chunk);
    },
    flush(done) {
      if (first) this.push(Buffer.concat([head, info]));
      done();
    },
  });
};

/** Encrypt a file and upload it. Returns the link (or the id, when sent to a public key). */
export const dropSend = async ({ file, relay, to, hours, downloads }) => {
  if (!existsSync(file) || !statSync(file).isFile()) fail('no_file', `No file at ${file}`);
  const base = new URL(relay);
  const linkKey = to?.length ? null : identityFromSeed(newSeed(), 'drop');
  const recipients = to?.length ? to : [linkKey.public];
  const target = new URL(`/d?${new URLSearchParams({ ...(hours ? { hours } : {}), ...(downloads ? { downloads } : {}) })}`, base);
  const answer = await new Promise((resolve, reject) => {
    const req = libFor(target).request(target, { method: 'POST', headers: { 'content-type': 'application/octet-stream' } }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => {
        let json = {};
        try {
          json = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          // Not JSON.
        }
        if (res.statusCode !== 201) reject(new SlpqError(json.error?.code ?? 'upload_failed', json.error?.message ?? `The relay answered ${res.statusCode}`));
        else resolve(json);
      });
    });
    req.on('error', (e) => reject(new SlpqError('unreachable', `Could not reach the relay: ${e.code ?? e.message}`)));
    pipeline(createReadStream(file), withName(basename(file)), encryptStream({ recipients }), req).catch((e) => reject(e));
  });
  const address = new URL(`/d/${answer.id}`, base).toString();
  return { id: answer.id, expires: answer.expires, downloads: answer.downloads, link: linkKey ? `${address}#${b64u(linkKey.seed)}` : address };
};

/** Download and decrypt. Give `identity` for a drop sent to your public key; a link carries its own key. */
export const dropReceive = async ({ link, identity, outDir = '.' }) => {
  const url = new URL(link);
  const secret = url.hash.slice(1);
  url.hash = '';
  if (!ID.test(url.pathname.split('/').pop() ?? '')) fail('bad_link', 'That is not a drop link');
  const key = secret ? identityFromSeed(unb64u(secret), 'drop') : identity ?? fail('no_key', 'This drop was sent to a public key: give your key with --key');
  const res = await new Promise((resolve, reject) => {
    libFor(url)
      .get(url, resolve)
      .on('error', (e) => reject(new SlpqError('unreachable', `Could not reach the relay: ${e.code ?? e.message}`)));
  });
  if (res.statusCode !== 200) {
    res.resume();
    fail('gone', 'This drop has expired or was already collected');
  }
  mkdirSync(outDir, { recursive: true });
  const temp = join(outDir, `.slpq-drop-${b64u(randomBytes(6))}.part`);
  let name = null;
  let pending = Buffer.alloc(0);
  const splitName = new Transform({
    transform(chunk, _e, done) {
      if (name !== null) return done(null, chunk);
      pending = Buffer.concat([pending, chunk]);
      if (pending.length < 2 || pending.length < 2 + pending.readUInt16BE(0)) return done();
      const length = pending.readUInt16BE(0);
      try {
        name = basename(String(JSON.parse(pending.subarray(2, 2 + length).toString('utf8')).name)).replace(/[^\w.\- ()]/g, '_') || 'file';
      } catch {
        return done(new SlpqError('bad_drop', 'The drop is malformed'));
      }
      return done(null, pending.subarray(2 + length));
    },
  });
  try {
    await pipeline(res, decryptStream({ identity: key }), splitName, createWriteStream(temp));
  } catch (e) {
    rmSync(temp, { force: true });
    throw e instanceof SlpqError ? e : new SlpqError('decrypt_failed', 'The download was cut short or changed');
  }
  if (name === null) {
    rmSync(temp, { force: true });
    fail('bad_drop', 'The drop is malformed');
  }
  let target = join(outDir, name);
  for (let i = 1; existsSync(target); i++) target = join(outDir, `${i}-${name}`);
  renameSync(temp, target);
  return { file: target, name: basename(target), size: statSync(target).size };
};
