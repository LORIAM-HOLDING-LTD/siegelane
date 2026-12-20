// The client side of the network: ask for a certificate, keep it renewed,
// revoke it, and verify anybody's certificate against the network.
import http from 'node:http';
import tls from 'node:tls';
import { promises as dnsPromises } from 'node:dns';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { b64u, canonical, fail, hex, SlpqError, utf8 } from './bytes.mjs';
import { identityFromSeed, keyToPem, loadKey, mldsaSign, newSeed } from './keys.mjs';
import { leafHash, verifyInclusion } from './log.mjs';
import { challengeFor, loadManifest, trustBundle, verifyGenesis, verifyNetworkCertificate, verifyUpdate } from './network.mjs';
import { verifySigned } from './validator.mjs';
import { buildRequest, certificatesFromPem, parseCertificate, parseRequest, privateKeyPem } from './x509.mjs';

export const PQ_GROUP = 'X25519MLKEM768';
export const homeDir = () => process.env.SLPQ_HOME || join(homedir(), '.slpq');

const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'));
const writeJson = (path, value, mode) => writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, mode ? { mode } : undefined);

const call = async (url, init) => {
  let res;
  try {
    res = await fetch(url, { ...init, signal: AbortSignal.timeout(init?.timeout ?? 60000) });
  } catch (e) {
    throw new SlpqError('unreachable', `Could not reach ${new URL(url).host}: ${e.cause?.code ?? e.message}`);
  }
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new SlpqError(json.error?.code ?? 'failed', json.error?.message ?? `${new URL(url).host} answered ${res.status}`);
  return json;
};
const post = (url, body) => call(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

// ---- which network you trust ------------------------------------------------

/** Read a manifest from a file path or an https/http address. */
export const fetchManifest = async (source) => {
  if (/^https?:\/\//.test(source)) return call(source.endsWith('/v1/manifest') ? source : `${source.replace(/\/+$/, '')}/v1/manifest`);
  try {
    return readJson(source);
  } catch {
    return fail('no_manifest', `No network manifest at ${source}`);
  }
};

/**
 * Start trusting a network. A first manifest proves nothing by itself, so the
 * caller must show its hash to a person (or pin it) before calling this.
 */
export const trustNetwork = (home, manifestInput) => {
  const m = manifestInput.epoch === 1 ? verifyGenesis(manifestInput) : loadManifest(manifestInput);
  mkdirSync(join(home, 'manifests'), { recursive: true });
  const { hash, hashHex, validators, ...plain } = m;
  const doc = { ...plain, validators: validators.map(({ certDer, publicKey, subjectRaw, keyHash, ...v }) => v) };
  writeJson(join(home, 'manifests', `${m.hashHex}.json`), doc);
  writeJson(join(home, 'network.json'), { current: m.hashHex });
  return m;
};

/** Every manifest you trust, newest first. */
export const trustedManifests = (home) => {
  const pointer = join(home, 'network.json');
  if (!existsSync(pointer)) fail('no_network', 'No network chosen yet. Run: slpq init --network public   (or give the manifest file or a validator address of another network)');
  const { current } = readJson(pointer);
  const all = readdirSync(join(home, 'manifests')).map((f) => loadManifest(readJson(join(home, 'manifests', f))));
  const first = all.find((m) => m.hashHex === current) ?? fail('no_network', 'The chosen network manifest is missing');
  return [first, ...all.filter((m) => m !== first).sort((a, b) => b.epoch - a.epoch)];
};

/** Follow the network to newer manifests, each approved by a quorum of the one before. */
export const updateNetwork = async (home) => {
  let [current] = trustedManifests(home);
  let steps = 0;
  for (const v of current.validators) {
    try {
      let next = await call(`${v.url}/v1/manifest`, { timeout: 10000 });
      while (next.epoch > current.epoch && steps < 50) {
        if (next.epoch !== current.epoch + 1) break; // A validator serving history would be needed to skip ahead.
        current = verifyUpdate(current, next);
        trustNetwork(home, next);
        steps += 1;
        next = await call(`${v.url}/v1/manifest`, { timeout: 10000 });
      }
    } catch (e) {
      if (e.code === 'bad_manifest') throw e;
    }
  }
  return { manifest: current, steps };
};

// ---- asking for a certificate -----------------------------------------------

/** Answer the HTTP proof on a port until closed (use when nothing else listens on port 80). */
export const serveChallenge = (challenge, { port = 80, host = '0.0.0.0' } = {}) =>
  new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.method === 'GET' && req.url === challenge.path) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(challenge.content);
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    server.on('error', (e) => reject(new SlpqError('port_busy', e.code === 'EADDRINUSE' ? `Port ${port} is already in use: use --webroot or --dns instead` : `Cannot listen on port ${port}: ${e.message}`)));
    server.listen(port, host, () => resolve({ port: server.address().port, close: () => new Promise((r) => server.close(r)) }));
  });

/** Put the HTTP proof in a folder an existing web server already serves. */
export const writeChallenge = (challenge, webroot) => {
  const dir = join(webroot, '.well-known', 'slpq-challenge');
  mkdirSync(dir, { recursive: true });
  const file = join(dir, challenge.token);
  writeFileSync(file, challenge.content);
  return { close: () => rmSync(file, { force: true }) };
};

/** Wait until the TXT proof is visible from here (validators look for themselves afterwards). */
export const waitForDns = async (names, challenge, { resolver = dnsPromises, tries = 60, pause = 5000 } = {}) => {
  for (let i = 0; i < tries; i++) {
    const seen = await Promise.all(
      names.map(async (n) => {
        try {
          return (await resolver.resolveTxt(challenge.dnsName(n))).some((parts) => parts.join('').trim() === challenge.content);
        } catch {
          return false;
        }
      }),
    );
    if (seen.every(Boolean)) return true;
    await new Promise((r) => setTimeout(r, pause));
  }
  return false;
};

/** A new key and the request for it. The challenge says what proof to put where. */
export const newOrder = (names, identity = identityFromSeed(newSeed(), 'certificate')) => {
  const lower = names.map((n) => String(n).toLowerCase());
  const csr = buildRequest({ names: lower, mldsa: identity.mldsa });
  return { identity, names: lower, csr, challenge: challengeFor(parseRequest(csr).spkiHash) };
};

/** Send the request to a validator (any will do; the rest are tried if one fails) and check what comes back. */
export const submitOrder = async (order, manifest, { days, prefer } = {}) => {
  const candidates = [...manifest.validators].sort(() => Math.random() - 0.5);
  if (prefer) candidates.sort((a, b) => (b.id === prefer || b.name === prefer) - (a.id === prefer || a.name === prefer));
  const errors = [];
  for (const v of candidates) {
    try {
      const answer = await post(`${v.url}/v1/issue`, { csr: order.csr.toString('base64'), days });
      const [certDer] = certificatesFromPem(answer.certificate);
      // Never trust the answer: check the quorum ourselves before anything is saved.
      const verified = verifyNetworkCertificate(certDer, { manifests: [manifest], name: order.names[0] });
      if (!parseCertificate(certDer).publicKey.equals(order.identity.mldsa.publicKey)) fail('bad_answer', 'The validator returned a certificate for another key');
      return { ...answer, verified };
    } catch (e) {
      // These mean the request itself is the problem: another validator would say the same.
      if (['validation_failed', 'policy', 'rate_limited'].includes(e.code)) throw e;
      errors.push(`${v.name}: ${e.message}`);
    }
  }
  return fail('no_validator', `No validator could issue the certificate. ${errors.join('; ')}`);
};

const certDir = (home, name) => join(home, 'certs', name.replace(/[^a-z0-9.-]/g, '_'));

export const saveCertificate = (home, order, answer, how) => {
  const dir = certDir(home, order.names[0]);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'identity.key'), keyToPem(order.identity), { mode: 0o600 });
  writeFileSync(join(dir, 'privkey.pem'), privateKeyPem(order.identity.mldsaSeed), { mode: 0o600 });
  writeFileSync(join(dir, 'cert.pem'), answer.certificate);
  writeFileSync(join(dir, 'chain.pem'), answer.chain);
  writeFileSync(join(dir, 'fullchain.pem'), answer.certificate + answer.chain);
  writeJson(join(dir, 'meta.json'), {
    names: order.names,
    serial: answer.verified.serial,
    notBefore: answer.verified.notBefore.toISOString(),
    notAfter: answer.verified.notAfter.toISOString(),
    network: answer.verified.network,
    issuer: answer.verified.issuer,
    attestedBy: answer.verified.attestedBy,
    how,
  });
  return dir;
};

export const listCertificates = (home) => {
  const dir = join(home, 'certs');
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((name) => existsSync(join(dir, name, 'meta.json')))
    .map((name) => ({ dir: join(dir, name), ...readJson(join(dir, name, 'meta.json')) }));
};

export const findCertificate = (home, name) => listCertificates(home).find((c) => c.names.includes(String(name).toLowerCase())) ?? fail('no_certificate', `No certificate for ${name} here`);

/**
 * The whole flow: order, show the proof, submit, save.
 * `how` = { mode: 'standalone' | 'webroot' | 'dns' | 'manual', port, webroot }.
 * `onProof(challenge, names)` is called when a person has to do something (dns, manual).
 */
export const issueCertificate = async ({ home, names, how = { mode: 'standalone' }, days, prefer, onProof = () => {}, resolver }) => {
  const [manifest] = trustedManifests(home);
  const order = newOrder(names);
  let cleanup = { close: () => {} };
  if (how.mode === 'standalone') cleanup = await serveChallenge(order.challenge, { port: how.port ?? 80 });
  else if (how.mode === 'webroot') cleanup = writeChallenge(order.challenge, how.webroot ?? fail('no_webroot', 'Give the folder with --webroot'));
  else if (how.mode === 'publish') {
    // The caller already runs a web server on port 80 (the proxy does) and publishes the proof itself.
    await how.publish(order.challenge.path, order.challenge.content);
    cleanup = { close: () => how.unpublish?.(order.challenge.path) };
  } else if (how.mode === 'dns') {
    await onProof(order.challenge, order.names);
    if (!(await waitForDns(order.names, order.challenge, { resolver, ...how.wait }))) fail('validation_failed', 'The TXT record did not appear in time');
  } else await onProof(order.challenge, order.names);
  try {
    const answer = await submitOrder(order, manifest, { days, prefer });
    return { dir: saveCertificate(home, order, answer, how), ...answer.verified, manifest: undefined };
  } finally {
    await cleanup.close();
  }
};

/** Renew every certificate that has less than `within` days left (or all with `force`). */
export const renewCertificates = async ({ home, within = 10, force = false, only, onProof, now = new Date(), resolver }) => {
  const results = [];
  for (const c of listCertificates(home)) {
    if (only && !c.names.includes(only)) continue;
    const daysLeft = (new Date(c.notAfter) - now) / 86400e3;
    if (!force && daysLeft > within) {
      results.push({ names: c.names, renewed: false, daysLeft: Math.floor(daysLeft) });
      continue;
    }
    try {
      const done = await issueCertificate({ home, names: c.names, how: c.how, onProof, resolver });
      results.push({ names: c.names, renewed: true, notAfter: done.notAfter });
    } catch (e) {
      results.push({ names: c.names, renewed: false, error: e.message, daysLeft: Math.floor(daysLeft) });
    }
  }
  return results;
};

/** Revoke with the certificate's own key. Any validator accepts it and tells the others. */
export const revokeCertificate = async ({ home, name }) => {
  const c = findCertificate(home, name);
  const [manifest] = trustedManifests(home);
  const identity = loadKey(join(c.dir, 'identity.key'));
  const [certDer] = certificatesFromPem(readFileSync(join(c.dir, 'cert.pem'), 'utf8'));
  const body = { certificate: certDer.toString('base64'), sig: b64u(mldsaSign(identity.mldsa.secretKey, 'revoke', utf8(`revoke:${c.serial}`))), by: 'holder' };
  const errors = [];
  for (const v of manifest.validators) {
    try {
      const answer = await post(`${v.url}/v1/revoke`, body);
      writeJson(join(c.dir, 'meta.json'), { ...readJson(join(c.dir, 'meta.json')), revokedAt: answer.revokedAt });
      return { serial: c.serial, names: c.names, revokedAt: answer.revokedAt, via: v.name };
    } catch (e) {
      errors.push(`${v.name}: ${e.message}`);
    }
  }
  return fail('no_validator', `No validator accepted the revocation. ${errors.join('; ')}`);
};

// ---- verifying --------------------------------------------------------------

/** Ask the validators whether a certificate was revoked. One signed "revoked" is enough. */
export const checkStatus = async (verified) => {
  const m = verified.manifest;
  const answers = await Promise.allSettled(m.validators.map((v) => call(`${v.url}/v1/status?serial=${verified.serial}`, { timeout: 8000 })));
  let asked = 0;
  let revokedAt = null;
  answers.forEach((a, i) => {
    if (a.status !== 'fulfilled' || a.value.validator !== m.validators[i].id || a.value.serial !== verified.serial || !verifySigned(m, 'status', a.value)) return;
    asked += 1;
    if (a.value.status === 'revoked') revokedAt = a.value.revokedAt;
  });
  return { answered: asked, of: m.validators.length, revoked: revokedAt !== null, revokedAt };
};

/** Check that each attesting validator really has the certificate in its public log. */
export const checkLogs = async (verified) => {
  const m = verified.manifest;
  const results = await Promise.allSettled(
    verified.attestedBy.map(async (a) => {
      const v = m.validators.find((x) => x.id === a.id);
      const found = await call(`${v.url}/v1/log/find?core=${verified.core}`, { timeout: 8000 });
      const ok =
        found.head?.validator === v.id &&
        verifySigned(m, 'sth', found.head) &&
        found.entry?.core === verified.core &&
        verifyInclusion({ leaf: leafHash(utf8(canonical(found.entry))), index: found.index, size: found.head.size, proof: found.proof, root: found.head.root });
      if (!ok) throw new SlpqError('bad_log_proof', `${v.name} gave a log proof that does not check out`);
      return { validator: v.name, index: found.index, size: found.head.size };
    }),
  );
  return {
    logged: results.filter((r) => r.status === 'fulfilled').map((r) => r.value),
    problems: results.filter((r) => r.status === 'rejected').map((r) => r.reason.message),
  };
};

/** TLS options that make a plain Node client accept only quorum-attested network certificates. */
export const networkTlsOptions = (manifests, { requirePostQuantum = true } = {}) => {
  const list = (Array.isArray(manifests) ? manifests : [manifests]).map((m) => (m.hash ? m : loadManifest(m)));
  return {
    ca: list.map(trustBundle).join(''),
    minVersion: 'TLSv1.3',
    ...(requirePostQuantum ? { ecdhCurve: PQ_GROUP } : {}),
    checkServerIdentity: (host, peer) => {
      try {
        verifyNetworkCertificate(peer.raw, { manifests: list, name: host });
        return undefined;
      } catch (e) {
        return e;
      }
    },
  };
};

/** Connect to a host, read its certificate, and check it against the network. */
export const verifyHost = async ({ home, manifests, host, port = 443, address, online = true, timeout = 10000 }) => {
  const trusted = manifests ?? trustedManifests(home);
  const handshake = (curve) =>
    new Promise((resolve, reject) => {
      const socket = tls.connect({ host: address ?? host, port, servername: host, ca: trusted.map(trustBundle).join(''), rejectUnauthorized: false, minVersion: 'TLSv1.3', ...(curve ? { ecdhCurve: curve } : {}), timeout }, () => {
        const peer = socket.getPeerCertificate(true);
        const result = { raw: peer?.raw, chainTrusted: socket.authorized, protocol: socket.getProtocol(), cipher: socket.getCipher()?.name };
        socket.end();
        resolve(result);
      });
      socket.on('timeout', () => socket.destroy(new Error('timeout')));
      socket.on('error', reject);
    });
  let seen;
  let postQuantumKeyExchange = true;
  try {
    seen = await handshake(PQ_GROUP);
  } catch {
    postQuantumKeyExchange = false;
    try {
      seen = await handshake(null);
    } catch (e) {
      fail('unreachable', `Could not complete a TLS 1.3 handshake with ${host}:${port}: ${e.code ?? e.message}`);
    }
  }
  if (!seen.raw) fail('no_certificate', `${host} presented no certificate`);
  let cert;
  try {
    cert = parseCertificate(seen.raw);
  } catch {
    fail('not_post_quantum', `${host} presents a classical certificate (RSA or elliptic curve), not a post-quantum one`);
  }
  const verified = verifyNetworkCertificate(cert, { manifests: trusted, name: host });
  const out = { host, port, ...verified, protocol: seen.protocol, cipher: seen.cipher, postQuantumKeyExchange, postQuantumCertificate: true };
  if (online) {
    out.status = await checkStatus(verified);
    if (out.status.revoked) fail('revoked', `The certificate of ${host} was revoked on ${out.status.revokedAt}`);
    if (out.status.answered === 0) fail('status_unknown', 'No validator could be reached, so it is not known whether this certificate was revoked. Use --offline to check the certificate alone.');
    out.logs = await checkLogs(verified);
  }
  delete out.manifest;
  return out;
};

/** Check a certificate file against the network (no connection to the site). */
export const verifyCertificateFile = async ({ home, manifests, path, name, online = false }) => {
  const [certDer] = certificatesFromPem(readFileSync(path, 'utf8'));
  if (!certDer) fail('bad_certificate', `${path} holds no certificate`);
  const verified = verifyNetworkCertificate(certDer, { manifests: manifests ?? trustedManifests(home), name });
  const out = { ...verified };
  if (online) {
    out.status = await checkStatus(verified);
    if (out.status.revoked) fail('revoked', `This certificate was revoked on ${out.status.revokedAt}`);
    if (out.status.answered === 0) fail('status_unknown', 'No validator could be reached, so it is not known whether this certificate was revoked. Use --offline to check the certificate alone.');
    out.logs = await checkLogs(verified);
  }
  delete out.manifest;
  return out;
};

export { hex };
