// A validator node of the SiegeLane Quantum Trust Network.
//
// It does four things:
//   attest  - check, on its own, that a requester controls the names in a
//             certificate body, and sign that body
//   issue   - build a certificate for a request, collect attestations from a
//             quorum of validators, and sign the final certificate
//   log     - record everything it attested, issued or revoked in a public
//             append-only log that anyone can audit
//   revoke  - accept a revocation signed by the certificate's own key (or by
//             the issuing validator) and answer status questions
import http from 'node:http';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { b64u, canonical, fail, hex, sha256, SlpqError, unb64u, utf8 } from './bytes.mjs';
import { mldsaSign, mldsaVerify } from './keys.mjs';
import { MerkleLog } from './log.mjs';
import { attest, attestationExtension, challengeFor, checkAttestation, checkBody, isPublicName, loadManifest, validatorId, verifyNetworkCertificate } from './network.mjs';
import { validateName } from './validate.mjs';
import { OID, certificatePem, leafTbs, parseCertificate, parseRequest, parseTbs, rootCertificate, signTbs, tbsWithout } from './x509.mjs';

const STATUS = { bad_json: 400, policy: 400, bad_request: 400, bad_certificate: 400, validation_failed: 422, rate_limited: 429, not_found: 404, no_quorum: 503, too_large: 413 };

/** Simple fixed-window counter: at most `limit` events per key per window. */
const limiter = (limit, windowMs) => {
  const hits = new Map();
  return (key, now = Date.now()) => {
    const entry = hits.get(key);
    if (!entry || now - entry.start > windowMs) {
      if (hits.size > 50000) hits.clear();
      hits.set(key, { start: now, count: 1 });
      return true;
    }
    entry.count += 1;
    return entry.count <= limit;
  };
};

/** An address as text, with an IPv4 address written the IPv4 way (::ffff:192.0.2.1 is 192.0.2.1). */
const plainAddress = (a) => String(a ?? '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');
const isLoopback = (a) => a === '::1' || a.startsWith('127.');

export const validatorRootCertificate =(identity, { name, operator }) => rootCertificate({ commonName: `SiegeLane Quantum Trust validator ${name}`, organization: operator, mldsa: identity.mldsa });

/**
 * @param {object} o
 * @param {object} o.identity         the validator's slpq identity (its key)
 * @param {object|Function} o.manifest the network manifest, or a function returning the current one
 * @param {string|null} o.dataDir     where the log and revocations are kept (null: memory only)
 * @param {object} [o.validation]     options for domain validation (tests point this at local servers)
 * @param {Function} [o.allowName]    which names may be certified (default: public DNS names)
 * @param {boolean} [o.behindProxy]   a reverse proxy on this machine terminates TLS: count requests by the address
 *                                    it reports (the last one in X-Forwarded-For), not by the proxy's own
 * @param {object} [o.limits]         perAddress (requests an hour from one address, default 60), perName
 *                                    (certificates a day for one name, default 20), perPeer (requests an hour from
 *                                    another validator of the manifest; unset: validators are counted like anyone)
 */
export const createValidator = ({ identity, manifest, dataDir = null, validation = {}, allowName = isPublicName, limits = {}, behindProxy = false, resolveHost = lookup, fetchImpl = fetch, clock = () => new Date() }) => {
  const id = validatorId(identity.mldsa.publicKey);
  const current = () => {
    const m = typeof manifest === 'function' ? manifest() : manifest;
    return m.hash ? m : loadManifest(m);
  };
  const me = () => current().validators.find((v) => v.id === id) ?? fail('not_a_validator', 'This key is not a validator in the manifest');
  if (dataDir) mkdirSync(dataDir, { recursive: true });
  const log = new MerkleLog(dataDir ? join(dataDir, 'log.jsonl') : null);
  const attested = new Map();
  const revoked = new Map();
  const revocationFile = dataDir ? join(dataDir, 'revocations.jsonl') : null;
  if (revocationFile && existsSync(revocationFile)) {
    for (const line of readFileSync(revocationFile, 'utf8').split('\n')) {
      if (line) {
        const r = JSON.parse(line);
        revoked.set(r.serial, r);
      }
    }
  }
  const perAddress = limiter(limits.perAddress ?? 60, 3600e3);
  const perName = limiter(limits.perName ?? 20, 86400e3);
  const perPeer = limits.perPeer ? limiter(limits.perPeer, 3600e3) : null;

  // Who is asking. Behind a proxy on this machine the socket's peer is the proxy, and the client is the last
  // address the proxy wrote; a header from anywhere else is never believed.
  const clientAddress = (req) => {
    const peer = plainAddress(req.socket.remoteAddress) || 'unknown';
    if (!behindProxy || !isLoopback(peer)) return peer;
    const last = plainAddress(String(req.headers['x-forwarded-for'] ?? '').split(',').pop().trim());
    return isIP(last) ? last : peer;
  };
  // The other validators ask this one to attest every certificate they issue, so they get a limit of their own.
  // Their addresses are what the names in the manifest resolve to, looked up every ten minutes. A wrong answer
  // there moves a rate limit and nothing else: every request is still checked in full.
  let peers = { at: 0, addresses: new Set() };
  const isPeer = async (address) => {
    if (Date.now() - peers.at > 600e3) {
      const addresses = new Set();
      await Promise.allSettled(
        current()
          .validators.filter((v) => v.id !== id)
          .map(async (v) => {
            for (const a of await resolveHost(new URL(v.url).hostname, { all: true })) addresses.add(plainAddress(a.address));
          }),
      );
      peers = { at: Date.now(), addresses };
    }
    return peers.addresses.has(address);
  };

  const record = (entry) => log.append({ ...entry, time: clock().toISOString() });
  const sign = (context, body) => ({ ...body, validator: id, sig: b64u(mldsaSign(identity.mldsa.secretKey, context, utf8(canonical({ ...body, validator: id })))) });

  /** Check the body and the names, then sign. The same body always gets the same answer. */
  const attestBody = async (tbsDer, requestDer) => {
    const m = current();
    const request = parseRequest(requestDer);
    const body = checkBody(tbsDer, request, m, { now: clock(), allowName });
    const coreHex = hex(sha256(body.tbs));
    if (attested.has(coreHex)) return attested.get(coreHex);
    for (const n of body.names) if (!perName(n)) fail('rate_limited', `Too many certificates asked for ${n} today`);
    const challenge = challengeFor(request.spkiHash);
    const how = await Promise.all(body.names.map((n) => validateName(n, challenge, validation)));
    const result = attest(identity, m, body.tbs, clock());
    record({ type: 'attest', core: coreHex, serial: body.serial, names: body.names, notAfter: body.notAfter.toISOString(), issuer: m.validators.find((v) => v.subjectRaw.equals(body.issuerRaw)).id, proof: how });
    attested.set(coreHex, result);
    if (attested.size > 20000) attested.delete(attested.keys().next().value);
    return result;
  };

  const askPeer = async (peer, tbsDer, requestDer) => {
    const res = await fetchImpl(`${peer.url}/v1/attest`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tbs: tbsDer.toString('base64'), csr: requestDer.toString('base64') }),
      signal: AbortSignal.timeout(30000),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new SlpqError(json.error?.code ?? 'peer_failed', json.error?.message ?? `Validator answered ${res.status}`);
    return json;
  };

  /** Build, get attested by a quorum, sign, log. */
  const issue = async (requestDer, { days } = {}) => {
    const m = current();
    const self = me();
    const request = parseRequest(requestDer);
    const validDays = Math.min(Number.isInteger(days) && days > 0 ? days : m.maxDays, m.maxDays);
    const tbs = leafTbs({ issuerCert: self.certDer, publicKey: request.publicKey, names: request.names, validDays, now: clock() });
    const own = await attestBody(tbs, requestDer);
    const peers = m.validators.filter((v) => v.id !== id);
    const answers = await Promise.allSettled(peers.map((p) => askPeer(p, tbs, requestDer)));
    const attestations = [own];
    const refusals = [];
    answers.forEach((a, i) => {
      if (a.status === 'fulfilled' && a.value.id === peers[i].id && checkAttestation(m, tbs, a.value)) attestations.push({ id: a.value.id, time: a.value.time, sig: a.value.sig });
      else refusals.push(`${peers[i].name}: ${a.status === 'rejected' ? a.reason.message : 'bad attestation'}`);
    });
    if (attestations.length < m.quorum) fail('no_quorum', `Only ${attestations.length} of the required ${m.quorum} validators confirmed. ${refusals.join('; ')}`);
    const body = parseTbs(tbs);
    const finalTbs = leafTbs({ issuerCert: self.certDer, publicKey: request.publicKey, names: request.names, serial: Buffer.from(body.serial, 'hex'), notBefore: body.notBefore, notAfter: body.notAfter, extra: [attestationExtension(m, attestations)] });
    const certificate = signTbs(finalTbs, identity.mldsa.secretKey);
    const verified = verifyNetworkCertificate(certificate, { manifests: [m], now: clock() });
    const index = record({ type: 'issue', core: verified.core, cert: verified.fingerprint, serial: verified.serial, names: verified.names, notAfter: verified.notAfter.toISOString(), issuer: id, attestedBy: verified.attestedBy.map((a) => a.id) });
    return { certificate: certificatePem(certificate), chain: certificatePem(self.certDer), serial: verified.serial, names: verified.names, notAfter: verified.notAfter.toISOString(), attestedBy: verified.attestedBy, log: { validator: id, index } };
  };

  const revokeMessage = (serial) => utf8(`revoke:${serial}`);

  /** Accept a revocation that proves itself: signed by the certificate's key or by its issuing validator. */
  const revoke = async ({ certificate, sig, by, relayed = false }) => {
    const m = current();
    const cert = parseCertificate(Buffer.from(String(certificate), 'base64'));
    const info = verifyNetworkCertificate(cert, { manifests: [m], now: new Date(cert.notBefore.getTime() + 1000) });
    const signer = by === 'issuer' ? m.validators.find((v) => v.id === info.issuer.id).publicKey : cert.publicKey;
    if (!mldsaVerify(signer, 'revoke', revokeMessage(cert.serial), unb64u(String(sig)))) fail('policy', 'The revocation is not signed by the certificate key or its issuer');
    if (!revoked.has(cert.serial)) {
      const entry = { serial: cert.serial, core: info.core, by: by === 'issuer' ? 'issuer' : 'holder', revokedAt: clock().toISOString(), certificate, sig };
      revoked.set(cert.serial, entry);
      if (revocationFile) appendFileSync(revocationFile, `${JSON.stringify(entry)}\n`);
      record({ type: 'revoke', core: info.core, serial: cert.serial, names: info.names, by: entry.by });
      if (!relayed) {
        // Tell the others; each checks the proof itself, so nobody has to trust this validator.
        await Promise.allSettled(
          m.validators
            .filter((v) => v.id !== id)
            .map((p) => fetchImpl(`${p.url}/v1/revoke`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ certificate, sig, by, relayed: true }), signal: AbortSignal.timeout(10000) })),
        );
      }
    }
    return status(cert.serial);
  };

  /** Operator action: revoke a certificate this validator issued (for example after a mistake). */
  const revokeAsIssuer = (certificateDer) => {
    const cert = parseCertificate(certificateDer);
    return revoke({ certificate: cert.raw.toString('base64'), sig: b64u(mldsaSign(identity.mldsa.secretKey, 'revoke', revokeMessage(cert.serial))), by: 'issuer' });
  };

  const status = (serial) => {
    const r = revoked.get(serial);
    return sign('status', { serial, status: r ? 'revoked' : 'not_revoked', revokedAt: r?.revokedAt ?? null, time: clock().toISOString() });
  };

  const treeHead = () => sign('sth', { size: log.size, root: hex(log.root()), time: clock().toISOString() });

  const find = (coreHex) => {
    for (let i = log.size - 1; i >= 0; i--) {
      const e = log.entry(i);
      if (e.core === coreHex && e.type !== 'revoke') return { index: i, entry: e, line: log.entries[i] };
    }
    return fail('not_found', 'This validator has no log entry for that certificate');
  };

  const routes = {
    'GET /v1/info': () => ({ id, name: me().name, operator: me().operator, network: current().name, epoch: current().epoch, manifest: current().hashHex, logSize: log.size }),
    'GET /v1/manifest': () => {
      const { validators, hash, hashHex, ...rest } = current();
      return { ...rest, validators: validators.map(({ certDer, publicKey, subjectRaw, keyHash, ...v }) => v) };
    },
    'POST /v1/attest': async (body) => attestBody(Buffer.from(String(body.tbs), 'base64'), Buffer.from(String(body.csr), 'base64')),
    'POST /v1/issue': async (body) => issue(Buffer.from(String(body.csr), 'base64'), { days: body.days }),
    'POST /v1/revoke': async (body) => revoke(body),
    'GET /v1/status': (_b, q) => status(String(q.get('serial') ?? '').toLowerCase()),
    'GET /v1/log/head': () => treeHead(),
    'GET /v1/log/entries': (_b, q) => {
      const from = Math.max(0, Number(q.get('from') ?? 0) | 0);
      const count = Math.min(1000, Math.max(1, Number(q.get('count') ?? 100) | 0));
      return { from, entries: log.entries.slice(from, from + count).map((line) => JSON.parse(line)), size: log.size };
    },
    'GET /v1/log/find': (_b, q) => {
      const found = find(String(q.get('core') ?? ''));
      const head = treeHead();
      return { index: found.index, entry: found.entry, proof: log.inclusion(found.index, head.size), head };
    },
    'GET /v1/log/consistency': (_b, q) => ({ proof: log.consistency(Number(q.get('first')) | 0, Number(q.get('second')) | 0) }),
  };

  const handle = async (req, res) => {
    const send = (code, body) => {
      const text = JSON.stringify(body);
      res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'access-control-allow-origin': '*', 'x-content-type-options': 'nosniff' });
      res.end(text);
    };
    try {
      const url = new URL(req.url, 'http://validator');
      const route = routes[`${req.method} ${url.pathname}`];
      if (!route) return send(404, { error: { code: 'not_found', message: 'No such address' } });
      let body = {};
      if (req.method === 'POST') {
        const address = clientAddress(req);
        const allowed = perPeer && (await isPeer(address)) ? perPeer(address) : perAddress(address);
        if (!allowed) fail('rate_limited', 'Too many requests from this address; try again in an hour');
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 256 * 1024) fail('too_large', 'Request too large');
          chunks.push(chunk);
        }
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          fail('bad_json', 'The request body is not JSON');
        }
      }
      return send(200, await route(body, url.searchParams));
    } catch (e) {
      if (e instanceof SlpqError) return send(STATUS[e.code] ?? 400, { error: { code: e.code, message: e.message } });
      return send(500, { error: { code: 'internal', message: 'The validator hit an unexpected error' } });
    }
  };

  return { id, identity, log, handle, issue, attestBody, revoke, revokeAsIssuer, status, treeHead };
};

/** Run a validator on a port. Put it behind TLS (for example `slpq proxy`) on a public network. */
export const serveValidator = (options, { port = 8440, host = '127.0.0.1' } = {}) =>
  new Promise((resolve, reject) => {
    const validator = createValidator(options);
    const server = http.createServer(validator.handle);
    server.requestTimeout = 60000;
    server.on('error', reject);
    server.listen(port, host, () => resolve({ validator, server, port: server.address().port, close: () => new Promise((r) => server.close(r)) }));
  });

/** Check a signed answer (status or tree head) from a validator in the manifest. */
export const verifySigned = (manifest, context, answer) => {
  const { sig, ...body } = answer ?? {};
  const v = manifest.validators.find((x) => x.id === body.validator);
  if (!v || typeof sig !== 'string') return false;
  try {
    return mldsaVerify(v.publicKey, context, utf8(canonical(body)), unb64u(sig));
  } catch {
    return false;
  }
};

export { OID, tbsWithout };
