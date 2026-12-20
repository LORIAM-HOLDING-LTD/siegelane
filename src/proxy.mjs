// SLProxy: a reverse proxy that puts post-quantum TLS in front of an existing
// application, with no change to the application.
//
//   slpq proxy serve --domain example.com --upstream localhost:3000
//
// - TLS 1.3 with the hybrid key exchange X25519MLKEM768 preferred (or required)
// - two certificates side by side: a browser-trusted one (Let's Encrypt, got
//   and renewed automatically) and a post-quantum ML-DSA-65 one for clients
//   that understand it
// - HTTP/1.1, HTTP/2 and WebSocket; port 80 answers certificate proofs and
//   sends everything else to https
// - counts how many connections were post-quantum, per route
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import net from 'node:net';
import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join as joinPath } from 'node:path';
import { fail } from './bytes.mjs';
import { createAcme, LETS_ENCRYPT } from './acme.mjs';
import { ecKeyPem, ecSelfSigned, newEcKey } from './classical.mjs';
import { issueCertificate } from './client.mjs';
import { identityFromSeed, newSeed } from './keys.mjs';
import { PQ_ONLY, PQ_PREFERRED, frontWithHello, join, parseAddress } from './tlsutil.mjs';
import { certificatePem, certificatesFromPem, parseCertificate, privateKeyPem, selfSignedLeaf } from './x509.mjs';

const HOP = ['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te', 'trailer', 'proxy-authenticate', 'proxy-authorization', 'http2-settings'];

const parseUpstream = (text) => {
  const s = String(text);
  if (/^https?:\/\//.test(s)) {
    const u = new URL(s);
    return { secure: u.protocol === 'https:', host: u.hostname, port: Number(u.port || (u.protocol === 'https:' ? 443 : 80)) };
  }
  return { secure: false, ...parseAddress(s) };
};

/**
 * The proxy itself. `certificates` is a list of { key, cert } covering every
 * domain served: normally one browser-trusted certificate and one post-quantum
 * one. TLS gives each client the kind it can verify.
 */
export const startProxy = async ({ routes, certificates, listen = '0.0.0.0:443', httpListen = '0.0.0.0:80', admin = null, requirePostQuantum = false, allowTls12 = false, challenges = new Map(), inspect = null, onEvent = () => {} }) => {
  if (!routes?.length) fail('bad_config', 'The proxy needs at least one --domain and --upstream');
  const table = new Map(routes.map((r) => [r.domain.toLowerCase(), { domain: r.domain.toLowerCase(), upstream: parseUpstream(r.upstream) }]));
  const routeFor = (host) => table.get(host) ?? table.get('*') ?? null;
  const stats = {
    started: new Date().toISOString(),
    connections: { total: 0, postQuantum: 0, classical: 0, refused: 0 },
    handshakesFailed: 0,
    requests: { total: 0, postQuantum: 0, classical: 0, failed: 0 },
    routes: Object.fromEntries([...table.keys()].map((d) => [d, { requests: 0, postQuantum: 0 }])),
  };

  const tlsOptions = { minVersion: allowTls12 && !requirePostQuantum ? 'TLSv1.2' : 'TLSv1.3', ecdhCurve: requirePostQuantum ? PQ_ONLY : PQ_PREFERRED };
  const material = (list) => {
    if (!list?.length) fail('bad_config', 'The proxy has no certificates');
    return { ...tlsOptions, key: list.map((c) => c.key), cert: list.map((c) => c.cert) };
  };

  // Filled in below, once the listener that reads each ClientHello exists.
  let lookup = () => null;
  // The server always picks the hybrid group when the client lists it (see PQ_PREFERRED).
  const isPq = (hello) => hello.postQuantumCapable;
  const wasPostQuantum = (socket) => {
    const seen = lookup(socket);
    return seen ? Boolean(isPq(seen.hello)) : false;
  };
  const clientAddress = (socket) => lookup(socket)?.remoteAddress ?? socket.remoteAddress;

  const forwardHeaders = (req, host, pq) => {
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) if (!k.startsWith(':') && !HOP.includes(k)) headers[k] = v;
    headers.host = req.headers[':authority'] ?? req.headers.host ?? host;
    const prior = req.headers['x-forwarded-for'];
    const address = clientAddress(req.socket);
    headers['x-forwarded-for'] = prior ? `${prior}, ${address}` : address;
    headers['x-forwarded-proto'] = 'https';
    headers['x-forwarded-host'] = headers.host;
    headers['x-sl-post-quantum'] = pq ? '1' : '0';
    return headers;
  };

  const hostOf = (req) => String(req.headers[':authority'] ?? req.headers.host ?? '').replace(/:\d+$/, '').toLowerCase();

  // `inspect` sees the address and headers of every request before it is passed on (SLCanary uses it to notice a
  // decoy credential tried on the real application). It only looks: it cannot change or stop a request.
  const look = (req) => {
    if (!inspect) return;
    try {
      inspect({ method: req.method, url: req.url, headers: req.headers, address: clientAddress(req.socket), via: 'proxy' });
    } catch {
      // A watcher that fails must not take the site down with it.
    }
  };

  const onRequest = (req, res) => {
    const host = hostOf(req);
    const route = routeFor(host);
    const pq = wasPostQuantum(req.socket);
    look(req);
    stats.requests.total += 1;
    stats.requests[pq ? 'postQuantum' : 'classical'] += 1;
    if (!route) {
      res.writeHead(421, { 'content-type': 'text/plain' });
      res.end('No such site here\n');
      return;
    }
    const routeStats = stats.routes[route.domain];
    routeStats.requests += 1;
    if (pq) routeStats.postQuantum += 1;
    const lib = route.upstream.secure ? https : http;
    const up = lib.request({ host: route.upstream.host, port: route.upstream.port, method: req.method, path: req.url, headers: forwardHeaders(req, host, pq) }, (upRes) => {
      const headers = {};
      for (const [k, v] of Object.entries(upRes.headers)) if (!HOP.includes(k)) headers[k] = v;
      res.writeHead(upRes.statusCode, headers);
      upRes.pipe(res);
    });
    up.on('error', (e) => {
      stats.requests.failed += 1;
      onEvent({ type: 'upstream_error', domain: route.domain, reason: e.code ?? e.message });
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'text/plain' });
        res.end('The application behind this proxy did not answer\n');
      } else res.destroy();
    });
    req.on('aborted', () => up.destroy());
    req.pipe(up);
  };

  const onUpgrade = (req, socket, head) => {
    const host = hostOf(req);
    look(req);
    const route = routeFor(host);
    if (!route || route.upstream.secure) return socket.destroy();
    const pq = wasPostQuantum(socket);
    stats.requests.total += 1;
    stats.requests[pq ? 'postQuantum' : 'classical'] += 1;
    const upstream = net.connect(route.upstream.port, route.upstream.host, () => {
      const headers = { ...forwardHeaders(req, host, pq), connection: 'Upgrade', upgrade: req.headers.upgrade };
      upstream.write(`${req.method} ${req.url} HTTP/1.1\r\n${Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`);
      if (head?.length) upstream.write(head);
      join(socket, upstream);
    });
    upstream.on('error', () => socket.destroy());
    return undefined;
  };

  const secure = http2.createSecureServer({ ...material(certificates), allowHTTP1: true }, onRequest);
  // Swap certificates without dropping connections (renewals).
  const setCertificates = (list) => secure.setSecureContext(material(list));
  secure.on('upgrade', onUpgrade);
  secure.on('tlsClientError', () => {
    stats.handshakesFailed += 1;
  });
  secure.on('error', () => {});

  const fronted = await frontWithHello(secure, (hello, socket) => {
    stats.connections.total += 1;
    if (requirePostQuantum && !hello.postQuantumCapable) {
      stats.connections.refused += 1;
      onEvent({ type: 'refused_classical', from: socket.remoteAddress });
      return false;
    }
    stats.connections[isPq(hello) ? 'postQuantum' : 'classical'] += 1;
    return true;
  });
  const { front } = fronted;
  lookup = fronted.lookup;

  const plain = http.createServer((req, res) => {
    const path = String(req.url).split('?')[0];
    if (challenges.has(path)) {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(challenges.get(path));
      return;
    }
    const host = String(req.headers.host ?? '').replace(/:\d+$/, '').toLowerCase();
    if (!routeFor(host)) {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(301, { location: `https://${host}${req.url}` });
    res.end();
  });

  const metrics = () =>
    [
      '# TYPE slproxy_connections_total counter',
      `slproxy_connections_total{kind="post_quantum"} ${stats.connections.postQuantum}`,
      `slproxy_connections_total{kind="classical"} ${stats.connections.classical}`,
      `slproxy_connections_total{kind="refused"} ${stats.connections.refused}`,
      '# TYPE slproxy_requests_total counter',
      `slproxy_requests_total{kind="post_quantum"} ${stats.requests.postQuantum}`,
      `slproxy_requests_total{kind="classical"} ${stats.requests.classical}`,
      `slproxy_requests_failed_total ${stats.requests.failed}`,
      '',
    ].join('\n');
  const adminServer = http.createServer((req, res) => {
    if (req.url === '/metrics') {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
      res.end(metrics());
    } else if (req.url === '/stats') {
      const share = stats.connections.total ? Math.round((stats.connections.postQuantum / stats.connections.total) * 1000) / 10 : null;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ...stats, postQuantumShare: share, requirePostQuantum }));
    } else {
      res.writeHead(req.url === '/healthz' ? 200 : 404);
      res.end(req.url === '/healthz' ? 'ok\n' : '');
    }
  });

  const open = (server, address, fallbackHost) =>
    new Promise((resolve, reject) => {
      const at = parseAddress(address, fallbackHost);
      server.once('error', (e) => reject(Object.assign(e, { message: e.code === 'EACCES' || e.code === 'EADDRINUSE' ? `Cannot listen on ${at.host}:${at.port} (${e.code}). Is something else using it, or does it need administrator rights?` : e.message })));
      server.listen(at.port, at.host, () => resolve(server.address().port));
    });
  const ports = { https: await open(front, listen, '0.0.0.0') };
  if (httpListen) ports.http = await open(plain, httpListen, '0.0.0.0');
  if (admin) ports.admin = await open(adminServer, admin, '127.0.0.1');

  return {
    ports,
    stats,
    challenges,
    setCertificates,
    close: async () => {
      const closing = [front, ...(httpListen ? [plain] : []), ...(admin ? [adminServer] : [])].map((s) => new Promise((r) => s.close(r)));
      closing.push(new Promise((r) => secure.close(r)));
      for (const s of [plain, adminServer]) s.closeAllConnections?.();
      await Promise.all(closing);
    },
  };
};

// ---- certificates for the proxy, kept fresh ---------------------------------

const daysLeft = (certPem) => {
  try {
    return (new Date(new X509Certificate(certPem).validTo) - Date.now()) / 86400e3;
  } catch {
    try {
      return (parseCertificate(certificatesFromPem(certPem)[0]).notAfter - Date.now()) / 86400e3;
    } catch {
      return -1;
    }
  }
};

const namesIn = (certPem) => {
  try {
    return (new X509Certificate(certPem).subjectAltName ?? '').split(',').map((n) => n.trim().replace(/^DNS:/, '').toLowerCase());
  } catch {
    try {
      return parseCertificate(certificatesFromPem(certPem)[0]).names;
    } catch {
      return [];
    }
  }
};

/**
 * Run the proxy and look after its certificates. One certificate of each kind
 * covers all the domains.
 *   classical:   'acme' (Let's Encrypt) | 'self' | { cert, key } file paths
 *   postQuantum: 'network' (SiegeLane Quantum Trust Network) | 'self' | { cert, key } file paths | 'none'
 */
export const serveProxy = async ({ stateDir, routes, classical = 'self', postQuantum = 'self', email, acmeDirectory = LETS_ENCRYPT, acmeInsecure = false, home, onEvent = () => {}, ...proxyOptions }) => {
  mkdirSync(stateDir, { recursive: true });
  const domains = routes.map((r) => r.domain.toLowerCase()).filter((d) => d !== '*');
  if (!domains.length) fail('bad_config', 'Name at least one --domain');
  const challenges = new Map();
  const file = (kind, name) => joinPath(stateDir, `${kind}-${name}.pem`);
  const covers = (pair) => domains.every((d) => namesIn(pair.cert).includes(d));
  const load = (kind) => {
    if (!existsSync(file(kind, 'cert')) || !existsSync(file(kind, 'key'))) return null;
    const pair = { cert: readFileSync(file(kind, 'cert'), 'utf8'), key: readFileSync(file(kind, 'key'), 'utf8') };
    return covers(pair) && daysLeft(pair.cert) > 0 ? pair : null;
  };
  const save = (kind, pair) => {
    writeFileSync(file(kind, 'cert'), pair.cert);
    writeFileSync(file(kind, 'key'), pair.key, { mode: 0o600 });
    return pair;
  };
  const selfClassical = () => {
    const key = newEcKey();
    return { cert: ecSelfSigned({ names: domains, key }), key: ecKeyPem(key), temporary: true };
  };
  const selfPostQuantum = () => {
    const identity = identityFromSeed(newSeed(), 'proxy');
    return { cert: certificatePem(selfSignedLeaf({ commonName: domains[0], names: domains, mldsa: identity.mldsa, validDays: 30 })), key: privateKeyPem(identity.mldsaSeed), temporary: true };
  };
  const fromFiles = (paths) => ({ cert: readFileSync(paths.cert, 'utf8'), key: readFileSync(paths.key, 'utf8') });

  // Start at once with what is on disk (or temporary self-signed certificates), so port 80 can answer proofs.
  const current = {
    classical: typeof classical === 'object' ? fromFiles(classical) : (classical === 'acme' && load('classical')) || selfClassical(),
    postQuantum: postQuantum === 'none' ? null : typeof postQuantum === 'object' ? fromFiles(postQuantum) : (postQuantum === 'network' && load('pq')) || selfPostQuantum(),
  };
  const list = () => [current.classical, current.postQuantum].filter(Boolean);
  const proxy = await startProxy({ ...proxyOptions, routes, certificates: list(), challenges, onEvent });

  let acme = null;
  const publishing = { mode: 'publish', publish: (path, content) => challenges.set(path, content), unpublish: (path) => challenges.delete(path) };
  const refresh = async () => {
    if (classical === 'acme' && (current.classical.temporary || daysLeft(current.classical.cert) < 30)) {
      try {
        acme ??= await createAcme({ directory: acmeDirectory, email, insecure: acmeInsecure });
        const got = await acme.order({ names: domains, publish: publishing.publish, unpublish: publishing.unpublish });
        current.classical = save('classical', { cert: got.certificate, key: got.key });
        onEvent({ type: 'certificate', kind: 'browser-trusted', domains, daysLeft: Math.floor(daysLeft(got.certificate)) });
      } catch (e) {
        onEvent({ type: 'certificate_failed', kind: 'browser-trusted', domains, reason: e.message });
      }
    }
    if (postQuantum === 'network' && (current.postQuantum.temporary || daysLeft(current.postQuantum.cert) < 10)) {
      try {
        const done = await issueCertificate({ home, names: domains, how: publishing });
        current.postQuantum = save('pq', { cert: readFileSync(joinPath(done.dir, 'fullchain.pem'), 'utf8'), key: readFileSync(joinPath(done.dir, 'privkey.pem'), 'utf8') });
        onEvent({ type: 'certificate', kind: 'post-quantum', domains, daysLeft: Math.floor(daysLeft(current.postQuantum.cert)) });
      } catch (e) {
        onEvent({ type: 'certificate_failed', kind: 'post-quantum', domains, reason: e.message });
      }
    }
    if (postQuantum === 'self' && daysLeft(current.postQuantum.cert) < 10) current.postQuantum = selfPostQuantum();
    if (classical === 'self' && daysLeft(current.classical.cert) < 10) current.classical = selfClassical();
    if (typeof classical === 'object') current.classical = fromFiles(classical);
    if (typeof postQuantum === 'object') current.postQuantum = fromFiles(postQuantum);
    proxy.setCertificates(list());
  };
  await refresh();
  const timer = setInterval(() => refresh().catch(() => {}), 12 * 3600e3);
  timer.unref();

  return {
    ...proxy,
    refresh,
    certificates: () => ({
      domains,
      browserTrusted: classical === 'self' || current.classical.temporary ? 'self-signed' : 'issued',
      postQuantum: !current.postQuantum ? 'none' : postQuantum === 'self' || current.postQuantum.temporary ? 'self-signed' : 'issued',
      browserTrustedDaysLeft: Math.floor(daysLeft(current.classical.cert)),
      postQuantumDaysLeft: current.postQuantum ? Math.floor(daysLeft(current.postQuantum.cert)) : null,
    }),
    close: async () => {
      clearInterval(timer);
      await proxy.close();
    },
  };
};
