// TLS helpers shared by proxy, tunnel, mesh, check and audit.
import net from 'node:net';
import tls from 'node:tls';
import { constants } from 'node:crypto';
import { fail } from './bytes.mjs';

/** TLS 1.3 key exchange groups that include ML-KEM (FIPS 203), by their IANA numbers. */
export const PQ_GROUPS = { 0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768', 0x11ed: 'SecP384r1MLKEM1024', 0x0200: 'MLKEM512', 0x0201: 'MLKEM768', 0x0202: 'MLKEM1024' };
export const PQ_ONLY = 'X25519MLKEM768';
/**
 * Hybrid first, classical only for clients that cannot do better. The "/" makes
 * two preference tiers (OpenSSL 3.5): a client that lists the hybrid group is
 * always moved to it, even when its first key share was classical.
 */
export const PQ_PREFERRED = 'X25519MLKEM768/X25519:prime256v1:secp384r1';
/** ML-DSA first for clients that support it, then what browsers use today. */
export const SIGALGS_PQ_ONLY = 'mldsa65';

/**
 * Read the unencrypted ClientHello at the start of a TLS connection.
 * Returns null while more bytes are needed, false if this is not TLS.
 */
export const parseClientHello = (data) => {
  if (data.length < 5) return null;
  if (data[0] !== 0x16 || data[1] !== 0x03) return false;
  const recordLength = data.readUInt16BE(3);
  if (data.length < 5 + recordLength) return data.length > 20000 ? false : null;
  const hs = data.subarray(5, 5 + recordLength);
  if (hs[0] !== 0x01 || hs.length < 42) return false;
  try {
    let o = 4 + 2 + 32;
    o += 1 + hs[o]; // session id
    o += 2 + hs.readUInt16BE(o); // cipher suites
    o += 1 + hs[o]; // compression
    const out = { sni: null, groups: [], keyShares: [], alpn: [], tls13: false };
    if (o + 2 > hs.length) return out;
    const end = Math.min(hs.length, o + 2 + hs.readUInt16BE(o));
    o += 2;
    while (o + 4 <= end) {
      const type = hs.readUInt16BE(o);
      const length = hs.readUInt16BE(o + 2);
      const body = hs.subarray(o + 4, o + 4 + length);
      o += 4 + length;
      if (type === 0 && body.length > 5) out.sni = body.subarray(5, 5 + body.readUInt16BE(3)).toString('latin1').toLowerCase();
      if (type === 10) for (let i = 2; i + 1 < body.length; i += 2) out.groups.push(body.readUInt16BE(i));
      if (type === 51) for (let i = 2; i + 3 < body.length; i += 4 + body.readUInt16BE(i + 2)) out.keyShares.push(body.readUInt16BE(i));
      if (type === 43) for (let i = 1; i + 1 < body.length; i += 2) if (body.readUInt16BE(i) === 0x0304) out.tls13 = true;
      if (type === 16) for (let i = 2; i < body.length; i += 1 + body[i]) out.alpn.push(body.subarray(i + 1, i + 1 + body[i]).toString('latin1'));
    }
    const isPq = (g) => g in PQ_GROUPS;
    out.postQuantumShare = out.keyShares.some(isPq);
    out.postQuantumCapable = out.groups.some(isPq);
    return out;
  } catch {
    return false;
  }
};

/**
 * Put a TCP listener in front of a TLS server so each ClientHello can be read
 * before the handshake. Node's TLS takes bytes straight from the operating
 * system, so a connection cannot be "peeked" and handed over; instead the TLS
 * server listens on a private loopback port and the front listener relays the
 * bytes to it. `onHello(hello, socket)` may return false to drop a connection.
 * `lookup(tlsSocket)` gives back the hello and the real remote address.
 */
export const frontWithHello = async (tlsServer, onHello) => {
  await new Promise((resolve, reject) => tlsServer.once('error', reject).listen(0, '127.0.0.1', resolve));
  const inner = tlsServer.address().port;
  const seenBy = new Map();
  const front = net.createServer((socket) => {
    let seen = Buffer.alloc(0);
    const timer = setTimeout(() => socket.destroy(), 10000);
    socket.on('error', () => {});
    socket.on('close', () => clearTimeout(timer));
    const onData = (chunk) => {
      seen = seen.length ? Buffer.concat([seen, chunk]) : chunk;
      const hello = parseClientHello(seen);
      if (hello === null) return;
      clearTimeout(timer);
      socket.removeListener('data', onData);
      socket.pause();
      if (hello === false || onHello(hello, socket) === false) {
        socket.destroy();
        return;
      }
      const link = net.connect(inner, '127.0.0.1', () => {
        const key = link.localPort;
        seenBy.set(key, { hello, remoteAddress: socket.remoteAddress });
        link.on('close', () => seenBy.delete(key));
        link.write(seen);
        join(socket, link);
        socket.resume();
      });
      link.on('error', () => socket.destroy());
    };
    socket.on('data', onData);
  });
  return { front, lookup: (tlsSocket) => seenBy.get(tlsSocket?.remotePort) ?? null };
};

export const parseAddress = (text, defaultHost = '127.0.0.1') => {
  const s = String(text);
  const m = /^\[([0-9a-f:]+)\]:(\d+)$/i.exec(s) ?? /^([^:]*):(\d+)$/.exec(s) ?? /^()(\d+)$/.exec(s);
  if (!m) fail('bad_address', `"${s}" is not host:port`);
  const port = Number(m[2]);
  if (port < 0 || port > 65535) fail('bad_address', `"${s}" has a bad port`);
  return { host: m[1] || defaultHost, port };
};

const PQ_NAMES = new Set(Object.values(PQ_GROUPS));
/** The agreed group when this Node.js names it. Node.js 22 names only classical groups; 24 names the hybrid ones too. */
const groupOf = (key) => key?.name ?? null;

/**
 * One TLS 1.3 handshake offering exactly the given groups; resolves with what was agreed or rejects.
 * `classicalGroup` is the agreed group when it is a classical one, and null when a post-quantum group was agreed.
 * `legacyServer` also accepts a server without secure renegotiation (RFC 5746), which OpenSSL 3 refuses by default;
 * it is for looking at a server, never for sending it anything.
 */
export const handshake = ({ host, port = 443, servername, groups, minVersion = 'TLSv1.3', maxVersion, timeout = 8000, sigalgs, legacyServer = false }) =>
  new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port, servername: servername ?? (net.isIP(host) ? undefined : host), rejectUnauthorized: false, minVersion, maxVersion, timeout, ...(groups ? { ecdhCurve: groups } : {}), ...(sigalgs ? { sigalgs } : {}), ...(legacyServer ? { secureOptions: constants.SSL_OP_LEGACY_SERVER_CONNECT } : {}) }, () => {
      const peer = socket.getPeerCertificate(true);
      const key = socket.getEphemeralKeyInfo();
      const result = { protocol: socket.getProtocol(), cipher: socket.getCipher()?.name, group: groupOf(key), classicalGroup: PQ_NAMES.has(key?.name) ? null : (key?.name ?? null), certificate: peer?.raw ?? null, authorized: socket.authorized, authorizationError: socket.authorizationError ? String(socket.authorizationError) : null };
      socket.end();
      resolve(result);
    });
    socket.on('timeout', () => socket.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    socket.on('error', reject);
  });

/** Pipe two sockets into each other and close both when either ends. */
export const join = (a, b) => {
  a.pipe(b);
  b.pipe(a);
  const close = () => {
    a.destroy();
    b.destroy();
  };
  a.on('error', close);
  b.on('error', close);
  a.on('close', close);
  b.on('close', close);
};
