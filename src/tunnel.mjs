// SLTunnel: a post-quantum encrypted tunnel between two machines, with no
// change to the applications at either end.
//
//   machine A:  slpq tunnel expose localhost:3306      -> prints a connection id
//   machine B:  slpq tunnel connect <connection id>    -> opens a local port
//
// Underneath it is standard TLS 1.3, restricted to the hybrid key exchange
// X25519MLKEM768 and to ML-DSA-65 certificates on both sides, so both the
// encryption and the authentication are post-quantum. The connection id holds
// a 256-bit pairing secret; each side derives its own key and the key it
// expects from the other side from it. Whoever holds the id can connect, so
// treat it like a password.
import net from 'node:net';
import tls from 'node:tls';
import { randomBytes } from 'node:crypto';
import { b64u, equal, fail, hkdf, SlpqError, unb64u, utf8 } from './bytes.mjs';
import { identityFromSeed } from './keys.mjs';
import { PQ_ONLY, SIGALGS_PQ_ONLY, join, parseAddress } from './tlsutil.mjs';
import { certificatePem, parseCertificate, privateKeyPem, selfSignedLeaf } from './x509.mjs';

const SALT = utf8('slpq/v1/tunnel');
const side = (secret, role) => {
  const identity = identityFromSeed(hkdf(secret, SALT, role), `tunnel-${role}`);
  return { identity, key: privateKeyPem(identity.mldsaSeed), cert: certificatePem(selfSignedLeaf({ commonName: `slpq-tunnel-${role}`, mldsa: identity.mldsa })) };
};

export const encodeTunnelId = (secret, address) => `sltun1.${b64u(secret)}.${b64u(utf8(address))}`;
export const decodeTunnelId = (id) => {
  const m = /^sltun1\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]+)$/.exec(String(id).trim());
  if (!m) fail('bad_tunnel_id', 'That is not a tunnel connection id');
  return { secret: unb64u(m[1]), ...parseAddress(unb64u(m[2]).toString('utf8')) };
};

const peerKey = (socket) => {
  try {
    return parseCertificate(socket.getPeerCertificate(true).raw).publicKey;
  } catch {
    return null;
  }
};

const tlsBase = { minVersion: 'TLSv1.3', ecdhCurve: PQ_ONLY, sigalgs: SIGALGS_PQ_ONLY };

/**
 * Accept tunnel connections and forward each to `target`.
 * `advertise` is the address the other machine will dial (defaults to the listen address).
 */
export const tunnelExpose = ({ target, listen = '0.0.0.0:7443', advertise, secret = randomBytes(32), onEvent = () => {} }) =>
  new Promise((resolve, reject) => {
    const to = parseAddress(target);
    const at = parseAddress(listen, '0.0.0.0');
    const me = side(secret, 'server');
    const expected = side(secret, 'client').identity.mldsa.publicKey;
    const stats = { accepted: 0, refused: 0, open: 0 };
    const server = tls.createServer({ ...tlsBase, key: me.key, cert: me.cert, requestCert: true, rejectUnauthorized: false }, (socket) => {
      const key = peerKey(socket);
      if (!key || !equal(key, expected)) {
        stats.refused += 1;
        onEvent({ type: 'refused', from: socket.remoteAddress });
        socket.destroy();
        return;
      }
      stats.accepted += 1;
      stats.open += 1;
      onEvent({ type: 'open', from: socket.remoteAddress });
      const upstream = net.connect(to.port, to.host);
      upstream.on('error', (e) => onEvent({ type: 'target_error', message: e.message }));
      socket.on('close', () => {
        stats.open -= 1;
        onEvent({ type: 'close', from: socket.remoteAddress });
      });
      join(socket, upstream);
    });
    server.on('tlsClientError', () => {
      stats.refused += 1;
      onEvent({ type: 'refused' });
    });
    server.on('error', reject);
    server.listen(at.port, at.host, () => {
      const port = server.address().port;
      const address = advertise ? (/:\d+$/.test(advertise) ? advertise : `${advertise}:${port}`) : `${at.host === '0.0.0.0' ? '127.0.0.1' : at.host}:${port}`;
      resolve({ id: encodeTunnelId(secret, address), port, stats, close: () => new Promise((r) => server.close(r)) });
    });
  });

/** Open one authenticated tunnel connection; resolves with the socket once the other side is proven. */
export const tunnelDial = (id, { timeout = 10000 } = {}) =>
  new Promise((resolve, reject) => {
    const { secret, host, port } = typeof id === 'string' ? decodeTunnelId(id) : id;
    const me = side(secret, 'client');
    const expected = side(secret, 'server').identity.mldsa.publicKey;
    const socket = tls.connect({ ...tlsBase, host, port, key: me.key, cert: me.cert, rejectUnauthorized: false, timeout }, () => {
      const key = peerKey(socket);
      if (!key || !equal(key, expected)) {
        socket.destroy();
        reject(new SlpqError('wrong_peer', 'The other side is not the machine this connection id belongs to'));
        return;
      }
      socket.setTimeout(0);
      resolve(socket);
    });
    socket.on('timeout', () => socket.destroy(new Error('timeout')));
    socket.on('error', (e) => reject(new SlpqError('unreachable', `Could not open the tunnel to ${host}:${port}: ${e.code ?? e.message}`)));
  });

/** Listen locally and carry every connection through the tunnel. */
export const tunnelConnect = ({ id, local = '127.0.0.1:0', onEvent = () => {} }) =>
  new Promise((resolve, reject) => {
    const decoded = decodeTunnelId(id);
    const at = parseAddress(local);
    const server = net.createServer((socket) => {
      socket.pause();
      tunnelDial(decoded).then(
        (remote) => {
          join(socket, remote);
          socket.resume();
        },
        (e) => {
          onEvent({ type: 'error', message: e.message });
          socket.destroy();
        },
      );
    });
    server.on('error', reject);
    // Prove the id works before telling the user the local port is ready.
    tunnelDial(decoded).then((probe) => {
      probe.destroy();
      server.listen(at.port, at.host, () => resolve({ port: server.address().port, host: at.host, close: () => new Promise((r) => server.close(r)) }));
    }, reject);
  });
