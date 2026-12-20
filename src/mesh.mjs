// SLMesh: automatic post-quantum encryption between services.
//
// A small sidecar runs next to each service (a second container in a
// Kubernetes pod, or a process on a VM). The service keeps talking plain TCP
// to localhost; the sidecars talk mutual TLS 1.3 to each other, with the
// hybrid key exchange X25519MLKEM768 and ML-DSA-65 certificates from your own
// authority (`slpq ca`). Every service has a name like slpq://acme/payments
// in its certificate, and each side says which names it accepts.
//
// Config (JSON):
//   {
//     "ca": "/etc/slpq/chain.pem",
//     "cert": "/etc/slpq/cert.pem",
//     "key": "/etc/slpq/privkey.pem",
//     "inbound":  [{ "listen": "0.0.0.0:15443", "target": "127.0.0.1:8080", "allow": ["slpq://acme/checkout"] }],
//     "outbound": [{ "listen": "127.0.0.1:9001", "to": "payments.internal:15443", "expect": "slpq://acme/payments" }]
//   }
import net from 'node:net';
import tls from 'node:tls';
import { readFileSync, watchFile, unwatchFile } from 'node:fs';
import { fail, SlpqError } from './bytes.mjs';
import { PQ_ONLY, SIGALGS_PQ_ONLY, join, parseAddress } from './tlsutil.mjs';
import { parseCertificate } from './x509.mjs';

const namesOf = (socket) => {
  try {
    return parseCertificate(socket.getPeerCertificate(true).raw).names;
  } catch {
    return [];
  }
};

const allowed = (names, list) => list.includes('*') || names.some((n) => list.includes(n));

export const startMesh = async (config, { onEvent = () => {} } = {}) => {
  for (const field of ['ca', 'cert', 'key']) if (typeof config[field] !== 'string') fail('bad_config', `The mesh config needs "${field}"`);
  const read = () => ({ ca: readFileSync(config.ca), cert: readFileSync(config.cert), key: readFileSync(config.key) });
  let material = read();
  const base = () => ({ ...material, minVersion: 'TLSv1.3', ecdhCurve: PQ_ONLY, sigalgs: SIGALGS_PQ_ONLY });
  const stats = { inbound: { accepted: 0, refused: 0 }, outbound: { opened: 0, failed: 0 } };
  const servers = [];
  const tlsServers = [];
  const listening = (server, address) => new Promise((resolve, reject) => server.on('error', reject).listen(address.port, address.host, () => resolve(server.address().port)));

  const inbound = [];
  for (const rule of config.inbound ?? []) {
    if (!Array.isArray(rule.allow) || !rule.allow.length) fail('bad_config', 'Every inbound rule needs "allow": the service names that may connect');
    const target = parseAddress(rule.target);
    const server = tls.createServer({ ...base(), requestCert: true, rejectUnauthorized: true }, (socket) => {
      const names = namesOf(socket);
      if (!allowed(names, rule.allow)) {
        stats.inbound.refused += 1;
        onEvent({ type: 'refused', direction: 'inbound', names });
        socket.destroy();
        return;
      }
      stats.inbound.accepted += 1;
      onEvent({ type: 'accepted', direction: 'inbound', names });
      join(socket, net.connect(target.port, target.host));
    });
    server.on('tlsClientError', (e) => {
      stats.inbound.refused += 1;
      onEvent({ type: 'refused', direction: 'inbound', reason: e.code ?? e.message });
    });
    tlsServers.push(server);
    servers.push(server);
    inbound.push({ port: await listening(server, parseAddress(rule.listen, '0.0.0.0')), target: rule.target });
  }

  const outbound = [];
  for (const rule of config.outbound ?? []) {
    if (typeof rule.expect !== 'string') fail('bad_config', 'Every outbound rule needs "expect": the service name on the other side');
    const to = parseAddress(rule.to);
    const server = net.createServer((socket) => {
      socket.pause();
      // The chain is checked by TLS against your authority; the name is checked here.
      const remote = tls.connect({ ...base(), host: to.host, port: to.port, servername: net.isIP(to.host) ? undefined : to.host, checkServerIdentity: () => undefined }, () => {
        const names = namesOf(remote);
        if (!allowed(names, [rule.expect])) {
          stats.outbound.failed += 1;
          onEvent({ type: 'refused', direction: 'outbound', names, expected: rule.expect });
          remote.destroy();
          socket.destroy();
          return;
        }
        stats.outbound.opened += 1;
        join(socket, remote);
        socket.resume();
      });
      remote.on('error', (e) => {
        stats.outbound.failed += 1;
        onEvent({ type: 'error', direction: 'outbound', reason: e.code ?? e.message });
        socket.destroy();
      });
    });
    servers.push(server);
    outbound.push({ port: await listening(server, parseAddress(rule.listen)), to: rule.to, expect: rule.expect });
  }
  if (!servers.length) throw new SlpqError('bad_config', 'The mesh config has no inbound or outbound rules');

  // Certificates are short-lived: pick up renewed files without dropping connections.
  const reload = () => {
    try {
      material = read();
      for (const s of tlsServers) s.setSecureContext(base());
      onEvent({ type: 'reloaded' });
    } catch (e) {
      onEvent({ type: 'reload_failed', reason: e.message });
    }
  };
  watchFile(config.cert, { interval: 5000 }, reload);

  return {
    inbound,
    outbound,
    stats,
    reload,
    close: async () => {
      unwatchFile(config.cert, reload);
      await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
    },
  };
};

/** A Kubernetes sidecar container for a pod: the certificate files come from a secret. */
export const kubernetesSidecar = ({ image = 'node:22-alpine', secret = 'slpq-mesh', configMap = 'slpq-mesh-config' } = {}) => `# Add under spec.template.spec of your Deployment
      containers:
        - name: slpq-mesh
          image: ${image}
          command: ["npx", "--yes", "--package", "siegelane", "slpq", "mesh", "run", "/etc/slpq-config/mesh.json"]
          ports:
            - containerPort: 15443
              name: slpq-mesh
          volumeMounts:
            - { name: slpq-cert, mountPath: /etc/slpq, readOnly: true }
            - { name: slpq-config, mountPath: /etc/slpq-config, readOnly: true }
          securityContext: { runAsNonRoot: true, runAsUser: 1000, allowPrivilegeEscalation: false, readOnlyRootFilesystem: false }
      volumes:
        - name: slpq-cert
          secret: { secretName: ${secret} }
        - name: slpq-config
          configMap: { name: ${configMap} }
`;
