// A complete network on one machine, for trying things out and for tests:
// several validators on local ports, with their own keys, logs and manifest.
// Every name resolves to this machine, so any name can be "validated". Never a
// source of trust: its certificates mean nothing outside the machine.
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { identityFromSeed, newSeed, saveKey } from './keys.mjs';
import { buildManifest, loadManifest, signManifest, validatorEntry } from './network.mjs';
import { serveValidator, validatorRootCertificate } from './validator.mjs';

/** A resolver that sends every name to this machine and serves TXT records from a map. */
export const localResolver = (txt = new Map()) => ({
  resolve4: async () => ['127.0.0.1'],
  resolve6: async () => {
    throw new Error('ENODATA');
  },
  resolveTxt: async (name) => {
    if (!txt.has(name)) throw new Error('ENOTFOUND');
    return [[txt.get(name)]];
  },
});

export const startDevNetwork = async ({ count = 3, quorum = Math.floor(count / 2) + 1, dir = null, challengePort = 5002, name = 'devnet', txt = new Map(), limits } = {}) => {
  const identities = Array.from({ length: count }, (_, i) => identityFromSeed(newSeed(), `validator-${i + 1}`));
  let manifest = null;
  const validation = { allowPrivate: true, httpPort: challengePort, resolver: localResolver(txt), timeout: 4000 };
  const nodes = [];
  for (const [i, identity] of identities.entries()) {
    const dataDir = dir ? join(dir, identity.name) : null;
    if (dataDir) {
      mkdirSync(dataDir, { recursive: true });
      saveKey(join(dataDir, 'validator.key'), identity, { overwrite: true });
    }
    nodes.push(await serveValidator({ identity, manifest: () => manifest, dataDir, validation, allowName: (n) => /^[a-z0-9.-]+$/.test(n), limits }, { port: 0 }));
    nodes[i].identity = identity;
  }
  let draft = buildManifest({
    name,
    quorum,
    maxDays: 30,
    validators: nodes.map((n, i) => validatorEntry({ name: `validator-${i + 1}`, operator: `Local operator ${i + 1}`, url: `http://127.0.0.1:${n.port}`, rootCert: validatorRootCertificate(n.identity, { name: `validator-${i + 1}`, operator: `Local operator ${i + 1}` }) })),
  });
  for (const identity of identities) draft = signManifest(draft, identity);
  manifest = loadManifest(draft);
  if (dir) writeFileSync(join(dir, 'manifest.json'), `${JSON.stringify(draft, null, 2)}\n`);
  return {
    manifest,
    manifestDocument: draft,
    manifestPath: dir ? join(dir, 'manifest.json') : null,
    nodes,
    identities,
    txt,
    challengePort,
    setManifest: (next) => {
      manifest = next.hash ? next : loadManifest(next);
    },
    close: () => Promise.all(nodes.map((n) => n.close())),
  };
};
