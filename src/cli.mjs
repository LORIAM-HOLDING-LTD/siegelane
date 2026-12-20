// The slpq command line. Each tool is also reachable under its own name
// (slproxy, sltunnel, slbackup, slsign, slvault, slwebhook, slmesh, sldrop,
// slaudit, slidentity, slcheck, slcanary), which is the same as `slpq <tool>`.
import { spawn } from 'node:child_process';
import { createReadStream, createWriteStream, existsSync, mkdirSync, readFileSync, watchFile, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { parseArgs } from 'node:util';
import { fail, hex, SlpqError } from './bytes.mjs';
import { identityFromSeed, loadKey, loadPublic, newSeed, publicLine, saveKey } from './keys.mjs';
import { decryptStream, encryptStream } from './envelope.mjs';
import { signDigest, signFile, verifyDigest, verifyFile } from './sign.mjs';
import { HEADER, signWebhook, verifyWebhook } from './webhook.mjs';
import * as vault from './vault.mjs';
import { authorityInit, authorityIssue, identityUri, verifyIdentityBundle, writeIssued } from './authority.mjs';
import { buildManifest, loadManifest, signManifest, trustBundle, validatorEntry, verifyGenesis } from './network.mjs';
import * as client from './client.mjs';
import { serveValidator, validatorRootCertificate } from './validator.mjs';
import { startDevNetwork } from './devnet.mjs';
import { tunnelConnect, tunnelExpose } from './tunnel.mjs';
import { kubernetesSidecar, startMesh } from './mesh.mjs';
import { serveProxy } from './proxy.mjs';
import { LETS_ENCRYPT, LETS_ENCRYPT_STAGING } from './acme.mjs';
import { dropReceive, dropSend, dropServe } from './drop.mjs';
import { canaryServe, canaryWatcher, KINDS, loadCanaries, newCanary, plantText, readHits, removeCanary, setAlerts } from './canary.mjs';
import { auditPath, auditReport, checkHost, checkSsh, toCbom } from './audit.mjs';
import { certificatesFromPem, parseCertificate } from './x509.mjs';

export const VERSION = '0.3.0';
const SITE = 'https://siegelane.com';

const out = (text = '') => process.stdout.write(`${text}\n`);
const note = (text = '') => process.stderr.write(`${text}\n`);
const json = (value) => out(JSON.stringify(value, null, 2));

const args = (argv, options = {}) => parseArgs({ args: argv, options: { json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' }, ...options }, allowPositionals: true, strict: true });
const hostPort = (text, fallback) => {
  const m = /^(.+?)(?::(\d+))?$/.exec(String(text).replace(/^https?:\/\//, '').replace(/\/.*$/, ''));
  return { host: m[1].toLowerCase(), port: m[2] ? Number(m[2]) : fallback };
};
const keyPath = (given) => given ?? process.env.SLPQ_KEY ?? join(client.homeDir(), 'key');
const myKey = (given) => loadKey(keyPath(given));
const readStdin = async () => {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks);
};
const passphraseOf = (v) => (v['passphrase-file'] ? readFileSync(v['passphrase-file'], 'utf8').replace(/\r?\n$/, '') : process.env.SLPQ_PASSPHRASE || undefined);
const forever = () => new Promise(() => {});
const onStop = (close) => {
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, async () => {
      await close().catch(() => {});
      process.exit(0);
    });
  }
};
const days = (iso) => Math.max(0, Math.floor((new Date(iso) - Date.now()) / 86400e3));

// ---- keys -------------------------------------------------------------------

const ensureKey = (path, name) => {
  if (existsSync(path)) return loadKey(path);
  const identity = identityFromSeed(newSeed(), name);
  saveKey(path, identity);
  writeFileSync(`${path}.pub`, `${JSON.stringify(identity.public, null, 2)}\n`);
  note(`Created your key: ${path}`);
  note(`Your public key (give this to others): ${path}.pub`);
  note('Back the key file up somewhere safe. Without it, data encrypted to you cannot be read.');
  return identity;
};

const cmdKey = async (argv) => {
  const { values: v, positionals: [sub = 'show'] } = args(argv, { name: { type: 'string' }, key: { type: 'string' }, out: { type: 'string' } });
  if (sub === 'new') {
    const path = v.out ?? keyPath(v.key);
    if (existsSync(path)) fail('exists', `${path} already exists; refusing to overwrite a key`);
    const id = ensureKey(path, v.name ?? 'default');
    return out(id.id);
  }
  const id = myKey(v.key);
  if (sub === 'public') return out(v.json ? JSON.stringify(id.public, null, 2) : publicLine(id.public));
  if (sub === 'show') return v.json ? json({ name: id.name, id: id.id, file: keyPath(v.key) }) : out(`${id.name}  ${id.id}\n${keyPath(v.key)}\nSignatures: Ed25519 + ML-DSA-65 (hybrid)   Encryption: X25519 + ML-KEM-768 (X-Wing)`);
  return fail('usage', 'slpq key new | show | public');
};

// ---- the network: init, issue, renew, revoke, verify ------------------------

/** The first manifest of the public network (name "public"), shipped inside this package: src/public-network.json. */
const publicNetwork = () => JSON.parse(readFileSync(new URL('./public-network.json', import.meta.url), 'utf8'));

const trust = async (source, yes) => {
  const builtIn = source === 'public';
  const doc = builtIn ? publicNetwork() : await client.fetchManifest(source);
  const m = doc.epoch === 1 ? verifyGenesis(doc) : loadManifest(doc);
  note(`Network "${m.name}", ${m.validators.length} validators, ${m.quorum} must agree on every certificate:`);
  for (const val of m.validators) note(`  ${val.name}  (${val.operator})  ${val.url}`);
  note(`Manifest fingerprint: ${m.hashHex}`);
  // The public network's first manifest came with the software itself, so there is nothing more to compare it with.
  if (!yes && !builtIn) {
    note('\nThis fingerprint is what you are trusting. Compare it with the one the network publishes,');
    note('then run the same command again with --yes.');
    return null;
  }
  client.trustNetwork(client.homeDir(), doc);
  note(`Trusted. Saved under ${client.homeDir()}`);
  if (builtIn) {
    // The network may have added or replaced validators since this version was published. Each step is checked
    // against the one before it, starting from the manifest shipped here.
    const done = await client.updateNetwork(client.homeDir()).catch(() => null);
    if (done?.steps) note(`Moved forward ${done.steps} step(s) to epoch ${done.manifest.epoch}.`);
    return done?.manifest ?? m;
  }
  return m;
};

const cmdInit = async (argv) => {
  const { values: v } = args(argv, { network: { type: 'string' }, name: { type: 'string' }, yes: { type: 'boolean', short: 'y' } });
  mkdirSync(client.homeDir(), { recursive: true });
  ensureKey(keyPath(), v.name ?? 'default');
  if (v.network) await trust(v.network, v.yes);
  else if (!existsSync(join(client.homeDir(), 'network.json'))) note('\nNo certificate network chosen yet. When you want certificates: slpq init --network public   (or the manifest file or a validator address of another network)');
  out('Ready.');
};

const cmdNetwork = async (argv) => {
  const { values: v, positionals: [sub = 'show', ...rest] } = args(argv, { yes: { type: 'boolean', short: 'y' }, out: { type: 'string' }, name: { type: 'string' }, quorum: { type: 'string' }, validator: { type: 'string', multiple: true }, manifest: { type: 'string' }, dir: { type: 'string' }, previous: { type: 'string' }, 'max-days': { type: 'string' } });
  if (sub === 'trust') return void (await trust(rest[0] ?? fail('usage', 'slpq network trust <manifest file or validator address>'), v.yes));
  if (sub === 'create') {
    const entries = (v.validator ?? []).map((f) => JSON.parse(readFileSync(f, 'utf8')));
    const previous = v.previous ? loadManifest(JSON.parse(readFileSync(v.previous, 'utf8'))) : null;
    const m = buildManifest({ name: v.name ?? fail('usage', 'Give the network a --name'), quorum: Number(v.quorum ?? Math.floor(entries.length / 2) + 1), validators: entries, maxDays: Number(v['max-days'] ?? 30), previous });
    writeFileSync(v.out ?? 'manifest.json', `${JSON.stringify(m, null, 2)}\n`);
    return out(`Wrote ${v.out ?? 'manifest.json'}. Every validator now signs it: slpq network sign --manifest ${v.out ?? 'manifest.json'} --dir <validator folder>`);
  }
  if (sub === 'sign') {
    const path = v.manifest ?? fail('usage', 'slpq network sign --manifest <file> --dir <validator folder>');
    const signed = signManifest(JSON.parse(readFileSync(path, 'utf8')), loadKey(join(v.dir ?? '.', 'validator.key')));
    writeFileSync(path, `${JSON.stringify(signed, null, 2)}\n`);
    return out(`Signed. ${signed.signatures.length} of ${signed.validators.length} validators have signed ${path}.`);
  }
  const home = client.homeDir();
  if (sub === 'update') {
    const done = await client.updateNetwork(home);
    return out(done.steps ? `Moved forward ${done.steps} step(s) to epoch ${done.manifest.epoch}.` : `Already current (epoch ${done.manifest.epoch}).`);
  }
  const [m] = client.trustedManifests(home);
  if (sub === 'bundle') {
    const pem = trustBundle(m);
    if (v.out) writeFileSync(v.out, pem);
    else process.stdout.write(pem);
    return undefined;
  }
  if (v.json) return json({ name: m.name, epoch: m.epoch, quorum: m.quorum, maxDays: m.maxDays, fingerprint: m.hashHex, validators: m.validators.map((x) => ({ id: x.id, name: x.name, operator: x.operator, url: x.url })) });
  out(`Network "${m.name}"  epoch ${m.epoch}  fingerprint ${m.hashHex}`);
  out(`${m.quorum} of ${m.validators.length} validators must agree on every certificate. Certificates last at most ${m.maxDays} days.`);
  for (const x of m.validators) out(`  ${x.name}  (${x.operator})  ${x.url}`);
  return undefined;
};

const howFrom = (v) => {
  if (v.webroot) return { mode: 'webroot', webroot: resolve(v.webroot) };
  if (v.dns) return { mode: 'dns' };
  if (v.manual) return { mode: 'manual' };
  return { mode: 'standalone', port: Number(v.port ?? 80) };
};
const showProof = (how) => (challenge, names) => {
  if (how.mode === 'dns') {
    note('Create these DNS records, then wait: I check until they are visible.\n');
    for (const n of names) note(`  ${challenge.dnsName(n)}   TXT   ${challenge.content}`);
    note('');
  } else {
    note('Make this address answer with exactly this text, on every name:\n');
    note(`  http://<name>${challenge.path}\n  ${challenge.content}\n`);
  }
};

const cmdIssue = async (argv) => {
  const { values: v, positionals: names } = args(argv, { standalone: { type: 'boolean' }, port: { type: 'string' }, webroot: { type: 'string' }, dns: { type: 'boolean' }, manual: { type: 'boolean' }, days: { type: 'string' }, validator: { type: 'string' } });
  if (!names.length) fail('usage', 'slpq issue <domain> [more domains] [--webroot DIR | --dns | --port 80]');
  const how = howFrom(v);
  const done = await client.issueCertificate({ home: client.homeDir(), names, how, days: v.days ? Number(v.days) : undefined, prefer: v.validator, onProof: showProof(how) });
  if (v.json) return json(done);
  out(`Certificate issued for ${done.names.join(', ')}`);
  out(`  Confirmed by ${done.attestedBy.length} validators: ${done.attestedBy.map((a) => a.name).join(', ')}`);
  out(`  Valid until ${done.notAfter.toISOString().slice(0, 10)} (${days(done.notAfter)} days). Renew with: slpq renew`);
  out(`  Certificate and chain: ${join(done.dir, 'fullchain.pem')}`);
  out(`  Private key:           ${join(done.dir, 'privkey.pem')}`);
  return undefined;
};

const cmdRenew = async (argv) => {
  const { values: v, positionals: [only] } = args(argv, { force: { type: 'boolean' }, hook: { type: 'string' }, within: { type: 'string' } });
  const results = await client.renewCertificates({ home: client.homeDir(), force: v.force, only, within: Number(v.within ?? 10), onProof: (c, names) => showProof({ mode: 'dns' })(c, names) });
  if (v.json) json(results);
  else if (!results.length) out('No certificates here yet. Get one with: slpq issue <domain>');
  for (const r of v.json ? [] : results) out(r.renewed ? `Renewed ${r.names[0]}, valid until ${String(r.notAfter).slice(0, 10)}` : r.error ? `Could not renew ${r.names[0]}: ${r.error}` : `${r.names[0]}: ${r.daysLeft} days left, nothing to do`);
  if (v.hook && results.some((r) => r.renewed)) await new Promise((done) => spawn(v.hook, { shell: true, stdio: 'inherit' }).on('exit', done));
  if (results.some((r) => r.error)) process.exitCode = 1;
};

const cmdRevoke = async (argv) => {
  const { values: v, positionals: [name] } = args(argv);
  const done = await client.revokeCertificate({ home: client.homeDir(), name: name ?? fail('usage', 'slpq revoke <domain>') });
  return v.json ? json(done) : out(`Revoked the certificate for ${done.names.join(', ')} (serial ${done.serial}). Every validator now reports it as revoked.`);
};

const cmdCerts = async (argv) => {
  const { values: v } = args(argv);
  const list = client.listCertificates(client.homeDir());
  if (v.json) return json(list);
  if (!list.length) return out('No certificates here yet. Get one with: slpq issue <domain>');
  for (const c of list) out(`${c.names.join(', ')}\n  ${c.revokedAt ? `REVOKED ${c.revokedAt.slice(0, 10)}` : `${days(c.notAfter)} days left (until ${c.notAfter.slice(0, 10)})`}   ${c.dir}`);
  return undefined;
};

const printVerified = (r, where) => {
  out(`${where}: valid post-quantum certificate`);
  out(`  Names: ${r.names.join(', ')}`);
  out(`  Network "${r.network}": confirmed by ${r.attestedBy.length} validators (${r.quorum} required): ${r.attestedBy.map((a) => a.name).join(', ')}`);
  out(`  Issued by ${r.issuer.name} (${r.issuer.operator}); valid until ${new Date(r.notAfter).toISOString().slice(0, 10)}`);
  if (r.protocol) out(`  Connection: ${r.protocol}, key exchange ${r.postQuantumKeyExchange ? 'post-quantum (X25519MLKEM768)' : 'CLASSICAL (not post-quantum)'}`);
  if (r.status) out(`  Revocation: not revoked (${r.status.answered} of ${r.status.of} validators answered)`);
  if (r.logs) out(`  Public logs: found in ${r.logs.logged.length} validator log(s)${r.logs.problems.length ? `; problems: ${r.logs.problems.join('; ')}` : ''}`);
};

const cmdVerify = async (argv) => {
  const { values: v, positionals: [target] } = args(argv, { cert: { type: 'string' }, name: { type: 'string' }, offline: { type: 'boolean' } });
  const home = client.homeDir();
  if (v.cert) {
    const r = await client.verifyCertificateFile({ home, path: v.cert, name: v.name, online: !v.offline });
    return v.json ? json(r) : printVerified(r, v.cert);
  }
  const { host, port } = hostPort(target ?? fail('usage', 'slpq verify <host[:port]>   or   slpq verify --cert <file>'), 443);
  const r = await client.verifyHost({ home, host, port, online: !v.offline });
  return v.json ? json(r) : printVerified(r, `${host}:${port}`);
};

// ---- check, seal, audit -----------------------------------------------------

const printCheck = (r) => {
  const verdict = { post_quantum: 'POST-QUANTUM', tls13: 'NOT post-quantum (TLS 1.3, classical key exchange)', tls12: 'NOT post-quantum (TLS 1.2 only)', no_tls: 'no TLS found' }[r.grade];
  out(`${r.host}:${r.port}  ${verdict}`);
  if (r.protocol) out(`  ${r.protocol}  ${r.cipher}  certificate: ${r.certificate?.key ?? 'none'}`);
  for (const f of r.findings) if (f.severity !== 'ok') out(`  ${f.severity === 'fix-now' ? 'Fix now' : f.severity === 'migrate' ? 'To do' : 'Note'}: ${f.title}${f.fix ? `\n           ${f.fix}` : ''}`);
};

const cmdCheck = async (argv) => {
  const { values: v, positionals: targets } = args(argv);
  if (!targets.length) fail('usage', 'slpq check <host[:port]> [more hosts]');
  const results = [];
  for (const t of targets) results.push(await checkHost(hostPort(t, 443).host, { port: hostPort(t, 443).port }));
  if (v.json) json(results.length === 1 ? results[0] : results);
  else results.forEach(printCheck);
  if (results.some((r) => r.grade !== 'post_quantum')) process.exitCode = 2;
};

const cmdSeal = async (argv) => {
  const { positionals: [target] } = args(argv);
  const { host, port } = hostPort(target ?? fail('usage', 'slpq seal <host>'), 443);
  const r = await checkHost(host, { port, legacy: false });
  if (r.grade !== 'post_quantum') {
    printCheck(r);
    fail('not_post_quantum', `${host} does not pass yet, so there is no seal to show.`);
  }
  out(`${host} passes. Put this on the site; the seal links to a live re-check:\n`);
  out(`<a href="${SITE}/post-quantum?site=${host}"><img src="${SITE}/badge/post-quantum.svg" alt="Post-quantum encryption, checked by SiegeLane" width="188" height="40"></a>`);
};

const cmdAudit = async (argv) => {
  const { values: v } = args(argv, { host: { type: 'string', multiple: true }, ssh: { type: 'string', multiple: true }, path: { type: 'string' }, report: { type: 'string' }, cbom: { type: 'string' } });
  if (!v.host && !v.ssh && !v.path) fail('usage', 'slpq audit [--host h[:port]]... [--ssh h[:port]]... [--path DIR] [--report report.md] [--cbom cbom.json]');
  const hosts = await Promise.all((v.host ?? []).map((t) => checkHost(hostPort(t, 443).host, { port: hostPort(t, 443).port })));
  const ssh = await Promise.all((v.ssh ?? []).map((t) => checkSsh(hostPort(t, 22).host, { port: hostPort(t, 22).port })));
  const path = v.path ? auditPath(resolve(v.path), { label: v.path }) : null;
  const report = auditReport({ hosts, ssh, path });
  if (v.report) writeFileSync(v.report, report);
  if (v.cbom && path) writeFileSync(v.cbom, `${JSON.stringify(toCbom(path), null, 2)}\n`);
  if (v.json) return json({ hosts, ssh, path });
  if (!v.report) return out(report);
  out(`Report written to ${v.report}${v.cbom && path ? `, bill of materials to ${v.cbom}` : ''}.`);
  if (path) out(`Code and configuration: ${path.summary.fixNow} to fix now, ${path.summary.migrate} to migrate, ${path.summary.postQuantum} already post-quantum (${path.filesScanned} files).`);
  return undefined;
};

// ---- sign, backup, webhook, vault -------------------------------------------

const cmdSign = async (argv) => {
  const { values: v, positionals } = args(argv, { key: { type: 'string' }, out: { type: 'string' }, sig: { type: 'string' }, signer: { type: 'string', multiple: true }, digest: { type: 'string' }, name: { type: 'string' } });
  if (positionals[0] === 'verify') {
    const trusted = (v.signer ?? fail('usage', 'Say whose signature you expect: --signer <public key file or key id>')).map((s) => (/^sl1[a-z2-7]{32}$/.test(s) ? s : loadPublic(s)));
    if (v.digest) {
      const [hash, digest] = v.digest.split(':');
      const r = verifyDigest(JSON.parse(readFileSync(v.sig ?? fail('usage', 'Give the signature file with --sig'), 'utf8')), { hash, digest }, trusted);
      return v.json ? json(r) : out(`Valid. Signed by ${r.signer.name} (${r.signer.id}) on ${r.time.slice(0, 10)}.`);
    }
    const file = positionals[1] ?? fail('usage', 'slpq sign verify <file> --signer <public key file or key id>');
    const r = await verifyFile(file, JSON.parse(readFileSync(v.sig ?? `${file}.slsig`, 'utf8')), trusted);
    return v.json ? json(r) : out(`Valid. ${basename(file)} was signed by ${r.signer.name} (${r.signer.id}) on ${r.time.slice(0, 10)}.`);
  }
  const id = myKey(v.key);
  if (v.digest) {
    const [hash, digest] = v.digest.split(':');
    const doc = signDigest(id, { hash, digest, name: v.name });
    if (v.out) writeFileSync(v.out, `${JSON.stringify(doc, null, 2)}\n`);
    else json(doc);
    return undefined;
  }
  const file = positionals[0] ?? fail('usage', 'slpq sign <file>   |   slpq sign verify <file> --signer <public key>   |   slpq sign --digest sha256:<hex> --name <image>');
  const target = v.out ?? `${file}.slsig`;
  writeFileSync(target, `${JSON.stringify(await signFile(id, file), null, 2)}\n`);
  return out(`Signed ${basename(file)} as ${id.name} (${id.id}). Signature: ${target}`);
};

const cmdBackup = async (argv) => {
  const { values: v, positionals: [sub, file] } = args(argv, { to: { type: 'string', multiple: true }, key: { type: 'string' }, 'passphrase-file': { type: 'string' }, in: { type: 'string', short: 'i' }, out: { type: 'string', short: 'o' } });
  const input = v.in ?? file;
  const source = input ? createReadStream(input) : process.stdin;
  const sink = v.out ? createWriteStream(v.out) : process.stdout;
  const passphrase = passphraseOf(v);
  if (sub === 'encrypt') {
    const recipients = (v.to ?? []).map(loadPublic);
    // With nobody named, encrypt to yourself.
    if (!recipients.length && !passphrase) recipients.push(myKey(v.key).public);
    if (!v.out && process.stdout.isTTY) fail('usage', 'Encrypted output is binary: send it to a file with -o, or pipe it.');
    await pipeline(source, encryptStream({ recipients, passphrase }), sink);
    return note(`Encrypted for ${[...recipients.map((r) => r.name ?? r.id), ...(passphrase ? ['a passphrase'] : [])].join(', ')}.`);
  }
  if (sub === 'decrypt') {
    const identity = passphrase && !v.key && !existsSync(keyPath()) ? undefined : myKey(v.key);
    await pipeline(source, decryptStream({ identity, passphrase }), sink);
    return undefined;
  }
  return fail('usage', 'slpq backup encrypt [--to <public key>]... [-o file] < data\n       slpq backup decrypt [file] [-o file]');
};

const cmdWebhook = async (argv) => {
  const { values: v, positionals: [sub] } = args(argv, { key: { type: 'string' }, header: { type: 'string' }, signer: { type: 'string', multiple: true }, body: { type: 'string' }, tolerance: { type: 'string' } });
  const body = v.body ? readFileSync(v.body) : await readStdin();
  if (sub === 'sign') return out(`${HEADER}: ${signWebhook(myKey(v.key), body)}`);
  if (sub === 'verify') {
    const r = await verifyWebhook({ header: (v.header ?? fail('usage', 'Give the header value with --header')).replace(new RegExp(`^${HEADER}:\\s*`, 'i'), ''), body, keys: (v.signer ?? fail('usage', 'Give the sender public key with --signer')).map(loadPublic), tolerance: Number(v.tolerance ?? 300) });
    return v.json ? json(r) : out(`Valid. Sent by ${r.name} (${r.keyId}) at ${r.time.toISOString()}.`);
  }
  return fail('usage', 'slpq webhook sign < body     |     slpq webhook verify --header "<value>" --signer <public key> < body');
};

const cmdVault = async (argv) => {
  const split = argv.indexOf('--');
  const own = split >= 0 ? argv.slice(0, split) : argv;
  const command = split >= 0 ? argv.slice(split + 1) : [];
  const { values: v, positionals: [sub, a, b] } = args(own, { file: { type: 'string', short: 'f' }, key: { type: 'string' }, to: { type: 'string', multiple: true } });
  const path = v.file ?? process.env.SLPQ_VAULT ?? 'secrets.slpq.json';
  switch (sub) {
    case 'init': {
      const recipients = v.to?.length ? v.to.map(loadPublic) : [myKey(v.key).public];
      vault.vaultInit(path, recipients);
      return out(`Created ${path}. It is safe to commit: values are encrypted, names are not.`);
    }
    case 'set': {
      const value = b !== undefined ? Buffer.from(b) : await readStdin();
      vault.vaultSet(path, a ?? fail('usage', 'slpq vault set NAME [value]   (or pipe the value in)'), b !== undefined ? value : Buffer.from(value.toString('utf8').replace(/\r?\n$/, '')));
      return note(`Saved ${a}.`);
    }
    case 'get':
      return void process.stdout.write(vault.vaultGet(path, a ?? fail('usage', 'slpq vault get NAME'), myKey(v.key)));
    case 'rm':
      vault.vaultRemove(path, a ?? fail('usage', 'slpq vault rm NAME'));
      return note(`Removed ${a}.`);
    case 'list': {
      const l = vault.vaultList(path);
      if (v.json) return json(l);
      out(`Can read: ${l.recipients.map((r) => `${r.name} (${r.id.slice(0, 11)}...)`).join(', ')}`);
      for (const s of l.secrets) out(`  ${s.name}   ${s.updated.slice(0, 10)}`);
      return undefined;
    }
    case 'share': {
      const added = loadPublic(a ?? fail('usage', 'slpq vault share <public key file>'));
      vault.vaultSetRecipients(path, myKey(v.key), (list) => [...list.filter((r) => r.id !== added.id), added]);
      return out(`${added.name} can now read ${path}.`);
    }
    case 'unshare': {
      const left = vault.vaultSetRecipients(path, myKey(v.key), (list) => list.filter((r) => r.id !== a && r.name !== a));
      return out(`Now readable by: ${left.map((r) => r.name).join(', ')}. They may have kept copies: change the secrets they knew.`);
    }
    case 'run': {
      if (!command.length) fail('usage', 'slpq vault run -- <command> [args]');
      const env = { ...process.env, ...vault.vaultEnv(path, myKey(v.key)) };
      const start = (shell) =>
        new Promise((done) => {
          const child = spawn(command[0], command.slice(1), { stdio: 'inherit', env, shell });
          child.on('error', (e) => done(e));
          child.on('exit', (code) => done(code ?? 1));
        });
      let result = await start(false);
      // On Windows, commands such as npm are .cmd files and only start through the shell.
      if (result instanceof Error && process.platform === 'win32') result = await start(true);
      if (result instanceof Error) fail('no_command', `Could not start ${command[0]}: ${result.code ?? result.message}`);
      process.exitCode = result;
      return undefined;
    }
    default:
      return fail('usage', 'slpq vault init | set NAME | get NAME | list | rm NAME | share <public key> | unshare <name> | run -- <command>');
  }
};

// ---- private authority and identities ---------------------------------------

const cmdCa = async (argv) => {
  const { values: v, positionals: [sub, ...names] } = args(argv, { dir: { type: 'string' }, name: { type: 'string' }, org: { type: 'string' }, out: { type: 'string' }, days: { type: 'string' }, hours: { type: 'string' } });
  const dir = v.dir ?? process.env.SLPQ_CA ?? join(client.homeDir(), 'ca');
  if (sub === 'init') {
    const done = authorityInit(dir, { name: v.name ?? `${v.org ?? 'Private'} post-quantum authority`, organization: v.org ?? 'Private' });
    out(`Authority created in ${dir}`);
    out(`  Give ${join(dir, 'ca.pem')} to everything that should trust it. Keep ca.key offline or in a vault.`);
    return out(`  Fingerprint: ${done.fingerprint}`);
  }
  if (sub === 'issue') {
    if (!names.length) fail('usage', 'slpq ca issue <name> [more names] [--out DIR] [--days N | --hours N]');
    const issued = authorityIssue(dir, { names, days: v.days ? Number(v.days) : undefined, hours: v.hours ? Number(v.hours) : undefined });
    const target = writeIssued(v.out ?? join(dir, 'issued', names[0].replace(/[^a-z0-9.-]/gi, '_')), issued);
    return out(`Issued for ${names.join(', ')}, valid until ${issued.parsed.notAfter.toISOString().slice(0, 16).replace('T', ' ')} UTC\n  ${target}`);
  }
  return fail('usage', 'slpq ca init --org <organisation>     |     slpq ca issue <name>... [--out DIR]');
};

const cmdIdentity = async (argv) => {
  const { values: v, positionals: [sub, a] } = args(argv, { dir: { type: 'string' }, org: { type: 'string' }, out: { type: 'string' }, hours: { type: 'string' }, days: { type: 'string' }, ca: { type: 'string' } });
  const dir = v.dir ?? process.env.SLPQ_CA ?? join(client.homeDir(), 'ca');
  if (sub === 'new') {
    const uri = identityUri(v.org ?? fail('usage', 'slpq identity new <name> --org <organisation>'), a ?? fail('usage', 'slpq identity new <name> --org <organisation>'));
    const issued = authorityIssue(dir, { names: [uri], hours: v.hours ? Number(v.hours) : v.days ? undefined : 24, days: v.days ? Number(v.days) : undefined });
    const target = writeIssued(v.out ?? join(dir, 'identities', a.replace(/[^a-z0-9.-]/gi, '_')), issued);
    out(`${uri}`);
    out(`  Valid until ${issued.parsed.notAfter.toISOString().slice(0, 16).replace('T', ' ')} UTC. Files: ${target}`);
    return out('  identity.json is the public part: hand it to whoever must recognise this identity.');
  }
  if (sub === 'verify') {
    const [root] = certificatesFromPem(readFileSync(v.ca ?? join(dir, 'ca.pem'), 'utf8'));
    const r = verifyIdentityBundle(JSON.parse(readFileSync(a ?? fail('usage', 'slpq identity verify <identity.json> [--ca ca.pem]'), 'utf8')), root);
    return v.json ? json({ id: r.id, names: r.names, notAfter: r.notAfter }) : out(`Valid: ${r.names.join(', ')}  key ${r.id}  until ${r.notAfter.toISOString().slice(0, 16).replace('T', ' ')} UTC`);
  }
  return fail('usage', 'slpq identity new <name> --org <organisation> [--hours 24]     |     slpq identity verify <identity.json>');
};

// ---- tunnel, proxy, mesh, drop ----------------------------------------------

const cmdTunnel = async (argv) => {
  const { values: v, positionals: [sub, a] } = args(argv, { listen: { type: 'string' }, advertise: { type: 'string' }, local: { type: 'string' } });
  if (sub === 'expose') {
    const t = await tunnelExpose({ target: a ?? fail('usage', 'slpq tunnel expose <host:port> [--listen 0.0.0.0:7443] [--advertise <public host>]'), listen: v.listen ?? '0.0.0.0:7443', advertise: v.advertise, onEvent: (e) => e.type !== 'close' && note(`[tunnel] ${e.type}${e.from ? ` from ${e.from}` : ''}${e.message ? `: ${e.message}` : ''}`) });
    note(`Exposing ${a} on port ${t.port}. On the other machine run:\n`);
    out(`slpq tunnel connect ${t.id}`);
    note('\nThe id is a secret: anyone who has it can connect.');
    if (!v.advertise) note('It points at this machine by its local address; pass --advertise <public host> so other machines can reach it.');
    onStop(t.close);
    return forever();
  }
  if (sub === 'connect') {
    // The id is a secret; on shared machines pass it in SLPQ_TUNNEL_ID so it does not show in the process list.
    const t = await tunnelConnect({ id: a ?? process.env.SLPQ_TUNNEL_ID ?? fail('usage', 'slpq tunnel connect <connection id> [--local 127.0.0.1:3306]   (or set SLPQ_TUNNEL_ID)'), local: v.local ?? '127.0.0.1:0', onEvent: (e) => note(`[tunnel] ${e.type}: ${e.message}`) });
    out(`Connected. Use ${t.host}:${t.port} as if it were the remote service.`);
    onStop(t.close);
    return forever();
  }
  return fail('usage', 'slpq tunnel expose <host:port>     |     slpq tunnel connect <connection id>');
};

const cmdProxy = async (argv) => {
  const { values: v, positionals: [sub] } = args(argv, {
    domain: { type: 'string', multiple: true }, upstream: { type: 'string', multiple: true }, listen: { type: 'string' }, http: { type: 'string' }, admin: { type: 'string' }, state: { type: 'string' },
    'require-pq': { type: 'boolean' }, 'allow-tls12': { type: 'boolean' }, acme: { type: 'boolean' }, staging: { type: 'boolean' }, email: { type: 'string' }, 'agree-tos': { type: 'boolean' },
    cert: { type: 'string' }, key: { type: 'string' }, 'pq-network': { type: 'boolean' }, 'pq-cert': { type: 'string' }, 'pq-key': { type: 'string' }, 'no-pq-cert': { type: 'boolean' },
    canary: { type: 'boolean' }, 'canary-dir': { type: 'string' }, 'canary-key': { type: 'string' },
  });
  if (sub !== 'serve') fail('usage', 'slpq proxy serve --domain example.com --upstream localhost:3000 [--acme --agree-tos --email you@example.com] [--pq-network] [--require-pq]');
  const domains = v.domain ?? fail('usage', 'Name the site with --domain');
  const upstreams = v.upstream ?? fail('usage', 'Name the application with --upstream, for example localhost:3000');
  if (upstreams.length !== 1 && upstreams.length !== domains.length) fail('usage', 'Give one --upstream for all domains, or one per --domain in the same order');
  if (v.acme && !v['agree-tos']) fail('usage', "Let's Encrypt needs you to accept its terms: read https://letsencrypt.org/repository/ and add --agree-tos");
  const routes = domains.map((domain, i) => ({ domain, upstream: upstreams[upstreams.length === 1 ? 0 : i] }));
  const classical = v.cert ? { cert: v.cert, key: v.key ?? fail('usage', '--cert needs --key') } : v.acme ? 'acme' : 'self';
  const postQuantum = v['no-pq-cert'] ? 'none' : v['pq-cert'] ? { cert: v['pq-cert'], key: v['pq-key'] ?? fail('usage', '--pq-cert needs --pq-key') } : v['pq-network'] ? 'network' : 'self';
  // With --canary the proxy also watches for your canaries in the requests it passes on.
  const watcher = v.canary || v['canary-dir'] ? canaryWatch(canaryDir(v['canary-dir']), v['canary-key'], 'proxy') : null;
  const proxy = await serveProxy({
    stateDir: v.state ?? join(client.homeDir(), 'proxy'), home: client.homeDir(), routes, classical, postQuantum, email: v.email, acmeDirectory: v.staging ? LETS_ENCRYPT_STAGING : LETS_ENCRYPT,
    listen: v.listen ?? '0.0.0.0:443', httpListen: v.http === 'off' ? null : v.http ?? '0.0.0.0:80', admin: v.admin === 'off' ? null : v.admin ?? '127.0.0.1:9440', requirePostQuantum: v['require-pq'], allowTls12: v['allow-tls12'],
    inspect: watcher?.check,
    onEvent: (e) => note(`[proxy] ${e.type}${e.kind ? ` ${e.kind}` : ''}${e.domains ? ` ${e.domains.join(', ')}` : ''}${e.daysLeft !== undefined ? ` (${e.daysLeft} days)` : ''}${e.reason ? `: ${e.reason}` : ''}`),
  });
  const c = proxy.certificates();
  out(`Serving ${routes.map((r) => `https://${r.domain} -> ${r.upstream}`).join(', ')}`);
  out(`  Key exchange: X25519MLKEM768 ${v['require-pq'] ? 'required (classical clients are refused)' : 'preferred (classical clients still work)'}`);
  out(`  Browser certificate: ${c.browserTrusted === 'issued' ? `trusted, ${c.browserTrustedDaysLeft} days left, renewed automatically` : 'self-signed (browsers will warn; add --acme --agree-tos or --cert/--key)'}`);
  out(`  Post-quantum certificate: ${c.postQuantum === 'issued' ? `ML-DSA-65, ${c.postQuantumDaysLeft} days left` : c.postQuantum === 'none' ? 'none' : 'ML-DSA-65, self-signed (add --pq-network or --pq-cert/--pq-key)'}`);
  if (proxy.ports.admin) out(`  Live numbers: http://127.0.0.1:${proxy.ports.admin}/stats`);
  if (watcher) out(`  Canaries: watching for ${watcher.count} in every request`);
  onStop(proxy.close);
  return forever();
};

const cmdMesh = async (argv) => {
  const { positionals: [sub, file] } = args(argv);
  if (sub === 'kubernetes') return out(kubernetesSidecar());
  if (sub !== 'run' || !file) fail('usage', 'slpq mesh run <config.json>     |     slpq mesh kubernetes');
  const m = await startMesh(JSON.parse(readFileSync(file, 'utf8')), { onEvent: (e) => note(`[mesh] ${e.type}${e.direction ? ` ${e.direction}` : ''}${e.names ? ` ${e.names.join(', ')}` : ''}${e.reason ? `: ${e.reason}` : ''}`) });
  for (const i of m.inbound) out(`Accepting on port ${i.port} -> ${i.target}`);
  for (const o of m.outbound) out(`Local port ${o.port} -> ${o.to} (must be ${o.expect})`);
  onStop(m.close);
  return forever();
};

const cmdDrop = async (argv) => {
  const { values: v, positionals: [sub, a] } = args(argv, { dir: { type: 'string' }, port: { type: 'string' }, host: { type: 'string' }, relay: { type: 'string' }, to: { type: 'string', multiple: true }, hours: { type: 'string' }, downloads: { type: 'string' }, key: { type: 'string' }, out: { type: 'string' }, 'max-mb': { type: 'string' }, 'behind-proxy': { type: 'boolean' } });
  if (sub === 'serve') {
    const r = await dropServe({ dir: v.dir ?? join(client.homeDir(), 'drop'), port: Number(v.port ?? 8450), host: v.host ?? '127.0.0.1', maxBytes: Number(v['max-mb'] ?? 2048) * 1024 * 1024, behindProxy: v['behind-proxy'], onEvent: (e) => note(`[drop] ${e.type} ${e.id}`) });
    out(`Relay listening on ${v.host ?? '127.0.0.1'}:${r.port}. It stores only ciphertext. Put it behind TLS before giving the address to others.`);
    onStop(r.close);
    return forever();
  }
  const relay = v.relay ?? process.env.SLPQ_DROP_RELAY;
  if (sub === 'send') {
    const done = await dropSend({ file: a ?? fail('usage', 'slpq drop send <file> --relay <address> [--to <public key>]'), relay: relay ?? fail('usage', 'Give the relay address with --relay (or set SLPQ_DROP_RELAY)'), to: (v.to ?? []).map(loadPublic), hours: v.hours, downloads: v.downloads });
    if (v.json) return json(done);
    out(done.link);
    return note(`Expires ${done.expires.slice(0, 16).replace('T', ' ')} UTC, ${done.downloads} download(s).${v.to ? ' Only the named recipient can open it.' : ' Anyone with the whole link can open it once; the relay cannot.'}`);
  }
  if (sub === 'receive') {
    const link = a ?? fail('usage', 'slpq drop receive <link> [--out DIR]');
    const done = await dropReceive({ link, identity: link.includes('#') ? undefined : myKey(v.key), outDir: v.out ?? '.' });
    return v.json ? json(done) : out(`Saved ${done.file} (${done.size} bytes)`);
  }
  return fail('usage', 'slpq drop serve     |     slpq drop send <file> --relay <address>     |     slpq drop receive <link>');
};

// ---- canaries ---------------------------------------------------------------

const canaryDir = (given) => given || process.env.SLPQ_CANARY || join(client.homeDir(), 'canary');
const hitLine = (h) => `${h.at.slice(0, 19).replace('T', ' ')}  ${h.name}  ${h.how}${h.agent ? ` by "${h.agent}"` : ''}  from ${h.address}  ${h.method} ${h.path}${h.via === 'proxy' ? '  (seen by the proxy)' : ''}`;
/** A watcher that tells the terminal about each hit and sends the alerts the store names, signed with your key. */
const canaryWatch = (dir, keyFile, via) => {
  const store = loadCanaries(dir);
  const alert = store.alert ?? [];
  const identity = existsSync(keyPath(keyFile)) ? myKey(keyFile) : null;
  if (alert.length && !identity) fail('no_key', 'Alerts are signed with your key, and there is none yet. Run: slpq key new');
  const watcher = canaryWatcher({ dir, identity, alert, onHit: (h) => note(`[canary] ${hitLine(h)}`), onEvent: (e) => note(`[canary] ${e.type}${e.target ? ` ${e.target}` : ''}: ${e.reason}`) });
  return { ...watcher, check: (request) => watcher.check({ ...request, via }), count: store.canaries.length, alert, base: store.base };
};

const cmdCanary = async (argv) => {
  const { values: v, positionals: [sub, a, ...more] } = args(argv, { dir: { type: 'string' }, kind: { type: 'string' }, base: { type: 'string' }, port: { type: 'string' }, host: { type: 'string' }, 'behind-proxy': { type: 'boolean' }, key: { type: 'string' }, none: { type: 'boolean' }, last: { type: 'string' } });
  const dir = canaryDir(v.dir);
  const planted = (c, base) => `${plantText(c, base).split('\n').map((l) => `  ${l}`).join('\n')}`;
  switch (sub) {
    case 'new': {
      const c = newCanary(dir, { name: a ?? fail('usage', 'slpq canary new <name> [--kind link|key|agent] [--base https://<your listener>]'), kind: v.kind ?? 'link', base: v.base });
      if (v.json) return json(c);
      out(`Created the canary "${c.name}" (${c.kind}). Plant this where nobody has a reason to ${c.kind === 'key' ? 'use' : c.kind === 'agent' ? 'act on' : 'follow'} it:`);
      out();
      out(planted(c, loadCanaries(dir).base));
      out();
      return note(c.kind === 'agent' ? 'Put it where only an intruder\'s agent would read it: an internal page, a repository, a configuration file. Not on a public page, where a visitor\'s own assistant may read it too.' : c.kind === 'key' ? 'The names are examples: use ones that fit the file you put it in. It fires when the key reaches your listener, or your own application behind `slpq proxy serve --canary`.' : 'It fires when anything requests it.');
    }
    case 'list': {
      const store = loadCanaries(dir);
      if (v.json) return json({ base: store.base, alert: store.alert ?? [], canaries: store.canaries.map(({ name, kind, created }) => ({ name, kind, created })) });
      if (!store.canaries.length) return out('No canaries yet. Make one: slpq canary new <name> --base https://<your listener>');
      for (const c of store.canaries) out(`${c.name.padEnd(28)} ${c.kind.padEnd(6)} since ${c.created.slice(0, 10)}`);
      return note(`Listener: ${store.base}. Alerts: ${(store.alert ?? []).join(', ') || 'none (slpq canary alert <address>)'}.`);
    }
    case 'show': {
      const store = loadCanaries(dir);
      const c = store.canaries.find((x) => x.name === a) ?? fail('not_found', `No canary called ${a ?? ''}`);
      return v.json ? json({ ...c, plant: plantText(c, store.base) }) : out(plantText(c, store.base));
    }
    case 'rm':
      removeCanary(dir, a ?? fail('usage', 'slpq canary rm <name>'));
      return note(`Removed ${a}. Remove what you planted too, or it will go on being touched without telling you.`);
    case 'alert': {
      const targets = v.none ? [] : [a, ...more].filter(Boolean);
      if (!v.none && !targets.length) fail('usage', 'slpq canary alert <address> [more]     |     slpq canary alert --none');
      setAlerts(dir, targets);
      return note(targets.length ? `Each hit is now posted to ${targets.join(', ')}, signed with your key (check it with: slpq webhook verify). Restart the listener to apply.` : 'No alerts will be sent. Hits are still recorded.');
    }
    case 'serve': {
      const watcher = canaryWatch(dir, v.key, 'listener');
      const r = await canaryServe({ dir, port: Number(v.port ?? 8460), host: v.host ?? '127.0.0.1', behindProxy: v['behind-proxy'], watcher });
      out(`Listening on ${v.host ?? '127.0.0.1'}:${r.port} for ${watcher.count} ${watcher.count === 1 ? 'canary' : 'canaries'}. Every request gets the same answer, so a visitor learns nothing.`);
      out(`  Reach it from outside at ${watcher.base ?? '(no address yet: slpq canary new <name> --base https://<address>)'}, behind TLS.`);
      out(`  Alerts: ${watcher.alert.join(', ') || 'none. Hits are recorded; read them with: slpq canary hits'}`);
      onStop(r.close);
      return forever();
    }
    case 'hits': {
      const { hits, intact } = readHits(dir);
      const shown = v.last ? hits.slice(-Number(v.last)) : hits;
      if (v.json) json({ intact, hits: shown });
      else if (!shown.length) out('No canary has been touched.');
      else for (const h of shown) out(hitLine(h));
      if (!intact) {
        note('Warning: the log is not whole. A line was changed or removed after it was written.');
        process.exitCode = 2;
      }
      return undefined;
    }
    default:
      return fail('usage', 'slpq canary new <name> [--kind link|key|agent]     |     slpq canary serve     |     slpq canary hits     |     slpq canary list');
  }
};

// ---- running a validator ----------------------------------------------------

const cmdValidator = async (argv) => {
  const { values: v, positionals: [sub] } = args(argv, { dir: { type: 'string' }, name: { type: 'string' }, operator: { type: 'string' }, url: { type: 'string' }, manifest: { type: 'string' }, port: { type: 'string' }, host: { type: 'string' }, cert: { type: 'string' }, 'behind-proxy': { type: 'boolean' }, 'limit-per-address': { type: 'string' }, 'limit-per-name': { type: 'string' }, 'limit-per-peer': { type: 'string' } });
  const dir = v.dir ?? join(client.homeDir(), 'validator');
  const limit = (name) => (v[name] === undefined ? undefined : Number.isInteger(Number(v[name])) && Number(v[name]) > 0 ? Number(v[name]) : fail('usage', `--${name} takes a whole number above zero`));
  if (sub === 'init') {
    const name = v.name ?? fail('usage', 'slpq validator init --name <name> --operator "<organisation>" --url https://<address>');
    const identity = identityFromSeed(newSeed(), name);
    saveKey(join(dir, 'validator.key'), identity);
    const entry = validatorEntry({ name, operator: v.operator ?? fail('usage', 'Give the --operator (the organisation running this validator)'), url: v.url ?? fail('usage', 'Give the public --url of this validator'), rootCert: validatorRootCertificate(identity, { name, operator: v.operator }) });
    writeFileSync(join(dir, 'entry.json'), `${JSON.stringify(entry, null, 2)}\n`);
    out(`Validator "${name}" created in ${dir}`);
    return out(`  Send ${join(dir, 'entry.json')} to the network: it goes into the manifest. Keep validator.key secret.`);
  }
  const manifestPath = v.manifest ?? join(dir, 'manifest.json');
  const readManifest = () => loadManifest(JSON.parse(readFileSync(manifestPath, 'utf8')));
  if (sub === 'serve') {
    // the other validators of the network are counted apart from everyone else: they ask for every certificate they issue
    const limits = { perAddress: limit('limit-per-address'), perName: limit('limit-per-name'), perPeer: limit('limit-per-peer') ?? 3000 };
    let manifest = readManifest();
    watchFile(manifestPath, { interval: 5000 }, () => {
      try {
        manifest = readManifest();
        note(`[validator] manifest reloaded (epoch ${manifest.epoch})`);
      } catch (e) {
        note(`[validator] new manifest ignored: ${e.message}`);
      }
    });
    const node = await serveValidator({ identity: loadKey(join(dir, 'validator.key')), manifest: () => manifest, dataDir: join(dir, 'data'), behindProxy: v['behind-proxy'] === true, limits }, { port: Number(v.port ?? 8440), host: v.host ?? '127.0.0.1' });
    out(`Validator ${node.validator.id} serving network "${manifest.name}" on ${v.host ?? '127.0.0.1'}:${node.port}`);
    out(v['behind-proxy'] ? '  Counting requests by the address the proxy on this machine reports (X-Forwarded-For).' : '  Put it behind TLS at the address in the manifest, and add --behind-proxy so that requests are counted by their real address.');
    onStop(node.close);
    return forever();
  }
  if (sub === 'revoke') {
    const { createValidator } = await import('./validator.mjs');
    const node = createValidator({ identity: loadKey(join(dir, 'validator.key')), manifest: readManifest(), dataDir: join(dir, 'data') });
    const [der] = certificatesFromPem(readFileSync(v.cert ?? fail('usage', 'slpq validator revoke --cert <certificate file>'), 'utf8'));
    const done = await node.revokeAsIssuer(der);
    return out(`Revoked serial ${parseCertificate(der).serial} at ${done.revokedAt}. The other validators were told.`);
  }
  return fail('usage', 'slpq validator init | serve | revoke');
};

const cmdDevnet = async (argv) => {
  const { values: v } = args(argv, { dir: { type: 'string' }, count: { type: 'string' }, 'challenge-port': { type: 'string' } });
  const dir = resolve(v.dir ?? join(client.homeDir(), 'devnet'));
  mkdirSync(dir, { recursive: true });
  const net = await startDevNetwork({ count: Number(v.count ?? 3), dir, challengePort: Number(v['challenge-port'] ?? 5002) });
  out(`Local test network running: ${net.nodes.length} validators, ${net.manifest.quorum} must agree.`);
  for (const val of net.manifest.validators) out(`  ${val.name}  ${val.url}`);
  out(`\nFor testing on this machine only: every name resolves here, so its certificates prove nothing.`);
  out(`Try it in another terminal:\n  slpq network trust ${net.manifestPath} --yes\n  slpq issue shop.example.test --port ${net.challengePort}\n  slpq certs`);
  onStop(net.close);
  return forever();
};

// ---- entry ------------------------------------------------------------------

const HELP = `slpq ${VERSION}  SiegeLane Post-Quantum
Free, open post-quantum tools. Hybrid by default: X25519 + ML-KEM-768 for
encryption, Ed25519 + ML-DSA-65 for signatures, ML-DSA-65 for certificates.

Certificates (SiegeLane Quantum Trust Network)
  slpq init [--network public]         make your key, choose a network
  slpq issue <domain>                  get a post-quantum certificate
  slpq renew                           renew what is close to expiry
  slpq revoke <domain>                 revoke a certificate
  slpq verify <host>                   check a site's certificate against the network
  slpq certs | network | validator | devnet

See what you have
  slpq check <host>                    is this site's encryption post-quantum?
  slpq seal <host>                     the badge for a site that passes
  slpq audit --path . --host <host>    inventory of cryptography, migration report

Protect things
  slpq proxy serve --domain D --upstream localhost:3000     post-quantum TLS in front of any app
  slpq tunnel expose localhost:3306    encrypted tunnel between two machines
  slpq mesh run mesh.json              mutual post-quantum TLS between services
  slpq backup encrypt < dump > file    encrypt backups and any stream
  slpq sign <file>                     sign releases, images, documents
  slpq webhook sign < body             signed webhooks with replay protection
  slpq vault set NAME                  secrets in a file that is safe to commit
  slpq drop send <file> --relay URL    end-to-end encrypted file sharing
  slpq identity new <name> --org O     identities for servers and AI agents
  slpq ca init --org O                 your own post-quantum authority

Know when someone is inside
  slpq canary new <name> --kind agent  tripwires for intruders and for automated agents
  slpq canary serve | hits | list

Every command takes --help. Most take --json. Docs: ${SITE}/quantum`;

const USAGE = {
  init: ['slpq init [--name NAME] [--network public | <manifest file or validator address>] [--yes]', 'public: the SiegeLane Quantum Trust Network. Its first manifest ships with slpq, so there is no fingerprint to compare.'],
  key: ['slpq key new [--name NAME] [--out FILE]', 'slpq key show', 'slpq key public [--json]'],
  network: ['slpq network show', 'slpq network trust public | <manifest file or validator address> [--yes]', 'slpq network update', 'slpq network bundle [--out FILE]', 'slpq network create --name NAME --validator entry.json ... [--quorum N] [--previous manifest.json] [--out manifest.json]', 'slpq network sign --manifest manifest.json --dir <validator folder>'],
  issue: ['slpq issue <domain> [more domains]              answer the proof on port 80 myself', 'slpq issue <domain> --webroot /var/www/html     put the proof in a folder a web server already serves', 'slpq issue <domain> --dns                      prove with a DNS TXT record', 'Options: --port N  --days N  --validator NAME'],
  renew: ['slpq renew [domain] [--force] [--within DAYS] [--hook "command to run after a renewal"]'],
  revoke: ['slpq revoke <domain>'],
  certs: ['slpq certs [--json]'],
  verify: ['slpq verify <host[:port]> [--offline] [--json]', 'slpq verify --cert <file> [--name NAME] [--offline]'],
  check: ['slpq check <host[:port]> [more hosts] [--json]      exit code 0 when all are post-quantum, 2 otherwise'],
  seal: ['slpq seal <host>'],
  audit: ['slpq audit [--host h[:port]]... [--ssh h[:port]]... [--path DIR] [--report report.md] [--cbom cbom.json] [--json]'],
  sign: ['slpq sign <file> [--out FILE]', 'slpq sign verify <file> --signer <public key file or key id> [--sig FILE]', 'slpq sign --digest sha256:<hex> --name <image> [--out FILE]', 'slpq sign verify --digest sha256:<hex> --sig FILE --signer <public key file or key id>'],
  backup: ['slpq backup encrypt [file] [--to <public key>]... [--passphrase-file FILE] [-o FILE]', 'slpq backup decrypt [file] [-o FILE] [--key FILE] [--passphrase-file FILE]', 'Example: pg_dump shop | slpq backup encrypt > shop.slq      slpq backup decrypt shop.slq | psql shop'],
  webhook: ['slpq webhook sign [--body FILE] < body', 'slpq webhook verify --header "<SL-Signature value>" --signer <public key> [--tolerance 300] < body'],
  vault: ['slpq vault init [--to <public key>]... [-f secrets.slpq.json]', 'slpq vault set NAME [value]        (or pipe the value in)', 'slpq vault get NAME', 'slpq vault list', 'slpq vault rm NAME', 'slpq vault share <public key file>', 'slpq vault unshare <name or id>', 'slpq vault run -- <command> [args]     run a command with every secret in its environment'],
  ca: ['slpq ca init --org <organisation> [--name NAME] [--dir DIR]', 'slpq ca issue <name> [more names] [--out DIR] [--days N | --hours N]'],
  identity: ['slpq identity new <name> --org <organisation> [--hours 24] [--out DIR]', 'slpq identity verify <identity.json> [--ca ca.pem]'],
  tunnel: ['slpq tunnel expose <host:port> [--listen 0.0.0.0:7443] [--advertise <public host>]', 'slpq tunnel connect <connection id> [--local 127.0.0.1:3306]'],
  proxy: ['slpq proxy serve --domain example.com --upstream localhost:3000', 'Browser certificate:      --acme --agree-tos [--email you@example.com] [--staging]   or   --cert FILE --key FILE', 'Post-quantum certificate: --pq-network   or   --pq-cert FILE --pq-key FILE   or   --no-pq-cert', 'Policy:                   --require-pq (refuse classical clients)   --allow-tls12', 'Ports:                    --listen 0.0.0.0:443  --http 0.0.0.0:80|off  --admin 127.0.0.1:9440|off  --state DIR', 'Canaries:                 --canary [--canary-dir DIR]   watch every request for your canaries (slpq canary)'],
  mesh: ['slpq mesh run <config.json>', 'slpq mesh kubernetes        print a sidecar container for a pod'],
  canary: ['slpq canary new <name> [--kind link|key|agent] [--base https://<your listener>]     make a canary and print what to plant', 'slpq canary list | show <name> | rm <name>', 'slpq canary alert <address> [more] | --none     where hits are posted, as signed webhooks', 'slpq canary serve [--port 8460] [--host 127.0.0.1] [--behind-proxy] [--key FILE]', 'slpq canary hits [--last N] [--json]            exit code 2 when the log was altered', 'Folder: --dir DIR (or SLPQ_CANARY), by default the canary folder beside your key'],
  drop: ['slpq drop serve [--dir DIR] [--port 8450] [--host 127.0.0.1] [--max-mb 2048] [--behind-proxy]', 'slpq drop send <file> --relay <address> [--to <public key>]... [--hours 24] [--downloads 1]', 'slpq drop receive <link> [--out DIR] [--key FILE]'],
  validator: ['slpq validator init --name NAME --operator "<organisation>" --url https://<address> [--dir DIR]', 'slpq validator serve [--dir DIR] [--manifest FILE] [--port 8440] [--host 127.0.0.1] [--behind-proxy]', 'Limits:  --limit-per-address 60 (requests an hour)  --limit-per-name 20 (certificates a day)  --limit-per-peer 3000 (requests an hour from another validator)','slpq validator revoke --cert <certificate file> [--dir DIR]'],
  devnet: ['slpq devnet [--dir DIR] [--count 3] [--challenge-port 5002]      a whole test network on this machine'],
};

const COMMANDS = { init: cmdInit, key: cmdKey, network: cmdNetwork, issue: cmdIssue, renew: cmdRenew, revoke: cmdRevoke, certs: cmdCerts, verify: cmdVerify, check: cmdCheck, seal: cmdSeal, audit: cmdAudit, sign: cmdSign, backup: cmdBackup, webhook: cmdWebhook, vault: cmdVault, ca: cmdCa, identity: cmdIdentity, tunnel: cmdTunnel, proxy: cmdProxy, mesh: cmdMesh, drop: cmdDrop, canary: cmdCanary, validator: cmdValidator, devnet: cmdDevnet };
const TLS_COMMANDS = ['proxy', 'tunnel', 'mesh', 'verify', 'check', 'seal', 'audit', 'devnet'];
const ALIASES = { slproxy: 'proxy', sltunnel: 'tunnel', slbackup: 'backup', slsign: 'sign', slvault: 'vault', slwebhook: 'webhook', slmesh: 'mesh', sldrop: 'drop', slaudit: 'audit', slidentity: 'identity', slcheck: 'check', slcanary: 'canary' };

export const main = async (argv, invokedAs = 'slpq') => {
  const alias = ALIASES[basename(invokedAs).replace(/\.(mjs|js|cmd|exe|ps1)$/i, '')];
  const [name, ...rest] = alias ? [alias, ...argv] : argv;
  try {
    if (!name || name === 'help' || name === '--help' || name === '-h') return out(HELP);
    if (name === 'version' || name === '--version' || name === '-v') return out(VERSION);
    const command = COMMANDS[name] ?? fail('usage', `Unknown command "${name}". Run: slpq help`);
    // The post-quantum parts of TLS come from OpenSSL 3.5, which Node carries from 22.20 on.
    const [major, minor] = process.versions.openssl.split('.').map(Number);
    if (TLS_COMMANDS.includes(name) && (major < 3 || (major === 3 && minor < 5))) fail('old_node', `"slpq ${name}" needs Node.js 22.20 or later (this one carries OpenSSL ${process.versions.openssl}, and post-quantum TLS needs 3.5).`);
    if (rest.includes('--help') || rest.includes('-h')) return out(`Usage:\n  ${USAGE[name].join('\n  ')}`);
    return await command(rest);
  } catch (e) {
    if (e instanceof SlpqError || e?.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION' || e?.code === 'ERR_PARSE_ARGS_INVALID_OPTION_VALUE') {
      note(`slpq: ${e.code === 'usage' ? `usage: ${e.message}` : e.message}`);
    } else {
      note(`slpq: unexpected error: ${e?.message ?? e}`);
      if (process.env.SLPQ_DEBUG) note(e?.stack ?? '');
    }
    process.exitCode = 1;
    return undefined;
  }
};

export { hex };
