// SLVault: secrets and API keys in one file that is safe to commit.
// Every value is its own envelope, encrypted to each recipient with X-Wing
// (X25519 + ML-KEM-768). Names are visible, values are not. Anyone can add or
// change a secret; only recipients can read one.
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { fail } from './bytes.mjs';
import { decryptBytes, encryptBytes } from './envelope.mjs';
import { parsePublic } from './keys.mjs';

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;

const read = (path) => {
  let doc;
  try {
    doc = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    fail('no_vault', `No vault at ${path}. Create one with: slpq vault init`);
  }
  if (doc.v !== 1 || doc.type !== 'slpq-vault' || !Array.isArray(doc.recipients) || typeof doc.secrets !== 'object') fail('bad_vault', `${path} is not an slpq vault`);
  return doc;
};

const write = (path, doc) => {
  const sorted = { ...doc, secrets: Object.fromEntries(Object.entries(doc.secrets).sort(([a], [b]) => a.localeCompare(b))) };
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify(sorted, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
};

const slim = (pub) => ({ v: 1, name: pub.name, id: pub.id, sign: pub.sign, kem: pub.kem });
const checkName = (name) => (NAME.test(name) ? name : fail('bad_name', 'Secret names use letters, digits, underscore, dot and dash'));
const sealValue = (doc, name, value) => encryptBytes(value, { recipients: doc.recipients.map(parsePublic), context: `vault/${name}` }).toString('base64');

export const vaultInit = (path, recipients) => {
  if (existsSync(path)) fail('exists', `${path} already exists`);
  if (!recipients.length) fail('no_recipient', 'A vault needs at least one recipient');
  write(path, { v: 1, type: 'slpq-vault', recipients: recipients.map((r) => slim(parsePublic(r))), secrets: {} });
};

export const vaultSet = (path, name, value, now = new Date()) => {
  const doc = read(path);
  doc.secrets[checkName(name)] = { updated: now.toISOString(), data: sealValue(doc, name, Buffer.from(value)) };
  write(path, doc);
};

export const vaultGet = (path, name, identity) => {
  const doc = read(path);
  const entry = doc.secrets[checkName(name)];
  if (!entry) fail('no_secret', `No secret named ${name}`);
  return decryptBytes(Buffer.from(entry.data, 'base64'), { identity, context: `vault/${name}` });
};

export const vaultList = (path) => {
  const doc = read(path);
  return {
    recipients: doc.recipients.map((r) => ({ name: r.name, id: r.id })),
    secrets: Object.entries(doc.secrets).map(([name, e]) => ({ name, updated: e.updated })),
  };
};

export const vaultRemove = (path, name) => {
  const doc = read(path);
  if (!doc.secrets[name]) fail('no_secret', `No secret named ${name}`);
  delete doc.secrets[name];
  write(path, doc);
};

/** All secrets as a plain object: what `slpq vault run` puts in the environment. */
export const vaultEnv = (path, identity) => {
  const doc = read(path);
  const out = {};
  for (const [name, entry] of Object.entries(doc.secrets)) {
    out[name] = decryptBytes(Buffer.from(entry.data, 'base64'), { identity, context: `vault/${name}` }).toString('utf8');
  }
  return out;
};

/** Change who can read. Needs a current recipient's key, because every value is sealed again. */
export const vaultSetRecipients = (path, identity, change) => {
  const doc = read(path);
  const values = Object.fromEntries(Object.entries(doc.secrets).map(([name, e]) => [name, decryptBytes(Buffer.from(e.data, 'base64'), { identity, context: `vault/${name}` })]));
  const next = change(doc.recipients.map(parsePublic)).map(slim);
  if (!next.length) fail('no_recipient', 'A vault needs at least one recipient');
  doc.recipients = next;
  for (const [name, value] of Object.entries(values)) doc.secrets[name] = { ...doc.secrets[name], data: sealValue(doc, name, value) };
  write(path, doc);
  return next.map((r) => ({ name: r.name, id: r.id }));
};
