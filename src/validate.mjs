// Domain control validation, done by each validator on its own, from its own
// network position. Either of two proofs is accepted:
//   HTTP: http://<name>/.well-known/slpq-challenge/<token> answers with the content
//   DNS:  a TXT record at _slpq-challenge.<name> holds the content
// The validator only ever talks to public addresses, pins the address it
// resolved (no DNS rebinding), reads at most 1 KB and follows at most 3
// redirects, so it cannot be used to reach into private networks.
import http from 'node:http';
import https from 'node:https';
import { promises as dnsPromises } from 'node:dns';
import { isIP } from 'node:net';
import { fail, SlpqError } from './bytes.mjs';

export const isPublicAddress = (address) => {
  const family = isIP(address);
  if (family === 4) {
    const [a, b] = address.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || b === 0)) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    return true;
  }
  if (family === 6) {
    const x = address.toLowerCase();
    if (x === '::' || x === '::1') return false;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(x);
    if (mapped) return isPublicAddress(mapped[1]);
    if (/^(fc|fd|fe[89ab]|ff)/.test(x) || x.startsWith('::ffff:') || x.startsWith('64:ff9b:') || x.startsWith('2001:db8:')) return false;
    return true;
  }
  return false;
};

const resolveAddresses = async (name, { resolver, allowPrivate }) => {
  const found = [];
  for (const kind of ['resolve4', 'resolve6']) {
    try {
      found.push(...(await resolver[kind](name)));
    } catch {
      // No record of this kind.
    }
  }
  if (!found.length) fail('validation_failed', `${name} does not resolve`);
  const usable = allowPrivate ? found : found.filter(isPublicAddress);
  if (!usable.length) fail('validation_failed', `${name} does not point to a public address`);
  return usable;
};

const get = (url, address, timeout) =>
  new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        host: address,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: url.pathname + url.search,
        method: 'GET',
        headers: { Host: url.host, 'User-Agent': 'slpq-validator', Accept: 'text/plain' },
        servername: url.hostname,
        // As with ACME, the site's current certificate is not what is being judged here.
        rejectUnauthorized: false,
        timeout,
        agent: false,
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on('data', (d) => {
          size += d.length;
          if (size > 1024) {
            res.destroy();
            resolve({ status: res.statusCode, location: res.headers.location, body: Buffer.concat(chunks).toString('utf8') });
          } else {
            chunks.push(d);
          }
        });
        res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location, body: Buffer.concat(chunks).toString('utf8') }));
        res.on('error', reject);
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });

const httpProof = async (name, challenge, options) => {
  let url = new URL(`http://${name}${options.httpPort && options.httpPort !== 80 ? `:${options.httpPort}` : ''}${challenge.path}`);
  for (let hop = 0; hop < 4; hop++) {
    const addresses = await resolveAddresses(url.hostname, options);
    let res;
    try {
      res = await get(url, addresses[0], options.timeout);
    } catch (e) {
      fail('validation_failed', `Could not fetch the proof from ${url.hostname}: ${e.message}`);
    }
    if ([301, 302, 307, 308].includes(res.status) && res.location) {
      const next = new URL(res.location, url);
      const standard = (next.protocol === 'http:' && (!next.port || next.port === '80')) || (next.protocol === 'https:' && (!next.port || next.port === '443'));
      if (!standard && !options.allowPrivate) fail('validation_failed', 'The proof redirects to an unusual port');
      url = next;
      continue;
    }
    if (res.status !== 200) fail('validation_failed', `${url.hostname} answered ${res.status} for the proof`);
    if (res.body.trim() !== challenge.content) fail('validation_failed', `${url.hostname} served something else at the proof address`);
    return 'http';
  }
  return fail('validation_failed', 'Too many redirects');
};

const dnsProof = async (name, challenge, options) => {
  let records;
  try {
    records = await options.resolver.resolveTxt(challenge.dnsName(name));
  } catch {
    fail('validation_failed', `No TXT record at ${challenge.dnsName(name)}`);
  }
  if (!records.some((parts) => parts.join('').trim() === challenge.content)) fail('validation_failed', `The TXT record at ${challenge.dnsName(name)} does not hold the proof`);
  return 'dns';
};

/** Resolves to 'http' or 'dns' (how control was shown) or throws validation_failed with both reasons. */
export const validateName = async (name, challenge, { resolver = dnsPromises, allowPrivate = false, httpPort = 80, timeout = 8000 } = {}) => {
  const options = { resolver, allowPrivate, httpPort, timeout };
  const reasons = [];
  for (const proof of [httpProof, dnsProof]) {
    try {
      return await proof(name, challenge, options);
    } catch (e) {
      if (!(e instanceof SlpqError)) throw e;
      reasons.push(e.message);
    }
  }
  return fail('validation_failed', `Could not confirm control of ${name}. HTTP: ${reasons[0]}. DNS: ${reasons[1]}.`);
};
