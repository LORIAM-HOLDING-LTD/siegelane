// SLCheck and SLAudit: find out where cryptography is used and what a quantum
// computer would break.
//
//   check  - one public host: is its TLS key exchange post-quantum today?
//   audit  - hosts (TLS and SSH) and a folder of code and configuration:
//            an inventory of every algorithm found, what to fix now, what to
//            migrate, and a CycloneDX cryptographic bill of materials.
//
// Why key exchange comes first: traffic recorded today can be decrypted later
// by whoever gets a large quantum computer ("harvest now, decrypt later").
// Signatures only matter once such a machine exists.
import net from 'node:net';
import { X509Certificate } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative } from 'node:path';
import { fail } from './bytes.mjs';
import { handshake } from './tlsutil.mjs';
import { parseCertificate } from './x509.mjs';

const HYBRID_GROUPS = 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024';

const describeCertificate = (der) => {
  if (!der) return null;
  try {
    const pq = parseCertificate(der);
    return { postQuantum: true, key: 'ML-DSA-65', names: pq.names, notAfter: pq.notAfter.toISOString() };
  } catch {
    // Not ML-DSA: a classical certificate.
  }
  try {
    const c = new X509Certificate(der);
    const type = c.publicKey.asymmetricKeyType;
    const d = c.publicKey.asymmetricKeyDetails ?? {};
    const key = type === 'rsa' ? `RSA-${d.modulusLength}` : type === 'ec' ? `ECDSA ${d.namedCurve}` : type;
    return { postQuantum: false, key, weak: type === 'rsa' && d.modulusLength < 2048, notAfter: new Date(c.validTo).toISOString(), subject: c.subject };
  } catch {
    return { postQuantum: false, key: 'unknown' };
  }
};

/** One host: what its TLS does today. Never throws for an unreachable host; says so in the result. */
export const checkHost = async (host, { port = 443, address, legacy = true } = {}) => {
  const target = { host: address ?? host, port, servername: host };
  const result = { host, port, grade: 'no_tls', postQuantumKeyExchange: false, postQuantumCertificate: false, protocol: null, cipher: null, certificate: null, legacyProtocols: [], findings: [], checkedAt: new Date().toISOString() };
  let seen = null;
  try {
    seen = await handshake({ ...target, groups: HYBRID_GROUPS });
    result.postQuantumKeyExchange = true;
    result.grade = 'post_quantum';
  } catch {
    try {
      seen = await handshake(target);
      result.grade = 'tls13';
    } catch {
      try {
        seen = await handshake({ ...target, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' });
        result.grade = 'tls12';
      } catch (e) {
        result.error = e.code ?? e.message;
        // An old TLS 1.2 server, without the secure renegotiation extension of RFC 5746. OpenSSL 3 refuses it unless
        // told otherwise, while browsers still connect: look at it as they do, and report what it is.
        if (e.code === 'ERR_SSL_UNSAFE_LEGACY_RENEGOTIATION_DISABLED') {
          try {
            seen = await handshake({ ...target, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', legacyServer: true });
            result.grade = 'tls12';
            result.secureRenegotiation = false;
            delete result.error;
          } catch {
            // Still no handshake: the first error stands.
          }
        }
      }
    }
  }
  if (seen) {
    result.protocol = seen.protocol;
    result.cipher = seen.cipher;
    result.certificate = describeCertificate(seen.certificate);
    result.postQuantumCertificate = Boolean(result.certificate?.postQuantum);
  }
  if (legacy && seen) {
    if (result.grade !== 'tls12') {
      try {
        await handshake({ ...target, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', timeout: 5000 });
        result.legacyProtocols.push('TLSv1.2');
      } catch {
        // Not accepted.
      }
    } else result.legacyProtocols.push('TLSv1.2');
  }
  const add = (severity, title, fix) => result.findings.push({ severity, title, fix });
  if (result.grade === 'no_tls') add('fix-now', `No TLS 1.2 or 1.3 handshake possible on ${host}:${port}`, 'Check that the host serves TLS on this port.');
  else {
    if (result.postQuantumKeyExchange) add('ok', 'Key exchange is post-quantum (hybrid ML-KEM)', null);
    else add('migrate', 'Key exchange is classical: recorded traffic can be decrypted once quantum computers arrive', 'Enable the X25519MLKEM768 group: nginx and HAProxy on OpenSSL 3.5+, Caddy 2.10+, or put `slpq proxy` in front.');
    if (result.grade === 'tls12') add('fix-now', 'Only TLS 1.2 is offered', 'Enable TLS 1.3; post-quantum key exchange needs it.');
    if (result.secureRenegotiation === false) add('fix-now', 'The server does not support secure renegotiation (RFC 5746, published in 2010)', 'Update the TLS software in front of this host. Clients built on OpenSSL 3 refuse to connect to it unless told otherwise.');
    if (result.certificate?.weak) add('fix-now', `Weak certificate key (${result.certificate.key})`, 'Replace it with a 2048-bit or larger RSA key, or ECDSA P-256.');
    if (result.certificate && !result.certificate.postQuantum) add('info', `Certificate is classical (${result.certificate.key}); no browser accepts post-quantum certificates yet`, 'Nothing to do for browsers today. For API and service clients you control, add an ML-DSA certificate (slpq issue).');
    if (result.postQuantumCertificate) add('ok', 'Certificate is post-quantum (ML-DSA-65)', null);
  }
  return result;
};

// ---- SSH --------------------------------------------------------------------

const PQ_SSH = ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com', 'mlkem768nistp256-sha256', 'mlkem1024nistp384-sha384'];
const WEAK_SSH_KEX = ['diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha1'];
const WEAK_SSH_HOSTKEY = ['ssh-rsa', 'ssh-dss'];

/** Read an SSH server's offer (no login is attempted). */
export const checkSsh = (host, { port = 22, timeout = 8000 } = {}) =>
  new Promise((resolve) => {
    const result = { host, port, banner: null, postQuantumKeyExchange: false, keyExchange: [], hostKeys: [], findings: [], checkedAt: new Date().toISOString() };
    const socket = net.connect({ host, port, timeout });
    let data = Buffer.alloc(0);
    let done = false;
    const finish = (error) => {
      if (done) return;
      done = true;
      socket.destroy();
      if (error) result.error = error;
      const add = (severity, title, fix) => result.findings.push({ severity, title, fix });
      if (result.keyExchange.length) {
        const pq = result.keyExchange.filter((k) => PQ_SSH.includes(k));
        result.postQuantumKeyExchange = pq.length > 0;
        if (pq.length) add('ok', `SSH offers post-quantum key exchange (${pq[0]})`, null);
        else add('migrate', 'SSH key exchange is classical', 'Upgrade to OpenSSH 9.0 or newer (sntrup761x25519) or 9.9 or newer (mlkem768x25519) and keep them first in KexAlgorithms.');
        const weak = result.keyExchange.filter((k) => WEAK_SSH_KEX.includes(k));
        if (weak.length) add('fix-now', `SSH still offers broken key exchange: ${weak.join(', ')}`, 'Remove them from KexAlgorithms in sshd_config.');
        const weakKeys = result.hostKeys.filter((k) => WEAK_SSH_HOSTKEY.includes(k));
        if (weakKeys.length) add('fix-now', `SSH still offers SHA-1 host key signatures: ${weakKeys.join(', ')}`, 'Remove ssh-rsa and ssh-dss from HostKeyAlgorithms.');
      } else if (!error) result.error = 'no_offer';
      resolve(result);
    };
    socket.on('timeout', () => finish('timeout'));
    socket.on('error', (e) => finish(e.code ?? e.message));
    socket.on('close', () => finish(result.keyExchange.length ? undefined : 'closed'));
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (data.length > 262144) return finish('too_much_data');
      if (!result.banner) {
        const end = data.indexOf('\n');
        if (end < 0) return undefined;
        const line = data.subarray(0, end).toString('latin1').trim();
        data = data.subarray(end + 1);
        if (!line.startsWith('SSH-')) return undefined; // Servers may send other lines before the banner.
        result.banner = line;
        socket.write('SSH-2.0-slpq_audit\r\n');
      }
      if (data.length < 5) return undefined;
      const length = data.readUInt32BE(0);
      if (length > 100000) return finish('bad_packet');
      if (data.length < 4 + length) return undefined;
      const padding = data[4];
      const payload = data.subarray(5, 4 + length - padding);
      if (payload[0] !== 20) return finish('unexpected_packet');
      const lists = [];
      let o = 17;
      while (lists.length < 10 && o + 4 <= payload.length) {
        const n = payload.readUInt32BE(o);
        lists.push(payload.subarray(o + 4, o + 4 + n).toString('latin1').split(',').filter(Boolean));
        o += 4 + n;
      }
      result.keyExchange = lists[0] ?? [];
      result.hostKeys = lists[1] ?? [];
      return finish();
    });
  });

// ---- code and configuration -------------------------------------------------

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'vendor', 'target', '.venv', 'venv', '__pycache__', '.next', '.cache', 'coverage', '.idea', '.gradle', 'bin', 'obj']);
const CODE = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.go', '.java', '.kt', '.rb', '.php', '.cs', '.rs', '.c', '.cc', '.cpp', '.h', '.hpp', '.swift', '.scala', '.sh']);
const CONFIG = new Set(['.conf', '.cfg', '.cnf', '.ini', '.yaml', '.yml', '.toml', '.json', '.env', '.properties', '.xml', '.tf', '']);

// category: broken = unsafe today; quantum = safe today, broken by a quantum computer; note = worth knowing; ready = post-quantum.
const RULES = [
  { algorithm: 'MD5', category: 'broken', where: 'code', re: /createHash\(\s*['"]md5['"]|hashlib\.md5|MessageDigest\.getInstance\(\s*"MD5"|\bmd5\.(New|Sum)\b|\bMD5\.(Create|new|digest|hexdigest)\b|Digest::MD5|\bmd5\(/i },
  { algorithm: 'SHA-1', category: 'broken', where: 'code', re: /createHash\(\s*['"]sha1['"]|hashlib\.sha1|MessageDigest\.getInstance\(\s*"SHA-?1"|\bsha1\.(New|Sum)\b|\bSHA1\.(Create|new|digest|hexdigest)\b|Digest::SHA1\b|\bsha1\(/i },
  { algorithm: 'DES / 3DES', category: 'broken', where: 'code', re: /createCipheriv\(\s*['"]des|Cipher\.getInstance\(\s*"(DES|DESede)|\bTripleDES\b|\bDES\.new\b|des\.NewCipher|des\.NewTripleDESCipher|\bDES_ede3\b/ },
  { algorithm: 'RC4', category: 'broken', where: 'code', re: /createCipheriv\(\s*['"]rc4|Cipher\.getInstance\(\s*"(RC4|ARCFOUR)|\bARC4\.new\b|rc4\.NewCipher/i },
  { algorithm: 'AES in ECB mode', category: 'broken', where: 'code', re: /aes-\d{3}-ecb|AES\/ECB|MODE_ECB|CipherMode\.ECB|NewECBEncrypter/ },
  { algorithm: 'RSA', category: 'quantum', where: 'code', re: /generateKeyPair(Sync)?\(\s*['"]rsa|rsa\.GenerateKey|RSA\.generate\(|KeyPairGenerator\.getInstance\(\s*"RSA"|\bRSA\.Create\(|OpenSSL::PKey::RSA|RsaPrivateKey::new|RSA_generate_key|rsa\.generate_private_key|openssl_pkey_new|RSACryptoServiceProvider|RSA-OAEP|RSASSA-PKCS1|PKCS1v15/ },
  { algorithm: 'Elliptic curve (ECDSA / ECDH)', category: 'quantum', where: 'code', re: /createECDH\(|generateKeyPair(Sync)?\(\s*['"]ec['"]|ecdsa\.GenerateKey|elliptic\.P(256|384|521)\(|KeyPairGenerator\.getInstance\(\s*"EC"|\bECDsa\.Create\(|ECDiffieHellman|ec\.generate_private_key|OpenSSL::PKey::EC|\b(prime256v1|secp256r1|secp384r1|secp521r1|secp256k1)\b|namedCurve/ },
  { algorithm: 'Ed25519 / X25519', category: 'quantum', where: 'code', re: /generateKeyPair(Sync)?\(\s*['"](ed25519|x25519)|\bed25519\.(GenerateKey|Sign|Verify|sign|verify)\b|\bEd25519(PrivateKey|PublicKey|Signer)?\b|curve25519\.|\bX25519(PrivateKey)?\b(?!MLKEM)|nacl\.(sign|box)/ },
  { algorithm: 'Diffie-Hellman (finite field)', category: 'quantum', where: 'code', re: /createDiffieHellman\(|getDiffieHellman\(|DH_generate_parameters|KeyPairGenerator\.getInstance\(\s*"(DH|DiffieHellman)"|dh\.generate_parameters/ },
  { algorithm: 'JWT signed with RSA or elliptic curve', category: 'quantum', where: 'any', re: /['"](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA)['"]/ },
  { algorithm: 'AES-128', category: 'note', where: 'code', re: /aes-128-(gcm|cbc|ctr)|AES_128_|AES128/i },
  { algorithm: 'Post-quantum (ML-KEM / ML-DSA / SLH-DSA)', category: 'ready', where: 'any', re: /ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs|X25519MLKEM768|x-?wing|sntrup761/i },
  { algorithm: 'TLS 1.0 / 1.1 / SSLv3 enabled', category: 'broken', where: 'config', re: /ssl_protocols[^;\n]*\b(SSLv3|TLSv1(\.1)?)(?![.\d])|SSLProtocol[^\n]*\+(SSLv3|TLSv1(\.1)?)(?![.\d])|MinProtocol\s*=\s*(SSLv3|TLSv1(\.1)?)\s*$|ssl-min-ver\s+(SSLv3|TLSv1\.[01])/im },
  { algorithm: 'Weak TLS ciphers enabled', category: 'broken', where: 'config', re: /(ssl_ciphers|SSLCipherSuite|ciphers)\b[^\n]*(?<![!-])\b(RC4|3DES|DES-CBC|MD5|NULL|EXPORT)\b/i },
  { algorithm: 'TLS key exchange without ML-KEM', category: 'quantum', where: 'config', re: /(ssl_ecdh_curve|curves|ecdhCurve|SSLOpenSSLConfCmd\s+(Curves|Groups))\b(?![^\n]*MLKEM)[^\n]*\b(X25519|prime256v1|secp384r1|P-256|P-384)\b/i },
  { algorithm: 'SSH key exchange without post-quantum', category: 'quantum', where: 'config', re: /^\s*KexAlgorithms\b(?![^\n]*(mlkem|sntrup))[^\n]+$/im },
];

const ADVICE = {
  broken: 'Unsafe today, with or without quantum computers. Replace now.',
  quantum: 'Safe today, broken by a large quantum computer. Plan the move to ML-KEM (encryption) and ML-DSA (signatures); do key exchange first.',
  note: 'Still acceptable; 256-bit keys keep a comfortable margin against quantum search.',
  ready: 'Already post-quantum.',
};

const PEM_RE = /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|CERTIFICATE)-----[\s\S]+?-----END \1-----/g;

const walk = (root, limit) => {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < limit) {
    const dir = stack.pop();
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (e.isFile() && !/\.min\.(js|css)$|\.map$|(^|[\\/])(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|poetry\.lock)$/.test(full)) {
        files.push(full);
      }
    }
  }
  return files;
};

/** Scan a folder of code and configuration. Reads files only; changes nothing. */
export const auditPath = (root, { maxFiles = 20000, maxBytes = 1.5e6, label = root } = {}) => {
  let stat;
  try {
    stat = statSync(root);
  } catch {
    fail('no_path', `Nothing at ${root}`);
  }
  const files = stat.isDirectory() ? walk(root, maxFiles) : [root];
  const hits = [];
  let scanned = 0;
  for (const file of files) {
    const ext = extname(file).toLowerCase();
    const isCode = CODE.has(ext);
    const isConfig = CONFIG.has(ext) || /(^|[\\/])(sshd_config|ssh_config|nginx\.conf|haproxy\.cfg|Caddyfile|openssl\.cnf|Dockerfile)$/i.test(file);
    const isPem = ['.pem', '.crt', '.cer', '.key', '.pub'].includes(ext);
    if (!isCode && !isConfig && !isPem) continue;
    let text;
    try {
      if (statSync(file).size > maxBytes) continue;
      text = readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    if (text.includes('\u0000')) continue;
    scanned += 1;
    const rel = stat.isDirectory() ? relative(root, file).replace(/\\/g, '/') : file;
    const lineOf = (index) => text.slice(0, index).split('\n').length;
    for (const rule of RULES) {
      if (rule.where === 'code' && !isCode) continue;
      if (rule.where === 'config' && !isConfig) continue;
      const re = new RegExp(rule.re.source, rule.re.flags.includes('g') ? rule.re.flags : `${rule.re.flags}g`);
      let m;
      let perFile = 0;
      // one finding per line: a line that names an algorithm twice is still one place to look at
      const lines = new Set();
      while ((m = re.exec(text)) && perFile < 20) {
        if (m[0].length === 0) re.lastIndex += 1;
        const line = lineOf(m.index);
        if (lines.has(line)) continue;
        lines.add(line);
        perFile += 1;
        hits.push({ algorithm: rule.algorithm, category: rule.category, file: rel, line, snippet: text.split('\n')[line - 1].trim().slice(0, 160) });
      }
    }
    let p;
    PEM_RE.lastIndex = 0;
    while ((p = PEM_RE.exec(text))) {
      const line = lineOf(p.index);
      if (p[1] === 'CERTIFICATE') {
        try {
          const c = new X509Certificate(p[0]);
          const type = c.publicKey.asymmetricKeyType;
          const d = c.publicKey.asymmetricKeyDetails ?? {};
          const weak = type === 'rsa' && d.modulusLength < 2048;
          hits.push({ algorithm: type === 'rsa' ? `RSA-${d.modulusLength} certificate` : `${type === 'ec' ? `ECDSA ${d.namedCurve}` : type} certificate`, category: weak ? 'broken' : 'quantum', file: rel, line, snippet: `expires ${new Date(c.validTo).toISOString().slice(0, 10)}` });
        } catch {
          try {
            const c = parseCertificate(Buffer.from(p[0].replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64'));
            hits.push({ algorithm: 'ML-DSA-65 certificate', category: 'ready', file: rel, line, snippet: `expires ${c.notAfter.toISOString().slice(0, 10)}` });
          } catch {
            // Unreadable certificate: ignore.
          }
        }
      } else {
        const kind = p[1].startsWith('RSA') ? 'RSA' : p[1].startsWith('EC') ? 'Elliptic curve' : p[1].startsWith('DSA') ? 'DSA' : p[1].startsWith('OPENSSH') ? 'OpenSSH' : 'PKCS#8';
        hits.push({ algorithm: `${kind} private key in a file`, category: kind === 'DSA' ? 'broken' : 'note', file: rel, line, snippet: 'A private key is stored here in the clear; prefer a secret store (slpq vault).' });
      }
    }
  }
  const byAlgorithm = new Map();
  for (const h of hits) {
    const entry = byAlgorithm.get(h.algorithm) ?? { algorithm: h.algorithm, category: h.category, count: 0, advice: ADVICE[h.category], locations: [] };
    entry.count += 1;
    if (entry.locations.length < 25) entry.locations.push({ file: h.file, line: h.line, snippet: h.snippet });
    byAlgorithm.set(h.algorithm, entry);
  }
  const order = { broken: 0, quantum: 1, note: 2, ready: 3 };
  const inventory = [...byAlgorithm.values()].sort((a, b) => order[a.category] - order[b.category] || b.count - a.count);
  const total = (category) => inventory.filter((i) => i.category === category).reduce((n, i) => n + i.count, 0);
  return {
    root,
    label,
    filesFound: files.length,
    filesScanned: scanned,
    summary: { fixNow: total('broken'), migrate: total('quantum'), notes: total('note'), postQuantum: total('ready') },
    inventory,
    scannedAt: new Date().toISOString(),
  };
};

/** CycloneDX 1.6 cryptographic bill of materials from an audit. */
export const toCbom = (audit) => ({
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  version: 1,
  metadata: { timestamp: audit.scannedAt, tools: { components: [{ type: 'application', name: 'slpq audit' }] } },
  components: audit.inventory.map((i) => ({
    type: 'cryptographic-asset',
    name: i.algorithm,
    cryptoProperties: { assetType: /certificate$/.test(i.algorithm) ? 'certificate' : /private key/.test(i.algorithm) ? 'related-crypto-material' : 'algorithm' },
    properties: [
      { name: 'slpq:category', value: i.category },
      { name: 'slpq:occurrences', value: String(i.count) },
    ],
    evidence: { occurrences: i.locations.map((l) => ({ location: l.file, line: l.line })) },
  })),
});

const LABEL = { broken: 'Fix now', quantum: 'Migrate', note: 'Note', ready: 'Post-quantum' };

/** A readable Markdown report from host checks and a path audit (either may be missing). */
export const auditReport = ({ hosts = [], ssh = [], path = null }) => {
  const out = ['# Cryptography inventory and post-quantum migration report', '', `Generated ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC by slpq audit.`, ''];
  if (hosts.length || ssh.length) {
    out.push('## Hosts', '', '| Host | Service | Post-quantum key exchange | Detail |', '| --- | --- | --- | --- |');
    for (const h of hosts) out.push(`| ${h.host}:${h.port} | TLS | ${h.postQuantumKeyExchange ? 'Yes' : 'No'} | ${h.error ? `unreachable (${h.error})` : `${h.protocol}, ${h.certificate?.key ?? 'no certificate'}`} |`);
    for (const s of ssh) out.push(`| ${s.host}:${s.port} | SSH | ${s.postQuantumKeyExchange ? 'Yes' : 'No'} | ${s.error ? `unreachable (${s.error})` : s.banner} |`);
    out.push('');
    const todo = [...hosts, ...ssh].flatMap((h) => h.findings.filter((f) => f.severity === 'fix-now' || f.severity === 'migrate').map((f) => ({ ...f, host: `${h.host}:${h.port}` })));
    if (todo.length) {
      out.push('### What to do', '');
      for (const f of todo.sort((a, b) => (a.severity === 'fix-now' ? -1 : 1) - (b.severity === 'fix-now' ? -1 : 1))) out.push(`- **${f.severity === 'fix-now' ? 'Fix now' : 'Migrate'}** ${f.host}: ${f.title}. ${f.fix ?? ''}`);
      out.push('');
    }
  }
  if (path) {
    out.push('## Code and configuration', '', `Scanned ${path.filesScanned} files under \`${path.label ?? path.root}\`.`, '', `- Fix now: **${path.summary.fixNow}**`, `- Migrate before quantum computers: **${path.summary.migrate}**`, `- Already post-quantum: **${path.summary.postQuantum}**`, '');
    for (const i of path.inventory) {
      out.push(`### ${LABEL[i.category]}: ${i.algorithm} (${i.count})`, '', i.advice, '');
      for (const l of i.locations.slice(0, 10)) out.push(`- \`${l.file}:${l.line}\` ${l.snippet ? `: \`${l.snippet.replace(/`/g, "'")}\`` : ''}`);
      if (i.count > 10) out.push(`- ... and ${i.count - 10} more`);
      out.push('');
    }
  }
  out.push('## Order of work', '', '1. Fix what is unsafe today (the "Fix now" items).', '2. Move key exchange to hybrid ML-KEM everywhere traffic crosses a network you do not control: this stops "record now, decrypt later".', '3. Move long-lived signatures (software releases, documents, firmware) to ML-DSA or hybrid signatures.', '4. Move the remaining authentication (certificates, tokens) as your clients gain support.', '');
  return out.join('\n');
};
