# siegelane

SiegeLane Post-Quantum, the `slpq` command: free certificates from a network of independent validators, ten tools
that put post-quantum encryption in front of what you already run, and tripwires that tell you when someone is
inside.

One package, one command, no service to sign up for. Everything runs on your own machines.

    npm install -g siegelane
    slpq check example.com

The package is called `siegelane`; the command it installs is `slpq`. Each tool also answers to
its own name (`slproxy`, `sltunnel`, `slbackup` and so on). A full article on every tool is at
https://siegelane.com/quantum/tools

## Status

Read this first.

- **Works and is tested:** everything described below. The test suite starts a real validator
  network, issues and revokes certificates, and runs every tool end to end. Certificates and
  the proxy have been verified with an independent OpenSSL 3.5 and curl.
- **The public network is running, and is young:** three validators, in Nuremberg, Helsinki
  and Singapore, and two of them must agree on every certificate. `slpq init --network public`
  chooses it. All three are run by SiegeLane today, so for now the network shows the mechanism
  and not yet independence: that comes with validators run by others, and we invite them
  (CONTRIBUTING.md). You can also run a network of your own (`slpq devnet` starts one on your
  machine in a second). Every other tool works on its own.
- **Not yet audited:** the cryptography is the standardized kind, taken from an established
  open library and from OpenSSL. We invented no algorithm. The code around it has not had an
  independent security review. Do not depend on it in production until it has.
- **Browsers:** no browser accepts a post-quantum certificate today, from anyone. For browsers,
  the proxy serves a conventional certificate beside the post-quantum one. The key exchange is
  post-quantum for both.

## Requirements

Node.js 22.20 or later, on Linux, macOS or Windows. It carries OpenSSL 3.5, which provides the
post-quantum TLS. Nothing else to install.

## What is in it

| Command | Also as | What it does |
| --- | --- | --- |
| `slpq issue`, `renew`, `revoke`, `verify` | | Certificates from the Quantum Trust Network |
| `slpq check`, `slpq seal` | `slcheck` | Is a site's encryption post-quantum today |
| `slpq audit` | `slaudit` | Inventory of the cryptography you run, migration report, CBOM |
| `slpq proxy` | `slproxy` | Post-quantum TLS in front of any application |
| `slpq tunnel` | `sltunnel` | Encrypted tunnel between two machines |
| `slpq mesh` | `slmesh` | Mutual post-quantum TLS between services |
| `slpq backup` | `slbackup` | Encrypt backups and any other stream |
| `slpq sign` | `slsign` | Sign releases, container images, documents |
| `slpq webhook` | `slwebhook` | Signed webhooks with replay protection |
| `slpq vault` | `slvault` | Secrets in a file that is safe to commit |
| `slpq drop` | `sldrop` | File sharing where the relay sees only ciphertext |
| `slpq identity`, `slpq ca` | `slidentity` | Your own authority; identities for servers and AI agents |
| `slpq canary` | `slcanary` | Tripwires that tell you when an intruder, or an intruder's AI agent, is inside |

Every command takes `--help`. Most take `--json`.

## Cryptography

Hybrid throughout: where a classical scheme is paired with a post-quantum one, an attacker
must break both.

| Purpose | Algorithm | Standard |
| --- | --- | --- |
| Certificates, attestations, logs | ML-DSA-65 | FIPS 204, RFC 9881 |
| Key exchange in TLS 1.3 | X25519MLKEM768 | FIPS 203 |
| Encrypting to a public key | X-Wing (X25519 with ML-KEM-768) | FIPS 203 |
| Signatures on files, webhooks, requests | Ed25519 with ML-DSA-65, both required | RFC 8032, FIPS 204 |
| Bulk encryption | AES-256-GCM | FIPS 197, SP 800-38D |
| Logs | SHA-256 Merkle tree | RFC 6962 |

One 32-byte seed is your identity. Every key is derived from it. `slpq init` creates it in
`~/.slpq` (or the folder named by `SLPQ_HOME`).

## Certificates

    slpq init --network public
    slpq issue example.com
    slpq verify example.com
    slpq renew
    slpq revoke example.com

`public` is the SiegeLane Quantum Trust Network. Its first manifest ships inside this package
(`src/public-network.json`, fingerprint
`c874fb005f6b75fdca89c59760e1d8b1581951e76788557d8a2aec34c96734cd`), and later ones are accepted
only when the validators of the one before signed them. For any other network give its
manifest file or the address of one of its validators, and compare the fingerprint it shows
with the one that network publishes.

A network is described by a manifest: the signed list of its validators and the number that
must agree, always more than half. To issue, each validator independently confirms that you
control the name, by fetching a proof at `/.well-known/slpq-challenge/` or reading a TXT
record at `_slpq-challenge`. Each then signs the certificate body. Those signatures are
carried inside the certificate, so anyone can count them offline against the manifest.

The result is an ordinary X.509 certificate signed with ML-DSA-65, valid for thirty days at
most. OpenSSL 3.5 verifies it and uses it in TLS 1.3 without modification. `slpq verify` also
checks the majority, the validators' public logs and the revocation status, and reports
`status_unknown` rather than "valid" when no validator answers (`--offline` skips that).

Three ways to prove control:

    slpq issue example.com                         # answer on port 80 myself
    slpq issue example.com --webroot /var/www/html # a web server already serves this folder
    slpq issue example.com --dns                   # a DNS TXT record

### A network on your own machine

    slpq devnet

starts three validators, prints the manifest path, and accepts names that resolve to this
machine. It is the quickest way to see issuance, logs and revocation work.

### Running a validator

    slpq validator init --name north --operator "Example Foundation" --url https://qtn.example.org
    slpq validator serve --behind-proxy

A validator is a small HTTP service with one key and an append-only log. Put it behind TLS.
It only ever contacts public addresses, holds to the address it resolved, and reads at most a
kilobyte, so it cannot be turned against a private network.

It listens on 127.0.0.1:8440. With `--behind-proxy` it counts requests by the address the
proxy on the same machine reports (the last one in `X-Forwarded-For`); without it, every
request behind a proxy would count as one address. A header from any other machine is never
believed. One address may send 60 requests an hour and one name may be certified 20 times a
day (`--limit-per-address`, `--limit-per-name`). The other validators of the manifest ask for
every certificate they issue, so they have a limit of their own (`--limit-per-peer`, 3000 an
hour).

## The tools

### SLProxy

    slproxy serve --domain example.com --upstream localhost:3000 \
      --acme --agree-tos --pq-network

TLS 1.3 with the hybrid key exchange. A client that supports it is always moved to it; with
`--require-pq`, clients that do not are refused. Two certificates side by side: a
browser-trusted one from Let's Encrypt and an ML-DSA-65 one from the network, each client
receiving the kind it can verify. HTTP/1.1, HTTP/2 and WebSocket. Connection counts at
`127.0.0.1:9440/stats` and `/metrics`. The application receives `x-sl-post-quantum: 1` or `0`.
Not yet: HTTP/3.

### SLTunnel

    sltunnel expose localhost:3306 --advertise db.example.com   # prints a connection id
    sltunnel connect <connection id> --local 127.0.0.1:3306

TLS 1.3 restricted to the hybrid key exchange and ML-DSA-65 on both sides. The connection id
carries a 256-bit pairing secret; treat it like a password. The exposing side must be
reachable on one port. There is no relay.

### SLMesh

    slpq ca init --org acme
    slpq ca issue slpq://acme/payments --hours 24
    slmesh run mesh.json
    slmesh kubernetes

A sidecar beside each service. Services keep speaking plain TCP to localhost; between
machines it is mutual post-quantum TLS, and each side lists the names it accepts.

### SLBackup

    mysqldump production | slbackup encrypt --to ops.pub > backup.slq
    slbackup decrypt backup.slq | mysql production

To one or more public keys, or to a passphrase. Constant memory. A file that was cut short,
reordered or altered does not decrypt.

### SLSign

    slsign release.tar.gz
    slsign verify release.tar.gz --signer vendor.pub
    slsign --digest sha256:9f2c... --name registry.example/app:1.4

Verification always names the expected signer.

### SLWebhook

```js
import { identity, webhook } from 'siegelane';

// the sender
const me = identity.load('/etc/slpq/slpq.key');
headers['SL-Signature'] = webhook.signWebhook(me, body);

// the receiver: needs only the sender's public key
const replay = webhook.createReplayGuard();
await webhook.verifyWebhook({ header, body, keys: [senderPublicKey], replay });
```

No shared secret. The signature covers the time, a one-time number and the exact bytes of the
body.

### SLVault

    slvault init
    slvault set DATABASE_URL
    slvault share colleague.pub
    slvault run -- node server.js

Each value is encrypted separately to every recipient. Names are visible; values are not.

### SLDrop

    sldrop serve --dir /var/lib/sldrop
    sldrop send contract.pdf --relay https://drop.example.com
    sldrop receive <link>

Encrypted on the sender's machine. The relay stores ciphertext and never receives the secret
half of the link. When the relay runs behind a proxy, start it with `--behind-proxy` so that
the limit on uploads counts each sender and not the proxy.

### SLIdentity

    slidentity new agents/billing-7 --org acme --hours 24
    slidentity verify identity.json

A key and a short-lived certificate from your own authority, for a server, a service or an
AI agent.

### SLAudit

    slaudit --path . --host example.com --ssh bastion.example.com \
      --report report.md --cbom cbom.json

Reads only. Reports where RSA, elliptic curves, Diffie-Hellman, MD5, SHA-1, DES and RC4 are
used, what is already post-quantum, and writes a CycloneDX cryptographic bill of materials.

### SLCanary

    slcanary new wiki-admin-page --base https://files.example.com
    slcanary new env-file --kind key
    slcanary new repo-readme --kind agent
    slcanary alert https://ops.example.com/hooks/canary
    slcanary serve
    slcanary hits

A canary is something nobody has a reason to touch, so that any touch is a signal. Three kinds:
a `link` nobody should request, a decoy `key` nobody should present, and an `agent` canary: a
short note that asks an automated agent to request an address with the name of its model filled
in. A person does not act on such a note. A machine sent to read everything may.

The listener answers every request with the same 404, canary or not. Hits go to a log in which
each line carries the hash of the line before it (`slcanary hits` exits with 2 when a line was
changed or removed), and to your own address as a signed webhook that `slpq webhook verify`
checks. `slpq proxy serve --canary` also watches the requests to your real application, where
a stolen decoy key shows up when someone tries it.

It detects; it does not block. Plant agent canaries only where no legitimate assistant reads:
internal pages, private repositories, configuration. Nothing is sent to us.

## As a library

```js
import { identity, sign, verify, envelope, client } from 'siegelane';

const me = identity.create('release-bot');
const signature = sign(payload, me);
verify(payload, signature, [me.public]);
```

Everything the command line does is exported: `keys`, `x509`, `envelope`, `signing`,
`webhook`, `vault`, `authority`, `network`, `client`, `validator`, `log`, `tunnel`, `mesh`,
`proxy`, `drop`, `audit`, `canary`.

## Tests

    node --test

The two Let's Encrypt tests need an ACME test server and are skipped without one:

    docker run -d -e PEBBLE_VA_ALWAYS_VALID=1 -p 127.0.0.1:14000:14000 ghcr.io/letsencrypt/pebble
    SLPQ_ACME_TEST_DIRECTORY=https://127.0.0.1:14000/dir node --test

## Releases

From 0.1.1 on, a version on npm is built and published by GitHub Actions from a tag in this
repository, without a token (`.github/workflows/release.yml`). npm records the commit and the
run that built it and shows them on the package page. `npm audit signatures` checks that record
for what you have installed.

## Security

How to report a vulnerability is in `SECURITY.md`. Please do not open a public issue for one.

## Contributing

`CONTRIBUTING.md` says how to build and test the toolkit and what a change needs.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
