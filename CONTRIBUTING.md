# Contributing

Thank you for looking. This toolkit is meant to be read, checked and improved by people outside
SiegeLane, and criticism from people who know this field is what we want most.

## Before you start

- **A security weakness** is not for a public issue. `SECURITY.md` says how to report it privately.
- **A bug, or something unclear:** open an issue. Say what you ran, what you expected and what
  happened, with the version (`slpq version`), the Node.js version and the operating system.
- **A larger change** (a new tool, a new command, a change to a file format or to the network
  protocol): open an issue first and describe it. It saves you writing something we cannot take.

## Build and test

There is nothing to build. You need Node.js 22.20 or later.

    git clone https://github.com/LORIAM-HOLDING-LTD/siegelane.git
    cd siegelane
    npm ci
    node --test --test-timeout=90000

The suite starts a real validator network on your machine, issues and revokes certificates, and
runs every tool from end to end. It takes about a minute. Two tests of the ACME client are
skipped unless a test ACME server is running:

    docker run -d --rm --name slpq-pebble -e PEBBLE_VA_ALWAYS_VALID=1 \
      -p 127.0.0.1:14000:14000 ghcr.io/letsencrypt/pebble
    SLPQ_ACME_TEST_DIRECTORY=https://127.0.0.1:14000/dir node --test --test-timeout=90000

Run your working copy as the command with `node bin/slpq.mjs`.

Every pull request is tested on Linux, macOS and Windows, on Node.js 22 and 24.

## What a change needs

- **A test** that fails without the change and passes with it.
- **The documentation in the same change:** `README.md`, and the command's own `--help`.
- **No new cryptography.** The toolkit uses standardized algorithms only (ML-KEM, ML-DSA and the
  classical schemes they are paired with), from OpenSSL and from one pinned library. We invented
  no algorithm and do not accept one. A change to how the existing ones are combined needs a
  reference to the standard or the published construction it follows.
- **No new dependency** without an issue first. There is one today, pinned to an exact version,
  and each addition is something every user then has to trust.
- **It works on all three systems.** Paths, line endings and file permissions are where this
  usually goes wrong.
- **Nothing leaves the user's machine** that the command did not plainly say it would send.

Small pull requests are reviewed sooner than large ones.

## How a pull request is merged

The toolkit is developed together with the rest of SiegeLane and copied to this repository at
each push. A pull request is reviewed here. When it is accepted we apply it to our source with
you as the author of the commit, and it arrives on `main` with the next push. Your pull request
is then closed with a link to that commit.

Releases are built by GitHub from a tag and published to npm without a token, so each version on
npm records the commit it came from. `README.md` says how to check that.

## Licence

The project is under the Apache License 2.0. As section 5 of the licence says, what you submit
for inclusion is under the same licence. Only submit work you have the right to contribute. There
is no separate agreement to sign.

## Research and writing

Measurements, analyses and field notes on post-quantum migration are published at
https://siegelane.com/research under the author's own name. That page says how to propose one.

## Running a validator

The public network runs on three validators, all operated by SiegeLane. It becomes what it is
meant to be when independent operators join: organisations that answer for their own server and
their own key, in other countries and under other owners. A validator is a small service (two
processor cores and a few gigabytes of memory are plenty); the README says how to start one.
Joining means a new manifest that two of the present validators and the newcomer sign.

If you would run one, write to research@siegelane.com and say who would operate it and where.
