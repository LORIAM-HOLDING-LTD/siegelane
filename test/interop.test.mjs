// SL-Signature v1 has a second implementation: a payment gateway that signs its webhooks with it. Its vector
// (sl-signature-interop.json, made there from the all-0x07 seed) must verify here, and the same seed must give the
// same identity, so that a key shown by one side is the key the other side pins.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { identityFromSeed } from '../src/keys.mjs';
import { verifyWebhook } from '../src/webhook.mjs';

const vector = JSON.parse(readFileSync(new URL('./sl-signature-interop.json', import.meta.url), 'utf8'));

test('interop: the other implementation derives the same identity from the same seed', () => {
  const me = identityFromSeed(Buffer.alloc(32, 7), vector.publicKey.name);
  assert.equal(me.id, vector.keyId);
  assert.deepEqual(me.public, vector.publicKey);
});

test('interop: a webhook signed by the other implementation verifies, and only as signed', async () => {
  const now = vector.t * 1000;
  const who = await verifyWebhook({ header: vector.header, body: vector.body, keys: [vector.publicKey], now });
  assert.equal(who.keyId, vector.keyId);
  await assert.rejects(() => verifyWebhook({ header: vector.header, body: `${vector.body} `, keys: [vector.publicKey], now }), { code: 'bad_signature' });
  await assert.rejects(() => verifyWebhook({ header: vector.header, body: vector.body, keys: [vector.publicKey], now: now + 301_000 }), { code: 'expired' });
});
