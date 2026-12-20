// slpq as a library. Everything the command line does is available here.
//
//   import { identity, sign, webhook, envelope, network } from 'siegelane';
export * as bytes from './bytes.mjs';
export * as keys from './keys.mjs';
export * as x509 from './x509.mjs';
export * as envelope from './envelope.mjs';
export * as signing from './sign.mjs';
export * as webhook from './webhook.mjs';
export * as vault from './vault.mjs';
export * as authority from './authority.mjs';
export * as network from './network.mjs';
export * as client from './client.mjs';
export * as validator from './validator.mjs';
export * as log from './log.mjs';
export * as tunnel from './tunnel.mjs';
export * as mesh from './mesh.mjs';
export * as proxy from './proxy.mjs';
export * as drop from './drop.mjs';
export * as audit from './audit.mjs';
export * as canary from './canary.mjs';
export { SlpqError } from './bytes.mjs';

import { identityFromSeed, keyFromPem, loadKey, loadPublic, newSeed } from './keys.mjs';
import { signBytes, verifyBytes } from './sign.mjs';

/** A new identity (keep `identity.seed` secret), or load one from a key file or PEM text. */
export const identity = {
  create: (name = 'default') => identityFromSeed(newSeed(), name),
  load: (path) => loadKey(path),
  fromPem: (pem) => keyFromPem(pem),
  public: (pathOrText) => loadPublic(pathOrText),
};

/**
 * The short form:
 *   const signature = sign(payload, me);
 *   verify(payload, signature, [me.public]);
 */
export const sign = (payload, id) => signBytes(id, typeof payload === 'string' ? Buffer.from(payload) : payload);
export const verify = (payload, signature, trusted) => verifyBytes(typeof payload === 'string' ? Buffer.from(payload) : payload, signature, trusted);
