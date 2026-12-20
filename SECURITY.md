# Security

## Where this software stands

The cryptography is the standardized kind (ML-KEM, ML-DSA, X25519, Ed25519, AES-256-GCM), taken
from an established open library and from OpenSSL. The code around it has **not yet had an
independent security review**. Do not depend on it in production until it has. The README says
the same, and so does every page about it on siegelane.com.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability.

- Use **Report a vulnerability** on the Security tab of this repository. It opens a private
  report that only the maintainers see.
- Or use the contact form at https://siegelane.com/contact and start your message with
  "Security report". Do not put secrets or working exploit code in the form; we will arrange a
  secure way to share details.

Useful in a report: the version (`slpq version`), the command or the code that shows the
problem, what you expected and what happened.

We acknowledge a report, keep you updated while we fix it, and tell you when the fix is
released. Please give us reasonable time to release it before telling anyone else. There is no
paid bounty; with your permission we are glad to credit you.

Test on your own machines and your own networks. Research on this software that you run
yourself needs no permission from us. Our own website has a separate policy:
https://siegelane.com/disclosure

## What counts

Anything that lets someone read, forge, replay or downgrade what these tools protect. For
example: a signature that verifies when it should not, a certificate accepted without a
majority of validators, a way to make the proxy or the tunnel fall back to a classical key
exchange when `--require-pq` is set, a validator that can be made to fetch a private address,
a secret that reaches a log or an error message.

## Supported versions

The latest release. Fixes are released as a new version; older versions are not patched.
