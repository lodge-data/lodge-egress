# Security policy

## Supported versions

Security fixes go into the latest release. There is one supported line at a
time.

## Reporting a vulnerability

Please report privately, through GitHub's
[private vulnerability reporting](https://github.com/lodge-data/lodge-egress/security/advisories/new)
for this repository. Include what you ran, what you expected, and what
happened. We acknowledge reports within three working days and agree a
disclosure date with you once a fix is ready.

lodge-egress is a security control, so reports about it are especially welcome.

In scope:

- Any way to make `fetch` or `fetch_public_url` send a request to, or read a
  response from, an address the library documents as refused.
- Any way to get a caller's credentials sent to an origin the caller did not
  name.
- Bypasses of the header, body-size or deadline limits.

Out of scope: requests made by code that does not go through this library,
and hosts your own `authorizer` allows (see the README's security model).
