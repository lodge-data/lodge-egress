# Changelog

All notable changes to lodge-egress are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

First public release.

### Added

- `fetch` follows redirects by hand and runs your `authorizer` on every hop.
- Connect-time address check: the transport resolves each host itself, refuses to dial a non-public address, and connects to exactly the address it checked, so no request byte reaches a private host.
- A host with several addresses is dialled in the resolver's order, falling through to the next address when one cannot be reached.
- The `max_bytes` cap counts decoded bytes, and decoding is bounded too: a small compressed body cannot expand past the cap in memory. Requests offer only `gzip, deflate`, a caller-set `Accept-Encoding` is refused, and a response in an encoding that was not offered is refused. A gzip body with several members is decoded whole, and a compressed body cut short or followed by stray data is refused rather than returned as complete.
- The default TLS context ignores `SSL_CERT_FILE` and `SSL_CERT_DIR`, so the environment cannot swap the CA bundle a guarded request trusts.
- Address policy: anything not globally routable is refused, including carrier-grade NAT (`100.64.0.0/10`, which holds `100.100.100.200`), and IPv4 embedded in IPv6 (mapped, NAT64, 6to4, Teredo) is judged as IPv4.
- Credentials and other caller headers are dropped when a redirect changes origin. Only `Accept`, `Accept-Encoding`, `Accept-Language` and `User-Agent` cross.
- Streaming body cap, per-read timeout and whole-fetch deadline.
- Refusal of routing headers (`Host`, `Transfer-Encoding` and others) and of header values containing CR or LF.
- A request body is never replayed across a redirect.
- Opt-in connection pooling keyed by origin, retired after five minutes.
- `fetch_public_url` for the common any-public-host policy, which reports an unresolvable host as such.
- `GuardedTransport` and `AsyncGuardedTransport`, which give an httpx client you do not own the same connect-time check.
- `require_public_peer`, an httpx response hook that checks the peer a response came from.
