# lodge-egress

[![PyPI](https://img.shields.io/pypi/v/lodge-egress)](https://pypi.org/project/lodge-egress/)
[![Python](https://img.shields.io/pypi/pyversions/lodge-egress)](https://pypi.org/project/lodge-egress/)
[![ci](https://github.com/lodge-data/lodge-egress/actions/workflows/ci.yml/badge.svg)](https://github.com/lodge-data/lodge-egress/actions/workflows/ci.yml)
[![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

SSRF-safe outbound HTTP for Python servers that fetch URLs other people name.

If your server fetches a URL that a user, a webhook config, or an LLM agent
supplied, it can be pointed at `http://169.254.169.254/` (cloud credentials),
`http://localhost:6379/`, or anything else on your private network. Checking
the URL once before the request is not enough:

- **Redirects.** An allowed host answers `302 Location: http://10.0.0.5/`.
  An HTTP client following redirects never asks again.
- **DNS rebinding.** A hostname resolves to a public address when you check it
  and to a private one when the client dials it.
- **Huge bodies.** A response large enough to exhaust memory gets read in full
  before anything slices it.

`lodge-egress` closes all three. It follows redirects by hand and authorizes
every hop. It checks the address when the connection is made, before a single
byte of the request is sent, and dials exactly the address it checked. It
streams the body and stops at a cap. It also refuses connection-routing
headers (`Host`, `Transfer-Encoding`, and others) and header values with CR or
LF, so a caller cannot split a request, and it drops credentials when a
redirect leaves the origin.

It is the egress layer of [Lodge](https://lodgelabs.ai), where it guards every
fetch an agent, a connector, or a published app makes.

## Install

```bash
pip install lodge-egress
```

Python 3.10+, depends on `httpx`, `httpcore` and `anyio`.

## Use

The common policy, any public host:

```python
import asyncio

from lodge_egress import EgressError, fetch_public_url


async def main() -> None:
    try:
        body, content_type = await fetch_public_url("https://www.python.org/")
    except EgressError as exc:
        print("refused:", exc)
        return
    print(content_type, len(body), "bytes")


asyncio.run(main())
```

`fetch_public_url` raises `EgressError` for a private or unresolvable host, an
error status (as `UpstreamStatusError`, with `.status`), or a body over
`max_bytes` (5 MiB by default). Network failures such as timeouts raise the
underlying `httpx` exception.

Your own policy, as an `authorizer` that receives each hop's URL and returns
exactly `True` to proceed. The private-network check runs at connect time
whatever the authorizer says, so the authorizer only has to say which hosts
are wanted:

```python
import lodge_egress

ALLOWED = {"api.github.com", "raw.githubusercontent.com"}


def authorizer(url: str) -> bool:
    return lodge_egress.parse_target(url) in ALLOWED


result = lodge_egress.fetch(
    "https://api.github.com/repos/python/cpython",
    authorizer=authorizer,
    max_bytes=1_000_000,
    deadline_seconds=20,
)
print(result.status, result.truncated, len(result.body))
```

An authorizer that returns anything other than `True` (a truthy object, a
string, `None`) is read as a refusal, so a buggy policy fails closed. A refusal
raises `EgressError`. A host that does not resolve or does not answer raises
the underlying `httpx` error, such as `httpx.ConnectError`.

Guarding a client some other library owns, such as an SDK that takes an
`httpx.Client`, by handing it the guarded transport:

```python
import httpx
from lodge_egress import AsyncGuardedTransport, GuardedTransport

client = httpx.Client(transport=GuardedTransport())
async_client = httpx.AsyncClient(transport=AsyncGuardedTransport())
```

Every connection these clients open gets the connect-time address check, so
nothing is sent to a private address. What they do not get is the rest of
`fetch`: no authorizer per hop, no body cap, and the client's own redirect and
header handling. Use `fetch` wherever you control the call.

See [`examples/fetch_user_url.py`](examples/fetch_user_url.py) for a runnable
script.

## API

| Name | What it does |
| --- | --- |
| `fetch(url, *, authorizer, ...)` | Authorized request with per-hop checks. Returns a `FetchResult`. |
| `FetchResult` | `status` and `headers` (lower-case names) of the final response, the `url` it came from, `body` (at most `max_bytes`), and `truncated`. |
| `fetch_public_url(url, ...)` | Async. Any public host, raises on error status or an oversized body. |
| `parse_target(url)` | The normalized host a URL reaches. Rejects non-http schemes and embedded credentials. |
| `resolve_is_public(host)` | Every resolved address is public. Memoised for 30 seconds. |
| `is_public_http_url(url)` / `assert_public_http_url(url)` | The same check from a URL. |
| `GuardedTransport(*, verify, limits)` / `AsyncGuardedTransport(...)` | httpx transports that refuse to dial a non-public address. |
| `require_public_peer(response)` | Raise unless the connected peer is public. An httpx response hook, so it runs after the request was sent. Pair it with a guarded transport, not in place of one. |
| `is_blocked_address(ip)` | Anything not globally routable, plus multicast. IPv4 embedded in IPv6 (mapped, NAT64, 6to4, Teredo) is judged as IPv4. |
| `CROSS_ORIGIN_HEADERS` | The request headers kept when a redirect changes scheme, host or port. |
| `EgressError`, `UpstreamStatusError` | Refusals, and error statuses from `fetch_public_url`. |

`fetch` options: `method` (GET and HEAD by default, widen with
`allowed_methods`), `headers`, `body`, `timeout_seconds` per network wait (30
by default), `deadline_seconds` for the whole fetch, `max_bytes` (8 MiB by
default), `max_redirects` (5 by default), and `reuse_connections`. Pooling is opt-in. Pooled connections are keyed by
origin, peer-checked on every request, and retired after five minutes so none
outlives a DNS change.

A request with a body is never replayed across a redirect. It raises instead,
because silently re-sending or dropping the payload are both wrong.

## Security model

What is checked, and when:

1. **Before each hop.** Your `authorizer` sees the URL of the first request
   and of every redirect target. Only `http` and `https` are accepted, and a
   URL with embedded credentials is refused.
2. **At connect time.** The transport (`GuardedTransport` inside `fetch`) resolves the host itself and refuses to
   dial if any answer is not a public address. It then connects to the
   address it checked, never handing the name to a second resolver, so a DNS
   answer that changes between the check and the dial changes nothing. TLS
   still verifies the certificate against the host name.
3. **On every response.** The connected peer is checked again, which also
   covers pooled connections reused after a DNS change.

"Public" means `ipaddress` reports the address as globally routable and not
private, reserved or multicast, and, for IPv6, that it sits in the global
unicast block `2000::/3`. That excludes loopback, RFC 1918 private ranges, link-local
(including `169.254.169.254`), carrier-grade NAT `100.64.0.0/10` (including
`100.100.100.200`), benchmarking, documentation and reserved ranges, unique
local IPv6 (including `fd00:ec2::254`), and IPv6 forms that embed one of those
IPv4 addresses.

A redirect to a different origin keeps only `Accept`, `Accept-Language` and
`User-Agent`. `Authorization`, cookies and API-key
headers are dropped, as browsers do. A redirect within the same origin keeps
every header.

## Compressed responses

The `max_bytes` cap counts decoded bytes, and decoding never produces more
than fits under it. A few kilobytes of gzip can expand to gigabytes, and an
HTTP client decodes each chunk with no limit before any cap could look at it,
so egress reads the raw body and decodes it itself.

For that reason egress sets `Accept-Encoding: gzip, deflate` on every request,
the encodings the standard library can decode within a limit. A caller that
passes its own `Accept-Encoding` gets an `EgressError`. A response in any other
encoding (`br`, `zstd`, or several stacked) is refused rather than decoded.
`FetchResult.headers` still carries the response's `content-encoding`, while
`body` holds the decoded bytes.

A compressed body must be whole. Every member of a multi-member gzip body is
decoded under the same cap, and zero padding after the last member is
ignored. Any other data after the end of the stream, or a stream that stops
before its end, raises `EgressError` instead of returning a shortened body as
if it were complete. A negative `max_bytes` is refused.

## Limitations

- **Proxies are not used.** Environment proxy settings (`HTTPS_PROXY` and
  friends) are ignored on purpose: a proxy would make the connect-time check
  inspect the proxy rather than the target. The same holds if you build your
  own `httpx.Client` around `GuardedTransport`: do not also pass it `proxy=` or
  `mounts=`, because httpx would route those requests through a transport the
  guard does not wrap.
- **HTTP/1.1 only.** HTTP/2 is not enabled.
- **The system resolver decides.** Names resolve through `getaddrinfo`, so
  `/etc/hosts` and your DNS configuration apply. A name that resolves to a
  public address you do not want to reach is a policy question for your
  `authorizer`, not something this library can know.
- **Not a firewall.** This guards the requests made through it. Code that
  opens its own sockets or uses its own HTTP client is not covered. Pair it
  with network-level egress rules where you can.
- **`fetch` is synchronous.** `fetch_public_url` runs it in a worker thread.
- **`require_public_peer` runs after the request is sent.** On its own it
  stops you reading a private host, not the request reaching it.

## Develop

```bash
pip install -e '.[test]'
pytest
```

## From Lodge

`lodge-egress` is maintained by [Lodge](https://lodgelabs.ai), which
runs it in production. Lodge's other open-source pieces:

- [`lodge-verbatim`](https://github.com/lodge-data/lodge-verbatim): prove a quoted passage is really in its source
- [`lodge-mutation-gate`](https://github.com/lodge-data/lodge-mutation-gate): fail a PR whose new guard lines no test covers
- [`lodge-linkage`](https://github.com/lodge-data/lodge-linkage): Fellegi-Sunter record linkage with an undecided band
- [`gpu-graph`](https://github.com/lodge-data/gpu-graph): million-node graphs in the browser,
  live in the [quantum exposure map](https://quantum.lodgelabs.ai)

## License

Apache-2.0
