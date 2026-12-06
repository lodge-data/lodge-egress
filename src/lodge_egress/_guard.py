"""The guard itself: which hosts are reachable, and the fetch that enforces it.

Any feature that makes a server retrieve a caller-named address is a way to
use that server as a proxy for whatever it can reach: cloud instance metadata,
an internal admin port, a database on the private network. Checking the URL
once before the request is not enough, for three reasons this module handles:

- A redirect from an approved host to an unapproved one walks past a check
  made only on the first URL, so every hop is authorized again.
- A hostname can resolve to a public address when checked and a private one
  when the HTTP client dials it (DNS rebinding). So the transport resolves the
  name itself at connect time, refuses it if any answer is not a global
  address, and dials the exact address it checked. Nothing, not even a request
  line, is sent to a private address.
- A body large enough to exhaust memory must never be read in full just to be
  discarded, so the body is streamed and capped. The cap counts decoded
  bytes, and decoding is bounded too, so a small compressed body cannot
  expand past it (see ``_body``).

*Exact hostname*, not registrable domain. Reducing ``a.b.example.co.uk`` to an
owner is a public-suffix problem, and a naive two-label split would silently
approve every site under ``co.uk``. Authorizers see the exact host.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from functools import cache, partial
from time import monotonic as _monotonic
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import anyio.to_thread
import httpcore
import httpx

from lodge_egress._body import ACCEPT_ENCODING, BodyDecodeError, BoundedDecoder

logger = logging.getLogger(__name__)

Authorizer = Callable[[str], bool]

ALLOWED_SCHEMES: Final = frozenset({"http", "https"})
ALLOWED_METHODS: Final = frozenset({"GET", "HEAD"})
# RFC 9110 token, and a field value of visible ASCII plus space and tab. Used
# to keep CR/LF out of a request rather than relying on the client to do it.
_HEADER_NAME_PATTERN: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_HEADER_VALUE_PATTERN: Final = re.compile(r"[\t\x20-\x7e]*")
FORBIDDEN_REQUEST_HEADERS: Final = frozenset(
    {
        "connection",
        "content-length",
        "host",
        "proxy-authorization",
        "transfer-encoding",
    }
)

# Response ceiling. Anything past it is reported as truncated rather than
# streamed into the caller's memory.
MAX_RESPONSE_BYTES: Final = 8 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS: Final = 30.0
MAX_REDIRECTS: Final = 5
# The only caller headers a redirect to a different origin carries. Anything
# else (Authorization, Cookie, an API key header) was meant for the origin the
# caller named, and a redirect must not hand it to another one.
CROSS_ORIGIN_HEADERS: Final = frozenset({"accept", "accept-language", "user-agent"})

# Memoises resolution verdicts across the hops of a crawl. Short, because it is
# the window in which a host moving into the private range is still treated as
# public.
_RESOLUTION_TTL_SECONDS: Final = 30.0
_RESOLUTION_CACHE_MAX: Final = 512
# What a lookup found: every answer public, at least one answer not public, or
# no answer at all. Kept three ways so a refusal can say which without a second
# lookup.
Resolution = Literal["public", "non_public", "unresolvable"]
_RESOLUTION_CACHE: dict[str, tuple[float, Resolution]] = {}

# Connection pool for callers that opted into reuse. Enough that a burst of
# requests to one host is not queued behind a handful of sockets, far short of
# anything a public host would read as a parallel bulk download.
_POOL_MAX_CONNECTIONS: Final = 24
_POOL_MAX_KEEPALIVE_CONNECTIONS: Final = 12
# How long an IDLE pooled connection is kept. Matched to the resolution TTL:
# the two are the same staleness window, so a quiet host is redialled on the
# same schedule its addresses are re-checked on.
_POOL_KEEPALIVE_SECONDS: Final = _RESOLUTION_TTL_SECONDS
# Hard ceiling on how long ANY pooled connection may be used, idle or not.
# Keepalive expiry alone does not bound a connection that never goes idle, and
# the guarantee this pool keeps is that no socket outlives a DNS change
# indefinitely.
_POOL_MAX_AGE_SECONDS: Final = 300.0

_pool_lock: Final = threading.Lock()
_pool: _PooledTransport | None = None


class EgressError(Exception):
    """A request that must not be attempted at all."""


def parse_target(url: str) -> str:
    """Return the hostname a request to ``url`` would actually reach.

    Raises rather than returning a verdict: a URL this cannot parse is not a
    policy question, it is a malformed call.
    """
    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        raise EgressError(f"unparseable url: {exc}") from exc
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise EgressError(f"scheme {parts.scheme!r} is not allowed. Use http or https.")
    if parts.username is not None or parts.password is not None:
        raise EgressError("credentials in egress URLs are not allowed")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise EgressError("url has no host")
    return host


def is_blocked_address(addr: str) -> bool:
    """Whether an IP is somewhere a server-side fetch must never reach.

    Anything that is not a globally routable unicast address is blocked:
    loopback, private, link-local (including the cloud metadata address
    169.254.169.254), shared address space (100.64.0.0/10, where some clouds
    put their metadata service), benchmarking, documentation, reserved,
    multicast and unspecified ranges. An IPv6 address that embeds an IPv4 one
    (IPv4-mapped, NAT64, 6to4) is blocked when the IPv4 address inside it is,
    and Teredo is blocked outright. IPv6 outside the global unicast
    block 2000::/3 is blocked.

    A string that is not an IP address is not blocked here. Hostnames go
    through :func:`resolve_is_public`.
    """
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return not _is_public_ip(ip)


_NAT64_PREFIX: Final = ipaddress.ip_network("64:ff9b::/96")
_GLOBAL_UNICAST_V6: Final = ipaddress.ip_network("2000::/3")

# The IANA special-purpose ranges that are not globally reachable, listed
# explicitly. ``ipaddress.is_global`` covers them on recent Pythons, but its
# tables have changed between patch releases, and the policy must not depend
# on which one is installed. Checked in addition to ``is_global``, and only
# against the family of the address being checked.
_NON_GLOBAL_V4: Final = tuple(
    ipaddress.IPv4Network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_NON_GLOBAL_V6: Final = tuple(
    ipaddress.IPv6Network(network)
    for network in (
        "::/127",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "3fff::/20",
        "5f00::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        # IPv4-mapped and NAT64 addresses are dialled as the IPv4 address they
        # carry, so they are exactly as public as it is. A DNS64 resolver on an
        # IPv6-only network answers every IPv4 host this way.
        embedded = ip.ipv4_mapped
        if embedded is None and ip in _NAT64_PREFIX:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            return _is_public_ip(embedded)
        # Global unicast is allocated only from 2000::/3. Everything outside it
        # is special-purpose: IPv4-compatible ``::/96``, NAT64,
        # IPv4-translated ``::ffff:0:0:0/96``, unique local, link-local,
        # multicast and unallocated space. ``is_global`` misses some of these.
        if ip not in _GLOBAL_UNICAST_V6:
            return False
        if ip.sixtofour is not None and not _is_public_ip(ip.sixtofour):
            return False
        if any(ip in network for network in _NON_GLOBAL_V6):
            return False
    elif any(ip in network for network in _NON_GLOBAL_V4):
        return False
    return ip.is_global and not (
        ip.is_private
        or ip.is_reserved
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_addresses(host: str) -> list[str]:
    """Every address ``host`` currently resolves to, in the resolver's order.

    Duplicates are dropped and the first occurrence kept, so the order is the
    one ``getaddrinfo`` chose (RFC 6724 destination selection), which is the
    order the guarded transports dial in. An IP literal is returned as it is,
    without a lookup.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return [host]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def resolve_is_public(host: str) -> bool:
    """Whether every address ``host`` resolves to is publicly routable.

    A name answering with one routable address and one loopback address is
    still a way in, so every answer must be public. A name that fails to
    resolve is treated as not public: it cannot be reached anyway, and refusing
    is the safe reading of an ambiguous answer.

    Verdicts are memoised for a short TTL. This is a policy check for
    authorizers. It does not stop DNS rebinding on its own: :func:`fetch`
    resolves again when it connects and dials only the addresses it checked.
    """
    return resolve_host(host) == "public"


def resolve_host(host: str) -> Resolution:
    """What resolving ``host`` found, memoised as :func:`resolve_is_public` is.

    ``"unresolvable"`` when there is no answer, ``"non_public"`` when any answer
    is not publicly routable, otherwise ``"public"``.
    """
    now = _monotonic()
    cached = _RESOLUTION_CACHE.get(host)
    if cached is not None and cached[0] > now:
        return cached[1]
    addresses = resolve_addresses(host)
    resolution: Resolution
    if not addresses:
        resolution = "unresolvable"
    elif any(is_blocked_address(addr) for addr in addresses):
        resolution = "non_public"
    else:
        resolution = "public"
    if len(_RESOLUTION_CACHE) > _RESOLUTION_CACHE_MAX:
        _RESOLUTION_CACHE.clear()
    _RESOLUTION_CACHE[host] = (now + _RESOLUTION_TTL_SECONDS, resolution)
    return resolution


def clear_resolution_cache() -> None:
    """Forget every memoised resolution verdict."""
    _RESOLUTION_CACHE.clear()


def require_public_peer(response: httpx.Response) -> None:
    """Raise :class:`EgressError` unless ``response`` came from a public address.

    Reads the peer address off the network stream that actually served the
    response. Usable as an httpx ``response`` event hook on a client owned by
    some other library: the hook runs before the body is read, so a rebinding
    host never has its answer read back to the caller.

    A response hook runs after the request was sent, so on its own it stops a
    caller reading a private host, not the request reaching it. :func:`fetch`
    refuses before connecting and also runs this check on every response.
    """
    stream = response.extensions.get("network_stream")
    peer = stream.get_extra_info("server_addr") if stream is not None else None
    address = str(peer[0]) if isinstance(peer, tuple) and peer else ""
    if not address or is_blocked_address(address):
        raise EgressError(
            "connected peer is private or could not be verified, so the request was refused"
        )


def _checked_addresses(host: str) -> list[str]:
    """Every address ``host`` resolves to, or an error if any is not public."""
    addresses = resolve_addresses(host)
    if not addresses:
        raise httpcore.ConnectError(f"{host} could not be resolved")
    blocked = [address for address in addresses if is_blocked_address(address)]
    if blocked and addresses == [host]:
        raise EgressError(f"{host} is not a public address, so it was not dialled")
    if blocked:
        raise EgressError(
            f"{host} resolves to a non-public address ({blocked[0]}), so it was not dialled"
        )
    return addresses


# A dial that fails this way falls through to the next checked address.
_DIAL_ERRORS: Final = (httpcore.ConnectError, httpcore.ConnectTimeout)


def _dial_plan(host: str) -> tuple[list[str], str]:
    """The checked addresses for ``host``, split for dialling in resolver order.

    The first part is tried in turn, a connection failure moving on to the next.
    The last address is dialled on its own, so its failure is what the caller
    sees.
    """
    *fallbacks, last = _checked_addresses(host)
    return fallbacks, last


class _GuardedBackend(httpcore.NetworkBackend):
    """Dials only addresses it has just resolved and checked.

    httpcore asks the backend to connect to the URL's host. This backend
    resolves that host itself, refuses the connection if any answer is not a
    global address, and then dials one of the checked addresses directly. The
    TLS handshake still verifies the certificate against the hostname, because
    httpcore takes the server name from the request, not from the address
    dialled. So there is no window in which a second DNS answer could send the
    connection somewhere else.
    """

    def __init__(self) -> None:
        self._inner = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        fallbacks, last = _dial_plan(host)
        dial = partial(
            self._inner.connect_tcp,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )
        for address in fallbacks:
            with suppress(*_DIAL_ERRORS):
                return dial(address)
        return dial(last)

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        raise EgressError("unix sockets are not reachable through egress")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _AsyncGuardedBackend(httpcore.AsyncNetworkBackend):
    """The async form of :class:`_GuardedBackend`.

    Resolution runs in a worker thread through anyio, so it works under both
    asyncio and trio, the two event loops httpx supports.
    """

    def __init__(self) -> None:
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        fallbacks, last = await anyio.to_thread.run_sync(_dial_plan, host)
        dial = partial(
            self._inner.connect_tcp,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )
        for address in fallbacks:
            with suppress(*_DIAL_ERRORS):
                return await dial(address)
        return await dial(last)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise EgressError("unix sockets are not reachable through egress")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


@cache
def _default_ssl_context() -> ssl.SSLContext:
    """One verifying TLS context, so a fetch does not reload the CA bundle."""
    return httpx.create_ssl_context(trust_env=False)


def _pool_ssl_context(verify: ssl.SSLContext | bool) -> ssl.SSLContext:
    """The TLS context httpx would build for ``verify`` with the environment ignored."""
    if verify is True:
        return _default_ssl_context()
    return httpx.create_ssl_context(verify=verify, trust_env=False)


def _pool_settings(verify: ssl.SSLContext | bool, limits: httpx.Limits | None) -> dict[str, Any]:
    """The connection-pool arguments shared by both guarded transports.

    Everything not named here (HTTP/1.1 only, no retries, no local address, no
    socket options, no unix socket) is left at httpcore's default, which is
    what httpx passes for a transport built with only ``verify`` and ``limits``.
    """
    limits = limits if limits is not None else httpx.Limits()
    return {
        "ssl_context": _pool_ssl_context(verify),
        "max_connections": limits.max_connections,
        "max_keepalive_connections": limits.max_keepalive_connections,
        "keepalive_expiry": limits.keepalive_expiry,
    }


class GuardedTransport(httpx.HTTPTransport):
    """An httpx transport that never dials a non-public address.

    Pass it as ``transport=`` to any ``httpx.Client``, including one a library
    such as the OpenAI SDK builds for you. Every connection resolves the host
    itself, refuses it if any answer is not a global address, and dials the
    exact address it checked, so nothing is sent to a private address. This is
    only the address guard: it does not authorize hosts per hop or cap bodies,
    which is what :func:`fetch` adds. Proxies and environment settings are
    ignored, because a proxy would make the dialled address the proxy's.

    httpx does not take a network backend, so this builds the httpcore pool
    itself, on the guarded backend, instead of letting httpx build an unguarded
    one. ``httpx.HTTPTransport.__init__`` is deliberately not called: all it
    does is build that pool, and every request goes through ``self._pool``.
    """

    def __init__(
        self, *, verify: ssl.SSLContext | bool = True, limits: httpx.Limits | None = None
    ) -> None:
        self._pool = httpcore.ConnectionPool(
            **_pool_settings(verify, limits), network_backend=_GuardedBackend()
        )


class AsyncGuardedTransport(httpx.AsyncHTTPTransport):
    """The async form of :class:`GuardedTransport`, for ``httpx.AsyncClient``."""

    def __init__(
        self, *, verify: ssl.SSLContext | bool = True, limits: httpx.Limits | None = None
    ) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            **_pool_settings(verify, limits), network_backend=_AsyncGuardedBackend()
        )


@dataclass
class _PooledTransport:
    """A shared connection pool and the work still running on it."""

    transport: httpx.HTTPTransport
    expires_at: float
    in_flight: int = 0
    retired: bool = False


def _new_transport() -> httpx.HTTPTransport:
    return GuardedTransport(
        limits=httpx.Limits(
            max_connections=_POOL_MAX_CONNECTIONS,
            max_keepalive_connections=_POOL_MAX_KEEPALIVE_CONNECTIONS,
            keepalive_expiry=_POOL_KEEPALIVE_SECONDS,
        ),
    )


def _acquire_pool() -> _PooledTransport:
    """The current shared pool, rebuilt once it is past its maximum age."""
    global _pool
    now = _monotonic()
    with _pool_lock:
        if _pool is not None and _pool.expires_at <= now:
            _retire_locked(_pool)
            _pool = None
        if _pool is None:
            _pool = _PooledTransport(
                transport=_new_transport(),
                expires_at=now + _POOL_MAX_AGE_SECONDS,
            )
        _pool.in_flight += 1
        return _pool


def _release_pool(entry: _PooledTransport) -> None:
    with _pool_lock:
        entry.in_flight -= 1
        if entry.retired and entry.in_flight <= 0:
            entry.transport.close()


def _retire_locked(entry: _PooledTransport) -> None:
    """Take a pool out of service, closing it once its last fetch finishes."""
    entry.retired = True
    if entry.in_flight <= 0:
        entry.transport.close()


def reset_connection_pool() -> None:
    """Retire the shared pool immediately.

    Nothing in the request path needs this: a pool is retired by age, and
    process shutdown closes the sockets. It exists so tests can keep a socket
    opened against one throwaway server from being reused by the next.
    """
    global _pool
    with _pool_lock:
        if _pool is not None:
            _retire_locked(_pool)
            _pool = None


@contextmanager
def _fetch_client(*, timeout_seconds: float, reuse_connections: bool) -> Iterator[httpx.Client]:
    """A client for one fetch, over the shared pool when the caller opted in.

    What is shared is the TRANSPORT, never an ``httpx.Client``. A client also
    owns a cookie jar, so sharing one would let a ``Set-Cookie`` from one
    caller's fetch ride along on the next caller's request to that host.
    """
    entry = _acquire_pool() if reuse_connections else None
    try:
        client = httpx.Client(
            transport=entry.transport if entry is not None else GuardedTransport(),
            follow_redirects=False,
            timeout=timeout_seconds,
            trust_env=False,
        )
    except BaseException:
        # The acquire above already counted this fetch against the pool. A
        # pool left one fetch above zero is never observed idle, so retiring it
        # would never close its transport.
        if entry is not None:
            _release_pool(entry)
        raise
    if entry is None:
        with client:
            yield client
        return
    try:
        yield client
    finally:
        # Deliberately NOT closing the client: closing one closes its
        # transport, and the shared pool has to outlive this call.
        _release_pool(entry)


@dataclass(frozen=True)
class FetchResult:
    """What a :func:`fetch` returned.

    ``status`` and ``headers`` are those of the final response after any
    redirects, and ``url`` is where that response came from. ``body`` holds at
    most ``max_bytes`` bytes, and ``truncated`` says whether the response had
    more. Header names are lower-case.
    """

    status: int
    url: str
    headers: dict[str, str]
    body: bytes
    truncated: bool = False


def fetch(
    url: str,
    *,
    authorizer: Authorizer,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    reuse_connections: bool = False,
    body: bytes | None = None,
    allowed_methods: frozenset[str] = ALLOWED_METHODS,
    deadline_seconds: float | None = None,
) -> FetchResult:
    """Perform an authorized request, re-authorizing every redirect hop.

    ``authorizer`` takes a URL and returns exactly ``True`` to proceed. Any
    other answer refuses. It decides policy (which public hosts this caller may
    reach). The private-network refusal is not the authorizer's job alone: the
    connected peer of every response is checked regardless of what it says.

    Redirects are followed by hand because an HTTP client would follow them
    without asking again. The body is capped by streaming and stopping.
    ``timeout_seconds`` bounds each network wait, and ``deadline_seconds`` bounds
    the whole fetch, so a host that drips its body slowly or redirects again
    and again cannot hold the caller past it.

    A redirect to another origin (scheme, host or port) carries only the
    headers in :data:`CROSS_ORIGIN_HEADERS`. Everything else the caller passed,
    credentials included, stays with the origin it was meant for.

    ``reuse_connections`` puts the request on a shared connection pool. It is
    opt-in. It is safe because every property the guard rests on is checked
    per REQUEST, not per socket: the peer check reads the stream that served
    this response, the pool is keyed by origin so one host's connection never
    serves another, and pooled sockets are aged out so none outlives a DNS
    change indefinitely.
    """
    if max_bytes < 0:
        raise EgressError(f"max_bytes must be zero or more, not {max_bytes}")
    method = method.upper()
    if method not in allowed_methods:
        raise EgressError(
            f"method {method!r} is not allowed: "
            + (
                "egress is read-only by default"
                if allowed_methods == ALLOWED_METHODS
                else "this caller may use " + ", ".join(sorted(allowed_methods))
            )
        )
    if body is not None and method in {"GET", "HEAD"}:
        raise EgressError(f"a {method} request may not carry a body")
    request_headers = _validated_headers(headers)
    deadline = _monotonic() + deadline_seconds if deadline_seconds is not None else None

    def past_deadline() -> bool:
        return deadline is not None and _monotonic() > deadline

    if not _authorized(authorizer, url):
        raise EgressError(f"not authorized: {parse_target(url)}")
    current = url
    with _fetch_client(
        timeout_seconds=timeout_seconds,
        reuse_connections=reuse_connections,
    ) as client:
        for _hop in range(max_redirects + 1):
            if past_deadline():
                raise EgressError(f"took longer than {deadline_seconds} seconds")
            hop_headers = {**request_headers, "Accept-Encoding": ACCEPT_ENCODING}
            with client.stream(method, current, headers=hop_headers, content=body) as response:
                require_public_peer(response)
                location = response.headers.get("location")
                if response.is_redirect and location:
                    # A redirected write is refused rather than replayed.
                    # Whether a hop keeps the body or downgrades to GET depends
                    # on the status code, and guessing either way would send
                    # the payload somewhere the caller did not name or drop it.
                    if body is not None:
                        raise EgressError(
                            f"{method} to {parse_target(current)} redirected, and a request "
                            "with a body is not replayed across a redirect"
                        )
                    nxt = str(response.next_request.url) if response.next_request else location
                    if not _authorized(authorizer, nxt):
                        raise EgressError(f"redirect to unauthorized host: {parse_target(nxt)}")
                    if _origin(nxt) != _origin(current):
                        request_headers = {
                            name: value
                            for name, value in request_headers.items()
                            if name.lower() in CROSS_ORIGIN_HEADERS
                        }
                    current = nxt
                    continue

                try:
                    decoder = BoundedDecoder(response.headers.get("content-encoding"))
                except BodyDecodeError as error:
                    raise EgressError(str(error)) from error
                chunks: list[bytes] = []
                room = max_bytes
                truncated = False
                for raw in response.iter_raw():
                    if past_deadline():
                        raise EgressError(f"took longer than {deadline_seconds} seconds")
                    try:
                        decoded, truncated = decoder.feed(raw, room)
                    except BodyDecodeError as error:
                        raise EgressError(str(error)) from error
                    chunks.append(decoded)
                    room -= len(decoded)
                    if truncated:
                        break
                else:
                    try:
                        decoder.finish()
                    except BodyDecodeError as error:
                        raise EgressError(str(error)) from error
                return FetchResult(
                    status=response.status_code,
                    url=str(response.url),
                    headers=dict(response.headers),
                    body=b"".join(chunks),
                    truncated=truncated,
                )

    raise EgressError(f"too many redirects (>{max_redirects})")


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = httpx.URL(url)
    return parts.scheme, parts.host, parts.port


def _authorized(authorizer: Authorizer, url: str) -> bool:
    """Call an authorizer and insist it answered with a real ``True``.

    An authorizer that returns something truthy but not a verdict (an object,
    a decision record, a non-empty string) would sail through a plain
    ``if not authorizer(url)`` and silently disable the gate. Anything that is
    not exactly ``True`` is read as "not authorized".
    """
    verdict: Any = authorizer(url)
    if verdict is True:
        return True
    if verdict is not False:
        logger.error(
            "egress authorizer returned %r rather than a bool, refusing %s",
            type(verdict).__name__,
            parse_target(url),
        )
    return False


def _validated_headers(headers: dict[str, str] | None) -> dict[str, str]:
    request_headers = {str(name): str(value) for name, value in (headers or {}).items()}
    forbidden = sorted(
        name for name in request_headers if name.lower() in FORBIDDEN_REQUEST_HEADERS
    )
    if forbidden:
        raise EgressError(
            "egress requests may not override connection-routing headers: " + ", ".join(forbidden)
        )
    if any(name.lower() == "accept-encoding" for name in request_headers):
        raise EgressError(
            f"egress sets Accept-Encoding itself ({ACCEPT_ENCODING}), so that every body it "
            "accepts can be decoded within max_bytes"
        )
    # Reject a name that is not an HTTP token and a value carrying CR, LF, or
    # other control bytes. The HTTP client rejects these too, but that is a
    # property of the transport, and it would quietly stop being true under a
    # client swap. Request splitting should fail on this rule.
    for name, value in request_headers.items():
        if not _HEADER_NAME_PATTERN.fullmatch(name):
            raise EgressError(f"invalid header name: {name!r}")
        if not _HEADER_VALUE_PATTERN.fullmatch(value):
            raise EgressError(f"invalid characters in the {name} header value")
    return request_headers
