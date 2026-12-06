"""The address is checked when the connection is made, before anything is sent.

These run real local servers that record every connection they accept. A
refused request must leave the server with no connection at all, which is the
difference between refusing to read a private host and refusing to reach it.
"""

from __future__ import annotations

import asyncio
import gzip
import http.server
import ipaddress
import socket
import ssl
import threading
import tracemalloc
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import patch

import httpcore
import httpx
import pytest

import lodge_egress
from lodge_egress import EgressError, UpstreamStatusError, _guard

_REAL_IS_BLOCKED = _guard.is_blocked_address
_REAL_RESOLVE = _guard.resolve_addresses


@dataclass
class Recorded:
    connections: int = 0
    requests: list[tuple[str, str, dict[str, str], bytes]] = field(default_factory=list)


Route = Callable[[http.server.BaseHTTPRequestHandler], None]


class _Server(http.server.ThreadingHTTPServer):
    recorded: Recorded
    routes: dict[str, Route]


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _Server

    def setup(self) -> None:
        super().setup()
        self.server.recorded.connections += 1

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.server.recorded.requests.append((self.command, self.path, headers, body))
        route = self.server.routes.get(self.path)
        if route is not None:
            route(self)
            return
        _reply(self, 200, b"payload", "text/plain; charset=utf-8")

    do_GET = do_POST = do_HEAD = _handle  # noqa: N815 - names fixed by the stdlib

    def log_message(self, *_: object) -> None:
        """The tests assert on recorded state, not on stderr."""


def _reply(
    handler: http.server.BaseHTTPRequestHandler,
    status: int,
    body: bytes = b"",
    content_type: str = "text/plain",
    location: str | None = None,
) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    if location is not None:
        handler.send_header("Location", location)
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(body)


def _serve() -> Iterator[_Server]:
    server = _Server(("127.0.0.1", 0), _Handler)
    server.recorded = Recorded()
    server.routes = {}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def upstream() -> Iterator[_Server]:
    yield from _serve()


@pytest.fixture
def other_upstream() -> Iterator[_Server]:
    yield from _serve()


def _port(server: _Server) -> int:
    return int(server.server_address[1])


def _loopback_is_public(address: str) -> bool:
    try:
        if ipaddress.ip_address(address).is_loopback:
            return False
    except ValueError:
        pass
    return _REAL_IS_BLOCKED(address)


@pytest.fixture
def loopback_is_public() -> Iterator[None]:
    """Let a server on 127.0.0.1 stand in for a public host."""
    with patch.object(_guard, "is_blocked_address", _loopback_is_public):
        yield


def _dns(answers: dict[str, list[str]]) -> Callable[[str], list[str]]:
    def resolve(host: str) -> list[str]:
        if host in answers:
            return answers[host]
        return _REAL_RESOLVE(host)

    return resolve


_REAL_GETADDRINFO = socket.getaddrinfo


def _numeric_only(host: str, *args: object, **kwargs: object) -> object:
    """Fail if a host name, rather than a vetted address, reaches the OS resolver."""
    ipaddress.ip_address(host)
    return _REAL_GETADDRINFO(host, *args, **kwargs)  # type: ignore[arg-type]


def _allow_all(_url: str) -> bool:
    return True


# --- nothing is sent to a private address ---------------------------------------


def test_a_post_body_never_reaches_a_loopback_server(upstream: _Server) -> None:
    with pytest.raises(EgressError, match="not a public address"):
        lodge_egress.fetch(
            f"http://127.0.0.1:{_port(upstream)}/hook",
            authorizer=_allow_all,
            method="POST",
            body=b'{"secret": true}',
            allowed_methods=frozenset({"POST"}),
        )

    assert upstream.recorded.connections == 0
    assert upstream.recorded.requests == []


def test_a_name_that_rebinds_to_loopback_is_never_dialled(upstream: _Server) -> None:
    rebinding = _dns({"rebind.example.com": ["127.0.0.1"]})
    with patch.object(_guard, "resolve_addresses", rebinding):
        with pytest.raises(EgressError, match="rebind.example.com resolves to a non-public"):
            lodge_egress.fetch(
                f"http://rebind.example.com:{_port(upstream)}/",
                authorizer=_allow_all,
            )

    assert upstream.recorded.connections == 0


def test_one_private_answer_among_public_ones_refuses_the_name(upstream: _Server) -> None:
    mixed = _dns({"mixed.example.com": ["93.184.216.34", "127.0.0.1"]})
    with patch.object(_guard, "resolve_addresses", mixed):
        with pytest.raises(EgressError, match="non-public address"):
            lodge_egress.fetch(
                f"http://mixed.example.com:{_port(upstream)}/", authorizer=_allow_all
            )

    assert upstream.recorded.connections == 0


def test_the_cloud_metadata_ranges_are_refused_before_connecting() -> None:
    for address in ("169.254.169.254", "100.100.100.200", "[fd00:ec2::254]"):
        with pytest.raises(EgressError, match="not a public address"):
            lodge_egress.fetch(f"http://{address}/latest/meta-data/", authorizer=_allow_all)


def test_a_name_that_does_not_resolve_is_a_connection_error_not_a_policy_refusal() -> None:
    with patch.object(_guard, "resolve_addresses", _dns({"nx.example.com": []})):
        with pytest.raises(httpx.ConnectError, match="could not be resolved"):
            lodge_egress.fetch("http://nx.example.com/", authorizer=_allow_all)


def test_the_address_dialled_is_the_address_checked(
    upstream: _Server, loopback_is_public: None
) -> None:
    # The name is never handed to another resolver: the transport dials the
    # address it vetted, and the request still names the host.
    with patch.object(_guard, "resolve_addresses", _dns({"site.example.com": ["127.0.0.1"]})):
        with patch("socket.getaddrinfo", side_effect=_numeric_only):
            result = lodge_egress.fetch(
                f"http://site.example.com:{_port(upstream)}/page", authorizer=_allow_all
            )

    assert result.status == 200
    _method, path, headers, _body = upstream.recorded.requests[0]
    assert path == "/page"
    assert headers["host"] == f"site.example.com:{_port(upstream)}"


def test_every_fetch_runs_on_the_guarded_backend() -> None:
    transport = lodge_egress.GuardedTransport()
    try:
        pool = transport._pool
        assert isinstance(pool, httpcore.ConnectionPool)
        assert isinstance(pool._network_backend, _guard._GuardedBackend)
    finally:
        transport.close()

    pooled = _guard._new_transport()
    try:
        assert isinstance(pooled._pool._network_backend, _guard._GuardedBackend)
    finally:
        pooled.close()


def test_unix_sockets_are_refused() -> None:
    with pytest.raises(EgressError, match="unix sockets"):
        _guard._GuardedBackend().connect_unix_socket("/var/run/docker.sock")


# --- the transports on their own --------------------------------------------------


def test_a_client_on_the_guarded_transport_never_reaches_a_loopback_server(
    upstream: _Server,
) -> None:
    # The shape a library-owned client takes: only the transport is Lodge's.
    with httpx.Client(transport=lodge_egress.GuardedTransport()) as client:
        with pytest.raises(EgressError, match="not a public address"):
            client.post(f"http://127.0.0.1:{_port(upstream)}/hook", content=b"secret")

    assert upstream.recorded.connections == 0


def test_an_async_client_on_the_guarded_transport_never_reaches_a_rebinding_name(
    upstream: _Server,
) -> None:
    async def post() -> None:
        async with httpx.AsyncClient(transport=lodge_egress.AsyncGuardedTransport()) as client:
            await client.post(f"http://rebind.example.com:{_port(upstream)}/", content=b"x")

    with patch.object(_guard, "resolve_addresses", _dns({"rebind.example.com": ["127.0.0.1"]})):
        with pytest.raises(EgressError, match=r"non-public address \(127\.0\.0\.1\)"):
            asyncio.run(post())

    assert upstream.recorded.connections == 0


def test_an_async_client_on_the_guarded_transport_reaches_a_public_host(
    upstream: _Server, loopback_is_public: None
) -> None:
    async def get() -> httpx.Response:
        async with httpx.AsyncClient(transport=lodge_egress.AsyncGuardedTransport()) as client:
            return await client.get(f"http://site.example.com:{_port(upstream)}/page")

    with patch.object(_guard, "resolve_addresses", _dns({"site.example.com": ["127.0.0.1"]})):
        with patch("socket.getaddrinfo", side_effect=_numeric_only):
            response = asyncio.run(get())

    assert (response.status_code, response.content) == (200, b"payload")
    assert upstream.recorded.requests[0][2]["host"] == f"site.example.com:{_port(upstream)}"


def test_the_async_transport_runs_on_the_guarded_backend() -> None:
    transport = lodge_egress.AsyncGuardedTransport()
    assert isinstance(transport._pool, httpcore.AsyncConnectionPool)
    assert isinstance(transport._pool._network_backend, _guard._AsyncGuardedBackend)


def test_async_unix_sockets_are_refused() -> None:
    with pytest.raises(EgressError, match="unix sockets"):
        asyncio.run(_guard._AsyncGuardedBackend().connect_unix_socket("/var/run/docker.sock"))


def _closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_a_refused_connection_is_reported_as_a_connection_error(
    loopback_is_public: None,
) -> None:
    with pytest.raises(httpx.ConnectError):
        lodge_egress.fetch(f"http://127.0.0.1:{_closed_port()}/", authorizer=_allow_all)


def test_an_async_refused_connection_is_reported_as_a_connection_error(
    loopback_is_public: None,
) -> None:
    async def get() -> None:
        async with httpx.AsyncClient(transport=lodge_egress.AsyncGuardedTransport()) as client:
            await client.get(f"http://127.0.0.1:{_closed_port()}/")

    with pytest.raises(httpx.ConnectError):
        asyncio.run(get())


def test_verifying_transports_share_one_tls_context() -> None:
    first = lodge_egress.GuardedTransport()
    second = lodge_egress.AsyncGuardedTransport()

    assert isinstance(first._pool, httpcore.ConnectionPool)
    assert first._pool._ssl_context is _guard._default_ssl_context()
    assert second._pool._ssl_context is _guard._default_ssl_context()
    assert first._pool._ssl_context.verify_mode == ssl.CERT_REQUIRED
    first.close()


def test_a_caller_supplied_tls_context_is_used() -> None:
    context = ssl.create_default_context()
    transport = lodge_egress.GuardedTransport(verify=context)

    assert isinstance(transport._pool, httpcore.ConnectionPool)
    assert transport._pool._ssl_context is context
    transport.close()


# Pool state that is not a setting: what the pool holds, and how it dials.
_POOL_RUNTIME_STATE = frozenset(
    {"_connections", "_requests", "_optional_thread_lock", "_network_backend", "_ssl_context"}
)


def _pool_settings(pool: object) -> dict[str, object]:
    return {name: value for name, value in vars(pool).items() if name not in _POOL_RUNTIME_STATE}


@pytest.mark.parametrize("limits", [None, httpx.Limits(max_connections=7, keepalive_expiry=3.0)])
def test_the_guarded_pools_have_the_settings_httpx_would_give_them(
    limits: httpx.Limits | None,
) -> None:
    context = ssl.create_default_context()
    reference_limits = limits if limits is not None else httpx.Limits()
    sync_reference = httpx.HTTPTransport(verify=context, limits=reference_limits, trust_env=False)
    async_reference = httpx.AsyncHTTPTransport(
        verify=context, limits=reference_limits, trust_env=False
    )
    guarded = lodge_egress.GuardedTransport(verify=context, limits=limits)
    async_guarded = lodge_egress.AsyncGuardedTransport(verify=context, limits=limits)

    assert _pool_settings(guarded._pool) == _pool_settings(sync_reference._pool)
    assert _pool_settings(async_guarded._pool) == _pool_settings(async_reference._pool)
    guarded.close()
    sync_reference.close()


def test_an_unverified_transport_gets_the_context_httpx_would_build() -> None:
    reference = httpx.HTTPTransport(verify=False, trust_env=False)
    guarded = lodge_egress.GuardedTransport(verify=False)
    async_guarded = lodge_egress.AsyncGuardedTransport(verify=False)

    for pool in (guarded._pool, async_guarded._pool):
        context = pool._ssl_context
        assert context is not None
        assert context.verify_mode == ssl.CERT_NONE
        assert context.check_hostname is False
        assert reference._pool._ssl_context is not None
        assert context.verify_mode == reference._pool._ssl_context.verify_mode
    guarded.close()
    reference.close()


def test_no_unguarded_pool_is_built_and_left_open(monkeypatch: pytest.MonkeyPatch) -> None:
    # httpx's own constructor would build an unguarded pool. The async one
    # could only be closed by awaiting it, so it must never exist at all.
    built: list[object] = []

    def refuse(self: object, **_kwargs: object) -> None:
        raise AssertionError("httpx built its own, unguarded pool")

    for pool_class in (httpcore.ConnectionPool, httpcore.AsyncConnectionPool):
        original = pool_class.__init__

        def counting(self: object, *args: object, _original: Any = original, **kw: Any) -> None:
            built.append(self)
            _original(self, *args, **kw)

        monkeypatch.setattr(pool_class, "__init__", counting)
    monkeypatch.setattr(httpx.HTTPTransport, "__init__", refuse)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "__init__", refuse)

    sync_transport = lodge_egress.GuardedTransport()
    async_transport = lodge_egress.AsyncGuardedTransport()

    assert built == [sync_transport._pool, async_transport._pool]
    sync_transport.close()
    asyncio.run(async_transport.aclose())


# --- dial order -------------------------------------------------------------------


@dataclass
class _DialCall:
    address: str
    port: int
    timeout: float | None
    local_address: str | None
    socket_options: object


class _ScriptedInner:
    """Stands in for the real network backend: fails the addresses it is told to."""

    def __init__(self, failures: dict[str, Exception]) -> None:
        self.failures = failures
        self.calls: list[_DialCall] = []
        self.stream = object()

    def connect_tcp(
        self,
        address: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> object:
        self.calls.append(_DialCall(address, port, timeout, local_address, socket_options))
        failure = self.failures.get(address)
        if failure is not None:
            raise failure
        return self.stream


class _AsyncScriptedInner(_ScriptedInner):
    async def connect_tcp(
        self,
        address: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> object:
        return super().connect_tcp(address, port, timeout, local_address, socket_options)


# Public addresses whose string sort is the reverse of the resolver's order, so
# a sort would dial the wrong one first.
_RESOLVER_ORDER = ["9.9.9.9", "2606:4700:4700::1111", "1.1.1.1"]
_DIAL_KWARGS: dict[str, Any] = {
    "timeout": 2.5,
    "local_address": "0.0.0.0",
    "socket_options": [(1, 2, 3)],
}


def _dial(inner: _ScriptedInner, *, is_async: bool) -> object:
    with patch.object(_guard, "resolve_addresses", _dns({"multi.example.com": _RESOLVER_ORDER})):
        if is_async:
            backend = _guard._AsyncGuardedBackend()
            backend._inner = inner  # type: ignore[assignment]
            return asyncio.run(backend.connect_tcp("multi.example.com", 443, **_DIAL_KWARGS))
        sync_backend = _guard._GuardedBackend()
        sync_backend._inner = inner  # type: ignore[assignment]
        return sync_backend.connect_tcp("multi.example.com", 443, **_DIAL_KWARGS)


@pytest.mark.parametrize("is_async", [False, True])
def test_the_first_resolver_answer_is_dialled_first(is_async: bool) -> None:
    inner = (_AsyncScriptedInner if is_async else _ScriptedInner)({})

    assert _dial(inner, is_async=is_async) is inner.stream
    assert inner.calls == [_DialCall("9.9.9.9", 443, 2.5, "0.0.0.0", [(1, 2, 3)])]


@pytest.mark.parametrize("is_async", [False, True])
def test_a_dead_address_falls_through_to_the_next_in_resolver_order(is_async: bool) -> None:
    inner = (_AsyncScriptedInner if is_async else _ScriptedInner)(
        {
            "9.9.9.9": httpcore.ConnectTimeout("dead"),
            "2606:4700:4700::1111": httpcore.ConnectError("refused"),
        }
    )

    assert _dial(inner, is_async=is_async) is inner.stream
    assert [call.address for call in inner.calls] == _RESOLVER_ORDER
    assert all(call.timeout == 2.5 for call in inner.calls)


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("error", [httpcore.ConnectError, httpcore.ConnectTimeout])
def test_when_every_address_fails_the_last_failure_is_raised(
    is_async: bool, error: type[Exception]
) -> None:
    last = error("last address")
    inner = (_AsyncScriptedInner if is_async else _ScriptedInner)(
        {
            "9.9.9.9": error("first address"),
            "2606:4700:4700::1111": error("second address"),
            "1.1.1.1": last,
        }
    )

    with pytest.raises(error) as caught:
        _dial(inner, is_async=is_async)

    assert caught.value is last
    assert [call.address for call in inner.calls] == _RESOLVER_ORDER


@pytest.mark.parametrize("is_async", [False, True])
def test_a_failure_that_is_not_a_connection_failure_is_not_retried(is_async: bool) -> None:
    inner = (_AsyncScriptedInner if is_async else _ScriptedInner)(
        {"9.9.9.9": httpcore.ReadError("not a dial failure")}
    )

    with pytest.raises(httpcore.ReadError):
        _dial(inner, is_async=is_async)

    assert [call.address for call in inner.calls] == ["9.9.9.9"]


def test_a_real_refused_address_falls_through_to_a_listening_one(
    upstream: _Server, loopback_is_public: None
) -> None:
    # The server listens on 127.0.0.1 only, so ::1 refuses (or is unavailable)
    # at once and the fetch must reach the server on the next answer.
    answers = {"two.example.com": ["::1", "127.0.0.1"]}
    with patch.object(_guard, "resolve_addresses", _dns(answers)):
        result = lodge_egress.fetch(
            f"http://two.example.com:{_port(upstream)}/page", authorizer=_allow_all
        )

    assert result.status == 200
    assert upstream.recorded.connections == 1


# --- headers on redirects -------------------------------------------------------


def test_credentials_do_not_follow_a_redirect_to_another_origin(
    upstream: _Server, other_upstream: _Server, loopback_is_public: None
) -> None:
    target = f"http://127.0.0.1:{_port(other_upstream)}/landing"
    upstream.routes["/start"] = lambda h: _reply(h, 302, location=target)

    lodge_egress.fetch(
        f"http://127.0.0.1:{_port(upstream)}/start",
        authorizer=_allow_all,
        headers={
            "Authorization": "Bearer example-token",
            "Cookie": "session=example",
            "X-Api-Key": "example-key",
            "Accept": "application/json",
            "User-Agent": "example-agent/1.0",
        },
    )

    _method, _path, headers, _body = other_upstream.recorded.requests[0]
    assert "authorization" not in headers
    assert "cookie" not in headers
    assert "x-api-key" not in headers
    assert headers["accept"] == "application/json"
    assert headers["user-agent"] == "example-agent/1.0"


def test_credentials_follow_a_redirect_within_the_same_origin(
    upstream: _Server, loopback_is_public: None
) -> None:
    upstream.routes["/start"] = lambda h: _reply(h, 302, location="/next")

    lodge_egress.fetch(
        f"http://127.0.0.1:{_port(upstream)}/start",
        authorizer=_allow_all,
        headers={"Authorization": "Bearer example-token"},
    )

    assert [request[2].get("authorization") for request in upstream.recorded.requests] == [
        "Bearer example-token",
        "Bearer example-token",
    ]


# --- fetch_public_url -----------------------------------------------------------


def test_fetch_public_url_returns_the_body_and_bare_content_type(
    upstream: _Server, loopback_is_public: None
) -> None:
    body, content_type = asyncio.run(
        lodge_egress.fetch_public_url(f"http://127.0.0.1:{_port(upstream)}/doc")
    )

    assert body == b"payload"
    assert content_type == "text/plain"


def test_fetch_public_url_follows_public_redirects(
    upstream: _Server, other_upstream: _Server, loopback_is_public: None
) -> None:
    target = f"http://127.0.0.1:{_port(other_upstream)}/final"
    upstream.routes["/moved"] = lambda h: _reply(h, 301, location=target)

    body, _content_type = asyncio.run(
        lodge_egress.fetch_public_url(f"http://127.0.0.1:{_port(upstream)}/moved")
    )

    assert body == b"payload"
    assert other_upstream.recorded.requests[0][1] == "/final"


def test_fetch_public_url_raises_the_upstream_status(
    upstream: _Server, loopback_is_public: None
) -> None:
    upstream.routes["/missing"] = lambda h: _reply(h, 404, b"no")

    with pytest.raises(UpstreamStatusError) as caught:
        asyncio.run(lodge_egress.fetch_public_url(f"http://127.0.0.1:{_port(upstream)}/missing"))

    assert caught.value.status == 404
    assert isinstance(caught.value, EgressError)


def test_fetch_public_url_refuses_a_body_over_the_limit(
    upstream: _Server, loopback_is_public: None
) -> None:
    upstream.routes["/big"] = lambda h: _reply(h, 200, b"x" * 2048)

    with pytest.raises(EgressError, match="exceeds the 1024 byte limit"):
        asyncio.run(
            lodge_egress.fetch_public_url(f"http://127.0.0.1:{_port(upstream)}/big", max_bytes=1024)
        )


def test_fetch_public_url_refuses_a_private_host_without_connecting(upstream: _Server) -> None:
    with pytest.raises(EgressError, match="non-public address"):
        asyncio.run(lodge_egress.fetch_public_url(f"http://127.0.0.1:{_port(upstream)}/"))

    assert upstream.recorded.connections == 0


def test_fetch_public_url_says_when_a_host_does_not_resolve() -> None:
    with patch.object(_guard, "resolve_addresses", _dns({"nx.example.com": []})):
        with pytest.raises(EgressError, match="nx.example.com could not be resolved"):
            asyncio.run(lodge_egress.fetch_public_url("https://nx.example.com/"))


def test_fetch_public_url_refuses_a_redirect_into_the_private_network(
    upstream: _Server, loopback_is_public: None
) -> None:
    upstream.routes["/jump"] = lambda h: _reply(
        h, 302, location="http://169.254.169.254/latest/meta-data/"
    )

    with pytest.raises(EgressError, match="169.254.169.254 resolves to a non-public address"):
        asyncio.run(lodge_egress.fetch_public_url(f"http://127.0.0.1:{_port(upstream)}/jump"))


# --- compressed bodies over a real connection -----------------------------------


def test_a_real_gzip_bomb_is_decoded_only_up_to_the_cap(
    upstream: _Server, loopback_is_public: None
) -> None:
    # 64 MiB of zeros, about 64 KiB on the wire. httpx would decode each chunk
    # it reads in full. egress must read it raw and stop decoding at the cap.
    bomb = gzip.compress(b"\0" * (64 * 1024 * 1024), compresslevel=9)

    def serve_bomb(handler: http.server.BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Encoding", "gzip")
        handler.send_header("Content-Length", str(len(bomb)))
        handler.end_headers()
        handler.wfile.write(bomb)

    upstream.routes["/bomb"] = serve_bomb
    tracemalloc.start()
    try:
        result = lodge_egress.fetch(
            f"http://127.0.0.1:{_port(upstream)}/bomb", authorizer=_allow_all, max_bytes=2048
        )
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert (result.body, result.truncated) == (b"\0" * 2048, True)
    # Decoding a whole 64 KiB read would allocate tens of MiB at once.
    assert peak < 8 * 1024 * 1024
    _method, _path, headers, _body = upstream.recorded.requests[0]
    assert headers["accept-encoding"] == "gzip, deflate"


def test_a_real_gzip_body_under_the_cap_arrives_decoded(
    upstream: _Server, loopback_is_public: None
) -> None:
    packed = gzip.compress(b"compressed page")

    def serve_packed(handler: http.server.BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Encoding", "gzip")
        handler.send_header("Content-Length", str(len(packed)))
        handler.end_headers()
        handler.wfile.write(packed)

    upstream.routes["/packed"] = serve_packed
    result = lodge_egress.fetch(f"http://127.0.0.1:{_port(upstream)}/packed", authorizer=_allow_all)

    assert (result.body, result.truncated) == (b"compressed page", False)
