"""Connection reuse may not cost the guard anything.

These use real sockets against local servers, because what they assert is
which TCP connection a request travelled on. The client's source port names
the connection: a repeated port is a reused socket, a new port a fresh one.
"""

from __future__ import annotations

import http.server
import ipaddress
import threading
from collections.abc import Iterator
from unittest.mock import patch

import pytest

import lodge_egress
from lodge_egress import EgressError, _guard

_REAL_IS_BLOCKED = _guard.is_blocked_address


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802 - name fixed by the stdlib
        self.server.source_ports.append(self.client_address[1])  # type: ignore[attr-defined]
        self.server.paths.append(self.path)  # type: ignore[attr-defined]
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"payload"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        """The tests assert on recorded state, not on stderr."""


def _serve() -> Iterator[http.server.ThreadingHTTPServer]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    server.source_ports = []  # type: ignore[attr-defined]
    server.paths = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def upstream_a() -> Iterator[http.server.ThreadingHTTPServer]:
    yield from _serve()


@pytest.fixture
def upstream_b() -> Iterator[http.server.ThreadingHTTPServer]:
    yield from _serve()


@pytest.fixture(autouse=True)
def loopback_is_public() -> Iterator[None]:
    """Let a server on 127.0.0.1 stand in for a public host.

    Only loopback is reinterpreted. Every other blocked range still blocks.
    """
    real = _guard.is_blocked_address

    def not_blocked_on_loopback(address: str) -> bool:
        try:
            if ipaddress.ip_address(address).is_loopback:
                return False
        except ValueError:
            pass
        return real(address)

    with patch.object(_guard, "is_blocked_address", not_blocked_on_loopback):
        yield


def _url(server: http.server.HTTPServer, path: str = "/tile") -> str:
    host, port = server.server_address[0], server.server_address[1]
    return f"http://{host!s}:{port}{path}"


def test_pooling_is_opt_in(upstream_a: http.server.ThreadingHTTPServer) -> None:
    for _ in range(3):
        lodge_egress.fetch(_url(upstream_a), authorizer=lambda _u: True)

    assert _guard._pool is None
    assert len(set(upstream_a.source_ports)) == 3  # type: ignore[attr-defined]


def test_an_opted_in_caller_reuses_one_connection(
    upstream_a: http.server.ThreadingHTTPServer,
) -> None:
    for _ in range(3):
        lodge_egress.fetch(_url(upstream_a), authorizer=lambda _u: True, reuse_connections=True)

    assert len(set(upstream_a.source_ports)) == 1  # type: ignore[attr-defined]


def test_every_pooled_response_is_peer_verified(
    upstream_a: http.server.ThreadingHTTPServer,
) -> None:
    # Verified once at handshake and trusted after would be the unsafe design.
    with patch.object(_guard, "require_public_peer", wraps=_guard.require_public_peer) as verified:
        for _ in range(3):
            lodge_egress.fetch(_url(upstream_a), authorizer=lambda _u: True, reuse_connections=True)

    assert verified.call_count == 3
    assert len(set(upstream_a.source_ports)) == 1  # type: ignore[attr-defined]


def test_one_hosts_connection_never_serves_another(
    upstream_a: http.server.ThreadingHTTPServer,
    upstream_b: http.server.ThreadingHTTPServer,
) -> None:
    lodge_egress.fetch(_url(upstream_a), authorizer=lambda _u: True, reuse_connections=True)
    lodge_egress.fetch(_url(upstream_b), authorizer=lambda _u: True, reuse_connections=True)

    assert len(upstream_a.source_ports) == 1  # type: ignore[attr-defined]
    assert len(upstream_b.source_ports) == 1  # type: ignore[attr-defined]


def test_a_pooled_redirect_is_still_authorized_per_hop(
    upstream_a: http.server.ThreadingHTTPServer,
) -> None:
    seen: list[str] = []

    def authorizer(url: str) -> bool:
        seen.append(url)
        return True

    result = lodge_egress.fetch(
        _url(upstream_a, "/redirect"), authorizer=authorizer, reuse_connections=True
    )

    assert result.status == 200
    assert upstream_a.paths == ["/redirect", "/final"]  # type: ignore[attr-defined]
    assert len(seen) == 2
    assert seen[1].endswith("/final")


def test_a_pooled_redirect_to_an_unauthorized_url_is_refused(
    upstream_a: http.server.ThreadingHTTPServer,
) -> None:
    first = _url(upstream_a, "/redirect")

    with pytest.raises(EgressError):
        lodge_egress.fetch(first, authorizer=lambda url: url == first, reuse_connections=True)


def test_a_client_that_fails_to_construct_leaves_the_pool_closable(
    upstream_a: http.server.ThreadingHTTPServer,
) -> None:
    # A pool stuck above zero in-flight is never observed idle, so retiring it
    # would never close its transport.
    transport = _guard._new_transport()
    closed = patch.object(transport, "close", wraps=transport.close)

    with patch.object(_guard, "_new_transport", return_value=transport), closed as close:
        with patch("httpx.Client", side_effect=RuntimeError("client init failed")):
            with pytest.raises(RuntimeError):
                lodge_egress.fetch(
                    _url(upstream_a), authorizer=lambda _u: True, reuse_connections=True
                )

        assert _guard._pool is not None
        assert _guard._pool.in_flight == 0
        assert close.call_count == 0

        lodge_egress.reset_connection_pool()
        assert close.call_count == 1


def test_no_connection_outlives_the_pools_maximum_age(
    upstream_a: http.server.ThreadingHTTPServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_guard, "_POOL_MAX_AGE_SECONDS", 0.0)

    for _ in range(3):
        lodge_egress.fetch(_url(upstream_a), authorizer=lambda _u: True, reuse_connections=True)

    assert len(set(upstream_a.source_ports)) == 3  # type: ignore[attr-defined]


def test_a_real_loopback_server_is_refused_without_the_test_override(
    upstream_a: http.server.ThreadingHTTPServer,
) -> None:
    # The authorizer said yes, and the transport still refuses to dial it.
    with patch.object(_guard, "is_blocked_address", _REAL_IS_BLOCKED):
        with pytest.raises(EgressError, match="not a public address"):
            lodge_egress.fetch(_url(upstream_a), authorizer=lambda _u: True)
    assert upstream_a.paths == []  # type: ignore[attr-defined]
