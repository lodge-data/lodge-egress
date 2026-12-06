"""What :func:`lodge_egress.fetch` refuses, against a stubbed HTTP client."""

from __future__ import annotations

import gzip
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

import lodge_egress
from lodge_egress import EgressError, _guard


@pytest.fixture
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat every hostname as publicly routable unless a test says otherwise."""
    monkeypatch.setattr(_guard, "resolve_is_public", lambda host: True)


class _FakeNetworkStream:
    def __init__(self, address: str) -> None:
        self._address = address

    def get_extra_info(self, name: str) -> tuple[str, int] | None:
        return (self._address, 443) if name == "server_addr" else None


class _FakeStream:
    def __init__(
        self,
        *,
        status: int,
        url: str,
        headers: dict[str, str] | None = None,
        chunks: list[bytes] | None = None,
        peer_address: str = "93.184.216.34",
    ) -> None:
        self.status_code = status
        self.headers = headers or {}
        self._chunks = chunks or []
        self.url = url
        self.extensions = {"network_stream": _FakeNetworkStream(peer_address)}

    @property
    def is_redirect(self) -> bool:
        return self.status_code in {301, 302, 303, 307, 308}

    @property
    def next_request(self) -> Any:
        loc = self.headers.get("location")
        return type("R", (), {"url": loc})() if loc else None

    def iter_raw(self) -> Iterator[bytes]:
        yield from self._chunks

    def __enter__(self) -> _FakeStream:
        return self

    def __exit__(self, *a: object) -> None:
        return None


def _serve(
    monkeypatch: pytest.MonkeyPatch,
    responses: dict[str, _FakeStream],
    sent: list[dict[str, str]] | None = None,
) -> None:
    class _Client:
        def __init__(self, **_kw: object) -> None:
            pass

        def __enter__(self) -> _Client:
            return self

        def __exit__(self, *a: object) -> None:
            return None

        def stream(
            self, _method: str, url: str, *, headers: dict[str, str], **_kw: object
        ) -> _FakeStream:
            if sent is not None:
                sent.append(dict(headers))
            return responses[url]

    monkeypatch.setattr(httpx, "Client", _Client)


def _forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(**_kw: object) -> None:
        raise AssertionError("no request may reach the network")

    monkeypatch.setattr(httpx, "Client", explode)


@pytest.mark.usefixtures("public_dns")
def test_a_redirect_to_an_unauthorized_host_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(
        monkeypatch,
        {
            "https://good.example.com/r": _FakeStream(
                status=302,
                headers={"location": "https://evil.example.net/x"},
                url="https://good.example.com/r",
            )
        },
    )
    seen: list[str] = []

    def authorizer(url: str) -> bool:
        seen.append(url)
        return lodge_egress.parse_target(url) == "good.example.com"

    with pytest.raises(EgressError, match="redirect to unauthorized host"):
        lodge_egress.fetch("https://good.example.com/r", authorizer=authorizer)

    assert "https://evil.example.net/x" in seen


@pytest.mark.usefixtures("public_dns")
def test_a_redirect_within_an_authorized_host_is_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(
        monkeypatch,
        {
            "https://good.example.com/r": _FakeStream(
                status=302,
                headers={"location": "https://good.example.com/final"},
                url="https://good.example.com/r",
            ),
            "https://good.example.com/final": _FakeStream(
                status=200, chunks=[b"page"], url="https://good.example.com/final"
            ),
        },
    )
    result = lodge_egress.fetch("https://good.example.com/r", authorizer=lambda _u: True)
    assert (result.status, result.body) == (200, b"page")


@pytest.mark.usefixtures("public_dns")
def test_an_unauthorized_first_hop_never_issues_a_request(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_network(monkeypatch)
    with pytest.raises(EgressError, match="not authorized"):
        lodge_egress.fetch("https://good.example.com/r", authorizer=lambda _u: False)


@pytest.mark.usefixtures("public_dns")
@pytest.mark.parametrize("verdict", ["yes", object(), 1, None])
def test_a_truthy_non_bool_verdict_refuses(monkeypatch: pytest.MonkeyPatch, verdict: Any) -> None:
    _forbid_network(monkeypatch)
    with pytest.raises(EgressError, match="not authorized"):
        lodge_egress.fetch("https://good.example.com/r", authorizer=lambda _u: verdict)


@pytest.mark.usefixtures("public_dns")
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_mutating_methods_are_rejected_by_default(
    monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    _forbid_network(monkeypatch)
    with pytest.raises(EgressError, match="read-only"):
        lodge_egress.fetch("https://good.example.com/r", authorizer=lambda _u: True, method=method)


@pytest.mark.usefixtures("public_dns")
def test_a_get_with_a_body_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _forbid_network(monkeypatch)
    with pytest.raises(EgressError, match="may not carry a body"):
        lodge_egress.fetch("https://good.example.com/r", authorizer=lambda _u: True, body=b"x")


@pytest.mark.usefixtures("public_dns")
def test_a_redirected_write_is_refused_rather_than_replayed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _serve(
        monkeypatch,
        {
            "https://good.example.com/hook": _FakeStream(
                status=307,
                headers={"location": "https://good.example.com/elsewhere"},
                url="https://good.example.com/hook",
            )
        },
    )
    with pytest.raises(EgressError, match="not replayed across a redirect"):
        lodge_egress.fetch(
            "https://good.example.com/hook",
            authorizer=lambda _u: True,
            method="POST",
            body=b"{}",
            allowed_methods=frozenset({"POST"}),
        )


@pytest.mark.usefixtures("public_dns")
@pytest.mark.parametrize(
    "headers",
    [
        {"Host": "internal.service"},
        {"Transfer-Encoding": "chunked"},
        {"X-Ok": "a\r\nInjected: 1"},
        {"Bad Name": "v"},
    ],
)
def test_routing_and_malformed_headers_are_rejected(
    monkeypatch: pytest.MonkeyPatch, headers: dict[str, str]
) -> None:
    _forbid_network(monkeypatch)
    with pytest.raises(EgressError, match="header"):
        lodge_egress.fetch(
            "https://good.example.com/r", authorizer=lambda _u: True, headers=headers
        )


@pytest.mark.usefixtures("public_dns")
def test_a_private_connected_peer_is_rejected_after_a_public_dns_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # DNS rebinding: public when checked, metadata service when dialled.
    _serve(
        monkeypatch,
        {
            "https://rebinding.example.com/": _FakeStream(
                status=200,
                chunks=[b"secret"],
                url="https://rebinding.example.com/",
                peer_address="169.254.169.254",
            )
        },
    )
    with pytest.raises(EgressError, match="connected peer"):
        lodge_egress.fetch("https://rebinding.example.com/", authorizer=lambda _u: True)


@pytest.mark.usefixtures("public_dns")
def test_an_oversized_body_is_capped_and_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(
        monkeypatch,
        {
            "https://good.example.com/big": _FakeStream(
                status=200, chunks=[b"x" * 50, b"y" * 50], url="https://good.example.com/big"
            )
        },
    )
    result = lodge_egress.fetch(
        "https://good.example.com/big", authorizer=lambda _u: True, max_bytes=60
    )
    assert result.truncated is True
    assert len(result.body) == 60


@pytest.mark.usefixtures("public_dns")
def test_reading_stops_at_the_first_chunk_past_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    stream = _FakeStream(status=200, url="https://good.example.com/endless")
    read: list[int] = []

    def endless() -> Iterator[bytes]:
        while True:
            read.append(len(read))
            if len(read) > 2:
                raise AssertionError("egress kept reading a body it had already capped")
            yield b"x" * 50

    monkeypatch.setattr(stream, "iter_raw", endless)
    _serve(monkeypatch, {"https://good.example.com/endless": stream})

    result = lodge_egress.fetch(
        "https://good.example.com/endless", authorizer=lambda _u: True, max_bytes=60
    )

    assert (len(result.body), result.truncated, len(read)) == (60, True, 2)


@pytest.mark.usefixtures("public_dns")
def test_a_redirect_loop_ends_rather_than_spinning(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(
        monkeypatch,
        {
            "https://good.example.com/a": _FakeStream(
                status=302,
                headers={"location": "https://good.example.com/a"},
                url="https://good.example.com/a",
            )
        },
    )
    with pytest.raises(EgressError, match="too many redirects"):
        lodge_egress.fetch("https://good.example.com/a", authorizer=lambda _u: True)


@pytest.mark.usefixtures("public_dns")
def test_the_deadline_bounds_a_slow_body(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]

    def drip() -> Iterator[bytes]:
        for _ in range(10):
            clock[0] += 1.0
            yield b"x"

    stream = _FakeStream(status=200, url="https://slow.example.com/")
    monkeypatch.setattr(stream, "iter_raw", drip)
    _serve(monkeypatch, {"https://slow.example.com/": stream})
    monkeypatch.setattr(_guard, "_monotonic", lambda: clock[0])

    with pytest.raises(EgressError, match="took longer than 3"):
        lodge_egress.fetch(
            "https://slow.example.com/", authorizer=lambda _u: True, deadline_seconds=3
        )


def _gzip(data: bytes) -> bytes:
    return gzip.compress(data, compresslevel=9)


@pytest.mark.usefixtures("public_dns")
def test_a_gzip_bomb_is_decoded_only_up_to_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    # 64 MiB of zeros compresses to about 64 KiB. The cap applies to what the
    # caller receives, and decoding stops there instead of expanding it all.
    bomb = _gzip(b"\0" * (64 * 1024 * 1024))
    _serve(
        monkeypatch,
        {
            "https://good.example.com/bomb": _FakeStream(
                status=200,
                headers={"content-encoding": "gzip"},
                chunks=[bomb[i : i + 65536] for i in range(0, len(bomb), 65536)],
                url="https://good.example.com/bomb",
            )
        },
    )
    result = lodge_egress.fetch(
        "https://good.example.com/bomb", authorizer=lambda _u: True, max_bytes=1000
    )
    assert result.truncated is True
    assert result.body == b"\0" * 1000


@pytest.mark.usefixtures("public_dns")
def test_a_compressed_body_that_fits_is_decoded_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    packed = _gzip(b"hello world")
    _serve(
        monkeypatch,
        {
            "https://good.example.com/z": _FakeStream(
                status=200,
                headers={"content-encoding": "gzip"},
                chunks=[packed[:5], packed[5:]],
                url="https://good.example.com/z",
            )
        },
    )
    result = lodge_egress.fetch(
        "https://good.example.com/z", authorizer=lambda _u: True, max_bytes=11
    )
    assert (result.body, result.truncated) == (b"hello world", False)
    # The response's own headers are reported as sent.
    assert result.headers["content-encoding"] == "gzip"


@pytest.mark.usefixtures("public_dns")
def test_an_unoffered_encoding_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(
        monkeypatch,
        {
            "https://good.example.com/br": _FakeStream(
                status=200,
                headers={"content-encoding": "br"},
                chunks=[b"\x8b\x02\x80"],
                url="https://good.example.com/br",
            )
        },
    )
    with pytest.raises(EgressError, match="Content-Encoding 'br'"):
        lodge_egress.fetch("https://good.example.com/br", authorizer=lambda _u: True)


@pytest.mark.usefixtures("public_dns")
def test_a_corrupt_compressed_body_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(
        monkeypatch,
        {
            "https://good.example.com/bad": _FakeStream(
                status=200,
                headers={"content-encoding": "gzip"},
                chunks=[b"not gzip at all"],
                url="https://good.example.com/bad",
            )
        },
    )
    with pytest.raises(EgressError, match="gzip response body is corrupt"):
        lodge_egress.fetch("https://good.example.com/bad", authorizer=lambda _u: True)


@pytest.mark.usefixtures("public_dns")
def test_every_hop_offers_only_the_bounded_encodings(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, str]] = []
    _serve(
        monkeypatch,
        {
            "https://good.example.com/r": _FakeStream(
                status=302,
                headers={"location": "https://other.example.org/final"},
                url="https://good.example.com/r",
            ),
            "https://other.example.org/final": _FakeStream(
                status=200, chunks=[b"ok"], url="https://other.example.org/final"
            ),
        },
        sent,
    )
    lodge_egress.fetch("https://good.example.com/r", authorizer=lambda _u: True)
    assert [hop["Accept-Encoding"] for hop in sent] == ["gzip, deflate", "gzip, deflate"]


@pytest.mark.parametrize("name", ["Accept-Encoding", "accept-encoding"])
def test_a_caller_accept_encoding_is_refused(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _forbid_network(monkeypatch)
    with pytest.raises(EgressError, match="egress sets Accept-Encoding itself"):
        lodge_egress.fetch(
            "https://good.example.com/", authorizer=lambda _u: True, headers={name: "br"}
        )


def test_accept_encoding_is_no_longer_a_caller_header() -> None:
    assert "accept-encoding" not in lodge_egress.CROSS_ORIGIN_HEADERS


def test_a_negative_max_bytes_is_refused_before_any_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_network(monkeypatch)

    with pytest.raises(EgressError, match="max_bytes must be zero or more"):
        lodge_egress.fetch("https://good.example.com/", authorizer=lambda _u: True, max_bytes=-1)


@pytest.mark.usefixtures("public_dns")
def test_a_gzip_body_cut_short_is_refused_not_returned_whole(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    whole = gzip.compress(b"a complete document " * 50)
    _serve(
        monkeypatch,
        {
            "https://good.example.com/cut": _FakeStream(
                status=200,
                headers={"content-encoding": "gzip"},
                chunks=[whole[:40]],
                url="https://good.example.com/cut",
            )
        },
    )

    with pytest.raises(EgressError, match="ends before its stream does"):
        lodge_egress.fetch("https://good.example.com/cut", authorizer=lambda _u: True)


def test_the_default_tls_context_ignores_ca_settings_in_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    bundle = tmp_path / "not-a-ca-bundle.pem"
    bundle.write_text("this is not a certificate\n")
    monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
    _guard._default_ssl_context.cache_clear()
    try:
        context = _guard._default_ssl_context()
    finally:
        _guard._default_ssl_context.cache_clear()

    assert context.cert_store_stats()["x509_ca"] > 0
