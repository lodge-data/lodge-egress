"""Which URLs and addresses the guard accepts at all."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import pytest

import lodge_egress
from lodge_egress import EgressError, _guard


def _resolves_to(*addresses: str) -> Any:
    """Pin DNS so a test asserts on the guard rather than on the network."""
    return patch.object(_guard, "resolve_addresses", return_value=list(addresses))


def test_host_is_extracted_without_port_or_path() -> None:
    assert lodge_egress.parse_target("https://www.example.com:443/a/b") == "www.example.com"


def test_host_is_normalised() -> None:
    # A trailing dot and letter case spell the same host. Neither may make an
    # authorizer see a second, different name.
    assert lodge_egress.parse_target("https://WWW.Example.COM./x") == "www.example.com"


@pytest.mark.parametrize(
    "url",
    ["file:///etc/passwd", "gopher://x/1", "ftp://example.com/f", "data:text/plain,hi"],
)
def test_non_http_schemes_are_rejected(url: str) -> None:
    with pytest.raises(EgressError):
        lodge_egress.parse_target(url)


def test_url_without_host_is_rejected() -> None:
    with pytest.raises(EgressError):
        lodge_egress.parse_target("https:///just/a/path")


def test_url_credentials_are_rejected() -> None:
    with pytest.raises(EgressError, match="credentials"):
        lodge_egress.parse_target("https://user:secret@example.com/private")


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",  # cloud instance metadata: credentials
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "100.64.0.1",  # carrier-grade NAT, shared address space
        "100.100.100.200",  # Alibaba Cloud instance metadata, inside 100.64.0.0/10
        "198.18.0.1",  # benchmarking range
        "192.0.0.8",  # IETF protocol assignments
        "fd00:ec2::254",  # AWS IPv6 instance metadata, unique local
        "ff0e::1",  # global-scope multicast
        "224.0.0.251",  # multicast
        "255.255.255.255",
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:169.254.169.254",  # IPv4-mapped metadata
        "64:ff9b::7f00:1",  # NAT64 of 127.0.0.1
        "64:ff9b::a9fe:a9fe",  # NAT64 of 169.254.169.254
        "2002:7f00:1::",  # 6to4 of 127.0.0.1
        "2001:0:4136:e378:8000:63bf:80ff:fffe",  # Teredo whose client is 127.0.0.1
        "192.0.0.9",  # in 192.0.0.0/24, which older Pythons call global
        "2001:db8::1",  # documentation
        "3fff::1",  # documentation, newer than some Pythons' tables
        "5f00::1",  # SRv6 segment identifiers
        "64:ff9b:1::1",  # local-use NAT64
        "fec0::1",  # deprecated site-local
        "240.0.0.1",  # reserved
        "::7f00:1",  # IPv4-compatible loopback, which is_global misses
        "::a00:1",  # IPv4-compatible 10.0.0.1
        "::ffff:0:7f00:1",  # IPv4-translated loopback
        "4000::1",  # unallocated, outside 2000::/3
        "fe00::1",  # reserved, outside 2000::/3
    ],
)
def test_non_public_addresses_are_refused(address: str) -> None:
    with _resolves_to(address):
        with pytest.raises(EgressError):
            lodge_egress.assert_public_http_url("https://images.example.com/logo.png")
        assert lodge_egress.is_public_http_url("https://images.example.com/logo.png") is False


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"])
def test_a_literal_private_address_is_not_public(address: str) -> None:
    assert lodge_egress.resolve_is_public(address) is False


def test_a_public_name_that_also_resolves_inward_is_refused() -> None:
    # One routable answer and one loopback answer: checking only the first
    # would let it through.
    with _resolves_to("93.184.216.34", "127.0.0.1"):
        with pytest.raises(EgressError):
            lodge_egress.assert_public_http_url("https://images.example.com/logo.png")


def test_mixed_getaddrinfo_answers_are_not_public(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (0, 0, 0, "", ("93.184.216.34", 0)),
            (0, 0, 0, "", ("10.0.0.1", 0)),
        ],
    )
    assert lodge_egress.resolve_is_public("split.example.com") is False


def test_an_unresolvable_host_is_not_public(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: object, **_kw: object) -> None:
        raise socket.gaierror("nope")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert lodge_egress.resolve_is_public("nx.example.com") is False


@pytest.mark.parametrize(
    "url",
    ["file:///etc/passwd", "gopher://internal/", "ftp://internal/logo.png", "not a url"],
)
def test_non_http_and_malformed_urls_are_not_public(url: str) -> None:
    with pytest.raises(EgressError):
        lodge_egress.assert_public_http_url(url)
    assert lodge_egress.is_public_http_url(url) is False


@pytest.mark.parametrize(
    "address",
    [
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
        "::ffff:93.184.216.34",  # IPv4-mapped public address
        "64:ff9b::5db8:d822",  # NAT64 of a public address
    ],
)
def test_public_addresses_are_allowed(address: str) -> None:
    with _resolves_to(address):
        lodge_egress.assert_public_http_url("https://images.example.com/logo.png")
        assert lodge_egress.is_public_http_url("https://images.example.com/logo.png") is True


def test_plain_http_is_allowed() -> None:
    # The scheme is not the risk. The destination is.
    with _resolves_to("93.184.216.34"):
        lodge_egress.assert_public_http_url("http://images.example.com/logo.png")


def test_a_verdict_is_memoised_until_the_cache_is_cleared() -> None:
    with _resolves_to("93.184.216.34") as resolver:
        lodge_egress.resolve_is_public("cached.example.com")
        lodge_egress.resolve_is_public("cached.example.com")
        assert resolver.call_count == 1
        lodge_egress.clear_resolution_cache()
        lodge_egress.resolve_is_public("cached.example.com")
        assert resolver.call_count == 2


@pytest.fixture
def permissive_ipaddress_tables(monkeypatch: pytest.MonkeyPatch) -> None:
    """An ``ipaddress`` whose tables call every IPv6 address global unicast.

    Python's tables have changed between patch releases (3.11.6 calls all of
    6to4 global), so the policy must not lean on them for IPv6.
    """
    for name, value in [
        ("is_global", True),
        ("is_private", False),
        ("is_reserved", False),
        ("is_loopback", False),
        ("is_link_local", False),
        ("is_multicast", False),
        ("is_unspecified", False),
    ]:
        monkeypatch.setattr(ipaddress.IPv6Address, name, property(_constant(value)))


def _constant(value: bool) -> Callable[[object], bool]:
    def read(_self: object) -> bool:
        return value

    return read


@pytest.mark.usefixtures("permissive_ipaddress_tables")
@pytest.mark.parametrize(
    "address",
    [
        "::7f00:1",  # IPv4-compatible loopback, outside 2000::/3
        "4000::1",  # unallocated
        "2002:7f00:1::",  # 6to4 of 127.0.0.1
        "2002:a9fe:a9fe::",  # 6to4 of 169.254.169.254
        "2002:6440:1::",  # 6to4 of 100.64.0.1
    ],
)
def test_ipv6_policy_holds_when_pythons_tables_are_permissive(address: str) -> None:
    assert lodge_egress.is_blocked_address(address) is True


@pytest.mark.usefixtures("permissive_ipaddress_tables")
@pytest.mark.parametrize("address", ["2606:2800:220:1:248:1893:25c8:1946", "2002:5db8:d822::"])
def test_public_ipv6_stays_public_when_pythons_tables_are_permissive(address: str) -> None:
    assert lodge_egress.is_blocked_address(address) is False


def test_resolver_order_is_kept_and_duplicates_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    # getaddrinfo already ordered these for dialling (RFC 6724). A sort would
    # put a dead IPv6 answer ahead of a live IPv4 one and cost a whole timeout.
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (0, 0, 0, "", ("93.184.216.34", 0)),
            (0, 0, 0, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            (0, 0, 0, "", ("93.184.216.34", 0)),
            (0, 0, 0, "", ("1.1.1.1", 0)),
        ],
    )
    assert lodge_egress.resolve_addresses("ordered.example.com") == [
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
        "1.1.1.1",
    ]


@pytest.mark.parametrize(
    ("addresses", "resolution"),
    [
        ((), "unresolvable"),
        (("93.184.216.34", "10.0.0.1"), "non_public"),
        (("93.184.216.34",), "public"),
    ],
)
def test_resolve_host_classifies_the_answer(addresses: tuple[str, ...], resolution: str) -> None:
    with _resolves_to(*addresses):
        assert _guard.resolve_host("classified.example.com") == resolution
        assert lodge_egress.resolve_is_public("classified.example.com") is (resolution == "public")


@pytest.mark.parametrize(
    ("addresses", "message"),
    [
        ((), "could not be resolved"),
        (("10.0.0.1",), "resolves to a non-public address and will not be fetched"),
    ],
)
def test_a_refusal_resolves_the_host_once(addresses: tuple[str, ...], message: str) -> None:
    with _resolves_to(*addresses) as resolver:
        with pytest.raises(EgressError, match=message):
            lodge_egress.assert_public_http_url("https://refused.example.com/")
    assert resolver.call_count == 1


@pytest.fixture
def permissive_tables_for_both_families(monkeypatch: pytest.MonkeyPatch) -> None:
    """``ipaddress`` tables that call every address of either family global."""
    for cls in (ipaddress.IPv4Address, ipaddress.IPv6Address):
        for name, value in [
            ("is_global", True),
            ("is_private", False),
            ("is_reserved", False),
            ("is_loopback", False),
            ("is_link_local", False),
            ("is_multicast", False),
            ("is_unspecified", False),
        ]:
            monkeypatch.setattr(cls, name, property(_constant(value)))


@pytest.mark.usefixtures("permissive_tables_for_both_families")
@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",  # only the IPv4 list catches it once the tables say global
        "169.254.169.254",
        "3fff::1",  # only the IPv6 list catches it: inside 2000::/3
        "2001:db8::1",
    ],
)
def test_each_family_is_checked_against_its_own_ranges(address: str) -> None:
    assert lodge_egress.is_blocked_address(address) is True


@pytest.mark.usefixtures("permissive_tables_for_both_families")
@pytest.mark.parametrize("address", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
def test_public_addresses_stay_public_under_permissive_tables(address: str) -> None:
    assert lodge_egress.is_blocked_address(address) is False
