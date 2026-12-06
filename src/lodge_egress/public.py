"""The common policy, "any public host", as ready-made helpers.

Most callers that fetch a user-supplied URL do not have an allowlist. They
need every hop to be a public host and nothing more. These helpers give them
that without each one re-deriving the private-address predicate.
"""

from __future__ import annotations

from typing import Final

import anyio

from lodge_egress._guard import (
    EgressError,
    fetch,
    parse_target,
    resolve_host,
    resolve_is_public,
)

PUBLIC_FETCH_TIMEOUT_SECONDS: Final = 10.0
PUBLIC_FETCH_MAX_BYTES: Final = 5 * 1024 * 1024


class UpstreamStatusError(EgressError):
    """The host answered, and the answer was an error status.

    A subclass, so ``except EgressError`` still catches it. It exists for the
    caller that must tell "the host does not have this thing" apart from "this
    URL was refused".
    """

    def __init__(self, status: int) -> None:
        super().__init__(f"Host returned {status}.")
        self.status = status


def is_public_http_url(url: str) -> bool:
    """Whether ``url`` names an http(s) host whose every address is public."""
    try:
        return resolve_is_public(parse_target(url))
    except EgressError:
        return False


def assert_public_http_url(url: str) -> None:
    """Raise :class:`EgressError` unless ``url`` names a public http(s) host.

    The message says which way it failed: a host that does not resolve, or one
    that resolves to an address that is not public.
    """
    host = parse_target(url)
    resolution = resolve_host(host)
    if resolution == "unresolvable":
        raise EgressError(f"{host} could not be resolved.")
    if resolution == "non_public":
        raise EgressError(f"{host} resolves to a non-public address and will not be fetched.")


def _public_authorizer(url: str) -> bool:
    assert_public_http_url(url)
    return True


async def fetch_public_url(
    url: str,
    *,
    timeout_seconds: float = PUBLIC_FETCH_TIMEOUT_SECONDS,
    max_bytes: int = PUBLIC_FETCH_MAX_BYTES,
    headers: dict[str, str] | None = None,
    reuse_connections: bool = False,
) -> tuple[bytes, str]:
    """Fetch ``url`` if every hop is public, returning ``(body, content_type)``.

    The underlying fetch is synchronous and does real network I/O, so it runs
    on a worker thread rather than blocking the event loop. An error status
    raises :class:`UpstreamStatusError`, and a body over ``max_bytes`` raises
    :class:`EgressError` rather than returning a silently shortened body. A
    host that does not resolve, or resolves to a non-public address, raises
    :class:`EgressError` saying which. Network failures (refused connections,
    timeouts) raise the underlying ``httpx`` exception.
    """
    result = await anyio.to_thread.run_sync(
        lambda: fetch(
            url,
            authorizer=_public_authorizer,
            timeout_seconds=timeout_seconds,
            max_bytes=max_bytes,
            headers=headers,
            reuse_connections=reuse_connections,
        )
    )
    if result.status >= 400:
        raise UpstreamStatusError(result.status)
    if result.truncated:
        raise EgressError(f"Response exceeds the {max_bytes} byte limit.")
    content_type = (result.headers.get("content-type") or "").split(";")[0].strip()
    return result.body, content_type
