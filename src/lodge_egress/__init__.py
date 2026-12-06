"""SSRF-safe outbound HTTP for servers that fetch URLs other people name.

:func:`fetch` takes an ``authorizer`` (your policy) and enforces, on every
redirect hop, that the request goes only where the authorizer allowed and only
to a public address. The address is checked when the connection is made, before
anything is sent, and the address checked is the one dialled.
:class:`GuardedTransport` and :class:`AsyncGuardedTransport` bring the same
address check to an httpx client some other library builds.
:mod:`lodge_egress.public` covers the common "any public host" policy.
"""

from lodge_egress._guard import (
    ALLOWED_METHODS,
    ALLOWED_SCHEMES,
    CROSS_ORIGIN_HEADERS,
    DEFAULT_TIMEOUT_SECONDS,
    FORBIDDEN_REQUEST_HEADERS,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    AsyncGuardedTransport,
    Authorizer,
    EgressError,
    FetchResult,
    GuardedTransport,
    clear_resolution_cache,
    fetch,
    is_blocked_address,
    parse_target,
    require_public_peer,
    reset_connection_pool,
    resolve_addresses,
    resolve_is_public,
)
from lodge_egress.public import (
    UpstreamStatusError,
    assert_public_http_url,
    fetch_public_url,
    is_public_http_url,
)

__version__ = "0.1.0"

__all__ = [
    "ALLOWED_METHODS",
    "ALLOWED_SCHEMES",
    "CROSS_ORIGIN_HEADERS",
    "DEFAULT_TIMEOUT_SECONDS",
    "FORBIDDEN_REQUEST_HEADERS",
    "MAX_REDIRECTS",
    "MAX_RESPONSE_BYTES",
    "AsyncGuardedTransport",
    "Authorizer",
    "EgressError",
    "FetchResult",
    "GuardedTransport",
    "UpstreamStatusError",
    "assert_public_http_url",
    "clear_resolution_cache",
    "fetch",
    "fetch_public_url",
    "is_blocked_address",
    "is_public_http_url",
    "parse_target",
    "require_public_peer",
    "reset_connection_pool",
    "resolve_addresses",
    "resolve_is_public",
]
