"""Fetch a URL a user typed, refusing anything that reaches the private network.

Run: python examples/fetch_user_url.py https://www.python.org/
     python examples/fetch_user_url.py http://169.254.169.254/latest/meta-data/
"""

from __future__ import annotations

import sys

import httpx

import lodge_egress

# A policy of your own: only these hosts, and every redirect hop is checked
# against it again. The private-network check runs at connect time on top of
# whatever the authorizer says, so a listed host that resolves inward, like
# the metadata address below, is still refused.
ALLOWED_HOSTS = {"www.python.org", "docs.python.org", "169.254.169.254"}


def authorizer(url: str) -> bool:
    return lodge_egress.parse_target(url) in ALLOWED_HOSTS


def main(url: str) -> int:
    try:
        result = lodge_egress.fetch(url, authorizer=authorizer, max_bytes=256 * 1024)
    except lodge_egress.EgressError as exc:
        print(f"refused: {exc}")
        return 1
    except httpx.HTTPError as exc:
        print(f"failed: {exc}")
        return 1
    note = " (truncated)" if result.truncated else ""
    print(f"{result.status} {result.url}: {len(result.body)} bytes{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "https://www.python.org/"))
