from __future__ import annotations

from collections.abc import Iterator

import pytest

from lodge_egress import clear_resolution_cache, reset_connection_pool


@pytest.fixture(autouse=True)
def _isolate_process_state() -> Iterator[None]:
    """Resolution verdicts and the pool are process-global, so reset both."""
    clear_resolution_cache()
    reset_connection_pool()
    yield
    clear_resolution_cache()
    reset_connection_pool()
