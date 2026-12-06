"""The README's examples compile, and run as written where the network allows.

The fetch examples reach example.com and api.github.com, so they run only with
``LODGE_EGRESS_NETWORK=1`` (CI sets it). Every block is compiled in every run.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
from pathlib import Path

import pytest

README = (Path(__file__).resolve().parent.parent / "README.md").read_text()
BLOCKS = re.findall(r"```python\n(.*?)```", README, flags=re.S)
NETWORK = os.environ.get("LODGE_EGRESS_NETWORK") == "1"


def _needs_network(block: str) -> bool:
    return "fetch(" in block or "fetch_public_url(" in block


@pytest.mark.parametrize("block", BLOCKS, ids=[f"block{i}" for i in range(len(BLOCKS))])
def test_the_example_compiles(block: str) -> None:
    compile(block, "README.md", "exec")


@pytest.mark.parametrize("block", BLOCKS, ids=[f"block{i}" for i in range(len(BLOCKS))])
def test_the_example_runs(block: str) -> None:
    if _needs_network(block) and not NETWORK:
        pytest.skip("set LODGE_EGRESS_NETWORK=1 to run the examples that fetch")
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        exec(compile(block, "README.md", "exec"), {})  # noqa: S102 - our own README

    assert "refused" not in printed.getvalue()
