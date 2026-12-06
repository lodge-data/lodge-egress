# Contributing

Thanks for helping. A few rules keep the library trustworthy.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m pytest
ruff check . && ruff format --check .
mypy
```

CI runs the same lint job, then builds the sdist and wheel and tests the
installed wheel on Python 3.10 to 3.13. The README examples are tests too
(`tests/test_readme.py`), so update both together.

## Rules

- `httpx`, `httpcore` and `anyio` only. A new runtime dependency needs a strong reason in the pull
  request.
- A change to what is refused (addresses, schemes, headers, redirects) comes with a test that fails without it, ideally against a real local server that records what reached it.
- Tests use `example.com` names and local servers only. No test reaches the internet.
- Public behaviour is documented in the README. A change to it updates the
  README and adds a `CHANGELOG.md` entry under `Unreleased`.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## Releases

See [RELEASING.md](RELEASING.md).
