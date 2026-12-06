# Releasing lodge-egress

Releases go to PyPI through trusted publishing. No API token is stored
anywhere.

## One-time setup

1. On PyPI, add a trusted publisher (Account, Publishing): project
   `lodge-egress`, owner `lodge-data`, repository `lodge-egress`, workflow `publish.yml`,
   environment `pypi`.
2. In the GitHub repository settings, create the environment `pypi` and add a
   required reviewer, so every upload waits for an explicit approval.
3. Turn on private vulnerability reporting (Security, Advisories), which
   `SECURITY.md` points to.

## Each release

1. Bump `version` in `pyproject.toml` and `__version__` in
   `src/lodge_egress/__init__.py` together, and move the `Unreleased` entry in
   `CHANGELOG.md` under the new version with its date.
2. Merge to `main` once `ci` is green.
3. Publish a GitHub release tagged `v<version>` and approve the `pypi`
   deployment. The `publish` workflow builds the sdist and wheel, checks that
   the tag matches the version, and uploads both.
4. Check it from a clean environment:

   ```bash
   uv run --no-project --with lodge-egress python -c "import lodge_egress; print(lodge_egress.__version__)"
   ```

Any change to what is refused changes behaviour for existing users. Say so in the changelog entry, under its own heading.
