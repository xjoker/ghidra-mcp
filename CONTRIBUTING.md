# Contributing

Thank you for improving Ghidra MCP. Contributions must be based on public official documentation, observable behavior, and original work created for this repository.

By intentionally submitting a pull request, you confirm that you have the right to submit the material and agree to license the contribution under Apache License 2.0, unless the communication is explicitly marked "Not a Contribution."

## Set up the development environment

Requirements are Python 3.11–3.13, `uv`, Zig for generating ELF fixtures, and Ghidra 12.2+ with JDK 25+ for integration tests.

```bash
uv sync --locked --extra dev
uv run --locked pytest -m 'not integration' -q
uv run --locked ruff check src tests scripts
```

Generate the original ELF fixtures before running real Ghidra tests:

```bash
python scripts/build_fixtures.py
GHIDRA_INSTALL_DIR=/absolute/path/to/ghidra \
  _JAVA_OPTIONS=-Duser.home=/tmp/ghidra-mcp-java-home \
  uv run --locked pytest tests/integration/test_real_ghidra.py -q -s
```

The integration tests under `tests/integration/` are the executable reference for real Ghidra and container behavior.

### Container end-to-end tests on arm64 (Apple Silicon)

amd64 is the primary target, and arm64 is supported with the same Dockerfile. On an Apple Silicon Mac run everything in containers; do not install Ghidra or a JDK on the host. Build the native arm64 image (the first build compiles Ghidra's natives, a few minutes), start it, and point the container end-to-end test at it (generate the fixtures first with `python scripts/build_fixtures.py`):

```bash
docker build --platform linux/arm64 -t ghidra-mcp:arm64 .
TOKEN="$(openssl rand -hex 32)"
docker run -d --name ghidra-mcp-e2e -p 127.0.0.1:8765:8765 \
  -e GHIDRA_MCP_PUBLIC_URL=http://127.0.0.1:8765 -e GHIDRA_MCP_AUTH_TOKEN="$TOKEN" \
  -v "$PWD/tests/fixtures/generated:/data/input:ro" ghidra-mcp:arm64
GHIDRA_MCP_CONTAINER_URL=http://127.0.0.1:8765/mcp GHIDRA_MCP_CONTAINER_TOKEN="$TOKEN" \
  uv run --locked pytest tests/integration/test_container_mcp.py -q
docker rm -f ghidra-mcp-e2e
```

Do not use `--platform linux/amd64` for routine runs on Apple Silicon: it works but is emulated and several times slower; use it only to check the amd64 image. Pull requests that touch the Dockerfile, `docker/`, or dependency pins build both architectures natively in `.github/workflows/container-build.yml`, and release tags do the same in `publish-container.yml`.

## Change requirements

- Add a failing regression test before fixing a behavior bug, then implement the smallest root-cause fix.
- The service is HTTP-only; do not reintroduce stdio. File bytes must never pass through MCP tools: add tools that issue transfer tickets and move bytes over `/files/*`.
- Keep tools task-oriented and bounded. Do not add synonymous batch/bulk tools or GUI-dependent capabilities.
- When a tool changes, update its schema contract, the [tool catalog](https://github.com/xjoker/ghidra-mcp/wiki/Tool-catalog), and relevant tests.
- Preserve configuration precedence: environment variables > `.env` > TOML > defaults. Update `.env.example` and the public documentation when adding configuration.
- Do not commit binary samples, real analysis projects, credentials, private-network addresses, personal paths, or production deployment details.
- Verify implementation decisions against current public official documentation or the installed Ghidra distribution.

## Run checks before opening a pull request

```bash
uv run --locked pytest -m 'not integration' -q
uv run --locked ruff check src tests scripts
git diff --check
```

Changes affecting Ghidra APIs, persistence, containers, or HTTP boundaries also require the corresponding real integration tests. List the commands actually run and their results in the pull request; explicitly identify checks that were not run.

Do not disclose security vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md) instead.
