FROM python:3.12-slim

# Non-loopback --http mode fails closed at startup unless TRIAGE_MCP_AUTH_TOKEN (>= 32 bytes)
# is injected via runtime environment or secret mount.
ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TRIAGE_MCP_HOST=0.0.0.0 \
    TRIAGE_MCP_PORT=8770

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && rm -rf /app/src /app/pyproject.toml /app/README.md \
    && useradd -m -u 10001 triage-mcp \
    && chown -R triage-mcp:triage-mcp /app

USER triage-mcp
EXPOSE 8770

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8770/health', timeout=3)" || exit 1

ENTRYPOINT ["ghidra-triage-mcp", "--http"]
