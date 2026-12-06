FROM ubuntu:24.04@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90 AS ghidra

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC

ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL --continue-at - --retry 5 --retry-all-errors --retry-max-time 300 \
        "$GHIDRA_URL" -o /tmp/ghidra.zip \
    && echo "$GHIDRA_SHA256  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_*_PUBLIC /opt/ghidra \
    && rm /tmp/ghidra.zip

# Ghidra 原生 Swift demangler 每个符号启动一个进程；补丁类改为优先读取分析前一次批量还原的结果。
FROM ghidra AS ghidra-patch

RUN apt-get update \
    && apt-get install -y --no-install-recommends openjdk-25-jdk-headless \
    && rm -rf /var/lib/apt/lists/*
COPY docker/ghidra-patch /tmp/ghidra-patch
RUN find /tmp/ghidra-patch -name '*.java' > /tmp/patch-sources \
    && javac --release 21 -nowarn \
        -cp "$(find /opt/ghidra/Ghidra -name '*.jar' | tr '\n' ':')" \
        -d /tmp/patch-classes @/tmp/patch-sources \
    && mkdir -p /opt/ghidra-patch \
    && jar cf /opt/ghidra-patch/ghidra-mcp-patch.jar -C /tmp/patch-classes .

FROM ubuntu:24.04@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90 AS swift

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC

# Only swift-demangle and libswiftCore.so are kept; the rest of the 1 GB toolchain stays in this stage.
ARG SWIFT_VERSION=6.4.3
ARG SWIFT_URL=https://download.swift.org/swift-6.4.3-release/ubuntu2404/swift-6.4.3-RELEASE/swift-6.4.3-RELEASE-ubuntu24.04.tar.gz
ARG SWIFT_SHA256=9456e95bcbf73849dde44c90e94c6e4f747f72b35f70891eb7ea8562a2aea202

# ADD verifies the pinned digest itself, so this stage needs no package installs.
ADD --checksum=sha256:${SWIFT_SHA256} ${SWIFT_URL} /tmp/swift.tar.gz
RUN mkdir -p /opt/swift \
    && tar -xzf /tmp/swift.tar.gz -C /opt/swift --strip-components=1 \
        "swift-${SWIFT_VERSION}-RELEASE-ubuntu24.04/usr/bin/swift-demangle" \
        "swift-${SWIFT_VERSION}-RELEASE-ubuntu24.04/usr/lib/swift/linux/libswiftCore.so" \
    && rm /tmp/swift.tar.gz

FROM ubuntu:24.04@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90 AS wheels

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC

WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/build-venv
ENV PATH=/opt/build-venv/bin:$PATH
COPY pyproject.toml uv.lock README.md VERSION LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir --retries 5 --timeout 60 uv==0.8.0 \
    && uv export --locked --no-dev --no-emit-project --output-file requirements.txt \
    && uv build --wheel --out-dir /dist \
    && pip wheel --no-cache-dir --retries 5 --timeout 60 --wheel-dir /wheels -r requirements.txt

FROM ubuntu:24.04@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90 AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    PYTHONUNBUFFERED=1 \
    GHIDRA_INSTALL_DIR=/opt/ghidra \
    GHIDRA_SWIFT_DEMANGLER=/opt/swift/usr/bin/swift-demangle \
    JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 \
    JAVA_HOME_OVERRIDE=/usr/lib/jvm/java-25-openjdk-amd64 \
    GHIDRA_MCP_HOST=0.0.0.0 \
    GHIDRA_MCP_PORT=8765 \
    GHIDRA_MCP_STORAGE_ROOT=/data/projects \
    GHIDRA_MCP_INPUT_ROOT=/data/input \
    PATH=/opt/venv/bin:$PATH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openjdk-25-jre-headless python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ghidra-mcp \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin ghidra-mcp \
    && python3 -m venv /opt/venv

COPY --from=ghidra /opt/ghidra /opt/ghidra
COPY --from=swift /opt/swift /opt/swift
COPY --from=ghidra-patch /opt/ghidra-patch/ghidra-mcp-patch.jar /opt/ghidra/Ghidra/patch/
COPY --from=wheels /wheels /tmp/wheels
COPY --from=wheels /dist /tmp/dist
RUN pip install --no-cache-dir --no-index --find-links=/tmp/wheels /tmp/dist/*.whl \
    && rm -rf /tmp/wheels /tmp/dist \
    && mkdir -p /data/projects /data/input /app \
    && chown -R ghidra-mcp:ghidra-mcp /data /app

WORKDIR /app
COPY VERSION /app/VERSION
COPY LICENSE NOTICE /app/

ARG GIT_COMMIT=unknown
ARG VERSION=unknown
ENV GHIDRA_MCP_GIT_COMMIT=$GIT_COMMIT
LABEL org.opencontainers.image.source="https://github.com/xjoker/ghidra-mcp" \
      org.opencontainers.image.revision="$GIT_COMMIT" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.licenses="Apache-2.0"

USER ghidra-mcp
VOLUME ["/data/projects", "/data/input"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python3", "-c", "import os, urllib.request; port = os.environ.get(\"GHIDRA_MCP_PORT\", \"8765\"); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3).read()"]

ENTRYPOINT ["ghidra-mcp"]
