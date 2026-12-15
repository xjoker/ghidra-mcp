# Built for linux/amd64 (primary) and linux/arm64 from this one file. BuildKit sets
# TARGETARCH (amd64 or arm64); the stage names below that end in -amd64 or -arm64
# are picked with it, and only the stages the chosen architecture needs are built.
ARG TARGETARCH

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

# Ghidra 12.2 ships native binaries for linux_x86_64 only (the decompiler, sleigh, lzfse and the
# GNU demanglers under os/linux_x86_64). The amd64 image uses them as shipped. For arm64 they are
# compiled from the sources bundled in the same install with its own Gradle native build, then
# copied to os/linux_arm_64, where Ghidra looks for them on aarch64. Gradle comes from the
# distribution URL in the install's wrapper; the wrapper checks the SHA-256 pinned here, which is
# the published checksum of gradle-9.8.0-bin.zip. The compiler packages are not pinned: what this
# stage produces is built from the sha256-verified Ghidra sources, and the stage is not shipped.
FROM ghidra AS natives-amd64

RUN mkdir /natives

FROM ghidra AS natives-arm64

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC

ARG GRADLE_SHA256=bafd5ce9cfaea0fbccfdc8439a1ac42fbd4cd9c89dc9a988228d8a2639a58e6c

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates g++ make openjdk-25-jdk-headless \
    && rm -rf /var/lib/apt/lists/*
RUN printf 'distributionSha256Sum=%s\n' "$GRADLE_SHA256" >> /opt/ghidra/support/gradle/gradle-wrapper.properties \
    && for module in Ghidra/Features/Decompiler Ghidra/Features/FileFormats GPL/DemanglerGnu; do \
        (cd "/opt/ghidra/$module" && /opt/ghidra/support/gradle/gradlew --no-daemon -p . buildNatives) \
        && mkdir -p "/natives/$module/os" \
        && cp -a "/opt/ghidra/$module/build/os/linux_arm_64" "/natives/$module/os/" \
        || exit 1; \
    done \
    && for binary in Ghidra/Features/Decompiler/os/linux_arm_64/decompile \
        Ghidra/Features/Decompiler/os/linux_arm_64/sleigh \
        Ghidra/Features/FileFormats/os/linux_arm_64/lzfse \
        GPL/DemanglerGnu/os/linux_arm_64/demangler_gnu_v2_41; do \
        readelf -h "/natives/$binary" | grep -q 'Machine:.*AArch64' || exit 1; \
    done

FROM natives-${TARGETARCH} AS natives

# Only swift-demangle and libswiftCore.so are kept; the rest of the 1 GB toolchain stays in these
# stages. They start from the ghidra stage, which already has curl and ca-certificates, so they need
# no package installs. The download resumes and retries like the Ghidra one and is checked against
# a pinned sha256. The aarch64 tarball's detached signature was also checked against the swift.org
# release keys when the pin was taken (primary key 52BB 7E3D E28A 71BE 22EC 05FF EF80 A866 B47A 981F);
# the sha256 below is what the build enforces.
FROM ghidra AS swift-amd64

ARG SWIFT_VERSION=6.4.3
ARG SWIFT_URL=https://download.swift.org/swift-6.4.3-release/ubuntu2404/swift-6.4.3-RELEASE/swift-6.4.3-RELEASE-ubuntu24.04.tar.gz
ARG SWIFT_SHA256=9456e95bcbf73849dde44c90e94c6e4f747f72b35f70891eb7ea8562a2aea202

RUN curl -fsSL --continue-at - --retry 5 --retry-all-errors --retry-max-time 900 \
        "$SWIFT_URL" -o /tmp/swift.tar.gz \
    && echo "$SWIFT_SHA256  /tmp/swift.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/swift \
    && tar -xzf /tmp/swift.tar.gz -C /opt/swift --strip-components=1 \
        "swift-${SWIFT_VERSION}-RELEASE-ubuntu24.04/usr/bin/swift-demangle" \
        "swift-${SWIFT_VERSION}-RELEASE-ubuntu24.04/usr/lib/swift/linux/libswiftCore.so" \
    && rm /tmp/swift.tar.gz

FROM ghidra AS swift-arm64

ARG SWIFT_VERSION=6.4.3
ARG SWIFT_URL=https://download.swift.org/swift-6.4.3-release/ubuntu2404-aarch64/swift-6.4.3-RELEASE/swift-6.4.3-RELEASE-ubuntu24.04-aarch64.tar.gz
ARG SWIFT_SHA256=759306b7f7375e1b944c914cfebb2c164229da60dbd70430e4455d9b82186906

RUN curl -fsSL --continue-at - --retry 5 --retry-all-errors --retry-max-time 900 \
        "$SWIFT_URL" -o /tmp/swift.tar.gz \
    && echo "$SWIFT_SHA256  /tmp/swift.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/swift \
    && tar -xzf /tmp/swift.tar.gz -C /opt/swift --strip-components=1 \
        "swift-${SWIFT_VERSION}-RELEASE-ubuntu24.04-aarch64/usr/bin/swift-demangle" \
        "swift-${SWIFT_VERSION}-RELEASE-ubuntu24.04-aarch64/usr/lib/swift/linux/libswiftCore.so" \
    && rm /tmp/swift.tar.gz

FROM swift-${TARGETARCH} AS swift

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
COPY tools/uv-requirements.txt ./tools/uv-requirements.txt
COPY src ./src
RUN pip install --no-cache-dir --retries 5 --timeout 60 --require-hashes -r tools/uv-requirements.txt \
    && uv export --locked --no-dev --no-emit-project --output-file requirements.txt \
    && uv build --wheel --out-dir /dist \
    && pip wheel --no-cache-dir --retries 5 --timeout 60 --wheel-dir /wheels -r requirements.txt

FROM ubuntu:24.04@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90 AS runtime

# Ghidra 12.2 requires JDK 25 (LTS); do not downgrade to JDK 21.
# Ubuntu names the JVM directory java-25-openjdk-<amd64|arm64>, the same as TARGETARCH.
# JPype 1.8.0/1.8.1 triggers "AttributeError: Java slot is null" under PyGhidra (jpype#1637 /
# ghidra#10466) and is excluded in pyproject.toml / uv.lock in favor of jpype1==1.7.1.
ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    PYTHONUNBUFFERED=1 \
    GHIDRA_INSTALL_DIR=/opt/ghidra \
    GHIDRA_SWIFT_DEMANGLER=/opt/swift/usr/bin/swift-demangle \
    JAVA_HOME=/usr/lib/jvm/java-25-openjdk-${TARGETARCH} \
    JAVA_HOME_OVERRIDE=/usr/lib/jvm/java-25-openjdk-${TARGETARCH} \
    GHIDRA_MCP_HOST=0.0.0.0 \
    GHIDRA_MCP_PORT=8765 \
    GHIDRA_MCP_STORAGE_ROOT=/data/projects \
    GHIDRA_MCP_INPUT_ROOT=/data/input \
    PATH=/opt/venv/bin:$PATH

# Runtime apt pins: only the packages the server actually executes are pinned,
# to exact versions resolved from noble-updates/noble-security for the base image
# digest above. python3.12 pins python3.12-minimal and libpython3.12-stdlib through
# its exact (=) dependencies; python3 and python3-venv are unversioned metapackages
# that provide the python3 command and accept the pinned interpreter. Other runtime
# libraries (for example OpenJDK's dependencies) are not pinned. The build stages
# are not pinned because what they produce is verified or rebuilt from pinned
# inputs (Ghidra by sha256, the Swift toolchains by sha256, Python wheels by
# the hashes in uv.lock; the ghidra-patch stage's JDK only compiles the patch jar
# from docker/ghidra-patch and is not shipped). Ubuntu only indexes the newest
# version per pocket, so a pin stops resolving when Ubuntu ships an update; the
# scheduled .github/workflows/apt-pin-check.yml run turns red when that happens.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openjdk-25-jre-headless=25.0.5.1+2-1~24.04.1 python3 python3-venv python3.12=3.12.3-1ubuntu0.18 python3.12-venv=3.12.3-1ubuntu0.18 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ghidra-mcp \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin ghidra-mcp \
    && python3 -m venv /opt/venv

COPY --from=ghidra /opt/ghidra /opt/ghidra
COPY --from=natives /natives/ /opt/ghidra/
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
ENV GHIDRA_MCP_GIT_COMMIT=$GIT_COMMIT \
    MALLOC_ARENA_MAX=4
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
