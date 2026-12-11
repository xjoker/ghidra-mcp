# syntax=docker/dockerfile:1.7

# Stage 0: Build upstream zhkl0228/unidbg directly from GitHub source tarball (cached layer)
FROM maven:3.9.9-eclipse-temurin-21 AS unidbg-upstream

ARG UNIDBG_GIT_REPO=https://github.com/zhkl0228/unidbg
ARG UNIDBG_GIT_REF=5d875ee0c6d4250664a2a01705cf94e76c4c3951

WORKDIR /upstream
RUN curl -fSL --retry 5 --retry-delay 3 --retry-all-errors \
        "${UNIDBG_GIT_REPO}/archive/${UNIDBG_GIT_REF}.tar.gz" -o /tmp/unidbg.tar.gz \
    && tar -xzf /tmp/unidbg.tar.gz --strip-components=1 -C /upstream \
    && rm -f /tmp/unidbg.tar.gz \
    && mvn -B -q help:evaluate -Dexpression=project.version -DforceStdout > /tmp/unidbg.version \
    && mvn -B -DskipTests -Dmaven.javadoc.skip=true \
        -pl unidbg-api,unidbg-android,unidbg-ios,backend/unicorn2,backend/dynarmic -am install

# Stage 1: Build shaded unidbg-worker fat JAR against the upstream GitHub artifacts
FROM maven:3.9.9-eclipse-temurin-21 AS builder

COPY --from=unidbg-upstream /root/.m2/repository /root/.m2/repository
COPY --from=unidbg-upstream /tmp/unidbg.version /tmp/unidbg.version

WORKDIR /build
COPY pom.xml .
COPY src ./src
RUN UNIDBG_VER="$(tr -d '\r\n' < /tmp/unidbg.version)" \
    && mvn -B -DskipTests -Dunidbg.version="${UNIDBG_VER}" package

# Stage 2: Hardened slim JRE 21 + Python 3 runtime with AppCDS warm archive
FROM eclipse-temurin:21-jre-jammy AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 unidbg \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home unidbg \
    && mkdir -p /opt/unidbg /run/unidbg /ipc /files /outbox \
    && chown -R unidbg:unidbg /opt/unidbg /run/unidbg /ipc /outbox

COPY --from=builder /build/target/unidbg-worker.jar /opt/unidbg/unidbg-worker.jar
COPY supervisor.py /opt/unidbg/supervisor.py

RUN chmod 0755 /opt/unidbg/supervisor.py \
    && chown -R unidbg:unidbg /opt/unidbg

# Pre-generate AppCDS shared archive for fast JVM warm restarts
RUN java \
    -Xms256m \
    -Xmx768m \
    -XX:MaxDirectMemorySize=256m \
    -XX:ArchiveClassesAtExit=/opt/unidbg/app.jsa \
    -jar /opt/unidbg/unidbg-worker.jar --dry-run-cds \
    && chown unidbg:unidbg /opt/unidbg/app.jsa

USER unidbg
WORKDIR /opt/unidbg

ENV UNIDBG_WORKER_JAR=/opt/unidbg/unidbg-worker.jar \
    UNIDBG_APP_JSA=/opt/unidbg/app.jsa \
    UNIDBG_OUTBOX_DIR=/outbox \
    MAX_JOBS_PER_JVM=32

ENTRYPOINT ["python3", "/opt/unidbg/supervisor.py"]
