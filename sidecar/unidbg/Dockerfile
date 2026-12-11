# syntax=docker/dockerfile:1.7

# Stage 1: Build shaded unidbg-worker fat JAR
FROM maven:3.9.9-eclipse-temurin-21 AS builder

WORKDIR /build
COPY pom.xml .
RUN mvn -B -q dependency:go-offline

COPY src ./src
RUN mvn -B -DskipTests package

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
