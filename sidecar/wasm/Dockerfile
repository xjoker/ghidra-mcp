# syntax=docker/dockerfile:1.7

FROM python:3.12-slim

ARG PIP_MIRROR_URL=

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        wabt \
        binaryen \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 wasm \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home wasm \
    && mkdir -p /opt/wasm /ipc /files \
    && chown -R 10001:10001 /opt/wasm /ipc /files

WORKDIR /opt/wasm

COPY requirements.txt /opt/wasm/requirements.txt

RUN set -eu; \
    if [ -n "${PIP_MIRROR_URL}" ]; then \
        pip install --no-cache-dir -i "${PIP_MIRROR_URL}" -r /opt/wasm/requirements.txt; \
    else \
        pip install --no-cache-dir -r /opt/wasm/requirements.txt; \
    fi

COPY engine.py worker.py test_engine.py /opt/wasm/

RUN chmod 0755 /opt/wasm/worker.py \
    && chown -R 10001:10001 /opt/wasm

USER 10001:10001

ENV WASM_SOCKET_PATH=/ipc/worker-1.sock \
    WASM_FILES_ROOT=/files

ENTRYPOINT ["python3", "/opt/wasm/worker.py"]
