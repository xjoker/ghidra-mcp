# syntax=docker/dockerfile:1.7

FROM python:3.12-slim-bookworm

ARG PIP_MIRROR_URL=

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 symexec \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home symexec \
    && mkdir -p /opt/symexec /run/symexec \
    && chown -R 10001:10001 /opt/symexec /run/symexec

WORKDIR /opt/symexec

COPY requirements.txt /opt/symexec/requirements.txt

RUN set -eu; \
    if [ -n "${PIP_MIRROR_URL}" ]; then \
        pip install --no-cache-dir -i "${PIP_MIRROR_URL}" -r /opt/symexec/requirements.txt; \
    else \
        pip install --no-cache-dir -r /opt/symexec/requirements.txt; \
    fi

COPY engine.py worker.py test_engine.py /opt/symexec/

RUN chmod 0755 /opt/symexec/worker.py \
    && chown -R 10001:10001 /opt/symexec

USER 10001:10001

ENV SYMEXEC_SOCKET_PATH=/run/symexec/worker-1.sock

ENTRYPOINT ["python3", "/opt/symexec/worker.py"]
