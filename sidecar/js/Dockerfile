# syntax=docker/dockerfile:1.7

FROM node:22-slim

ARG NPM_REGISTRY=

ENV NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false

RUN groupadd --gid 10001 js \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home js \
    && mkdir -p /opt/js /ipc /files \
    && chown -R 10001:10001 /opt/js /ipc /files

WORKDIR /opt/js

COPY package.json /opt/js/package.json

RUN set -eu; \
    if [ -n "${NPM_REGISTRY}" ]; then \
        npm install --omit=dev --ignore-scripts --no-audit --no-fund --registry="${NPM_REGISTRY}"; \
    else \
        npm install --omit=dev --ignore-scripts --no-audit --no-fund; \
    fi \
    && npm cache clean --force

COPY simplify.mjs engine.mjs worker.mjs test_engine.mjs /opt/js/

RUN chmod 0755 /opt/js/worker.mjs \
    && chown -R 10001:10001 /opt/js

USER 10001:10001

ENV JS_SOCKET_PATH=/ipc/worker-1.sock \
    JS_FILES_ROOT=/files

ENTRYPOINT ["node", "/opt/js/worker.mjs"]
