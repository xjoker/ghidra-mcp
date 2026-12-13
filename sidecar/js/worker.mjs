#!/usr/bin/env node
/**
 * Hardened HTTP/1.1-over-Unix-Domain-Socket worker server for the JS/JSVMP
 * analysis sidecar.
 *
 * Mirrors `sidecar/wasm/worker.py`:
 * - Listens on `JS_SOCKET_PATH` (default `/ipc/worker-1.sock`) with mode 0666.
 * - `GET /health` -> engine readiness JSON.
 * - `POST /run` -> dispatches `action` with flat or nested `payload`/`args`
 *   inside a hard-timeout forked child process (`SIGKILL` on overrun).
 * - Clean `SIGTERM`/`SIGINT` shutdown and socket cleanup.
 */

import { fork } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_TIMEOUT_MS,
  JsInputError,
  MAX_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  dispatchAction,
  engineHealth,
  makeResponse,
} from "./engine.mjs";

export const DEFAULT_SOCKET_PATH = "/ipc/worker-1.sock";
export const MAX_BODY_BYTES = 64 * 1024 * 1024; // 64 MiB

const __filename = fileURLToPath(import.meta.url);

function log(msg) {
  const ts = new Date().toISOString();
  process.stdout.write(`[${ts}] [js-worker] ${msg}\n`);
}

function resolveSocketPath(explicit) {
  if (explicit && String(explicit).trim()) {
    return String(explicit).trim();
  }
  const envSock = (process.env.JS_SOCKET_PATH || "").trim();
  return envSock || DEFAULT_SOCKET_PATH;
}

function clampTimeoutMs(raw) {
  if (raw === undefined || raw === null) return DEFAULT_TIMEOUT_MS;
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_TIMEOUT_MS;
  return Math.max(MIN_TIMEOUT_MS, Math.min(Math.trunc(n), MAX_TIMEOUT_MS));
}

// ---------------------------------------------------------------------------
// Child-process execution path (`--child`)
// ---------------------------------------------------------------------------

async function runChildWorkerMode() {
  process.once("message", async (msg) => {
    try {
      const { action, payload } = msg || {};
      const result = await dispatchAction(action, payload);
      if (typeof process.send === "function") {
        process.send({ kind: "ok", data: result }, () => process.exit(0));
      } else {
        process.exit(0);
      }
    } catch (err) {
      const isInput = err instanceof JsInputError || err?.name === "JsInputError";
      const message = err instanceof Error ? err.message : String(err);
      const reply = isInput
        ? { kind: "input_error", data: message }
        : {
            kind: "internal_error",
            data: `${err?.name || "Error"}: ${message}`,
          };
      if (typeof process.send === "function") {
        process.send(reply, () => process.exit(0));
      } else {
        process.exit(1);
      }
    }
  });
}

// ---------------------------------------------------------------------------
// Parent-side hard-timeout child runner
// ---------------------------------------------------------------------------

const activeChildren = new Set();

export function executeWithHardTimeout(action, payload) {
  const timeoutMs = clampTimeoutMs(payload?.timeout_ms);
  const wallLimitMs = timeoutMs + 1500;

  return new Promise((resolve) => {
    let settled = false;
    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      activeChildren.delete(child);
      resolve(outcome);
    };

    const child = fork(__filename, ["--child"], {
      stdio: ["ignore", "pipe", "pipe", "ipc"],
      env: { ...process.env, JS_WORKER_CHILD: "1" },
    });
    activeChildren.add(child);

    // Drain child stdout/stderr silently so pipes never stall
    child.stdout?.resume();
    child.stderr?.resume();

    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore if already dead
      }
      finish({ kind: "timeout", data: timeoutMs });
    }, wallLimitMs);

    child.once("message", (reply) => {
      finish(reply || { kind: "internal_error", data: "empty child reply" });
    });

    child.once("error", (err) => {
      finish({
        kind: "internal_error",
        data: `worker child spawn error: ${err.message}`,
      });
    });

    child.once("exit", (code, signal) => {
      if (!settled) {
        finish({
          kind: "internal_error",
          data: `worker child exited unexpectedly (code=${code}, signal=${signal})`,
        });
      }
    });

    try {
      child.send({ action, payload });
    } catch (err) {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      finish({
        kind: "internal_error",
        data: `failed to send job to child: ${err.message}`,
      });
    }
  });
}

// ---------------------------------------------------------------------------
// HTTP/1.1 Request Handling
// ---------------------------------------------------------------------------

function sendJson(res, statusCode, payload) {
  const raw = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(raw.length),
    Connection: "close",
  });
  res.end(raw);
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const contentLenHdr = req.headers["content-length"];
    if (contentLenHdr !== undefined) {
      const parsedLen = Number(contentLenHdr);
      if (
        !Number.isInteger(parsedLen) ||
        !/^\d+$/.test(String(contentLenHdr).trim())
      ) {
        const err = new Error("invalid Content-Length header");
        err.httpStatus = 400;
        err.statusCode = "invalid_request";
        reject(err);
        return;
      }
      if (parsedLen > maxBytes) {
        const err = new Error(
          `payload exceeds maximum size of ${maxBytes} bytes`,
        );
        err.httpStatus = 413;
        err.statusCode = "payload_too_large";
        reject(err);
        return;
      }
    }

    const chunks = [];
    let total = 0;
    let failed = false;

    req.on("data", (chunk) => {
      if (failed) return;
      total += chunk.length;
      if (total > maxBytes) {
        failed = true;
        const err = new Error(
          `payload exceeds maximum size of ${maxBytes} bytes`,
        );
        err.httpStatus = 413;
        err.statusCode = "payload_too_large";
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (failed) return;
      resolve(Buffer.concat(chunks));
    });

    req.on("error", (err) => {
      if (failed) return;
      failed = true;
      err.httpStatus = 400;
      err.statusCode = "invalid_request";
      reject(err);
    });
  });
}

export function createWorkerServer({ useChildProcess = true } = {}) {
  return http.createServer(async (req, res) => {
    try {
      const urlPath = (req.url || "/").split("?", 1)[0];

      if (req.method === "GET") {
        if (urlPath === "/health") {
          sendJson(res, 200, engineHealth());
          return;
        }
        sendJson(
          res,
          404,
          makeResponse(false, "not_found", `not found: ${urlPath}`),
        );
        return;
      }

      if (req.method !== "POST") {
        sendJson(
          res,
          405,
          makeResponse(
            false,
            "method_not_allowed",
            `method not allowed: ${req.method}`,
          ),
        );
        return;
      }

      if (urlPath !== "/run") {
        sendJson(
          res,
          404,
          makeResponse(false, "not_found", `not found: ${urlPath}`),
        );
        return;
      }

      let bodyBuf;
      try {
        bodyBuf = await readRequestBody(req, MAX_BODY_BYTES);
      } catch (err) {
        sendJson(
          res,
          err.httpStatus || 400,
          makeResponse(false, err.statusCode || "invalid_request", err.message),
        );
        return;
      }

      let body;
      try {
        body = JSON.parse(bodyBuf.toString("utf8"));
      } catch (err) {
        sendJson(
          res,
          400,
          makeResponse(
            false,
            "invalid_request",
            `invalid JSON payload: ${err.message}`,
          ),
        );
        return;
      }

      if (!body || typeof body !== "object" || Array.isArray(body)) {
        sendJson(
          res,
          400,
          makeResponse(false, "invalid_request", "JSON body must be an object"),
        );
        return;
      }

      const action = body.action;
      if (typeof action !== "string" || !action.trim()) {
        sendJson(
          res,
          400,
          makeResponse(
            false,
            "invalid_request",
            "missing required 'action' field",
          ),
        );
        return;
      }

      // Mirror sidecar/wasm/worker.py: support flat {"action": ..., ...},
      // nested {"action": ..., "payload": {...}}, and nested dict "args".
      const nestedPayload = body.payload;
      const nestedArgsDict =
        nestedPayload === undefined &&
        body.args !== null &&
        typeof body.args === "object" &&
        !Array.isArray(body.args);

      const skipKeys = new Set(["action", "payload"]);
      if (nestedArgsDict) skipKeys.add("args");

      const mergedPayload = {};
      for (const [k, v] of Object.entries(body)) {
        if (!skipKeys.has(k)) mergedPayload[k] = v;
      }

      if (nestedPayload !== undefined && nestedPayload !== null) {
        if (typeof nestedPayload !== "object" || Array.isArray(nestedPayload)) {
          sendJson(
            res,
            400,
            makeResponse(
              false,
              "invalid_request",
              "'payload' must be a JSON object",
            ),
          );
          return;
        }
        Object.assign(mergedPayload, nestedPayload);
      } else if (nestedArgsDict) {
        Object.assign(mergedPayload, body.args);
      }

      const started = performance.now();
      let outcome;
      if (useChildProcess) {
        outcome = await executeWithHardTimeout(action.trim(), mergedPayload);
      } else {
        try {
          const data = await dispatchAction(action.trim(), mergedPayload);
          outcome = { kind: "ok", data };
        } catch (err) {
          const isInput =
            err instanceof JsInputError || err?.name === "JsInputError";
          outcome = {
            kind: isInput ? "input_error" : "internal_error",
            data: err instanceof Error ? err.message : String(err),
          };
        }
      }
      const elapsedMs = Math.round((performance.now() - started) * 100) / 100;

      if (outcome.kind === "input_error") {
        sendJson(
          res,
          400,
          makeResponse(false, "invalid_request", String(outcome.data), {
            elapsed_ms: elapsedMs,
          }),
        );
        return;
      }

      if (outcome.kind === "timeout") {
        log(`hard-killed timed-out action='${action.trim()}' after ${elapsedMs}ms`);
        sendJson(
          res,
          200,
          makeResponse(
            false,
            "timeout",
            `js_timeout (exceeded ${outcome.data}ms)`,
            { elapsed_ms: elapsedMs },
          ),
        );
        return;
      }

      if (outcome.kind !== "ok") {
        log(`error executing action='${action.trim()}': ${outcome.data}`);
        sendJson(
          res,
          500,
          makeResponse(
            false,
            "internal_error",
            `internal js worker error: ${outcome.data}`,
            { elapsed_ms: elapsedMs },
          ),
        );
        return;
      }

      const result = outcome.data;
      if (result && typeof result === "object" && !("elapsed_ms" in result)) {
        result.elapsed_ms = elapsedMs;
      }
      sendJson(res, 200, result);
    } catch (err) {
      log(`unhandled request error: ${err?.stack || err}`);
      if (!res.headersSent) {
        sendJson(
          res,
          500,
          makeResponse(
            false,
            "internal_error",
            `unhandled worker error: ${err instanceof Error ? err.message : String(err)}`,
          ),
        );
      }
    }
  });
}

export async function startServer(socketPath, options = {}) {
  const sockPath = resolveSocketPath(socketPath);
  fs.mkdirSync(path.dirname(sockPath), { recursive: true });
  try {
    fs.unlinkSync(sockPath);
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }

  const server = createWorkerServer(options);

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(sockPath, () => {
      server.off("error", reject);
      resolve();
    });
  });

  // Allow sibling sidecars / MCP server (UID 10001) to connect via shared UDS volume
  try {
    fs.chmodSync(sockPath, 0o666);
  } catch {
    // ignore if filesystem does not support chmod on sockets
  }

  const close = async () => {
    for (const child of activeChildren) {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
    activeChildren.clear();
    await new Promise((resolve) => server.close(() => resolve()));
    try {
      fs.unlinkSync(sockPath);
    } catch {
      // ignore
    }
  };

  return { server, socketPath: sockPath, close };
}

// ---------------------------------------------------------------------------
// Main Entrypoint
// ---------------------------------------------------------------------------

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isMain) {
  if (
    process.argv.includes("--child") ||
    process.env.JS_WORKER_CHILD === "1"
  ) {
    await runChildWorkerMode();
  } else {
    const { socketPath, close } = await startServer();
    const health = engineHealth();
    log(
      `listening on uds://${socketPath} (node=${health.node_version}, babel=${health.babel_available}, webcrack=${health.webcrack_available}, files_root=${health.files_root})`,
    );

    let shuttingDown = false;
    const shutdown = async (sig) => {
      if (shuttingDown) return;
      shuttingDown = true;
      log(`received ${sig}; shutting down`);
      try {
        await close();
      } finally {
        log("stopped cleanly");
        process.exit(0);
      }
    };

    process.on("SIGTERM", () => shutdown("SIGTERM"));
    process.on("SIGINT", () => shutdown("SIGINT"));
  }
}
