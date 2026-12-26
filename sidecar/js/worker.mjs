#!/usr/bin/env node
/** HTTP/1.1-over-UDS worker server for the JS/JSVMP analysis sidecar. */

import { fork } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_TIMEOUT_MS, JsInputError, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS,
  dispatchAction, engineHealth, makeResponse,
} from "./engine.mjs";

export const DEFAULT_SOCKET_PATH = "/ipc/worker-1.sock";
export const MAX_BODY_BYTES = 64 * 1024 * 1024;

const __filename = fileURLToPath(import.meta.url);
const activeChildren = new Set();
const log = (msg) => process.stdout.write(`[${new Date().toISOString()}] [js-worker] ${msg}\n`);
const isPlainObj = (v) => Boolean(v && typeof v === "object" && !Array.isArray(v));
const killSafe = (c) => { try { c.kill("SIGKILL"); } catch {} };
const httpErr = (httpStatus, statusCode, msg) => Object.assign(new Error(msg), { httpStatus, statusCode });
const resolveSocketPath = (explicit) =>
  (explicit && String(explicit).trim()) || (process.env.JS_SOCKET_PATH || "").trim() || DEFAULT_SOCKET_PATH;
const clampTimeoutMs = (raw) => {
  const n = raw == null ? NaN : Number(raw);
  return Number.isFinite(n) ? Math.max(MIN_TIMEOUT_MS, Math.min(Math.trunc(n), MAX_TIMEOUT_MS)) : DEFAULT_TIMEOUT_MS;
};
const errToOutcome = (err, withName = false) => {
  const isInput = err instanceof JsInputError || err?.name === "JsInputError";
  const msg = err instanceof Error ? err.message : String(err);
  return isInput
    ? { kind: "input_error", data: msg }
    : { kind: "internal_error", data: withName ? `${err?.name || "Error"}: ${msg}` : msg };
};

async function runChildWorkerMode() {
  process.once("message", async (msg) => {
    const replyAndExit = (reply, code) =>
      typeof process.send === "function" ? process.send(reply, () => process.exit(0)) : process.exit(code);
    try {
      const { action, payload } = msg || {};
      replyAndExit({ kind: "ok", data: await dispatchAction(action, payload) }, 0);
    } catch (err) {
      replyAndExit(errToOutcome(err, true), 1);
    }
  });
}

export function executeWithHardTimeout(action, payload) {
  const timeoutMs = clampTimeoutMs(payload?.timeout_ms);
  return new Promise((resolve) => {
    let settled = false;
    const child = fork(__filename, ["--child"], {
      stdio: ["ignore", "pipe", "pipe", "ipc"],
      env: { ...process.env, JS_WORKER_CHILD: "1" },
    });
    activeChildren.add(child);
    child.stdout?.resume();
    child.stderr?.resume();

    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      activeChildren.delete(child);
      resolve(outcome);
    };
    const timer = setTimeout(() => { killSafe(child); finish({ kind: "timeout", data: timeoutMs }); }, timeoutMs + 1500);

    child.once("message", (r) => finish(r || { kind: "internal_error", data: "empty child reply" }));
    child.once("error", (e) => finish({ kind: "internal_error", data: `worker child spawn error: ${e.message}` }));
    child.once("exit", (c, s) => finish({ kind: "worker_crash", data: `worker child exited unexpectedly (code=${c}, signal=${s})` }));
    try {
      child.send({ action, payload });
    } catch (err) {
      killSafe(child);
      finish({ kind: "internal_error", data: `failed to send job to child: ${err.message}` });
    }
  });
}

function sendJson(res, statusCode, payload) {
  const raw = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8", "Content-Length": String(raw.length), Connection: "close" });
  res.end(raw);
}
const sendErr = (res, httpCode, status, msg, extra) => sendJson(res, httpCode, makeResponse(false, status, msg, extra));

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const hdr = req.headers["content-length"];
    if (hdr !== undefined) {
      const len = Number(hdr);
      if (!Number.isInteger(len) || !/^\d+$/.test(String(hdr).trim())) return reject(httpErr(400, "invalid_request", "invalid Content-Length header"));
      if (len > maxBytes) return reject(httpErr(413, "payload_too_large", `payload exceeds maximum size of ${maxBytes} bytes`));
    }
    const chunks = [];
    let total = 0, failed = false;
    req.on("data", (chunk) => {
      if (failed) return;
      if ((total += chunk.length) > maxBytes) {
        failed = true;
        reject(httpErr(413, "payload_too_large", `payload exceeds maximum size of ${maxBytes} bytes`));
        return req.destroy();
      }
      chunks.push(chunk);
    });
    req.on("end", () => !failed && resolve(Buffer.concat(chunks)));
    req.on("error", (err) => {
      if (!failed) { failed = true; reject(Object.assign(err, { httpStatus: 400, statusCode: "invalid_request" })); }
    });
  });
}

function parseRunRequest(body) {
  if (!isPlainObj(body)) throw httpErr(400, "invalid_request", "JSON body must be an object");
  if (typeof body.action !== "string" || !body.action.trim()) throw httpErr(400, "invalid_request", "missing required 'action' field");
  const nested = body.payload;
  const useArgs = nested === undefined && isPlainObj(body.args);
  const skip = new Set(useArgs ? ["action", "payload", "args"] : ["action", "payload"]);
  const merged = {};
  for (const [k, v] of Object.entries(body)) if (!skip.has(k)) merged[k] = v;
  if (nested != null) {
    if (!isPlainObj(nested)) throw httpErr(400, "invalid_request", "'payload' must be a JSON object");
    Object.assign(merged, nested);
  } else if (useArgs) {
    Object.assign(merged, body.args);
  }
  return { action: body.action.trim(), payload: merged };
}

export function createWorkerServer({ useChildProcess = true } = {}) {
  return http.createServer(async (req, res) => {
    try {
      const urlPath = (req.url || "/").split("?", 1)[0];
      if (req.method === "GET") {
        return urlPath === "/health" ? sendJson(res, 200, engineHealth()) : sendErr(res, 404, "not_found", `not found: ${urlPath}`);
      }
      if (req.method !== "POST") return sendErr(res, 405, "method_not_allowed", `method not allowed: ${req.method}`);
      if (urlPath !== "/run") return sendErr(res, 404, "not_found", `not found: ${urlPath}`);

      let parsed;
      try {
        const raw = await readRequestBody(req, MAX_BODY_BYTES);
        let body;
        try {
          body = JSON.parse(raw.toString("utf8"));
        } catch (err) {
          return sendErr(res, 400, "invalid_request", `invalid JSON payload: ${err.message}`);
        }
        parsed = parseRunRequest(body);
      } catch (err) {
        return sendErr(res, err.httpStatus || 400, err.statusCode || "invalid_request", err.message);
      }

      const started = performance.now();
      let outcome;
      if (useChildProcess) {
        outcome = await executeWithHardTimeout(parsed.action, parsed.payload);
      } else {
        try { outcome = { kind: "ok", data: await dispatchAction(parsed.action, parsed.payload) }; }
        catch (err) { outcome = errToOutcome(err); }
      }
      const elapsed_ms = Math.round((performance.now() - started) * 100) / 100;

      if (outcome.kind === "input_error") return sendErr(res, 400, "invalid_request", String(outcome.data), { elapsed_ms });
      if (outcome.kind === "timeout") {
        log(`hard-killed timed-out action='${parsed.action}' after ${elapsed_ms}ms`);
        return sendErr(res, 200, "timeout", `js_timeout (exceeded ${outcome.data}ms)`, { elapsed_ms });
      }
      if (outcome.kind === "worker_crash") {
        log(`worker child crashed executing action='${parsed.action}': ${outcome.data}`);
        return sendErr(res, 500, "worker_crash", `js worker child crashed: ${outcome.data}`, {
          worker_crashed: true,
          sample_crash: true,
          elapsed_ms,
        });
      }
      if (outcome.kind !== "ok") {
        log(`error executing action='${parsed.action}': ${outcome.data}`);
        return sendErr(res, 500, "internal_error", `internal js worker error: ${outcome.data}`, { elapsed_ms });
      }
      const result = outcome.data;
      if (result && typeof result === "object" && !("elapsed_ms" in result)) result.elapsed_ms = elapsed_ms;
      sendJson(res, 200, result);
    } catch (err) {
      log(`unhandled request error: ${err?.stack || err}`);
      if (!res.headersSent) sendErr(res, 500, "internal_error", `unhandled worker error: ${err instanceof Error ? err.message : String(err)}`);
    }
  });
}

export async function startServer(socketPath, options = {}) {
  const sockPath = resolveSocketPath(socketPath);
  fs.mkdirSync(path.dirname(sockPath), { recursive: true });
  try { fs.unlinkSync(sockPath); } catch (err) { if (err?.code !== "ENOENT") throw err; }
  const server = createWorkerServer(options);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(sockPath, () => { server.off("error", reject); resolve(); });
  });
  try { fs.chmodSync(sockPath, 0o660); } catch {}
  const close = async () => {
    for (const child of activeChildren) killSafe(child);
    activeChildren.clear();
    await new Promise((resolve) => server.close(() => resolve()));
    try { fs.unlinkSync(sockPath); } catch {}
  };
  return { server, socketPath: sockPath, close };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  if (process.argv.includes("--child") || process.env.JS_WORKER_CHILD === "1") {
    await runChildWorkerMode();
  } else {
    const { socketPath, close } = await startServer();
    const h = engineHealth();
    log(`listening on uds://${socketPath} (node=${h.node_version}, babel=${h.babel_available}, webcrack=${h.webcrack_available}, files_root=${h.files_root})`);
    let shuttingDown = false;
    const shutdown = async (sig) => {
      if (shuttingDown) return;
      shuttingDown = true;
      log(`received ${sig}; shutting down`);
      try { await close(); } finally { log("stopped cleanly"); process.exit(0); }
    };
    process.on("SIGTERM", () => shutdown("SIGTERM"));
    process.on("SIGINT", () => shutdown("SIGINT"));
  }
}
