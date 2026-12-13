/**
 * Hardened, deterministic, network-isolated JavaScript deobfuscation & JSVMP
 * analysis engine.
 *
 * Actions (7):
 * - `inspect`     : Babel AST structural metadata & obfuscation/bundler heuristics
 * - `simplify`    : Conservative static AST simplification (`simplify.mjs`)
 * - `deobfuscate` : `webcrack` deobfuscation with timeout & fail-soft fallback to `simplify.mjs`
 * - `detect_vmp`  : Babel AST JSVMP dispatcher, handler table, PC, bytecode & nested VM detector
 * - `env_probe`   : Isolated `node:vm` execution with recursive Proxy browser environment,
 *                   deterministic clocks/PRNG, missing_env & sink tracking, and FAP recommendation
 * - `trace`       : Babel AST auto-instrumentation (switch/call/binary/prop read+write) ->
 *                   isolated `node:vm` execution -> folded opcode histogram, hot sites & trace lines
 * - `batch_oracle`: Up to 64 isolated fresh-context differential execution rows with optional
 *                   `diff_from_row0` comparison
 *
 * SECURITY INVARIANTS:
 * - `js_path` is strictly resolved against `JS_FILES_ROOT` (default `/files`) using
 *   `fs.realpathSync()` + prefix check; traversal and escaping symlinks are rejected.
 * - All inputs, outputs, VM timeouts, event counts, and batch rows are strictly bounded.
 * - Zero outbound network calls (both `fetch` and `XMLHttpRequest` are sink-recording stubs).
 * - Every response places `ok`, `status`, `error` as its first three keys.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  getBabelToolchain,
  isBabelAvailable,
  parseJavaScript,
  simplifyJavaScript,
} from "./simplify.mjs";

// ---------------------------------------------------------------------------
// Optional webcrack dynamic load
// ---------------------------------------------------------------------------

let webcrackFn = null;
let webcrackLoadError = null;

try {
  const wcMod = await import("webcrack");
  webcrackFn = wcMod.webcrack ?? wcMod.default?.webcrack ?? wcMod.default ?? null;
  if (typeof webcrackFn !== "function") {
    webcrackFn = null;
    webcrackLoadError = "webcrack export is not a function";
  }
} catch (err) {
  webcrackLoadError = err instanceof Error ? err.message : String(err);
}

export function isWebcrackAvailable() {
  return typeof webcrackFn === "function";
}

// ---------------------------------------------------------------------------
// Constants & Hard Resource Bounds
// ---------------------------------------------------------------------------

export const DEFAULT_FILES_ROOT = "/files";

export const DEFAULT_MAX_INPUT_BYTES = 16 * 1024 * 1024; // 16 MiB
export const HARD_MAX_INPUT_BYTES = 32 * 1024 * 1024; // 32 MiB

export const DEFAULT_MAX_OUTPUT_CHARS = 200_000;
export const HARD_MAX_OUTPUT_CHARS = 1_000_000;

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MIN_TIMEOUT_MS = 50;
export const MAX_TIMEOUT_MS = 60_000;

export const DEFAULT_VM_TIMEOUT_MS = 3_000;
export const MIN_VM_TIMEOUT_MS = 10;
export const MAX_VM_TIMEOUT_MS = 15_000;

export const DEFAULT_MAX_EVENTS = 50_000;
export const HARD_MAX_EVENTS = 200_000;

export const DEFAULT_FOLD_MAX_LINES = 200;
export const HARD_FOLD_MAX_LINES = 2_000;

export const MAX_BATCH_ROWS = 64;
export const MAX_CONSOLE_LOGS = 200;
export const MAX_SINKS = 500;
export const MAX_MISSING_ENV = 500;

export const SUPPORTED_ACTIONS = Object.freeze([
  "inspect",
  "simplify",
  "deobfuscate",
  "detect_vmp",
  "env_probe",
  "trace",
  "batch_oracle",
]);

export class JsInputError extends Error {
  constructor(message) {
    super(message);
    this.name = "JsInputError";
  }
}

// ---------------------------------------------------------------------------
// Response Construction & Validation Helpers
// ---------------------------------------------------------------------------

export function makeResponse(ok, status, error = null, extra = {}) {
  const resp = {
    ok: Boolean(ok),
    status: String(status),
    error: error === undefined ? null : error,
  };
  for (const [k, v] of Object.entries(extra)) {
    if (k !== "ok" && k !== "status" && k !== "error") {
      resp[k] = v;
    }
  }
  return resp;
}

function clampInt(value, defaultVal, lo, hi, name) {
  if (value === undefined || value === null) return defaultVal;
  if (typeof value === "boolean") {
    throw new JsInputError(`${name} must be an integer, not boolean`);
  }
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) {
    throw new JsInputError(`${name} must be an integer`);
  }
  if (parsed < lo) return lo;
  if (parsed > hi) return hi;
  return parsed;
}

function parseBool(value, defaultVal) {
  if (value === undefined || value === null) return defaultVal;
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const low = value.trim().toLowerCase();
    if (low === "true" || low === "1" || low === "yes") return true;
    if (low === "false" || low === "0" || low === "no") return false;
  }
  return Boolean(value);
}

function sha256Hex(bufOrStr) {
  return createHash("sha256").update(bufOrStr).digest("hex");
}

function truncateString(text, maxChars) {
  if (typeof text !== "string") return { text: "", truncated: false };
  if (text.length <= maxChars) return { text, truncated: false };
  return { text: text.slice(0, maxChars), truncated: true };
}

function compactSnippet(source, start, end, maxLen = 220) {
  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    end <= start
  ) {
    return "";
  }
  const raw = source.slice(start, Math.min(end, start + maxLen * 2));
  const collapsed = raw.replace(/\s+/g, " ").trim();
  return collapsed.length > maxLen
    ? `${collapsed.slice(0, maxLen - 3)}...`
    : collapsed;
}

function serializeSafe(value, depth = 0, seen = new WeakSet()) {
  if (value === undefined) return null;
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "string"
  ) {
    if (typeof value === "string" && value.length > 4096) {
      return `${value.slice(0, 4093)}...`;
    }
    return value;
  }
  if (typeof value === "number") {
    if (Number.isNaN(value)) return "NaN";
    if (!Number.isFinite(value)) return value > 0 ? "Infinity" : "-Infinity";
    return value;
  }
  if (typeof value === "bigint") {
    return `${value.toString()}n`;
  }
  if (typeof value === "symbol") {
    return value.toString();
  }
  if (typeof value === "function") {
    return `[Function${value.name ? `: ${value.name}` : ""}]`;
  }
  if (depth >= 5) {
    return "[MaxDepth]";
  }
  if (typeof value === "object") {
    if (seen.has(value)) return "[Circular]";
    seen.add(value);
    try {
      if (value instanceof Error) {
        return { name: value.name, message: value.message };
      }
      if (ArrayBuffer.isView(value)) {
        const arr = Array.from(
          new Uint8Array(
            value.buffer,
            value.byteOffset,
            Math.min(value.byteLength, 64),
          ),
        );
        return {
          type: value.constructor?.name ?? "TypedArray",
          byteLength: value.byteLength,
          preview: arr,
        };
      }
      if (Array.isArray(value)) {
        const limit = Math.min(value.length, 100);
        const out = [];
        for (let i = 0; i < limit; i += 1) {
          out.push(serializeSafe(value[i], depth + 1, seen));
        }
        if (value.length > limit) {
          out.push(`[...${value.length - limit} more]`);
        }
        return out;
      }
      const keys = Object.keys(value);
      const out = {};
      const limit = Math.min(keys.length, 64);
      for (let i = 0; i < limit; i += 1) {
        const k = keys[i];
        try {
          out[k] = serializeSafe(value[k], depth + 1, seen);
        } catch {
          out[k] = "[Unreadable]";
        }
      }
      if (keys.length > limit) {
        out.__truncated_keys = keys.length - limit;
      }
      return out;
    } catch {
      return String(value);
    }
  }
  return String(value);
}

function shortValuePreview(value, maxLen = 64) {
  if (value === undefined) return "undefined";
  if (value === null) return "null";
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (typeof value === "bigint") return `${value}n`;
  if (typeof value === "string") {
    const escaped = JSON.stringify(
      value.length > maxLen ? `${value.slice(0, maxLen - 3)}...` : value,
    );
    return escaped;
  }
  if (typeof value === "function") {
    return `[fn ${value.name || "anon"}]`;
  }
  if (Array.isArray(value)) {
    return `[Array(${value.length})]`;
  }
  try {
    const s = JSON.stringify(serializeSafe(value, 2));
    if (s && s.length <= maxLen) return s;
    return s ? `${s.slice(0, maxLen - 3)}...` : "[Object]";
  } catch {
    return "[Object]";
  }
}

// ---------------------------------------------------------------------------
// Strict Input Resolution (`js_path` / `code` / `js_base64`)
// ---------------------------------------------------------------------------

export function getFilesRoot() {
  const raw = (process.env.JS_FILES_ROOT || DEFAULT_FILES_ROOT).trim();
  const root = raw || DEFAULT_FILES_ROOT;
  try {
    return fs.realpathSync(root);
  } catch {
    return path.resolve(root);
  }
}

function isPathInsideRoot(realTarget, realRoot) {
  if (realTarget === realRoot) return false; // Root directory itself is not a file
  const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  return realTarget.startsWith(prefix);
}

export function resolveJsInput(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new JsInputError("payload must be a JSON object");
  }

  const maxInputBytes = clampInt(
    payload.max_input_bytes,
    DEFAULT_MAX_INPUT_BYTES,
    1,
    HARD_MAX_INPUT_BYTES,
    "max_input_bytes",
  );

  const hasPath = payload.js_path !== undefined && payload.js_path !== null;
  const hasCode = payload.code !== undefined && payload.code !== null;
  const hasB64 = payload.js_base64 !== undefined && payload.js_base64 !== null;

  const providedCount = Number(hasPath) + Number(hasCode) + Number(hasB64);
  if (providedCount === 0) {
    throw new JsInputError(
      "missing required input: provide one of 'js_path', 'code', or 'js_base64'",
    );
  }
  if (providedCount > 1) {
    throw new JsInputError(
      "provide only one of 'js_path', 'code', or 'js_base64'",
    );
  }

  if (hasPath) {
    const rawPath = payload.js_path;
    if (typeof rawPath !== "string" || !rawPath.trim()) {
      throw new JsInputError("'js_path' must be a non-empty string");
    }
    if (rawPath.includes("\0")) {
      throw new JsInputError("'js_path' contains invalid NUL byte");
    }

    const filesRoot = getFilesRoot();
    const candidate = path.isAbsolute(rawPath)
      ? path.resolve(rawPath)
      : path.resolve(filesRoot, rawPath);

    let realRoot;
    try {
      realRoot = fs.realpathSync(filesRoot);
    } catch {
      throw new JsInputError(`JS_FILES_ROOT does not exist: ${filesRoot}`);
    }

    let realTarget;
    try {
      realTarget = fs.realpathSync(candidate);
    } catch {
      throw new JsInputError(`js_path not found or inaccessible: ${rawPath}`);
    }

    if (!isPathInsideRoot(realTarget, realRoot)) {
      throw new JsInputError(
        `js_path escapes JS_FILES_ROOT (${realRoot}): ${rawPath}`,
      );
    }

    let stat;
    try {
      stat = fs.statSync(realTarget);
    } catch {
      throw new JsInputError(`unable to stat js_path: ${rawPath}`);
    }
    if (!stat.isFile()) {
      throw new JsInputError(`js_path is not a regular file: ${rawPath}`);
    }
    if (stat.size > maxInputBytes) {
      throw new JsInputError(
        `js_path size (${stat.size} bytes) exceeds max_input_bytes (${maxInputBytes})`,
      );
    }

    const buf = fs.readFileSync(realTarget);
    const code = buf.toString("utf8");
    return {
      code,
      sha256: sha256Hex(buf),
      byte_length: buf.length,
      line_count: countLines(code),
      source_kind: "js_path",
      resolved_path: realTarget,
    };
  }

  if (hasCode) {
    if (typeof payload.code !== "string") {
      throw new JsInputError("'code' must be a UTF-8 string");
    }
    const buf = Buffer.from(payload.code, "utf8");
    if (buf.length > maxInputBytes) {
      throw new JsInputError(
        `code size (${buf.length} bytes) exceeds max_input_bytes (${maxInputBytes})`,
      );
    }
    return {
      code: payload.code,
      sha256: sha256Hex(buf),
      byte_length: buf.length,
      line_count: countLines(payload.code),
      source_kind: "code",
      resolved_path: null,
    };
  }

  // js_base64
  if (typeof payload.js_base64 !== "string") {
    throw new JsInputError("'js_base64' must be a base64 string");
  }
  const cleaned = payload.js_base64.replace(/\s+/g, "");
  if (cleaned.length > Math.ceil((maxInputBytes * 4) / 3) + 8) {
    throw new JsInputError(
      `js_base64 exceeds max_input_bytes (${maxInputBytes})`,
    );
  }
  if (
    cleaned.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)
  ) {
    throw new JsInputError("invalid base64 encoding in 'js_base64'");
  }
  const buf = Buffer.from(cleaned, "base64");
  if (buf.length > maxInputBytes) {
    throw new JsInputError(
      `decoded js_base64 size (${buf.length} bytes) exceeds max_input_bytes (${maxInputBytes})`,
    );
  }
  const code = buf.toString("utf8");
  return {
    code,
    sha256: sha256Hex(buf),
    byte_length: buf.length,
    line_count: countLines(code),
    source_kind: "js_base64",
    resolved_path: null,
  };
}

function countLines(text) {
  if (!text) return 0;
  let count = 1;
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) count += 1;
  }
  return count;
}

// ---------------------------------------------------------------------------
// Action 1: `inspect`
// ---------------------------------------------------------------------------

export function actionInspect(payload) {
  const input = resolveJsInput(payload);
  const source = input.code;
  const maxFunctions = clampInt(payload.max_functions, 200, 1, 1000, "max_functions");
  const maxStrings = clampInt(payload.max_strings, 50, 0, 500, "max_strings");

  const lines = source.split(/\r?\n/);
  const maxLineLen = lines.reduce((acc, l) => Math.max(acc, l.length), 0);
  const avgLineLen = lines.length > 0 ? source.length / lines.length : 0;

  if (!isBabelAvailable()) {
    return makeResponse(true, "partial", null, {
      sha256: input.sha256,
      byte_length: input.byte_length,
      char_count: source.length,
      line_count: input.line_count,
      parse_ok: false,
      parse_error: "Babel AST parser unavailable",
      heuristics: detectRegexHeuristics(source, maxLineLen, avgLineLen),
      algorithm_certified: false,
    });
  }

  let ast;
  try {
    ast = parseJavaScript(source);
  } catch (err) {
    const parseErr = err instanceof Error ? err.message : String(err);
    return makeResponse(true, "partial", null, {
      sha256: input.sha256,
      byte_length: input.byte_length,
      char_count: source.length,
      line_count: input.line_count,
      parse_ok: false,
      parse_error: parseErr,
      heuristics: detectRegexHeuristics(source, maxLineLen, avgLineLen),
      algorithm_certified: false,
    });
  }

  const { traverse } = getBabelToolchain();

  const functions = [];
  let functionsCount = 0;
  const classes = [];
  let classesCount = 0;
  let importsCount = 0;
  let exportsCount = 0;
  let evalCount = 0;
  let functionCtorCount = 0;
  let withCount = 0;
  let proxyCount = 0;
  let wasmCount = 0;
  let stringCount = 0;
  const sampleStrings = [];
  const seenStrings = new Set();
  let switchCount = 0;
  let maxSwitchCases = 0;
  let loopCount = 0;
  let hexIdentCount = 0;
  let loopWithSwitchCount = 0;

  const recordFn = (node, name, kind) => {
    functionsCount += 1;
    if (functions.length < maxFunctions) {
      functions.push({
        name: name || "<anonymous>",
        kind,
        params_count: Array.isArray(node.params) ? node.params.length : 0,
        async: Boolean(node.async),
        generator: Boolean(node.generator),
        loc: nodeLoc(node),
      });
    }
  };

  traverse(ast, {
    FunctionDeclaration(p) {
      recordFn(p.node, p.node.id?.name || "<anonymous>", "declaration");
    },
    FunctionExpression(p) {
      const inferred =
        p.node.id?.name ||
        (p.parent?.type === "VariableDeclarator" && p.parent.id?.type === "Identifier"
          ? p.parent.id.name
          : p.parent?.type === "ObjectProperty" && p.parent.key?.type === "Identifier"
            ? p.parent.key.name
            : "<anonymous>");
      recordFn(p.node, inferred, "expression");
    },
    ArrowFunctionExpression(p) {
      const inferred =
        p.parent?.type === "VariableDeclarator" && p.parent.id?.type === "Identifier"
          ? p.parent.id.name
          : "<arrow>";
      recordFn(p.node, inferred, "arrow");
    },
    ClassMethod(p) {
      const name =
        p.node.key?.type === "Identifier"
          ? p.node.key.name
          : p.node.key?.type === "StringLiteral"
            ? p.node.key.value
            : "<method>";
      recordFn(p.node, name, "method");
    },
    ObjectMethod(p) {
      const name =
        p.node.key?.type === "Identifier"
          ? p.node.key.name
          : p.node.key?.type === "StringLiteral"
            ? p.node.key.value
            : "<method>";
      recordFn(p.node, name, "object_method");
    },
    ClassDeclaration(p) {
      classesCount += 1;
      if (classes.length < 100) {
        classes.push({
          name: p.node.id?.name || "<anonymous>",
          methods_count: p.node.body?.body?.length ?? 0,
          loc: nodeLoc(p.node),
        });
      }
    },
    ClassExpression(p) {
      classesCount += 1;
      if (classes.length < 100) {
        classes.push({
          name: p.node.id?.name || "<anonymous>",
          methods_count: p.node.body?.body?.length ?? 0,
          loc: nodeLoc(p.node),
        });
      }
    },
    ImportDeclaration() {
      importsCount += 1;
    },
    ExportNamedDeclaration() {
      exportsCount += 1;
    },
    ExportDefaultDeclaration() {
      exportsCount += 1;
    },
    ExportAllDeclaration() {
      exportsCount += 1;
    },
    WithStatement() {
      withCount += 1;
    },
    SwitchStatement(p) {
      switchCount += 1;
      const cases = p.node.cases?.length ?? 0;
      if (cases > maxSwitchCases) maxSwitchCases = cases;
      if (hasEnclosingLoop(p)) loopWithSwitchCount += 1;
    },
    WhileStatement() {
      loopCount += 1;
    },
    DoWhileStatement() {
      loopCount += 1;
    },
    ForStatement() {
      loopCount += 1;
    },
    ForInStatement() {
      loopCount += 1;
    },
    ForOfStatement() {
      loopCount += 1;
    },
    StringLiteral(p) {
      stringCount += 1;
      const val = p.node.value;
      if (
        sampleStrings.length < maxStrings &&
        val.length >= 3 &&
        val.length <= 200 &&
        !seenStrings.has(val)
      ) {
        seenStrings.add(val);
        sampleStrings.push(val);
      }
    },
    Identifier(p) {
      const name = p.node.name;
      if (/^_0x[0-9a-f]{3,}$/i.test(name)) {
        hexIdentCount += 1;
      }
      if (name === "WebAssembly") {
        wasmCount += 1;
      }
      if (name === "Proxy") {
        proxyCount += 1;
      }
    },
    CallExpression(p) {
      const callee = p.node.callee;
      if (callee?.type === "Identifier") {
        if (callee.name === "eval") evalCount += 1;
        if (callee.name === "Function") functionCtorCount += 1;
      } else if (
        callee?.type === "MemberExpression" &&
        !callee.computed &&
        callee.property?.type === "Identifier"
      ) {
        if (callee.property.name === "eval") evalCount += 1;
      }
    },
    NewExpression(p) {
      const callee = p.node.callee;
      if (callee?.type === "Identifier") {
        if (callee.name === "Function") functionCtorCount += 1;
      }
    },
  });

  const heuristics = detectRegexHeuristics(source, maxLineLen, avgLineLen);
  if (hexIdentCount >= 6) {
    heuristics.obfuscator_io = true;
    if (!heuristics.signals.includes("obfuscator_io_hex_idents")) {
      heuristics.signals.push("obfuscator_io_hex_idents");
    }
  }
  if (loopWithSwitchCount > 0 && maxSwitchCases >= 4) {
    heuristics.jsvmp = true;
    if (!heuristics.signals.includes("loop_switch_dispatcher")) {
      heuristics.signals.push("loop_switch_dispatcher");
    }
  }
  if (wasmCount > 0) {
    heuristics.wasm_glue = true;
    if (!heuristics.signals.includes("webassembly_reference")) {
      heuristics.signals.push("webassembly_reference");
    }
  }

  return makeResponse(true, "ok", null, {
    sha256: input.sha256,
    byte_length: input.byte_length,
    char_count: source.length,
    line_count: input.line_count,
    source_type: ast.program?.sourceType || "script",
    parse_ok: true,
    functions_count: functionsCount,
    functions,
    classes_count: classesCount,
    classes,
    imports_count: importsCount,
    exports_count: exportsCount,
    eval_count: evalCount,
    function_ctor_count: functionCtorCount,
    with_count: withCount,
    proxy_count: proxyCount,
    wasm_count: wasmCount,
    string_count: stringCount,
    sample_strings: sampleStrings,
    switch_count: switchCount,
    max_switch_cases: maxSwitchCases,
    loop_count: loopCount,
    heuristics,
    algorithm_certified: false,
  });
}

function detectRegexHeuristics(source, maxLineLen, avgLineLen) {
  const signals = [];
  const webpack =
    /__webpack_require__|webpackChunk|webpackJsonp|__webpack_modules__/.test(
      source,
    );
  if (webpack) signals.push("webpack_runtime");

  const browserify =
    /\bCannot find module\b/.test(source) &&
    /function\s*\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)/.test(source);
  if (browserify) signals.push("browserify_prelude");

  const obfuscator_io =
    /(?:_0x[0-9a-f]{4,}[\s\S]{0,400}){3,}/i.test(source) ||
    /while\s*\(\s*!!\s*\[\s*\]\s*\)/.test(source);
  if (obfuscator_io) signals.push("obfuscator_io_pattern");

  const jsvmp =
    (/\b(?:for\s*\(\s*;\s*;\s*\)|while\s*\(\s*(?:true|1|!0|running|\w+\.running)\s*\))/.test(
      source,
    ) &&
      /\bswitch\s*\(/.test(source)) ||
    /\b(?:remapHandlers|baseHandlers|nestedPrograms|vPC|bytecode)\b/.test(
      source,
    );
  if (jsvmp) signals.push("jsvmp_pattern");

  const wasm_glue = /\bWebAssembly\s*\.\s*(?:instantiate|Module|Instance|Memory)/.test(
    source,
  );
  if (wasm_glue) signals.push("webassembly_api");

  const minified =
    source.length > 500 && (avgLineLen > 200 || maxLineLen > 1000);
  if (minified) signals.push("minified");

  return {
    webpack,
    browserify,
    obfuscator_io,
    jsvmp,
    wasm_glue,
    minified,
    signals,
  };
}

function nodeLoc(node) {
  if (!node?.loc) return null;
  return {
    line: node.loc.start.line,
    column: node.loc.start.column,
    end_line: node.loc.end.line,
    end_column: node.loc.end.column,
    start: node.start ?? null,
    end: node.end ?? null,
  };
}

function hasEnclosingLoop(path) {
  let cur = path.parentPath;
  while (cur) {
    if (
      cur.isFunction() ||
      cur.isProgram()
    ) {
      return false;
    }
    if (
      cur.isWhileStatement() ||
      cur.isDoWhileStatement() ||
      cur.isForStatement() ||
      cur.isForInStatement() ||
      cur.isForOfStatement()
    ) {
      return true;
    }
    cur = cur.parentPath;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Action 2: `simplify`
// ---------------------------------------------------------------------------

export function actionSimplify(payload) {
  const input = resolveJsInput(payload);
  const maxChars = clampInt(
    payload.max_chars ?? payload.max_output_chars,
    DEFAULT_MAX_OUTPUT_CHARS,
    256,
    HARD_MAX_OUTPUT_CHARS,
    "max_chars",
  );

  const result = simplifyJavaScript(input.code);
  const { text: outCode, truncated } = truncateString(result.code, maxChars);

  const extra = {
    sha256: input.sha256,
    code: outCode,
    transforms_count: result.transforms_count,
    truncated,
    limitations: result.limitations,
    transformations: result.transformations.slice(0, 200),
    algorithm_certified: false,
  };
  if (result.partial_reason) {
    extra.partial_reason = result.partial_reason;
  }
  return makeResponse(true, result.status, null, extra);
}

// ---------------------------------------------------------------------------
// Action 3: `deobfuscate`
// ---------------------------------------------------------------------------

export async function actionDeobfuscate(payload) {
  const input = resolveJsInput(payload);
  const maxChars = clampInt(
    payload.max_chars ?? payload.max_output_chars,
    DEFAULT_MAX_OUTPUT_CHARS,
    256,
    HARD_MAX_OUTPUT_CHARS,
    "max_chars",
  );
  const timeoutMs = clampInt(
    payload.timeout_ms,
    10_000,
    100,
    30_000,
    "timeout_ms",
  );
  const unpack = parseBool(payload.unpack, true);
  const mangle = parseBool(payload.mangle, false);
  const forceFallback = parseBool(payload._force_fallback, false);

  const warnings = [];

  if (!forceFallback && isWebcrackAvailable()) {
    try {
      const wcOptions = {
        jsx: true,
        unpack,
        unminify: true,
        deobfuscate: true,
        mangle,
        sandbox: (code) => {
          const ctx = vm.createContext(Object.create(null));
          return vm.runInContext(code, ctx, {
            timeout: Math.min(timeoutMs, 3_000),
          });
        },
      };

      const wcPromise = Promise.resolve().then(() =>
        webcrackFn(input.code, wcOptions),
      );
      let timer;
      const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`webcrack exceeded ${timeoutMs}ms timeout`));
        }, timeoutMs);
      });

      let wcResult;
      try {
        wcResult = await Promise.race([wcPromise, timeoutPromise]);
      } finally {
        clearTimeout(timer);
      }

      const rawCode = typeof wcResult?.code === "string" ? wcResult.code : input.code;
      const { text: outCode, truncated } = truncateString(rawCode, maxChars);

      let bundleModulesCount = 0;
      if (wcResult?.bundle?.modules) {
        if (wcResult.bundle.modules instanceof Map) {
          bundleModulesCount = wcResult.bundle.modules.size;
        } else if (Array.isArray(wcResult.bundle.modules)) {
          bundleModulesCount = wcResult.bundle.modules.length;
        }
      }

      const extra = {
        engine: "webcrack",
        sha256: input.sha256,
        code: outCode,
        bundle_modules_count: bundleModulesCount,
        truncated,
        algorithm_certified: false,
      };
      if (warnings.length > 0) {
        extra.warnings = warnings;
      }
      return makeResponse(true, "ok", null, extra);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      warnings.push(`webcrack failed (${msg.slice(0, 180)}); fell back to simplify.mjs`);
    }
  } else {
    warnings.push(
      forceFallback
        ? "webcrack bypassed; fell back to simplify.mjs"
        : `webcrack unavailable (${webcrackLoadError || "not installed"}); fell back to simplify.mjs`,
    );
  }

  // Fail-soft fallback to conservative simplify.mjs
  const simplified = simplifyJavaScript(input.code);
  if (simplified.partial_reason) {
    warnings.push(simplified.partial_reason);
  }
  const { text: outCode, truncated } = truncateString(simplified.code, maxChars);
  return makeResponse(true, "partial", null, {
    engine: "simplify-fallback",
    sha256: input.sha256,
    code: outCode,
    bundle_modules_count: 0,
    transforms_count: simplified.transforms_count,
    warnings,
    truncated,
    algorithm_certified: false,
  });
}

// ---------------------------------------------------------------------------
// Action 4: `detect_vmp`
// ---------------------------------------------------------------------------

const PC_NAME_RE =
  /^(?:v?pc|ip|eip|rip|sp|idx|index|pos|ptr|cursor|state|step|stage|_?s\d*)$/i;
const BYTECODE_NAME_RE =
  /(?:code|bytecode|program|prog|encoded|insns?|opcodes?|stream|ops|instructions)/i;
const HANDLER_NAME_RE =
  /(?:handlers?|dispatch|opTable|opcodeMap|opcodes?|vtable|table|jumptable|fns)/i;

export function actionDetectVmp(payload) {
  const input = resolveJsInput(payload);
  const source = input.code;
  const maxCandidates = clampInt(
    payload.max_candidates,
    50,
    1,
    200,
    "max_candidates",
  );

  if (!isBabelAvailable()) {
    return makeResponse(true, "partial", null, {
      sha256: input.sha256,
      candidates: [],
      candidates_count: 0,
      likely_jsvmp: false,
      has_nested_vm: false,
      has_wasm_glue: false,
      warning: "Babel AST parser unavailable",
      algorithm_certified: false,
    });
  }

  let ast;
  try {
    ast = parseJavaScript(source);
  } catch (err) {
    return makeResponse(true, "partial", null, {
      sha256: input.sha256,
      candidates: [],
      candidates_count: 0,
      likely_jsvmp: false,
      has_nested_vm: false,
      has_wasm_glue: false,
      parse_error: err instanceof Error ? err.message : String(err),
      algorithm_certified: false,
    });
  }

  const { traverse } = getBabelToolchain();

  const candidates = [];
  const dispatcherLoopNodes = new Set();
  const dispatcherFnNames = new Set();

  // Pass 1: Identify loops containing switches, mapped handler dispatchers,
  // handler tables, bytecode containers, nested VM indicators, and WASM glue.
  traverse(ast, {
    SwitchStatement(p) {
      const loopPath = findEnclosingLoopPath(p);
      const cases = p.node.cases ?? [];
      const nonDefaultCases = cases.filter((c) => c.test !== null);
      if (!loopPath && nonDefaultCases.length < 5) return;

      const disc = p.node.discriminant;
      const pcVars = extractPcVarsFromDiscriminant(disc);
      const mutatedVars = collectMutatedVarsInSwitch(p);
      let pcVar = pcVars.find((v) => mutatedVars.has(v)) || pcVars[0] || null;
      if (!pcVar) {
        for (const v of mutatedVars) {
          if (PC_NAME_RE.test(v)) {
            pcVar = v;
            break;
          }
        }
      }

      const signals = [];
      let score = 20;
      if (loopPath) {
        score += 30;
        signals.push(`inside_${loopPath.node.type}`);
        dispatcherLoopNodes.add(loopPath.node);
        const fnName = enclosingFunctionName(loopPath);
        if (fnName) dispatcherFnNames.add(fnName);
      }
      if (nonDefaultCases.length >= 3) {
        score += Math.min(25, nonDefaultCases.length * 3);
        signals.push(`${nonDefaultCases.length}_switch_cases`);
      }
      if (disc?.type === "MemberExpression" && disc.computed) {
        score += 15;
        signals.push("computed_bytecode_dispatch");
      }
      if (pcVar) {
        score += 10;
        signals.push(`pc_var:${pcVar}`);
      }
      if (pcVar && mutatedVars.has(pcVar)) {
        score += 10;
        signals.push("pc_mutated_in_cases");
      }

      // Check if nested inside another dispatcher loop
      const outerLoop = loopPath ? findEnclosingLoopPath(loopPath) : null;
      const isNested = Boolean(outerLoop && dispatcherLoopNodes.has(outerLoop.node));
      if (isNested) {
        signals.push("nested_dispatcher_loop");
        score = Math.min(100, score + 10);
      }

      const anchor = loopPath ? loopPath.node : p.node;
      candidates.push({
        kind: isNested ? "nested_vm" : "switch_dispatcher",
        loc: nodeLoc(anchor),
        switch_cases: nonDefaultCases.length,
        pc_var: pcVar,
        handler_count: nonDefaultCases.length,
        score: Math.min(100, score),
        snippet: compactSnippet(source, anchor.start, anchor.end),
        signals,
      });
    },

    // Mapped handler calls inside loops: handlers[op](ctx) or handlers[op].exec(ctx)
    CallExpression(p) {
      const callee = p.node.callee;
      const loopPath = findEnclosingLoopPath(p);
      if (loopPath) {
        let tableExpr = null;
        let indexExpr = null;
        if (callee?.type === "MemberExpression" && callee.computed) {
          tableExpr = callee.object;
          indexExpr = callee.property;
        } else if (
          callee?.type === "MemberExpression" &&
          !callee.computed &&
          callee.object?.type === "MemberExpression" &&
          callee.object.computed
        ) {
          tableExpr = callee.object.object;
          indexExpr = callee.object.property;
        }

        if (tableExpr && indexExpr) {
          const tableName = exprName(tableExpr);
          const pcVars = extractPcVarsFromDiscriminant(indexExpr);
          const pcVar = pcVars[0] || exprName(indexExpr);
          const looksLikeTable =
            (tableName && HANDLER_NAME_RE.test(tableName)) ||
            indexExpr.type === "MemberExpression" ||
            (pcVar && PC_NAME_RE.test(pcVar));
          if (looksLikeTable) {
            dispatcherLoopNodes.add(loopPath.node);
            const signals = ["mapped_dispatch_call_in_loop"];
            if (tableName) signals.push(`table:${tableName}`);
            candidates.push({
              kind: "mapped_handler_table",
              loc: nodeLoc(loopPath.node),
              switch_cases: 0,
              pc_var: pcVar || null,
              handler_count: 0,
              score: 78,
              snippet: compactSnippet(source, loopPath.node.start, loopPath.node.end),
              signals,
            });
          }
        }
      }

      // Check remapHandlers(...) or runNested(...)
      const calleeName = exprName(callee);
      if (calleeName && /remapHandlers/i.test(calleeName)) {
        candidates.push({
          kind: "mapped_handler_table",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: null,
          handler_count: 0,
          score: 72,
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals: ["opcode_remap_call"],
        });
      }
      if (calleeName && /(?:runNested|spawnVm|execInnerVm|callVm)/i.test(calleeName)) {
        candidates.push({
          kind: "nested_vm",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: null,
          handler_count: 0,
          score: 80,
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals: [`nested_vm_call:${calleeName}`],
        });
      }

      // Check WebAssembly.instantiate / instantiateStreaming
      if (
        callee?.type === "MemberExpression" &&
        callee.object?.type === "Identifier" &&
        callee.object.name === "WebAssembly"
      ) {
        const method = !callee.computed && callee.property?.type === "Identifier"
          ? callee.property.name
          : "call";
        candidates.push({
          kind: "wasm_glue",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: null,
          handler_count: 0,
          score: 65,
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals: [`WebAssembly.${method}`],
        });
      }
    },

    NewExpression(p) {
      const callee = p.node.callee;
      if (
        callee?.type === "MemberExpression" &&
        callee.object?.type === "Identifier" &&
        callee.object.name === "WebAssembly"
      ) {
        const cls = !callee.computed && callee.property?.type === "Identifier"
          ? callee.property.name
          : "Object";
        candidates.push({
          kind: "wasm_glue",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: null,
          handler_count: 0,
          score: 62,
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals: [`new WebAssembly.${cls}`],
        });
      }
    },

    // Handler table objects: { 0: fn, 1: fn, ... } or opcode maps { "0": 0x0d, ... }
    // and VM descriptor objects { dispatch: "switch"|"table", code: [...], handlers: ... }
    ObjectExpression(p) {
      const props = p.node.properties ?? [];
      if (props.length < 2) return;

      const propNames = new Set();
      let numericKeyCount = 0;
      let fnOrHandlerValueCount = 0;
      let numericValueCount = 0;
      let hasDispatchField = false;
      let dispatchValue = null;
      let hasNestedPrograms = false;
      let pcVarInHandlers = null;

      for (const prop of props) {
        if (prop.type !== "ObjectProperty" && prop.type !== "ObjectMethod") {
          continue;
        }
        const key = prop.key;
        let keyStr = null;
        if (key?.type === "NumericLiteral") {
          numericKeyCount += 1;
          keyStr = String(key.value);
        } else if (key?.type === "StringLiteral") {
          keyStr = key.value;
          if (/^(?:0x[0-9a-f]+|\d+)$/i.test(key.value)) {
            numericKeyCount += 1;
          }
        } else if (key?.type === "Identifier" && !prop.computed) {
          keyStr = key.name;
        }
        if (keyStr !== null) propNames.add(keyStr);

        if (keyStr === "dispatch" && prop.value?.type === "StringLiteral") {
          hasDispatchField = true;
          dispatchValue = prop.value.value;
        }
        if (keyStr === "nestedPrograms" || keyStr === "innerVm" || keyStr === "childVm") {
          hasNestedPrograms = true;
        }

        if (prop.type === "ObjectMethod") {
          fnOrHandlerValueCount += 1;
        } else if (prop.value) {
          const vt = prop.value.type;
          if (
            vt === "FunctionExpression" ||
            vt === "ArrowFunctionExpression" ||
            vt === "CallExpression"
          ) {
            fnOrHandlerValueCount += 1;
            if (!pcVarInHandlers) {
              const snippet = source.slice(prop.value.start, prop.value.end);
              const m = snippet.match(/\b(\w+\.pc|v?pc|ip)\s*(?:\+?=|--|\+\+)/);
              if (m) pcVarInHandlers = m[1];
            }
          } else if (vt === "NumericLiteral") {
            numericValueCount += 1;
          }
        }
      }

      if (hasNestedPrograms) {
        candidates.push({
          kind: "nested_vm",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: null,
          handler_count: 0,
          score: 76,
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals: ["nested_vm_descriptor"],
        });
      }

      if (hasDispatchField && (propNames.has("code") || propNames.has("handlers"))) {
        candidates.push({
          kind: dispatchValue === "table" ? "mapped_handler_table" : "switch_dispatcher",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: propNames.has("entry") ? "entry" : null,
          handler_count: 0,
          score: 70,
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals: [`vm_program_descriptor:${dispatchValue}`],
        });
      }

      // Numeric-keyed handler table ({ 0: ..., 1: ..., ... })
      if (numericKeyCount >= 4 && fnOrHandlerValueCount >= 4) {
        candidates.push({
          kind: "mapped_handler_table",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: pcVarInHandlers,
          handler_count: fnOrHandlerValueCount,
          score: Math.min(95, 58 + fnOrHandlerValueCount * 3),
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals: [
            `numeric_handler_table:${fnOrHandlerValueCount}`,
            ...(pcVarInHandlers ? [`pc_var:${pcVarInHandlers}`] : []),
          ],
        });
      } else if (numericKeyCount >= 5 && numericValueCount >= 5) {
        // Opcode remapping table: { "0": 0x0d, "1": 0x2f, ... }
        const parentName = bindingTargetName(p);
        const signals = [`opcode_map:${numericKeyCount}`];
        if (parentName) signals.push(`name:${parentName}`);
        candidates.push({
          kind: "mapped_handler_table",
          loc: nodeLoc(p.node),
          switch_cases: 0,
          pc_var: null,
          handler_count: numericKeyCount,
          score: Math.min(88, 55 + numericKeyCount * 3),
          snippet: compactSnippet(source, p.node.start, p.node.end),
          signals,
        });
      }
    },

    // Bytecode arrays: numeric arrays of length >= 6
    ArrayExpression(p) {
      const elems = p.node.elements ?? [];
      if (elems.length < 6) return;
      let numericCount = 0;
      for (const el of elems) {
        if (
          el?.type === "NumericLiteral" ||
          (el?.type === "UnaryExpression" &&
            el.operator === "-" &&
            el.argument?.type === "NumericLiteral")
        ) {
          numericCount += 1;
        }
      }
      const ratio = numericCount / elems.length;
      if (ratio < 0.75) return;

      const targetName = bindingTargetName(p);
      const nameMatch = Boolean(targetName && BYTECODE_NAME_RE.test(targetName));
      if (!nameMatch && elems.length < 12) return;

      const signals = [`numeric_array_len:${elems.length}`];
      if (targetName) signals.push(`name:${targetName}`);
      const score = Math.min(
        82,
        40 + (nameMatch ? 22 : 0) + Math.min(20, Math.floor(elems.length / 2)),
      );
      candidates.push({
        kind: "bytecode_container",
        loc: nodeLoc(p.node),
        switch_cases: 0,
        pc_var: null,
        handler_count: 0,
        score,
        snippet: compactSnippet(source, p.node.start, p.node.end),
        signals,
      });
    },
  });

  // Deduplicate candidates at identical (kind, start, end)
  const deduped = [];
  const seenKey = new Set();
  for (const c of candidates) {
    const key = `${c.kind}:${c.loc?.start ?? -1}:${c.loc?.end ?? -1}`;
    if (!seenKey.has(key)) {
      seenKey.add(key);
      deduped.push(c);
    }
  }

  deduped.sort((a, b) => b.score - a.score || (a.loc?.start ?? 0) - (b.loc?.start ?? 0));
  const capped = deduped.slice(0, maxCandidates);

  const hasNestedVm = capped.some((c) => c.kind === "nested_vm");
  const hasWasmGlue = capped.some((c) => c.kind === "wasm_glue");
  const topScore = capped.length > 0 ? capped[0].score : 0;
  const likelyJsvmp =
    topScore >= 60 ||
    capped.some(
      (c) =>
        c.kind === "switch_dispatcher" ||
        c.kind === "mapped_handler_table" ||
        c.kind === "nested_vm",
    );

  return makeResponse(true, "ok", null, {
    sha256: input.sha256,
    candidates: capped,
    candidates_count: capped.length,
    likely_jsvmp: likelyJsvmp,
    has_nested_vm: hasNestedVm,
    has_wasm_glue: hasWasmGlue,
    algorithm_certified: false,
  });
}

function findEnclosingLoopPath(path) {
  let cur = path.parentPath;
  while (cur) {
    if (cur.isFunction() || cur.isProgram()) return null;
    if (
      cur.isWhileStatement() ||
      cur.isDoWhileStatement() ||
      cur.isForStatement() ||
      cur.isForInStatement() ||
      cur.isForOfStatement()
    ) {
      return cur;
    }
    cur = cur.parentPath;
  }
  return null;
}

function enclosingFunctionName(path) {
  let cur = path.parentPath;
  while (cur) {
    if (cur.isFunctionDeclaration() && cur.node.id?.name) return cur.node.id.name;
    if (cur.isFunctionExpression()) {
      if (cur.node.id?.name) return cur.node.id.name;
      if (cur.parent?.type === "VariableDeclarator" && cur.parent.id?.type === "Identifier") {
        return cur.parent.id.name;
      }
    }
    if (cur.isArrowFunctionExpression()) {
      if (cur.parent?.type === "VariableDeclarator" && cur.parent.id?.type === "Identifier") {
        return cur.parent.id.name;
      }
    }
    cur = cur.parentPath;
  }
  return null;
}

function bindingTargetName(path) {
  const parent = path.parent;
  if (!parent) return null;
  if (parent.type === "VariableDeclarator" && parent.id?.type === "Identifier") {
    return parent.id.name;
  }
  if (parent.type === "ObjectProperty" && !parent.computed && parent.key?.type === "Identifier") {
    return parent.key.name;
  }
  if (parent.type === "ObjectProperty" && parent.key?.type === "StringLiteral") {
    return parent.key.value;
  }
  if (parent.type === "AssignmentExpression") {
    return exprName(parent.left);
  }
  return null;
}

function exprName(node) {
  if (!node) return null;
  if (node.type === "Identifier") return node.name;
  if (node.type === "MemberExpression") {
    const obj = exprName(node.object);
    const prop = !node.computed && node.property?.type === "Identifier"
      ? node.property.name
      : node.computed && node.property?.type === "StringLiteral"
        ? node.property.value
        : null;
    if (obj && prop) return `${obj}.${prop}`;
    return obj || prop;
  }
  return null;
}

function extractPcVarsFromDiscriminant(node) {
  const vars = [];
  const visit = (n) => {
    if (!n || typeof n !== "object") return;
    if (n.type === "Identifier") {
      vars.push(n.name);
      return;
    }
    if (n.type === "MemberExpression") {
      if (n.computed) {
        visit(n.property);
      } else {
        const full = exprName(n);
        if (full) vars.push(full);
      }
      return;
    }
    if (n.type === "UpdateExpression" || n.type === "UnaryExpression") {
      visit(n.argument);
      return;
    }
    if (n.type === "BinaryExpression" || n.type === "LogicalExpression") {
      visit(n.left);
      visit(n.right);
      return;
    }
    if (n.type === "ParenthesizedExpression") {
      visit(n.expression);
    }
  };
  visit(node);
  return [...new Set(vars)];
}

function collectMutatedVarsInSwitch(switchPath) {
  const mutated = new Set();
  switchPath.traverse({
    AssignmentExpression(p) {
      const name = exprName(p.node.left);
      if (name) mutated.add(name);
    },
    UpdateExpression(p) {
      const name = exprName(p.node.argument);
      if (name) mutated.add(name);
    },
  });
  return mutated;
}

// ---------------------------------------------------------------------------
// Isolated `node:vm` Browser Environment & Recursive Proxy
// ---------------------------------------------------------------------------

function flattenEnvStubs(envStubs) {
  const flat = new Map();
  if (!envStubs || typeof envStubs !== "object" || Array.isArray(envStubs)) {
    return flat;
  }
  const visit = (prefix, obj, depth) => {
    if (depth > 8) return;
    for (const [k, v] of Object.entries(obj)) {
      const fullKey = prefix ? `${prefix}.${k}` : k;
      if (
        v !== null &&
        typeof v === "object" &&
        !Array.isArray(v) &&
        Object.getPrototypeOf(v) === Object.prototype
      ) {
        flat.set(fullKey, v);
        visit(fullKey, v, depth + 1);
      } else {
        flat.set(fullKey, v);
      }
    }
  };
  visit("", envStubs, 0);
  return flat;
}

function createMulberry32(seed) {
  let a = seed >>> 0;
  return function nextRandom() {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const IGNORED_PROXY_PROPS = new Set([
  "then",
  "catch",
  "finally",
  "toJSON",
  "valueOf",
  "toString",
  "constructor",
  "prototype",
  "__proto__",
  "$$typeof",
  "inspect",
  "nodeType",
]);

function createBrowserSandbox({ envStubs = null, deterministicEnv = true } = {}) {
  const stubMap = flattenEnvStubs(envStubs);
  const missingMap = new Map(); // key: `${path}\0${kind}` -> { path, kind, count }
  const sinks = [];
  const consoleLogs = [];
  const fapTriggers = new Set();

  const recordMissing = (propPath, kind) => {
    if (stubMap.has(propPath)) return;
    // Also check without leading `window.` / `self.` / `globalThis.`
    const stripped = propPath.replace(/^(?:window|self|globalThis)\./, "");
    if (stubMap.has(stripped) || stubMap.has(`window.${stripped}`)) return;

    const key = `${propPath}\0${kind}`;
    const existing = missingMap.get(key);
    if (existing) {
      existing.count += 1;
    } else if (missingMap.size < MAX_MISSING_ENV) {
      missingMap.set(key, { path: propPath, kind, count: 1 });
    }

    // Heuristic triggers for FAP recommendation
    if (
      /Canvas|WebGL|getContext|toDataURL|getImageData|fillText|AudioContext|RTCPeerConnection/i.test(
        propPath,
      )
    ) {
      fapTriggers.add("canvas_or_webgl_fingerprint");
    } else if (
      /webdriver|plugins|mimeTypes|permissions|chrome\.runtime|outerWidth|deviceMemory/i.test(
        propPath,
      )
    ) {
      fapTriggers.add("anti_bot_browser_probe");
    } else if (/WebAssembly/i.test(propPath)) {
      fapTriggers.add("wasm_host_interaction");
    } else if (
      /getBoundingClientRect|offsetWidth|offsetHeight|getComputedStyle|fonts/i.test(
        propPath,
      )
    ) {
      fapTriggers.add("real_dom_layout_probe");
    }
  };

  const recordSink = (kind, detail) => {
    if (sinks.length < MAX_SINKS) {
      sinks.push({
        kind,
        detail:
          typeof detail === "string"
            ? detail.slice(0, 512)
            : shortValuePreview(detail, 256),
      });
    }
    if (kind === "fetch" || kind === "XHR" || kind === "sendBeacon") {
      fapTriggers.add("network_endpoint_sink");
    } else if (kind === "cookie") {
      fapTriggers.add("document_cookie_access");
    }
  };

  const getStub = (propPath, fallback) => {
    if (stubMap.has(propPath)) return stubMap.get(propPath);
    const stripped = propPath.replace(/^(?:window|self|globalThis)\./, "");
    if (stubMap.has(stripped)) return stubMap.get(stripped);
    if (stubMap.has(`window.${stripped}`)) return stubMap.get(`window.${stripped}`);
    return fallback;
  };

  const hasStub = (propPath) => {
    if (stubMap.has(propPath)) return true;
    const stripped = propPath.replace(/^(?:window|self|globalThis)\./, "");
    return stubMap.has(stripped) || stubMap.has(`window.${stripped}`);
  };

  // Recursive callable proxy for any unstubbed browser object/property chain
  const makeRecursiveProxy = (basePath, baseObj = null, depth = 0) => {
    const target = function proxyCallable() {};
    const localStore = new Map();

    return new Proxy(target, {
      get(tgt, prop, receiver) {
        if (prop === Symbol.toPrimitive) {
          return (hint) => (hint === "number" ? 0 : "");
        }
        if (prop === Symbol.toStringTag) {
          return basePath;
        }
        if (typeof prop === "symbol") {
          if (baseObj && prop in baseObj) return Reflect.get(baseObj, prop, baseObj);
          return Reflect.get(tgt, prop, receiver);
        }
        if (prop === "toString") return () => `[object ${basePath}]`;
        if (prop === "valueOf") return () => 0;

        const childPath = `${basePath}.${prop}`;
        if (localStore.has(prop)) {
          return localStore.get(prop);
        }
        if (hasStub(childPath)) {
          const val = getStub(childPath, undefined);
          if (
            val !== null &&
            typeof val === "object" &&
            !Array.isArray(val) &&
            Object.getPrototypeOf(val) === Object.prototype
          ) {
            return makeRecursiveProxy(childPath, val, depth + 1);
          }
          return val;
        }
        if (baseObj && Object.prototype.hasOwnProperty.call(baseObj, prop)) {
          return Reflect.get(baseObj, prop, baseObj);
        }
        if (IGNORED_PROXY_PROPS.has(prop)) {
          return undefined;
        }
        recordMissing(childPath, "property");
        if (depth >= 8) return undefined;
        return makeRecursiveProxy(childPath, null, depth + 1);
      },

      set(_tgt, prop, value) {
        if (typeof prop === "string") {
          const childPath = `${basePath}.${prop}`;
          localStore.set(prop, value);
          if (!hasStub(childPath)) {
            recordMissing(childPath, "set");
          }
        }
        return true;
      },

      apply(_tgt, _thisArg, _args) {
        recordMissing(basePath, "method");
        if (depth >= 8) return undefined;
        return makeRecursiveProxy(`${basePath}()`, null, depth + 1);
      },

      construct(_tgt, _args) {
        recordMissing(basePath, "construct");
        if (depth >= 8) return {};
        return makeRecursiveProxy(`new ${basePath}()`, null, depth + 1);
      },

      has(tgt, prop) {
        if (typeof prop !== "string") return Reflect.has(tgt, prop);
        const childPath = `${basePath}.${prop}`;
        if (
          localStore.has(prop) ||
          hasStub(childPath) ||
          (baseObj && prop in baseObj)
        ) {
          return true;
        }
        return false;
      },
    });
  };

  // Deterministic PRNG & Clocks
  const nextRand = createMulberry32(0x1337c0de);
  const FIXED_EPOCH_MS = 1700000000000;
  let perfCounter = 100.0;

  // Storage factory (localStorage / sessionStorage)
  const makeStorage = (name) => {
    const store = new Map();
    const base = {
      getItem(k) {
        const key = String(k);
        if (!store.has(key)) recordMissing(`${name}.${key}`, "property");
        return store.has(key) ? store.get(key) : null;
      },
      setItem(k, v) {
        store.set(String(k), String(v));
      },
      removeItem(k) {
        store.delete(String(k));
      },
      clear() {
        store.clear();
      },
      key(i) {
        return Array.from(store.keys())[i] ?? null;
      },
      get length() {
        return store.size;
      },
    };
    return makeRecursiveProxy(name, base);
  };

  // CanvasRenderingContext2D stub
  function CanvasRenderingContext2D() {}
  CanvasRenderingContext2D.prototype.fillText = function fillText(text) {
    recordMissing("CanvasRenderingContext2D.fillText", "method");
    fapTriggers.add("canvas_or_webgl_fingerprint");
    return String(text ?? "");
  };
  CanvasRenderingContext2D.prototype.measureText = function measureText(text) {
    recordMissing("CanvasRenderingContext2D.measureText", "method");
    fapTriggers.add("canvas_or_webgl_fingerprint");
    return { width: String(text ?? "").length * 8 };
  };
  CanvasRenderingContext2D.prototype.getImageData = function getImageData(
    _x,
    _y,
    w = 1,
    h = 1,
  ) {
    recordMissing("CanvasRenderingContext2D.getImageData", "method");
    fapTriggers.add("canvas_or_webgl_fingerprint");
    const size = Math.min(Math.max(1, (w | 0) * (h | 0) * 4), 1024);
    return { width: w | 0, height: h | 0, data: new Uint8ClampedArray(size) };
  };

  const makeCanvasContextProxy = (type) => {
    fapTriggers.add("canvas_or_webgl_fingerprint");
    recordMissing(`canvas.getContext(${String(type)})`, "method");
    const protoMethods = {
      fillText: CanvasRenderingContext2D.prototype.fillText,
      measureText: CanvasRenderingContext2D.prototype.measureText,
      getImageData: CanvasRenderingContext2D.prototype.getImageData,
      fillRect() {
        recordMissing("CanvasRenderingContext2D.fillRect", "method");
      },
      beginPath() {},
      arc() {},
      fill() {},
      stroke() {},
      getParameter(p) {
        recordMissing(`WebGLRenderingContext.getParameter(${String(p)})`, "method");
        return "";
      },
      getExtension(name) {
        recordMissing(`WebGLRenderingContext.getExtension(${String(name)})`, "method");
        return makeRecursiveProxy(`WebGLExtension.${String(name)}`);
      },
    };
    return makeRecursiveProxy(
      type === "2d" ? "CanvasRenderingContext2D" : `WebGLContext(${type})`,
      protoMethods,
    );
  };

  // Location
  const defaultLocation = {
    href: "https://example.invalid/",
    protocol: "https:",
    host: "example.invalid",
    hostname: "example.invalid",
    port: "",
    pathname: "/",
    search: "",
    hash: "",
    origin: "https://example.invalid",
    assign(url) {
      recordSink("location_assign", String(url));
    },
    replace(url) {
      recordSink("location_replace", String(url));
    },
    reload() {},
  };
  const locationProxy = makeBrowserObjectProxy(
    "location",
    defaultLocation,
    hasStub,
    getStub,
    recordMissing,
    makeRecursiveProxy,
  );

  // Document
  let cookieJar = String(getStub("document.cookie", ""));
  const documentTarget = {
    location: locationProxy,
    readyState: "complete",
    URL: getStub("location.href", "https://example.invalid/"),
    domain: getStub("location.hostname", "example.invalid"),
    referrer: "",
    title: "",
    head: makeRecursiveProxy("document.head"),
    body: makeRecursiveProxy("document.body"),
    documentElement: makeRecursiveProxy("document.documentElement"),
    createElement(tag) {
      const tName = String(tag || "div").toLowerCase();
      recordMissing(`document.createElement(${tName})`, "method");
      const elBase = {
        tagName: tName.toUpperCase(),
        style: makeRecursiveProxy(`element.${tName}.style`),
        setAttribute() {},
        getAttribute(attr) {
          recordMissing(`element.${tName}.getAttribute(${String(attr)})`, "method");
          return null;
        },
        appendChild(c) {
          return c;
        },
        addEventListener() {},
      };
      if (tName === "canvas") {
        fapTriggers.add("canvas_or_webgl_fingerprint");
        elBase.width = 300;
        elBase.height = 150;
        elBase.getContext = (ctxType) => makeCanvasContextProxy(ctxType);
        elBase.toDataURL = () => {
          recordMissing("canvas.toDataURL", "method");
          fapTriggers.add("canvas_or_webgl_fingerprint");
          return "data:image/png;base64,";
        };
      }
      return makeRecursiveProxy(`element.${tName}`, elBase);
    },
    getElementById(id) {
      recordMissing(`document.getElementById(${String(id)})`, "method");
      return makeRecursiveProxy(`document.id.${String(id)}`);
    },
    querySelector(sel) {
      recordMissing(`document.querySelector(${String(sel)})`, "method");
      return makeRecursiveProxy(`document.qs.${String(sel)}`);
    },
    querySelectorAll(sel) {
      recordMissing(`document.querySelectorAll(${String(sel)})`, "method");
      return [];
    },
    addEventListener(ev) {
      recordMissing(`document.addEventListener(${String(ev)})`, "method");
    },
    removeEventListener() {},
  };

  const documentProxy = new Proxy(documentTarget, {
    get(tgt, prop) {
      if (typeof prop === "symbol") return Reflect.get(tgt, prop);
      if (prop === "cookie") {
        recordSink("cookie", `read:${cookieJar}`);
        if (!hasStub("document.cookie")) {
          recordMissing("document.cookie", "property");
        }
        return cookieJar;
      }
      const p = `document.${prop}`;
      if (hasStub(p)) return getStub(p);
      if (Object.prototype.hasOwnProperty.call(tgt, prop)) {
        // Track reads of unstubbed default document properties too
        if (
          typeof tgt[prop] !== "function" &&
          !["head", "body", "documentElement", "location"].includes(prop)
        ) {
          recordMissing(p, "property");
        }
        return tgt[prop];
      }
      if (IGNORED_PROXY_PROPS.has(prop)) return undefined;
      recordMissing(p, "property");
      return makeRecursiveProxy(p);
    },
    set(tgt, prop, val) {
      if (prop === "cookie") {
        cookieJar = String(val);
        recordSink("cookie", `write:${cookieJar}`);
        return true;
      }
      tgt[prop] = val;
      return true;
    },
  });

  // Navigator
  const defaultNavigator = {
    userAgent:
      "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    platform: "Linux x86_64",
    language: "en-US",
    languages: ["en-US", "en"],
    hardwareConcurrency: 4,
    webdriver: false,
    cookieEnabled: true,
    vendor: "",
    plugins: [],
    mimeTypes: [],
    sendBeacon(url, data) {
      recordSink("sendBeacon", `${String(url)} (${shortValuePreview(data, 64)})`);
      return true;
    },
  };
  const navigatorProxy = makeBrowserObjectProxy(
    "navigator",
    defaultNavigator,
    hasStub,
    getStub,
    recordMissing,
    makeRecursiveProxy,
  );

  // Screen & History
  const screenProxy = makeBrowserObjectProxy(
    "screen",
    {
      width: 1920,
      height: 1080,
      availWidth: 1920,
      availHeight: 1040,
      colorDepth: 24,
      pixelDepth: 24,
    },
    hasStub,
    getStub,
    recordMissing,
    makeRecursiveProxy,
  );

  const historyProxy = makeBrowserObjectProxy(
    "history",
    {
      length: 1,
      state: null,
      pushState() {},
      replaceState() {},
      back() {},
      forward() {},
      go() {},
    },
    hasStub,
    getStub,
    recordMissing,
    makeRecursiveProxy,
  );

  // Crypto
  const cryptoProxy = makeBrowserObjectProxy(
    "crypto",
    {
      getRandomValues(typedArray) {
        if (typedArray && typeof typedArray.length === "number") {
          for (let i = 0; i < typedArray.length; i += 1) {
            typedArray[i] = Math.floor(
              (deterministicEnv ? nextRand() : Math.random()) * 256,
            );
          }
        }
        return typedArray;
      },
      subtle: makeRecursiveProxy("crypto.subtle"),
    },
    hasStub,
    getStub,
    recordMissing,
    makeRecursiveProxy,
  );

  // Performance
  const performanceProxy = makeBrowserObjectProxy(
    "performance",
    {
      timeOrigin: FIXED_EPOCH_MS,
      now() {
        if (deterministicEnv) {
          perfCounter += 1.0;
          return perfCounter;
        }
        return Date.now() - FIXED_EPOCH_MS;
      },
      timing: makeRecursiveProxy("performance.timing"),
    },
    hasStub,
    getStub,
    recordMissing,
    makeRecursiveProxy,
  );

  // XMLHttpRequest sink stub (zero network I/O)
  class XMLHttpRequestStub {
    constructor() {
      this._method = "GET";
      this._url = "";
      this._headers = {};
      this.readyState = 0;
      this.status = 200;
      this.responseText = "";
      this.response = "";
    }
    open(method, url) {
      this._method = String(method || "GET");
      this._url = String(url || "");
      this.readyState = 1;
    }
    setRequestHeader(k, v) {
      this._headers[String(k)] = String(v);
    }
    send(body) {
      recordSink(
        "XHR",
        `${this._method} ${this._url}${body !== undefined ? ` body=${shortValuePreview(body, 96)}` : ""}`,
      );
      this.readyState = 4;
      if (typeof this.onreadystatechange === "function") {
        try {
          this.onreadystatechange();
        } catch {
          // ignore callback failure
        }
      }
      if (typeof this.onload === "function") {
        try {
          this.onload();
        } catch {
          // ignore callback failure
        }
      }
    }
    getAllResponseHeaders() {
      return "";
    }
    getResponseHeader() {
      return null;
    }
    abort() {}
  }

  // fetch sink stub (zero network I/O)
  function fetchStub(resource, init = {}) {
    const url =
      typeof resource === "string"
        ? resource
        : resource?.url
          ? String(resource.url)
          : String(resource);
    const method = String(init?.method || "GET").toUpperCase();
    recordSink(
      "fetch",
      `${method} ${url}${init?.body !== undefined ? ` body=${shortValuePreview(init.body, 96)}` : ""}`,
    );
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: new Map(),
      text: async () => "",
      json: async () => ({}),
      arrayBuffer: async () => new ArrayBuffer(0),
    });
  }

  // atob / btoa
  const atobImpl = (str) => Buffer.from(String(str), "base64").toString("binary");
  const btoaImpl = (str) => Buffer.from(String(str), "binary").toString("base64");

  // Console collector
  const makeLogFn = (level) => (...args) => {
    if (consoleLogs.length < MAX_CONSOLE_LOGS) {
      const msg = args
        .map((a) => (typeof a === "string" ? a : shortValuePreview(a, 128)))
        .join(" ")
        .slice(0, 512);
      consoleLogs.push(`[${level}] ${msg}`);
    }
  };
  const consoleStub = {
    log: makeLogFn("log"),
    info: makeLogFn("info"),
    warn: makeLogFn("warn"),
    error: makeLogFn("error"),
    debug: makeLogFn("debug"),
  };

  // Timer stubs (non-blocking, no dangling handles)
  let nextTimerId = 1;
  const setTimeoutStub = (_fn, _delay) => {
    recordMissing("setTimeout", "method");
    return nextTimerId++;
  };
  const setIntervalStub = (_fn, _delay) => {
    recordMissing("setInterval", "method");
    return nextTimerId++;
  };
  const clearTimerStub = () => {};

  // WebAssembly tracker proxy (records probe & triggers FAP recommendation)
  const wasmProxy = makeRecursiveProxy("WebAssembly");

  // Sandbox global object
  const sandbox = {
    document: documentProxy,
    navigator: navigatorProxy,
    location: locationProxy,
    screen: screenProxy,
    history: historyProxy,
    localStorage: makeStorage("localStorage"),
    sessionStorage: makeStorage("sessionStorage"),
    crypto: cryptoProxy,
    performance: performanceProxy,
    XMLHttpRequest: XMLHttpRequestStub,
    fetch: fetchStub,
    CanvasRenderingContext2D,
    atob: atobImpl,
    btoa: btoaImpl,
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
    setTimeout: setTimeoutStub,
    clearTimeout: clearTimerStub,
    setInterval: setIntervalStub,
    clearInterval: clearTimerStub,
    requestAnimationFrame: setTimeoutStub,
    cancelAnimationFrame: clearTimerStub,
    console: consoleStub,
    WebAssembly: wasmProxy,
    addEventListener(ev) {
      recordMissing(`window.addEventListener(${String(ev)})`, "method");
    },
    removeEventListener() {},
    getComputedStyle() {
      recordMissing("window.getComputedStyle", "method");
      fapTriggers.add("real_dom_layout_probe");
      return makeRecursiveProxy("CSSStyleDeclaration");
    },
  };

  // Apply top-level user env_stubs onto sandbox (for globals like `window.foo` or `foo`)
  for (const [k, v] of stubMap.entries()) {
    const topMatch = k.match(/^(?:window\.|self\.|globalThis\.)?([^.]+)$/);
    if (topMatch) {
      const name = topMatch[1];
      if (
        ![
          "document",
          "navigator",
          "location",
          "screen",
          "history",
          "localStorage",
          "sessionStorage",
          "crypto",
          "performance",
        ].includes(name)
      ) {
        sandbox[name] = v;
      }
    }
  }

  // `window` / `self` / `top` / `parent` proxy over `sandbox` so missing `window.*`
  // reads are recorded while defined globals and assignments work seamlessly.
  const windowProxy = new Proxy(sandbox, {
    get(tgt, prop, receiver) {
      if (typeof prop === "symbol") return Reflect.get(tgt, prop, receiver);
      if (prop === "window" || prop === "self" || prop === "top" || prop === "parent" || prop === "frames") {
        return windowProxy;
      }
      if (prop in tgt) return tgt[prop];
      if (hasStub(`window.${prop}`)) return getStub(`window.${prop}`);
      if (IGNORED_PROXY_PROPS.has(prop)) return undefined;
      // Do not falsely flag standard JS built-ins that live on the VM global
      if (STANDARD_JS_BUILTINS.has(prop)) return undefined;
      recordMissing(`window.${prop}`, "property");
      return makeRecursiveProxy(`window.${prop}`);
    },
    set(tgt, prop, val) {
      tgt[prop] = val;
      return true;
    },
  });

  sandbox.window = windowProxy;
  sandbox.self = windowProxy;
  sandbox.top = windowProxy;
  sandbox.parent = windowProxy;
  sandbox.frames = windowProxy;

  // Create isolated VM context
  const context = vm.createContext(sandbox, {
    name: "js-sidecar-sandbox",
    codeGeneration: {
      strings: true,
      wasm: false,
    },
  });

  // Instrument inside-context built-ins: deterministic Math.random / Date.now,
  // and eval / Function sink recording.
  sandbox.__sidecar_record_sink = recordSink;
  sandbox.__sidecar_next_rand = nextRand;
  sandbox.__sidecar_fixed_epoch = FIXED_EPOCH_MS;

  const bootstrapCode = `
    (function () {
      const __recSink = __sidecar_record_sink;
      const __nextRand = __sidecar_next_rand;
      const __fixedEpoch = __sidecar_fixed_epoch;
      delete globalThis.__sidecar_record_sink;
      delete globalThis.__sidecar_next_rand;
      delete globalThis.__sidecar_fixed_epoch;

      ${
        deterministicEnv
          ? `
      Math.random = function random() { return __nextRand(); };
      const __OrigDate = Date;
      function DeterministicDate(...args) {
        if (new.target) {
          if (args.length === 0) return new __OrigDate(__fixedEpoch);
          return new __OrigDate(...args);
        }
        return new __OrigDate(__fixedEpoch).toString();
      }
      DeterministicDate.prototype = __OrigDate.prototype;
      DeterministicDate.now = function now() { return __fixedEpoch; };
      DeterministicDate.parse = __OrigDate.parse.bind(__OrigDate);
      DeterministicDate.UTC = __OrigDate.UTC.bind(__OrigDate);
      Object.defineProperty(globalThis, "Date", {
        value: DeterministicDate,
        writable: true,
        configurable: true,
      });
      `
          : ""
      }

      const __OrigEval = globalThis.eval;
      globalThis.eval = function eval(code) {
        __recSink("eval", typeof code === "string" ? code.slice(0, 256) : String(code));
        return __OrigEval(code);
      };

      const __OrigFunction = globalThis.Function;
      function TrackedFunction(...args) {
        const body = args.length > 0 ? String(args[args.length - 1]) : "";
        __recSink("Function", body.slice(0, 256));
        return __OrigFunction(...args);
      }
      TrackedFunction.prototype = __OrigFunction.prototype;
      Object.defineProperty(globalThis, "Function", {
        value: TrackedFunction,
        writable: true,
        configurable: true,
      });
    })();
  `;

  vm.runInContext(bootstrapCode, context, { timeout: 500 });

  return {
    context,
    sandbox,
    getMissingEnv: () =>
      Array.from(missingMap.values()).sort(
        (a, b) => b.count - a.count || a.path.localeCompare(b.path),
      ),
    getSinks: () => sinks,
    getConsoleLogs: () => consoleLogs,
    evaluateFapRecommendation: (hadError, errorMsg) => {
      const missing = Array.from(missingMap.values());
      const reasons = [];
      if (fapTriggers.has("canvas_or_webgl_fingerprint")) {
        reasons.push("Canvas/WebGL fingerprinting APIs probed");
      }
      if (fapTriggers.has("anti_bot_browser_probe")) {
        reasons.push("anti-bot browser fingerprint properties probed");
      }
      if (fapTriggers.has("wasm_host_interaction")) {
        reasons.push("WebAssembly browser host interaction detected");
      }
      if (fapTriggers.has("real_dom_layout_probe")) {
        reasons.push("real DOM layout/style measurement probed");
      }
      if (fapTriggers.has("network_endpoint_sink")) {
        reasons.push("live fetch/XHR network sink invoked");
      }
      if (fapTriggers.has("document_cookie_access")) {
        reasons.push("document.cookie read/write detected");
      }
      if (missing.length >= 5) {
        reasons.push(`${missing.length} unstubbed browser environment properties probed`);
      }
      if (hadError && reasons.length === 0 && missing.length > 0) {
        reasons.push(`execution failed after probing browser environment (${String(errorMsg).slice(0, 100)})`);
      }
      return {
        fap_recommended: reasons.length > 0,
        fap_reason: reasons.length > 0 ? reasons.join("; ") : null,
      };
    },
  };
}

function makeBrowserObjectProxy(
  name,
  defaults,
  hasStub,
  getStub,
  recordMissing,
  makeRecursiveProxy,
) {
  const localOverrides = new Map();
  return new Proxy(defaults, {
    get(tgt, prop) {
      if (typeof prop === "symbol") return Reflect.get(tgt, prop);
      if (localOverrides.has(prop)) return localOverrides.get(prop);
      const fullPath = `${name}.${prop}`;
      if (hasStub(fullPath)) return getStub(fullPath);
      if (Object.prototype.hasOwnProperty.call(tgt, prop)) {
        const val = tgt[prop];
        if (typeof val !== "function") {
          recordMissing(fullPath, "property");
        }
        return val;
      }
      if (IGNORED_PROXY_PROPS.has(prop)) return undefined;
      recordMissing(fullPath, "property");
      return makeRecursiveProxy(fullPath);
    },
    set(_tgt, prop, val) {
      if (typeof prop === "string") {
        localOverrides.set(prop, val);
      }
      return true;
    },
  });
}

const STANDARD_JS_BUILTINS = new Set([
  "Object",
  "Function",
  "Array",
  "Number",
  "String",
  "Boolean",
  "Symbol",
  "BigInt",
  "Math",
  "Date",
  "RegExp",
  "Error",
  "TypeError",
  "RangeError",
  "SyntaxError",
  "ReferenceError",
  "URIError",
  "EvalError",
  "Promise",
  "Map",
  "Set",
  "WeakMap",
  "WeakSet",
  "ArrayBuffer",
  "SharedArrayBuffer",
  "DataView",
  "Int8Array",
  "Uint8Array",
  "Uint8ClampedArray",
  "Int16Array",
  "Uint16Array",
  "Int32Array",
  "Uint32Array",
  "Float32Array",
  "Float64Array",
  "BigInt64Array",
  "BigUint64Array",
  "JSON",
  "Reflect",
  "Proxy",
  "Intl",
  "Infinity",
  "NaN",
  "undefined",
  "isNaN",
  "isFinite",
  "parseInt",
  "parseFloat",
  "encodeURI",
  "decodeURI",
  "encodeURIComponent",
  "decodeURIComponent",
  "escape",
  "unescape",
  "globalThis",
  "eval",
]);

function isVmTimeoutError(err) {
  if (!err) return false;
  const msg = err instanceof Error ? err.message : String(err);
  return (
    err.code === "ERR_SCRIPT_EXECUTION_TIMEOUT" ||
    /Script execution timed out/i.test(msg)
  );
}

// ---------------------------------------------------------------------------
// Action 5: `env_probe`
// ---------------------------------------------------------------------------

export function actionEnvProbe(payload) {
  const input = resolveJsInput(payload);
  const timeoutMs = clampInt(
    payload.timeout_ms,
    DEFAULT_VM_TIMEOUT_MS,
    MIN_VM_TIMEOUT_MS,
    MAX_VM_TIMEOUT_MS,
    "timeout_ms",
  );
  const deterministicEnv = parseBool(payload.deterministic_env, true);
  const envStubs = payload.env_stubs ?? null;
  if (
    envStubs !== null &&
    (typeof envStubs !== "object" || Array.isArray(envStubs))
  ) {
    throw new JsInputError("'env_stubs' must be a JSON object");
  }
  const callExpr =
    payload.call_expr !== undefined && payload.call_expr !== null
      ? String(payload.call_expr)
      : null;

  const env = createBrowserSandbox({ envStubs, deterministicEnv });

  let retVal = null;
  let execOk = true;
  let execStatus = "ok";
  let execError = null;

  const started = Date.now();
  try {
    const mainScript = new vm.Script(input.code, { filename: "target.js" });
    retVal = mainScript.runInContext(env.context, { timeout: timeoutMs });

    if (callExpr && callExpr.trim()) {
      const remaining = Math.max(10, timeoutMs - (Date.now() - started));
      const callScript = new vm.Script(callExpr, { filename: "call_expr.js" });
      retVal = callScript.runInContext(env.context, { timeout: remaining });
    }
  } catch (err) {
    execOk = false;
    const msg = err instanceof Error ? err.message : String(err);
    if (isVmTimeoutError(err)) {
      execStatus = "timeout";
      execError = `vm_timeout (exceeded ${timeoutMs}ms)`;
    } else {
      execStatus = "runtime_error";
      execError = msg;
    }
  }

  const missingEnv = env.getMissingEnv();
  const sinks = env.getSinks();
  const consoleLogs = env.getConsoleLogs();
  const fap = env.evaluateFapRecommendation(!execOk, execError);

  return makeResponse(execOk, execStatus, execError, {
    sha256: input.sha256,
    ret: serializeSafe(retVal),
    missing_env: missingEnv,
    missing_env_count: missingEnv.length,
    sinks,
    console_logs: consoleLogs,
    deterministic_env: deterministicEnv,
    fap_recommended: fap.fap_recommended,
    fap_reason: fap.fap_reason,
    algorithm_certified: false,
  });
}

// ---------------------------------------------------------------------------
// Action 6: `trace`
// ---------------------------------------------------------------------------

function instrumentForTrace(source, traceOps) {
  const { traverse, generate, t } = getBabelToolchain();
  const ast = parseJavaScript(source);

  const sites = new Map(); // siteId -> { id, kind, label, line, column }
  let nextSiteId = 1;
  const registerSite = (kind, label, node) => {
    const id = nextSiteId++;
    sites.set(id, {
      id,
      kind,
      label,
      line: node?.loc?.start?.line ?? null,
      column: node?.loc?.start?.column ?? null,
    });
    return id;
  };

  const wantSwitch = traceOps.has("switch");
  const wantCall = traceOps.has("call");
  const wantBinary = traceOps.has("binary");
  const wantPropRead = traceOps.has("prop_read");
  const wantPropWrite = traceOps.has("prop_write");

  const isHelperCall = (node) =>
    node?.type === "CallExpression" &&
    node.callee?.type === "Identifier" &&
    node.callee.name.startsWith("__tr_");

  traverse(ast, {
    SwitchStatement(p) {
      if (!wantSwitch) return;
      if (isHelperCall(p.node.discriminant)) return;
      const label = compactSnippet(
        source,
        p.node.discriminant.start,
        p.node.discriminant.end,
        60,
      ) || "switch";
      const sid = registerSite("switch", label, p.node);
      p.node.discriminant = t.callExpression(t.identifier("__tr_sw"), [
        t.numericLiteral(sid),
        p.node.discriminant,
      ]);
    },

    CallExpression: {
      exit(p) {
        if (!wantCall) return;
        if (isHelperCall(p.node)) return;
        if (p.node.callee?.type === "Super" || p.node.callee?.type === "Import") {
          return;
        }
        const calleeLabel =
          exprName(p.node.callee) ||
          compactSnippet(source, p.node.callee?.start, p.node.callee?.end, 48) ||
          "<call>";
        const sid = registerSite("call", calleeLabel, p.node);
        const orig = p.node;
        const wrapped = t.callExpression(t.identifier("__tr_call"), [
          t.numericLiteral(sid),
          orig,
        ]);
        p.replaceWith(wrapped);
        p.skip();
      },
    },

    BinaryExpression: {
      exit(p) {
        if (!wantBinary) return;
        if (isHelperCall(p.parent)) return;
        const sid = registerSite("binary", p.node.operator, p.node);
        const orig = p.node;
        const wrapped = t.callExpression(t.identifier("__tr_bin"), [
          t.numericLiteral(sid),
          orig,
        ]);
        p.replaceWith(wrapped);
        p.skip();
      },
    },

    AssignmentExpression: {
      exit(p) {
        if (!wantPropWrite) return;
        if (p.node.operator !== "=") return;
        const left = p.node.left;
        if (left?.type !== "MemberExpression") return;
        if (left.object?.type === "Super") return;

        const objName = exprName(left.object) || "<obj>";
        const keyNode = left.computed
          ? left.property
          : left.property?.type === "Identifier"
            ? t.stringLiteral(left.property.name)
            : null;
        if (!keyNode) return;

        const label = left.computed
          ? `${objName}[]`
          : `${objName}.${left.property.name}`;
        const sid = registerSite("prop_write", label, p.node);
        const wrapped = t.callExpression(t.identifier("__tr_set"), [
          t.numericLiteral(sid),
          left.object,
          keyNode,
          p.node.right,
        ]);
        p.replaceWith(wrapped);
        p.skip();
      },
    },

    MemberExpression: {
      exit(p) {
        if (!wantPropRead) return;
        if (p.node.object?.type === "Super") return;
        const parent = p.parentPath;
        if (!parent) return;

        // Never instrument LHS of assignments, updates, delete, for-in/of, or Call/New callee (preserves `this`)
        if (parent.isAssignmentExpression() && parent.node.left === p.node) return;
        if (parent.isAssignmentPattern() && parent.node.left === p.node) return;
        if (parent.isUpdateExpression()) return;
        if (parent.isUnaryExpression() && parent.node.operator === "delete") return;
        if (
          (parent.isForInStatement() || parent.isForOfStatement()) &&
          parent.node.left === p.node
        ) {
          return;
        }
        if (
          (parent.isCallExpression() || parent.isNewExpression()) &&
          parent.node.callee === p.node
        ) {
          return;
        }
        if (parent.isTaggedTemplateExpression() && parent.node.tag === p.node) {
          return;
        }
        if (
          parent.isCallExpression() &&
          parent.node.callee?.type === "Identifier" &&
          parent.node.callee.name === "__tr_set"
        ) {
          return;
        }

        const objName = exprName(p.node.object) || "<obj>";
        const keyNode = p.node.computed
          ? p.node.property
          : p.node.property?.type === "Identifier"
            ? t.stringLiteral(p.node.property.name)
            : null;
        if (!keyNode) return;

        const label = p.node.computed
          ? `${objName}[]`
          : `${objName}.${p.node.property.name}`;
        const sid = registerSite("prop_read", label, p.node);
        const wrapped = t.callExpression(t.identifier("__tr_get"), [
          t.numericLiteral(sid),
          p.node.object,
          keyNode,
        ]);
        p.replaceWith(wrapped);
        p.skip();
      },
    },
  });

  const generated = generate(ast, { compact: false }, source).code;
  return { code: generated, sites };
}

function foldTraceEvents(events, sites, foldMaxLines) {
  const opcodeCounts = new Map();
  const siteCounts = new Map();
  const propReads = new Map();
  const propWrites = new Map();

  for (const ev of events) {
    const site = sites.get(ev.sid) || {
      id: ev.sid,
      kind: ev.kind,
      label: ev.label || "",
      line: null,
    };

    // Hot sites
    let sc = siteCounts.get(ev.sid);
    if (!sc) {
      sc = {
        site: site.line ? `L${site.line}:${site.id}` : `S${site.id}`,
        kind: ev.kind,
        label: site.label,
        count: 0,
        sample_value: ev.val,
      };
      siteCounts.set(ev.sid, sc);
    }
    sc.count += 1;

    if (ev.kind === "switch") {
      const opKey = String(ev.val);
      opcodeCounts.set(opKey, (opcodeCounts.get(opKey) || 0) + 1);
    } else if (ev.kind === "prop_read" && ev.target) {
      propReads.set(ev.target, (propReads.get(ev.target) || 0) + 1);
    } else if (ev.kind === "prop_write" && ev.target) {
      propWrites.set(ev.target, (propWrites.get(ev.target) || 0) + 1);
    }
  }

  // Sort opcode histogram
  const opcode_histogram = {};
  for (const [k, v] of Array.from(opcodeCounts.entries()).sort(
    (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
  )) {
    opcode_histogram[k] = v;
  }

  const hot_sites = Array.from(siteCounts.values())
    .sort((a, b) => b.count - a.count)
    .slice(0, 50);

  const property_accesses = {
    reads: Array.from(propReads.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 50)
      .map(([target, count]) => ({ target, count })),
    writes: Array.from(propWrites.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 50)
      .map(([target, count]) => ({ target, count })),
  };

  // Run-length fold events into compact human-readable trace lines
  const folded_lines = [];
  let prevLine = null;
  let repeatCount = 0;

  const flushLine = () => {
    if (prevLine === null) return;
    if (folded_lines.length < foldMaxLines) {
      folded_lines.push(
        repeatCount > 1 ? `${prevLine} (x${repeatCount})` : prevLine,
      );
    }
    prevLine = null;
    repeatCount = 0;
  };

  for (const ev of events) {
    const site = sites.get(ev.sid);
    const locTag = site?.line ? `L${site.line}` : `S${ev.sid}`;
    let line;
    if (ev.kind === "switch") {
      line = `[${locTag}] switch(${site?.label || ""}) -> ${ev.val}`;
    } else if (ev.kind === "call") {
      line = `[${locTag}] call ${site?.label || ""} => ${ev.val}`;
    } else if (ev.kind === "binary") {
      line = `[${locTag}] bin(${site?.label || ""}) => ${ev.val}`;
    } else if (ev.kind === "prop_read") {
      line = `[${locTag}] get ${ev.target} => ${ev.val}`;
    } else if (ev.kind === "prop_write") {
      line = `[${locTag}] set ${ev.target} = ${ev.val}`;
    } else {
      line = `[${locTag}] ${ev.kind} => ${ev.val}`;
    }

    if (line === prevLine) {
      repeatCount += 1;
    } else {
      flushLine();
      if (folded_lines.length >= foldMaxLines) break;
      prevLine = line;
      repeatCount = 1;
    }
  }
  flushLine();

  return {
    opcode_histogram,
    hot_sites,
    property_accesses,
    folded_lines,
    folded_truncated: folded_lines.length >= foldMaxLines && events.length > foldMaxLines,
  };
}

export function actionTrace(payload) {
  const input = resolveJsInput(payload);
  if (!isBabelAvailable()) {
    return makeResponse(false, "unavailable", "Babel AST toolchain unavailable for trace", {
      sha256: input.sha256,
      algorithm_certified: false,
    });
  }

  const timeoutMs = clampInt(
    payload.timeout_ms,
    DEFAULT_VM_TIMEOUT_MS,
    MIN_VM_TIMEOUT_MS,
    MAX_VM_TIMEOUT_MS,
    "timeout_ms",
  );
  const maxEvents = clampInt(
    payload.max_events,
    DEFAULT_MAX_EVENTS,
    1,
    HARD_MAX_EVENTS,
    "max_events",
  );
  const foldTrace = parseBool(payload.fold_trace, true);
  const foldMaxLines = clampInt(
    payload.fold_max_lines,
    DEFAULT_FOLD_MAX_LINES,
    1,
    HARD_FOLD_MAX_LINES,
    "fold_max_lines",
  );
  const deterministicEnv = parseBool(payload.deterministic_env, true);
  const envStubs = payload.env_stubs ?? null;
  if (
    envStubs !== null &&
    (typeof envStubs !== "object" || Array.isArray(envStubs))
  ) {
    throw new JsInputError("'env_stubs' must be a JSON object");
  }
  const callExpr =
    payload.call_expr !== undefined && payload.call_expr !== null
      ? String(payload.call_expr)
      : null;

  const allowedOps = new Set(["switch", "call", "binary", "prop_read", "prop_write"]);
  let traceOps = allowedOps;
  if (Array.isArray(payload.trace_ops) && payload.trace_ops.length > 0) {
    traceOps = new Set(payload.trace_ops.filter((op) => allowedOps.has(op)));
    if (traceOps.size === 0) {
      throw new JsInputError(
        "trace_ops must include at least one of: switch, call, binary, prop_read, prop_write",
      );
    }
  }

  let instrumented;
  try {
    instrumented = instrumentForTrace(input.code, traceOps);
  } catch (err) {
    return makeResponse(
      false,
      "parse_error",
      `failed to instrument JS: ${err instanceof Error ? err.message : String(err)}`,
      {
        sha256: input.sha256,
        algorithm_certified: false,
      },
    );
  }

  const events = [];
  let eventsDropped = 0;

  const pushEvent = (ev) => {
    if (events.length < maxEvents) {
      events.push(ev);
    } else {
      eventsDropped += 1;
    }
  };

  const env = createBrowserSandbox({ envStubs, deterministicEnv });

  // Inject trace hooks into sandbox
  env.sandbox.__tr_sw = (sid, val) => {
    pushEvent({ sid, kind: "switch", val: shortValuePreview(val, 48) });
    return val;
  };
  env.sandbox.__tr_call = (sid, ret) => {
    pushEvent({ sid, kind: "call", val: shortValuePreview(ret, 48) });
    return ret;
  };
  env.sandbox.__tr_bin = (sid, res) => {
    pushEvent({ sid, kind: "binary", val: shortValuePreview(res, 48) });
    return res;
  };
  env.sandbox.__tr_get = (sid, obj, key) => {
    const val = obj[key];
    const site = instrumented.sites.get(sid);
    const base = (site?.label || "<obj>").replace(/\[\]$/, "").split(".")[0];
    pushEvent({
      sid,
      kind: "prop_read",
      target: `${base}.${String(key)}`,
      val: shortValuePreview(val, 48),
    });
    return val;
  };
  env.sandbox.__tr_set = (sid, obj, key, val) => {
    obj[key] = val;
    const site = instrumented.sites.get(sid);
    const base = (site?.label || "<obj>").replace(/\[\]$/, "").split(".")[0];
    pushEvent({
      sid,
      kind: "prop_write",
      target: `${base}.${String(key)}`,
      val: shortValuePreview(val, 48),
    });
    return val;
  };

  let retVal = null;
  let execOk = true;
  let execStatus = "ok";
  let execError = null;

  const started = Date.now();
  try {
    const script = new vm.Script(instrumented.code, { filename: "traced.js" });
    retVal = script.runInContext(env.context, { timeout: timeoutMs });
    if (callExpr && callExpr.trim()) {
      const remaining = Math.max(10, timeoutMs - (Date.now() - started));
      const callScript = new vm.Script(callExpr, { filename: "call_expr.js" });
      retVal = callScript.runInContext(env.context, { timeout: remaining });
    }
  } catch (err) {
    execOk = false;
    const msg = err instanceof Error ? err.message : String(err);
    if (isVmTimeoutError(err)) {
      execStatus = "timeout";
      execError = `vm_timeout (exceeded ${timeoutMs}ms)`;
    } else {
      execStatus = "runtime_error";
      execError = msg;
    }
  }

  const folded = foldTraceEvents(events, instrumented.sites, foldMaxLines);
  const extra = {
    sha256: input.sha256,
    ret: serializeSafe(retVal),
    events_count: events.length,
    events_dropped: eventsDropped,
    sites_count: instrumented.sites.size,
    fold_trace: foldTrace,
    opcode_histogram: folded.opcode_histogram,
    hot_sites: folded.hot_sites,
    property_accesses: folded.property_accesses,
    folded_lines: folded.folded_lines,
    truncated: eventsDropped > 0 || folded.folded_truncated,
    missing_env_count: env.getMissingEnv().length,
    sinks: env.getSinks(),
    console_logs: env.getConsoleLogs(),
    algorithm_certified: false,
  };

  if (!foldTrace) {
    extra.events = events.slice(0, foldMaxLines);
  }

  return makeResponse(execOk, execStatus, execError, extra);
}

// ---------------------------------------------------------------------------
// Action 7: `batch_oracle`
// ---------------------------------------------------------------------------

function computeDiffFromRow0(row0Ret, rowRet) {
  const s0 = JSON.stringify(row0Ret);
  const sr = JSON.stringify(rowRet);
  if (s0 === sr) {
    return { same: true };
  }
  const diff = { same: false };
  if (typeof row0Ret === "number" && typeof rowRet === "number") {
    diff.delta = rowRet - row0Ret;
  } else if (
    row0Ret &&
    rowRet &&
    typeof row0Ret === "object" &&
    typeof rowRet === "object" &&
    !Array.isArray(row0Ret) &&
    !Array.isArray(rowRet)
  ) {
    const keys = new Set([...Object.keys(row0Ret), ...Object.keys(rowRet)]);
    const changedKeys = [];
    for (const k of keys) {
      if (JSON.stringify(row0Ret[k]) !== JSON.stringify(rowRet[k])) {
        changedKeys.push(k);
      }
    }
    diff.changed_keys = changedKeys;
  }
  return diff;
}

export function actionBatchOracle(payload) {
  const input = resolveJsInput(payload);
  const rows = payload.rows;
  if (!Array.isArray(rows) || rows.length === 0) {
    throw new JsInputError("'rows' must be a non-empty array of row specs");
  }
  if (rows.length > MAX_BATCH_ROWS) {
    throw new JsInputError(
      `rows count (${rows.length}) exceeds maximum of ${MAX_BATCH_ROWS}`,
    );
  }

  const perRowTimeoutMs = clampInt(
    payload.timeout_ms,
    DEFAULT_VM_TIMEOUT_MS,
    MIN_VM_TIMEOUT_MS,
    MAX_VM_TIMEOUT_MS,
    "timeout_ms",
  );
  const deterministicEnv = parseBool(payload.deterministic_env, true);
  const diffFromRow0 = parseBool(payload.diff_from_row0, false);
  const baseEnvStubs =
    payload.env_stubs &&
    typeof payload.env_stubs === "object" &&
    !Array.isArray(payload.env_stubs)
      ? payload.env_stubs
      : {};
  const defaultCallExpr =
    typeof payload.call_expr === "string" && payload.call_expr.trim()
      ? payload.call_expr.trim()
      : null;
  const entryFn =
    typeof payload.entry_fn === "string" && payload.entry_fn.trim()
      ? payload.entry_fn.trim()
      : null;

  // Compile main script once; execute in fresh isolated vm.Context per row.
  let mainScript;
  try {
    mainScript = new vm.Script(input.code, { filename: "batch_target.js" });
  } catch (err) {
    return makeResponse(
      false,
      "parse_error",
      `failed to compile JS: ${err instanceof Error ? err.message : String(err)}`,
      {
        sha256: input.sha256,
        rows: [],
        rows_count: 0,
        algorithm_certified: false,
      },
    );
  }

  const results = [];
  let succeededCount = 0;
  let failedCount = 0;

  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    if (!row || typeof row !== "object" || Array.isArray(row)) {
      throw new JsInputError(`rows[${i}] must be a JSON object`);
    }

    const tag =
      row.tag !== undefined && row.tag !== null
        ? String(row.tag)
        : `row_${i}`;
    const rowStubs =
      row.env_stubs &&
      typeof row.env_stubs === "object" &&
      !Array.isArray(row.env_stubs)
        ? { ...baseEnvStubs, ...row.env_stubs }
        : { ...baseEnvStubs };

    const env = createBrowserSandbox({
      envStubs: rowStubs,
      deterministicEnv,
    });

    let rowOk = true;
    let rowRet = null;
    let rowError = null;

    const started = Date.now();
    try {
      let val = mainScript.runInContext(env.context, { timeout: perRowTimeoutMs });
      const remaining = Math.max(10, perRowTimeoutMs - (Date.now() - started));

      const rowCallExpr =
        typeof row.call_expr === "string" && row.call_expr.trim()
          ? row.call_expr.trim()
          : defaultCallExpr;
      const rowArgs = Array.isArray(row.args) ? row.args : null;

      if (rowCallExpr && rowArgs) {
        env.sandbox.__batch_args = rowArgs;
        const callScript = new vm.Script(
          `(function(){ const __fn = (${rowCallExpr}); return typeof __fn === "function" ? __fn(...__batch_args) : __fn; })()`,
          { filename: `row_${i}.js` },
        );
        val = callScript.runInContext(env.context, { timeout: remaining });
      } else if (rowCallExpr) {
        const callScript = new vm.Script(rowCallExpr, {
          filename: `row_${i}.js`,
        });
        val = callScript.runInContext(env.context, { timeout: remaining });
      } else if (entryFn && rowArgs) {
        env.sandbox.__batch_args = rowArgs;
        const callScript = new vm.Script(`(${entryFn})(...__batch_args)`, {
          filename: `row_${i}.js`,
        });
        val = callScript.runInContext(env.context, { timeout: remaining });
      } else if (entryFn) {
        const callScript = new vm.Script(`(${entryFn})()`, {
          filename: `row_${i}.js`,
        });
        val = callScript.runInContext(env.context, { timeout: remaining });
      } else if (rowArgs && typeof val === "function") {
        env.sandbox.__batch_fn = val;
        env.sandbox.__batch_args = rowArgs;
        const callScript = new vm.Script(`__batch_fn(...__batch_args)`, {
          filename: `row_${i}.js`,
        });
        val = callScript.runInContext(env.context, { timeout: remaining });
      }

      rowRet = serializeSafe(val);
    } catch (err) {
      rowOk = false;
      const msg = err instanceof Error ? err.message : String(err);
      rowError = isVmTimeoutError(err)
        ? `vm_timeout (exceeded ${perRowTimeoutMs}ms)`
        : msg;
    }

    if (rowOk) succeededCount += 1;
    else failedCount += 1;

    results.push({
      index: i,
      tag,
      ok: rowOk,
      ret: rowRet,
      error: rowError,
      missing_env_count: env.getMissingEnv().length,
    });
  }

  if (diffFromRow0 && results.length > 0) {
    const row0Ret = results[0].ret;
    for (let i = 0; i < results.length; i += 1) {
      results[i].diff_from_row0 =
        i === 0 ? { same: true } : computeDiffFromRow0(row0Ret, results[i].ret);
    }
  }

  const status = failedCount === 0 ? "ok" : succeededCount > 0 ? "partial" : "error";
  return makeResponse(succeededCount > 0 || rows.length === 0, status, null, {
    sha256: input.sha256,
    rows_count: results.length,
    succeeded_count: succeededCount,
    failed_count: failedCount,
    deterministic_env: deterministicEnv,
    diff_from_row0: diffFromRow0,
    rows: results,
    algorithm_certified: false,
  });
}

// ---------------------------------------------------------------------------
// Dispatcher & Health
// ---------------------------------------------------------------------------

const ACTION_HANDLERS = {
  inspect: actionInspect,
  simplify: actionSimplify,
  deobfuscate: actionDeobfuscate,
  detect_vmp: actionDetectVmp,
  env_probe: actionEnvProbe,
  trace: actionTrace,
  batch_oracle: actionBatchOracle,
};

export async function dispatchAction(action, payload) {
  if (typeof action !== "string" || !action.trim()) {
    throw new JsInputError("missing required 'action'");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new JsInputError("payload must be a JSON object");
  }
  const act = action.trim();
  const handler = ACTION_HANDLERS[act];
  if (!handler) {
    throw new JsInputError(
      `unsupported action '${act}'; expected one of [${SUPPORTED_ACTIONS.join(", ")}]`,
    );
  }
  return await handler(payload);
}

let cachedGitSha = undefined;

function detectGitSha() {
  if (cachedGitSha !== undefined) return cachedGitSha;
  const envSha = (process.env.GIT_SHA || "").trim();
  if (envSha) {
    cachedGitSha = envSha;
    return cachedGitSha;
  }
  try {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const out = execFileSync("git", ["rev-parse", "--short", "HEAD"], {
      cwd: dir,
      timeout: 1500,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    cachedGitSha = out || null;
  } catch {
    cachedGitSha = null;
  }
  return cachedGitSha;
}

export function engineHealth() {
  return makeResponse(true, "ok", null, {
    engine: "js-sidecar",
    node_version: process.version,
    babel_available: isBabelAvailable(),
    webcrack_available: isWebcrackAvailable(),
    pid: process.pid,
    git_sha: detectGitSha(),
    files_root: getFilesRoot(),
    actions: [...SUPPORTED_ACTIONS],
  });
}
