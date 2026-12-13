/** Hardened, deterministic, network-isolated JS deobfuscation & JSVMP analysis engine. */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { types as utilTypes } from "node:util";
import vm from "node:vm";
import { getBabelToolchain, isBabelAvailable, parseJavaScript, simplifyJavaScript } from "./simplify.mjs";

let webcrackFn = null, webcrackLoadError = null;
try {
  const wcMod = await import("webcrack");
  webcrackFn = wcMod.webcrack ?? wcMod.default?.webcrack ?? wcMod.default ?? null;
  if (typeof webcrackFn !== "function") { webcrackFn = null; webcrackLoadError = "webcrack export is not a function"; }
} catch (err) {
  webcrackLoadError = err instanceof Error ? err.message : String(err);
}
export const isWebcrackAvailable = () => typeof webcrackFn === "function";

export const DEFAULT_FILES_ROOT = "/files";
export const DEFAULT_MAX_INPUT_BYTES = 16 * 1024 * 1024, HARD_MAX_INPUT_BYTES = 32 * 1024 * 1024;
export const DEFAULT_MAX_OUTPUT_CHARS = 200_000, HARD_MAX_OUTPUT_CHARS = 1_000_000;
export const DEFAULT_TIMEOUT_MS = 15_000, MIN_TIMEOUT_MS = 50, MAX_TIMEOUT_MS = 60_000;
export const DEFAULT_VM_TIMEOUT_MS = 3_000, MIN_VM_TIMEOUT_MS = 10, MAX_VM_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_EVENTS = 50_000, HARD_MAX_EVENTS = 200_000;
export const DEFAULT_FOLD_MAX_LINES = 200, HARD_FOLD_MAX_LINES = 2_000;
export const MAX_BATCH_ROWS = 64, MAX_CONSOLE_LOGS = 200, MAX_SINKS = 500, MAX_MISSING_ENV = 500, MAX_WASM_MODULES = 64, MAX_WASM_BYTES = 16 * 1024 * 1024;
export const SUPPORTED_ACTIONS = Object.freeze(["inspect", "simplify", "deobfuscate", "detect_vmp", "env_probe", "trace", "batch_oracle"]);

export class JsInputError extends Error {
  constructor(message) { super(message); this.name = "JsInputError"; }
}

export function makeResponse(ok, status, error = null, extra = {}) {
  const resp = { ok: Boolean(ok), status: String(status), error: error === undefined ? null : error };
  for (const [k, v] of Object.entries(extra)) if (k !== "ok" && k !== "status" && k !== "error") resp[k] = v;
  return resp;
}

const isPlainObj = (v) => Boolean(v && typeof v === "object" && !Array.isArray(v));
const isProtoPlainObj = (v) => isPlainObj(v) && Object.getPrototypeOf(v) === Object.prototype;
const errMsg = (err) => (err instanceof Error ? err.message : String(err));
const sha256Hex = (v) => createHash("sha256").update(v).digest("hex");
const truncateString = (text, max) =>
  typeof text !== "string" ? { text: "", truncated: false }
    : text.length <= max ? { text, truncated: false }
      : { text: text.slice(0, max), truncated: true };

function clampInt(value, def, lo, hi, name) {
  if (value == null) return def;
  if (typeof value === "boolean") throw new JsInputError(`${name} must be an integer, not boolean`);
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n)) throw new JsInputError(`${name} must be an integer`);
  return Math.max(lo, Math.min(n, hi));
}

function parseBool(value, def) {
  if (value == null) return def;
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const low = value.trim().toLowerCase();
    if (low === "true" || low === "1" || low === "yes") return true;
    if (low === "false" || low === "0" || low === "no") return false;
  }
  return Boolean(value);
}

function compactSnippet(source, start, end, maxLen = 220) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end <= start) return "";
  const s = source.slice(start, Math.min(end, start + maxLen * 2)).replace(/\s+/g, " ").trim();
  return s.length > maxLen ? `${s.slice(0, maxLen - 3)}...` : s;
}

function serializeSafe(value, depth = 0, seen = new WeakSet()) {
  if (value === undefined) return null;
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") return value.length > 4096 ? `${value.slice(0, 4093)}...` : value;
  if (typeof value === "number") return Number.isNaN(value) ? "NaN" : !Number.isFinite(value) ? (value > 0 ? "Infinity" : "-Infinity") : value;
  if (typeof value === "bigint") return `${value}n`;
  if (typeof value === "symbol") return value.toString();
  if (typeof value === "function") return `[Function${value.name ? `: ${value.name}` : ""}]`;
  if (depth >= 5) return "[MaxDepth]";
  if (typeof value !== "object") return String(value);
  if (seen.has(value)) return "[Circular]";
  seen.add(value);
  try {
    if (value instanceof Error) return { name: value.name, message: value.message };
    if (ArrayBuffer.isView(value)) {
      return {
        type: value.constructor?.name ?? "TypedArray",
        byteLength: value.byteLength,
        preview: Array.from(new Uint8Array(value.buffer, value.byteOffset, Math.min(value.byteLength, 64))),
      };
    }
    if (Array.isArray(value)) {
      const lim = Math.min(value.length, 100);
      const out = Array.from({ length: lim }, (_, i) => serializeSafe(value[i], depth + 1, seen));
      if (value.length > lim) out.push(`[...${value.length - lim} more]`);
      return out;
    }
    const keys = Object.keys(value), out = {}, lim = Math.min(keys.length, 64);
    for (let i = 0; i < lim; i += 1) {
      try { out[keys[i]] = serializeSafe(value[keys[i]], depth + 1, seen); } catch { out[keys[i]] = "[Unreadable]"; }
    }
    if (keys.length > lim) out.__truncated_keys = keys.length - lim;
    return out;
  } catch {
    return String(value);
  }
}

function shortValuePreview(v, maxLen = 64) {
  if (v === undefined) return "undefined";
  if (v === null || typeof v === "number" || typeof v === "boolean") return String(v);
  if (typeof v === "bigint") return `${v}n`;
  if (typeof v === "string") return JSON.stringify(v.length > maxLen ? `${v.slice(0, maxLen - 3)}...` : v);
  if (typeof v === "function") return `[fn ${v.name || "anon"}]`;
  if (Array.isArray(v)) return `[Array(${v.length})]`;
  try {
    const s = JSON.stringify(serializeSafe(v, 2));
    return !s ? "[Object]" : s.length <= maxLen ? s : `${s.slice(0, maxLen - 3)}...`;
  } catch { return "[Object]"; }
}

// Strict Input Resolution (`js_path` / `code` / `js_base64`)

export function getFilesRoot() {
  const root = (process.env.JS_FILES_ROOT || DEFAULT_FILES_ROOT).trim() || DEFAULT_FILES_ROOT;
  try { return fs.realpathSync(root); } catch { return path.resolve(root); }
}

const countLines = (s) => {
  if (!s) return 0;
  let n = 1;
  for (let i = 0; i < s.length; i += 1) if (s.charCodeAt(i) === 10) n += 1;
  return n;
};
const packInput = (buf, code, source_kind, resolved_path = null) =>
  ({ code, sha256: sha256Hex(buf), byte_length: buf.length, line_count: countLines(code), source_kind, resolved_path });

export function resolveJsInput(payload) {
  if (!isPlainObj(payload)) throw new JsInputError("payload must be a JSON object");
  const maxBytes = clampInt(payload.max_input_bytes, DEFAULT_MAX_INPUT_BYTES, 1, HARD_MAX_INPUT_BYTES, "max_input_bytes");
  const hasPath = payload.js_path != null, hasCode = payload.code != null, hasB64 = payload.js_base64 != null;
  const provided = Number(hasPath) + Number(hasCode) + Number(hasB64);
  if (provided === 0) throw new JsInputError("missing required input: provide one of 'js_path', 'code', or 'js_base64'");
  if (provided > 1) throw new JsInputError("provide only one of 'js_path', 'code', or 'js_base64'");

  if (hasPath) {
    const rawPath = payload.js_path;
    if (typeof rawPath !== "string" || !rawPath.trim()) throw new JsInputError("'js_path' must be a non-empty string");
    if (rawPath.includes("\0")) throw new JsInputError("'js_path' contains invalid NUL byte");
    const filesRoot = getFilesRoot();
    const candidate = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(filesRoot, rawPath);
    let realRoot, realTarget, stat;
    try { realRoot = fs.realpathSync(filesRoot); } catch { throw new JsInputError(`JS_FILES_ROOT does not exist: ${filesRoot}`); }
    try { realTarget = fs.realpathSync(candidate); } catch { throw new JsInputError(`js_path not found or inaccessible: ${rawPath}`); }
    const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
    if (realTarget === realRoot || !realTarget.startsWith(prefix)) throw new JsInputError(`js_path escapes JS_FILES_ROOT (${realRoot}): ${rawPath}`);
    try { stat = fs.statSync(realTarget); } catch { throw new JsInputError(`unable to stat js_path: ${rawPath}`); }
    if (!stat.isFile()) throw new JsInputError(`js_path is not a regular file: ${rawPath}`);
    if (stat.size > maxBytes) throw new JsInputError(`js_path size (${stat.size} bytes) exceeds max_input_bytes (${maxBytes})`);
    const buf = fs.readFileSync(realTarget);
    return packInput(buf, buf.toString("utf8"), "js_path", realTarget);
  }
  if (hasCode) {
    if (typeof payload.code !== "string") throw new JsInputError("'code' must be a UTF-8 string");
    const buf = Buffer.from(payload.code, "utf8");
    if (buf.length > maxBytes) throw new JsInputError(`code size (${buf.length} bytes) exceeds max_input_bytes (${maxBytes})`);
    return packInput(buf, payload.code, "code");
  }
  if (typeof payload.js_base64 !== "string") throw new JsInputError("'js_base64' must be a base64 string");
  const cleaned = payload.js_base64.replace(/\s+/g, "");
  if (cleaned.length > Math.ceil((maxBytes * 4) / 3) + 8) throw new JsInputError(`js_base64 exceeds max_input_bytes (${maxBytes})`);
  if (cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) throw new JsInputError("invalid base64 encoding in 'js_base64'");
  const buf = Buffer.from(cleaned, "base64");
  if (buf.length > maxBytes) throw new JsInputError(`decoded js_base64 size (${buf.length} bytes) exceeds max_input_bytes (${maxBytes})`);
  return packInput(buf, buf.toString("utf8"), "js_base64");
}

// Shared AST helpers

const nodeLoc = (n) =>
  n?.loc ? { line: n.loc.start.line, column: n.loc.start.column, end_line: n.loc.end.line, end_column: n.loc.end.column, start: n.start ?? null, end: n.end ?? null } : null;

function findEnclosingLoopPath(p) {
  for (let cur = p.parentPath; cur; cur = cur.parentPath) {
    if (cur.isFunction() || cur.isProgram()) return null;
    if (cur.isWhileStatement() || cur.isDoWhileStatement() || cur.isForStatement() || cur.isForInStatement() || cur.isForOfStatement()) return cur;
  }
  return null;
}

function exprName(node) {
  if (!node) return null;
  if (node.type === "Identifier") return node.name;
  if (node.type === "MemberExpression") {
    const obj = exprName(node.object);
    const prop = !node.computed && node.property?.type === "Identifier" ? node.property.name
      : node.computed && node.property?.type === "StringLiteral" ? node.property.value : null;
    return obj && prop ? `${obj}.${prop}` : obj || prop;
  }
  return null;
}

// Action 1: `inspect`

function detectRegexHeuristics(source, maxLineLen, avgLineLen) {
  const signals = [];
  const check = (cond, sig) => (cond && signals.push(sig), Boolean(cond));
  return {
    webpack: check(/__webpack_require__|webpackChunk|webpackJsonp|__webpack_modules__/.test(source), "webpack_runtime"),
    browserify: check(/\bCannot find module\b/.test(source) && /function\s*\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)/.test(source), "browserify_prelude"),
    obfuscator_io: check(/(?:_0x[0-9a-f]{4,}[\s\S]{0,400}){3,}/i.test(source) || /while\s*\(\s*!!\s*\[\s*\]\s*\)/.test(source), "obfuscator_io_pattern"),
    jsvmp: check(
      (/\b(?:for\s*\(\s*;\s*;\s*\)|while\s*\(\s*(?:true|1|!0|running|\w+\.running)\s*\))/.test(source) && /\bswitch\s*\(/.test(source)) ||
        /\b(?:remapHandlers|baseHandlers|nestedPrograms|vPC|bytecode)\b/.test(source),
      "jsvmp_pattern",
    ),
    wasm_glue: check(/\bWebAssembly\s*\.\s*(?:instantiate|Module|Instance|Memory)/.test(source), "webassembly_api"),
    minified: check(source.length > 500 && (avgLineLen > 200 || maxLineLen > 1000), "minified"),
    signals,
  };
}

export function actionInspect(payload) {
  const input = resolveJsInput(payload), source = input.code;
  const maxFunctions = clampInt(payload.max_functions, 200, 1, 1000, "max_functions");
  const maxStrings = clampInt(payload.max_strings, 50, 0, 500, "max_strings");
  const lines = source.split(/\r?\n/);
  const heuristics = detectRegexHeuristics(source, lines.reduce((a, l) => Math.max(a, l.length), 0), lines.length ? source.length / lines.length : 0);
  const partialResp = (parse_error) => makeResponse(true, "partial", null, {
    sha256: input.sha256, byte_length: input.byte_length, char_count: source.length, line_count: input.line_count,
    parse_ok: false, parse_error, heuristics, algorithm_certified: false,
  });
  if (!isBabelAvailable()) return partialResp("Babel AST parser unavailable");
  let ast;
  try { ast = parseJavaScript(source); } catch (err) { return partialResp(errMsg(err)); }

  const { traverse } = getBabelToolchain();
  const functions = [], classes = [], sampleStrings = [], seenStrings = new Set();
  let functionsCount = 0, classesCount = 0, importsCount = 0, exportsCount = 0, evalCount = 0, functionCtorCount = 0;
  let withCount = 0, proxyCount = 0, wasmCount = 0, stringCount = 0, switchCount = 0, maxSwitchCases = 0, loopCount = 0;
  let hexIdentCount = 0, loopWithSwitchCount = 0;

  const recordFn = (node, name, kind) => {
    functionsCount += 1;
    if (functions.length < maxFunctions) {
      functions.push({ name: name || "<anonymous>", kind, params_count: Array.isArray(node.params) ? node.params.length : 0, async: Boolean(node.async), generator: Boolean(node.generator), loc: nodeLoc(node) });
    }
  };
  const keyName = (k, fb) => (k?.type === "Identifier" ? k.name : k?.type === "StringLiteral" ? k.value : fb);

  traverse(ast, {
    FunctionDeclaration(p) { recordFn(p.node, p.node.id?.name || "<anonymous>", "declaration"); },
    FunctionExpression(p) {
      const inf = p.node.id?.name || (p.parent?.type === "VariableDeclarator" && p.parent.id?.type === "Identifier" ? p.parent.id.name
        : p.parent?.type === "ObjectProperty" && p.parent.key?.type === "Identifier" ? p.parent.key.name : "<anonymous>");
      recordFn(p.node, inf, "expression");
    },
    ArrowFunctionExpression(p) {
      recordFn(p.node, p.parent?.type === "VariableDeclarator" && p.parent.id?.type === "Identifier" ? p.parent.id.name : "<arrow>", "arrow");
    },
    ClassMethod(p) { recordFn(p.node, keyName(p.node.key, "<method>"), "method"); },
    ObjectMethod(p) { recordFn(p.node, keyName(p.node.key, "<method>"), "object_method"); },
    "ClassDeclaration|ClassExpression"(p) {
      classesCount += 1;
      if (classes.length < 100) classes.push({ name: p.node.id?.name || "<anonymous>", methods_count: p.node.body?.body?.length ?? 0, loc: nodeLoc(p.node) });
    },
    ImportDeclaration() { importsCount += 1; },
    "ExportNamedDeclaration|ExportDefaultDeclaration|ExportAllDeclaration"() { exportsCount += 1; },
    WithStatement() { withCount += 1; },
    SwitchStatement(p) {
      switchCount += 1;
      maxSwitchCases = Math.max(maxSwitchCases, p.node.cases?.length ?? 0);
      if (findEnclosingLoopPath(p)) loopWithSwitchCount += 1;
    },
    "WhileStatement|DoWhileStatement|ForStatement|ForInStatement|ForOfStatement"() { loopCount += 1; },
    StringLiteral(p) {
      stringCount += 1;
      const v = p.node.value;
      if (sampleStrings.length < maxStrings && v.length >= 3 && v.length <= 200 && !seenStrings.has(v)) { seenStrings.add(v); sampleStrings.push(v); }
    },
    Identifier(p) {
      const n = p.node.name;
      if (/^_0x[0-9a-f]{3,}$/i.test(n)) hexIdentCount += 1;
      if (n === "WebAssembly") wasmCount += 1;
      if (n === "Proxy") proxyCount += 1;
    },
    CallExpression(p) {
      const c = p.node.callee;
      if (c?.type === "Identifier") { if (c.name === "eval") evalCount += 1; if (c.name === "Function") functionCtorCount += 1; }
      else if (c?.type === "MemberExpression" && !c.computed && c.property?.type === "Identifier" && c.property.name === "eval") evalCount += 1;
    },
    NewExpression(p) { if (p.node.callee?.type === "Identifier" && p.node.callee.name === "Function") functionCtorCount += 1; },
  });

  const addFlag = (cond, flag, sig) => { if (cond) { heuristics[flag] = true; if (!heuristics.signals.includes(sig)) heuristics.signals.push(sig); } };
  addFlag(hexIdentCount >= 6, "obfuscator_io", "obfuscator_io_hex_idents");
  addFlag(loopWithSwitchCount > 0 && maxSwitchCases >= 4, "jsvmp", "loop_switch_dispatcher");
  addFlag(wasmCount > 0, "wasm_glue", "webassembly_reference");

  return makeResponse(true, "ok", null, {
    sha256: input.sha256, byte_length: input.byte_length, char_count: source.length, line_count: input.line_count,
    source_type: ast.program?.sourceType || "script", parse_ok: true,
    functions_count: functionsCount, functions, classes_count: classesCount, classes,
    imports_count: importsCount, exports_count: exportsCount, eval_count: evalCount,
    function_ctor_count: functionCtorCount, with_count: withCount, proxy_count: proxyCount,
    wasm_count: wasmCount, string_count: stringCount, sample_strings: sampleStrings,
    switch_count: switchCount, max_switch_cases: maxSwitchCases, loop_count: loopCount,
    heuristics, algorithm_certified: false,
  });
}

// Action 2 & 3: `simplify` & `deobfuscate`

export function actionSimplify(payload) {
  const input = resolveJsInput(payload);
  const maxChars = clampInt(payload.max_chars ?? payload.max_output_chars, DEFAULT_MAX_OUTPUT_CHARS, 256, HARD_MAX_OUTPUT_CHARS, "max_chars");
  const result = simplifyJavaScript(input.code);
  const { text: code, truncated } = truncateString(result.code, maxChars);
  const extra = {
    sha256: input.sha256, code, transforms_count: result.transforms_count, truncated,
    limitations: result.limitations, transformations: result.transformations.slice(0, 200), algorithm_certified: false,
  };
  if (result.partial_reason) extra.partial_reason = result.partial_reason;
  return makeResponse(true, result.status, null, extra);
}

export async function actionDeobfuscate(payload) {
  const input = resolveJsInput(payload);
  const maxChars = clampInt(payload.max_chars ?? payload.max_output_chars, DEFAULT_MAX_OUTPUT_CHARS, 256, HARD_MAX_OUTPUT_CHARS, "max_chars");
  const timeoutMs = clampInt(payload.timeout_ms ?? payload.webcrack_timeout_ms, 10_000, 100, 30_000, "timeout_ms");
  const unpack = parseBool(payload.unpack, true), mangle = parseBool(payload.mangle, false);
  const forceFallback = parseBool(payload._force_fallback, false);
  const warnings = [];

  if (!forceFallback && isWebcrackAvailable()) {
    try {
      const wcPromise = Promise.resolve().then(() =>
        webcrackFn(input.code, {
          jsx: true, unpack, unminify: true, deobfuscate: true, mangle,
          sandbox: (code) => vm.runInContext(code, vm.createContext(Object.create(null)), { timeout: Math.min(timeoutMs, 3_000) }),
        }),
      );
      let timer, wcResult;
      try {
        wcResult = await Promise.race([
          wcPromise,
          new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`webcrack exceeded ${timeoutMs}ms timeout`)), timeoutMs); }),
        ]);
      } finally { clearTimeout(timer); }
      const { text: code, truncated } = truncateString(typeof wcResult?.code === "string" ? wcResult.code : input.code, maxChars);
      const mods = wcResult?.bundle?.modules;
      const bundle_modules_count = mods instanceof Map ? mods.size : Array.isArray(mods) ? mods.length : 0;
      const extra = { engine: "webcrack", sha256: input.sha256, code, bundle_modules_count, truncated, algorithm_certified: false };
      if (warnings.length > 0) extra.warnings = warnings;
      return makeResponse(true, "ok", null, extra);
    } catch (err) {
      warnings.push(`webcrack failed (${errMsg(err).slice(0, 180)}); fell back to simplify.mjs`);
    }
  } else {
    warnings.push(forceFallback ? "webcrack bypassed; fell back to simplify.mjs" : `webcrack unavailable (${webcrackLoadError || "not installed"}); fell back to simplify.mjs`);
  }

  const simplified = simplifyJavaScript(input.code);
  if (simplified.partial_reason) warnings.push(simplified.partial_reason);
  const { text: code, truncated } = truncateString(simplified.code, maxChars);
  return makeResponse(true, "partial", null, {
    engine: "simplify-fallback", sha256: input.sha256, code, bundle_modules_count: 0,
    transforms_count: simplified.transforms_count, warnings, truncated, algorithm_certified: false,
  });
}

// Action 4: `detect_vmp`

const PC_NAME_RE = /^(?:v?pc|ip|eip|rip|sp|idx|index|pos|ptr|cursor|state|step|stage|_?s\d*)$/i;
const BYTECODE_NAME_RE = /(?:code|bytecode|program|prog|encoded|insns?|opcodes?|stream|ops|instructions)/i;
const HANDLER_NAME_RE = /(?:handlers?|dispatch|opTable|opcodeMap|opcodes?|vtable|table|jumptable|fns)/i;

function bindingTargetName(p) {
  const par = p.parent;
  if (!par) return null;
  if (par.type === "VariableDeclarator" && par.id?.type === "Identifier") return par.id.name;
  if (par.type === "ObjectProperty" && !par.computed && par.key?.type === "Identifier") return par.key.name;
  if (par.type === "ObjectProperty" && par.key?.type === "StringLiteral") return par.key.value;
  return par.type === "AssignmentExpression" ? exprName(par.left) : null;
}

function extractPcVarsFromDiscriminant(node) {
  const vars = [];
  const visit = (n) => {
    if (!n || typeof n !== "object") return;
    if (n.type === "Identifier") return vars.push(n.name);
    if (n.type === "MemberExpression") { if (n.computed) return visit(n.property); const f = exprName(n); if (f) vars.push(f); return; }
    if (n.type === "UpdateExpression" || n.type === "UnaryExpression") return visit(n.argument);
    if (n.type === "BinaryExpression" || n.type === "LogicalExpression") { visit(n.left); visit(n.right); return; }
    if (n.type === "ParenthesizedExpression") visit(n.expression);
  };
  visit(node);
  return [...new Set(vars)];
}

function collectMutatedVarsInSwitch(switchPath) {
  const mutated = new Set();
  switchPath.traverse({
    AssignmentExpression(p) { const n = exprName(p.node.left); if (n) mutated.add(n); },
    UpdateExpression(p) { const n = exprName(p.node.argument); if (n) mutated.add(n); },
  });
  return mutated;
}

export function actionDetectVmp(payload) {
  const input = resolveJsInput(payload), source = input.code;
  const maxCandidates = clampInt(payload.max_candidates, 50, 1, 200, "max_candidates");
  const partialVmp = (extra) => makeResponse(true, "partial", null, {
    sha256: input.sha256, candidates: [], candidates_count: 0, likely_jsvmp: false,
    has_nested_vm: false, has_wasm_glue: false, ...extra, algorithm_certified: false,
  });
  if (!isBabelAvailable()) return partialVmp({ warning: "Babel AST parser unavailable" });
  let ast;
  try { ast = parseJavaScript(source); } catch (err) { return partialVmp({ parse_error: errMsg(err) }); }

  const { traverse } = getBabelToolchain();
  const candidates = [], dispatcherLoopNodes = new Set();
  const addCand = (kind, anchor, score, signals, extra = {}) => candidates.push({
    kind, loc: nodeLoc(anchor), switch_cases: 0, pc_var: null, handler_count: 0, ...extra,
    score, snippet: compactSnippet(source, anchor.start, anchor.end), signals,
  });

  traverse(ast, {
    SwitchStatement(p) {
      const loopPath = findEnclosingLoopPath(p);
      const nonDefault = (p.node.cases ?? []).filter((c) => c.test !== null);
      if (!loopPath && nonDefault.length < 5) return;
      const disc = p.node.discriminant, pcVars = extractPcVarsFromDiscriminant(disc), mutated = collectMutatedVarsInSwitch(p);
      let pcVar = pcVars.find((v) => mutated.has(v)) || pcVars[0] || [...mutated].find((v) => PC_NAME_RE.test(v)) || null;
      const signals = [];
      let score = 20;
      if (loopPath) { score += 30; signals.push(`inside_${loopPath.node.type}`); dispatcherLoopNodes.add(loopPath.node); }
      if (nonDefault.length >= 3) { score += Math.min(25, nonDefault.length * 3); signals.push(`${nonDefault.length}_switch_cases`); }
      if (disc?.type === "MemberExpression" && disc.computed) { score += 15; signals.push("computed_bytecode_dispatch"); }
      if (pcVar) { score += 10; signals.push(`pc_var:${pcVar}`); }
      if (pcVar && mutated.has(pcVar)) { score += 10; signals.push("pc_mutated_in_cases"); }
      const outerLoop = loopPath ? findEnclosingLoopPath(loopPath) : null;
      const isNested = Boolean(outerLoop && dispatcherLoopNodes.has(outerLoop.node));
      if (isNested) { signals.push("nested_dispatcher_loop"); score = Math.min(100, score + 10); }
      addCand(isNested ? "nested_vm" : "switch_dispatcher", loopPath ? loopPath.node : p.node, Math.min(100, score), signals, {
        switch_cases: nonDefault.length, pc_var: pcVar, handler_count: nonDefault.length,
      });
    },
    CallExpression(p) {
      const c = p.node.callee, loopPath = findEnclosingLoopPath(p);
      if (loopPath && c?.type === "MemberExpression") {
        const mem = c.computed ? c : c.object?.type === "MemberExpression" && c.object.computed ? c.object : null;
        if (mem) {
          const tbl = exprName(mem.object), pcVar = extractPcVarsFromDiscriminant(mem.property)[0] || exprName(mem.property);
          if ((tbl && HANDLER_NAME_RE.test(tbl)) || mem.property.type === "MemberExpression" || (pcVar && PC_NAME_RE.test(pcVar))) {
            dispatcherLoopNodes.add(loopPath.node);
            addCand("mapped_handler_table", loopPath.node, 78, ["mapped_dispatch_call_in_loop", ...(tbl ? [`table:${tbl}`] : [])], { pc_var: pcVar || null });
          }
        }
      }
      const calleeName = exprName(c);
      if (calleeName && /remapHandlers/i.test(calleeName)) addCand("mapped_handler_table", p.node, 72, ["opcode_remap_call"]);
      if (calleeName && /(?:runNested|spawnVm|execInnerVm|callVm)/i.test(calleeName)) addCand("nested_vm", p.node, 80, [`nested_vm_call:${calleeName}`]);
      if (c?.type === "MemberExpression" && c.object?.type === "Identifier" && c.object.name === "WebAssembly") {
        addCand("wasm_glue", p.node, 65, [`WebAssembly.${!c.computed && c.property?.type === "Identifier" ? c.property.name : "call"}`]);
      }
    },
    NewExpression(p) {
      const c = p.node.callee;
      if (c?.type === "MemberExpression" && c.object?.type === "Identifier" && c.object.name === "WebAssembly") {
        addCand("wasm_glue", p.node, 62, [`new WebAssembly.${!c.computed && c.property?.type === "Identifier" ? c.property.name : "Object"}`]);
      }
    },
    ObjectExpression(p) {
      const props = p.node.properties ?? [];
      if (props.length < 2) return;
      const propNames = new Set();
      let numKeys = 0, fnVals = 0, numVals = 0, dispatchVal = null, hasNested = false, pcVarInHandlers = null;
      for (const prop of props) {
        if (prop.type !== "ObjectProperty" && prop.type !== "ObjectMethod") continue;
        const k = prop.key;
        let ks = null;
        if (k?.type === "NumericLiteral") { numKeys += 1; ks = String(k.value); }
        else if (k?.type === "StringLiteral") { ks = k.value; if (/^(?:0x[0-9a-f]+|\d+)$/i.test(ks)) numKeys += 1; }
        else if (k?.type === "Identifier" && !prop.computed) ks = k.name;
        if (ks !== null) propNames.add(ks);
        if (ks === "dispatch" && prop.value?.type === "StringLiteral") dispatchVal = prop.value.value;
        if (ks === "nestedPrograms" || ks === "innerVm" || ks === "childVm") hasNested = true;
        if (prop.type === "ObjectMethod") fnVals += 1;
        else if (prop.value) {
          const vt = prop.value.type;
          if (vt === "FunctionExpression" || vt === "ArrowFunctionExpression" || vt === "CallExpression") {
            fnVals += 1;
            if (!pcVarInHandlers) {
              const m = source.slice(prop.value.start, prop.value.end).match(/\b(\w+\.pc|v?pc|ip)\s*(?:\+?=|--|\+\+)/);
              if (m) pcVarInHandlers = m[1];
            }
          } else if (vt === "NumericLiteral") numVals += 1;
        }
      }
      if (hasNested) addCand("nested_vm", p.node, 76, ["nested_vm_descriptor"]);
      if (dispatchVal !== null && (propNames.has("code") || propNames.has("handlers"))) {
        addCand(dispatchVal === "table" ? "mapped_handler_table" : "switch_dispatcher", p.node, 70, [`vm_program_descriptor:${dispatchVal}`], { pc_var: propNames.has("entry") ? "entry" : null });
      }
      if (numKeys >= 4 && fnVals >= 4) {
        addCand("mapped_handler_table", p.node, Math.min(95, 58 + fnVals * 3), [
          `numeric_handler_table:${fnVals}`, ...(pcVarInHandlers ? [`pc_var:${pcVarInHandlers}`] : []),
        ], { pc_var: pcVarInHandlers, handler_count: fnVals });
      } else if (numKeys >= 5 && numVals >= 5) {
        const name = bindingTargetName(p);
        addCand("mapped_handler_table", p.node, Math.min(88, 55 + numKeys * 3), [`opcode_map:${numKeys}`, ...(name ? [`name:${name}`] : [])], { handler_count: numKeys });
      }
    },
    ArrayExpression(p) {
      const elems = p.node.elements ?? [];
      if (elems.length < 6) return;
      let numeric = 0;
      for (const el of elems) {
        if (el?.type === "NumericLiteral" || (el?.type === "UnaryExpression" && el.operator === "-" && el.argument?.type === "NumericLiteral")) numeric += 1;
      }
      if (numeric / elems.length < 0.75) return;
      const targetName = bindingTargetName(p), nameMatch = Boolean(targetName && BYTECODE_NAME_RE.test(targetName));
      if (!nameMatch && elems.length < 12) return;
      const score = Math.min(82, 40 + (nameMatch ? 22 : 0) + Math.min(20, Math.floor(elems.length / 2)));
      addCand("bytecode_container", p.node, score, [`numeric_array_len:${elems.length}`, ...(targetName ? [`name:${targetName}`] : [])]);
    },
  });

  const seen = new Set();
  const capped = candidates
    .filter((c) => { const k = `${c.kind}:${c.loc?.start ?? -1}:${c.loc?.end ?? -1}`; return seen.has(k) ? false : (seen.add(k), true); })
    .sort((a, b) => b.score - a.score || (a.loc?.start ?? 0) - (b.loc?.start ?? 0))
    .slice(0, maxCandidates);

  return makeResponse(true, "ok", null, {
    sha256: input.sha256, candidates: capped, candidates_count: capped.length,
    likely_jsvmp: (capped[0]?.score ?? 0) >= 60 || capped.some((c) => c.kind === "switch_dispatcher" || c.kind === "mapped_handler_table" || c.kind === "nested_vm"),
    has_nested_vm: capped.some((c) => c.kind === "nested_vm"),
    has_wasm_glue: capped.some((c) => c.kind === "wasm_glue"),
    algorithm_certified: false,
  });
}

// Isolated `node:vm` Browser Environment & Recursive Proxy

const IGNORED_PROXY_PROPS = new Set("then catch finally toJSON valueOf toString constructor prototype __proto__ $$typeof inspect nodeType".split(" "));
const STANDARD_JS_BUILTINS = new Set(
  ("Object Function Array Number String Boolean Symbol BigInt Math Date RegExp Error TypeError RangeError SyntaxError ReferenceError URIError EvalError " +
    "Promise Map Set WeakMap WeakSet ArrayBuffer SharedArrayBuffer DataView Int8Array Uint8Array Uint8ClampedArray Int16Array Uint16Array Int32Array Uint32Array " +
    "Float32Array Float64Array BigInt64Array BigUint64Array JSON Reflect Proxy Intl Infinity NaN undefined isNaN isFinite parseInt parseFloat " +
    "encodeURI decodeURI encodeURIComponent decodeURIComponent escape unescape globalThis eval").split(" "),
);
const RESERVED_BROWSER_GLOBALS = new Set(["document", "navigator", "location", "screen", "history", "localStorage", "sessionStorage", "crypto", "performance"]);
const KNOWN_BROWSER_NAMESPACES = new Set(
  ("document navigator location screen history performance crypto localStorage sessionStorage " +
    "XMLHttpRequest fetch WebSocket Worker SharedWorker ServiceWorker Intl URL URLSearchParams " +
    "Blob File FileReader Image Audio AudioContext webkitAudioContext RTCPeerConnection " +
    "CanvasRenderingContext2D WebGLRenderingContext WebGL2RenderingContext OffscreenCanvas " +
    "HTMLElement Element Node Document Window DOMParser XMLSerializer Event CustomEvent EventTarget " +
    "FormData Headers Request Response MessageChannel BroadcastChannel " +
    "MutationObserver ResizeObserver IntersectionObserver PerformanceObserver AbortController " +
    "TextEncoder TextDecoder atob btoa console indexedDB caches visualViewport CSS " +
    "setTimeout clearTimeout setInterval clearInterval requestAnimationFrame cancelAnimationFrame " +
    "requestIdleCallback cancelIdleCallback addEventListener removeEventListener dispatchEvent " +
    "getComputedStyle matchMedia postMessage alert confirm prompt open close focus blur scrollTo " +
    "chrome webkit WebAssembly").split(" "),
);
const FAP_MISSING_RULES = [
  [/Canvas|WebGL|getContext|toDataURL|getImageData|fillText|AudioContext|RTCPeerConnection/i, "canvas_or_webgl_fingerprint"],
  [/webdriver|plugins|mimeTypes|permissions|chrome\.runtime|outerWidth|deviceMemory/i, "anti_bot_browser_probe"],
  [/WebAssembly/i, "wasm_host_interaction"],
  [/getBoundingClientRect|offsetWidth|offsetHeight|getComputedStyle|fonts/i, "real_dom_layout_probe"],
];
const FAP_REASON_LABELS = [
  ["canvas_or_webgl_fingerprint", "Canvas/WebGL fingerprinting APIs probed"],
  ["anti_bot_browser_probe", "anti-bot browser fingerprint properties probed"],
  ["wasm_host_interaction", "WebAssembly browser host interaction detected"],
  ["real_dom_layout_probe", "real DOM layout/style measurement probed"],
  ["network_endpoint_sink", "live fetch/XHR network sink invoked"],
  ["document_cookie_access", "document.cookie read/write detected"],
];

function flattenEnvStubs(envStubs) {
  const flat = new Map();
  if (!isPlainObj(envStubs)) return flat;
  const visit = (prefix, obj, depth) => {
    if (depth > 8) return;
    for (const [k, v] of Object.entries(obj)) {
      const fullKey = prefix ? `${prefix}.${k}` : k;
      flat.set(fullKey, v);
      if (isProtoPlainObj(v)) visit(fullKey, v, depth + 1);
    }
  };
  visit("", envStubs, 0);
  return flat;
}

function createMulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function toHostWasmBytes(src) {
  let view;
  if (ArrayBuffer.isView(src)) view = new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
  else if (utilTypes.isAnyArrayBuffer(src)) view = new Uint8Array(src);
  else throw new TypeError("WebAssembly source must be an ArrayBuffer or ArrayBufferView");
  if (view.byteLength > MAX_WASM_BYTES) throw new RangeError(`WebAssembly module size (${view.byteLength} bytes) exceeds limit (${MAX_WASM_BYTES})`);
  return new Uint8Array(view);
}

function mergePayloadEnvOverrides(envStubs, payload) {
  const base = {};
  if (typeof payload?.url === "string" && payload.url.trim()) {
    const rawUrl = payload.url.trim();
    try {
      const u = new URL(rawUrl);
      Object.assign(base, {
        "location.href": u.href, "location.protocol": u.protocol, "location.host": u.host,
        "location.hostname": u.hostname, "location.port": u.port, "location.pathname": u.pathname,
        "location.search": u.search, "location.hash": u.hash, "location.origin": u.origin,
        "document.URL": u.href, "document.domain": u.hostname,
      });
    } catch {
      base["location.href"] = rawUrl;
      base["document.URL"] = rawUrl;
    }
  }
  if (typeof payload?.user_agent === "string" && payload.user_agent.trim()) base["navigator.userAgent"] = payload.user_agent;
  if (isPlainObj(envStubs)) Object.assign(base, envStubs);
  return Object.keys(base).length > 0 ? base : null;
}

function createBrowserSandbox({ envStubs = null, deterministicEnv = true, allowWasm = true, aggressiveProxy = false } = {}) {
  const stubMap = flattenEnvStubs(envStubs), missingMap = new Map(), sinks = [], consoleLogs = [], fapTriggers = new Set();
  const wasmModules = [], pendingWasm = [];
  const stubKey = (p) => {
    if (stubMap.has(p)) return p;
    const stripped = p.replace(/^(?:window|self|globalThis)\./, "");
    return stubMap.has(stripped) ? stripped : stubMap.has(`window.${stripped}`) ? `window.${stripped}` : null;
  };
  const hasStub = (p) => stubKey(p) !== null;
  const getStub = (p, fb) => { const k = stubKey(p); return k !== null ? stubMap.get(k) : fb; };
  const hasStubPrefix = (p) => {
    const prefix = `${p}.`, stripped = p.replace(/^(?:window|self|globalThis)\./, "");
    const sPrefix = `${stripped}.`, wPrefix = `window.${stripped}.`;
    for (const k of stubMap.keys()) if (k.startsWith(prefix) || k.startsWith(sPrefix) || k.startsWith(wPrefix)) return true;
    return false;
  };

  const recordMissing = (propPath, kind) => {
    if (hasStub(propPath)) return;
    const key = `${propPath}\0${kind}`, cur = missingMap.get(key);
    if (cur) cur.count += 1;
    else if (missingMap.size < MAX_MISSING_ENV) missingMap.set(key, { path: propPath, kind, count: 1 });
    for (const [re, trig] of FAP_MISSING_RULES) if (re.test(propPath)) { fapTriggers.add(trig); break; }
  };
  const recordSink = (kind, detail) => {
    if (sinks.length < MAX_SINKS) sinks.push({ kind, detail: typeof detail === "string" ? detail.slice(0, 512) : shortValuePreview(detail, 256) });
    if (kind === "fetch" || kind === "XHR" || kind === "sendBeacon") fapTriggers.add("network_endpoint_sink");
    else if (kind === "cookie") fapTriggers.add("document_cookie_access");
  };
  const markCanvas = (name) => { recordMissing(name, "method"); fapTriggers.add("canvas_or_webgl_fingerprint"); };

  const makeRecursiveProxy = (basePath, baseObj = null, depth = 0) => {
    const local = new Map();
    return new Proxy(function proxyCallable() {}, {
      get(tgt, prop, receiver) {
        if (prop === Symbol.toPrimitive) return (hint) => (hint === "number" ? 0 : "");
        if (prop === Symbol.toStringTag) return basePath;
        if (typeof prop === "symbol") return baseObj && prop in baseObj ? Reflect.get(baseObj, prop, baseObj) : Reflect.get(tgt, prop, receiver);
        if (prop === "toString") return () => `[object ${basePath}]`;
        if (prop === "valueOf") return () => 0;
        const cp = `${basePath}.${prop}`;
        if (local.has(prop)) return local.get(prop);
        if (hasStub(cp)) { const v = getStub(cp); return isProtoPlainObj(v) ? makeRecursiveProxy(cp, v, depth + 1) : v; }
        if (baseObj && Object.prototype.hasOwnProperty.call(baseObj, prop)) return Reflect.get(baseObj, prop, baseObj);
        if (IGNORED_PROXY_PROPS.has(prop)) return undefined;
        recordMissing(cp, "property");
        return depth >= 8 ? undefined : makeRecursiveProxy(cp, null, depth + 1);
      },
      set(_t, prop, val) {
        if (typeof prop === "string") { local.set(prop, val); if (!hasStub(`${basePath}.${prop}`)) recordMissing(`${basePath}.${prop}`, "set"); }
        return true;
      },
      apply() { recordMissing(basePath, "method"); return depth >= 8 ? undefined : makeRecursiveProxy(`${basePath}()`, null, depth + 1); },
      construct() { recordMissing(basePath, "construct"); return depth >= 8 ? {} : makeRecursiveProxy(`new ${basePath}()`, null, depth + 1); },
      has(tgt, prop) { return typeof prop !== "string" ? Reflect.has(tgt, prop) : local.has(prop) || hasStub(`${basePath}.${prop}`) || Boolean(baseObj && prop in baseObj); },
    });
  };

  const makeObjProxy = (name, defaults) => {
    const overrides = new Map();
    return new Proxy(defaults, {
      get(tgt, prop) {
        if (typeof prop === "symbol") return Reflect.get(tgt, prop);
        if (overrides.has(prop)) return overrides.get(prop);
        const fp = `${name}.${prop}`;
        if (hasStub(fp)) return getStub(fp);
        if (Object.prototype.hasOwnProperty.call(tgt, prop)) { if (typeof tgt[prop] !== "function") recordMissing(fp, "property"); return tgt[prop]; }
        if (IGNORED_PROXY_PROPS.has(prop)) return undefined;
        recordMissing(fp, "property");
        return makeRecursiveProxy(fp);
      },
      set(_t, prop, val) { if (typeof prop === "string") overrides.set(prop, val); return true; },
    });
  };

  const nextRand = createMulberry32(0x1337c0de), FIXED_EPOCH_MS = 1700000000000, noop = () => {};
  let perfCounter = 100.0, nextTimerId = 1;

  const makeStorage = (name) => {
    const store = new Map();
    return makeRecursiveProxy(name, {
      getItem: (k) => { const key = String(k); if (!store.has(key)) recordMissing(`${name}.${key}`, "property"); return store.has(key) ? store.get(key) : null; },
      setItem: (k, v) => void store.set(String(k), String(v)),
      removeItem: (k) => void store.delete(String(k)),
      clear: () => void store.clear(),
      key: (i) => Array.from(store.keys())[i] ?? null,
      get length() { return store.size; },
    });
  };

  function CanvasRenderingContext2D() {}
  Object.assign(CanvasRenderingContext2D.prototype, {
    fillText: (text) => (markCanvas("CanvasRenderingContext2D.fillText"), String(text ?? "")),
    measureText: (text) => (markCanvas("CanvasRenderingContext2D.measureText"), { width: String(text ?? "").length * 8 }),
    getImageData: (_x, _y, w = 1, h = 1) => (markCanvas("CanvasRenderingContext2D.getImageData"), { width: w | 0, height: h | 0, data: new Uint8ClampedArray(Math.min(Math.max(1, (w | 0) * (h | 0) * 4), 1024)) }),
  });

  const makeCanvasCtx = (type) => {
    markCanvas(`canvas.getContext(${String(type)})`);
    return makeRecursiveProxy(type === "2d" ? "CanvasRenderingContext2D" : `WebGLContext(${type})`, {
      fillText: CanvasRenderingContext2D.prototype.fillText,
      measureText: CanvasRenderingContext2D.prototype.measureText,
      getImageData: CanvasRenderingContext2D.prototype.getImageData,
      fillRect: () => recordMissing("CanvasRenderingContext2D.fillRect", "method"),
      beginPath: noop, arc: noop, fill: noop, stroke: noop,
      getParameter: (p) => (recordMissing(`WebGLRenderingContext.getParameter(${String(p)})`, "method"), ""),
      getExtension: (n) => (recordMissing(`WebGLRenderingContext.getExtension(${String(n)})`, "method"), makeRecursiveProxy(`WebGLExtension.${String(n)}`)),
    });
  };

  const locationProxy = makeObjProxy("location", {
    href: "https://example.invalid/", protocol: "https:", host: "example.invalid", hostname: "example.invalid",
    port: "", pathname: "/", search: "", hash: "", origin: "https://example.invalid",
    assign: (u) => recordSink("location_assign", String(u)), replace: (u) => recordSink("location_replace", String(u)), reload: noop,
  });

  let cookieJar = String(getStub("document.cookie", ""));
  const documentProxy = new Proxy({
    location: locationProxy, readyState: "complete", URL: getStub("location.href", "https://example.invalid/"),
    domain: getStub("location.hostname", "example.invalid"), referrer: "", title: "",
    head: makeRecursiveProxy("document.head"), body: makeRecursiveProxy("document.body"), documentElement: makeRecursiveProxy("document.documentElement"),
    createElement(tag) {
      const tn = String(tag || "div").toLowerCase();
      recordMissing(`document.createElement(${tn})`, "method");
      const el = {
        tagName: tn.toUpperCase(), style: makeRecursiveProxy(`element.${tn}.style`), setAttribute: noop,
        getAttribute: (a) => (recordMissing(`element.${tn}.getAttribute(${String(a)})`, "method"), null),
        appendChild: (c) => c, addEventListener: noop,
      };
      if (tn === "canvas") {
        fapTriggers.add("canvas_or_webgl_fingerprint");
        Object.assign(el, { width: 300, height: 150, getContext: makeCanvasCtx, toDataURL: () => (markCanvas("canvas.toDataURL"), "data:image/png;base64,") });
      }
      return makeRecursiveProxy(`element.${tn}`, el);
    },
    getElementById: (id) => (recordMissing(`document.getElementById(${String(id)})`, "method"), makeRecursiveProxy(`document.id.${String(id)}`)),
    querySelector: (s) => (recordMissing(`document.querySelector(${String(s)})`, "method"), makeRecursiveProxy(`document.qs.${String(s)}`)),
    querySelectorAll: (s) => (recordMissing(`document.querySelectorAll(${String(s)})`, "method"), []),
    addEventListener: (ev) => recordMissing(`document.addEventListener(${String(ev)})`, "method"),
    removeEventListener: noop,
  }, {
    get(tgt, prop) {
      if (typeof prop === "symbol") return Reflect.get(tgt, prop);
      if (prop === "cookie") {
        recordSink("cookie", `read:${cookieJar}`);
        if (!hasStub("document.cookie")) recordMissing("document.cookie", "property");
        return cookieJar;
      }
      const p = `document.${prop}`;
      if (hasStub(p)) return getStub(p);
      if (Object.prototype.hasOwnProperty.call(tgt, prop)) {
        if (typeof tgt[prop] !== "function" && !["head", "body", "documentElement", "location"].includes(prop)) recordMissing(p, "property");
        return tgt[prop];
      }
      if (IGNORED_PROXY_PROPS.has(prop)) return undefined;
      recordMissing(p, "property");
      return makeRecursiveProxy(p);
    },
    set(tgt, prop, val) {
      if (prop === "cookie") { cookieJar = String(val); recordSink("cookie", `write:${cookieJar}`); } else tgt[prop] = val;
      return true;
    },
  });

  class XMLHttpRequestStub {
    constructor() { Object.assign(this, { _method: "GET", _url: "", _headers: {}, readyState: 0, status: 200, responseText: "", response: "" }); }
    open(m, u) { this._method = String(m || "GET"); this._url = String(u || ""); this.readyState = 1; }
    setRequestHeader(k, v) { this._headers[String(k)] = String(v); }
    send(body) {
      recordSink("XHR", `${this._method} ${this._url}${body !== undefined ? ` body=${shortValuePreview(body, 96)}` : ""}`);
      this.readyState = 4;
      for (const cb of [this.onreadystatechange, this.onload]) if (typeof cb === "function") try { cb.call(this); } catch {}
    }
    getAllResponseHeaders() { return ""; }
    getResponseHeader() { return null; }
    abort() {}
  }

  function fetchStub(resource, init = {}) {
    const url = typeof resource === "string" ? resource : resource?.url ? String(resource.url) : String(resource);
    recordSink("fetch", `${String(init?.method || "GET").toUpperCase()} ${url}${init?.body !== undefined ? ` body=${shortValuePreview(init.body, 96)}` : ""}`);
    return Promise.resolve({ ok: true, status: 200, headers: new Map(), text: async () => "", json: async () => ({}), arrayBuffer: async () => new ArrayBuffer(0) });
  }

  const makeLogFn = (lvl) => (...args) => {
    if (consoleLogs.length < MAX_CONSOLE_LOGS) {
      consoleLogs.push(`[${lvl}] ${args.map((a) => (typeof a === "string" ? a : shortValuePreview(a, 128))).join(" ").slice(0, 512)}`);
    }
  };
  const makeTimerStub = (name) => () => (recordMissing(name, "method"), nextTimerId++);
  const setTimeoutStub = makeTimerStub("setTimeout");
  const cjsModule = { exports: {} };

  const recordWasmModule = (bytes, mod) => {
    fapTriggers.add("wasm_host_interaction");
    if (wasmModules.length >= MAX_WASM_MODULES) return;
    const HostWasm = globalThis.WebAssembly;
    wasmModules.push({
      byteLength: bytes.byteLength,
      sha256: sha256Hex(bytes),
      imports: HostWasm.Module.imports(mod).slice(0, 200).map((i) => ({ module: i.module, name: i.name, kind: i.kind })),
      exports: HostWasm.Module.exports(mod).slice(0, 200).map((e) => ({ name: e.name, kind: e.kind })),
    });
  };

  const makeWebAssemblyHook = () => {
    const HostWasm = globalThis.WebAssembly;
    if (!allowWasm || !HostWasm) return makeRecursiveProxy("WebAssembly");
    const handledReject = (err) => { const p = Promise.reject(err); p.catch(() => {}); return p; };
    return {
      Module: new Proxy(HostWasm.Module, {
        construct(Target, args) {
          fapTriggers.add("wasm_host_interaction");
          const bytes = toHostWasmBytes(args[0]);
          const mod = Reflect.construct(Target, [bytes]);
          recordWasmModule(bytes, mod);
          return mod;
        },
      }),
      Instance: new Proxy(HostWasm.Instance, {
        construct(Target, args) { fapTriggers.add("wasm_host_interaction"); return Reflect.construct(Target, args); },
      }),
      Memory: new Proxy(HostWasm.Memory, {
        construct(Target, args) {
          fapTriggers.add("wasm_host_interaction");
          if (args[0]?.initial > 4096) throw new RangeError("WebAssembly.Memory initial pages exceed sandbox limit");
          return Reflect.construct(Target, args);
        },
      }),
      Table: new Proxy(HostWasm.Table, {
        construct(Target, args) {
          fapTriggers.add("wasm_host_interaction");
          if (args[0]?.initial > 65536) throw new RangeError("WebAssembly.Table initial size exceeds sandbox limit");
          return Reflect.construct(Target, args);
        },
      }),
      Global: new Proxy(HostWasm.Global, {
        construct(Target, args) { fapTriggers.add("wasm_host_interaction"); return Reflect.construct(Target, args); },
      }),
      CompileError: HostWasm.CompileError,
      LinkError: HostWasm.LinkError,
      RuntimeError: HostWasm.RuntimeError,
      validate(src) { fapTriggers.add("wasm_host_interaction"); return HostWasm.validate(toHostWasmBytes(src)); },
      compile(src) {
        fapTriggers.add("wasm_host_interaction");
        try {
          const bytes = toHostWasmBytes(src), mod = new HostWasm.Module(bytes);
          recordWasmModule(bytes, mod);
          return Promise.resolve(mod);
        } catch (err) { return handledReject(err); }
      },
      instantiate(src, importObject) {
        fapTriggers.add("wasm_host_interaction");
        try {
          if (src instanceof HostWasm.Module) return Promise.resolve(new HostWasm.Instance(src, importObject));
          const bytes = toHostWasmBytes(src), mod = new HostWasm.Module(bytes);
          recordWasmModule(bytes, mod);
          return Promise.resolve({ module: mod, instance: new HostWasm.Instance(mod, importObject) });
        } catch (err) { return handledReject(err); }
      },
      instantiateStreaming(source, importObject) {
        fapTriggers.add("wasm_host_interaction");
        const p = Promise.resolve(source).then(async (resp) => {
          const buf = resp && typeof resp.arrayBuffer === "function" ? await resp.arrayBuffer() : resp;
          const bytes = toHostWasmBytes(buf), mod = new HostWasm.Module(bytes);
          recordWasmModule(bytes, mod);
          return { module: mod, instance: new HostWasm.Instance(mod, importObject) };
        });
        p.catch(() => {});
        pendingWasm.push(p);
        return p;
      },
    };
  };

  const sandbox = {
    module: cjsModule,
    exports: cjsModule.exports,
    require: (id) => {
      const reqPath = `require(${String(id)})`;
      if (hasStub(reqPath)) { const v = getStub(reqPath); return isProtoPlainObj(v) ? makeRecursiveProxy(reqPath, v) : v; }
      recordMissing(reqPath, "cjs_require");
      return makeRecursiveProxy(reqPath);
    },
    document: documentProxy,
    navigator: makeObjProxy("navigator", {
      userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
      platform: "Linux x86_64", language: "en-US", languages: ["en-US", "en"], hardwareConcurrency: 4,
      webdriver: false, cookieEnabled: true, vendor: "", plugins: [], mimeTypes: [],
      sendBeacon: (u, d) => (recordSink("sendBeacon", `${String(u)} (${shortValuePreview(d, 64)})`), true),
    }),
    location: locationProxy,
    screen: makeObjProxy("screen", { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 }),
    history: makeObjProxy("history", { length: 1, state: null, pushState: noop, replaceState: noop, back: noop, forward: noop, go: noop }),
    localStorage: makeStorage("localStorage"),
    sessionStorage: makeStorage("sessionStorage"),
    crypto: makeObjProxy("crypto", {
      getRandomValues(arr) {
        if (arr && typeof arr.length === "number") for (let i = 0; i < arr.length; i += 1) arr[i] = Math.floor((deterministicEnv ? nextRand() : Math.random()) * 256);
        return arr;
      },
      subtle: makeRecursiveProxy("crypto.subtle"),
    }),
    performance: makeObjProxy("performance", {
      timeOrigin: FIXED_EPOCH_MS,
      now: () => (deterministicEnv ? (perfCounter += 1.0) : Date.now() - FIXED_EPOCH_MS),
      timing: makeRecursiveProxy("performance.timing"),
    }),
    XMLHttpRequest: XMLHttpRequestStub, fetch: fetchStub, CanvasRenderingContext2D,
    atob: (s) => Buffer.from(String(s), "base64").toString("binary"),
    btoa: (s) => Buffer.from(String(s), "binary").toString("base64"),
    TextEncoder, TextDecoder, URL, URLSearchParams,
    setTimeout: setTimeoutStub, clearTimeout: noop, setInterval: makeTimerStub("setInterval"), clearInterval: noop,
    requestAnimationFrame: setTimeoutStub, cancelAnimationFrame: noop,
    console: { log: makeLogFn("log"), info: makeLogFn("info"), warn: makeLogFn("warn"), error: makeLogFn("error"), debug: makeLogFn("debug") },
    WebAssembly: makeWebAssemblyHook(),
    addEventListener: (ev) => recordMissing(`window.addEventListener(${String(ev)})`, "method"),
    removeEventListener: noop,
    getComputedStyle: () => (recordMissing("window.getComputedStyle", "method"), fapTriggers.add("real_dom_layout_probe"), makeRecursiveProxy("CSSStyleDeclaration")),
  };

  for (const [k, v] of stubMap.entries()) {
    const m = k.match(/^(?:window\.|self\.|globalThis\.)?([^.]+)$/);
    if (m && !RESERVED_BROWSER_GLOBALS.has(m[1])) sandbox[m[1]] = v;
  }

  let vmGlobal = null;
  const windowProxy = new Proxy(sandbox, {
    get(tgt, prop, receiver) {
      if (typeof prop === "symbol") return Reflect.get(tgt, prop, receiver);
      if (prop === "window" || prop === "self" || prop === "top" || prop === "parent" || prop === "frames") return windowProxy;
      if (prop in tgt) return tgt[prop];
      if (hasStub(`window.${prop}`)) { const v = getStub(`window.${prop}`); return isProtoPlainObj(v) ? makeRecursiveProxy(`window.${prop}`, v) : v; }
      if (hasStubPrefix(`window.${prop}`)) return makeRecursiveProxy(`window.${prop}`);
      if (IGNORED_PROXY_PROPS.has(prop)) return undefined;
      if (STANDARD_JS_BUILTINS.has(prop)) return vmGlobal ? vmGlobal[prop] : undefined;
      if (aggressiveProxy || KNOWN_BROWSER_NAMESPACES.has(prop)) {
        recordMissing(`window.${prop}`, "property");
        return makeRecursiveProxy(`window.${prop}`);
      }
      recordMissing(`window.${prop}`, "window_prop");
      return undefined;
    },
    set(tgt, prop, val) { tgt[prop] = val; return true; },
  });
  sandbox.window = sandbox.self = sandbox.top = sandbox.parent = sandbox.frames = windowProxy;

  const context = vm.createContext(sandbox, { name: "js-sidecar-sandbox", codeGeneration: { strings: true, wasm: allowWasm } });
  Object.assign(sandbox, {
    __sidecar_record_sink: recordSink, __sidecar_next_rand: nextRand,
    __sidecar_fixed_epoch: FIXED_EPOCH_MS, __sidecar_set_global: (g) => { vmGlobal = g; },
  });
  vm.runInContext(`(function(){
    const __rec=__sidecar_record_sink, __rand=__sidecar_next_rand, __ep=__sidecar_fixed_epoch;
    __sidecar_set_global(globalThis);
    delete globalThis.__sidecar_record_sink; delete globalThis.__sidecar_next_rand;
    delete globalThis.__sidecar_fixed_epoch; delete globalThis.__sidecar_set_global;
    ${deterministicEnv ? `
      Math.random = function random(){ return __rand(); };
      const __OD = Date;
      function DeterministicDate(...a){ return new.target ? (a.length===0 ? new __OD(__ep) : new __OD(...a)) : new __OD(__ep).toString(); }
      DeterministicDate.prototype = __OD.prototype; DeterministicDate.now = () => __ep;
      DeterministicDate.parse = __OD.parse.bind(__OD); DeterministicDate.UTC = __OD.UTC.bind(__OD);
      Object.defineProperty(globalThis, "Date", { value: DeterministicDate, writable: true, configurable: true });
    ` : ""}
    const __OE = globalThis.eval, __OF = globalThis.Function;
    globalThis.eval = function eval(c){ __rec("eval", typeof c==="string" ? c.slice(0,256) : String(c)); return __OE(c); };
    function TrackedFunction(...a){ __rec("Function", (a.length ? String(a[a.length-1]) : "").slice(0,256)); return __OF(...a); }
    TrackedFunction.prototype = __OF.prototype;
    Object.defineProperty(globalThis, "Function", { value: TrackedFunction, writable: true, configurable: true });
  })();`, context, { timeout: 500 });

  return {
    context, sandbox,
    getMissingEnv: () => Array.from(missingMap.values()).sort((a, b) => b.count - a.count || a.path.localeCompare(b.path)),
    getSinks: () => sinks,
    getConsoleLogs: () => consoleLogs,
    getWasmModules: () => wasmModules,
    drainPending: () => (pendingWasm.length ? Promise.allSettled(pendingWasm.splice(0)) : null),
    evaluateFapRecommendation(hadError, errorMsg) {
      const missing = Array.from(missingMap.values());
      const reasons = FAP_REASON_LABELS.filter(([k]) => fapTriggers.has(k)).map(([, label]) => label);
      if (missing.length >= 5) reasons.push(`${missing.length} unstubbed browser environment properties probed`);
      if (hadError && reasons.length === 0 && missing.length > 0) {
        reasons.push(`execution failed after probing browser environment (${String(errorMsg).slice(0, 100)})`);
      }
      return { fap_recommended: reasons.length > 0, fap_reason: reasons.length > 0 ? reasons.join("; ") : null };
    },
  };
}

const isVmTimeoutError = (err) => Boolean(err && (err.code === "ERR_SCRIPT_EXECUTION_TIMEOUT" || /Script execution timed out/i.test(errMsg(err))));

function parseVmOptions(payload) {
  const timeoutMs = clampInt(payload.timeout_ms ?? payload.vm_timeout_ms, DEFAULT_VM_TIMEOUT_MS, MIN_VM_TIMEOUT_MS, MAX_VM_TIMEOUT_MS, "timeout_ms");
  const deterministicEnv = parseBool(payload.deterministic_env, true);
  const allowWasm = parseBool(payload.allow_wasm, true);
  const aggressiveProxy = parseBool(payload.aggressive_proxy, false);
  const rawStubs = payload.env_stubs ?? null;
  if (rawStubs !== null && !isPlainObj(rawStubs)) throw new JsInputError("'env_stubs' must be a JSON object");
  const envStubs = mergePayloadEnvOverrides(rawStubs, payload);
  const callExpr = payload.call_expr != null ? String(payload.call_expr) : null;
  return { timeoutMs, deterministicEnv, envStubs, callExpr, allowWasm, aggressiveProxy };
}

async function runVmTarget(code, filename, context, timeoutMs, callExpr, drainPending = null) {
  const started = Date.now();
  const remaining = () => Math.max(10, timeoutMs - (Date.now() - started));
  const raceTimeout = (promise) => {
    let timer;
    return Promise.race([
      promise,
      new Promise((_, rej) => {
        timer = setTimeout(() => rej(Object.assign(new Error(`Script execution timed out after ${timeoutMs}ms`), { code: "ERR_SCRIPT_EXECUTION_TIMEOUT" })), remaining());
      }),
    ]).finally(() => clearTimeout(timer));
  };
  try {
    let ret = new vm.Script(code, { filename }).runInContext(context, { timeout: timeoutMs });
    if (callExpr && callExpr.trim()) {
      ret = new vm.Script(callExpr, { filename: "call_expr.js" }).runInContext(context, { timeout: remaining() });
    }
    if (ret && (typeof ret === "object" || typeof ret === "function") && typeof ret.then === "function") {
      ret = await raceTimeout(ret);
    }
    const pending = typeof drainPending === "function" ? drainPending() : null;
    if (pending) await raceTimeout(pending);
    return { ok: true, status: "ok", error: null, ret };
  } catch (err) {
    return isVmTimeoutError(err)
      ? { ok: false, status: "timeout", error: `vm_timeout (exceeded ${timeoutMs}ms)`, ret: null }
      : { ok: false, status: "runtime_error", error: errMsg(err), ret: null };
  }
}

// Action 5: `env_probe`

export async function actionEnvProbe(payload) {
  const input = resolveJsInput(payload);
  const { timeoutMs, deterministicEnv, envStubs, callExpr, allowWasm, aggressiveProxy } = parseVmOptions(payload);
  const env = createBrowserSandbox({ envStubs, deterministicEnv, allowWasm, aggressiveProxy });
  const run = await runVmTarget(input.code, "target.js", env.context, timeoutMs, callExpr, env.drainPending);
  const missingEnv = env.getMissingEnv(), fap = env.evaluateFapRecommendation(!run.ok, run.error);
  return makeResponse(run.ok, run.status, run.error, {
    sha256: input.sha256, ret: serializeSafe(run.ret), missing_env: missingEnv, missing_env_count: missingEnv.length,
    sinks: env.getSinks(), console_logs: env.getConsoleLogs(), wasm_modules: env.getWasmModules(),
    deterministic_env: deterministicEnv, fap_recommended: fap.fap_recommended, fap_reason: fap.fap_reason, algorithm_certified: false,
  });
}

// Action 6: `trace`

function instrumentForTrace(source, traceOps) {
  const { traverse, generate, t } = getBabelToolchain();
  const ast = parseJavaScript(source), sites = new Map();
  let nextSiteId = 1;
  const reg = (kind, label, node) => {
    const id = nextSiteId++;
    sites.set(id, { id, kind, label, line: node?.loc?.start?.line ?? null, column: node?.loc?.start?.column ?? null });
    return id;
  };
  const isHelperCall = (n) => n?.type === "CallExpression" && n.callee?.type === "Identifier" && n.callee.name.startsWith("__tr_");
  const memberKeyAndLabel = (mem) => {
    const keyNode = mem.computed ? mem.property : mem.property?.type === "Identifier" ? t.stringLiteral(mem.property.name) : null;
    if (!keyNode) return null;
    const obj = exprName(mem.object) || "<obj>";
    return { keyNode, label: mem.computed ? `${obj}[]` : `${obj}.${mem.property.name}` };
  };
  const wrap = (p, helper, sid, args) => { p.replaceWith(t.callExpression(t.identifier(helper), [t.numericLiteral(sid), ...args])); p.skip(); };

  traverse(ast, {
    SwitchStatement(p) {
      if (!traceOps.has("switch") || isHelperCall(p.node.discriminant)) return;
      const lbl = compactSnippet(source, p.node.discriminant.start, p.node.discriminant.end, 60) || "switch";
      p.node.discriminant = t.callExpression(t.identifier("__tr_sw"), [t.numericLiteral(reg("switch", lbl, p.node)), p.node.discriminant]);
    },
    CallExpression: {
      exit(p) {
        if (!traceOps.has("call") || isHelperCall(p.node) || p.node.callee?.type === "Super" || p.node.callee?.type === "Import") return;
        const lbl = exprName(p.node.callee) || compactSnippet(source, p.node.callee?.start, p.node.callee?.end, 48) || "<call>";
        wrap(p, "__tr_call", reg("call", lbl, p.node), [p.node]);
      },
    },
    BinaryExpression: {
      exit(p) {
        if (!traceOps.has("binary") || isHelperCall(p.parent)) return;
        wrap(p, "__tr_bin", reg("binary", p.node.operator, p.node), [p.node]);
      },
    },
    AssignmentExpression: {
      exit(p) {
        if (!traceOps.has("prop_write") || p.node.operator !== "=") return;
        const left = p.node.left;
        if (left?.type !== "MemberExpression" || left.object?.type === "Super") return;
        const mk = memberKeyAndLabel(left);
        if (mk) wrap(p, "__tr_set", reg("prop_write", mk.label, p.node), [left.object, mk.keyNode, p.node.right]);
      },
    },
    MemberExpression: {
      exit(p) {
        if (!traceOps.has("prop_read") || p.node.object?.type === "Super") return;
        const par = p.parentPath;
        if (!par) return;
        const pn = par.node, n = p.node;
        if (
          ((par.isAssignmentExpression() || par.isAssignmentPattern() || par.isForInStatement() || par.isForOfStatement()) && pn.left === n) ||
          par.isUpdateExpression() || (par.isUnaryExpression() && pn.operator === "delete") ||
          ((par.isCallExpression() || par.isNewExpression()) && pn.callee === n) ||
          (par.isTaggedTemplateExpression() && pn.tag === n) ||
          (par.isCallExpression() && pn.callee?.type === "Identifier" && pn.callee.name === "__tr_set")
        ) return;
        const mk = memberKeyAndLabel(n);
        if (mk) wrap(p, "__tr_get", reg("prop_read", mk.label, n), [n.object, mk.keyNode]);
      },
    },
  });
  return { code: generate(ast, { compact: false }, source).code, sites };
}

function foldTraceEvents(events, sites, foldMaxLines) {
  const opcodeCounts = new Map(), siteCounts = new Map(), propReads = new Map(), propWrites = new Map();
  const inc = (m, k) => m.set(k, (m.get(k) || 0) + 1);
  for (const ev of events) {
    const site = sites.get(ev.sid) || { id: ev.sid, kind: ev.kind, label: ev.label || "", line: null };
    let sc = siteCounts.get(ev.sid);
    if (!sc) {
      sc = { site: site.line ? `L${site.line}:${site.id}` : `S${site.id}`, kind: ev.kind, label: site.label, count: 0, sample_value: ev.val };
      siteCounts.set(ev.sid, sc);
    }
    sc.count += 1;
    if (ev.kind === "switch") inc(opcodeCounts, String(ev.val));
    else if (ev.kind === "prop_read" && ev.target) inc(propReads, ev.target);
    else if (ev.kind === "prop_write" && ev.target) inc(propWrites, ev.target);
  }
  const topTargets = (m) => Array.from(m.entries()).sort((a, b) => b[1] - a[1]).slice(0, 50).map(([target, count]) => ({ target, count }));

  const folded_lines = [];
  let prev = null, rep = 0;
  const flush = () => {
    if (prev !== null && folded_lines.length < foldMaxLines) folded_lines.push(rep > 1 ? `${prev} (x${rep})` : prev);
    prev = null; rep = 0;
  };
  for (const ev of events) {
    const site = sites.get(ev.sid), tag = site?.line ? `L${site.line}` : `S${ev.sid}`, lbl = site?.label || "";
    const line =
      ev.kind === "switch" ? `[${tag}] switch(${lbl}) -> ${ev.val}`
        : ev.kind === "call" ? `[${tag}] call ${lbl} => ${ev.val}`
          : ev.kind === "binary" ? `[${tag}] bin(${lbl}) => ${ev.val}`
            : ev.kind === "prop_read" ? `[${tag}] get ${ev.target} => ${ev.val}`
              : ev.kind === "prop_write" ? `[${tag}] set ${ev.target} = ${ev.val}`
                : `[${tag}] ${ev.kind} => ${ev.val}`;
    if (line === prev) rep += 1;
    else { flush(); if (folded_lines.length >= foldMaxLines) break; prev = line; rep = 1; }
  }
  flush();

  return {
    opcode_histogram: Object.fromEntries(Array.from(opcodeCounts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))),
    hot_sites: Array.from(siteCounts.values()).sort((a, b) => b.count - a.count).slice(0, 50),
    property_accesses: { reads: topTargets(propReads), writes: topTargets(propWrites) },
    folded_lines,
    folded_truncated: folded_lines.length >= foldMaxLines && events.length > foldMaxLines,
  };
}

const TRACE_OPS_ALL = new Set(["switch", "call", "binary", "prop_read", "prop_write"]);

export async function actionTrace(payload) {
  const input = resolveJsInput(payload);
  if (!isBabelAvailable()) {
    return makeResponse(false, "unavailable", "Babel AST toolchain unavailable for trace", { sha256: input.sha256, algorithm_certified: false });
  }
  const { timeoutMs, deterministicEnv, envStubs, callExpr, allowWasm, aggressiveProxy } = parseVmOptions(payload);
  const maxEvents = clampInt(payload.max_events, DEFAULT_MAX_EVENTS, 1, HARD_MAX_EVENTS, "max_events");
  const foldTrace = parseBool(payload.fold_trace, true);
  const foldMaxLines = clampInt(payload.fold_max_lines, DEFAULT_FOLD_MAX_LINES, 1, HARD_FOLD_MAX_LINES, "fold_max_lines");

  let traceOps = TRACE_OPS_ALL;
  if (Array.isArray(payload.trace_ops) && payload.trace_ops.length > 0) {
    traceOps = new Set(payload.trace_ops.filter((op) => TRACE_OPS_ALL.has(op)));
    if (traceOps.size === 0) throw new JsInputError("trace_ops must include at least one of: switch, call, binary, prop_read, prop_write");
  }

  let instrumented;
  try { instrumented = instrumentForTrace(input.code, traceOps); }
  catch (err) { return makeResponse(false, "parse_error", `failed to instrument JS: ${errMsg(err)}`, { sha256: input.sha256, algorithm_certified: false }); }

  const events = [];
  let eventsDropped = 0;
  const push = (ev) => (events.length < maxEvents ? events.push(ev) : (eventsDropped += 1));
  const baseOf = (sid) => (instrumented.sites.get(sid)?.label || "<obj>").replace(/\[\]$/, "").split(".")[0];

  const env = createBrowserSandbox({ envStubs, deterministicEnv, allowWasm, aggressiveProxy });
  Object.assign(env.sandbox, {
    __tr_sw: (sid, v) => (push({ sid, kind: "switch", val: shortValuePreview(v, 48) }), v),
    __tr_call: (sid, v) => (push({ sid, kind: "call", val: shortValuePreview(v, 48) }), v),
    __tr_bin: (sid, v) => (push({ sid, kind: "binary", val: shortValuePreview(v, 48) }), v),
    __tr_get: (sid, obj, key) => { const v = obj[key]; push({ sid, kind: "prop_read", target: `${baseOf(sid)}.${String(key)}`, val: shortValuePreview(v, 48) }); return v; },
    __tr_set: (sid, obj, key, v) => { obj[key] = v; push({ sid, kind: "prop_write", target: `${baseOf(sid)}.${String(key)}`, val: shortValuePreview(v, 48) }); return v; },
  });

  const run = await runVmTarget(instrumented.code, "traced.js", env.context, timeoutMs, callExpr, env.drainPending);
  const folded = foldTraceEvents(events, instrumented.sites, foldMaxLines);
  const extra = {
    sha256: input.sha256, ret: serializeSafe(run.ret), events_count: events.length, events_dropped: eventsDropped,
    sites_count: instrumented.sites.size, fold_trace: foldTrace, opcode_histogram: folded.opcode_histogram,
    hot_sites: folded.hot_sites, property_accesses: folded.property_accesses, folded_lines: folded.folded_lines,
    truncated: eventsDropped > 0 || folded.folded_truncated, missing_env_count: env.getMissingEnv().length,
    sinks: env.getSinks(), console_logs: env.getConsoleLogs(), wasm_modules: env.getWasmModules(), algorithm_certified: false,
  };
  if (!foldTrace) extra.events = events.slice(0, foldMaxLines);
  return makeResponse(run.ok, run.status, run.error, extra);
}

// Action 7: `batch_oracle`

function computeDiffFromRow0(r0, r) {
  if (JSON.stringify(r0) === JSON.stringify(r)) return { same: true };
  const diff = { same: false };
  if (typeof r0 === "number" && typeof r === "number") diff.delta = r - r0;
  else if (isPlainObj(r0) && isPlainObj(r)) {
    diff.changed_keys = [...new Set([...Object.keys(r0), ...Object.keys(r)])].filter((k) => JSON.stringify(r0[k]) !== JSON.stringify(r[k]));
  }
  return diff;
}

export function actionBatchOracle(payload) {
  const input = resolveJsInput(payload), rows = payload.rows;
  if (!Array.isArray(rows) || rows.length === 0) throw new JsInputError("'rows' must be a non-empty array of row specs");
  if (rows.length > MAX_BATCH_ROWS) throw new JsInputError(`rows count (${rows.length}) exceeds maximum of ${MAX_BATCH_ROWS}`);

  const perRowTimeoutMs = clampInt(payload.timeout_ms ?? payload.vm_timeout_ms, DEFAULT_VM_TIMEOUT_MS, MIN_VM_TIMEOUT_MS, MAX_VM_TIMEOUT_MS, "timeout_ms");
  const deterministicEnv = parseBool(payload.deterministic_env, true);
  const allowWasm = parseBool(payload.allow_wasm, true);
  const aggressiveProxy = parseBool(payload.aggressive_proxy, false);
  const diffFromRow0 = parseBool(payload.diff_from_row0, false);
  const baseEnvStubs = mergePayloadEnvOverrides(isPlainObj(payload.env_stubs) ? payload.env_stubs : null, payload) || {};
  const defaultCallExpr = typeof payload.call_expr === "string" && payload.call_expr.trim() ? payload.call_expr.trim() : null;
  const entryFn = typeof payload.entry_fn === "string" && payload.entry_fn.trim() ? payload.entry_fn.trim() : null;

  let mainScript;
  try { mainScript = new vm.Script(input.code, { filename: "batch_target.js" }); }
  catch (err) {
    return makeResponse(false, "parse_error", `failed to compile JS: ${errMsg(err)}`, {
      sha256: input.sha256, rows: [], rows_count: 0, algorithm_certified: false,
    });
  }

  const results = [];
  let succeededCount = 0, failedCount = 0;
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    if (!isPlainObj(row)) throw new JsInputError(`rows[${i}] must be a JSON object`);
    const tag = row.tag != null ? String(row.tag) : `row_${i}`;
    const rowOverride = mergePayloadEnvOverrides(isPlainObj(row.env_stubs) ? row.env_stubs : null, row);
    const rowStubs = rowOverride ? { ...baseEnvStubs, ...rowOverride } : { ...baseEnvStubs };
    const env = createBrowserSandbox({ envStubs: rowStubs, deterministicEnv, allowWasm, aggressiveProxy });
    let rowOk = true, rowRet = null, rowError = null;
    const started = Date.now();
    try {
      let val = mainScript.runInContext(env.context, { timeout: perRowTimeoutMs });
      const remaining = Math.max(10, perRowTimeoutMs - (Date.now() - started));
      const rowCallExpr = typeof row.call_expr === "string" && row.call_expr.trim() ? row.call_expr.trim() : defaultCallExpr;
      const rowArgs = Array.isArray(row.args) ? row.args : null;
      let invokeCode = null;
      if (rowCallExpr && rowArgs) {
        env.sandbox.__batch_args = rowArgs;
        invokeCode = `(function(){ const __fn = (${rowCallExpr}); return typeof __fn === "function" ? __fn(...__batch_args) : __fn; })()`;
      } else if (rowCallExpr) {
        invokeCode = rowCallExpr;
      } else if (entryFn && rowArgs) {
        env.sandbox.__batch_args = rowArgs;
        invokeCode = `(${entryFn})(...__batch_args)`;
      } else if (entryFn) {
        invokeCode = `(${entryFn})()`;
      } else if (rowArgs && typeof val === "function") {
        env.sandbox.__batch_fn = val;
        env.sandbox.__batch_args = rowArgs;
        invokeCode = "__batch_fn(...__batch_args)";
      }
      if (invokeCode !== null) val = new vm.Script(invokeCode, { filename: `row_${i}.js` }).runInContext(env.context, { timeout: remaining });
      rowRet = serializeSafe(val);
    } catch (err) {
      rowOk = false;
      rowError = isVmTimeoutError(err) ? `vm_timeout (exceeded ${perRowTimeoutMs}ms)` : errMsg(err);
    }
    if (rowOk) succeededCount += 1; else failedCount += 1;
    results.push({ index: i, tag, ok: rowOk, ret: rowRet, error: rowError, missing_env_count: env.getMissingEnv().length });
  }

  if (diffFromRow0 && results.length > 0) {
    const r0 = results[0].ret;
    for (let i = 0; i < results.length; i += 1) results[i].diff_from_row0 = i === 0 ? { same: true } : computeDiffFromRow0(r0, results[i].ret);
  }
  const status = failedCount === 0 ? "ok" : succeededCount > 0 ? "partial" : "error";
  return makeResponse(succeededCount > 0 || rows.length === 0, status, null, {
    sha256: input.sha256, rows_count: results.length, succeeded_count: succeededCount, failed_count: failedCount,
    deterministic_env: deterministicEnv, diff_from_row0: diffFromRow0, rows: results, algorithm_certified: false,
  });
}

// Dispatcher & Health

const ACTION_HANDLERS = {
  inspect: actionInspect, simplify: actionSimplify, deobfuscate: actionDeobfuscate,
  detect_vmp: actionDetectVmp, env_probe: actionEnvProbe, trace: actionTrace, batch_oracle: actionBatchOracle,
};

export async function dispatchAction(action, payload) {
  if (typeof action !== "string" || !action.trim()) throw new JsInputError("missing required 'action'");
  if (!isPlainObj(payload)) throw new JsInputError("payload must be a JSON object");
  const act = action.trim(), handler = ACTION_HANDLERS[act];
  if (!handler) throw new JsInputError(`unsupported action '${act}'; expected one of [${SUPPORTED_ACTIONS.join(", ")}]`);
  return await handler(payload);
}

let cachedGitSha;
function detectGitSha() {
  if (cachedGitSha !== undefined) return cachedGitSha;
  const envSha = (process.env.GIT_SHA || "").trim();
  if (envSha) return (cachedGitSha = envSha);
  try {
    cachedGitSha = execFileSync("git", ["rev-parse", "--short", "HEAD"], {
      cwd: path.dirname(fileURLToPath(import.meta.url)), timeout: 1500, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
    }).trim() || null;
  } catch { cachedGitSha = null; }
  return cachedGitSha;
}

export function engineHealth() {
  return makeResponse(true, "ok", null, {
    engine: "js-sidecar", node_version: process.version, babel_available: isBabelAvailable(),
    webcrack_available: isWebcrackAvailable(), pid: process.pid, git_sha: detectGitSha(),
    files_root: getFilesRoot(), actions: [...SUPPORTED_ACTIONS],
  });
}
