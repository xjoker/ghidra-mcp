import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  JsInputError,
  dispatchAction,
  engineHealth,
  isWebcrackAvailable,
  resolveJsInput,
} from "./engine.mjs";
import { isBabelAvailable, simplifyJavaScript } from "./simplify.mjs";
import { startServer } from "./worker.mjs";

const FAP_CORPUS_ROOT =
  "/Users/xjoker/Developer/Repos/firefox-analysis-platform/corpus/synthetic";

function assertFirstThreeKeys(obj) {
  const keys = Object.keys(obj);
  assert.deepEqual(
    keys.slice(0, 3),
    ["ok", "status", "error"],
    `expected first 3 keys to be [ok, status, error], got ${JSON.stringify(keys.slice(0, 5))}`,
  );
}

function udsRequest(socketPath, method, urlPath, bodyObj = null) {
  return new Promise((resolve, reject) => {
    const bodyBuf =
      bodyObj !== null ? Buffer.from(JSON.stringify(bodyObj), "utf8") : null;
    const headers = {};
    if (bodyBuf !== null) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = String(bodyBuf.length);
    }

    const req = http.request(
      {
        socketPath,
        method,
        path: urlPath,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {
            // keep null
          }
          resolve({ statusCode: res.statusCode, headers: res.headers, raw, json });
        });
      },
    );
    req.on("error", reject);
    if (bodyBuf !== null) req.write(bodyBuf);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// 1. Health & Input Security
// ---------------------------------------------------------------------------

test("engineHealth reports required fields and key ordering", () => {
  const h = engineHealth();
  assertFirstThreeKeys(h);
  assert.equal(h.ok, true);
  assert.equal(h.status, "ok");
  assert.equal(h.error, null);
  assert.match(h.node_version, /^v\d+\./);
  assert.equal(typeof h.babel_available, "boolean");
  assert.equal(typeof h.webcrack_available, "boolean");
  assert.equal(h.pid, process.pid);
  assert.ok("git_sha" in h);
  assert.equal(h.babel_available, true, "Babel dependencies should be installed");
});

test("resolveJsInput supports code, js_base64, js_path and enforces strict root containment", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "js-sidecar-root-"));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "js-sidecar-out-"));
  const prevRoot = process.env.JS_FILES_ROOT;

  try {
    process.env.JS_FILES_ROOT = tmpDir;
    const insideFile = path.join(tmpDir, "sample.js");
    const outsideFile = path.join(outsideDir, "secret.js");
    const escapingLink = path.join(tmpDir, "escape.js");

    fs.writeFileSync(insideFile, "const x = 1 + 2;\n", "utf8");
    fs.writeFileSync(outsideFile, "const secret = 42;\n", "utf8");
    fs.symlinkSync(outsideFile, escapingLink);

    // Valid js_path (relative & absolute inside root)
    const r1 = resolveJsInput({ js_path: "sample.js" });
    assert.equal(r1.code, "const x = 1 + 2;\n");
    assert.equal(r1.byte_length, 17);

    const r2 = resolveJsInput({ js_path: insideFile });
    assert.equal(r2.sha256, r1.sha256);

    // Valid code & js_base64
    const rCode = resolveJsInput({ code: "const x = 1 + 2;\n" });
    const rB64 = resolveJsInput({
      js_base64: Buffer.from("const x = 1 + 2;\n", "utf8").toString("base64"),
    });
    assert.equal(rCode.sha256, r1.sha256);
    assert.equal(rB64.sha256, r1.sha256);

    // Reject path traversal
    assert.throws(
      () => resolveJsInput({ js_path: "../etc/passwd" }),
      JsInputError,
    );
    assert.throws(
      () => resolveJsInput({ js_path: outsideFile }),
      JsInputError,
    );

    // Reject escaping symlink
    assert.throws(
      () => resolveJsInput({ js_path: "escape.js" }),
      JsInputError,
    );

    // Reject size overflow
    assert.throws(
      () => resolveJsInput({ code: "a".repeat(200), max_input_bytes: 100 }),
      JsInputError,
    );

    // Reject missing or multiple inputs
    assert.throws(() => resolveJsInput({}), JsInputError);
    assert.throws(
      () => resolveJsInput({ code: "1", js_base64: "MQ==" }),
      JsInputError,
    );
    assert.throws(
      () => resolveJsInput({ js_base64: "not-valid-b64!!!" }),
      JsInputError,
    );
  } finally {
    if (prevRoot === undefined) delete process.env.JS_FILES_ROOT;
    else process.env.JS_FILES_ROOT = prevRoot;
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. Action: `inspect`
// ---------------------------------------------------------------------------

test("inspect extracts AST metadata and obfuscation/bundler heuristics", async () => {
  const sample = `
    function _0x1a2b(a) { return a; }
    const _0x3c4d = ["hello", "world"];
    const _0x5e6f = new Proxy({}, {});
    class TokenVm {
      run(op) {
        while (true) {
          switch (op) {
            case 1: return __webpack_require__(0);
            case 2: return eval("1+1");
            case 3: return new Function("return 2")();
            case 4: return WebAssembly.instantiate(new Uint8Array(0));
            default: break;
          }
          break;
        }
      }
    }
  `;
  const res = await dispatchAction("inspect", { code: sample });
  assertFirstThreeKeys(res);
  assert.equal(res.ok, true);
  assert.equal(res.status, "ok");
  assert.equal(res.algorithm_certified, false);
  assert.equal(res.parse_ok, true);
  assert.ok(res.functions_count >= 2);
  assert.equal(res.classes_count, 1);
  assert.equal(res.eval_count, 1);
  assert.equal(res.function_ctor_count, 1);
  assert.equal(res.proxy_count, 1);
  assert.equal(res.wasm_count, 1);
  assert.ok(res.string_count >= 4);
  assert.equal(res.heuristics.webpack, true);
  assert.equal(res.heuristics.jsvmp, true);
  assert.equal(res.heuristics.wasm_glue, true);
});

// ---------------------------------------------------------------------------
// 3. Action: `simplify`
// ---------------------------------------------------------------------------

test("simplify folds literals, constants, string pools, UTF-16 offsets, and guards eval/with/reflection", async () => {
  assert.equal(isBabelAvailable(), true);

  // Includes astral emoji (2 UTF-16 code units) to prove UTF-16 coordinates work cleanly.
  const src = [
    'const emoji = "🔥";',
    'const pool = ["hel", "lo", "world"];',
    "const base = (10 + 20) * 2;",
    "const bits = (0x5a ^ 0x5b) | (1 << 3);",
    'const msg = pool[0] + pool[1] + " " + "\\x77\\x6f\\x72\\x6c\\x64";',
    "const flag = !0 && (false || true);",
    "const out = base + bits;",
    "console.log(emoji, msg, flag, out);",
  ].join("\n");

  const res = await dispatchAction("simplify", { code: src });
  assertFirstThreeKeys(res);
  assert.equal(res.ok, true);
  assert.equal(res.status, "complete");
  assert.equal(res.algorithm_certified, false);
  assert.equal(res.truncated, false);
  assert.ok(res.transforms_count >= 5);
  assert.match(res.code, /\(60\)/);
  assert.match(res.code, /\(9\)/);
  assert.match(res.code, /"hello world"/);
  assert.match(res.code, /\(true\)/);

  // Dynamic scope hazards must return status: "partial" without mutating original code
  for (const hazardCode of [
    'const a = 1 + 2; eval("a");',
    "with (obj) { x = 1 + 2; }",
    "function f() { return 1 + 2; } f.toString();",
    "const s = Function.prototype.toString.call(fn);",
  ]) {
    const r = simplifyJavaScript(hazardCode);
    assert.equal(r.status, "partial");
    assert.equal(r.code, hazardCode);
    assert.equal(r.transforms_count, 0);
    assert.ok(r.partial_reason);
    assert.equal(r.algorithm_certified, false);
  }
});

// ---------------------------------------------------------------------------
// 4. Action: `deobfuscate`
// ---------------------------------------------------------------------------

test("deobfuscate runs webcrack when available and supports fail-soft simplify fallback", async () => {
  const obf = 'const a = "\\x68\\x65\\x6c\\x6c\\x6f"; const b = !![]; const c = 1 + 2 + 3;';
  const res = await dispatchAction("deobfuscate", { code: obf });
  assertFirstThreeKeys(res);
  assert.equal(res.ok, true);
  assert.equal(res.algorithm_certified, false);
  assert.equal(res.truncated, false);
  if (isWebcrackAvailable()) {
    assert.equal(res.engine, "webcrack");
    assert.equal(res.status, "ok");
    assert.match(res.code, /"hello"|'hello'/);
    assert.match(res.code, /true/);

    // Exercise webcrack sandbox callback on an obfuscator.io-style string array
    const obfIo = `
      function _0x1234() {
        const _0xarr = ['secret_token', 'log'];
        _0x1234 = function () { return _0xarr; };
        return _0x1234();
      }
      function _0x5678(i) { return _0x1234()[i - 0x10]; }
      console[_0x5678(0x11)](_0x5678(0x10));
    `;
    const deobfIo = await dispatchAction("deobfuscate", { code: obfIo });
    assertFirstThreeKeys(deobfIo);
    assert.equal(deobfIo.ok, true);
    assert.equal(deobfIo.engine, "webcrack");
    assert.match(deobfIo.code, /secret_token/);
  } else {
    assert.equal(res.engine, "simplify-fallback");
  }

  // Explicit fallback check
  const fb = await dispatchAction("deobfuscate", {
    code: "const k = 2 * 21;",
    _force_fallback: true,
  });
  assertFirstThreeKeys(fb);
  assert.equal(fb.ok, true);
  assert.equal(fb.status, "partial");
  assert.equal(fb.engine, "simplify-fallback");
  assert.match(fb.code, /\(42\)/);
  assert.ok(Array.isArray(fb.warnings) && fb.warnings.length > 0);
  assert.equal(fb.algorithm_certified, false);
});

// ---------------------------------------------------------------------------
// 5. Action: `detect_vmp` (synthetic + real FAP JSVMP corpus)
// ---------------------------------------------------------------------------

test("detect_vmp detects switch dispatchers, mapped tables, nested VMs, and WASM glue", async () => {
  const syntheticVm = `
    const bytecode = [1, 10, 2, 20, 3, 0, 1, 2, 3, 4, 5, 6];
    const handlers = {
      0: (ctx) => { ctx.pc += 1; },
      1: (ctx) => { ctx.pc += 2; },
      2: (ctx) => { ctx.pc += 2; },
      3: (ctx) => { ctx.pc += 1; },
    };
    function runVm(input) {
      let pc = 0;
      while (pc < bytecode.length) {
        switch (bytecode[pc]) {
          case 1: pc += 2; break;
          case 2: pc += 2; break;
          case 3: handlers[bytecode[pc]]({ pc }); pc += 1; break;
          case 4: pc = 99; break;
          default: return input;
        }
      }
      WebAssembly.instantiate(new Uint8Array(0));
    }
  `;
  const res = await dispatchAction("detect_vmp", { code: syntheticVm });
  assertFirstThreeKeys(res);
  assert.equal(res.ok, true);
  assert.equal(res.likely_jsvmp, true);
  assert.equal(res.has_wasm_glue, true);
  assert.equal(res.algorithm_certified, false);

  const kinds = new Set(res.candidates.map((c) => c.kind));
  assert.ok(kinds.has("switch_dispatcher"));
  assert.ok(kinds.has("mapped_handler_table"));
  assert.ok(kinds.has("bytecode_container"));
  assert.ok(kinds.has("wasm_glue"));

  const topSwitch = res.candidates.find((c) => c.kind === "switch_dispatcher");
  assert.equal(topSwitch.switch_cases, 4);
  assert.equal(topSwitch.pc_var, "pc");
  assert.ok(topSwitch.score >= 70);
});

test("detect_vmp accurately analyzes real FAP synthetic JSVMP samples when present", async () => {
  const samplePaths = [
    { rel: "jsvmp/switch_vm.js", expectKind: "switch_dispatcher" },
    { rel: "jsvmp/mapped_vm.js", expectKind: "mapped_handler_table" },
    { rel: "jsvmp/nested_vm.js", expectKind: "nested_vm" },
    { rel: "jsvmp/vm_kit.js", expectKind: "mapped_handler_table" },
    { rel: "analysis/branch_vm.js", expectKind: "switch_dispatcher" },
  ];

  for (const { rel, expectKind } of samplePaths) {
    const full = path.join(FAP_CORPUS_ROOT, rel);
    if (!fs.existsSync(full)) continue;
    const src = fs.readFileSync(full, "utf8");
    const res = await dispatchAction("detect_vmp", { code: src });
    assertFirstThreeKeys(res);
    assert.equal(res.ok, true);
    assert.equal(res.likely_jsvmp, true, `expected likely_jsvmp=true for ${rel}`);
    assert.ok(
      res.candidates.some((c) => c.kind === expectKind),
      `expected candidate kind ${expectKind} for ${rel}, got ${JSON.stringify(res.candidates.map((c) => c.kind))}`,
    );
  }
});

// ---------------------------------------------------------------------------
// 6. Action: `env_probe`
// ---------------------------------------------------------------------------

test("env_probe tracks recursive Proxy missing_env, sinks, deterministic clocks, stubs, and FAP recommendation", async () => {
  const probeScript = `
    const ua = navigator.userAgent;
    const chromeRt = window.chrome.runtime.id;
    const canvas = document.createElement("canvas");
    const ctx2d = canvas.getContext("2d");
    ctx2d.fillText("fp-test", 2, 15);
    const png = canvas.toDataURL();
    document.cookie = "token=abc";
    const ck = document.cookie;
    fetch("https://collector.example/api", { method: "POST", body: "sig=1" });
    const xhr = new XMLHttpRequest();
    xhr.open("GET", "https://collector.example/ping");
    xhr.send();
    const ev = eval("21 * 2");
    const fnRes = new Function("return 7")();
    const b64 = btoa("hi");
    const decoded = atob(b64);
    const enc = new TextEncoder().encode("ok").length;
    console.log("probed", decoded, enc);
    function runProbe(x) {
      return {
        x,
        ua,
        ck,
        ev,
        fnRes,
        now: Date.now(),
        rnd: Math.random(),
        perf: performance.now(),
        pngPrefix: png.slice(0, 10),
        chromeRtType: typeof chromeRt,
      };
    }
  `;

  const r1 = await dispatchAction("env_probe", {
    code: probeScript,
    call_expr: "runProbe(99)",
    deterministic_env: true,
    env_stubs: { "navigator.userAgent": "CustomAgent/1.0" },
  });
  const r2 = await dispatchAction("env_probe", {
    code: probeScript,
    call_expr: "runProbe(99)",
    deterministic_env: true,
    env_stubs: { "navigator.userAgent": "CustomAgent/1.0" },
  });

  assertFirstThreeKeys(r1);
  assert.equal(r1.ok, true);
  assert.equal(r1.ret.x, 99);
  assert.equal(r1.ret.ua, "CustomAgent/1.0");
  assert.equal(r1.ret.ck, "token=abc");
  assert.equal(r1.ret.ev, 42);
  assert.equal(r1.ret.fnRes, 7);

  // Deterministic env produces identical clocks & random numbers
  assert.equal(r1.ret.now, r2.ret.now);
  assert.equal(r1.ret.rnd, r2.ret.rnd);
  assert.equal(r1.ret.perf, r2.ret.perf);

  // Stubbed property should NOT appear in missing_env
  assert.ok(
    !r1.missing_env.some((m) => m.path === "navigator.userAgent"),
    "stubbed navigator.userAgent should not be in missing_env",
  );
  // Unstubbed recursive proxy path SHOULD appear in missing_env
  assert.ok(
    r1.missing_env.some((m) => m.path === "window.chrome"),
    "expected window.chrome in missing_env",
  );

  // Sinks captured
  const sinkKinds = new Set(r1.sinks.map((s) => s.kind));
  assert.ok(sinkKinds.has("fetch"));
  assert.ok(sinkKinds.has("XHR"));
  assert.ok(sinkKinds.has("cookie"));
  assert.ok(sinkKinds.has("eval"));
  assert.ok(sinkKinds.has("Function"));

  // Console logs captured
  assert.ok(r1.console_logs.some((l) => l.includes("probed hi 2")));

  // FAP recommended because canvas/network/cookie/anti-bot were hit
  assert.equal(r1.fap_recommended, true);
  assert.ok(r1.fap_reason && r1.fap_reason.length > 0);
});

test("env_probe enforces hard VM timeout on infinite loops", async () => {
  const res = await dispatchAction("env_probe", {
    code: "while (true) {}",
    timeout_ms: 80,
  });
  assertFirstThreeKeys(res);
  assert.equal(res.ok, false);
  assert.equal(res.status, "timeout");
  assert.match(res.error, /timeout/i);
});

// ---------------------------------------------------------------------------
// 7. Action: `trace` (including real FAP branch_vm.js)
// ---------------------------------------------------------------------------

test("trace instruments switch/calls/binary/props and folds opcode histogram preserving exact VM result", async () => {
  const branchVmPath = path.join(FAP_CORPUS_ROOT, "analysis/branch_vm.js");
  const code = fs.existsSync(branchVmPath)
    ? fs.readFileSync(branchVmPath, "utf8")
    : `
      (function (root) {
        const program = [1, 2, 3, 4, 5, 6, 7];
        root.fapOwnedBranchVM = function run(input) {
          let pc = 0, acc = 0, steps = 0;
          for (;;) {
            if (++steps > 32) break;
            switch (program[pc]) {
              case 1: acc += input; pc = 1; break;
              case 2: acc ^= 0x55; pc = 6; break;
              case 7: return { value: acc, steps, rounds: 1 };
              default: pc = 6; break;
            }
          }
        };
      })(globalThis);
    `;

  const uninstrumented = await dispatchAction("env_probe", {
    code,
    call_expr: "fapOwnedBranchVM(10)",
  });
  const traced = await dispatchAction("trace", {
    code,
    call_expr: "fapOwnedBranchVM(10)",
    fold_trace: true,
    fold_max_lines: 100,
    max_events: 10000,
  });

  assertFirstThreeKeys(traced);
  assert.equal(traced.ok, true);
  assert.equal(traced.status, "ok");
  assert.equal(traced.algorithm_certified, false);

  // Instrumentation MUST preserve exact VM return value!
  assert.deepEqual(traced.ret, uninstrumented.ret);
  assert.ok(traced.events_count > 10);
  assert.ok(Object.keys(traced.opcode_histogram).length >= 3);
  assert.ok(traced.hot_sites.length > 0);
  assert.ok(traced.property_accesses.reads.length > 0);
  assert.ok(traced.folded_lines.length > 0 && traced.folded_lines.length <= 100);
});

test("trace respects max_events cap cleanly", async () => {
  const code = `
    let s = 0;
    for (let i = 0; i < 500; i++) { s = s + i; }
    s;
  `;
  const res = await dispatchAction("trace", {
    code,
    max_events: 25,
    fold_max_lines: 15,
  });
  assertFirstThreeKeys(res);
  assert.equal(res.ok, true);
  assert.equal(res.events_count, 25);
  assert.ok(res.events_dropped > 0);
  assert.equal(res.truncated, true);
  assert.equal(res.ret, 124750);
  assert.ok(res.folded_lines.length <= 15);
});

// ---------------------------------------------------------------------------
// 8. Action: `batch_oracle`
// ---------------------------------------------------------------------------

test("batch_oracle executes isolated fresh contexts with diff_from_row0 and row cap", async () => {
  const branchVmPath = path.join(FAP_CORPUS_ROOT, "analysis/branch_vm.js");
  const code = fs.existsSync(branchVmPath)
    ? fs.readFileSync(branchVmPath, "utf8")
    : `
      globalThis.counter = 0;
      globalThis.fapOwnedBranchVM = function(n) {
        globalThis.counter += 1;
        return { value: (n * 7) ^ 3, counter: globalThis.counter };
      };
    `;

  const res = await dispatchAction("batch_oracle", {
    code,
    entry_fn: "fapOwnedBranchVM",
    deterministic_env: true,
    diff_from_row0: true,
    rows: [
      { tag: "in_0", args: [0] },
      { tag: "in_0_repeat", args: [0] },
      { tag: "in_5", args: [5] },
      { tag: "in_42", args: [42] },
    ],
  });

  assertFirstThreeKeys(res);
  assert.equal(res.ok, true);
  assert.equal(res.status, "ok");
  assert.equal(res.rows_count, 4);
  assert.equal(res.succeeded_count, 4);
  assert.equal(res.failed_count, 0);
  assert.equal(res.rows[0].tag, "in_0");
  assert.deepEqual(res.rows[1].ret, res.rows[0].ret);
  assert.equal(res.rows[1].diff_from_row0.same, true);
  assert.equal(res.rows[2].diff_from_row0.same, false);
  assert.equal(res.rows[3].diff_from_row0.same, false);

  // Verify isolation: mutations in row 0 do not leak to row 1
  const isoRes = await dispatchAction("batch_oracle", {
    code: `
      globalThis.mut = (globalThis.mut || 0) + 1;
      function readState() { return { mut: globalThis.mut, ua: navigator.userAgent }; }
    `,
    rows: [
      { tag: "a", call_expr: "readState()", env_stubs: { "navigator.userAgent": "UA-A" } },
      { tag: "b", call_expr: "readState()", env_stubs: { "navigator.userAgent": "UA-B" } },
    ],
    diff_from_row0: true,
  });
  assert.equal(isoRes.rows[0].ret.mut, 1);
  assert.equal(isoRes.rows[1].ret.mut, 1);
  assert.equal(isoRes.rows[0].ret.ua, "UA-A");
  assert.equal(isoRes.rows[1].ret.ua, "UA-B");
  assert.deepEqual(isoRes.rows[1].diff_from_row0.changed_keys, ["ua"]);

  // Reject > 64 rows
  const tooMany = Array.from({ length: 65 }, (_, i) => ({ tag: `r${i}`, call_expr: "1" }));
  await assert.rejects(
    () => dispatchAction("batch_oracle", { code: "1;", rows: tooMany }),
    JsInputError,
  );
});

// ---------------------------------------------------------------------------
// 9. UDS HTTP/1.1 Worker Server Round-Trip
// ---------------------------------------------------------------------------

test("worker.mjs serves GET /health and POST /run over Unix Domain Socket with child isolation", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "js-worker-uds-"));
  const sockPath = path.join(tmpDir, "worker-1.sock");
  const handle = await startServer(sockPath, { useChildProcess: true });

  try {
    assert.equal(fs.existsSync(sockPath), true);

    // GET /health
    const h = await udsRequest(sockPath, "GET", "/health");
    assert.equal(h.statusCode, 200);
    assertFirstThreeKeys(h.json);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.babel_available, true);

    // POST /run (flat payload)
    const rFlat = await udsRequest(sockPath, "POST", "/run", {
      action: "simplify",
      code: "const x = 10 + 32;",
    });
    assert.equal(rFlat.statusCode, 200);
    assertFirstThreeKeys(rFlat.json);
    assert.equal(rFlat.json.ok, true);
    assert.match(rFlat.json.code, /\(42\)/);
    assert.equal(typeof rFlat.json.elapsed_ms, "number");

    // POST /run (nested payload)
    const rNested = await udsRequest(sockPath, "POST", "/run", {
      action: "env_probe",
      payload: {
        code: "function add(a, b) { return a + b; }",
        call_expr: "add(19, 23)",
      },
    });
    assert.equal(rNested.statusCode, 200);
    assert.equal(rNested.json.ok, true);
    assert.equal(rNested.json.ret, 42);

    // POST /run (nested dict args)
    const rArgs = await udsRequest(sockPath, "POST", "/run", {
      action: "inspect",
      args: { code: "function hello() { return 'hi'; }" },
    });
    assert.equal(rArgs.statusCode, 200);
    assert.equal(rArgs.json.ok, true);
    assert.equal(rArgs.json.functions_count, 1);

    // POST /run invalid action -> 400
    const rBad = await udsRequest(sockPath, "POST", "/run", {
      action: "nonexistent_action",
      code: "1;",
    });
    assert.equal(rBad.statusCode, 400);
    assertFirstThreeKeys(rBad.json);
    assert.equal(rBad.json.ok, false);
    assert.equal(rBad.json.status, "invalid_request");

    // GET /notfound -> 404
    const r404 = await udsRequest(sockPath, "GET", "/nope");
    assert.equal(r404.statusCode, 404);
    assert.equal(r404.json.ok, false);
  } finally {
    await handle.close();
    assert.equal(fs.existsSync(sockPath), false, "socket should be unlinked on close");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("worker.mjs standalone entrypoint handles SIGTERM cleanly and removes UDS socket", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "js-worker-proc-"));
  const sockPath = path.join(tmpDir, "worker-1.sock");
  const workerScript = path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    "worker.mjs",
  );

  const proc = spawn(process.execPath, [workerScript], {
    env: {
      ...process.env,
      JS_SOCKET_PATH: sockPath,
      JS_FILES_ROOT: tmpDir,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  try {
    // Wait up to 3s for socket creation
    const deadline = Date.now() + 3000;
    while (!fs.existsSync(sockPath) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 30));
    }
    assert.equal(fs.existsSync(sockPath), true, "worker should create UDS socket");

    const h = await udsRequest(sockPath, "GET", "/health");
    assert.equal(h.statusCode, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.pid, proc.pid);

    const exitPromise = new Promise((resolve) =>
      proc.once("exit", (code, sig) => resolve({ code, sig })),
    );
    proc.kill("SIGTERM");
    const { code } = await exitPromise;
    assert.equal(code, 0, "worker should exit 0 on SIGTERM");
    assert.equal(fs.existsSync(sockPath), false, "worker should unlink socket on SIGTERM");
  } finally {
    if (proc.exitCode === null) proc.kill("SIGKILL");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
