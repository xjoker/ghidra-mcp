"""Tests for OPT-64 JS sidecar sandbox fixes (CommonJS stubs, windowProxy guards, real Wasm hook, payload aliases)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_PATH = REPO_ROOT / "sidecar" / "js" / "engine.mjs"

# Valid Wasm module: imports env.mul(i32, i32) -> i32; exports calc(a, b) = mul(a, b) + 1.
WASM_CALC_BYTES = bytes([
    0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F,
    0x02, 0x0B, 0x01, 0x03, 0x65, 0x6E, 0x76, 0x03, 0x6D, 0x75, 0x6C, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x08, 0x01, 0x04, 0x63, 0x61, 0x6C, 0x63, 0x00, 0x01,
    0x0A, 0x0D, 0x01, 0x0B, 0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x41, 0x01, 0x6A, 0x0B,
])
WASM_CALC_SHA256 = hashlib.sha256(WASM_CALC_BYTES).hexdigest()
WASM_CALC_JS_ARRAY = json.dumps(list(WASM_CALC_BYTES))


def _run_engine(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Execute dispatchAction(action, payload) in Node.js against sidecar/js/engine.mjs."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not available in PATH")

    runner = (
        f"import {{ dispatchAction, JsInputError }} from {json.dumps(ENGINE_PATH.as_uri())};\n"
        "const chunks = [];\n"
        "for await (const c of process.stdin) chunks.push(c);\n"
        "const { action, payload } = JSON.parse(Buffer.concat(chunks).toString('utf8'));\n"
        "try {\n"
        "  const res = await dispatchAction(action, payload);\n"
        "  process.stdout.write(JSON.stringify({ threw: false, res }));\n"
        "} catch (err) {\n"
        "  process.stdout.write(JSON.stringify({ threw: true, name: err?.name || 'Error', message: err?.message || String(err), isInputError: err instanceof JsInputError }));\n"
        "}\n"
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", runner],
        input=json.dumps({"action": action, "payload": payload}).encode("utf-8"),
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"node failed (rc={proc.returncode}): stderr={proc.stderr.decode('utf-8', 'replace')}"
    envelope = json.loads(proc.stdout.decode("utf-8"))
    assert not envelope["threw"], f"unexpected JS exception: {envelope}"
    return envelope["res"]


def _run_engine_expect_input_error(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not available in PATH")

    runner = (
        f"import {{ dispatchAction, JsInputError }} from {json.dumps(ENGINE_PATH.as_uri())};\n"
        "const chunks = [];\n"
        "for await (const c of process.stdin) chunks.push(c);\n"
        "const { action, payload } = JSON.parse(Buffer.concat(chunks).toString('utf8'));\n"
        "try {\n"
        "  const res = await dispatchAction(action, payload);\n"
        "  process.stdout.write(JSON.stringify({ threw: false, res }));\n"
        "} catch (err) {\n"
        "  process.stdout.write(JSON.stringify({ threw: true, name: err?.name || 'Error', message: err?.message || String(err), isInputError: err instanceof JsInputError }));\n"
        "}\n"
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", runner],
        input=json.dumps({"action": action, "payload": payload}).encode("utf-8"),
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, f"node failed: {proc.stderr.decode('utf-8', 'replace')}"
    envelope = json.loads(proc.stdout.decode("utf-8"))
    assert envelope["threw"] is True and envelope["isInputError"] is True, f"expected JsInputError, got {envelope}"
    return envelope


# ---------------------------------------------------------------------------
# 1. Trackable CommonJS probe stubs (require / module / exports)
# ---------------------------------------------------------------------------


def test_cjs_require_module_exports_do_not_crash_and_log_missing_env() -> None:
    code = """
      const sameRef = (exports === module.exports);
      const crypto = require("crypto");
      const fsMod = require("fs");
      const digest = crypto.createHash("sha256").update("payload").digest("hex");
      fsMod.readFileSync("/etc/hosts");
      exports.helper = (n) => n * 3;
      const helperOut = module.exports.helper(7);
      module.exports = { sign: (x) => x + helperOut, sameRef, digestType: typeof digest };
    """
    res = _run_engine("env_probe", {"code": code, "call_expr": "({ v: module.exports.sign(21), sameRef: module.exports.sameRef, dt: module.exports.digestType })"})
    assert res["ok"] is True
    assert res["status"] == "ok"
    assert res["ret"] == {"v": 42, "sameRef": True, "dt": "function"}

    missing = {(m["path"], m["kind"]): m["count"] for m in res["missing_env"]}
    assert missing.get(("require(crypto)", "cjs_require")) == 1
    assert missing.get(("require(fs)", "cjs_require")) == 1


def test_cjs_umd_wrapper_and_stubbed_require() -> None:
    code = """
      (function (root, factory) {
        if (typeof module === "object" && typeof module.exports === "object") {
          module.exports = factory(require("custom-dep"));
        } else {
          root.MyUmdLib = factory({});
        }
      })(window, function (dep) {
        return { compute: (x) => x + (dep.offset || 0) };
      });
    """
    res = _run_engine(
        "env_probe",
        {
            "code": code,
            "call_expr": "module.exports.compute(10)",
            "env_stubs": {"require(custom-dep)": {"offset": 32}},
        },
    )
    assert res["ok"] is True
    assert res["ret"] == 42
    assert not any(m["path"] == "require(custom-dep)" for m in res["missing_env"])


# ---------------------------------------------------------------------------
# 2. Non-truthy windowProxy for unknown globals vs known DOM/BOM & aggressive_proxy
# ---------------------------------------------------------------------------


def test_window_proxy_allows_umd_and_idempotent_registration_guards() -> None:
    code = """
      if (!window.myExport) {
        window.myExport = function realFn(x) { return x * 2 + 1; };
      }
      window.appNs = window.appNs || {};
      window.appNs.tag = "registered";
      const chromeIdType = typeof window.chrome.runtime.id;
      const webkitType = typeof window.webkit.messageHandlers.bridge.postMessage;
      const mmType = typeof window.matchMedia("(min-width: 1px)").matches;
      const intlOk = typeof window.Intl === "object" && typeof window.Uint8Array === "function";
    """
    res = _run_engine(
        "env_probe",
        {
            "code": code,
            "call_expr": "({ fn: window.myExport(20), tag: window.appNs.tag, chromeIdType, webkitType, mmType, intlOk })",
        },
    )
    assert res["ok"] is True
    assert res["ret"] == {
        "fn": 41,
        "tag": "registered",
        "chromeIdType": "function",
        "webkitType": "function",
        "mmType": "function",
        "intlOk": True,
    }
    missing = {(m["path"], m["kind"]) for m in res["missing_env"]}
    assert ("window.myExport", "window_prop") in missing
    assert ("window.appNs", "window_prop") in missing
    assert ("window.chrome", "property") in missing
    assert ("window.webkit", "property") in missing
    assert ("window.matchMedia", "property") in missing


def test_window_proxy_aggressive_proxy_preserves_truthy_recursive_proxy() -> None:
    code = """
      let registered = false;
      if (!window.myExport) {
        window.myExport = function realFn() { return 99; };
        registered = true;
      }
      const deepType = typeof window.myExport.nested.callMe();
    """
    res = _run_engine(
        "env_probe",
        {
            "code": code,
            "call_expr": "({ registered, deepType })",
            "aggressive_proxy": True,
        },
    )
    assert res["ok"] is True
    assert res["ret"] == {"registered": False, "deepType": "function"}
    missing = {(m["path"], m["kind"]) for m in res["missing_env"]}
    assert ("window.myExport", "property") in missing


# ---------------------------------------------------------------------------
# 3. Bounded real WebAssembly hook (sync + async + streaming + allow_wasm=false)
# ---------------------------------------------------------------------------


def test_wasm_hook_sync_module_instance_and_metadata_capture() -> None:
    code = f"""
      const bytes = new Uint8Array({WASM_CALC_JS_ARRAY});
      const valid = WebAssembly.validate(bytes.buffer);
      const mod = new WebAssembly.Module(bytes);
      const inst = new WebAssembly.Instance(mod, {{ env: {{ mul: (a, b) => a * b }} }});
      const mem = new WebAssembly.Memory({{ initial: 1, maximum: 2 }});
      const tbl = new WebAssembly.Table({{ initial: 1, element: "anyfunc" }});
      const glb = new WebAssembly.Global({{ value: "i32", mutable: true }}, 7);
      const out = inst.exports.calc(6, 7);
      const checks = {{
        valid,
        out,
        isMod: mod instanceof WebAssembly.Module,
        isInst: inst instanceof WebAssembly.Instance,
        memBytes: mem.buffer.byteLength,
        tblLen: tbl.length,
        glbVal: glb.value,
        hasErrors: typeof WebAssembly.CompileError === "function"
          && typeof WebAssembly.LinkError === "function"
          && typeof WebAssembly.RuntimeError === "function",
      }};
    """
    res = _run_engine("env_probe", {"code": code, "call_expr": "checks"})
    assert res["ok"] is True
    assert res["ret"] == {
        "valid": True,
        "out": 43,
        "isMod": True,
        "isInst": True,
        "memBytes": 65536,
        "tblLen": 1,
        "glbVal": 7,
        "hasErrors": True,
    }
    assert res["fap_recommended"] is True
    assert "WebAssembly" in (res["fap_reason"] or "")

    assert len(res["wasm_modules"]) == 1
    meta = res["wasm_modules"][0]
    assert meta["byteLength"] == len(WASM_CALC_BYTES)
    assert meta["sha256"] == WASM_CALC_SHA256
    assert meta["imports"] == [{"module": "env", "name": "mul", "kind": "function"}]
    assert meta["exports"] == [{"name": "calc", "kind": "function"}]


def test_wasm_hook_async_compile_instantiate_and_streaming() -> None:
    code = f"""
      const bytes = new Uint8Array({WASM_CALC_JS_ARRAY});
      const imports = {{ env: {{ mul: (a, b) => a * b }} }};
      async function runAll() {{
        const r1 = await WebAssembly.instantiate(bytes, imports);
        const m2 = await WebAssembly.compile(bytes);
        const i2 = await WebAssembly.instantiate(m2, imports);
        const fakeResp = Promise.resolve({{ arrayBuffer: async () => bytes.slice().buffer }});
        const r3 = await WebAssembly.instantiateStreaming(fakeResp, imports);
        return {{
          v1: r1.instance.exports.calc(3, 4),
          v2: i2.exports.calc(5, 6),
          v3: r3.instance.exports.calc(8, 9),
        }};
      }}
    """
    res = _run_engine("env_probe", {"code": code, "call_expr": "runAll()"})
    assert res["ok"] is True
    assert res["ret"] == {"v1": 13, "v2": 31, "v3": 73}
    assert res["fap_recommended"] is True
    assert len(res["wasm_modules"]) == 3
    assert all(m["sha256"] == WASM_CALC_SHA256 and m["byteLength"] == len(WASM_CALC_BYTES) for m in res["wasm_modules"])


def test_wasm_hook_can_be_disabled_and_bounds_memory() -> None:
    code = f"""
      const bytes = new Uint8Array({WASM_CALC_JS_ARRAY});
      const mod = new WebAssembly.Module(bytes);
      const inst = new WebAssembly.Instance(mod, {{ env: {{ mul: (a, b) => a * b }} }});
      const res = inst.exports.calc(6, 7);
    """
    res = _run_engine("env_probe", {"code": code, "call_expr": "typeof res", "allow_wasm": False})
    assert res["ok"] is True
    assert res["ret"] == "function"  # recursive proxy, NOT real number 43
    assert res["wasm_modules"] == []
    assert res["fap_recommended"] is True

    # Bounded Memory rejects absurd page counts when allow_wasm=True
    mem_res = _run_engine("env_probe", {"code": "new WebAssembly.Memory({ initial: 99999 });"})
    assert mem_res["ok"] is False
    assert mem_res["status"] == "runtime_error"
    assert "exceed" in (mem_res["error"] or "").lower()


# ---------------------------------------------------------------------------
# 4. Payload alias normalization (vm_timeout_ms, webcrack_timeout_ms, url, user_agent)
# ---------------------------------------------------------------------------


def test_payload_vm_timeout_ms_and_webcrack_timeout_ms_fallbacks() -> None:
    # env_probe honors vm_timeout_ms when timeout_ms is omitted
    t_env = _run_engine("env_probe", {"code": "while (true) {}", "vm_timeout_ms": 60})
    assert t_env["ok"] is False
    assert t_env["status"] == "timeout"
    assert "60ms" in (t_env["error"] or "")

    # batch_oracle honors vm_timeout_ms when timeout_ms is omitted
    t_batch = _run_engine(
        "batch_oracle",
        {"code": "while (true) {}", "vm_timeout_ms": 55, "rows": [{"tag": "r0"}]},
    )
    assert t_batch["rows"][0]["ok"] is False
    assert "55ms" in (t_batch["rows"][0]["error"] or "")

    # deobfuscate honors webcrack_timeout_ms fallback (validated by clampInt)
    err = _run_engine_expect_input_error(
        "deobfuscate",
        {"code": "const a = 1;", "webcrack_timeout_ms": True},
    )
    assert "integer" in err["message"].lower()

    ok_deob = _run_engine(
        "deobfuscate",
        {"code": "const a = 1 + 2;", "webcrack_timeout_ms": 500, "_force_fallback": True},
    )
    assert ok_deob["ok"] is True


def test_payload_url_and_user_agent_overrides_in_env_probe_and_batch_oracle() -> None:
    probe_code = """
      ({
        href: location.href,
        protocol: location.protocol,
        host: location.host,
        hostname: location.hostname,
        port: location.port,
        pathname: location.pathname,
        search: location.search,
        hash: location.hash,
        origin: location.origin,
        docUrl: document.URL,
        docDomain: document.domain,
        ua: navigator.userAgent,
      })
    """
    res = _run_engine(
        "env_probe",
        {
            "code": probe_code,
            "url": "https://api.target.example:8443/v2/sign?k=1#frag",
            "user_agent": "CustomProbeUA/9.9",
        },
    )
    assert res["ok"] is True
    assert res["ret"] == {
        "href": "https://api.target.example:8443/v2/sign?k=1#frag",
        "protocol": "https:",
        "host": "api.target.example:8443",
        "hostname": "api.target.example",
        "port": "8443",
        "pathname": "/v2/sign",
        "search": "?k=1",
        "hash": "#frag",
        "origin": "https://api.target.example:8443",
        "docUrl": "https://api.target.example:8443/v2/sign?k=1#frag",
        "docDomain": "api.target.example",
        "ua": "CustomProbeUA/9.9",
    }
    # Explicitly provided url/user_agent should NOT be reported as missing_env
    missing_paths = {m["path"] for m in res["missing_env"]}
    assert "location.href" not in missing_paths
    assert "navigator.userAgent" not in missing_paths

    # Explicit env_stubs overrides url / user_agent if both are provided
    res_override = _run_engine(
        "env_probe",
        {
            "code": "({ ua: navigator.userAgent, path: location.pathname })",
            "url": "https://a.test/from-url",
            "user_agent": "FromPayloadUA",
            "env_stubs": {"navigator.userAgent": "FromStubUA"},
        },
    )
    assert res_override["ret"] == {"ua": "FromStubUA", "path": "/from-url"}

    # batch_oracle inherits top-level url/user_agent and supports per-row overrides
    batch = _run_engine(
        "batch_oracle",
        {
            "code": "function read() { return { ua: navigator.userAgent, host: location.hostname }; }",
            "url": "https://base.test/home",
            "user_agent": "BaseUA",
            "call_expr": "read()",
            "rows": [
                {"tag": "inherited"},
                {"tag": "row_override", "url": "https://alt.test/x", "user_agent": "RowUA"},
            ],
        },
    )
    assert batch["ok"] is True
    assert batch["rows"][0]["ret"] == {"ua": "BaseUA", "host": "base.test"}
    assert batch["rows"][1]["ret"] == {"ua": "RowUA", "host": "alt.test"}


def test_eval_and_function_sinks_still_work_with_allow_wasm() -> None:
    code = """
      const ev = eval("21 * 2");
      const fn = new Function("a", "return a + 5;")(2);
      ({ ev, fn })
    """
    res = _run_engine("env_probe", {"code": code, "allow_wasm": True})
    assert res["ok"] is True
    assert res["ret"] == {"ev": 42, "fn": 7}
    sink_kinds = {s["kind"] for s in res["sinks"]}
    assert "eval" in sink_kinds
    assert "Function" in sink_kinds
