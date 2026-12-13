"""Read-only DotNetMCP HTTP sidecar pool."""
from __future__ import annotations
from collections.abc import Callable
from dataclasses import dataclass, field
from hashlib import sha256 as digest
from math import isfinite
import os
from pathlib import PurePosixPath
from threading import Lock
from time import monotonic, sleep
from typing import Any
from urllib.parse import urlsplit
import httpx
from ._uds_pool import first_list_count
from .files import FileStoreError, parse_sha256
from .plugin_activity import compact_basename, get_plugin_activity_tracker

_ASSEMBLIES, _BREAKER_SECONDS, _BUSY_BACKOFF = "/api/v1/assemblies", 15.0, (0.1, 0.2)

class DotNetError(RuntimeError):
    """A sidecar error safe to return to the MCP client."""
class _Unavailable(DotNetError):
    pass
class DotNetBusyError(DotNetError):
    pass
class DotNetNotFoundError(DotNetError):
    pass
class _TerminalNotFound(DotNetNotFoundError):
    pass

@dataclass(frozen=True, slots=True)
class DotNetPluginConfig:
    enabled: bool = False
    urls: tuple[str, ...] = ()
    token: str | None = field(default=None, repr=False)
    files_mount: str = "/files"
    timeout_seconds: float = 30.0
    @classmethod
    def from_env(cls) -> DotNetPluginConfig:
        p = "GHIDRA_MCP_DOTNET_"
        if os.getenv(p + "ENABLED", "").strip().lower() not in {"1", "true", "yes", "on"}:
            return cls()
        urls = tuple(dict.fromkeys(v.strip().rstrip("/") for v in os.getenv(p + "URLS", "").split(",") if v.strip()))
        for u in urls:
            try:
                sp = urlsplit(u)
                ok = sp.scheme in {"http", "https"} and sp.hostname and sp.username is None and not (sp.query or sp.fragment) and (sp.port is None or sp.port > 0)
            except ValueError:
                ok = False
            if not ok:
                raise ValueError("GHIDRA_MCP_DOTNET_URLS 必须是逗号分隔的 HTTP(S) 地址")
        mount = (os.getenv(p + "FILES_MOUNT", "").strip() or "/files").rstrip("/") or "/"
        if not mount.startswith("/") or mount.startswith("//") or ".." in PurePosixPath(mount).parts:
            raise ValueError("GHIDRA_MCP_DOTNET_FILES_MOUNT 必须是绝对挂载路径")
        try:
            timeout = float(os.getenv(p + "TIMEOUT_SECONDS", "30"))
            if not isfinite(timeout) or timeout <= 0:
                raise ValueError
        except ValueError:
            raise ValueError("GHIDRA_MCP_DOTNET_TIMEOUT_SECONDS 必须是有限正数") from None
        return cls(True, urls, os.getenv(p + "TOKEN", "").strip() or None, mount, timeout)

@dataclass(slots=True)
class _Instance:
    instance_id: str
    url: str
    status: str = "IDLE"
    open_until: float = 0.0
    probing: bool = False
    generation: int = 0
    calls: int = 0
    errors: int = 0
    busy_retries: int = 0
    total_ms: float = 0.0
    health: dict[str, Any] = field(default_factory=dict)
    loaded_names: dict[str, str] = field(default_factory=dict)
def _extract_health_assembly_names(data: dict[str, Any]) -> list[str]:
    names, seen = [], set()
    for key in ("loaded_assembly_names", "assembly_names", "assemblies"):
        if not isinstance(raw := data.get(key), list):
            continue
        for item in raw:
            name = ""
            if isinstance(item, str):
                c = item.strip()
                name = compact_basename(c) if ("/" in c or "\\" in c) else c
            elif isinstance(item, dict):
                if isinstance(rn := item.get("name") or item.get("assembly_name"), str) and rn.strip():
                    name = rn.strip()
                elif isinstance(rp := item.get("file_name") or item.get("path"), str) and rp.strip():
                    name = compact_basename(rp)
            if name and name not in seen:
                seen.add(name)
                names.append(name)
        if names:
            break
    return names
def _format_dotnet_target(action: str, sha256: str, payload: dict[str, Any], load_path: str | None, cached_name: str | None) -> str:
    del action
    asm = cached_name or compact_basename(load_path) or (sha256[:12] if sha256 else "")
    def _s(k: str) -> str: return v.strip() if isinstance(v := payload.get(k), str) and v.strip() else ""
    tn, mn = _s("type_name"), _s("method_name")
    detail = _s("member_id") or (f"{tn}.{mn}" if tn and mn else tn or mn or _s("query") or _s("namespace_prefix"))
    return f"{asm} · {detail}" if asm and detail else (detail or asm)
def _summarize_dotnet_result(action: str, res: dict[str, Any]) -> str:
    if action == "load":
        parts = [res["name"].strip()] if isinstance(res.get("name"), str) and res["name"].strip() else []
        parts += [f"{v} {lbl}" for k, lbl in (("type_count", "types"), ("method_count", "methods")) if isinstance(v := res.get(k), int) and not isinstance(v, bool)]
        if res.get("cache_hit") is True:
            parts.append("cache hit")
        return " · ".join(parts) if parts else "loaded"
    if action == "decompile":
        parts = [res["language"].strip()] if isinstance(res.get("language"), str) and res["language"].strip() else []
        if isinstance(code := res.get("code"), str):
            parts.append(f"{len(code)} chars")
        return " · ".join(parts) if parts else "ok"
    if action in {"search", "xrefs"} and isinstance(items := res.get("items"), list):
        return f"{len(items)} items"
    if action == "outline" and (item := first_list_count(res, (("namespaces", "namespaces"), ("types", "types"), ("items", "items")))):
        return item
    if action == "call_graph" and isinstance(nodes := res.get("nodes"), list) and isinstance(edges := res.get("edges"), list):
        return f"{len(nodes)} nodes · {len(edges)} edges"
    if action in {"pinvoke", "pinvoke_bridge"}:
        if parts := [f"{len(v)} {k}" for k in ("imports", "exports") if isinstance(v := res.get(k), list)]:
            return " · ".join(parts)
    if action == "obfuscation" and isinstance(res.get("detected"), bool):
        return "obfuscated" if res["detected"] else "clean"
    if action == "triage" and isinstance(fmt := res.get("format"), str) and fmt.strip():
        return fmt.strip()
    return "ok"

class DotNetPlugin:
    def __init__(self, config: DotNetPluginConfig, *, transport: httpx.BaseTransport | None = None) -> None:
        self.config, self.enabled = config, bool(config.enabled and config.urls)
        self._instances = tuple(_Instance(f"dotnet-{i}", u) for i, u in enumerate(dict.fromkeys(config.urls), 1)) if self.enabled else ()
        self._client = httpx.Client(transport=transport, timeout=config.timeout_seconds, trust_env=False) if self.enabled else None
        self._lock, self._paths, self._assembly_names, self._pinned, self._failovers = Lock(), {}, {}, {}, 0
    def close(self) -> None:
        if self._client is not None:
            self._client.close()
    def _claim(self, slot: _Instance) -> int | None:
        with self._lock:
            if slot.probing or slot.open_until > monotonic():
                return None
            slot.probing = bool(slot.open_until)
            return slot.generation
    def _release(self, slot: _Instance, generation: int, status: str, health: dict[str, Any] | None = None) -> None:
        with self._lock:
            if generation != slot.generation:
                return
            slot.probing, slot.status = False, status
            if status == "DISCONNECTED":
                slot.open_until, slot.generation = monotonic() + _BREAKER_SECONDS, slot.generation + 1
                slot.health.clear()
                slot.loaded_names.clear()
            else:
                slot.open_until = 0.0
                if health is not None:
                    slot.health = health
                    if health.get("loaded_assemblies") == 0:
                        slot.loaded_names.clear()
    def _request(self, slot: _Instance, endpoint: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        for delay in _BUSY_BACKOFF:
            try:
                return self._request_once(slot, endpoint, body)
            except DotNetBusyError:
                with self._lock:
                    slot.busy_retries += 1
                sleep(delay)
        return self._request_once(slot, endpoint, body)
    def _request_once(self, slot: _Instance, endpoint: str, body: dict[str, Any] | None) -> dict[str, Any]:
        if (client := self._client) is None:
            raise DotNetError("DotNetMCP 侧车未启用")
        headers = {"X-Api-Key": self.config.token} if self.config.token and endpoint != "/health" else {}
        started, failed = monotonic(), True
        try:
            resp = client.request("GET" if body is None else "POST", slot.url + endpoint, json=body, headers=headers)
            st = resp.status_code
            if st == 404:
                raise DotNetNotFoundError("DotNetMCP 找不到程序集或目标成员")
            if st in {401, 403}:
                raise DotNetError("DotNetMCP 拒绝请求，请检查侧车鉴权配置")
            if 400 <= st < 500:
                raise DotNetError("DotNetMCP 拒绝请求，请检查程序集与分析参数")
            if not (200 <= st < 300 or st == 503):
                raise _Unavailable("DotNetMCP 侧车请求失败")
            if not isinstance(data := resp.json(), dict):
                raise _Unavailable("DotNetMCP 返回了无效响应")
            if st == 503:
                raise DotNetBusyError("DotNetMCP 侧车繁忙，请稍后重试") if data.get("status") == "busy" else _Unavailable("DotNetMCP 侧车暂不可用")
            if endpoint == "/health":
                if data.get("status") != "ok" or data.get("readonly") is not True:
                    raise _Unavailable("DotNetMCP 健康检查失败")
            elif data.get("ok") is not True:
                raise DotNetError("DotNetMCP 无法处理该程序集或分析参数")
            failed = False
            return data
        except (httpx.HTTPError, ValueError) as err:
            raise _Unavailable("DotNetMCP 侧车连接失败或返回了无效响应") from err
        finally:
            with self._lock:
                slot.calls, slot.errors, slot.total_ms = slot.calls + 1, slot.errors + int(failed), slot.total_ms + (monotonic() - started) * 1000
    def _run(self, key: str, op: Callable[[_Instance], dict[str, Any]], *, _on_slot: Callable[[_Instance], None] | None = None) -> dict[str, Any]:
        if not self.enabled:
            raise DotNetError("DotNetMCP 侧车未启用或未配置实例")
        with self._lock:
            pinned = self._pinned.get(key)
        slots = sorted(self._instances, key=lambda s: (int(pinned is not None and s.url == pinned), digest(f"{key}\0{s.url}".encode()).digest()), reverse=True)
        last_err: DotNetError = _Unavailable("DotNetMCP 侧车暂不可用")
        busy_err: DotNetBusyError | None = None
        for idx, slot in enumerate(slots):
            if (gen := self._claim(slot)) is None:
                continue
            if _on_slot is not None:
                _on_slot(slot)
            if idx:
                with self._lock:
                    self._failovers += 1
            outcome = "ONLINE"
            try:
                return op(slot)
            except DotNetBusyError as err:
                outcome, busy_err = "BUSY", err
            except _Unavailable as err:
                outcome, last_err = "DISCONNECTED", err
            except _TerminalNotFound:
                raise
            except DotNetNotFoundError as err:
                last_err = err
            finally:
                self._release(slot, gen, outcome)
        raise busy_err or last_err
    def _load(self, slot: _Instance, path: str, sha256: str | None) -> dict[str, Any]:
        res = self._request(slot, f"{_ASSEMBLIES}/load", {"path": path, **({"sha256": sha256} if sha256 is not None else {})})
        try:
            ident = parse_sha256(str(res.get("sha256", "")))
        except FileStoreError as err:
            raise _Unavailable("DotNetMCP 返回了无效的程序集标识") from err
        if res.get("id") != ident or (sha256 is not None and sha256 != ident):
            raise _Unavailable("DotNetMCP 返回了不匹配的程序集标识")
        raw_name = res.get("name")
        display = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else (compact_basename(path) or ident[:12])
        with self._lock:
            self._paths[ident] = path
            self._assembly_names[ident] = slot.loaded_names[ident] = display
            if sha256 is None:
                self._pinned[ident] = slot.url
        return res
    def _tracked_run(self, action: str, target: str, key: str, op: Callable[[_Instance], dict[str, Any]]) -> dict[str, Any]:
        tracker = get_plugin_activity_tracker()
        task_id = tracker.start("dotnet", action, target=target)
        status, summary, error = "error", "", ""
        try:
            res = self._run(key, op, _on_slot=lambda s: tracker.update_worker(task_id, s.instance_id))
            status, summary = "ok", _summarize_dotnet_result(action, res)
            return res
        except DotNetBusyError as exc:
            status, error = "busy", str(exc)
            raise
        except DotNetNotFoundError as exc:
            status, error = "not_found", str(exc)
            raise
        except BaseException as exc:
            status, error = "error", f"{type(exc).__name__}: {exc}"
            raise
        finally:
            tracker.finish(task_id, status=status, summary=summary, error=error)
    def load(self, path: str, sha256: str | None = None) -> dict[str, Any]:
        return self._tracked_run("load", compact_basename(path) or (sha256[:12] if sha256 else ""), sha256 or path, lambda s: self._load(s, path, sha256))
    def analyze(self, action: str, sha256: str, payload: dict[str, Any], *, path: str | None = None) -> dict[str, Any]:
        endpoint = f"{_ASSEMBLIES}/{sha256}/{action}"
        with self._lock:
            load_path, cached_name = path or self._paths.get(sha256), self._assembly_names.get(sha256)
        def _op(slot: _Instance) -> dict[str, Any]:
            try:
                return self._request(slot, endpoint, payload)
            except DotNetNotFoundError:
                if load_path is None:
                    raise
            self._load(slot, load_path, sha256)
            try:
                return self._request(slot, endpoint, payload)
            except DotNetNotFoundError as err:
                raise _TerminalNotFound(str(err)) from None
        return self._tracked_run(action, _format_dotnet_target(action, sha256, payload, load_path, cached_name), sha256, _op)
    def health_check(self) -> dict[str, Any]:
        for slot in self._instances:
            if (gen := self._claim(slot)) is None:
                continue
            outcome, health = "DISCONNECTED", None
            try:
                res = self._request(slot, "/health")
                health = {k: res[k] for k in ("loaded_assemblies", "heap_mb", "max_heap_mb") if type(res.get(k)) in (int, float) and isfinite(res[k])}
                if names := _extract_health_assembly_names(res):
                    health["loaded_assembly_names"] = names
                outcome = "ONLINE"
            except DotNetBusyError:
                outcome = "BUSY"
            except DotNetError:
                pass
            finally:
                self._release(slot, gen, outcome, health)
        return self.status_summary()
    def status_summary(self) -> dict[str, Any]:
        with self._lock:
            slots = [{"instance_id": s.instance_id, "status": s.status, "calls": s.calls, "errors": s.errors, "busy_retries": s.busy_retries, **s.health} for s in self._instances]
            loaded_names, seen = [], set()
            for s in self._instances:
                if s.status == "DISCONNECTED":
                    continue
                hn = s.health.get("loaded_assembly_names")
                for n in (hn if isinstance(hn, list) and hn else list(s.loaded_names.values())):
                    if isinstance(n, str) and n and n not in seen:
                        seen.add(n)
                        loaded_names.append(n)
            elapsed, failovers = sum(s.total_ms for s in self._instances), self._failovers
        calls = sum(s["calls"] for s in slots)
        healthy, busy, disc = sum(s["status"] == "ONLINE" for s in slots), sum(s["status"] == "BUSY" for s in slots), sum(s["status"] == "DISCONNECTED" for s in slots)
        status = (
            "DISABLED" if not self.enabled
            else ("DISCONNECTED" if disc == len(slots) else "DEGRADED") if disc
            else ("BUSY" if busy == len(slots) else "DEGRADED") if busy
            else ("ONLINE" if healthy else "IDLE")
        )
        return {
            "enabled": self.enabled, "status": status, "instances_total": len(slots), "instances_healthy": healthy,
            "instances_busy": busy, "calls": calls, "errors": sum(s["errors"] for s in slots),
            "busy_retries": sum(s["busy_retries"] for s in slots), "failovers": failovers,
            "avg_latency_ms": round(elapsed / calls, 2) if calls else 0.0,
            "loaded_assemblies": sum(s.get("loaded_assemblies", 0) for s in slots),
            "loaded_assembly_names": loaded_names, "instance_slots": slots,
        }
