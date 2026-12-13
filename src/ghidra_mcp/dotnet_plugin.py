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

from .files import FileStoreError, parse_sha256
from .plugin_activity import compact_basename, get_plugin_activity_tracker

_ASSEMBLIES = "/api/v1/assemblies"
_BREAKER_SECONDS = 15.0
_BUSY_BACKOFF = (0.1, 0.2)


class DotNetError(RuntimeError):
    """A sidecar error safe to return to the MCP client."""


class _Unavailable(DotNetError):
    pass


class DotNetBusyError(DotNetError):
    pass


class DotNetNotFoundError(DotNetError):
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
        prefix = "GHIDRA_MCP_DOTNET_"
        enabled = os.getenv(prefix + "ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}
        if not enabled:
            return cls()
        urls = tuple(
            dict.fromkeys(
                value.strip().rstrip("/")
                for value in os.getenv(prefix + "URLS", "").split(",")
                if value.strip()
            )
        )
        for url in urls:
            try:
                parsed = urlsplit(url)
                valid = (
                    parsed.scheme in {"http", "https"}
                    and parsed.hostname
                    and parsed.username is None
                    and not (parsed.query or parsed.fragment)
                    and (parsed.port is None or parsed.port > 0)
                )
            except ValueError:
                valid = False
            if not valid:
                raise ValueError("GHIDRA_MCP_DOTNET_URLS 必须是逗号分隔的 HTTP(S) 地址")
        mount = (os.getenv(prefix + "FILES_MOUNT", "").strip() or "/files").rstrip("/") or "/"
        if (
            not mount.startswith("/")
            or mount.startswith("//")
            or ".." in PurePosixPath(mount).parts
        ):
            raise ValueError("GHIDRA_MCP_DOTNET_FILES_MOUNT 必须是绝对挂载路径")
        try:
            timeout = float(os.getenv(prefix + "TIMEOUT_SECONDS", "30"))
            if not isfinite(timeout) or timeout <= 0:
                raise ValueError
        except ValueError:
            raise ValueError("GHIDRA_MCP_DOTNET_TIMEOUT_SECONDS 必须是有限正数") from None
        return cls(enabled, urls, os.getenv(prefix + "TOKEN", "").strip() or None, mount, timeout)


class _TerminalNotFound(DotNetNotFoundError):
    """404 persisted after reloading assembly on the same instance (member truly missing)."""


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
    names: list[str] = []
    seen: set[str] = set()
    for key in ("loaded_assembly_names", "assembly_names", "assemblies"):
        raw = data.get(key)
        if not isinstance(raw, list):
            continue
        for item in raw:
            name = ""
            if isinstance(item, str):
                cleaned = item.strip()
                name = compact_basename(cleaned) if ("/" in cleaned or "\\" in cleaned) else cleaned
            elif isinstance(item, dict):
                raw_name = item.get("name") or item.get("assembly_name")
                if isinstance(raw_name, str) and raw_name.strip():
                    name = raw_name.strip()
                else:
                    raw_path = item.get("file_name") or item.get("path")
                    if isinstance(raw_path, str) and raw_path.strip():
                        name = compact_basename(raw_path)
            if name and name not in seen:
                seen.add(name)
                names.append(name)
        if names:
            break
    return names


def _format_dotnet_target(
    action: str,
    sha256: str,
    payload: dict[str, Any],
    load_path: str | None,
    cached_name: str | None,
) -> str:
    del action
    asm_label = cached_name or compact_basename(load_path) or (sha256[:12] if sha256 else "")
    member = payload.get("member_id")
    type_name = payload.get("type_name")
    method_name = payload.get("method_name")
    query = payload.get("query")
    ns_prefix = payload.get("namespace_prefix")

    detail = ""
    if isinstance(member, str) and member.strip():
        detail = member.strip()
    elif isinstance(type_name, str) and type_name.strip() and isinstance(method_name, str) and method_name.strip():
        detail = f"{type_name.strip()}.{method_name.strip()}"
    elif isinstance(type_name, str) and type_name.strip():
        detail = type_name.strip()
    elif isinstance(method_name, str) and method_name.strip():
        detail = method_name.strip()
    elif isinstance(query, str) and query.strip():
        detail = query.strip()
    elif isinstance(ns_prefix, str) and ns_prefix.strip():
        detail = ns_prefix.strip()

    if asm_label and detail:
        return f"{asm_label} · {detail}"
    return detail or asm_label


def _summarize_dotnet_result(action: str, res: dict[str, Any]) -> str:
    if action == "load":
        parts: list[str] = []
        name = res.get("name")
        if isinstance(name, str) and name.strip():
            parts.append(name.strip())
        tc = res.get("type_count")
        mc = res.get("method_count")
        if isinstance(tc, int) and not isinstance(tc, bool):
            parts.append(f"{tc} types")
        if isinstance(mc, int) and not isinstance(mc, bool):
            parts.append(f"{mc} methods")
        if res.get("cache_hit") is True:
            parts.append("cache hit")
        return " · ".join(parts) if parts else "loaded"
    if action == "decompile":
        parts = []
        lang = res.get("language")
        if isinstance(lang, str) and lang.strip():
            parts.append(lang.strip())
        code = res.get("code")
        if isinstance(code, str):
            parts.append(f"{len(code)} chars")
        return " · ".join(parts) if parts else "ok"
    if action in {"search", "xrefs"}:
        items = res.get("items")
        if isinstance(items, list):
            return f"{len(items)} items"
    if action == "outline":
        for key in ("namespaces", "types", "items"):
            val = res.get(key)
            if isinstance(val, list):
                return f"{len(val)} {key}"
    if action == "call_graph":
        nodes = res.get("nodes")
        edges = res.get("edges")
        if isinstance(nodes, list) and isinstance(edges, list):
            return f"{len(nodes)} nodes · {len(edges)} edges"
    if action in {"pinvoke", "pinvoke_bridge"}:
        imports = res.get("imports")
        exports = res.get("exports")
        parts = []
        if isinstance(imports, list):
            parts.append(f"{len(imports)} imports")
        if isinstance(exports, list):
            parts.append(f"{len(exports)} exports")
        if parts:
            return " · ".join(parts)
    if action == "obfuscation":
        if isinstance(res.get("detected"), bool):
            return "obfuscated" if res["detected"] else "clean"
    if action == "triage":
        fmt = res.get("format")
        if isinstance(fmt, str) and fmt.strip():
            return fmt.strip()
    return "ok"


class DotNetPlugin:
    def __init__(
        self, config: DotNetPluginConfig, *, transport: httpx.BaseTransport | None = None
    ) -> None:
        self.config = config
        self.enabled = bool(config.enabled and config.urls)
        self._instances = (
            tuple(
                _Instance(f"dotnet-{index}", url)
                for index, url in enumerate(dict.fromkeys(config.urls), 1)
            )
            if self.enabled
            else ()
        )
        self._client = (
            httpx.Client(transport=transport, timeout=config.timeout_seconds, trust_env=False)
            if self.enabled
            else None
        )
        self._lock = Lock()
        self._paths: dict[str, str] = {}
        self._assembly_names: dict[str, str] = {}
        self._pinned: dict[str, str] = {}
        self._failovers = 0

    def close(self) -> None:
        if self._client is not None:
            self._client.close()

    def _claim(self, slot: _Instance) -> int | None:
        with self._lock:
            if slot.probing or slot.open_until > monotonic():
                return None
            slot.probing = bool(slot.open_until)
            return slot.generation

    def _release(
        self,
        slot: _Instance,
        generation: int,
        status: str,
        health: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            if generation != slot.generation:
                return
            slot.probing = False
            slot.status = status
            if status == "DISCONNECTED":
                slot.open_until = monotonic() + _BREAKER_SECONDS
                slot.generation += 1
                slot.health.clear()
                slot.loaded_names.clear()
            else:
                slot.open_until = 0.0
                if health is not None:
                    slot.health = health
                    if health.get("loaded_assemblies") == 0:
                        slot.loaded_names.clear()

    def _request(
        self, slot: _Instance, endpoint: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        for delay in _BUSY_BACKOFF:
            try:
                return self._request_once(slot, endpoint, body)
            except DotNetBusyError:
                with self._lock:
                    slot.busy_retries += 1
                sleep(delay)
        return self._request_once(slot, endpoint, body)

    def _request_once(
        self, slot: _Instance, endpoint: str, body: dict[str, Any] | None
    ) -> dict[str, Any]:
        client = self._client
        if client is None:
            raise DotNetError("DotNetMCP 侧车未启用")
        headers = (
            {"X-Api-Key": self.config.token} if self.config.token and endpoint != "/health" else {}
        )
        started = monotonic()
        failed = True
        try:
            response = client.request(
                "GET" if body is None else "POST", slot.url + endpoint, json=body, headers=headers
            )
            status = response.status_code
            if status == 404:
                raise DotNetNotFoundError("DotNetMCP 找不到程序集或目标成员")
            if status in {401, 403}:
                raise DotNetError("DotNetMCP 拒绝请求，请检查侧车鉴权配置")
            if 400 <= status < 500:
                raise DotNetError("DotNetMCP 拒绝请求，请检查程序集与分析参数")
            if not (200 <= status < 300 or status == 503):
                raise _Unavailable("DotNetMCP 侧车请求失败")
            data = response.json()
            if not isinstance(data, dict):
                raise _Unavailable("DotNetMCP 返回了无效响应")
            if status == 503:
                if data.get("status") == "busy":
                    raise DotNetBusyError("DotNetMCP 侧车繁忙，请稍后重试")
                raise _Unavailable("DotNetMCP 侧车暂不可用")
            if endpoint == "/health":
                if data.get("status") != "ok" or data.get("readonly") is not True:
                    raise _Unavailable("DotNetMCP 健康检查失败")
            elif data.get("ok") is not True:
                raise DotNetError("DotNetMCP 无法处理该程序集或分析参数")
            failed = False
            return data
        except (httpx.HTTPError, ValueError) as error:
            raise _Unavailable("DotNetMCP 侧车连接失败或返回了无效响应") from error
        finally:
            with self._lock:
                slot.calls += 1
                slot.errors += int(failed)
                slot.total_ms += (monotonic() - started) * 1000

    def _run(
        self,
        key: str,
        operation: Callable[[_Instance], dict[str, Any]],
        *,
        _on_slot: Callable[[_Instance], None] | None = None,
    ) -> dict[str, Any]:
        if not self.enabled:
            raise DotNetError("DotNetMCP 侧车未启用或未配置实例")
        with self._lock:
            pinned_url = self._pinned.get(key)
        slots = sorted(
            self._instances,
            key=lambda slot: (
                1 if (pinned_url is not None and slot.url == pinned_url) else 0,
                digest(f"{key}\0{slot.url}".encode()).digest(),
            ),
            reverse=True,
        )
        last_error: DotNetError = _Unavailable("DotNetMCP 侧车暂不可用")
        busy_error: DotNetBusyError | None = None
        for index, slot in enumerate(slots):
            generation = self._claim(slot)
            if generation is None:
                continue
            if _on_slot is not None:
                _on_slot(slot)
            if index:
                with self._lock:
                    self._failovers += 1
            outcome = "ONLINE"
            try:
                return operation(slot)
            except DotNetBusyError as error:
                outcome = "BUSY"
                busy_error = error
            except _Unavailable as error:
                outcome = "DISCONNECTED"
                last_error = error
            except _TerminalNotFound:
                raise
            except DotNetNotFoundError as error:
                last_error = error
            finally:
                self._release(slot, generation, outcome)
        raise busy_error or last_error

    def _load(self, slot: _Instance, path: str, sha256: str | None) -> dict[str, Any]:
        body = {"path": path}
        if sha256 is not None:
            body["sha256"] = sha256
        result = self._request(slot, f"{_ASSEMBLIES}/load", body)
        try:
            identity = parse_sha256(str(result.get("sha256", "")))
        except FileStoreError as error:
            raise _Unavailable("DotNetMCP 返回了无效的程序集标识") from error
        if result.get("id") != identity or (sha256 is not None and sha256 != identity):
            raise _Unavailable("DotNetMCP 返回了不匹配的程序集标识")
        raw_name = result.get("name")
        display_name = (
            raw_name.strip()
            if isinstance(raw_name, str) and raw_name.strip()
            else (compact_basename(path) or identity[:12])
        )
        with self._lock:
            self._paths[identity] = path
            self._assembly_names[identity] = display_name
            slot.loaded_names[identity] = display_name
            if sha256 is None:
                self._pinned[identity] = slot.url
        return result

    def load(self, path: str, sha256: str | None = None) -> dict[str, Any]:
        tracker = get_plugin_activity_tracker()
        target = compact_basename(path) or (sha256[:12] if sha256 else "")
        task_id = tracker.start("dotnet", "load", target=target)
        status = "error"
        summary = ""
        error = ""
        try:
            result = self._run(
                sha256 or path,
                lambda slot: self._load(slot, path, sha256),
                _on_slot=lambda slot: tracker.update_worker(task_id, slot.instance_id),
            )
            status = "ok"
            summary = _summarize_dotnet_result("load", result)
            return result
        except DotNetBusyError as exc:
            status = "busy"
            error = str(exc)
            raise
        except DotNetNotFoundError as exc:
            status = "not_found"
            error = str(exc)
            raise
        except BaseException as exc:
            status = "error"
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            tracker.finish(task_id, status=status, summary=summary, error=error)

    def analyze(
        self, action: str, sha256: str, payload: dict[str, Any], *, path: str | None = None
    ) -> dict[str, Any]:
        endpoint = f"{_ASSEMBLIES}/{sha256}/{action}"
        with self._lock:
            load_path = path or self._paths.get(sha256)
            cached_name = self._assembly_names.get(sha256)

        def analyze_on(slot: _Instance) -> dict[str, Any]:
            try:
                return self._request(slot, endpoint, payload)
            except DotNetNotFoundError:
                if load_path is None:
                    raise
            self._load(slot, load_path, sha256)
            try:
                return self._request(slot, endpoint, payload)
            except DotNetNotFoundError as error:
                raise _TerminalNotFound(str(error)) from None

        tracker = get_plugin_activity_tracker()
        target = _format_dotnet_target(action, sha256, payload, load_path, cached_name)
        task_id = tracker.start("dotnet", action, target=target)
        status = "error"
        summary = ""
        error = ""
        try:
            result = self._run(
                sha256,
                analyze_on,
                _on_slot=lambda slot: tracker.update_worker(task_id, slot.instance_id),
            )
            status = "ok"
            summary = _summarize_dotnet_result(action, result)
            return result
        except DotNetBusyError as exc:
            status = "busy"
            error = str(exc)
            raise
        except DotNetNotFoundError as exc:
            status = "not_found"
            error = str(exc)
            raise
        except BaseException as exc:
            status = "error"
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            tracker.finish(task_id, status=status, summary=summary, error=error)

    def health_check(self) -> dict[str, Any]:
        for slot in self._instances:
            generation = self._claim(slot)
            if generation is None:
                continue
            outcome = "DISCONNECTED"
            health = None
            try:
                result = self._request(slot, "/health")
                health = {
                    key: result[key]
                    for key in ("loaded_assemblies", "heap_mb", "max_heap_mb")
                    if type(result.get(key)) in (int, float) and isfinite(result[key])
                }
                names = _extract_health_assembly_names(result)
                if names:
                    health["loaded_assembly_names"] = names
                outcome = "ONLINE"
            except DotNetBusyError:
                outcome = "BUSY"
            except DotNetError:
                pass
            finally:
                self._release(slot, generation, outcome, health)
        return self.status_summary()

    def status_summary(self) -> dict[str, Any]:
        with self._lock:
            slots = [
                {
                    "instance_id": slot.instance_id,
                    "status": slot.status,
                    "calls": slot.calls,
                    "errors": slot.errors,
                    "busy_retries": slot.busy_retries,
                    **slot.health,
                }
                for slot in self._instances
            ]
            loaded_assembly_names: list[str] = []
            seen_names: set[str] = set()
            for slot in self._instances:
                if slot.status == "DISCONNECTED":
                    continue
                health_names = slot.health.get("loaded_assembly_names")
                source_names = (
                    health_names
                    if isinstance(health_names, list) and health_names
                    else list(slot.loaded_names.values())
                )
                for name in source_names:
                    if isinstance(name, str) and name and name not in seen_names:
                        seen_names.add(name)
                        loaded_assembly_names.append(name)
            elapsed = sum(slot.total_ms for slot in self._instances)
            failovers = self._failovers
        calls = sum(slot["calls"] for slot in slots)
        healthy = sum(slot["status"] == "ONLINE" for slot in slots)
        busy = sum(slot["status"] == "BUSY" for slot in slots)
        disconnected = sum(slot["status"] == "DISCONNECTED" for slot in slots)
        if not self.enabled:
            status = "DISABLED"
        elif disconnected:
            status = "DISCONNECTED" if disconnected == len(slots) else "DEGRADED"
        elif busy:
            status = "BUSY" if busy == len(slots) else "DEGRADED"
        else:
            status = "ONLINE" if healthy else "IDLE"
        return {
            "enabled": self.enabled,
            "status": status,
            "instances_total": len(slots),
            "instances_healthy": healthy,
            "instances_busy": busy,
            "calls": calls,
            "errors": sum(slot["errors"] for slot in slots),
            "busy_retries": sum(slot["busy_retries"] for slot in slots),
            "failovers": failovers,
            "avg_latency_ms": round(elapsed / calls, 2) if calls else 0.0,
            "loaded_assemblies": sum(slot.get("loaded_assemblies", 0) for slot in slots),
            "loaded_assembly_names": loaded_assembly_names,
            "instance_slots": slots,
        }
