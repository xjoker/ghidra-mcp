"""macOS ``.app`` 应用包解析：纯 Python，不依赖 JVM；支持 ``.app.zip`` 与本地 ``.app`` 目录。"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path, PurePosixPath
import plistlib
import re
from typing import Any
import zipfile

from . import macho
from .archives import ArchiveError, open_zip, read_member

_MAX_PLIST_BYTES = 8 * 1024 * 1024
_MAX_EXEC_BYTES = 64 * 1024 * 1024
_APP_INFO_RE = re.compile(r"^(?:.+/)?([^/]+\.app)/Contents/Info\.plist$")
_BUNDLE_SUBDIRS: tuple[tuple[str, str], ...] = (
    ("XPCServices", "Contents/XPCServices"),
    ("LoginItems", "Contents/Library/LoginItems"),
    ("LaunchDaemons", "Contents/Library/LaunchDaemons"),
    ("PlugIns", "Contents/PlugIns"),
    ("Frameworks", "Contents/Frameworks"),
)


class MacosAppError(ValueError):
    """输入不是可解析的 macOS .app 应用包，或超出资源上限。"""


def _find_app_root_in_names(names: list[str]) -> str | None:
    candidates = [
        name.removesuffix("/Contents/Info.plist")
        for name in names
        if not name.startswith("__MACOSX/") and "/__MACOSX/" not in name and _APP_INFO_RE.match(name)
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item.count("/"), item))
    return candidates[0]


def is_macos_app_zip(path: Path) -> bool:
    """快速判断给定文件是否为包含 ``*.app/Contents/Info.plist`` 的 zip 归档。"""
    if not path.is_file():
        return False
    try:
        with open_zip(path) as archive:
            return _find_app_root_in_names(archive.namelist()) is not None
    except (ArchiveError, zipfile.BadZipFile, OSError):
        return False


def _collect_direct_children(names: list[str], prefix: str) -> list[str]:
    prefix = prefix if prefix.endswith("/") else prefix + "/"
    found: set[str] = set()
    for name in names:
        if name.startswith(prefix):
            rest = name[len(prefix) :].strip("/")
            if rest:
                child = rest.split("/", 1)[0]
                if child and not child.startswith("."):
                    found.add(child)
    return sorted(found)


def _parse_plist_bytes(raw: bytes) -> dict[str, Any]:
    try:
        loaded = plistlib.loads(raw)
    except Exception as error:
        raise MacosAppError("Info.plist 不是有效的 plist") from error
    return macho._json_safe_plist(loaded) if isinstance(loaded, dict) else {}


def _inspect_executable_bytes(exec_bytes: bytes, exec_path: str) -> dict[str, Any]:
    try:
        parsed = macho.parse(exec_bytes)
    except macho.MachoError:
        return {
            "path": exec_path, "size_bytes": len(exec_bytes), "format": "unknown",
            "archs": [], "fat_slices": [],
            "code_signature": macho.parse_code_signature(b"", 0, 0), "dylib_hijack_risks": [],
        }
    fat_slices = parsed.get("fat_slices") if isinstance(parsed.get("fat_slices"), list) else []
    is_fat = bool(parsed.get("is_fat"))
    header = parsed.get("header")
    archs = (
        [str(item["arch"]) for item in fat_slices]
        if is_fat and fat_slices
        else ([str(header["arch"])] if isinstance(header, dict) and header.get("arch") else [])
    )
    return {
        "path": exec_path, "size_bytes": len(exec_bytes),
        "format": "macho_fat" if is_fat else "macho",
        "archs": archs, "fat_slices": fat_slices,
        "code_signature": parsed["code_signature"], "dylib_hijack_risks": parsed["dylib_hijack_risks"],
    }


def _is_safe_executable_name(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name and ".." not in name and "\x00" not in name


def _assemble_report(
    app_path: str,
    raw_plist: bytes,
    load_exec: Callable[[str], tuple[bytes, str] | None],
    list_children: Callable[[str], list[str]],
) -> dict[str, object]:
    info_plist = _parse_plist_bytes(raw_plist)
    exec_name = info_plist.get("CFBundleExecutable")
    exec_info: dict[str, Any] | None = None
    if isinstance(exec_name, str) and exec_name:
        if not _is_safe_executable_name(exec_name):
            raise MacosAppError("非法的 CFBundleExecutable：禁止路径分隔符或路径穿越")
        loaded = load_exec(exec_name)
        if loaded is not None:
            exec_info = _inspect_executable_bytes(*loaded)

    bundle_id = info_plist.get("CFBundleIdentifier")
    version = info_plist.get("CFBundleShortVersionString")
    build = info_plist.get("CFBundleVersion")
    min_sys = info_plist.get("LSMinimumSystemVersion")
    display_name = info_plist.get("CFBundleDisplayName") or info_plist.get("CFBundleName")
    code_sig = exec_info["code_signature"] if exec_info is not None else macho.parse_code_signature(b"", 0, 0)

    report: dict[str, object] = {
        "bundle_type": "macos_app",
        "app": {
            "app_path": app_path,
            "name": str(display_name) if display_name is not None else None,
            "bundle_id": str(bundle_id) if bundle_id is not None else None,
            "executable": str(exec_name) if exec_name is not None else None,
            "executable_path": exec_info["path"] if exec_info is not None else None,
            "version": str(version) if version is not None else None,
            "build": str(build) if build is not None else None,
            "min_system_version": str(min_sys) if min_sys is not None else None,
        },
        "info_plist": {
            "CFBundleIdentifier": bundle_id,
            "CFBundleExecutable": exec_name,
            "CFBundleShortVersionString": version,
            "CFBundleVersion": build,
            "LSMinimumSystemVersion": min_sys,
        },
        "main_executable": exec_info,
        "code_signature": code_sig,
        "entitlements": code_sig.get("entitlements") if isinstance(code_sig, dict) else None,
        "fat_slices": exec_info["fat_slices"] if exec_info is not None else [],
        "dylib_hijack_risks": exec_info["dylib_hijack_risks"] if exec_info is not None else [],
    }
    for key, rel in _BUNDLE_SUBDIRS:
        report[key] = list_children(rel)
    return report


def inspect_macos_app(path: Path) -> dict[str, object]:
    """检查 macOS ``.app`` 归档（``.zip``）或 ``.app`` 目录。"""
    if path.is_dir():
        app_dir = (
            path
            if (path / "Contents" / "Info.plist").is_file()
            else next((c for c in sorted(path.glob("*.app")) if (c / "Contents" / "Info.plist").is_file()), None)
        )
        if app_dir is None:
            raise MacosAppError("目录中未找到 *.app/Contents/Info.plist")
        with (app_dir / "Contents" / "Info.plist").open("rb") as stream:
            raw_plist = stream.read(_MAX_PLIST_BYTES)

        def _load_dir_exec(name: str) -> tuple[bytes, str] | None:
            ef = app_dir / "Contents" / "MacOS" / name
            if not ef.is_file():
                return None
            with ef.open("rb") as s:
                return s.read(_MAX_EXEC_BYTES), f"{app_dir.name}/Contents/MacOS/{name}"

        def _dir_children(rel: str) -> list[str]:
            target = app_dir / rel
            return sorted(i.name for i in target.iterdir() if not i.name.startswith(".")) if target.is_dir() else []

        return _assemble_report(app_dir.name, raw_plist, _load_dir_exec, _dir_children)

    with open_zip(path) as archive:
        names = archive.namelist()
        app_root = _find_app_root_in_names(names)
        if app_root is None:
            raise MacosAppError("压缩包内没有 *.app/Contents/Info.plist；这不是 macOS .app 归档")
        raw_plist = read_member(archive, f"{app_root}/Contents/Info.plist", _MAX_PLIST_BYTES)

        def _load_zip_exec(name: str) -> tuple[bytes, str] | None:
            member = str(PurePosixPath(app_root) / "Contents" / "MacOS" / name)
            return (read_member(archive, member, _MAX_EXEC_BYTES), member) if member in names else None

        return _assemble_report(
            app_root,
            raw_plist,
            _load_zip_exec,
            lambda rel: _collect_direct_children(names, f"{app_root}/{rel}"),
        )
