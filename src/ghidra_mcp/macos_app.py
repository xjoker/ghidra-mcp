"""macOS ``.app`` 应用包解析：纯 Python，不依赖 JVM；支持 ``.app.zip`` 与本地 ``.app`` 目录。"""

from __future__ import annotations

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


class MacosAppError(ValueError):
    """输入不是可解析的 macOS .app 应用包，或超出资源上限。"""


def _find_app_root_in_names(names: list[str]) -> str | None:
    candidates: list[str] = []
    for name in names:
        if name.startswith("__MACOSX/") or "/__MACOSX/" in name:
            continue
        if _APP_INFO_RE.match(name):
            root = name.removesuffix("/Contents/Info.plist")
            candidates.append(root)
    if not candidates:
        return None
    # 优先选路径最浅的顶层 .app（而非嵌套在 LoginItems/PlugIns 里的 .app）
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
    """收集 ``prefix`` 下的直接子项名（去重并排序）。"""

    if not prefix.endswith("/"):
        prefix += "/"
    found: set[str] = set()
    for name in names:
        if not name.startswith(prefix):
            continue
        rest = name[len(prefix) :].strip("/")
        if not rest:
            continue
        child = rest.split("/", 1)[0]
        if child and not child.startswith("."):
            found.add(child)
    return sorted(found)


def _parse_plist_bytes(raw: bytes) -> dict[str, Any]:
    try:
        loaded = plistlib.loads(raw)
    except Exception as error:
        raise MacosAppError("Info.plist 不是有效的 plist") from error
    if not isinstance(loaded, dict):
        return {}
    return macho._json_safe_plist(loaded)


def _inspect_executable_bytes(exec_bytes: bytes, exec_path: str) -> dict[str, Any]:
    try:
        parsed = macho.parse(exec_bytes)
    except macho.MachoError:
        return {
            "path": exec_path,
            "size_bytes": len(exec_bytes),
            "format": "unknown",
            "archs": [],
            "fat_slices": [],
            "code_signature": macho.parse_code_signature(b"", 0, 0),
            "dylib_hijack_risks": [],
        }

    fat_slices = parsed.get("fat_slices")
    if not isinstance(fat_slices, list):
        fat_slices = []
    is_fat = bool(parsed.get("is_fat"))
    header = parsed.get("header")
    archs = (
        [str(item["arch"]) for item in fat_slices]
        if is_fat and fat_slices
        else ([str(header["arch"])] if isinstance(header, dict) and header.get("arch") else [])
    )
    return {
        "path": exec_path,
        "size_bytes": len(exec_bytes),
        "format": "macho_fat" if is_fat else "macho",
        "archs": archs,
        "fat_slices": fat_slices,
        "code_signature": parsed["code_signature"],
        "dylib_hijack_risks": parsed["dylib_hijack_risks"],
    }


def _build_report(
    *,
    app_path: str,
    info_plist: dict[str, Any],
    exec_info: dict[str, Any] | None,
    xpc_services: list[str],
    login_items: list[str],
    launch_daemons: list[str],
    plugins: list[str],
    frameworks: list[str],
) -> dict[str, object]:
    bundle_id = info_plist.get("CFBundleIdentifier")
    executable = info_plist.get("CFBundleExecutable")
    version = info_plist.get("CFBundleShortVersionString")
    build = info_plist.get("CFBundleVersion")
    min_sys = info_plist.get("LSMinimumSystemVersion")
    display_name = info_plist.get("CFBundleDisplayName") or info_plist.get("CFBundleName")

    code_sig = (
        exec_info["code_signature"]
        if exec_info is not None
        else macho.parse_code_signature(b"", 0, 0)
    )
    entitlements = code_sig.get("entitlements") if isinstance(code_sig, dict) else None
    fat_slices = exec_info["fat_slices"] if exec_info is not None else []
    hijack_risks = exec_info["dylib_hijack_risks"] if exec_info is not None else []

    return {
        "bundle_type": "macos_app",
        "app": {
            "app_path": app_path,
            "name": str(display_name) if display_name is not None else None,
            "bundle_id": str(bundle_id) if bundle_id is not None else None,
            "executable": str(executable) if executable is not None else None,
            "executable_path": exec_info["path"] if exec_info is not None else None,
            "version": str(version) if version is not None else None,
            "build": str(build) if build is not None else None,
            "min_system_version": str(min_sys) if min_sys is not None else None,
        },
        "info_plist": {
            "CFBundleIdentifier": bundle_id,
            "CFBundleExecutable": executable,
            "CFBundleShortVersionString": version,
            "CFBundleVersion": build,
            "LSMinimumSystemVersion": min_sys,
        },
        "main_executable": exec_info,
        "code_signature": code_sig,
        "entitlements": entitlements,
        "fat_slices": fat_slices,
        "dylib_hijack_risks": hijack_risks,
        "XPCServices": xpc_services,
        "LoginItems": login_items,
        "LaunchDaemons": launch_daemons,
        "PlugIns": plugins,
        "Frameworks": frameworks,
    }


def _is_safe_executable_name(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name and ".." not in name and "\x00" not in name


def _inspect_macos_app_dir(path: Path) -> dict[str, object]:
    app_dir: Path | None = None
    if (path / "Contents" / "Info.plist").is_file():
        app_dir = path
    else:
        for candidate in sorted(path.glob("*.app")):
            if (candidate / "Contents" / "Info.plist").is_file():
                app_dir = candidate
                break
    if app_dir is None:
        raise MacosAppError("目录中未找到 *.app/Contents/Info.plist")

    info_file = app_dir / "Contents" / "Info.plist"
    with info_file.open("rb") as stream:
        raw_plist = stream.read(_MAX_PLIST_BYTES)
    info_plist = _parse_plist_bytes(raw_plist)

    exec_name = info_plist.get("CFBundleExecutable")
    exec_info: dict[str, Any] | None = None
    if isinstance(exec_name, str) and exec_name:
        if not _is_safe_executable_name(exec_name):
            raise MacosAppError("非法的 CFBundleExecutable：禁止路径分隔符或路径穿越")
        exec_file = app_dir / "Contents" / "MacOS" / exec_name
        if exec_file.is_file():
            with exec_file.open("rb") as stream:
                exec_bytes = stream.read(_MAX_EXEC_BYTES)
            rel_exec = f"{app_dir.name}/Contents/MacOS/{exec_name}"
            exec_info = _inspect_executable_bytes(exec_bytes, rel_exec)

    def _dir_children(rel: str) -> list[str]:
        target = app_dir / rel
        if not target.is_dir():
            return []
        return sorted(item.name for item in target.iterdir() if not item.name.startswith("."))

    return _build_report(
        app_path=app_dir.name,
        info_plist=info_plist,
        exec_info=exec_info,
        xpc_services=_dir_children("Contents/XPCServices"),
        login_items=_dir_children("Contents/Library/LoginItems"),
        launch_daemons=_dir_children("Contents/Library/LaunchDaemons"),
        plugins=_dir_children("Contents/PlugIns"),
        frameworks=_dir_children("Contents/Frameworks"),
    )


def inspect_macos_app(path: Path) -> dict[str, object]:
    """检查 macOS ``.app`` 归档（``.zip``）或 ``.app`` 目录。"""

    if path.is_dir():
        return _inspect_macos_app_dir(path)

    with open_zip(path) as archive:
        names = archive.namelist()
        app_root = _find_app_root_in_names(names)
        if app_root is None:
            raise MacosAppError("压缩包内没有 *.app/Contents/Info.plist；这不是 macOS .app 归档")

        info_member = f"{app_root}/Contents/Info.plist"
        info_plist = _parse_plist_bytes(read_member(archive, info_member, _MAX_PLIST_BYTES))

        exec_name = info_plist.get("CFBundleExecutable")
        exec_info: dict[str, Any] | None = None
        if isinstance(exec_name, str) and exec_name:
            if not _is_safe_executable_name(exec_name):
                raise MacosAppError("非法的 CFBundleExecutable：禁止路径分隔符或路径穿越")
            exec_member = str(PurePosixPath(app_root) / "Contents" / "MacOS" / exec_name)
            if exec_member in names:
                exec_bytes = read_member(archive, exec_member, _MAX_EXEC_BYTES)
                exec_info = _inspect_executable_bytes(exec_bytes, exec_member)

        return _build_report(
            app_path=app_root,
            info_plist=info_plist,
            exec_info=exec_info,
            xpc_services=_collect_direct_children(names, f"{app_root}/Contents/XPCServices"),
            login_items=_collect_direct_children(names, f"{app_root}/Contents/Library/LoginItems"),
            launch_daemons=_collect_direct_children(
                names, f"{app_root}/Contents/Library/LaunchDaemons"
            ),
            plugins=_collect_direct_children(names, f"{app_root}/Contents/PlugIns"),
            frameworks=_collect_direct_children(names, f"{app_root}/Contents/Frameworks"),
        )
