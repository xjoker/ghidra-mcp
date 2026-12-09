"""跨平台（Windows PE / Linux / Mach-O）安全规则、导入规范化、UTF-16LE 与 Dalvik 字符串回退测试。"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from ghidra_mcp import security
from ghidra_mcp.jni import Block
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.security import ImportSite, extract_strings, match_imports, match_strings, normalize_import
from ghidra_mcp.security_rules import CATEGORIES, ImportRule, STRING_RULES
from ghidra_mcp.tools import listing, triage
from ghidra_mcp.tools.navigation import ToolInputError


# ---- normalize_import ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, fmt, bits, expected",
    [
        ("KERNEL32.DLL::CreateRemoteThread", "pe", 64, "CreateRemoteThread"),
        ("__imp_VirtualAllocEx", "pe", 64, "VirtualAllocEx"),
        ("KERNEL32.DLL::__imp_WriteProcessMemory", "pe", 64, "WriteProcessMemory"),
        ("_MessageBoxA@16", "pe", 32, "MessageBoxA"),
        ("__imp__CreateRemoteThread@28", "pe", 32, "CreateRemoteThread"),
        # 64-bit PE MUST NOT strip leading underscore (preserves CRT _wcsicmp)
        ("_wcsicmp", "pe", 64, "_wcsicmp"),
        ("ucrtbase.dll::_wcsicmp", "pe", 64, "_wcsicmp"),
        ("__imp__wcsicmp", "pe", 64, "_wcsicmp"),
        # Mach-O / ELF / default strips one leading underscore
        ("_ptrace", "macho", 64, "ptrace"),
        ("__dyld_image_count", "macho", 64, "_dyld_image_count"),
        ("_memfd_create", "elf", 64, "memfd_create"),
        ("_MessageBoxA@16", None, None, "MessageBoxA"),
    ],
)
def test_normalize_import_format_aware(
    raw: str, fmt: str | None, bits: int | None, expected: str
) -> None:
    assert normalize_import(raw, format_kind=fmt, bits=bits) == expected


# ---- Windows & Linux ImportRules + Zw* -> Nt* ---------------------------------------------------


def test_windows_and_linux_import_rules_and_zw_matching() -> None:
    assert "process_injection" in CATEGORIES
    assert "persistence" in CATEGORIES

    win_sites = [
        ImportSite("KERNEL32.DLL::IsDebuggerPresent", "KERNEL32.DLL"),
        ImportSite("KERNEL32.DLL::CheckRemoteDebuggerPresent", "KERNEL32.DLL"),
        ImportSite("ntdll.dll::ZwQueryInformationProcess", "ntdll.dll"),
        ImportSite("__imp_VirtualAllocEx", "KERNEL32.DLL"),
        ImportSite("WriteProcessMemory", "KERNEL32.DLL"),
        ImportSite("CreateRemoteThreadEx", "KERNEL32.DLL"),
        ImportSite("ntdll.dll::ZwUnmapViewOfSection", "ntdll.dll"),
        ImportSite("QueueUserAPC", "KERNEL32.DLL"),
        ImportSite("SetThreadContext", "KERNEL32.DLL"),
        ImportSite("LoadLibraryW", "KERNEL32.DLL"),
        ImportSite("GetProcAddress", "KERNEL32.DLL"),
        ImportSite("CryptProtectData", "CRYPT32.DLL"),
        ImportSite("BCryptEncrypt", "BCRYPT.DLL"),
        ImportSite("RegSetValueExW", "ADVAPI32.DLL"),
        ImportSite("CreateServiceA", "ADVAPI32.DLL"),
        ImportSite("WinHttpOpen", "WINHTTP.DLL"),
        ImportSite("InternetOpenW", "WININET.DLL"),
    ]
    win_hits = {h.rule_id for h in match_imports(win_sites, format_kind="pe", bits=64)}
    expected_win = {
        "anti_debug.win_is_debugger_present",
        "anti_debug.win_nt_query_info",
        "injection.win_virtual_alloc_ex",
        "injection.win_write_process_memory",
        "injection.win_create_remote_thread",
        "injection.win_unmap_view",
        "injection.win_queue_user_apc",
        "injection.win_set_thread_context",
        "dynamic.win_load_library",
        "dynamic.win_get_proc_address",
        "weak_crypto.win_crypt_protect",
        "weak_crypto.win_bcrypt_encrypt",
        "persistence.win_reg_set_value",
        "persistence.win_create_service",
        "network.win_http",
    }
    assert expected_win <= win_hits

    # Verify Zw* also matches a rule written solely as Nt*
    custom_rule = (
        ImportRule("test.nt_only", "process_injection", "high", "Nt only", r"NtAllocateVirtualMemory"),
    )
    import re

    compiled = tuple((r, re.compile(r.names)) for r in custom_rule)
    zw_hits = list(
        match_imports(
            [ImportSite("ntdll.dll::ZwAllocateVirtualMemory", "ntdll.dll")],
            rules=compiled,
            format_kind="pe",
            bits=64,
        )
    )
    assert len(zw_hits) == 1 and zw_hits[0].rule_id == "test.nt_only"

    # Linux rules
    linux_sites = [
        ImportSite("memfd_create", "libc.so.6"),
        ImportSite("execveat", "libc.so.6"),
        ImportSite("fexecve", "libc.so.6"),
        ImportSite("process_vm_writev", "libc.so.6"),
        ImportSite("bpf", "libc.so.6"),
        ImportSite("seccomp", "libc.so.6"),
    ]
    linux_hits = {h.rule_id for h in match_imports(linux_sites, format_kind="elf", bits=64)}
    assert {
        "injection.linux_memfd_create",
        "unsafe_api.linux_execveat",
        "injection.linux_process_vm",
        "anti_debug.linux_bpf_seccomp",
    } <= linux_hits


# ---- UTF-16LE string extraction & StringRules & _RULE_ANCHORS -----------------------------------


def test_utf16le_string_extraction_and_cross_platform_string_rules() -> None:
    # Every default StringRule (except network.ip_address) MUST have an anchor in _RULE_ANCHORS
    for rule in STRING_RULES:
        if rule.id != "network.ip_address":
            assert rule.id in security._RULE_ANCHORS, f"Missing _RULE_ANCHORS entry for {rule.id}"

    wide_run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run".encode("utf-16-le") + b"\x00\x00"
    wide_url = "http://evil-c2.example/stage".encode("utf-16-le") + b"\x00\x00"
    linux_ascii = b"\x00/etc/ld.so.preload\x00LD_AUDIT\x00AF_PACKET\x00SOCK_RAW\x00"

    blocks = [
        Block(".text", 0x1000, wide_run_key, True),  # code-only block must be skipped
        Block(".rdata", 0x2000, wide_run_key + b"\x00\x00" + wide_url + linux_ascii, False),
    ]
    extracted = list(extract_strings(blocks))
    texts = [text for _addr, text in extracted]
    assert "Software\\Microsoft\\Windows\\CurrentVersion\\Run" in texts
    assert "http://evil-c2.example/stage" in texts
    # Verify address comes from .rdata (0x2000), NOT .text (0x1000)
    run_addrs = [addr for addr, text in extracted if "CurrentVersion\\Run" in text]
    assert run_addrs == [0x2000]

    hits = {h.rule_id for h in match_strings(extracted)}
    assert {
        "persistence.win_run_key",
        "network.cleartext_url",
        "persistence.linux_ld_preload",
        "network.linux_raw_socket",
    } <= hits


# ---- PE support in triage.py --------------------------------------------------------------------


def test_triage_pe_format_and_system_dll_allowlist() -> None:
    pe_prog = SimpleNamespace(getExecutableFormat=lambda: "Portable Executable (PE)")
    assert triage._format_of(pe_prog) == "pe"

    elf_prog = SimpleNamespace(getExecutableFormat=lambda: "Executable and Linking Format (ELF)")
    assert triage._format_of(elf_prog) == "elf"

    macho_prog = SimpleNamespace(getExecutableFormat=lambda: "Mac OS X Mach-O")
    assert triage._format_of(macho_prog) == "macho"

    unknown_prog = SimpleNamespace(getExecutableFormat=lambda: "Raw Binary")
    with pytest.raises(ToolInputError):
        triage._format_of(unknown_prog)

    assert triage._is_system_library("KERNEL32.DLL") is True
    assert triage._is_system_library("ntdll.dll") is True
    assert triage._is_system_library("api-ms-win-crt-runtime-l1-1-0.dll") is True
    assert triage._is_system_library("ext-ms-win-ntuser-window-l1-1-0.dll") is True
    assert triage._is_system_library("my_custom_plugin.dll") is False


# ---- Issue #5 Dalvik StringIDItem fallback in listing.py ----------------------------------------


def _make_listing_data(
    address: str,
    length: int,
    data_type: str,
    *,
    has_string: bool = False,
    value_repr: str = "",
    plate_comment: str | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        getAddress=lambda: address,
        getLength=lambda: length,
        getDataType=lambda: data_type,
        hasStringValue=lambda: has_string,
        getDefaultValueRepresentation=lambda: value_repr,
        getComment=lambda kind: plate_comment if kind == 3 else None,
    )


@pytest.mark.parametrize("use_cache", [False, True])
def test_listing_strings_list_dalvik_string_id_item_fallback(monkeypatch, use_cache: bool) -> None:
    items = [
        _make_listing_data("00001000", 12, "string", has_string=True, value_repr='"hello"'),
        _make_listing_data(
            "00002000",
            4,
            "StringIDItem",
            has_string=False,
            plate_comment="Lcom/example/SecretActivity;",
        ),
        _make_listing_data("00002004", 4, "StringIDItem", has_string=False, plate_comment="   "),
        _make_listing_data("00002008", 4, "dword", has_string=False, plate_comment="ignored"),
    ]
    fake_listing = SimpleNamespace(getDefinedData=lambda _forward: iter(items))
    fake_program = SimpleNamespace(getListing=lambda: fake_listing)

    class Workspace:
        def get(self, _pid: str):
            return SimpleNamespace(getCurrentProgram=lambda: fake_program)

    if use_cache:
        cache: dict[str, tuple[dict[str, object], ...]] = {}

        def cached_strings(pid: str, loader):
            if pid not in cache:
                cache[pid] = loader()
            return cache[pid]

        Workspace.cached_strings = staticmethod(cached_strings)  # type: ignore[attr-defined]

    monkeypatch.setattr(listing, "existing_ready_index", lambda *_a, **_kw: None)
    monkeypatch.setattr(listing, "ensure_search_index", lambda *_a, **_kw: None)

    registry = ToolRegistry()
    listing.register_listing_tools(registry, Workspace())  # type: ignore[arg-type]
    handler = {t.name: t.handler for t in registry.enabled_tools()}["strings_list"]

    all_rows = handler("dex1")
    assert [row["value"] for row in all_rows] == ['"hello"', "Lcom/example/SecretActivity;"]
    assert all_rows[1]["data_type"] == "StringIDItem"
    assert all_rows[1]["address"] == "00002000"

    filtered = handler("dex1", contains="SecretActivity")
    assert len(filtered) == 1
    assert filtered[0]["value"] == "Lcom/example/SecretActivity;"
