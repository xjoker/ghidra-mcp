"""API hash constant resolver (ROR13 / DJB2 / CRC32) and FLOSS-style stack string extractor."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
import re
import struct
import zlib

MAX_SCAN_BYTES = 16 * 1024 * 1024
_U32 = 0xFFFFFFFF
_UNPACK_U32, _UNPACK_S8, _UNPACK_S32 = struct.Struct("<I").unpack_from, struct.Struct("<b").unpack_from, struct.Struct("<i").unpack_from
_IMM32_OPCODE_RE = re.compile(rb"[\x3d\x68\x81\xb8-\xbf\xc7]")
_STACK_STORE_START_RE = re.compile(rb"(?:\x66\xc7|\xc6|\xc7)(?:[\x45\x85]|[\x04\x44\x84]\x24)")
_STACK_MODRM = {0x45: ("bp", False, 1), 0x85: ("bp", False, 4), 0x04: ("sp", True, 0), 0x44: ("sp", True, 1), 0x84: ("sp", True, 4)}


def ror13_hash(name: str) -> int:
    v = 0
    for b in name.encode("ascii"):
        v = (((v >> 13) | (v << 19)) + b) & _U32
    return v


def djb2_hash(name: str) -> int:
    v = 5381
    for b in name.encode("ascii"):
        v = ((v << 5) + v + b) & _U32
    return v


def crc32_hash(name: str) -> int:
    return zlib.crc32(name.encode("ascii")) & _U32


def java_string_hashcode(text: str) -> int:
    h = 0
    for ch in text:
        if (code := ord(ch)) <= 0xFFFF:
            h = (31 * h + code) & _U32
        else:
            code -= 0x10000
            h = (31 * ((31 * h + 0xD800 + (code >> 10)) & _U32) + 0xDC00 + (code & 0x3FF)) & _U32
    return h - 0x100000000 if h >= 0x80000000 else h


def _as_text(v: str | bytes) -> str:
    return v.decode("utf-8") if isinstance(v, (bytes, bytearray, memoryview)) else v


def _as_bytes(v: str | bytes) -> bytes:
    return v.encode("utf-8") if isinstance(v, str) else bytes(v)


def _fnv1a(data: bytes | str, offset: int, prime: int, mask: int) -> int:
    h = offset
    for b in _as_bytes(data):
        h = ((h ^ b) * prime) & mask
    return h


def fnv1a_32(data: bytes) -> int:
    return _fnv1a(data, 0x811C9DC5, 0x01000193, _U32)


def fnv1a_64(data: bytes) -> int:
    return _fnv1a(data, 0xCBF29CE484222325, 0x00000100000001B3, 0xFFFFFFFFFFFFFFFF)


def _murmur_k1(k1: int) -> int:
    k1 = (k1 * 0xCC9E2D51) & _U32
    return ((((k1 << 15) | (k1 >> 17)) & _U32) * 0x1B873593) & _U32


def murmur3_32(data: bytes, seed: int = 0) -> int:
    raw = _as_bytes(data)
    length, h1, nblocks = len(raw), seed & _U32, len(raw) // 4
    for idx in range(nblocks):
        h1 ^= _murmur_k1(_UNPACK_U32(raw, idx * 4)[0])
        h1 = ((((h1 << 13) | (h1 >> 19)) & _U32) * 5 + 0xE6546B64) & _U32
    if rem := length & 3:
        t = nblocks * 4
        h1 ^= _murmur_k1(raw[t] | ((raw[t + 1] << 8) if rem >= 2 else 0) | ((raw[t + 2] << 16) if rem >= 3 else 0))
    h1 = (((h1 ^ length) ^ ((h1 ^ length) >> 16)) * 0x85EBCA6B) & _U32
    h1 = ((h1 ^ (h1 >> 13)) * 0xC2B2AE35) & _U32
    return h1 ^ (h1 >> 16)


HASH_REGISTRY: dict[str, Callable[[str | bytes], int]] = {
    "ror13": lambda v: ror13_hash(_as_text(v)), "djb2": lambda v: djb2_hash(_as_text(v)),
    "crc32": lambda v: crc32_hash(_as_text(v)), "java_string_hashcode": lambda v: java_string_hashcode(_as_text(v)),
    "fnv1a_32": lambda v: fnv1a_32(_as_bytes(v)), "fnv1a_64": lambda v: fnv1a_64(_as_bytes(v)),
    "murmur3_32": lambda v: murmur3_32(_as_bytes(v)),
}


def compute_hash(algorithm: str, value: str | bytes, *, seed: int = 0) -> int:
    if (key := algorithm.strip().lower()) == "murmur3_32":
        return murmur3_32(_as_bytes(value), seed=seed)
    if (func := HASH_REGISTRY.get(key)) is None:
        raise ValueError(f"Unknown hash algorithm {algorithm!r}; supported: {', '.join(sorted(HASH_REGISTRY))}")
    return func(value)


def build_hash_lookup_table(names: Sequence[str], *, algorithms: Sequence[str] | None = None, seed: int = 0) -> dict[int, tuple[str, str]]:
    algos, table = (tuple(algorithms) if algorithms is not None else tuple(HASH_REGISTRY)), {}
    for name in names:
        for algo in algos:
            h = compute_hash(algo, name, seed=seed)
            table[h] = (algo, name)
            if h < 0:
                table[h & _U32] = (algo, name)
    return table


CURATED_WINAPI_NAMES: tuple[str, ...] = tuple(
    "LoadLibraryA LoadLibraryW LoadLibraryExA LoadLibraryExW GetProcAddress GetModuleHandleA GetModuleHandleW "
    "LdrLoadDll LdrGetProcedureAddress FreeLibrary VirtualAlloc VirtualAllocEx VirtualProtect VirtualProtectEx "
    "VirtualFree WriteProcessMemory ReadProcessMemory CreateRemoteThread CreateRemoteThreadEx OpenProcess "
    "OpenThread SuspendThread ResumeThread GetThreadContext SetThreadContext QueueUserAPC CreateThread "
    "NtAllocateVirtualMemory NtWriteVirtualMemory NtProtectVirtualMemory NtCreateThreadEx NtUnmapViewOfSection "
    "NtMapViewOfSection NtCreateSection NtQueueApcThread NtResumeThread NtOpenProcess RtlCreateUserThread "
    "RtlMoveMemory HeapAlloc HeapCreate GlobalAlloc CreateProcessA CreateProcessW CreateProcessInternalW WinExec "
    "ShellExecuteA ShellExecuteW ShellExecuteExA ShellExecuteExW CreateToolhelp32Snapshot Process32First "
    "Process32FirstW Process32Next Process32NextW TerminateProcess ExitProcess GetCurrentProcess "
    "GetCurrentProcessId URLDownloadToFileA URLDownloadToFileW URLDownloadToCacheFileA InternetOpenA "
    "InternetOpenW InternetOpenUrlA InternetOpenUrlW InternetConnectA InternetConnectW HttpOpenRequestA "
    "HttpOpenRequestW HttpSendRequestA HttpSendRequestW InternetReadFile InternetWriteFile InternetCloseHandle "
    "WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSendRequest WinHttpReceiveResponse WinHttpReadData "
    "WSAStartup WSASocketA WSASocketW socket connect send recv bind listen accept getaddrinfo gethostbyname "
    "IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess NtQuerySystemInformation "
    "NtSetInformationThread OutputDebugStringA OutputDebugStringW GetTickCount GetTickCount64 "
    "QueryPerformanceCounter Sleep SleepEx NtDelayExecution RegOpenKeyExA RegOpenKeyExW RegCreateKeyExA "
    "RegCreateKeyExW RegSetValueExA RegSetValueExW RegQueryValueExA RegQueryValueExW OpenSCManagerA "
    "OpenSCManagerW CreateServiceA CreateServiceW StartServiceA StartServiceW OpenServiceA OpenServiceW "
    "CryptAcquireContextA CryptAcquireContextW CryptCreateHash CryptHashData CryptDeriveKey CryptEncrypt "
    "CryptDecrypt CryptProtectData CryptUnprotectData BCryptOpenAlgorithmProvider BCryptEncrypt BCryptDecrypt "
    "BCryptGenerateSymmetricKey LsaEnumerateLogonSessions CredEnumerateA CredEnumerateW CreateFileA CreateFileW "
    "WriteFile ReadFile DeleteFileA DeleteFileW CopyFileA CopyFileW MoveFileA MoveFileW GetTempPathA GetTempPathW "
    "GetSystemDirectoryA GetSystemDirectoryW GetWindowsDirectoryA GetWindowsDirectoryW GetUserNameA GetUserNameW "
    "GetComputerNameA GetComputerNameW ExpandEnvironmentStringsA ExpandEnvironmentStringsW SetWindowsHookExA "
    "SetWindowsHookExW GetAsyncKeyState".split()
)
API_HASH_TABLE: dict[int, tuple[str, str]] = build_hash_lookup_table(CURATED_WINAPI_NAMES, algorithms=("ror13", "djb2", "crc32"))


def resolve_api_hash(hash_value: int) -> tuple[str, str] | None:
    return API_HASH_TABLE.get(hash_value & _U32)


def _iter_exec_blocks(memory_blocks: Sequence[tuple[int, bytes, bool]]) -> Iterator[tuple[int, bytes, int]]:
    scanned = 0
    for start_addr, raw_data, executable in memory_blocks:
        if not executable or not raw_data:
            continue
        if (rem := MAX_SCAN_BYTES - scanned) <= 0:
            break
        buf = raw_data[:rem]
        scanned += len(buf)
        yield start_addr, buf, len(buf)


def _modrm_operand_len(buf: bytes | memoryview, modrm_pos: int, buf_len: int) -> int | None:
    if modrm_pos >= buf_len:
        return None
    mod, rm = (buf[modrm_pos] >> 6) & 3, buf[modrm_pos] & 7
    if mod == 3:
        return 1
    if mod == 0:
        if rm == 4:
            return None if modrm_pos + 1 >= buf_len else (6 if (buf[modrm_pos + 1] & 7) == 5 else 2)
        return 5 if rm == 5 else 1
    return (3 if rm == 4 else 2) if mod == 1 else (6 if rm == 4 else 5)


def scan_api_hashes(memory_blocks: Sequence[tuple[int, bytes, bool]], *, limit: int = 100) -> list[dict[str, object]]:
    if limit <= 0:
        return []
    results, seen = [], set()
    for start_addr, buf, buf_len in _iter_exec_blocks(memory_blocks):
        for m in _IMM32_OPCODE_RE.finditer(buf):
            pos, op = m.start(), buf[m.start()]
            if op in (0x3D, 0x68) or 0xB8 <= op <= 0xBF:
                imm_off, conf = pos + 1, "high"
            else:
                if pos + 1 >= buf_len or (op == 0xC7 and ((buf[pos + 1] >> 3) & 7) != 0) or (mlen := _modrm_operand_len(buf, pos + 1, buf_len)) is None:
                    continue
                modrm = buf[pos + 1]
                imm_off = pos + 1 + mlen
                conf = "high" if (op == 0x81 and ((modrm >> 3) & 7) == 7) or (op == 0xC7 and (modrm >> 6) == 3) else "medium"
            if imm_off + 4 > buf_len:
                continue
            imm_val, imm_addr = _UNPACK_U32(buf, imm_off)[0], start_addr + imm_off
            if (resolved := API_HASH_TABLE.get(imm_val)) is None or imm_addr in seen:
                continue
            seen.add(imm_addr)
            results.append({"address": start_addr + pos, "hash_hex": f"0x{imm_val:08x}", "algorithm": resolved[0], "api_name": resolved[1], "confidence": conf})
            if len(results) >= limit:
                return results
    return results


def _valid_stack_chunk(chunk: bytes) -> bool:
    seen_nul = False
    for b in chunk:
        if b == 0:
            seen_nul = True
        elif seen_nul or not 0x20 <= b <= 0x7E:
            return False
    return True


def _decode_stack_store(buf: bytes | memoryview, pos: int, buf_len: int) -> tuple[str, int, bytes, int] | None:
    if pos + 3 >= buf_len:
        return None
    op_pos, first = pos, buf[pos]
    if first == 0x66:
        if op_pos + 1 >= buf_len or buf[op_pos + 1] != 0xC7:
            return None
        op_pos, imm_size = op_pos + 1, 2
    elif first in (0xC6, 0xC7):
        imm_size = 1 if first == 0xC6 else 4
    else:
        return None
    if op_pos + 1 >= buf_len or (spec := _STACK_MODRM.get(buf[op_pos + 1])) is None:
        return None
    base, needs_sib, disp_size = spec
    if needs_sib and (op_pos + 2 >= buf_len or buf[op_pos + 2] != 0x24):
        return None
    disp_pos = op_pos + (3 if needs_sib else 2)
    if (imm_pos := disp_pos + disp_size) + imm_size > buf_len:
        return None
    disp = 0 if disp_size == 0 else (_UNPACK_S8 if disp_size == 1 else _UNPACK_S32)(buf, disp_pos)[0]
    chunk = bytes(buf[imm_pos : imm_pos + imm_size])
    return (base, disp, chunk, imm_pos + imm_size) if _valid_stack_chunk(chunk) else None


def _reassemble_stack_slots(slots: dict[int, int], min_len: int) -> list[str]:
    extracted, cur, prev_off = [], [], None
    for off in sorted(slots):
        b = slots[off]
        bad = b == 0 or not 0x20 <= b <= 0x7E
        if bad or (prev_off is not None and off != prev_off + 1):
            if len(cur) >= min_len:
                extracted.append(bytes(cur).decode("ascii"))
            cur.clear()
            if bad:
                prev_off = None
                continue
        cur.append(b)
        prev_off = off
    if len(cur) >= min_len:
        extracted.append(bytes(cur).decode("ascii"))
    return extracted


def extract_stack_strings(memory_blocks: Sequence[tuple[int, bytes, bool]], *, min_len: int = 5, limit: int = 100) -> list[dict[str, object]]:
    if limit <= 0 or min_len <= 0:
        return []
    results: list[dict[str, object]] = []
    for start_addr, buf, buf_len in _iter_exec_blocks(memory_blocks):
        search_pos = 0
        while search_pos < buf_len and (match := _STACK_STORE_START_RE.search(buf, search_pos)) is not None:
            run_start = match.start()
            if (first := _decode_stack_store(buf, run_start, buf_len)) is None:
                search_pos = run_start + 1
                continue
            base_reg, disp, chunk, cur = first
            slots = {disp + i: b for i, b in enumerate(chunk)}
            while cur < buf_len and (nxt := _decode_stack_store(buf, cur, buf_len)) is not None and nxt[0] == base_reg:
                _, nd, nc, cur = nxt
                slots.update((nd + i, b) for i, b in enumerate(nc))
            for val in _reassemble_stack_slots(slots, min_len):
                results.append({"address": start_addr + run_start, "value": val, "length": len(val), "encoding": "ascii"})
                if len(results) >= limit:
                    return results
            search_pos = cur
    return results
