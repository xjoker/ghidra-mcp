"""API hash constant resolver (ROR13 / DJB2 / CRC32) and FLOSS-style stack string extractor.

Pure-Python static scanners operating over ``(start_address, data, executable)``
memory block tuples without touching Ghidra or any native runtime.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
import re
import struct
import zlib

MAX_SCAN_BYTES = 16 * 1024 * 1024  # 16 MiB total cap across executable blocks

_UNPACK_U32 = struct.Struct("<I").unpack_from
_UNPACK_S8 = struct.Struct("<b").unpack_from
_UNPACK_S32 = struct.Struct("<i").unpack_from

# x86/x64 immediate-32 opcode prefixes:
#   3D        : cmp eax, imm32
#   68        : push imm32
#   81        : alu/cmp r/m32, imm32 (ModRM)
#   B8..BF    : mov r32, imm32
#   C7        : mov r/m32, imm32 (ModRM, /0)
_IMM32_OPCODE_RE = re.compile(rb"[\x3d\x68\x81\xb8-\xbf\xc7]")

# Candidate start of an x86/x64 stack-relative immediate store:
#   C6 45 / C6 85 / C6 04 24 / C6 44 24 / C6 84 24  (mov byte ptr [bp/sp + disp], imm8)
#   C7 45 / C7 85 / C7 04 24 / C7 44 24 / C7 84 24  (mov dword ptr [bp/sp + disp], imm32)
#   66 C7 ...                                        (mov word ptr [bp/sp + disp], imm16)
_STACK_STORE_START_RE = re.compile(
    rb"(?:\x66\xc7|\xc6|\xc7)(?:[\x45\x85]|[\x04\x44\x84]\x24)"
)


def ror13_hash(name: str) -> int:
    """Compute unsigned 32-bit ROR13 hash over ASCII bytes of *name*."""

    value = 0
    for byte in name.encode("ascii"):
        value = ((value >> 13) | (value << 19)) & 0xFFFFFFFF
        value = (value + byte) & 0xFFFFFFFF
    return value


def djb2_hash(name: str) -> int:
    """Compute unsigned 32-bit Bernstein DJB2 hash over ASCII bytes of *name*."""

    value = 5381
    for byte in name.encode("ascii"):
        value = ((value << 5) + value + byte) & 0xFFFFFFFF
    return value


def crc32_hash(name: str) -> int:
    """Compute unsigned 32-bit IEEE CRC32 hash over ASCII bytes of *name*."""

    return zlib.crc32(name.encode("ascii")) & 0xFFFFFFFF


def java_string_hashcode(text: str) -> int:
    """Compute Java ``String.hashCode()`` (signed 32-bit int: ``h = 31 * h + utf16_unit``)."""

    h = 0
    for ch in text:
        code = ord(ch)
        if code <= 0xFFFF:
            h = (31 * h + code) & 0xFFFFFFFF
        else:
            code -= 0x10000
            hi = 0xD800 + (code >> 10)
            lo = 0xDC00 + (code & 0x3FF)
            h = (31 * h + hi) & 0xFFFFFFFF
            h = (31 * h + lo) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return h


def fnv1a_32(data: bytes) -> int:
    """Compute unsigned 32-bit FNV-1a hash over *data*."""

    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    h = 0x811C9DC5
    for byte in raw:
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def fnv1a_64(data: bytes) -> int:
    """Compute unsigned 64-bit FNV-1a hash over *data*."""

    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    h = 0xCBF29CE484222325
    for byte in raw:
        h ^= byte
        h = (h * 0x00000100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """Compute unsigned 32-bit MurmurHash3 (x86_32) over *data* with *seed*."""

    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    length = len(raw)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    unpack_u32 = _UNPACK_U32

    for idx in range(nblocks):
        k1 = unpack_u32(raw, idx * 4)[0]
        k1 = (k1 * 0xCC9E2D51) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * 0x1B873593) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_idx = nblocks * 4
    rem = length & 3
    if rem:
        k1 = 0
        if rem >= 3:
            k1 ^= raw[tail_idx + 2] << 16
        if rem >= 2:
            k1 ^= raw[tail_idx + 1] << 8
        k1 ^= raw[tail_idx]
        k1 = (k1 * 0xCC9E2D51) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * 0x1B873593) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1


def _as_text(value: str | bytes) -> str:
    return value.decode("utf-8") if isinstance(value, (bytes, bytearray, memoryview)) else value


def _as_bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


HASH_REGISTRY: dict[str, Callable[[str | bytes], int]] = {
    "ror13": lambda v: ror13_hash(_as_text(v)),
    "djb2": lambda v: djb2_hash(_as_text(v)),
    "crc32": lambda v: crc32_hash(_as_text(v)),
    "java_string_hashcode": lambda v: java_string_hashcode(_as_text(v)),
    "fnv1a_32": lambda v: fnv1a_32(_as_bytes(v)),
    "fnv1a_64": lambda v: fnv1a_64(_as_bytes(v)),
    "murmur3_32": lambda v: murmur3_32(_as_bytes(v)),
}


def compute_hash(algorithm: str, value: str | bytes, *, seed: int = 0) -> int:
    """Compute a named hash from :data:`HASH_REGISTRY` (supporting *seed* for ``murmur3_32``)."""

    key = algorithm.strip().lower()
    if key == "murmur3_32":
        return murmur3_32(_as_bytes(value), seed=seed)
    func = HASH_REGISTRY.get(key)
    if func is None:
        raise ValueError(
            f"Unknown hash algorithm {algorithm!r}; supported: {', '.join(sorted(HASH_REGISTRY))}"
        )
    return func(value)


def build_hash_lookup_table(
    names: Sequence[str],
    *,
    algorithms: Sequence[str] | None = None,
    seed: int = 0,
) -> dict[int, tuple[str, str]]:
    """Build a ``{hash_int: (algorithm, name)}`` table for Java/native magic opcode matching.

    For signed negative 32-bit hashes (e.g. ``java_string_hashcode``), both the signed
    value and its unsigned 32-bit two's complement (``h & 0xFFFFFFFF``) are indexed.
    """

    algos = tuple(algorithms) if algorithms is not None else tuple(HASH_REGISTRY.keys())
    table: dict[int, tuple[str, str]] = {}
    for name in names:
        for algo in algos:
            h = compute_hash(algo, name, seed=seed)
            table[h] = (algo, name)
            if h < 0:
                table[h & 0xFFFFFFFF] = (algo, name)
    return table


# Curated high-signal WinAPI table (~118 APIs) covering dynamic resolution,
# memory/process injection, execution, networking, evasion, persistence,
# cryptography/credentials, and file/system reconnaissance.
CURATED_WINAPI_NAMES: tuple[str, ...] = (
    # Dynamic loading
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetProcAddress",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "LdrLoadDll",
    "LdrGetProcedureAddress",
    "FreeLibrary",
    # Memory & process injection
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "VirtualFree",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "OpenProcess",
    "OpenThread",
    "SuspendThread",
    "ResumeThread",
    "GetThreadContext",
    "SetThreadContext",
    "QueueUserAPC",
    "CreateThread",
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    "NtProtectVirtualMemory",
    "NtCreateThreadEx",
    "NtUnmapViewOfSection",
    "NtMapViewOfSection",
    "NtCreateSection",
    "NtQueueApcThread",
    "NtResumeThread",
    "NtOpenProcess",
    "RtlCreateUserThread",
    "RtlMoveMemory",
    "HeapAlloc",
    "HeapCreate",
    "GlobalAlloc",
    # Execution & process control
    "CreateProcessA",
    "CreateProcessW",
    "CreateProcessInternalW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "ShellExecuteExA",
    "ShellExecuteExW",
    "CreateToolhelp32Snapshot",
    "Process32First",
    "Process32FirstW",
    "Process32Next",
    "Process32NextW",
    "TerminateProcess",
    "ExitProcess",
    "GetCurrentProcess",
    "GetCurrentProcessId",
    # Networking (URLMon, WinINet, WinHTTP, Winsock)
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "URLDownloadToCacheFileA",
    "InternetOpenA",
    "InternetOpenW",
    "InternetOpenUrlA",
    "InternetOpenUrlW",
    "InternetConnectA",
    "InternetConnectW",
    "HttpOpenRequestA",
    "HttpOpenRequestW",
    "HttpSendRequestA",
    "HttpSendRequestW",
    "InternetReadFile",
    "InternetWriteFile",
    "InternetCloseHandle",
    "WinHttpOpen",
    "WinHttpConnect",
    "WinHttpOpenRequest",
    "WinHttpSendRequest",
    "WinHttpReceiveResponse",
    "WinHttpReadData",
    "WSAStartup",
    "WSASocketA",
    "WSASocketW",
    "socket",
    "connect",
    "send",
    "recv",
    "bind",
    "listen",
    "accept",
    "getaddrinfo",
    "gethostbyname",
    # Anti-debug & evasion
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "NtQuerySystemInformation",
    "NtSetInformationThread",
    "OutputDebugStringA",
    "OutputDebugStringW",
    "GetTickCount",
    "GetTickCount64",
    "QueryPerformanceCounter",
    "Sleep",
    "SleepEx",
    "NtDelayExecution",
    # Persistence (Registry & Services)
    "RegOpenKeyExA",
    "RegOpenKeyExW",
    "RegCreateKeyExA",
    "RegCreateKeyExW",
    "RegSetValueExA",
    "RegSetValueExW",
    "RegQueryValueExA",
    "RegQueryValueExW",
    "OpenSCManagerA",
    "OpenSCManagerW",
    "CreateServiceA",
    "CreateServiceW",
    "StartServiceA",
    "StartServiceW",
    "OpenServiceA",
    "OpenServiceW",
    # Cryptography & credentials
    "CryptAcquireContextA",
    "CryptAcquireContextW",
    "CryptCreateHash",
    "CryptHashData",
    "CryptDeriveKey",
    "CryptEncrypt",
    "CryptDecrypt",
    "CryptProtectData",
    "CryptUnprotectData",
    "BCryptOpenAlgorithmProvider",
    "BCryptEncrypt",
    "BCryptDecrypt",
    "BCryptGenerateSymmetricKey",
    "LsaEnumerateLogonSessions",
    "CredEnumerateA",
    "CredEnumerateW",
    # File, system & input
    "CreateFileA",
    "CreateFileW",
    "WriteFile",
    "ReadFile",
    "DeleteFileA",
    "DeleteFileW",
    "CopyFileA",
    "CopyFileW",
    "MoveFileA",
    "MoveFileW",
    "GetTempPathA",
    "GetTempPathW",
    "GetSystemDirectoryA",
    "GetSystemDirectoryW",
    "GetWindowsDirectoryA",
    "GetWindowsDirectoryW",
    "GetUserNameA",
    "GetUserNameW",
    "GetComputerNameA",
    "GetComputerNameW",
    "ExpandEnvironmentStringsA",
    "ExpandEnvironmentStringsW",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
)


def _build_api_hash_table(names: Sequence[str]) -> dict[int, tuple[str, str]]:
    table: dict[int, tuple[str, str]] = {}
    for name in names:
        table[ror13_hash(name)] = ("ror13", name)
        table[djb2_hash(name)] = ("djb2", name)
        table[crc32_hash(name)] = ("crc32", name)
    return table


API_HASH_TABLE: dict[int, tuple[str, str]] = _build_api_hash_table(CURATED_WINAPI_NAMES)


def resolve_api_hash(hash_value: int) -> tuple[str, str] | None:
    """Return ``(algorithm, api_name)`` if *hash_value* matches the curated table."""

    return API_HASH_TABLE.get(hash_value & 0xFFFFFFFF)


def _modrm_operand_len(buf: bytes | memoryview, modrm_pos: int, buf_len: int) -> int | None:
    """Return byte length of ModRM + optional SIB + displacement starting at *modrm_pos*."""

    if modrm_pos >= buf_len:
        return None
    modrm = buf[modrm_pos]
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    if mod == 3:
        return 1
    if mod == 0:
        if rm == 4:
            if modrm_pos + 1 >= buf_len:
                return None
            sib = buf[modrm_pos + 1]
            return 6 if (sib & 7) == 5 else 2
        if rm == 5:
            return 5
        return 1
    if mod == 1:
        return 3 if rm == 4 else 2
    return 6 if rm == 4 else 5


def scan_api_hashes(
    memory_blocks: Sequence[tuple[int, bytes, bool]],
    *,
    limit: int = 100,
) -> list[dict[str, object]]:
    """Scan executable memory blocks for x86/x64 immediate WinAPI hash constants.

    Args:
        memory_blocks: Sequence of ``(start_address, data, executable)`` tuples.
        limit: Maximum number of matches to return.

    Returns:
        List of dicts with keys ``address``, ``hash_hex``, ``algorithm``,
        ``api_name``, and ``confidence``.
    """

    if limit <= 0:
        return []

    results: list[dict[str, object]] = []
    seen_imm_addrs: set[int] = set()
    scanned = 0
    table = API_HASH_TABLE
    unpack_u32 = _UNPACK_U32

    for start_addr, raw_data, executable in memory_blocks:
        if not executable or not raw_data:
            continue
        remaining = MAX_SCAN_BYTES - scanned
        if remaining <= 0:
            break
        buf = raw_data[:remaining]
        buf_len = len(buf)
        scanned += buf_len

        for match in _IMM32_OPCODE_RE.finditer(buf):
            pos = match.start()
            opcode = buf[pos]
            if opcode == 0x68 or opcode == 0x3D or 0xB8 <= opcode <= 0xBF:
                imm_off = pos + 1
                confidence = "high"
            else:
                # 0xC7 (mov r/m32, imm32, /0) or 0x81 (alu/cmp r/m32, imm32)
                if pos + 1 >= buf_len:
                    continue
                modrm = buf[pos + 1]
                reg_ext = (modrm >> 3) & 7
                if opcode == 0xC7 and reg_ext != 0:
                    continue
                modrm_len = _modrm_operand_len(buf, pos + 1, buf_len)
                if modrm_len is None:
                    continue
                imm_off = pos + 1 + modrm_len
                if (opcode == 0x81 and reg_ext == 7) or (opcode == 0xC7 and (modrm >> 6) == 3):
                    confidence = "high"
                else:
                    confidence = "medium"

            if imm_off + 4 > buf_len:
                continue

            imm_val = unpack_u32(buf, imm_off)[0]
            resolved = table.get(imm_val)
            if resolved is None:
                continue

            imm_addr = start_addr + imm_off
            if imm_addr in seen_imm_addrs:
                continue
            seen_imm_addrs.add(imm_addr)

            algorithm, api_name = resolved
            results.append(
                {
                    "address": start_addr + pos,
                    "hash_hex": f"0x{imm_val:08x}",
                    "algorithm": algorithm,
                    "api_name": api_name,
                    "confidence": confidence,
                }
            )
            if len(results) >= limit:
                return results

    return results


def _is_printable_ascii(byte: int) -> bool:
    return 0x20 <= byte <= 0x7E


def _valid_stack_chunk(chunk: bytes) -> bool:
    """Allow printable ASCII bytes, optionally followed by trailing NUL padding."""

    seen_nul = False
    for byte in chunk:
        if byte == 0:
            seen_nul = True
        elif seen_nul or not _is_printable_ascii(byte):
            return False
    return True


def _decode_stack_store(
    buf: bytes | memoryview, pos: int, buf_len: int
) -> tuple[str, int, bytes, int] | None:
    """Decode one x86/x64 immediate store to ``[rbp/ebp + disp]`` or ``[rsp/esp + disp]``.

    Returns ``(base_reg, stack_offset, imm_bytes, next_pos)`` or ``None``.
    """

    if pos + 3 >= buf_len:
        return None

    op_pos = pos
    imm_size: int
    first = buf[op_pos]
    if first == 0x66:
        if op_pos + 1 >= buf_len or buf[op_pos + 1] != 0xC7:
            return None
        op_pos += 1
        imm_size = 2
    elif first == 0xC6:
        imm_size = 1
    elif first == 0xC7:
        imm_size = 4
    else:
        return None

    if op_pos + 1 >= buf_len:
        return None
    modrm = buf[op_pos + 1]

    if modrm == 0x45:
        # [rbp/ebp + disp8]
        disp_pos = op_pos + 2
        imm_pos = disp_pos + 1
        if imm_pos + imm_size > buf_len:
            return None
        base = "bp"
        disp = _UNPACK_S8(buf, disp_pos)[0]
    elif modrm == 0x85:
        # [rbp/ebp + disp32]
        disp_pos = op_pos + 2
        imm_pos = disp_pos + 4
        if imm_pos + imm_size > buf_len:
            return None
        base = "bp"
        disp = _UNPACK_S32(buf, disp_pos)[0]
    elif modrm == 0x04:
        # [rsp/esp] (SIB = 0x24)
        if op_pos + 2 >= buf_len or buf[op_pos + 2] != 0x24:
            return None
        imm_pos = op_pos + 3
        if imm_pos + imm_size > buf_len:
            return None
        base = "sp"
        disp = 0
    elif modrm == 0x44:
        # [rsp/esp + disp8] (SIB = 0x24)
        if op_pos + 2 >= buf_len or buf[op_pos + 2] != 0x24:
            return None
        disp_pos = op_pos + 3
        imm_pos = disp_pos + 1
        if imm_pos + imm_size > buf_len:
            return None
        base = "sp"
        disp = _UNPACK_S8(buf, disp_pos)[0]
    elif modrm == 0x84:
        # [rsp/esp + disp32] (SIB = 0x24)
        if op_pos + 2 >= buf_len or buf[op_pos + 2] != 0x24:
            return None
        disp_pos = op_pos + 3
        imm_pos = disp_pos + 4
        if imm_pos + imm_size > buf_len:
            return None
        base = "sp"
        disp = _UNPACK_S32(buf, disp_pos)[0]
    else:
        return None

    chunk = bytes(buf[imm_pos : imm_pos + imm_size])
    if not _valid_stack_chunk(chunk):
        return None
    return base, disp, chunk, imm_pos + imm_size


def _reassemble_stack_slots(slots: dict[int, int], min_len: int) -> list[str]:
    """Extract contiguous printable ASCII strings of length >= *min_len* from stack slots."""

    if not slots:
        return []
    extracted: list[str] = []
    offsets = sorted(slots)
    current: list[int] = []
    prev_off: int | None = None

    for off in offsets:
        byte = slots[off]
        if byte == 0 or not _is_printable_ascii(byte):
            if len(current) >= min_len:
                extracted.append(bytes(current).decode("ascii"))
            current.clear()
            prev_off = None
            continue
        if prev_off is not None and off != prev_off + 1:
            if len(current) >= min_len:
                extracted.append(bytes(current).decode("ascii"))
            current.clear()
        current.append(byte)
        prev_off = off

    if len(current) >= min_len:
        extracted.append(bytes(current).decode("ascii"))
    return extracted


def extract_stack_strings(
    memory_blocks: Sequence[tuple[int, bytes, bool]],
    *,
    min_len: int = 5,
    limit: int = 100,
) -> list[dict[str, object]]:
    """Detect FLOSS-style x86/x64 stack-string construction sequences.

    Scans executable blocks for consecutive immediate byte/word/dword stores
    to contiguous ``[rbp/ebp + disp]`` or ``[rsp/esp + disp]`` stack offsets
    and reassembles printable ASCII strings of length ``>= min_len``.

    Args:
        memory_blocks: Sequence of ``(start_address, data, executable)`` tuples.
        min_len: Minimum reconstructed ASCII string length.
        limit: Maximum number of strings to return.

    Returns:
        List of dicts with keys ``address``, ``value``, ``length``, and ``encoding``.
    """

    if limit <= 0 or min_len <= 0:
        return []

    results: list[dict[str, object]] = []
    scanned = 0

    for start_addr, raw_data, executable in memory_blocks:
        if not executable or not raw_data:
            continue
        remaining = MAX_SCAN_BYTES - scanned
        if remaining <= 0:
            break
        buf = raw_data[:remaining]
        buf_len = len(buf)
        scanned += buf_len

        search_pos = 0
        while search_pos < buf_len:
            match = _STACK_STORE_START_RE.search(buf, search_pos)
            if match is None:
                break
            run_start = match.start()
            first = _decode_stack_store(buf, run_start, buf_len)
            if first is None:
                search_pos = run_start + 1
                continue

            base_reg, disp, chunk, cur = first
            slots: dict[int, int] = {}
            for idx, byte in enumerate(chunk):
                slots[disp + idx] = byte

            while cur < buf_len:
                nxt = _decode_stack_store(buf, cur, buf_len)
                if nxt is None or nxt[0] != base_reg:
                    break
                _, nxt_disp, nxt_chunk, cur = nxt
                for idx, byte in enumerate(nxt_chunk):
                    slots[nxt_disp + idx] = byte

            for value in _reassemble_stack_slots(slots, min_len):
                results.append(
                    {
                        "address": start_addr + run_start,
                        "value": value,
                        "length": len(value),
                        "encoding": "ascii",
                    }
                )
                if len(results) >= limit:
                    return results

            search_pos = cur

    return results
