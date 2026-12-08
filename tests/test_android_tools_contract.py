from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace

from ghidra_mcp import memory_cache, security
from ghidra_mcp.tools import android


class _Addr:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset

    def add(self, delta: int) -> _Addr:
        return _Addr(self._offset + delta)

    def __str__(self) -> str:
        return f"{self._offset:08x}"


def _make_block(
    name: str,
    start: int,
    payload: bytes,
    *,
    executable: bool = False,
    init: bool = True,
    overlay: bool = False,
    on_get_bytes: list[str] | None = None,
):
    def get_bytes(_start, buf):
        if on_get_bytes is not None:
            on_get_bytes.append(name)
        buf[:] = payload

    start_addr = _Addr(start)
    return SimpleNamespace(
        getName=lambda: name,
        getStart=lambda: start_addr,
        getSize=lambda: len(payload),
        isInitialized=lambda: init,
        isOverlay=lambda: overlay,
        isExecute=lambda: executable,
        getBytes=get_bytes,
    )


def _make_program(blocks: list[object]) -> SimpleNamespace:
    return SimpleNamespace(
        getMemory=lambda: SimpleNamespace(getBlocks=lambda: blocks),
        getDefaultPointerSize=lambda: 8,
        getLanguage=lambda: SimpleNamespace(
            isBigEndian=lambda: False,
            getProcessor=lambda: "AARCH64",
        ),
    )


def test_memory_image_uses_zero_copy_mmap_mirror_without_budget_truncation(
    monkeypatch, tmp_path: Path
) -> None:
    # 故意把预算压到 64 字节，验证走 MemoryMirror 时既不触发截断，也不调用 block.getBytes
    monkeypatch.setattr(android, "_MAX_IMAGE_BYTES", 64)
    text_payload = b"\x00" * 120
    cstring_payload = b"\x00https://api.example.com/v1\x00/Applications/Cydia.app\x00"
    const_payload = b"\x00" * 8 + b"expand 32-byte k" + b"\x00" * 8

    jni_reads: list[str] = []
    blocks = [
        _make_block("__text", 0x1000, text_payload, executable=True, on_get_bytes=jni_reads),
        _make_block("__cstring", 0x2000, cstring_payload, executable=False, on_get_bytes=jni_reads),
        _make_block("__const", 0x3000, const_payload, executable=False, on_get_bytes=jni_reads),
    ]
    program = _make_program(blocks)

    bin_path = tmp_path / "prog.mcp_mem.bin"
    raw = text_payload + cstring_payload + const_payload
    bin_path.write_bytes(raw)
    meta_blocks = (
        memory_cache.MappedBlockMeta("00001000", len(text_payload), 0),
        memory_cache.MappedBlockMeta("00002000", len(cstring_payload), len(text_payload)),
        memory_cache.MappedBlockMeta(
            "00003000", len(const_payload), len(text_payload) + len(cstring_payload)
        ),
    )
    mirror = memory_cache.MemoryMirror(
        bin_path, memory_cache._meta_path_for(bin_path), meta_blocks, len(raw)
    )
    try:
        workspace = SimpleNamespace(
            get=lambda _pid: SimpleNamespace(getCurrentProgram=lambda: program),
            get_memory_mirror=lambda _pid, _api, _blocks, _fn: mirror,
        )
        image = android._memory_image(program, workspace=workspace, program_id="p1")

        assert jni_reads == []
        assert image.skipped_blocks == 0
        assert image.skipped_bytes == 0
        assert image.truncated is False
        assert [b.name for b in image.blocks] == ["__text", "__cstring", "__const"]
        assert isinstance(image.blocks[1].data, android._MappedSlice)
        assert len(image.blocks[1].data) == len(cstring_payload)

        # 验证零拷贝视图完整兼容 security.extract_strings 与 security.scan_constants
        extracted = [text for _, text in security.extract_strings(image.blocks)]
        assert "https://api.example.com/v1" in extracted
        assert "/Applications/Cydia.app" in extracted

        const_hits = list(security.scan_constants(image.blocks))
        assert any(hit.rule_id == "crypto.chacha_sigma" for hit in const_hits)
    finally:
        mirror.close()


def test_memory_image_fallback_prioritizes_non_executable_data_before_huge_text(
    monkeypatch,
) -> None:
    class FakeJArray:
        def __init__(self, _kind):
            pass

        def __call__(self, size: int):
            return bytearray(size)

    monkeypatch.setitem(sys.modules, "jpype", SimpleNamespace(JArray=FakeJArray, JByte=object()))
    monkeypatch.setattr(android, "_MAX_IMAGE_BYTES", 100)

    blocks = [
        _make_block("__text", 0x1000, b"\x90" * 95, executable=True),
        _make_block("__cstring", 0x2000, b"hello\x00" * 5, executable=False),  # 30 bytes
        _make_block("__DATA", 0x3000, b"data\x00" * 6, executable=False),  # 30 bytes
    ]
    program = _make_program(blocks)

    image = android._memory_image(program)

    assert [b.name for b in image.blocks] == ["__cstring", "__DATA"]
    assert image.skipped_blocks == 1
    assert image.skipped_bytes == 95
    assert image.truncated is True
