import ctypes
import re
import sys

import pytest

from ghidra_mcp import swift_demangler


def test_demangler_path_prefers_the_environment_variable(monkeypatch, tmp_path) -> None:
    script = tmp_path / "swift-demangle"
    script.write_text("#!/bin/sh\ncat\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))
    assert swift_demangler.demangler_path() == str(script)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(tmp_path / "missing"))
    assert swift_demangler.demangler_path() is None
    assert swift_demangler.demangler_available() is False


def test_demangle_many_rejects_a_missing_demangler_and_bad_names(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(tmp_path / "missing"))
    with pytest.raises(swift_demangler.SwiftDemanglerError, match="GHIDRA_SWIFT_DEMANGLER"):
        swift_demangler.demangle_many(["$s1a"])

    script = tmp_path / "swift-demangle"
    script.write_text("#!/bin/sh\ncat\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))
    results = swift_demangler.demangle_many(["a\nb", "x"])
    assert results[0]["error"] and results[0]["demangled"] is None
    assert results[1]["demangled"] is None and results[1]["error"]


def test_demangle_many_fails_when_the_output_does_not_line_up(monkeypatch, tmp_path) -> None:
    script = tmp_path / "swift-demangle"
    script.write_text("#!/bin/sh\necho one\necho two\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))
    with pytest.raises(swift_demangler.SwiftDemanglerError):
        swift_demangler.demangle_many(["only"])


_FAKE_EXPAND = """
import re, sys
symbol = re.compile(r"(?:_T|_?\\$[Ss])[_a-zA-Z0-9$.]+")
for line in sys.stdin.read().split("\\n")[:-1]:
    if line == "#ghidra-mcp#" and "--drop-separator" in sys.argv and not globals().get("dropped"):
        dropped = True
        continue
    if symbol.fullmatch(line):
        header = "$sSomethingElse" if line == "$sMisaligned" else line
        print(f"Demangling for {header}\\nkind=Global\\n  kind=Identifier, text={line}\\n{line}!")
    print(line if not symbol.fullmatch(line) else "")
"""


def _fake_expand(monkeypatch, tmp_path, *flags: str) -> None:
    script = tmp_path / "swift-demangle"
    body = _FAKE_EXPAND.replace('"--drop-separator" in sys.argv', repr("--drop-separator" in flags))
    script.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))


def test_expand_many_splits_one_batch_back_into_per_name_outputs(monkeypatch, tmp_path) -> None:
    _fake_expand(monkeypatch, tmp_path)
    outputs = swift_demangler.expand_many(
        ["$s1a", "_$s1b", "$s1a", "not swift", "$s has space", "$sMisaligned", "_T0x"]
    )
    assert list(outputs) == ["$s1a", "_$s1b", "_T0x"]
    assert outputs["_$s1b"] == (
        "Demangling for _$s1b\nkind=Global\n  kind=Identifier, text=_$s1b\n_$s1b!\n\n"
    )
    assert re.fullmatch(r"Demangling for \$s1a\n(.|\n)*\$s1a!\n\n", outputs["$s1a"])


def test_expand_many_refuses_output_it_cannot_split(monkeypatch, tmp_path) -> None:
    _fake_expand(monkeypatch, tmp_path, "--drop-separator")
    with pytest.raises(swift_demangler.SwiftDemanglerError, match="切分"):
        swift_demangler.expand_many(["$s1a", "$s1b"])


def test_expand_many_parallelizes_multiple_chunks_accurately(monkeypatch, tmp_path) -> None:
    _fake_expand(monkeypatch, tmp_path)
    monkeypatch.setattr(swift_demangler, "MIN_PARALLEL_CHUNK", 3)
    monkeypatch.setattr(swift_demangler, "MAX_PARALLEL_CHUNK", 4)
    chunk_sizes: list[int] = []
    real_expand_chunk = swift_demangler._expand_chunk

    def counting_expand_chunk(path, chunk):
        chunk_sizes.append(len(chunk))
        return real_expand_chunk(path, chunk)

    monkeypatch.setattr(swift_demangler, "_expand_chunk", counting_expand_chunk)
    names = [f"$s1name{i}" for i in range(10)] + ["not swift", "$s1name0", "$sMisaligned"]

    outputs = swift_demangler.expand_many(names, max_workers=4)

    assert len(chunk_sizes) >= 3
    assert sum(chunk_sizes) == 11
    expected_keys = [f"$s1name{i}" for i in range(10)]
    assert list(outputs) == expected_keys
    assert outputs["$s1name9"] == (
        "Demangling for $s1name9\nkind=Global\n  kind=Identifier, text=$s1name9\n$s1name9!\n\n"
    )


def test_demangle_many_parallelizes_multiple_chunks_preserving_order(monkeypatch, tmp_path) -> None:
    script = tmp_path / "swift-demangle"
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "for line in sys.stdin.read().splitlines():\n"
        "    print(f'demangled:{line}' if line.startswith('$s') else line)\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))
    monkeypatch.setattr(swift_demangler, "MIN_PARALLEL_CHUNK", 4)
    monkeypatch.setattr(swift_demangler, "MAX_PARALLEL_CHUNK", 5)
    chunk_sizes: list[int] = []
    real_run = swift_demangler._run

    def counting_run(path, chunk):
        chunk_sizes.append(len(chunk))
        return real_run(path, chunk)

    monkeypatch.setattr(swift_demangler, "_run", counting_run)
    names = ["  ", "$s0", "plain", "bad\nname"] + [f"$s{i}" for i in range(1, 13)]

    results = swift_demangler.demangle_many(names, max_workers=4)

    assert len(chunk_sizes) >= 3
    assert sum(chunk_sizes) == 14
    assert results[0]["error"] and results[0]["demangled"] is None
    assert results[1] == {"mangled": "$s0", "demangled": "demangled:$s0", "error": None}
    assert results[2]["error"] and results[2]["demangled"] is None
    assert results[3]["error"] and results[3]["demangled"] is None
    for idx, i in enumerate(range(1, 13), start=4):
        assert results[idx] == {
            "mangled": f"$s{i}",
            "demangled": f"demangled:$s{i}",
            "error": None,
        }


def test_demangle_many_propagates_chunk_errors_in_parallel(monkeypatch, tmp_path) -> None:
    script = tmp_path / "swift-demangle"
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "lines = sys.stdin.read().splitlines()\n"
        "if '$sBoom' in lines:\n"
        "    sys.exit(2)\n"
        "for line in lines:\n"
        "    print(f'demangled:{line}')\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))
    monkeypatch.setattr(swift_demangler, "MIN_PARALLEL_CHUNK", 2)
    monkeypatch.setattr(swift_demangler, "MAX_PARALLEL_CHUNK", 3)

    with pytest.raises(swift_demangler.SwiftDemanglerError, match="退出码 2"):
        swift_demangler.demangle_many(["$s1", "$s2", "$s3", "$sBoom", "$s5"], max_workers=3)


def test_swift_core_lib_path_auto_discovery_order(monkeypatch, tmp_path) -> None:
    # 1. Explicit GHIDRA_SWIFT_CORE_LIB wins
    explicit_lib = tmp_path / "custom" / "libswiftCore.so"
    explicit_lib.parent.mkdir(parents=True)
    explicit_lib.write_bytes(b"ELF")
    monkeypatch.setenv("GHIDRA_SWIFT_CORE_LIB", str(explicit_lib))
    assert swift_demangler.swift_core_lib_path() == str(explicit_lib)

    # Explicit GHIDRA_SWIFT_CORE_LIB pointing to a missing file returns None
    monkeypatch.setenv("GHIDRA_SWIFT_CORE_LIB", str(tmp_path / "missing.so"))
    assert swift_demangler.swift_core_lib_path() is None

    # 2. Sibling ../lib/swift/linux/libswiftCore.so of GHIDRA_SWIFT_DEMANGLER
    monkeypatch.delenv("GHIDRA_SWIFT_CORE_LIB", raising=False)
    swift_bin = tmp_path / "opt" / "swift" / "usr" / "bin" / "swift-demangle"
    swift_bin.parent.mkdir(parents=True)
    swift_bin.write_text("#!/bin/sh\ncat\n", encoding="utf-8")
    swift_bin.chmod(0o755)
    sibling_lib = tmp_path / "opt" / "swift" / "usr" / "lib" / "swift" / "linux" / "libswiftCore.so"
    sibling_lib.parent.mkdir(parents=True)
    sibling_lib.write_bytes(b"ELF")
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(swift_bin))
    assert swift_demangler.swift_core_lib_path() == str(sibling_lib)

    # 3. Default /opt/swift/usr/lib/swift/linux/libswiftCore.so when env vars are unset
    monkeypatch.delenv("GHIDRA_SWIFT_DEMANGLER", raising=False)
    monkeypatch.setattr(swift_demangler.shutil, "which", lambda _name: None)
    default_lib = tmp_path / "default" / "libswiftCore.so"
    default_lib.parent.mkdir(parents=True)
    default_lib.write_bytes(b"ELF")
    monkeypatch.setattr(swift_demangler, "_DEFAULT_SWIFT_CORE_LIB_PATHS", (str(default_lib),))
    assert swift_demangler.swift_core_lib_path() == str(default_lib)


def test_ctypes_native_fast_path_demangles_and_frees_without_subprocess(
    monkeypatch, tmp_path
) -> None:
    lib_file = tmp_path / "libswiftCore.so"
    lib_file.write_bytes(b"fake-so")
    monkeypatch.setenv("GHIDRA_SWIFT_CORE_LIB", str(lib_file))
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(tmp_path / "missing-bin"))

    allocated: dict[int, ctypes.Array[ctypes.c_char]] = {}
    freed: list[int] = []
    calls: list[tuple[bytes, int, object, object, int]] = []

    class _FakeSwiftDemangleFn:
        argtypes = None
        restype = None

        def __call__(self, mangled, length, out_buf, out_size, flags):
            calls.append((mangled, length, out_buf, out_size, flags))
            assert out_buf is None and out_size is None and flags == 0
            text = mangled.decode("utf-8")
            assert length == len(mangled)
            if text.startswith("$s") or text.startswith("_$s"):
                buf = ctypes.create_string_buffer(f"SwiftDemangled({text})".encode("utf-8"))
                addr = ctypes.addressof(buf)
                allocated[addr] = buf
                return addr
            if text == "unchanged":
                buf = ctypes.create_string_buffer(b"unchanged")
                addr = ctypes.addressof(buf)
                allocated[addr] = buf
                return addr
            return 0  # NULL -> not a Swift symbol

    class _FakeFreeFn:
        argtypes = None
        restype = None

        def __call__(self, ptr):
            assert ptr in allocated, f"double-free or unknown ptr: {ptr}"
            freed.append(ptr)
            del allocated[ptr]

    fake_demangle_fn = _FakeSwiftDemangleFn()
    fake_free_fn = _FakeFreeFn()

    class _FakeSwiftCoreCDLL:
        swift_demangle = fake_demangle_fn

    class _FakeLibcCDLL:
        free = fake_free_fn

    def fake_cdll(name):
        if name is None:
            return _FakeLibcCDLL()
        assert name == str(lib_file)
        return _FakeSwiftCoreCDLL()

    def forbid_subprocess(*_args, **_kwargs):
        raise AssertionError("subprocess.run must not be called when ctypes fast path is active")

    monkeypatch.setattr(ctypes, "CDLL", fake_cdll)
    monkeypatch.setattr(swift_demangler.subprocess, "run", forbid_subprocess)
    swift_demangler._reset_native_cache()

    assert swift_demangler.native_demangler_available() is True
    assert swift_demangler.demangler_available() is True
    assert fake_demangle_fn.restype is ctypes.c_void_p
    assert fake_free_fn.argtypes == [ctypes.c_void_p]
    assert fake_free_fn.restype is None

    results = swift_demangler.demangle_many(
        ["  ", "$s4Main3fooyyF", "plain_c_sym", "unchanged", "bad\nname", " _$s4Main3baryyF "]
    )
    assert results[0]["error"] and results[0]["demangled"] is None
    assert results[1] == {
        "mangled": "$s4Main3fooyyF",
        "demangled": "SwiftDemangled($s4Main3fooyyF)",
        "error": None,
    }
    assert results[2]["error"] and results[2]["demangled"] is None
    assert results[3]["error"] and results[3]["demangled"] is None
    assert results[4]["error"] and results[4]["demangled"] is None
    assert results[5] == {
        "mangled": " _$s4Main3baryyF ",
        "demangled": "SwiftDemangled(_$s4Main3baryyF)",
        "error": None,
    }

    assert swift_demangler.demangle_one("$s4Main3fooyyF") == "SwiftDemangled($s4Main3fooyyF)"
    assert swift_demangler.demangle_one("plain_c_sym") is None
    assert swift_demangler.demangle_one("bad\nname") is None
    # Every allocated buffer was freed via libc.free
    assert allocated == {}
    assert len(freed) == 4


def test_ctypes_load_failure_falls_back_cleanly_to_subprocess(monkeypatch, tmp_path) -> None:
    lib_file = tmp_path / "libswiftCore.so"
    lib_file.write_bytes(b"corrupt")
    script = tmp_path / "swift-demangle"
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "for line in sys.stdin.read().splitlines():\n"
        "    print(f'subproc:{line}' if line.startswith('$s') else line)\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv("GHIDRA_SWIFT_CORE_LIB", str(lib_file))
    monkeypatch.setenv("GHIDRA_SWIFT_DEMANGLER", str(script))

    def failing_cdll(_name):
        raise OSError("cannot open shared object file")

    monkeypatch.setattr(ctypes, "CDLL", failing_cdll)
    swift_demangler._reset_native_cache()

    assert swift_demangler.native_demangler_available() is False
    assert swift_demangler.demangler_available() is True

    results = swift_demangler.demangle_many(["$s1a", "not_swift"])
    assert results == [
        {"mangled": "$s1a", "demangled": "subproc:$s1a", "error": None},
        {"mangled": "not_swift", "demangled": None, "error": "不是可识别的 Swift 重整名"},
    ]
    assert swift_demangler.demangle_one("$s1a") == "subproc:$s1a"
    assert swift_demangler.demangle_one("not_swift") is None
