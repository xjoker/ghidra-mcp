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
