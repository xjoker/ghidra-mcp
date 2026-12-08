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
