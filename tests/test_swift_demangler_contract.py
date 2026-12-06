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
