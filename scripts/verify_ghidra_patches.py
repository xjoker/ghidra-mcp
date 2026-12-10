#!/usr/bin/env python3
"""Verify governance invariants for `docker/ghidra-patch/`.

Checks:
1. Every `.java` file under `docker/ghidra-patch/` is either an additive helper
   under `ghidra/mcp/` (listed in `patches.toml`'s `additive_helpers`) or an
   upstream override explicitly registered in `patches.toml`'s `[[overrides]]`.
2. Every registered override has required metadata (`target_class`,
   `ghidra_version`, `upstream_jar`, `escape_hatch_prop`, `reason`,
   `upstream_pr_candidate`), matches its Java `package` declaration, and
   declares its documented escape hatch system property and/or patch marker.
3. Optionally, when `--ghidra-dir` is passed, runs `javap -public` against the
   upstream Ghidra jar for each registered override to confirm the target class
   exists and its upstream public constructor/method signatures are present.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATCH_DIR = ROOT / "docker" / "ghidra-patch"
DEFAULT_MANIFEST = DEFAULT_PATCH_DIR / "patches.toml"
ADDITIVE_PREFIX = "ghidra/mcp/"

REQUIRED_OVERRIDE_FIELDS = (
    "target_class",
    "ghidra_version",
    "upstream_jar",
    "escape_hatch_prop",
    "reason",
    "upstream_pr_candidate",
)

PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", re.MULTILINE)


def _normalize_rel(path: Path, base: Path) -> str:
    return path.relative_to(base).as_posix()


def _check_javap_signature(
    *,
    ghidra_dir: Path,
    upstream_jar: str,
    target_class: str,
    java_source: str,
) -> list[str]:
    errors: list[str] = []
    jar_path = ghidra_dir / upstream_jar
    if not jar_path.is_file():
        errors.append(
            f"override {target_class}: upstream jar not found at {jar_path}"
        )
        return errors

    javap_bin = shutil.which("javap")
    if javap_bin is None:
        errors.append(
            f"override {target_class}: `javap` binary not found in PATH for --ghidra-dir check"
        )
        return errors

    proc = subprocess.run(
        [javap_bin, "-public", "-cp", str(jar_path), target_class],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        errors.append(
            f"override {target_class}: javap failed against {jar_path}: {detail}"
        )
        return errors

    # Verify every public method name declared in the upstream class still appears
    # in the override Java source (prevents accidental method removal on upgrades).
    simple_name = target_class.rsplit(".", 1)[-1]
    method_re = re.compile(r"\bpublic\s+(?:static\s+)?(?:synchronized\s+)?(?:final\s+)?[\w<>\[\]., ?]+\s+(\w+)\s*\(")
    upstream_methods: set[str] = set()
    for line in proc.stdout.splitlines():
        match = method_re.search(line)
        if match:
            name = match.group(1)
            if name != simple_name:
                upstream_methods.add(name)

    missing = sorted(
        name for name in upstream_methods if not re.search(rf"\b{re.escape(name)}\s*\(", java_source)
    )
    if missing:
        errors.append(
            f"override {target_class}: missing upstream public method(s) in source: {', '.join(missing)}"
        )
    return errors


def verify_patches(
    patch_dir: Path = DEFAULT_PATCH_DIR,
    manifest_path: Path | None = None,
    ghidra_dir: Path | None = None,
) -> list[str]:
    """Return a list of governance error messages (empty list means pass)."""

    errors: list[str] = []
    patch_dir = Path(patch_dir)
    manifest_file = Path(manifest_path) if manifest_path is not None else patch_dir / "patches.toml"

    if not patch_dir.is_dir():
        return [f"patch directory does not exist: {patch_dir}"]
    if not manifest_file.is_file():
        return [f"patch manifest does not exist: {manifest_file}"]

    try:
        manifest = tomllib.loads(manifest_file.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        return [f"failed to parse {manifest_file}: {exc}"]

    discovered = sorted(_normalize_rel(p, patch_dir) for p in patch_dir.rglob("*.java"))
    discovered_additive = {rel for rel in discovered if rel.startswith(ADDITIVE_PREFIX)}
    discovered_overrides = {rel for rel in discovered if not rel.startswith(ADDITIVE_PREFIX)}

    # 1. Validate additive_helpers
    raw_helpers = manifest.get("additive_helpers")
    if not isinstance(raw_helpers, list) or not all(isinstance(x, str) for x in raw_helpers):
        errors.append("manifest `additive_helpers` must be a list of relative `.java` paths")
        declared_helpers: set[str] = set()
    else:
        declared_helpers = set(raw_helpers)
        if len(declared_helpers) != len(raw_helpers):
            errors.append("manifest `additive_helpers` contains duplicate entries")
        for rel in sorted(declared_helpers):
            if not rel.startswith(ADDITIVE_PREFIX):
                errors.append(
                    f"additive helper `{rel}` must live under `{ADDITIVE_PREFIX}`"
                )
            elif not (patch_dir / rel).is_file():
                errors.append(f"declared additive helper does not exist on disk: {rel}")

    unlisted_helpers = sorted(discovered_additive - declared_helpers)
    if unlisted_helpers:
        errors.append(
            "unregistered additive helper(s) under ghidra/mcp/ (add to patches.toml): "
            + ", ".join(unlisted_helpers)
        )

    # 2. Validate [[overrides]]
    raw_overrides = manifest.get("overrides")
    if not isinstance(raw_overrides, list):
        errors.append("manifest `[[overrides]]` must be a list of tables")
        raw_overrides = []

    registered_override_sources: set[str] = set()
    for idx, entry in enumerate(raw_overrides):
        if not isinstance(entry, dict):
            errors.append(f"overrides[{idx}] must be a table")
            continue

        missing_fields = [f for f in REQUIRED_OVERRIDE_FIELDS if f not in entry]
        if missing_fields:
            errors.append(
                f"overrides[{idx}] missing required field(s): {', '.join(missing_fields)}"
            )
            continue

        target_class = str(entry["target_class"]).strip()
        if not target_class or "." not in target_class:
            errors.append(f"overrides[{idx}] invalid target_class: {target_class!r}")
            continue

        expected_rel = target_class.replace(".", "/") + ".java"
        declared_source = str(entry.get("source", expected_rel)).strip()
        if declared_source != expected_rel:
            errors.append(
                f"override {target_class}: source `{declared_source}` does not match "
                f"target_class path `{expected_rel}`"
            )

        if declared_source.startswith(ADDITIVE_PREFIX):
            errors.append(
                f"override {target_class}: overrides must not live under `{ADDITIVE_PREFIX}`"
            )
            continue

        if declared_source in registered_override_sources:
            errors.append(f"duplicate override registration for `{declared_source}`")
            continue
        registered_override_sources.add(declared_source)

        java_path = patch_dir / declared_source
        if not java_path.is_file():
            errors.append(f"registered override source not found on disk: {declared_source}")
            continue

        if not str(entry["ghidra_version"]).strip():
            errors.append(f"override {target_class}: ghidra_version must be non-empty")
        if not str(entry["upstream_jar"]).strip():
            errors.append(f"override {target_class}: upstream_jar must be non-empty")
        if not str(entry["reason"]).strip():
            errors.append(f"override {target_class}: reason must be non-empty")
        if not isinstance(entry["upstream_pr_candidate"], bool):
            errors.append(
                f"override {target_class}: upstream_pr_candidate must be a boolean"
            )

        source_text = java_path.read_text(encoding="utf-8")

        # Verify Java package matches target_class
        expected_pkg = target_class.rsplit(".", 1)[0]
        pkg_match = PACKAGE_RE.search(source_text)
        if pkg_match is None or pkg_match.group(1) != expected_pkg:
            found_pkg = pkg_match.group(1) if pkg_match else "<missing>"
            errors.append(
                f"override {target_class}: package declaration `{found_pkg}` "
                f"does not match `{expected_pkg}`"
            )

        # Verify escape hatch property and/or patch marker is present in source
        escape_hatch = str(entry.get("escape_hatch_prop", "")).strip()
        patch_marker = str(entry.get("patch_marker", "")).strip()
        if not escape_hatch and not patch_marker:
            errors.append(
                f"override {target_class}: must specify `escape_hatch_prop` or `patch_marker`"
            )
        if escape_hatch and escape_hatch not in source_text:
            errors.append(
                f"override {target_class}: documented escape_hatch_prop "
                f"`{escape_hatch}` not found in {declared_source}"
            )
        if patch_marker and patch_marker not in source_text:
            errors.append(
                f"override {target_class}: documented patch_marker "
                f"`{patch_marker}` not found in {declared_source}"
            )

        # Optional javap verification against Ghidra installation
        if ghidra_dir is not None:
            errors.extend(
                _check_javap_signature(
                    ghidra_dir=Path(ghidra_dir),
                    upstream_jar=str(entry["upstream_jar"]).strip(),
                    target_class=target_class,
                    java_source=source_text,
                )
            )

    unregistered_overrides = sorted(discovered_overrides - registered_override_sources)
    if unregistered_overrides:
        errors.append(
            "unregistered Ghidra override `.java` file(s) outside ghidra/mcp/ "
            "(register in patches.toml or move to ghidra/mcp/): "
            + ", ".join(unregistered_overrides)
        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Ghidra patch governance manifest against docker/ghidra-patch/."
    )
    parser.add_argument(
        "--patch-dir",
        type=Path,
        default=DEFAULT_PATCH_DIR,
        help="Path to the ghidra-patch directory (default: docker/ghidra-patch)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to patches.toml (default: <patch-dir>/patches.toml)",
    )
    parser.add_argument(
        "--ghidra-dir",
        type=Path,
        default=None,
        help="Optional Ghidra installation directory to run javap signature verification",
    )
    args = parser.parse_args(argv)

    errors = verify_patches(
        patch_dir=args.patch_dir,
        manifest_path=args.manifest,
        ghidra_dir=args.ghidra_dir,
    )
    if errors:
        print("Ghidra patch governance verification FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"Ghidra patch governance verification PASSED ({args.patch_dir}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
