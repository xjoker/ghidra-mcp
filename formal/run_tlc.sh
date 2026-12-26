#!/usr/bin/env sh
# Run TLC model checker on ghidra-mcp's TLA+ specifications.
# Reproducible pinned version: tla2tools v1.8.0.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TLA_DIR="$REPO_ROOT/formal/tla"
TLA_VERSION="${GHIDRA_MCP_TLA_VERSION:-1.8.0}"
TLA_JAR="${TLA2TOOLS_JAR:-$HOME/.cache/tla2tools/tla2tools-${TLA_VERSION}.jar}"

if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
    JAVA_BIN="$JAVA_HOME/bin/java"
elif [ -x "/Library/Java/JavaVirtualMachines/zulu-21.jdk/Contents/Home/bin/java" ]; then
    JAVA_BIN="/Library/Java/JavaVirtualMachines/zulu-21.jdk/Contents/Home/bin/java"
elif command -v java >/dev/null 2>&1; then
    JAVA_BIN="$(command -v java)"
else
    echo "ERROR: Java runtime not found. Set JAVA_HOME to JDK 17+ or install Java." >&2
    exit 2
fi

if [ ! -s "$TLA_JAR" ]; then
    echo "ERROR: tla2tools jar not found at $TLA_JAR" >&2
    echo "Download pinned release:" >&2
    echo "  mkdir -p \"\$(dirname \"$TLA_JAR\")\" && curl -fsSL -o \"$TLA_JAR\" https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar" >&2
    exit 2
fi

run_model() {
    name="$1"
    cfg="${2:-$TLA_DIR/${name}.cfg}"
    tla="$TLA_DIR/${name}.tla"
    meta_dir="$(mktemp -d "${TMPDIR:-/tmp}/tlc_${name}.XXXXXX")"
    trap 'rm -rf "$meta_dir"' EXIT
    echo "=== TLC: ${name} (${cfg}) ==="
    "$JAVA_BIN" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC \
        -workers auto \
        -metadir "$meta_dir" \
        -config "$cfg" \
        "$tla"
    rm -rf "$meta_dir"
    trap - EXIT
}

if [ "$#" -gt 0 ]; then
    for model in "$@"; do
        run_model "$model"
    done
else
    run_model "ProgramLocksExecutor"
    run_model "PatchJournalDecompileCache"
fi
