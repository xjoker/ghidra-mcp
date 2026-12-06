#!/bin/sh
# 在服务器上量 ghidra-mcp 的原生分析耗时。用法见 scripts/bench/README.md。
#   scripts/bench/run.sh <IPA 或 Mach-O> [--full] [--image IMG] [--cpus N] [--memory 16g]
#                        [--arch arm64] [--member <IPA 内路径>]
set -eu

usage() { sed -n '2,4p' "$0" >&2; exit 2; }
[ $# -ge 1 ] || usage
input=$1; shift
[ -f "$input" ] || { echo "找不到输入文件：$input" >&2; exit 2; }
image=ghidra-mcp:bench cpus=$(getconf _NPROCESSORS_ONLN) memory=16g full=0 extra=""
while [ $# -gt 0 ]; do
  case $1 in
    --full) full=1 ;;
    --image) image=$2; shift ;;
    --cpus) cpus=$2; shift ;;
    --memory) memory=$2; shift ;;
    --arch|--member) extra="$extra $1 $2"; shift ;;
    *) usage ;;
  esac
  shift
done

kit=$(cd "$(dirname "$0")" && pwd)
input=$(cd "$(dirname "$input")" && pwd)/$(basename "$input")
out=$PWD/bench-results/$(date -u +%Y%m%dT%H%M%SZ)-$(basename "$input")
mkdir -p "$out" && chmod 777 "$out"

{
  echo "date_utc: $(date -u +%FT%TZ)"
  echo "host: $(uname -srm)"
  echo "cpus_host: $(getconf _NPROCESSORS_ONLN)  cpus_container: $cpus  memory_container: $memory"
  grep -m1 'model name' /proc/cpuinfo 2>/dev/null || true
  grep -m1 MemTotal /proc/meminfo 2>/dev/null || true
  echo "docker: $(docker version --format '{{.Server.Version}} {{.Server.Arch}}' 2>/dev/null)"
  echo "image: $image $(docker image inspect --format '{{.Id}} {{.Architecture}}' "$image")"
  echo "input: $(basename "$input") $(wc -c < "$input") bytes"
} > "$out/host.txt"
cat "$out/host.txt"

run() {
  docker run --rm --cpus "$cpus" --memory "$memory" \
    -v "$input:/bench/input:ro" -v "$kit:/bench/kit:ro" -v "$out:/bench/out" \
    --entrypoint /opt/venv/bin/python "$image" \
    -I /bench/kit/analysis_bench.py /bench/input /bench/out --profile "$1" --label "$(basename "$input").$1" $extra \
    2>&1 | tee "$out/$1.log" | grep -v '^INFO' | tail -n 3
}

run fast
[ "$full" -eq 1 ] && run full
echo "结果目录：$out"
