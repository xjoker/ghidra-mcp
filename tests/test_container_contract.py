import importlib.util
import re
import subprocess
from pathlib import Path
from types import ModuleType

import pytest


ROOT = Path(__file__).parents[1]
UV_REQUIREMENTS = "tools/uv-requirements.txt"
UV_HASHED_INSTALL = f"--require-hashes -r {UV_REQUIREMENTS}"


def _publish_jobs() -> tuple[str, str, str]:
    workflow = (ROOT / ".github/workflows/publish-container.yml").read_text(encoding="utf-8")
    head, jobs = workflow.split("\njobs:\n", 1)
    test_job, rest = jobs.split("\n  build-amd64:\n", 1)
    build_jobs, publish_job = rest.split("\n  publish:\n", 1)
    build_jobs = "  build-amd64:\n" + build_jobs
    assert "\n  test:\n" in test_job
    assert "\n  build-arm64:\n" in build_jobs
    return test_job, build_jobs, publish_job


def test_container_is_pinned_multi_stage_non_root_and_health_checked() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert dockerfile.count("FROM ") >= 4
    assert dockerfile.count("FROM ubuntu:24.04@sha256:") == 3
    assert dockerfile.count("DEBIAN_FRONTEND=noninteractive") == 4
    assert "python3 -m venv /opt/build-venv" in dockerfile
    assert "apt-get install -y --no-install-recommends" in dockerfile and "python3" in dockerfile
    assert "GHIDRA_SHA256=" in dockerfile
    assert "--retry 5 --retry-all-errors --retry-max-time 300" in dockerfile
    assert "--continue-at -" in dockerfile
    assert "--retries 5 --timeout 60" in dockerfile
    assert "sha256sum -c" in dockerfile
    assert "USER ghidra-mcp" in dockerfile
    assert "JAVA_HOME_OVERRIDE=/usr/lib/jvm/java-25-openjdk-${TARGETARCH}" in dockerfile
    assert "TZ=UTC" in dockerfile
    assert "HEALTHCHECK" in dockerfile and "/health" in dockerfile
    assert 'os.environ.get(\\"GHIDRA_MCP_PORT\\", \\"8765\\")' in dockerfile
    assert "VOLUME" in dockerfile and "/data/projects" in dockerfile
    assert "COPY --from=" in dockerfile
    assert "COPY LICENSE NOTICE /app/" in dockerfile
    assert f"COPY {UV_REQUIREMENTS} ./{UV_REQUIREMENTS}" in dockerfile
    assert UV_HASHED_INSTALL in dockerfile
    assert "uv==" not in dockerfile


def test_container_ships_pinned_native_swift_demangler_only() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "SWIFT_SHA256=" in dockerfile and "download.swift.org/swift-" in dockerfile
    assert dockerfile.count('echo "$SWIFT_SHA256  /tmp/swift.tar.gz" | sha256sum -c -') == 2
    assert "ADD --checksum" not in dockerfile
    assert "usr/bin/swift-demangle" in dockerfile
    assert "usr/lib/swift/linux/libswiftCore.so" in dockerfile
    # One official toolchain per architecture, each with its own sha256, picked by TARGETARCH.
    assert "FROM swift-${TARGETARCH} AS swift" in dockerfile
    amd64 = re.search(r"AS swift-amd64\n(.*?)(?=^FROM )", dockerfile, re.M | re.S)
    arm64 = re.search(r"AS swift-arm64\n(.*?)(?=^FROM )", dockerfile, re.M | re.S)
    assert amd64 is not None and arm64 is not None
    assert "/ubuntu2404/" in amd64.group(1) and "-ubuntu24.04.tar.gz" in amd64.group(1)
    assert "/ubuntu2404-aarch64/" in arm64.group(1)
    assert "-ubuntu24.04-aarch64.tar.gz" in arm64.group(1)
    sha_pins = re.findall(r"^ARG SWIFT_SHA256=([0-9a-f]{64})$", dockerfile, re.M)
    assert len(sha_pins) == 2 and sha_pins[0] != sha_pins[1]
    assert "COPY --from=swift /opt/swift /opt/swift" in dockerfile
    assert "GHIDRA_SWIFT_DEMANGLER=/opt/swift/usr/bin/swift-demangle" in dockerfile


def test_container_patches_swift_native_demangler_for_batch_preload() -> None:
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    patch = Path(
        "docker/ghidra-patch/ghidra/app/util/demangler/swift/SwiftNativeDemangler.java"
    ).read_text(encoding="utf-8")
    assert "FROM ghidra AS ghidra-patch" in dockerfile
    assert "javac --release 21" in dockerfile
    assert (
        "COPY --from=ghidra-patch /opt/ghidra-patch/ghidra-mcp-patch.jar /opt/ghidra/Ghidra/patch/"
        in dockerfile
    )
    for api in (
        "public static void preload(",
        "public static void forget(",
        "public static long[] stats(",
    ):
        assert api in patch


def test_container_context_excludes_repository_and_local_secrets() -> None:
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()

    assert ".git" in ignored
    assert ".env" in ignored
    assert ".ci-venv" in ignored
    assert ".ci-fixtures" in ignored
    assert "tests/fixtures/generated" in ignored


def test_release_tag_publishes_pinned_multi_arch_image_to_ghcr() -> None:
    workflow = (ROOT / ".github/workflows/publish-container.yml").read_text(encoding="utf-8")

    assert 'tags: ["v[0-9]*"]' in workflow
    assert "branches:" not in workflow
    assert "pull_request" not in workflow
    assert '"$GITHUB_REF_NAME" != "v$VERSION"' in workflow
    assert "workflow_dispatch" not in workflow
    assert "packages: write" in workflow
    assert "ghcr.io/${{ github.repository }}" in workflow
    assert workflow.count("platforms: linux/amd64\n") == 1
    assert workflow.count("platforms: linux/arm64\n") == 1
    assert "linux/amd64,linux/arm64" not in workflow
    assert workflow.count("no-cache: true") == 2
    assert workflow.count("push-by-digest=true,name-canonical=true,push=true") == 2
    assert "runs-on: ubuntu-24.04-arm" in workflow
    assert "qemu" not in workflow.lower()
    assert "Create commit candidate manifest" in workflow
    assert "docker buildx imagetools create" in workflow
    assert "pytest -m 'not integration'" in workflow
    assert "ruff check ." in workflow
    assert "EXPECTED_SCHEMA=" in workflow
    assert "tests/fixtures/src/symbolic.c" in workflow
    assert "tests/integration/test_container_mcp.py" in workflow
    assert "GIT_COMMIT=${{ github.sha }}" in workflow
    assert "VERSION=${{ steps.version.outputs.value }}" in workflow
    assert '"${IMAGE_NAME}:sha-${{ github.sha }}"' in workflow
    assert "Refuse to overwrite a released version" in workflow
    assert "docker manifest inspect" in workflow
    assert "manifest unknown|not found" in workflow
    assert "Could not prove that the version tag is unused" in workflow
    assert "Promote verified digest" in workflow
    assert '"${IMAGE_NAME}:${{ steps.version.outputs.value }}"' in workflow
    assert '"${IMAGE_NAME}:latest"' in workflow
    assert '"${IMAGE_NAME}@${{ steps.image.outputs.digest }}"' in workflow
    assert workflow.count("provenance: true") == 2
    assert workflow.count("sbom: true") == 2
    assert 'data == {"status": "ok"' in workflow
    assert '"schema_version": sys.argv[3]' in workflow
    assert "if: always()" in workflow
    assert "@11d5960a326750d5838078e36cf38b85af677262" in workflow
    assert "@8d2750c68a42422c14e847fe6c8ac0403b4cbd6f" in workflow
    assert "@c94ce9fb468520275223c153574b00df6fe4bcc9" in workflow
    assert "@10e90e3645eae34f1e60eeb005ba3a3d33f178e8" in workflow
    assert 'docker build --platform "${{ matrix.platform }}"' in workflow


def test_pull_request_ci_runs_tests_and_lint_without_secrets() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    assert "pull_request:" in workflow
    assert "pull_request_target" not in workflow
    assert "branches: [main]" in workflow
    assert "contents: read" in workflow
    assert "write" not in workflow
    assert "secrets." not in workflow
    assert "persist-credentials: false" in workflow
    assert '["3.11", "3.12", "3.13"]' in workflow
    assert UV_HASHED_INSTALL in workflow
    assert "uv==" not in workflow
    assert "uv sync --locked --extra dev" in workflow
    assert "pytest -m 'not integration'" in workflow
    assert "ruff check ." in workflow
    assert "@11d5960a326750d5838078e36cf38b85af677262" in workflow


def test_uv_is_pinned_by_version_and_hash() -> None:
    lines = (ROOT / UV_REQUIREMENTS).read_text(encoding="utf-8").splitlines()
    entries = [line for line in lines if line and not line.startswith("#")]

    match = re.fullmatch(r"uv==(\d+)\.(\d+)\.(\d+) \\", entries[0])
    assert match is not None
    # 0.13.1 is the pinned release; older 0.12.x/0.11.x releases carry advisories.
    assert tuple(int(part) for part in match.groups()) >= (0, 13, 1)
    hashes = entries[1:]
    assert len(hashes) >= 2
    for index, line in enumerate(hashes):
        suffix = "" if index == len(hashes) - 1 else " \\"
        assert re.fullmatch(r"    --hash=sha256:[0-9a-f]{64}" + re.escape(suffix), line), line
    assert len(set(hashes)) == len(hashes)


def test_publish_workflow_is_serialized_and_gated_before_registry_login() -> None:
    workflow = (ROOT / ".github/workflows/publish-container.yml").read_text(encoding="utf-8")
    test_job, build_jobs, publish_job = _publish_jobs()

    assert "concurrency:\n  group: publish-container\n  cancel-in-progress: false\n" in workflow
    assert "\npermissions: {}\n" in workflow
    assert workflow.count("persist-credentials: false") == workflow.count("actions/checkout@")

    assert "fetch-depth: 0" in test_job
    assert '"$GITHUB_REF_NAME" != "v$VERSION"' in test_job
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main' in test_job
    assert test_job.index("git merge-base --is-ancestor") < test_job.index(UV_HASHED_INSTALL)
    assert "Log in to GHCR" not in test_job
    assert "secrets." not in test_job
    assert "packages:" not in test_job
    assert "    permissions:\n      contents: read\n    outputs:" in test_job
    assert "pytest -m 'not integration'" in test_job
    assert "ruff check ." in test_job
    assert "tests/integration/test_container_mcp.py" in test_job
    assert "if: always()" in test_job

    assert "    needs: [test, build-amd64, build-arm64]\n" in publish_job
    assert "      contents: read\n      packages: write\n" in publish_job
    assert "Log in to GHCR" in publish_job
    # The test job matrix runs on a native runner per architecture.
    assert "runs-on: ${{ matrix.runner }}" in test_job
    assert "platform: linux/amd64\n            runner: ubuntu-latest" in test_job
    assert "platform: linux/arm64\n            runner: ubuntu-24.04-arm" in test_job
    # Each build job: needs only the unprivileged test job, writes packages, no project code.
    for arch in ("amd64", "arm64"):
        build = build_jobs.split(f"  build-{arch}:\n", 1)[1].split("\n  build-", 1)[0]
        assert "    needs: test\n" in build
        assert "      contents: read\n      packages: write\n" in build
        assert f"platforms: linux/{arch}\n" in build
        for third_party in ("pytest", "uv ", ".ci-venv", "pip install", "pipx", "npx"):
            assert third_party not in build
    assert "needs.test.outputs.version" in publish_job
    # Whole-text backstop; the step-level allowlist and the version check behavior
    # live in tests/test_publish_workflow_behavior.py.
    for third_party in ("pytest", "uv ", "uv\n", ".ci-venv", "pip install", "pipx", "npx"):
        assert third_party not in publish_job
    assert "continue-on-error" not in workflow


RUNTIME_PINS = {"openjdk-25-jre-headless", "python3.12", "python3.12-venv"}
STAGES = [
    "ghidra",
    "ghidra-patch",
    "natives-amd64",
    "natives-arm64",
    "natives",
    "swift-amd64",
    "swift-arm64",
    "swift",
    "wheels",
    "runtime",
]


def _apt_installs_by_stage() -> dict[str, list[str]]:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    stages = re.findall(r"^FROM \S+ AS ([\w-]+)$\n(.*?)(?=^FROM |\Z)", dockerfile, re.M | re.S)
    assert [name for name, _ in stages] == STAGES
    installs: dict[str, list[str]] = {}
    for name, body in stages:
        lines = re.findall(r"apt-get install ([^\n]*?) \\\n", body)
        assert len(lines) == body.count("apt-get install"), name
        if not lines:
            # swift only unpacks a release archive that ADD fetched and verified.
            continue
        assert len(lines) == 1, name
        options, _, packages = lines[0].partition("--no-install-recommends ")
        assert options == "-y ", name
        installs[name] = packages.split()
    assert set(installs) == {"ghidra", "ghidra-patch", "natives-arm64", "wheels", "runtime"}
    return installs


def test_build_stage_apt_packages_are_not_pinned() -> None:
    installs = _apt_installs_by_stage()

    assert installs["ghidra"] == ["ca-certificates", "curl", "unzip"]
    assert installs["ghidra-patch"] == ["openjdk-25-jdk-headless"]
    assert installs["natives-arm64"] == [
        "ca-certificates",
        "g++",
        "make",
        "openjdk-25-jdk-headless",
    ]
    assert installs["wheels"] == ["ca-certificates", "python3", "python3-venv"]


def test_runtime_pins_only_the_executed_packages_to_exact_versions() -> None:
    pins: dict[str, str] = {}
    unpinned: list[str] = []
    for package in _apt_installs_by_stage()["runtime"]:
        match = re.fullmatch(r"([a-z0-9][a-z0-9.+-]*)=([0-9][A-Za-z0-9.+~:-]*)", package)
        if match is None:
            assert "=" not in package, package
            unpinned.append(package)
        else:
            pins[match.group(1)] = match.group(2)

    assert set(pins) == RUNTIME_PINS
    assert pins["python3.12"] == pins["python3.12-venv"]
    assert pins["python3.12"].startswith("3.12.")
    assert pins["openjdk-25-jre-headless"].startswith("25.")
    assert sorted(unpinned) == ["ca-certificates", "python3", "python3-venv"]


def _apt_pin_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_apt_pins", ROOT / "scripts/check_apt_pins.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_apt_pin_check_reads_the_runtime_stage_of_the_dockerfile() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    base, pins = _apt_pin_script().runtime_pins(dockerfile)

    runtime_from = re.search(r"^FROM (\S+) AS runtime$", dockerfile, re.M)
    assert runtime_from is not None and base == runtime_from.group(1)
    assert re.fullmatch(r"ubuntu:24\.04@sha256:[0-9a-f]{64}", base)
    assert set(pins) == RUNTIME_PINS
    for name, version in pins.items():
        assert f"{name}={version}" in _apt_installs_by_stage()["runtime"]


def test_apt_pin_check_only_simulates_the_install_in_the_pinned_base(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _apt_pin_script()
    base, pins = script.runtime_pins((ROOT / "Dockerfile").read_text(encoding="utf-8"))
    calls: list[list[str]] = []
    installed = {name: version for name, version in pins.items()}

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        stdout = "".join(
            f"Inst {name} ({version} Ubuntu:24.04/noble-updates [amd64])\n"
            for name, version in installed.items()
        )
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr(script.subprocess, "run", fake_run)
    script.main([])
    out = capsys.readouterr().out
    assert "all 3 runtime pins are installable on linux/amd64" in out
    assert "all 3 runtime pins are installable on linux/arm64" in out

    # Every published platform is checked, each in the pinned base image.
    assert [argv[argv.index("--platform") + 1] for argv in calls] == [
        "linux/amd64",
        "linux/arm64",
    ]
    for argv in calls:
        assert argv[:4] == ["docker", "run", "--rm", "--pull=missing"]
        assert argv[4:6] == ["--platform", argv[5]]
        assert argv[6] == base
        assert argv[7:9] == ["sh", "-ec"]
        assert re.fullmatch(
            r"apt-get update -qq && apt-get install -y --dry-run --no-install-recommends \"\$@\"",
            argv[9],
        )
        assert argv[11:] == [f"{name}={version}" for name, version in pins.items()]

    calls.clear()
    script.main(["--platform", "linux/arm64"])
    assert [argv[5] for argv in calls] == ["linux/arm64"]

    # A different resolved version (apt would install something else) is a failure.
    installed["python3.12"] = "3.12.3-1ubuntu0.99"
    with pytest.raises(SystemExit, match="would not install these exact versions on linux/amd64"):
        script.main([])


def test_apt_pin_check_workflow_is_scheduled_and_read_only() -> None:
    workflow = (ROOT / ".github/workflows/apt-pin-check.yml").read_text(encoding="utf-8")

    assert "  schedule:\n    - cron: " in workflow
    assert "  workflow_dispatch:\n" in workflow
    assert "\npermissions:\n  contents: read\n\n" in workflow
    assert ": write" not in workflow and "write-all" not in workflow
    assert "secrets." not in workflow
    assert "pull_request" not in workflow
    assert workflow.count("uses: ") == workflow.count("actions/checkout@") == 1
    assert "actions/checkout@11d5960a326750d5838078e36cf38b85af677262" in workflow
    assert "persist-credentials: false" in workflow
    assert re.search(r"^    timeout-minutes: (\d+)$", workflow, re.M)
    assert (
        'run: python3 scripts/check_apt_pins.py --platform "${{ matrix.platform }}"\n' in workflow
    )
    assert "platform: linux/amd64\n            runner: ubuntu-latest" in workflow
    assert "platform: linux/arm64\n            runner: ubuntu-24.04-arm" in workflow


def test_container_build_workflow_builds_both_architectures_natively_without_secrets() -> None:
    workflow = (ROOT / ".github/workflows/container-build.yml").read_text(encoding="utf-8")

    assert "  pull_request:\n    paths:\n      - Dockerfile\n" in workflow
    assert "      - docker/**\n" in workflow
    assert "  push:\n    branches: [main]\n" in workflow
    assert "pull_request_target" not in workflow
    assert "\npermissions:\n  contents: read\n" in workflow
    assert ": write" not in workflow and "write-all" not in workflow
    assert "secrets." not in workflow
    assert "docker/login-action" not in workflow
    assert "continue-on-error" not in workflow
    assert workflow.count("uses: ") == workflow.count("actions/checkout@") == 1
    assert "actions/checkout@11d5960a326750d5838078e36cf38b85af677262" in workflow
    assert "persist-credentials: false" in workflow
    assert "platform: linux/amd64\n            runner: ubuntu-latest" in workflow
    assert "platform: linux/arm64\n            runner: ubuntu-24.04-arm" in workflow
    assert "runs-on: ${{ matrix.runner }}" in workflow
    assert 'docker build --platform "${{ matrix.platform }}"' in workflow
    assert UV_HASHED_INSTALL in workflow
    assert "tests/integration/test_container_mcp.py" in workflow
    assert "qemu" not in workflow.lower()
    assert re.search(r"^    timeout-minutes: (\d+)$", workflow, re.M)


def test_container_compiles_arm64_ghidra_natives_from_pinned_sources_only_on_arm64() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "FROM natives-${TARGETARCH} AS natives" in dockerfile
    assert "COPY --from=natives /natives/ /opt/ghidra/" in dockerfile
    amd64 = re.search(r"AS natives-amd64\n(.*?)(?=^FROM )", dockerfile, re.M | re.S)
    arm64 = re.search(r"AS natives-arm64\n(.*?)(?=^FROM )", dockerfile, re.M | re.S)
    assert amd64 is not None and arm64 is not None
    # amd64 keeps the binaries Ghidra ships: its natives stage installs and builds nothing.
    assert "apt-get" not in amd64.group(1) and "gradlew" not in amd64.group(1)
    body = arm64.group(1)
    # The Gradle distribution is pinned by the wrapper's own checksum property.
    assert re.search(r"^ARG GRADLE_SHA256=[0-9a-f]{64}$", body, re.M)
    assert "distributionSha256Sum=%s" in body and '"$GRADLE_SHA256"' in body
    for module in (
        "Ghidra/Features/Decompiler",
        "Ghidra/Features/FileFormats",
        "GPL/DemanglerGnu",
    ):
        assert module in body
    assert "gradlew --no-daemon -p . buildNatives" in body
    assert "build/os/linux_arm_64" in body
    # A build that produced a wrong-architecture or missing binary fails the image build.
    for binary in ("decompile", "sleigh", "lzfse", "demangler_gnu_v2_41"):
        assert f"/os/linux_arm_64/{binary}" in body
    assert "Machine:.*AArch64" in body
