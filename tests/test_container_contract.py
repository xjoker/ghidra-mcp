from pathlib import Path


ROOT = Path(__file__).parents[1]


def test_container_is_pinned_multi_stage_non_root_and_health_checked() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert dockerfile.count("FROM ") >= 4
    assert dockerfile.count("FROM ubuntu:24.04@sha256:") == 4
    assert dockerfile.count("DEBIAN_FRONTEND=noninteractive") == 4
    assert "python3 -m venv /opt/build-venv" in dockerfile
    assert "apt-get install -y --no-install-recommends" in dockerfile and "python3" in dockerfile
    assert "GHIDRA_SHA256=" in dockerfile
    assert "--retry 5 --retry-all-errors --retry-max-time 300" in dockerfile
    assert "--continue-at -" in dockerfile
    assert "--retries 5 --timeout 60" in dockerfile
    assert "sha256sum -c" in dockerfile
    assert "USER ghidra-mcp" in dockerfile
    assert "JAVA_HOME_OVERRIDE=/usr/lib/jvm/java-25-openjdk-amd64" in dockerfile
    assert "TZ=UTC" in dockerfile
    assert "HEALTHCHECK" in dockerfile and "/health" in dockerfile
    assert 'os.environ.get(\\"GHIDRA_MCP_PORT\\", \\"8765\\")' in dockerfile
    assert "VOLUME" in dockerfile and "/data/projects" in dockerfile
    assert "COPY --from=" in dockerfile
    assert "COPY LICENSE NOTICE /app/" in dockerfile


def test_container_ships_pinned_native_swift_demangler_only() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "SWIFT_SHA256=" in dockerfile and "download.swift.org/swift-" in dockerfile
    assert "ADD --checksum=sha256:${SWIFT_SHA256} ${SWIFT_URL}" in dockerfile
    assert "usr/bin/swift-demangle" in dockerfile
    assert "usr/lib/swift/linux/libswiftCore.so" in dockerfile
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


def test_main_push_publishes_pinned_linux_amd64_image_to_ghcr() -> None:
    workflow = (ROOT / ".github/workflows/publish-container.yml").read_text(encoding="utf-8")

    assert "branches: [main]" in workflow
    assert "workflow_dispatch" not in workflow
    assert "packages: write" in workflow
    assert "ghcr.io/${{ github.repository }}" in workflow
    assert "platforms: linux/amd64" in workflow
    assert "no-cache: true" in workflow
    assert "push: true" in workflow
    assert "pytest -m 'not integration'" in workflow
    assert "ruff check ." in workflow
    assert "EXPECTED_SCHEMA=" in workflow
    assert "tests/fixtures/src/symbolic.c" in workflow
    assert "tests/integration/test_container_mcp.py" in workflow
    assert "GIT_COMMIT=${{ github.sha }}" in workflow
    assert "VERSION=${{ steps.version.outputs.value }}" in workflow
    assert "${{ env.IMAGE_NAME }}:sha-${{ github.sha }}" in workflow
    assert "Refuse to overwrite a released version" in workflow
    assert "docker manifest inspect" in workflow
    assert "manifest unknown|not found" in workflow
    assert "Could not prove that the version tag is unused" in workflow
    assert "Promote verified digest" in workflow
    assert '"${IMAGE_NAME}:${{ steps.version.outputs.value }}"' in workflow
    assert '"${IMAGE_NAME}:latest"' in workflow
    assert '"${IMAGE_NAME}@${{ steps.image.outputs.digest }}"' in workflow
    assert "provenance: true" in workflow
    assert "sbom: true" in workflow
    assert 'data == {"status": "ok"' in workflow
    assert '"schema_version": sys.argv[3]' in workflow
    assert "if: always()" in workflow
    assert "@11d5960a326750d5838078e36cf38b85af677262" in workflow
    assert "@8d2750c68a42422c14e847fe6c8ac0403b4cbd6f" in workflow
    assert "@c94ce9fb468520275223c153574b00df6fe4bcc9" in workflow
    assert "@10e90e3645eae34f1e60eeb005ba3a3d33f178e8" in workflow
