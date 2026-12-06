# ELF shared-library fixtures

These fixtures are generated entirely from source in this repository and contain no third-party binaries:

- `libsymbolic.so` retains symbols and DWARF debug information.
- `libstripped.so` is optimized and stripped of ordinary symbols and debug information while retaining exports.
- `libcontrol_flow.so` uses runtime state loops and function-pointer dispatch to produce indirect control flow similar to control-flow flattening.

Build the fixtures:

```bash
python scripts/build_fixtures.py
```

SHA-256 values produced with Zig 0.16.0 on 2026-07-20:

```text
f87e3005d28ad1751b90b088eaa6f3f73c788fe1f3f605cbc9a210726febdc96  libsymbolic.so
f7f4ef287303b0de81bb0e43723f8bf654d3261e9f1b4c5237f94bd71585c590  libstripped.so
51e50c32193c666dc2ace38935477cd88eea901ab77fc1dfdcd602647677888a  libcontrol_flow.so
```

Run the real Ghidra tests:

```bash
mkdir -p /tmp/ghidra-mcp-java-home
GHIDRA_INSTALL_DIR=/path/to/ghidra \
  _JAVA_OPTIONS=-Duser.home=/tmp/ghidra-mcp-java-home \
  python -m pytest tests/integration/test_real_ghidra.py -q -s
```

The temporary `user.home` prevents tests from modifying the user's Ghidra configuration.

## Android fixtures

- `libprobe.c` and `jni_min.h` (a minimal JNI declaration written from the JNI specification's function table order) are the end-to-end probe for the Android tools. The built libraries are not committed: build them into `tests/fixtures/generated/libprobe-arm64.so` and `libprobe-armv7.so` (the tests that read them skip when they are absent), with Android NDK r30's clang (`-target aarch64-linux-android24` and `armv7a-linux-androideabi24`, `-shared -fPIC -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now`); Zig cannot provide bionic.
- `aapt2-AndroidManifest.bin` is `aapt2 link` output (Android SDK build-tools 35) for `aapt2-AndroidManifest.src.xml`; it is the independent oracle for the binary XML decoder.
