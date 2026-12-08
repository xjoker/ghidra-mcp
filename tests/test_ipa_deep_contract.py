"""Deep IPA facts, class-dump headers, security rules and cross-binary resolution (no JVM)."""

from pathlib import Path
import plistlib
from types import SimpleNamespace

import pytest

from ghidra_mcp import crossbinary, objc_header, security, security_rules
from ghidra_mcp.jni import Block
from ghidra_mcp.registry import ToolRegistry

from test_ipa_contract import ENTITLEMENTS, build_ipa, macho, store_ipa, tools_for

# ---- IPA facts -------------------------------------------------------------------------------


def test_deep_inspect_lists_every_bundle_with_binary_facts_and_sdks(tmp_path: Path) -> None:
    tools, transfer = tools_for(tmp_path)
    app = "Payload/Probe.app"
    extra = {
        f"{app}/Frameworks/FirebaseCore.framework/Info.plist": plistlib.dumps(
            {
                "CFBundleIdentifier": "org.cocoapods.FirebaseCore",
                "CFBundleExecutable": "FirebaseCore",
                "CFBundleShortVersionString": "10.1",
            }
        ),
        f"{app}/Frameworks/FirebaseCore.framework/FirebaseCore": macho(),
        f"{app}/PlugIns/Share.appex/Info.plist": plistlib.dumps(
            {
                "CFBundleIdentifier": "com.example.probe.share",
                "CFBundleExecutable": "Share",
                "MinimumOSVersion": "16.0",
                "NSExtension": {"NSExtensionPointIdentifier": "com.apple.share-services"},
            }
        ),
        f"{app}/PlugIns/Share.appex/Share": macho(
            entitlements={"keychain-access-groups": ["T.group"]}
        ),
        f"{app}/Watch/W.app/PlugIns/WExt.appex/Info.plist": plistlib.dumps(
            {"CFBundleIdentifier": "com.example.probe.watch.ext", "CFBundleExecutable": "WExt"}
        ),
        f"{app}/Watch/W.app/PlugIns/WExt.appex/WExt": macho(),
    }
    path = build_ipa(tmp_path / "d.ipa", extra=extra)
    stored = store_ipa(transfer, path)

    report = tools["ipa_inspect"](stored.file_id)

    by_path = {row["path"]: row for row in report["bundles"]}
    assert report["bundle_count"] == len(report["bundles"]) == 7
    main = by_path[app]
    assert main["kind"] == "app" and main["bundle_id"] == "com.example.probe"
    assert main["executable_path"] == f"{app}/Probe"
    assert main["binary"]["format"] == "macho_fat" and main["binary"]["archs"] == [
        "arm64",
        "arm64e",
    ]
    assert main["binary"]["cryptids"] == {"arm64": 0, "arm64e": 0}
    assert main["entitlements"]["get_task_allow"] is False
    assert main["entitlements"]["associated_domains"] == ["applinks:example.com"]
    share = by_path[f"{app}/PlugIns/Share.appex"]
    assert share["kind"] == "app_extension" and share["minimum_os"] == "16.0"
    assert share["extension_point"] == "com.apple.share-services"
    assert share["entitlements"]["keychain_access_groups"] == ["T.group"]
    assert by_path[f"{app}/Watch/W.app"]["kind"] == "watch_app"
    assert by_path[f"{app}/Watch/W.app/PlugIns/WExt.appex"]["kind"] == "watch_extension"
    firebase = by_path[f"{app}/Frameworks/FirebaseCore.framework"]
    assert firebase["kind"] == "framework" and firebase["version"] == "10.1"
    assert firebase["executable_path"] == f"{app}/Frameworks/FirebaseCore.framework/FirebaseCore"
    assert [s["name"] for s in report["sdks"]] == ["Firebase"]
    assert report["sdks"][0]["category"] == "analytics" and report["sdks"][0]["version"] == "10.1"
    assert report["security"]["entitlement_facts"]["get_task_allow"] is False
    assert report["security"]["ats"]["allows_arbitrary_loads"] is True  # fixture's own plist


def test_ats_facts_report_exception_domains_and_risks() -> None:
    from ghidra_mcp.ipa_facts import ats_facts, entitlement_facts

    facts = ats_facts(
        {
            "NSAllowsLocalNetworking": True,
            "NSExceptionDomains": {
                "a.example.com": {
                    "NSIncludesSubdomains": True,
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSExceptionMinimumTLSVersion": "TLSv1.1",
                }
            },
        }
    )
    assert facts["allows_local_networking"] is True and facts["allows_arbitrary_loads"] is False
    assert facts["exception_domains"] == [
        {
            "domain": "a.example.com",
            "includes_subdomains": True,
            "allows_insecure_http": True,
            "minimum_tls_version": "TLSv1.1",
        }
    ]
    assert any("明文 HTTP" in risk for risk in facts["risks"])
    assert any("TLSv1.1" in risk for risk in facts["risks"])
    assert ats_facts(None)["present"] is False
    assert entitlement_facts(ENTITLEMENTS)["associated_domains"] == ["applinks:example.com"]
    assert entitlement_facts(None)["keychain_access_groups"] is None


def test_sdk_rules_match_bundle_ids_and_framework_names() -> None:
    from ghidra_mcp.ipa_facts import SDK_RULES, identify_sdks

    assert len({rule.name for rule in SDK_RULES}) == len(SDK_RULES)
    rows = [
        {"kind": "framework", "path": "A", "name_on_disk": "Alamofire", "bundle_id": None},
        {
            "kind": "framework",
            "path": "B",
            "name_on_disk": "X",
            "bundle_id": "com.facebook.sdk.core",
        },
        {"kind": "framework", "path": "C", "name_on_disk": "Mine", "bundle_id": "com.me.mine"},
        {"kind": "app", "path": "D", "name_on_disk": "Sentry", "bundle_id": "io.sentry"},
    ]
    assert [item["name"] for item in identify_sdks(rows)] == ["Alamofire", "Facebook SDK"]


# ---- class-dump header -----------------------------------------------------------------------

TYPE_TABLE = [
    ("c", "char"),
    ("i", "int"),
    ("q", "long long"),
    ("Q", "unsigned long long"),
    ("B", "BOOL"),
    ("v", "void"),
    ("*", "char *"),
    ("@", "id"),
    ("#", "Class"),
    (":", "SEL"),
    ("^v", "void *"),
    ("^^c", "char **"),
    ('@"NSString"', "NSString *"),
    ('@"<NSCopying>"', "id<NSCopying>"),
    ("@?", "id /* block */"),
    ("{CGPoint=dd}", "struct CGPoint"),
    ("{?=ii}", "struct"),
    ("(U=ci)", "union U"),
    ("^{CGRect={CGPoint=dd}{CGSize=dd}}", "struct CGRect *"),
    ("[4i]", "int /* [4] */"),
    ("b3", "unsigned int /* : 3 */"),
    ("r*", "const char *"),
    ("rv", "const void"),
]


@pytest.mark.parametrize(("encoding", "expected"), TYPE_TABLE)
def test_type_encoding_decoder_table(encoding: str, expected: str) -> None:
    assert objc_header.decode_type(encoding) == expected


def test_method_declarations_pair_arguments_with_selector_parts() -> None:
    decl = objc_header.method_declaration
    assert decl("count", "Q16@0:8", is_class=False) == "- (unsigned long long)count;"
    assert (
        decl("setName:age:", 'v32@0:8@"NSString"16q24', is_class=False)
        == "- (void)setName:(NSString *)arg1 age:(long long)arg2;"
    )
    assert decl("shared", "@16@0:8", is_class=True) == "+ (id)shared;"
    assert (
        decl("rect:", "{CGRect={CGPoint=dd}{CGSize=dd}}24@0:8{CGPoint=dd}16", is_class=False)
        == "- (struct CGRect)rect:(struct CGPoint)arg1;"
    )


def test_deeply_nested_type_encodings_render_instead_of_crashing() -> None:
    deep_pointer = "^" * 3000 + "v"
    assert objc_header.split_encodings(deep_pointer + "16@0:8") == [deep_pointer + "16@0:8"]
    deep_array = objc_header.method_declaration(
        "x:", "v24@0:8" + "[1" * 3000 + "i" + "]" * 3000 + "16", is_class=False
    )
    assert deep_array.startswith("- (void)x:(void /* nested too deeply */")
    assert objc_header.split_encodings("v24@0:8" + "^" * 60 + "v16") == [
        "v", "@", ":", "^" * 60 + "v"
    ]  # fmt: skip


def test_property_declaration_decodes_attribute_strings() -> None:
    prop = objc_header.property_declaration
    assert prop("name", 'T@"NSString",C,N,V_name') == "@property (copy, nonatomic) NSString *name;"
    assert prop("count", "TQ,R,N,GgetCount") == (
        "@property (readonly, nonatomic, getter=getCount) unsigned long long count;"
    )
    assert prop("d", 'T@"NSDictionary<NSString *,id>",&,N') == (
        "@property (retain, nonatomic) NSDictionary<NSString *,id> *d;"
    )


def test_render_header_lists_classes_protocols_categories_with_ivars() -> None:
    M, P = objc_header.MethodModel, objc_header.PropertyModel
    text = objc_header.render_header(
        [
            objc_header.ProtocolModel(
                "PKDelegate",
                instance_methods=[M("didFinish", "v16@0:8")],
                optional_instance_methods=[M("didFail:", "v24@0:8@16")],
            )
        ],
        [
            objc_header.ClassModel(
                "PKThing",
                "NSObject",
                ["PKDelegate"],
                ivars=[objc_header.IvarModel("_name", '@"NSString"', 8)],
                properties=[P("name", 'T@"NSString",C,N,V_name')],
                instance_methods=[M("run", "v16@0:8", "0x1000")],
                class_methods=[M("make", "@16@0:8")],
            )
        ],
        [objc_header.CategoryModel("Extra", "PKThing", instance_methods=[M("x", "i16@0:8")])],
        title="Probe",
    )
    assert "@class PKThing;" in text
    assert (
        "@protocol PKDelegate\n- (void)didFinish;\n@optional\n- (void)didFail:(id)arg1;\n@end"
        in text
    )
    assert "@interface PKThing : NSObject <PKDelegate>\n{\n    NSString *_name; // +0x8\n}" in text
    assert "@property (copy, nonatomic) NSString *name;" in text
    assert "+ (id)make;\n- (void)run; // 0x1000\n@end" in text
    assert "@interface PKThing (Extra)\n- (int)x;\n@end" in text


def test_objc_header_export_filters_with_patterns() -> None:
    from ghidra_mcp.tools.objc_export import selected

    assert selected(["PKThing"], None) and selected(["PKThing"], ["PK*"])
    assert not selected(["Other"], ["PK*"]) and selected([None, "Other"], ["Other"])


# ---- security rules --------------------------------------------------------------------------


def block(data: bytes, name: str = "__const", start: int = 0x1000) -> Block:
    return Block(name, start, data, False)


def test_rule_tables_have_unique_ids_valid_regexes_and_known_values() -> None:
    import re

    rules = [
        *security_rules.IMPORT_RULES,
        *security_rules.STRING_RULES,
        *security_rules.CONSTANT_RULES,
    ]
    ids = [rule.id for rule in rules]
    assert len(ids) == len(set(ids))
    assert {rule.category for rule in rules} <= set(security_rules.CATEGORIES)
    assert {rule.severity for rule in rules} <= set(security_rules.SEVERITIES)
    for rule in security_rules.IMPORT_RULES:
        re.compile(rule.names)
    for string_rule in security_rules.STRING_RULES:
        re.compile(string_rule.pattern)


def words(*values: int, big: bool = False) -> bytes:
    return b"".join(v.to_bytes(4, "big" if big else "little") for v in values)


CONSTANT_CASES = [
    ("crypto.aes_sbox", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76") + bytes(8)),
    ("crypto.aes_inv_sbox", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
    ("crypto.aes_te0", words(0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D)),
    ("crypto.aes_td0", words(0x51F4A750, 0x7E416553, 0x1A17A4C3, 0x3A275E96, big=True)),
    ("crypto.sha256_k", words(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
    ("crypto.sha256_init", words(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, big=True)),
    (
        "crypto.sha512_k",
        (0x428A2F98D728AE22).to_bytes(8, "little") + (0x7137449123EF65CD).to_bytes(8, "little"),
    ),
    (
        "crypto.sha512_init",
        (0x6A09E667F3BCC908).to_bytes(8, "big") + (0xBB67AE8584CAA73B).to_bytes(8, "big"),
    ),
    ("crypto.md5_sha1_init", words(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)),
    ("crypto.md5_t", words(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)),
    ("crypto.sha1_k", words(0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6)),
    ("crypto.crc32_table", words(0, 0x77073096, 0xEE0E612C, 0x990951BA)),
    ("crypto.crc32_table", words(0, 0x04C11DB7, 0x09823B6E, 0x0D4C8CD9, big=True)),
    (
        "crypto.base64_alphabet",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    ),
    ("crypto.chacha_sigma", b"expand 32-byte k"),
    ("crypto.blowfish_pi", words(0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)),
]


@pytest.mark.parametrize(("rule_id", "data"), CONSTANT_CASES)
def test_each_crypto_constant_matcher_finds_its_table_at_the_right_address(
    rule_id: str, data: bytes
) -> None:
    memory = bytes(0x40) + data + bytes(0x40)
    hits = [h for h in security.scan_constants([block(memory)]) if h.rule_id == rule_id]
    assert [h.address for h in hits] == [0x1000 + 0x40]
    assert hits[0].kind == "constant" and hits[0].category == "crypto_constants"
    assert not list(security.scan_constants([block(bytes(0x80))]))


def test_constant_scan_ignores_unrelated_bytes_and_honours_categories() -> None:
    data = block(b"expand 32-byte k")
    assert not list(security.scan_constants([data], categories=frozenset({"secrets"})))
    assert list(security.scan_constants([data], categories=frozenset({"crypto_constants"})))


def strings_of(*texts: str) -> list[tuple[int, str]]:
    return [(0x2000 + 0x100 * i, t) for i, t in enumerate(texts)]


STRING_CASES = [
    ("environment.jailbreak_path", "/Applications/Cydia.app"),
    ("environment.jailbreak_path", "/private/var/lib/apt/"),
    ("environment.root_path", "/system/xbin/su"),
    ("environment.hooking_framework", "FridaGadget.dylib"),
    ("environment.hooking_framework", "de.robv.android.xposed.XposedBridge"),
    ("environment.emulator", "ro.hardware=goldfish"),
    ("anti_debug.debug_markers", "TracerPid:"),
    ("dynamic.dlopen_path", "DYLD_INSERT_LIBRARIES"),
    ("weak_crypto.ecb", "AES/ECB/PKCS5Padding"),
    ("weak_crypto.weak_digest", "MD5"),
    ("weak_crypto.weak_cipher", "DES/CBC/PKCS5Padding"),
    ("tls_trust.ats_key", "NSAllowsArbitraryLoads"),
    ("unsafe_api.uiwebview", "UIWebView"),
    ("network.cleartext_url", "http://api.example.com/v1"),
    ("network.https_url", "https://api.example.com/v1"),
    ("network.ip_address", "10.1.2.3:8080"),
    ("secrets.private_key", "-----BEGIN RSA PRIVATE KEY-----"),
    ("secrets.aws_access_key", "AKIAABCDEFGHIJKLMNOP"),
    ("secrets.google_api_key", "AIza" + "A" * 35),
    ("secrets.stripe_live", "sk_live_" + "a" * 24),
    ("secrets.github_token", "ghp_" + "a" * 36),
    ("secrets.slack_token", "xoxb-1234567890-abcdef"),
    ("secrets.jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig_part"),
    ("secrets.assignment", "api_key=abcd1234efgh"),
]


@pytest.mark.parametrize(("rule_id", "text"), STRING_CASES)
def test_each_string_rule_matches_a_sample(rule_id: str, text: str) -> None:
    hits = list(security.match_strings(strings_of(text)))
    assert rule_id in {h.rule_id for h in hits}, [h.rule_id for h in hits]
    assert all(h.address == 0x2000 for h in hits)


def test_string_rules_skip_benign_hosts_bad_ips_and_plain_words() -> None:
    texts = ["http://www.w3.org/2000/svg", "999.1.2.3", "127.0.0.1", "1.2.3", "hello world"]
    assert not list(security.match_strings(strings_of(*texts)))
    lookalikes = ["http://schemas.evilcdn.cn/beacon", "http://www.apple.com.evil.cn/x"]
    assert [hit.evidence for hit in security.match_strings(strings_of(*lookalikes))] == lookalikes
    assert not list(security.match_strings(strings_of("http://schemas.xmlsoap.org/soap/")))


def test_high_entropy_strings_are_flagged_but_identifiers_are_not() -> None:
    secret = "k3J9xQz7LmP2vB8nR4tY6wC1aD5fG0hS"
    hits = list(
        security.match_strings(
            strings_of(secret, "aaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ThisIsAnOrdinaryIdentifierName")
        )
    )
    assert [(h.rule_id, h.evidence) for h in hits] == [("secrets.high_entropy", secret)]


def test_string_extraction_skips_code_blocks_and_reports_addresses() -> None:
    blocks = [
        block(b"\x00\x00hello world\x00", "__cstring", 0x100),
        block(b"\x00secretcode\x00", "__text", 0x900),
    ]
    assert list(security.extract_strings(blocks)) == [(0x102, "hello world")]


def test_import_rules_normalise_underscores_and_promote_nothing_on_their_own() -> None:
    sites = [
        security.ImportSite("_ptrace", "libSystem"),
        security.ImportSite("__dyld_image_count"),
        security.ImportSite("_OBJC_CLASS_$_UIWebView"),
        security.ImportSite("_CC_MD5"),
        security.ImportSite("dlopen"),
        security.ImportSite("printf"),
    ]
    got = {h.rule_id: h.evidence for h in security.match_imports(sites)}
    assert got == {
        "anti_debug.ptrace": "_ptrace (libSystem)",
        "environment.dyld_images": "__dyld_image_count",
        "webview.uiwebview": "_OBJC_CLASS_$_UIWebView",
        "weak_crypto.md5": "_CC_MD5",
        "dynamic.dlopen": "dlopen",
    }
    assert not list(security.match_imports(sites, categories=frozenset({"secrets"})))


def test_pt_deny_attach_detection_reads_the_argument_register() -> None:
    assert security.loads_pt_deny_attach(["mov x2,#0x0", "mov w0,#0x1f"])
    assert security.loads_pt_deny_attach(["mov edi,31"])
    assert not security.loads_pt_deny_attach(["mov w0,#0x1", "mov w1,#0x1f"])


def test_collect_caps_per_rule_keeps_true_totals_and_sorts_by_severity() -> None:
    low = [security.Hit("r.low", "secrets", "low", "t", "string", f"e{i}", i) for i in range(30)]
    high = security.Hit("r.high", "anti_debug", "high", "t", "import", "x", None)
    result = security.collect([*low, high], per_rule_cap=5)
    assert result.totals == {"r.low": 30, "r.high": 1}
    assert [h.rule_id for h in result.hits] == ["r.high"] + ["r.low"] * 5


# ---- cross-binary resolution -----------------------------------------------------------------


class _Symbol:
    def __init__(self, name: str, address: str, external: bool = False) -> None:
        self.name, self.address, self.external = name, address, external

    def getAddress(self):
        return SimpleNamespace(isMemoryAddress=lambda: True, __str__=lambda s: self.address)

    def isExternal(self) -> bool:
        return self.external

    def getName(self) -> str:
        return self.name


def test_library_keys_and_sibling_identifiers() -> None:
    assert crossbinary.library_key("@rpath/ProbeKit.framework/ProbeKit") == "probekit"
    assert crossbinary.library_key("libfoo.so.1") == "libfoo.so"
    assert crossbinary.library_key("<EXTERNAL>") is None and crossbinary.library_key(None) is None
    ids = crossbinary.sibling_identifiers("Payload/P.app/Frameworks/ProbeKit.framework/ProbeKit")
    assert ids == {"probekit"}
    assert crossbinary.sibling_identifiers("lib/arm64-v8a/libprobe.so", "libprobe.so") == {
        "libprobe.so"
    }
    assert crossbinary.name_variants("_ProbeAdd") == ("_ProbeAdd", "ProbeAdd")
    assert crossbinary.name_variants("Java_x") == ("Java_x", "_Java_x")


def _exports(table: dict[str, dict[str, tuple[str, str | None]]]):
    def lookup(sibling, variants):
        for name in variants:
            found = table.get(sibling.program_id, {}).get(name)
            if found is not None:
                return found[0], found[1], name
        return None

    return lookup


def test_macho_group_resolves_functions_and_objc_classes_into_the_framework() -> None:
    kit = crossbinary.Sibling(
        "kit", "P.app/Frameworks/ProbeKit.framework/ProbeKit", frozenset({"probekit"})
    )
    other = crossbinary.Sibling(
        "other", "P.app/Frameworks/Other.framework/Other", frozenset({"other"})
    )
    lookup = _exports(
        {
            "kit": {
                "_ProbeAdd": ("100001000", "ProbeAdd"),
                "_OBJC_CLASS_$_PKThing": ("100008000", None),
            },
            "other": {"_ProbeAdd": ("100002000", "ProbeAdd")},
        }
    )
    imports = [
        crossbinary.ImportEntry("_ProbeAdd", "@rpath/ProbeKit.framework/ProbeKit", "100003f00"),
        crossbinary.ImportEntry("_OBJC_CLASS_$_PKThing", "@rpath/ProbeKit.framework/ProbeKit"),
        crossbinary.ImportEntry("_printf", "/usr/lib/libSystem.B.dylib"),
    ]
    first, cls, printf = crossbinary.resolve_imports(imports, [other, kit], lookup)
    assert [m.program_id for m in first.matches] == ["kit", "other"]
    assert [m.library_matched for m in first.matches] == [True, False]
    assert first.to_json()["resolved"][0]["address"] == "100001000"
    assert cls.kind == "objc_class" and cls.to_json()["objc_class"] == "PKThing"
    assert cls.matches[0].address == "100008000" and cls.matches[0].function is None
    assert printf.matches == []


def test_elf_group_resolves_by_soname_and_unknown_library_still_matches() -> None:
    probe = crossbinary.Sibling("p", "lib/arm64-v8a/libprobe.so", frozenset({"libprobe.so"}))
    lookup = _exports({"p": {"probe_native": ("00101000", "probe_native")}})
    known, unknown = crossbinary.resolve_imports(
        [
            crossbinary.ImportEntry("probe_native", "libprobe.so"),
            crossbinary.ImportEntry("probe_native", "<EXTERNAL>"),
        ],
        [probe],
        lookup,
    )
    assert known.matches[0].library_matched is True
    assert unknown.matches[0].library_matched is False
    (needed,) = crossbinary.resolve_imports(
        [crossbinary.ImportEntry("probe_native", "<EXTERNAL>")],
        [probe],
        lookup,
        frozenset({"libprobe.so"}),
    )
    assert needed.matches[0].library_matched is True  # DT_NEEDED names the sibling


def test_an_import_resolves_only_into_siblings_of_the_same_architecture() -> None:
    arm32, arm64 = crossbinary.arch_key("ARM", 4), crossbinary.arch_key("AARCH64", 8)
    v7 = crossbinary.Sibling(
        "v7", "lib/armeabi-v7a/libcrypto.so", frozenset({"libcrypto.so"}), arm32
    )
    v8 = crossbinary.Sibling("v8", "lib/arm64-v8a/libcrypto.so", frozenset({"libcrypto.so"}), arm64)
    lookup = _exports({"v7": {"EVP_EncryptInit": ("00010abc", "EVP_EncryptInit")},
                       "v8": {"EVP_EncryptInit": ("00104f00", "EVP_EncryptInit")}})  # fmt: skip
    entry = crossbinary.ImportEntry("EVP_EncryptInit", "<EXTERNAL>")

    (resolved,) = crossbinary.resolve_imports([entry], [v7, v8], lookup, arch=arm64)

    assert [match.program_id for match in resolved.matches] == ["v8"]
    (unknown,) = crossbinary.resolve_imports([entry], [v7, v8], lookup)  # 架构未知时不排除
    assert [match.program_id for match in unknown.matches] == ["v7", "v8"]


# ---- tools with fakes ------------------------------------------------------------------------


class FakeProgram:
    def __init__(
        self,
        fmt: str,
        names: dict[str, tuple[str, str | None]] | None = None,
        processor: str = "AARCH64",
        pointer_size: int = 8,
    ) -> None:
        self.fmt, self.names = fmt, names or {}
        self.processor, self.pointer_size = processor, pointer_size

    def getExecutableFormat(self) -> str:
        return self.fmt

    def getLanguage(self):
        return SimpleNamespace(getProcessor=lambda: self.processor)

    def getDefaultPointerSize(self) -> int:
        return self.pointer_size

    def getSymbolTable(self):
        names = self.names

        class Table:
            def getGlobalSymbols(self, name):
                if name not in names:
                    return []
                address, _ = names[name]
                return [
                    SimpleNamespace(
                        isExternal=lambda: False,
                        isExternalEntryPoint=lambda: True,
                        getName=lambda: name,
                        getAddress=lambda: SimpleNamespace(
                            isMemoryAddress=lambda: True, __str__=lambda s: address
                        ),
                    )
                ]

        return Table()

    def getFunctionManager(self):
        names = self.names

        class Functions:
            def getFunctionAt(self, address):
                for _, (addr, function) in names.items():
                    if addr == address.text and function:
                        return SimpleNamespace(getName=lambda: function)
                return None

        return Functions()


def make_triage(
    programs: dict[str, tuple[FakeProgram, dict]],
    busy: set[str] | None = None,
    *,
    analysis_state: dict[str, str | None] | None = None,
):
    from ghidra_mcp.tools.triage import register_triage_tools

    class Workspace:
        def get(self, program_id):
            return SimpleNamespace(getCurrentProgram=lambda: programs[program_id][0])

        def source_of(self, program_id):
            return programs[program_id][1]

        def list_open(self, parent=None):
            return [
                {"program_id": pid, "source": src}
                for pid, (_, src) in programs.items()
                if src.get("member") is not None and src.get("file_id") == parent
            ]

        def analysis_state(self, _):
            return {"analysis_profile": "fast"} if analysis_state is None else analysis_state

    jobs = SimpleNamespace(active_job_for=lambda pid: {"id": 1} if pid in (busy or ()) else None)
    registry = ToolRegistry()
    register_triage_tools(registry, Workspace(), jobs)
    return {t.name: t.handler for t in registry.enabled_tools()}, registry


def test_imports_resolve_tool_groups_by_parent_file_and_reports_unopened_libraries(
    monkeypatch,
) -> None:
    from ghidra_mcp.tools import triage

    class Addr(str):
        text = property(lambda self: str(self))

    main = FakeProgram("Mach-O")
    kit = FakeProgram("Mach-O")
    kit.names = {"_ProbeAdd": (Addr("100001000"), "ProbeAdd")}
    kit.getSymbolTable = lambda: SimpleNamespace(
        getGlobalSymbols=lambda n: [
            SimpleNamespace(
                isExternal=lambda: False,
                isExternalEntryPoint=lambda: True,
                getName=lambda: n,
                getAddress=lambda: SimpleNamespace(
                    isMemoryAddress=lambda: True, __str__=lambda s: "100001000"
                ),
            )
        ]
        if n == "_ProbeAdd"
        else []
    )
    pointer_slot = SimpleNamespace(
        isExternal=lambda: False,
        isExternalEntryPoint=lambda: False,
        getName=lambda: "_OBJC_CLASS_$_NSString",
        getAddress=lambda: SimpleNamespace(
            isMemoryAddress=lambda: True, __str__=lambda s: "100009000"
        ),
    )
    base_table = kit.getSymbolTable()
    kit.getSymbolTable = lambda: SimpleNamespace(
        getGlobalSymbols=lambda n: [pointer_slot]
        if n == "_OBJC_CLASS_$_NSString"
        else base_table.getGlobalSymbols(n)
    )
    kit.getFunctionManager = lambda: SimpleNamespace(
        getFunctionAt=lambda a: SimpleNamespace(getName=lambda: "ProbeAdd")
    )
    programs = {
        "app": (main, {"file_id": "F", "member": "P.app/P"}),
        "kit": (kit, {"file_id": "F", "member": "P.app/Frameworks/ProbeKit.framework/ProbeKit"}),
        "busy": (
            FakeProgram("Mach-O"),
            {"file_id": "F", "member": "P.app/Frameworks/B.framework/B"},
        ),
        "solo": (FakeProgram("Mach-O"), {"file_id": "G", "member": None}),
    }
    tools, _ = make_triage(programs, busy={"busy"})
    locations = [
        SimpleNamespace(
            getLabel=lambda: "_ProbeAdd",
            getLibraryName=lambda: "@rpath/ProbeKit.framework/ProbeKit",
            getAddress=lambda: None,
            getExternalSpaceAddress=lambda: None,
            getOriginalImportedName=lambda: None,
            isFunction=lambda: True,
        ),
        SimpleNamespace(
            getLabel=lambda: "_printf",
            getLibraryName=lambda: "/usr/lib/libSystem.B.dylib",
            getAddress=lambda: None,
            getExternalSpaceAddress=lambda: None,
            getOriginalImportedName=lambda: None,
            isFunction=lambda: True,
        ),
    ]
    locations.append(
        SimpleNamespace(
            getLabel=lambda: "_OBJC_CLASS_$_NSString",
            getLibraryName=lambda: "/System/Library/Frameworks/Foundation.framework/Foundation",
            getAddress=lambda: None,
            getExternalSpaceAddress=lambda: "EXTERNAL:00000001",
            getOriginalImportedName=lambda: None,
            isFunction=lambda: False,
        )
    )
    monkeypatch.setattr(triage, "_imports", lambda program: iter(locations))
    monkeypatch.setattr(
        triage,
        "_linked_libraries",
        lambda program, fmt: [
            "@rpath/ProbeKit.framework/ProbeKit",
            "@rpath/Missing.framework/Missing",
            "/usr/lib/libSystem.B.dylib",
        ],
    )
    monkeypatch.setattr(triage, "_soname", lambda program: None)

    report = tools["imports_resolve"]("app")

    assert report["format"] == "macho" and report["group"] == {
        "parent_file_id": "F",
        "member": "P.app/P",
    }
    assert {s["program_id"]: s["busy"] for s in report["siblings"]} == {"kit": False, "busy": True}
    assert report["imports_total"] == 3 and report["resolved_total"] == 1
    row = report["resolved"][0]
    assert row["name"] == "_ProbeAdd" and row["resolved"][0]["program_id"] == "kit"
    assert row["resolved"][0]["function"] == "ProbeAdd" and row["resolved"][0]["library_matched"]
    assert report["unresolved"] == ["_printf", "_OBJC_CLASS_$_NSString"]  # slot is not an export
    assert report["linked_libraries_not_open"] == ["@rpath/Missing.framework/Missing"]
    named = tools["imports_resolve"]("app", names=["ProbeAdd", "nope"])
    assert [r["name"] for r in named["resolved"]] == ["_ProbeAdd"]
    assert named["names_not_imported"] == ["nope"]
    with pytest.raises(ValueError, match="压缩包成员"):
        tools["imports_resolve"]("solo")
    with pytest.raises(ValueError, match="limit"):
        tools["imports_resolve"]("app", limit=0)


def test_imports_resolve_tool_skips_siblings_built_for_another_abi(monkeypatch) -> None:
    from ghidra_mcp.tools import triage

    def library(processor: str, pointer_size: int, address: str) -> FakeProgram:
        program = FakeProgram("Executable and Linking Format (ELF)", processor=processor,
                              pointer_size=pointer_size)  # fmt: skip

        class Address(str):
            def isMemoryAddress(self) -> bool:
                return True

        symbol = SimpleNamespace(
            isExternal=lambda: False,
            isExternalEntryPoint=lambda: True,
            getName=lambda: "EVP_EncryptInit",
            getAddress=lambda: Address(address),
        )
        program.getSymbolTable = lambda: SimpleNamespace(
            getGlobalSymbols=lambda n: [symbol] if n == "EVP_EncryptInit" else []
        )
        program.getFunctionManager = lambda: SimpleNamespace(getFunctionAt=lambda a: None)
        return program

    programs = {
        "main": (FakeProgram("Executable and Linking Format (ELF)"),
                 {"file_id": "A", "member": "lib/arm64-v8a/libmain.so"}),
        "v7": (library("ARM", 4, "00010abc"),
               {"file_id": "A", "member": "lib/armeabi-v7a/libcrypto.so"}),
        "v8": (library("AARCH64", 8, "00104f00"),
               {"file_id": "A", "member": "lib/arm64-v8a/libcrypto.so"}),
    }  # fmt: skip
    tools, _ = make_triage(programs)
    external = SimpleNamespace(
        getLabel=lambda: "EVP_EncryptInit",
        getLibraryName=lambda: "<EXTERNAL>",
        getAddress=lambda: None,
        getExternalSpaceAddress=lambda: "EXTERNAL:00000001",
        getOriginalImportedName=lambda: None,
        isFunction=lambda: True,
    )
    monkeypatch.setattr(triage, "_imports", lambda program: iter([external]))
    monkeypatch.setattr(triage, "_linked_libraries", lambda program, fmt: ["libcrypto.so"])
    monkeypatch.setattr(triage, "_soname", lambda program: None)

    report = tools["imports_resolve"]("main")

    assert {s["program_id"]: s["same_arch"] for s in report["siblings"]} == {
        "v7": False,
        "v8": True,
    }
    (row,) = report["resolved"]
    assert [(m["program_id"], m["address"]) for m in row["resolved"]] == [("v8", "00104f00")]
    assert row["resolved"][0]["library_matched"] is True


def test_security_scan_tool_pages_findings_and_validates_input(monkeypatch) -> None:
    from ghidra_mcp.tools import triage

    program = FakeProgram("Executable and Linking Format (ELF)")
    tools, _ = make_triage({"p": (program, {"file_id": "F", "member": None})})
    ptrace = SimpleNamespace(
        getLabel=lambda: "ptrace",
        getLibraryName=lambda: "<EXTERNAL>",
        getAddress=lambda: "00102000",
        getExternalSpaceAddress=lambda: None,
    )
    image = SimpleNamespace(
        blocks=(
            block(
                b"\x00http://evil.example.com/x\x00/Applications/Cydia.app\x00", "__cstring", 0x500
            ),
            block(bytes(8) + b"expand 32-byte k", "__const", 0x800),
        )
    )
    monkeypatch.setattr(triage, "_imports", lambda p: iter([ptrace]))
    monkeypatch.setattr(triage, "_memory_image", lambda p: image)
    monkeypatch.setattr(triage, "_is_deny_attach", lambda p, loc: True)
    monkeypatch.setattr(triage, "_import_references", lambda loc: [])
    sites = [{"address": "00101234", "function": "check", "entry": "00101200"}]
    monkeypatch.setattr(triage, "_referencing_functions", lambda p, refs: sites)
    program.getReferenceManager = lambda: SimpleNamespace(getReferencesTo=lambda a: [])
    program.getAddressFactory = lambda: SimpleNamespace(
        getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: f"{off:08x}")
    )

    report = triage_call = tools["security_scan"]("p")

    rules = [f["rule"] for f in report["findings"]]
    assert (
        rules[0] == "anti_debug.ptrace_deny_attach" and report["findings"][0]["severity"] == "high"
    )
    assert {"environment.jailbreak_path", "network.cleartext_url", "crypto.chacha_sigma"} <= set(
        rules
    )
    assert report["findings"][0]["referenced_from"] == sites
    by_rule = {f["rule"]: f for f in report["findings"]}
    assert by_rule["network.cleartext_url"]["address"] == "00000501"
    assert by_rule["crypto.chacha_sigma"]["address"] == "00000808"
    assert report["format"] == "elf" and report["total"] == len(rules)
    assert report["summary"]["by_severity"]["high"] == 1
    assert report["warning"] is None
    first = tools["security_scan"]("p", limit=1)
    assert len(first["findings"]) == 1 and first["next_offset"] == 1
    only = tools["security_scan"]("p", categories=["crypto_constants"])
    assert [f["rule"] for f in only["findings"]] == ["crypto.chacha_sigma"]
    with pytest.raises(ValueError, match="categories"):
        tools["security_scan"]("p", categories=["nope"])
    with pytest.raises(ValueError, match="limit"):
        tools["security_scan"]("p", limit=501)
    _ = triage_call


def test_dyld_component_loader_args_use_option_arg_names() -> None:
    from ghidra_mcp.runtime import _DYLD_COMPONENT_OPTIONS

    assert all(item.startswith("-loader-") and " " not in item for item in _DYLD_COMPONENT_OPTIONS)


# ---- 引用链：字符串 -> CFString -> 常量数组 -> 函数 ------------------------------------------------


class _Addr(int):
    def __str__(self) -> str:
        return f"{int(self):x}"

    def subtractNoWrap(self, amount: int) -> "_Addr":
        if amount > self:
            raise OverflowError(amount)
        return _Addr(self - amount)


class _Space:
    """按 Probe.ipa 的真实布局假造 Ghidra 的 listing、引用、函数与内存块（地址取自容器里的 Ghidra 12.2）。"""

    def __init__(self, data, refs, blocks, functions) -> None:
        self.data = data  # 起点 -> (长度, 是否指针)
        self.refs = refs  # 被引用地址 -> [引用来源]
        self.blocks = blocks  # (名字, 起点, 终点)
        self.functions = functions  # (名字, 入口, 终点)

    def program(self):
        space = self

        def item(start):
            length, pointer = space.data[start]
            return SimpleNamespace(getMinAddress=lambda: _Addr(start), isPointer=lambda: pointer)

        def containing(address):
            for start, (length, _) in space.data.items():
                if start <= address < start + length:
                    return item(start)
            return None

        def function_at(address):
            for name, entry, end in space.functions:
                if entry <= address < end:
                    return SimpleNamespace(
                        getName=lambda: name,
                        getEntryPoint=lambda: _Addr(entry),
                        isThunk=lambda: False,
                    )
            return None

        def block(address):
            for name, start, end in space.blocks:
                if start <= address < end:
                    return SimpleNamespace(
                        getName=lambda: name, contains=lambda a: start <= a < end
                    )
            return None

        def references_to(address):
            return [
                SimpleNamespace(getFromAddress=lambda o=o: _Addr(o))
                for o in space.refs.get(int(address), [])
            ]

        return SimpleNamespace(
            getFunctionManager=lambda: SimpleNamespace(getFunctionContaining=function_at),
            getReferenceManager=lambda: SimpleNamespace(
                getReferencesTo=references_to,
                hasReferencesTo=lambda a: bool(space.refs.get(int(a))),
            ),
            getListing=lambda: SimpleNamespace(
                getDataContaining=containing,
                getDataAt=lambda a: item(int(a)) if int(a) in space.data else None,
            ),
            getMemory=lambda: SimpleNamespace(getBlock=block),
            getDefaultPointerSize=lambda: 8,
        )


def _probe_layout() -> _Space:
    """isJailbroken 里的 @[@"/Applications/Cydia.app", @"/usr/sbin/sshd", ...] 编成常量 NSArray 后的样子。"""

    data = {
        0x100008118: (32, False), 0x100008138: (32, False), 0x100008158: (32, False),  # __cfstring
        0x1000081A8: (8, True), 0x1000081B0: (8, True), 0x1000081B8: (8, True),  # __objc_arraydata
        0x1000081C0: (8, True), 0x1000081D0: (8, True),  # __objc_arrayobj: isa, count(未定义), objects
    }  # fmt: skip
    refs = {
        0x100004C16: [0x100008128], 0x100004C2E: [0x100008148], 0x100004C3D: [0x100008168],
        0x100008118: [0x1000081A8], 0x100008138: [0x1000081B0], 0x100008158: [0x1000081B8],
        0x1000081A8: [0x1000081D0],  # 只有数组头被 arrayobj 的 objects 字段引用
        0x1000081C0: [0x100004310],  # 代码只引用 NSConstantArray 对象头
    }  # fmt: skip
    blocks = [
        ("__cfstring", 0x100008058, 0x1000081A8),
        ("__objc_arraydata", 0x1000081A8, 0x1000081C0),
        ("__objc_arrayobj", 0x1000081C0, 0x1000081D8),
    ]
    functions = [("_isJailbroken", 0x1000042E0, 0x100004400)]
    return _Space(data, refs, blocks, functions)


@pytest.mark.parametrize(
    "string", [0x100004C16, 0x100004C2E, 0x100004C3D], ids=["first", "second", "third"]
)
def test_strings_in_an_objc_constant_array_reach_the_function_that_uses_the_array(string) -> None:
    from ghidra_mcp.tools import triage

    program = _probe_layout().program()
    references = program.getReferenceManager().getReferencesTo(_Addr(string))

    sites = triage._referencing_functions(program, references)

    assert [site["function"] for site in sites] == ["_isJailbroken"]
    assert sites[0]["address"] == "100004310"


def test_an_unreferenced_cfstring_does_not_borrow_the_previous_strings_callers() -> None:
    from ghidra_mcp.tools import triage

    space = _probe_layout()
    del space.refs[0x100008138]  # 第二个 CFString 没人用：不能往前退到第一个 CFString 的引用者
    space.refs[0x100008118] = [0x100004320]
    program = space.program()

    sites = triage._referencing_functions(
        program, program.getReferenceManager().getReferencesTo(_Addr(0x100004C2E))
    )

    assert sites == []


def test_walking_back_through_an_array_stops_at_a_slot_that_is_not_a_pointer() -> None:
    from ghidra_mcp.tools import triage

    space = _probe_layout()
    space.data[0x1000081B0] = (8, False)  # 中间夹着非指针数据：不再是同一个指针数组
    program = space.program()

    sites = triage._referencing_functions(
        program, program.getReferenceManager().getReferencesTo(_Addr(0x100004C3D))
    )

    assert sites == []


def test_match_strings_multi_url_does_not_hide_evil_url_behind_benign_url() -> None:
    mixed = "xmlns='http://www.w3.org/2000/svg' endpoint='http://evil.example.com/beacon'"
    hits = list(security.match_strings(strings_of(mixed)))
    assert [h.rule_id for h in hits] == ["network.cleartext_url"]

    all_benign = "http://www.w3.org/2000/svg http://apple.com/DTDs/PropertyList-1.0.dtd"
    assert not list(security.match_strings(strings_of(all_benign)))


def test_match_strings_anchor_table_covers_every_rule_and_matches_single_path() -> None:
    for rule in security_rules.STRING_RULES:
        assert rule.id == "network.ip_address" or rule.id in security._RULE_ANCHORS, rule.id

    samples = [
        *[text for _, text in STRING_CASES],
        "multi\nline\nhttp://evil.example.com/x",
        "k3J9xQz7LmP2vB8nR4tY6wC1aD5fG0hS",
        "xmlns='http://www.w3.org/2000/svg' api='http://evil.example.com/v2'",
        "plain benign string without matches",
    ]
    batch_hits = list(security.match_strings(strings_of(*samples)))
    direct_hits = [
        hit
        for addr, text in strings_of(*samples)
        for hit in security._match_single_string(addr, text, security._COMPILED_STRINGS, True)
    ]
    assert batch_hits == direct_hits


def test_extract_strings_reports_truncation_via_stats() -> None:
    data = block(b"\x00aaaa\x00bbbb\x00cccc\x00", "__cstring", 0x100)

    exact_stats = security.ExtractStats()
    assert len(list(security.extract_strings([data], limit=3, stats=exact_stats))) == 3
    assert exact_stats.produced == 3 and exact_stats.truncated is False

    capped_stats = security.ExtractStats()
    assert len(list(security.extract_strings([data], limit=2, stats=capped_stats))) == 2
    assert capped_stats.produced == 2 and capped_stats.truncated is True


def test_scan_constants_counts_true_totals_past_eight_and_with_cap() -> None:
    from collections import Counter

    sig = b"expand 32-byte k"
    big_block = block(sig * 40, "__const", 0x1000)

    # Direct collect without cap: true total is 40, kept capped at 25
    direct = security.collect(security.scan_constants([big_block]))
    assert direct.totals["crypto.chacha_sigma"] == 40
    assert len(direct.hits) == security.DEFAULT_PER_RULE_CAP

    # Bounded scan_constants with extra_totals: yields at most 25 Hit objects, totals still exact (40)
    overflow: Counter[str] = Counter()
    yielded = list(
        security.scan_constants([big_block], per_pattern_cap=25, extra_totals=overflow)
    )
    assert len(yielded) == 25
    bounded = security.collect(yielded, extra_totals=overflow)
    assert bounded.totals["crypto.chacha_sigma"] == 40


def test_security_scan_warns_on_fast_objc_pending_memory_and_string_truncation(monkeypatch) -> None:
    from ghidra_mcp import jni
    from ghidra_mcp.tools import triage

    program = FakeProgram("Mac OS X Mach-O")
    tools, _ = make_triage(
        {"p": (program, {"file_id": "F", "member": None})},
        analysis_state={"analysis_profile": "fast", "objc_messages": "pending"},
    )
    image = jni.MemoryImage(
        (block(b"\x00aaaa\x00bbbb\x00cccc\x00", "__cstring", 0x500),),
        8,
        skipped_blocks=2,
        skipped_bytes=4096,
    )
    monkeypatch.setattr(triage, "_imports", lambda p: iter([]))
    monkeypatch.setattr(triage, "_memory_image", lambda p: image)
    monkeypatch.setattr(security, "_MAX_STRINGS", 2)
    orig_extract = security.extract_strings
    monkeypatch.setattr(
        security,
        "extract_strings",
        lambda blocks, limit=2, *, stats=None: orig_extract(blocks, limit=2, stats=stats),
    )
    program.getReferenceManager = lambda: SimpleNamespace(getReferencesTo=lambda a: [])
    program.getAddressFactory = lambda: SimpleNamespace(
        getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda off: f"{off:08x}")
    )

    report = tools["security_scan"]("p")

    assert report["memory_truncated"] is True
    assert report["memory_skipped_blocks"] == 2
    assert report["memory_skipped_bytes"] == 4096
    assert report["strings_truncated"] is True
    assert report["warning"] is not None
    assert "fast" in report["warning"] and "objc_messages=pending" in report["warning"]
    assert "跳过" in report["warning"]
    assert "字符串达到上限" in report["warning"]


def test_is_deny_attach_inspects_beyond_five_ptrace_call_sites(monkeypatch) -> None:
    from ghidra_mcp.tools import triage

    refs = [SimpleNamespace(getFromAddress=lambda i=i: _Addr(0x1000 + i * 0x10)) for i in range(12)]
    functions = [
        (f"caller_{i}", 0x1000 + i * 0x10, 0x1000 + i * 0x10 + 0x8) for i in range(12)
    ]
    space = _Space({}, {}, [], functions)
    program = space.program()
    program.getAddressFactory = lambda: SimpleNamespace(
        getAddress=lambda text: _Addr(int(text, 16))
    )
    # Only the 10th call site (index 9, beyond _MAX_SITES=5) passes PT_DENY_ATTACH (0x1f)
    target_addr = 0x1000 + 9 * 0x10
    monkeypatch.setattr(triage, "_import_references", lambda _loc: refs)
    monkeypatch.setattr(
        triage,
        "_instruction_texts_before",
        lambda _p, addr: ["mov w0,#0x1f"] if int(addr) == target_addr else ["mov w0,#0x0"],
    )

    assert triage._is_deny_attach(program, object()) is True
