"""security_scan 的规则表：新增一条规则就是加一行，扫描代码不随规则变化。

三类规则：
- ImportRule：按导入（外部）符号名匹配；名字比较前去掉一个前导下划线（Mach-O 的 `_ptrace`）。
- StringRule：对内存里提取出的可打印字符串做正则搜索。
- ConstantRule：在已初始化内存里按字节模式查找加密常量；32 位字常量同时生成小端与大端模式。
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import re
import struct

SEVERITIES = ("high", "medium", "low", "info")

SEVERITY_CONFIDENCE: dict[str, str] = {
    "high": "LIKELY",
    "medium": "LIKELY",
    "low": "SUSPECT",
    "info": "WEAK",
}

# 崩溃报告器 / 内核枚举名表中的 ptrace 常量（如 PTRACE_EVENT_SECCOMP、PTRACE_GETREGS、PTRACE_O_*）
# 不代表真实反调试调用，应降噪为 info/WEAK；真实 ptrace / PT_DENY_ATTACH / PTRACE_TRACEME / SYS_ptrace 保持原严重度。
PTRACE_ENUM_TABLE_RE = re.compile(
    r"\bPTRACE_(?:EVENT_[A-Z0-9_]+|O_[A-Z0-9_]+|(?:GET|SET|PEEK|POKE)[A-Z0-9_]*)\b"
)
_REAL_PTRACE_MARKER_RE = re.compile(
    r"\b(?:PT_DENY_ATTACH|PTRACE_TRACEME|SYS_ptrace)\b", re.IGNORECASE
)

# C++ / Itanium / Swift demangler 符号，其内部查表不应污染高优先级安全发现。
DEMANGLER_SYMBOL_RE = re.compile(
    r"(?:__cxa_demangle|itanium_demangle|swift_demangle|cplus_demangle)",
    re.IGNORECASE,
)

_PTRACE_ENUM_NOTE = "疑似内核/崩溃报告器 ptrace 枚举名表，已降噪为 info/WEAK"
_DEMANGLER_NOTE = "位于或仅被 C++/Itanium/Swift demangler 引用，已降噪为 info/WEAK"

CATEGORIES = (
    "anti_debug",
    "environment_detection",
    "dynamic_loading",
    "process_injection",
    "persistence",
    "crypto_constants",
    "weak_crypto",
    "tls_trust",
    "unsafe_api",
    "network_endpoints",
    "secrets",
)


@dataclass(frozen=True, slots=True)
class ImportRule:
    id: str
    category: str
    severity: str
    title: str
    names: str  # 对规范化名字的 re.fullmatch


@dataclass(frozen=True, slots=True)
class StringRule:
    id: str
    category: str
    severity: str
    title: str
    pattern: str
    ignore_case: bool = False


@dataclass(frozen=True, slots=True)
class ConstantRule:
    id: str
    category: str
    severity: str
    title: str
    patterns: tuple[tuple[str, bytes], ...]  # (说明, 字节模式)；任一命中即算


def _words(*values: int, size: int = 4) -> tuple[tuple[str, bytes], ...]:
    """一组整数常量的小端与大端字节模式。"""

    code = {4: "I", 8: "Q"}[size]
    return tuple(
        (order, b"".join(struct.pack(prefix + code, value) for value in values))
        for order, prefix in (("little-endian", "<"), ("big-endian", ">"))
    )


_AES_SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
_AES_INV_SBOX = bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")
_B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_URL = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

CONSTANT_RULES: tuple[ConstantRule, ...] = (
    ConstantRule(
        "crypto.aes_sbox",
        "crypto_constants",
        "info",
        "AES S-box（正向）",
        (("forward S-box", _AES_SBOX),),
    ),
    ConstantRule(
        "crypto.aes_inv_sbox",
        "crypto_constants",
        "info",
        "AES S-box（逆向）",
        (("inverse S-box", _AES_INV_SBOX),),
    ),
    ConstantRule(
        "crypto.aes_te0",
        "crypto_constants",
        "info",
        "AES 加密 T 表（Te0）",
        _words(0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D),
    ),
    ConstantRule(
        "crypto.aes_td0",
        "crypto_constants",
        "info",
        "AES 解密 T 表（Td0）",
        _words(0x51F4A750, 0x7E416553, 0x1A17A4C3, 0x3A275E96),
    ),
    ConstantRule(
        "crypto.sha256_k",
        "crypto_constants",
        "info",
        "SHA-256 轮常量 K",
        _words(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5),
    ),
    ConstantRule(
        "crypto.sha256_init",
        "crypto_constants",
        "info",
        "SHA-256 初始状态 H0..H3",
        _words(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A),
    ),
    ConstantRule(
        "crypto.sha512_k",
        "crypto_constants",
        "info",
        "SHA-512 轮常量 K",
        _words(0x428A2F98D728AE22, 0x7137449123EF65CD, size=8),
    ),
    ConstantRule(
        "crypto.sha512_init",
        "crypto_constants",
        "info",
        "SHA-512 初始状态 H0..H1",
        _words(0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, size=8),
    ),
    ConstantRule(
        "crypto.md5_sha1_init",
        "crypto_constants",
        "low",
        "MD5 / SHA-1 初始状态（0x67452301 0xEFCDAB89 0x98BADCFE 0x10325476）",
        _words(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476),
    ),
    ConstantRule(
        "crypto.md5_t",
        "crypto_constants",
        "low",
        "MD5 轮常量 T",
        _words(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE),
    ),
    ConstantRule(
        "crypto.sha1_k",
        "crypto_constants",
        "low",
        "SHA-1 轮常量 K",
        _words(0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6),
    ),
    ConstantRule(
        "crypto.crc32_table",
        "crypto_constants",
        "info",
        "CRC-32 查表（反射 0xEDB88320 与正向 0x04C11DB7）",
        (
            *tuple(
                (f"reflected {order}", data)
                for order, data in _words(0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)
            ),
            *tuple(
                (f"normal {order}", data)
                for order, data in _words(0x00000000, 0x04C11DB7, 0x09823B6E, 0x0D4C8CD9)
            ),
        ),
    ),
    ConstantRule(
        "crypto.base64_alphabet",
        "crypto_constants",
        "info",
        "Base64 字母表（标准或 URL 安全）",
        (("standard", _B64), ("url-safe", _B64_URL)),
    ),
    ConstantRule(
        "crypto.chacha_sigma",
        "crypto_constants",
        "info",
        "ChaCha20 / Salsa20 常量 'expand 32-byte k'",
        (("sigma", b"expand 32-byte k"),),
    ),
    ConstantRule(
        "crypto.blowfish_pi",
        "crypto_constants",
        "info",
        "Blowfish P 数组（π 的小数部分）",
        _words(0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344),
    ),
)

# 前导下划线之后的名字；(?:...) 里列出的都是整词匹配。
IMPORT_RULES: tuple[ImportRule, ...] = (
    ImportRule(
        "anti_debug.ptrace",
        "anti_debug",
        "medium",
        "调用 ptrace（常用于 PT_DENY_ATTACH 或反调试）",
        r"ptrace",
    ),
    ImportRule(
        "anti_debug.sysctl",
        "anti_debug",
        "low",
        "调用 sysctl（可能检查 P_TRACED 调试标志）",
        r"sysctl|sysctlbyname",
    ),
    ImportRule(
        "anti_debug.getppid",
        "anti_debug",
        "low",
        "调用 getppid（父进程检查，调试器启动时父进程不是 launchd）",
        r"getppid",
    ),
    ImportRule(
        "anti_debug.syscall",
        "anti_debug",
        "low",
        "直接 syscall（绕过被 hook 的库函数）",
        r"syscall",
    ),
    ImportRule(
        "anti_debug.exception_ports",
        "anti_debug",
        "low",
        "操作异常端口（可用于挡住调试器）",
        r"task_(get|set|swap)_exception_ports",
    ),
    ImportRule(
        "anti_debug.prctl",
        "anti_debug",
        "low",
        "调用 prctl（常见于 PR_SET_DUMPABLE 反调试）",
        r"prctl",
    ),
    ImportRule(
        "environment.dyld_images",
        "environment_detection",
        "low",
        "枚举已加载镜像（检测被注入的 dylib 或 Frida）",
        r"_dyld_(image_count|get_image_name|get_image_header)",
    ),
    ImportRule(
        "dynamic.dlopen",
        "dynamic_loading",
        "medium",
        "运行时加载库（dlopen）",
        r"dlopen|android_dlopen_ext",
    ),
    ImportRule("dynamic.dlsym", "dynamic_loading", "medium", "运行时解析符号（dlsym）", r"dlsym"),
    ImportRule(
        "dynamic.objc_lookup",
        "dynamic_loading",
        "low",
        "按字符串名查找 Objective-C 类或选择子",
        r"NSClassFromString|NSSelectorFromString|NSProtocolFromString|objc_getClass|objc_lookUpClass|objc_getRequiredClass|sel_registerName",
    ),
    ImportRule(
        "dynamic.swizzle",
        "dynamic_loading",
        "medium",
        "运行时替换方法实现（swizzling）",
        r"method_exchangeImplementations|method_setImplementation|class_replaceMethod|imp_implementationWithBlock",
    ),
    ImportRule(
        "weak_crypto.md5",
        "weak_crypto",
        "medium",
        "使用 MD5",
        r"CC_MD5(_Init|_Update|_Final)?|MD5(_Init|_Update|_Final)?|MD4",
    ),
    ImportRule(
        "weak_crypto.sha1",
        "weak_crypto",
        "low",
        "使用 SHA-1",
        r"CC_SHA1(_Init|_Update|_Final)?|SHA1(_Init|_Update|_Final)?",
    ),
    ImportRule(
        "weak_crypto.des_rc4",
        "weak_crypto",
        "medium",
        "使用 DES 或 RC4",
        r"DES_\w+|RC4(_set_key)?|CAST_\w+",
    ),
    ImportRule(
        "weak_crypto.cccrypt",
        "weak_crypto",
        "info",
        "调用 CCCrypt（核对是否用了 kCCOptionECBMode=2、DES、RC4 或固定 IV）",
        r"CCCrypt|CCCryptorCreate(WithMode)?",
    ),
    ImportRule(
        "weak_crypto.rand",
        "weak_crypto",
        "low",
        "使用可预测的伪随机数（rand/srand/random）",
        r"rand|srand|random|srandom",
    ),
    ImportRule(
        "tls_trust.sectrust",
        "tls_trust",
        "info",
        "服务端证书校验入口（SecTrustEvaluate 系列，检查是否被总是放行）",
        r"SecTrustEvaluate(WithError)?|SecTrustSetAnchorCertificates(Only)?|SecTrustSetExceptions",
    ),
    ImportRule(
        "tls_trust.disable_verify",
        "tls_trust",
        "high",
        "可关闭证书校验（SSLSetEnableCertVerify 或 kCFStreamSSLValidatesCertificateChain）",
        r"SSLSetEnableCertVerify|kCFStreamSSLValidatesCertificateChain",
    ),
    ImportRule(
        "tls_trust.verify_callback",
        "tls_trust",
        "low",
        "OpenSSL 校验回调（检查是否恒返回成功）",
        r"SSL_CTX_set_verify|SSL_set_verify|SSL_CTX_set_cert_verify_callback",
    ),
    ImportRule(
        "tls_trust.credential",
        "tls_trust",
        "low",
        "用服务器信任构造凭据（常见于放行所有证书的挑战处理）",
        r"OBJC_CLASS_\$_NSURLCredential",
    ),
    ImportRule(
        "webview.uiwebview",
        "unsafe_api",
        "medium",
        "使用已弃用的 UIWebView",
        r"OBJC_CLASS_\$_UIWebView",
    ),
    ImportRule("unsafe_api.gets", "unsafe_api", "high", "调用 gets（无边界读入）", r"gets"),
    ImportRule(
        "unsafe_api.unbounded_copy",
        "unsafe_api",
        "low",
        "无边界字符串函数（strcpy/strcat/sprintf/vsprintf）",
        r"strcpy|strcat|sprintf|vsprintf|stpcpy",
    ),
    ImportRule(
        "unsafe_api.exec",
        "unsafe_api",
        "low",
        "执行外部命令（system/popen/exec*）",
        r"system|popen|execve|execv|execl|execlp|execvp|posix_spawn(p)?",
    ),
    # ---- Windows WinAPI 规则 ----
    ImportRule(
        "anti_debug.win_is_debugger_present",
        "anti_debug",
        "medium",
        "Windows 调试器检测（IsDebuggerPresent / CheckRemoteDebuggerPresent）",
        r"IsDebuggerPresent|CheckRemoteDebuggerPresent",
    ),
    ImportRule(
        "anti_debug.win_nt_query_info",
        "anti_debug",
        "medium",
        "调用 NtQueryInformationProcess（常用于 ProcessDebugPort / DebugObject 反调试）",
        r"(Nt|Zw)QueryInformationProcess",
    ),
    ImportRule(
        "injection.win_virtual_alloc_ex",
        "process_injection",
        "high",
        "跨进程分配内存（VirtualAllocEx）",
        r"VirtualAllocEx",
    ),
    ImportRule(
        "injection.win_write_process_memory",
        "process_injection",
        "high",
        "跨进程写内存（WriteProcessMemory）",
        r"WriteProcessMemory",
    ),
    ImportRule(
        "injection.win_create_remote_thread",
        "process_injection",
        "high",
        "创建远程线程（CreateRemoteThread / CreateRemoteThreadEx）",
        r"CreateRemoteThread(Ex)?",
    ),
    ImportRule(
        "injection.win_unmap_view",
        "process_injection",
        "high",
        "卸载进程映像区段（NtUnmapViewOfSection，常见于 Process Hollowing）",
        r"(Nt|Zw)UnmapViewOfSection",
    ),
    ImportRule(
        "injection.win_queue_user_apc",
        "process_injection",
        "high",
        "APC 注入原语（QueueUserAPC）",
        r"QueueUserAPC",
    ),
    ImportRule(
        "injection.win_set_thread_context",
        "process_injection",
        "high",
        "修改线程上下文（SetThreadContext，常见于线程劫持与进程镂空）",
        r"SetThreadContext",
    ),
    ImportRule(
        "dynamic.win_load_library",
        "dynamic_loading",
        "medium",
        "Windows 运行时加载 DLL（LoadLibrary）",
        r"LoadLibrary(Ex)?[AW]?",
    ),
    ImportRule(
        "dynamic.win_get_proc_address",
        "dynamic_loading",
        "medium",
        "Windows 运行时解析导出函数（GetProcAddress）",
        r"GetProcAddress",
    ),
    ImportRule(
        "weak_crypto.win_crypt_protect",
        "weak_crypto",
        "info",
        "调用 Windows DPAPI（CryptProtectData / CryptUnprotectData）",
        r"CryptProtectData|CryptUnprotectData",
    ),
    ImportRule(
        "weak_crypto.win_bcrypt_encrypt",
        "weak_crypto",
        "info",
        "调用 Windows CNG 加密接口（BCryptEncrypt / BCryptDecrypt）",
        r"BCryptEncrypt|BCryptDecrypt",
    ),
    ImportRule(
        "persistence.win_reg_set_value",
        "persistence",
        "medium",
        "写入 Windows 注册表键值（RegSetValueEx）",
        r"RegSetValue(Ex)?[AW]",
    ),
    ImportRule(
        "persistence.win_create_service",
        "persistence",
        "high",
        "创建 Windows 系统服务（CreateService）",
        r"CreateService[AW]",
    ),
    ImportRule(
        "network.win_http",
        "network_endpoints",
        "info",
        "Windows HTTP/WinINet 网络客户端初始化（WinHttpOpen / InternetOpen）",
        r"WinHttpOpen|InternetOpen[AW]|InternetOpenUrl[AW]",
    ),
    # ---- Linux 专属规则 ----
    ImportRule(
        "injection.linux_memfd_create",
        "process_injection",
        "high",
        "创建匿名内存文件（memfd_create，常用于无文件执行）",
        r"memfd_create",
    ),
    ImportRule(
        "unsafe_api.linux_execveat",
        "unsafe_api",
        "medium",
        "按文件描述符执行程序（execveat / fexecve，常配合 memfd_create）",
        r"execveat|fexecve",
    ),
    ImportRule(
        "injection.linux_process_vm",
        "process_injection",
        "high",
        "跨进程直接读写内存（process_vm_readv / process_vm_writev）",
        r"process_vm_(readv|writev)",
    ),
    ImportRule(
        "anti_debug.linux_bpf_seccomp",
        "anti_debug",
        "medium",
        "调用 bpf 或 seccomp（系统调用过滤或内核观测）",
        r"bpf|seccomp",
    ),
)

# 对 ptrace 调用点再核对：参数 31 就是 PT_DENY_ATTACH，命中时用这一条替换普通 ptrace 命中。
DENY_ATTACH_RULE = ImportRule(
    "anti_debug.ptrace_deny_attach",
    "anti_debug",
    "high",
    "ptrace(PT_DENY_ATTACH)：阻止调试器附加（调用点把 31 装入第一个参数）",
    r"ptrace",
)

_JB_PATHS = (
    r"/Applications/(Cydia|Sileo|Zebra|Installer|blackra1n|FakeCarrier|Icy|IntelliScreen|MxTube|RockApp|SBSettings|WinterBoard)\.app"
    r"|/Library/MobileSubstrate|/usr/sbin/sshd|/usr/libexec/sftp-server|/etc/apt\b|/private/var/lib/(apt|cydia)"
    r"|/var/lib/(apt|cydia)|/var/jb\b|/private/jailbreak\.txt|/\.(installed_unc0ver|bootstrapped_electra|cydia_no_stash)"
    r"|/bin/bash\b|/usr/bin/ssh\b|cydia://|sileo://|zbra://|MobileSubstrate|libsubstrate|/private/var/(lib/apt|stash|tmp/cydia\.log)"
)
_ANDROID_ROOT = (
    r"/system/(xbin|bin|sbin)/su\b|/sbin/su\b|/su/bin/su|Superuser\.apk|com\.topjohnwu\.magisk|\bmagisk\b"
    r"|eu\.chainfire\.supersu|com\.noshufou\.android\.su|com\.koushikdutta\.superuser|which su\b|test-keys|\bbusybox\b"
)
_HOOKING = (
    r"frida|gum-js-loop|gmain\b|linjector|cycript|libcycript|SubstrateLoader|libhooker|SSLKillSwitch|objection"
    r"|xposed|lsposed|edxposed|XposedBridge|de\.robv\.android\.xposed|substitute-inserter|libsubstitute"
)
_EMULATOR = r"goldfish|ranchu|sdk_gphone|generic_x86|Genymotion|/dev/qemu_pipe|qemu_pipe|ro\.kernel\.qemu|vbox86|Andy\b|nox\b"
_DEBUG_DETECT = r"TracerPid|/proc/self/(status|maps|task)|ro\.debuggable|isDebuggerConnected|android\.os\.Debug|/proc/net/tcp"

STRING_RULES: tuple[StringRule, ...] = (
    StringRule(
        "environment.jailbreak_path",
        "environment_detection",
        "medium",
        "越狱特征路径或 URL scheme",
        _JB_PATHS,
    ),
    StringRule(
        "environment.root_path",
        "environment_detection",
        "medium",
        "Android root 特征路径或包名",
        _ANDROID_ROOT,
        True,
    ),
    StringRule(
        "environment.hooking_framework",
        "environment_detection",
        "medium",
        "Frida 或 hook 框架特征字符串",
        _HOOKING,
        True,
    ),
    StringRule(
        "environment.emulator", "environment_detection", "low", "模拟器特征字符串", _EMULATOR
    ),
    StringRule(
        "anti_debug.debug_markers",
        "anti_debug",
        "medium",
        "调试检测特征字符串（TracerPid、/proc/self/status 等）",
        _DEBUG_DETECT,
    ),
    StringRule(
        "dynamic.dlopen_path",
        "dynamic_loading",
        "low",
        "字符串里出现 DYLD_INSERT_LIBRARIES 或 LD_PRELOAD",
        r"DYLD_INSERT_LIBRARIES|LD_PRELOAD",
    ),
    StringRule(
        "weak_crypto.ecb",
        "weak_crypto",
        "high",
        "ECB 模式（Cipher 算法字符串）",
        r"\bAES/ECB|\bDES(ede)?/ECB|\bkCCOptionECBMode\b",
        True,
    ),
    StringRule(
        "weak_crypto.weak_cipher",
        "weak_crypto",
        "medium",
        "弱加密算法名（DES、RC4、Blowfish）",
        r"^(DES|DESede|RC4|RC2|Blowfish)(/[A-Za-z0-9]+)*$",
    ),
    StringRule(
        "weak_crypto.weak_digest",
        "weak_crypto",
        "medium",
        "弱摘要算法名（MD5、SHA-1）",
        r"^(MD5|MD4|SHA-?1|HmacMD5|HmacSHA1)$",
        True,
    ),
    StringRule(
        "tls_trust.ats_key",
        "tls_trust",
        "low",
        "二进制里出现 NSAllowsArbitraryLoads 或 NSExceptionAllowsInsecureHTTPLoads 键名（检查 Info.plist 的实际取值）",
        r"NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads",
    ),
    StringRule(
        "tls_trust.trust_all",
        "tls_trust",
        "medium",
        "信任所有证书/主机名的常见写法",
        r"ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllCerts|trustAllHosts|AllowAllHostnameVerifier",
        True,
    ),
    StringRule(
        "unsafe_api.uiwebview",
        "unsafe_api",
        "medium",
        "使用已弃用的 UIWebView（字符串）",
        r"\bUIWebView\b",
    ),
    StringRule(
        "network.cleartext_url",
        "network_endpoints",
        "medium",
        "明文 http:// 或 ws:// 地址",
        r"\b(http|ws)://[^\s\"'<>\\]{3,}",
    ),
    StringRule(
        "network.https_url",
        "network_endpoints",
        "info",
        "https:// 或 wss:// 地址",
        r"\b(https|wss)://[^\s\"'<>\\]{3,}",
    ),
    StringRule(
        "network.ip_address",
        "network_endpoints",
        "low",
        "写死的 IPv4 地址",
        r"^(?:\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$",
    ),
    StringRule(
        "secrets.private_key",
        "secrets",
        "high",
        "PEM 私钥",
        r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
    ),
    StringRule(
        "secrets.certificate",
        "secrets",
        "info",
        "内置 PEM 证书（可能用于证书固定）",
        r"-----BEGIN CERTIFICATE-----",
    ),
    StringRule(
        "secrets.aws_access_key", "secrets", "high", "AWS 访问密钥 ID", r"\bAKIA[0-9A-Z]{16}\b"
    ),
    StringRule(
        "secrets.google_api_key",
        "secrets",
        "medium",
        "Google API 密钥",
        r"\bAIza[0-9A-Za-z_\-]{35}\b",
    ),
    StringRule(
        "secrets.stripe_live",
        "secrets",
        "high",
        "Stripe 线上密钥",
        r"\b[sr]k_live_[0-9a-zA-Z]{16,}\b",
    ),
    StringRule(
        "secrets.github_token", "secrets", "high", "GitHub 令牌", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"
    ),
    StringRule(
        "secrets.slack_token", "secrets", "high", "Slack 令牌", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"
    ),
    StringRule(
        "secrets.jwt",
        "secrets",
        "medium",
        "JWT",
        r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*",
    ),
    StringRule(
        "secrets.assignment",
        "secrets",
        "medium",
        "形如 api_key=... 或 password: ... 的写死凭据",
        r"\b(api[_-]?key|secret|passwd|password|access[_-]?token|client[_-]?secret)\b\s*[=:]\s*[\"']?[A-Za-z0-9+/_\-]{8,}",
        True,
    ),
    StringRule(
        "persistence.win_run_key",
        "persistence",
        "medium",
        "Windows 注册表自启动键路径（CurrentVersion\\Run）",
        r"Software\\Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce|RunServices)",
        True,
    ),
    StringRule(
        "persistence.linux_ld_preload",
        "persistence",
        "high",
        "Linux 动态链接器持久化/劫持线索（/etc/ld.so.preload 或 LD_AUDIT）",
        r"/etc/ld\.so\.preload|\bLD_AUDIT\b",
    ),
    StringRule(
        "network.linux_raw_socket",
        "network_endpoints",
        "medium",
        "Linux 原始套接字常量（AF_PACKET / SOCK_RAW）",
        r"\b(AF_PACKET|SOCK_RAW)\b",
    ),
)

# 与 URL/IP 规则一起用的白名单：这些主机几乎总是系统或框架自带，不值得报告。
BENIGN_URL_HOSTS = re.compile(
    r"^(https?|wss?)://(www\.apple\.com|apple\.com|ns\.adobe\.com|www\.w3\.org|w3\.org|"
    r"schemas\.android\.com|schemas\.xmlsoap\.org|schemas\.microsoft\.com|"
    r"schemas\.openxmlformats\.org|purl\.org|xmlpull\.org|java\.sun\.com|xml\.apache\.org|www\.opengis\.net|localhost|127\.0\.0\.1)(?=[/:?#]|$)",
    re.IGNORECASE,
)

# 熵检测：看起来像 base64/hex 的长字符串。
HIGH_ENTROPY = {
    "id": "secrets.high_entropy",
    "category": "secrets",
    "severity": "low",
    "title": "高熵字符串（可能是密钥、令牌或加密数据）",
    "min_length": 24,
    "max_length": 256,
    "min_entropy": 4.3,
    "charset": re.compile(r"^[A-Za-z0-9+/=_\-]+$"),
}

KEY_PREFIX_RULE_IDS = frozenset(rule.id for rule in STRING_RULES if rule.category == "secrets")


def _append_note(detail: str | None, note: str) -> str:
    if detail:
        return detail if note in detail else f"{detail}；{note}"
    return note


def is_ptrace_enum_noise(text: str) -> bool:
    """判断字符串或符号名是否为内核/崩溃报告器的 ptrace 枚举名表项（非真实反调试调用）。"""

    if not text or _REAL_PTRACE_MARKER_RE.search(text):
        return False
    return PTRACE_ENUM_TABLE_RE.search(text) is not None


def is_demangler_symbol(name: str) -> bool:
    """判断函数或符号名是否属于 Itanium/C++/Swift demangler。"""

    return bool(name) and DEMANGLER_SYMBOL_RE.search(name) is not None


def default_confidence(severity: str) -> str:
    """按严重度映射默认置信度等级（LIKELY / SUSPECT / WEAK）。"""

    return SEVERITY_CONFIDENCE.get(severity, "WEAK")


def denoise_finding(
    rule_id: str,
    severity: str,
    evidence: str,
    detail: str | None = None,
    *,
    enclosing_symbols: Iterable[str] = (),
    referenced_functions: Iterable[str] = (),
) -> tuple[str, str, str | None]:
    """对安全发现执行通用误报降噪，返回 (severity, confidence, detail)。

    规则：
    1. ptrace 枚举名表（PTRACE_EVENT_* / PTRACE_GET* / PTRACE_SET* / PTRACE_PEEK* / PTRACE_POKE* / PTRACE_O_*）
       触发的 anti_debug.ptrace（或非 PT_DENY_ATTACH 的 anti_debug 规则）降级为 info / WEAK；
       真实 ptrace / PT_DENY_ATTACH / syscall(SYS_ptrace) 保持原严重度。
    2. 所在函数/符号为 Itanium/C++/Swift demangler（__cxa_demangle / itanium_demangle /
       swift_demangle / cplus_demangle），或全部引用调用者均为 demangler 的发现降级为 info / WEAK。
    """

    new_severity = severity
    new_confidence = default_confidence(severity)
    new_detail = detail

    enclosing = tuple(str(name) for name in enclosing_symbols if name)
    refs = tuple(str(name) for name in referenced_functions if name)

    if rule_id.startswith("anti_debug.") and rule_id != "anti_debug.ptrace_deny_attach":
        if is_ptrace_enum_noise(evidence) or any(is_ptrace_enum_noise(sym) for sym in enclosing):
            new_severity = "info"
            new_confidence = "WEAK"
            new_detail = _append_note(new_detail, _PTRACE_ENUM_NOTE)

    if any(is_demangler_symbol(sym) for sym in enclosing) or (
        refs and all(is_demangler_symbol(fn) for fn in refs)
    ):
        new_severity = "info"
        new_confidence = "WEAK"
        new_detail = _append_note(new_detail, _DEMANGLER_NOTE)

    return new_severity, new_confidence, new_detail
