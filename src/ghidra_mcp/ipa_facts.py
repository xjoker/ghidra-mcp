"""IPA 的静态安全事实：ATS 例外域名、entitlements 摘要与第三方 SDK 识别。纯函数，不触碰 zip。"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

# ---- ATS ----------------------------------------------------------------------------------------

_ATS_FLAGS = {
    "NSAllowsArbitraryLoads": "allows_arbitrary_loads",
    "NSAllowsArbitraryLoadsInWebContent": "allows_arbitrary_loads_in_web_content",
    "NSAllowsArbitraryLoadsForMedia": "allows_arbitrary_loads_for_media",
    "NSAllowsLocalNetworking": "allows_local_networking",
}
_ATS_DOMAIN_FLAGS = {
    "NSIncludesSubdomains": "includes_subdomains",
    "NSExceptionAllowsInsecureHTTPLoads": "allows_insecure_http",
    "NSExceptionRequiresForwardSecrecy": "requires_forward_secrecy",
    "NSRequiresCertificateTransparency": "requires_certificate_transparency",
    "NSThirdPartyExceptionAllowsInsecureHTTPLoads": "third_party_allows_insecure_http",
}
_ATS_DOMAIN_VALUES = {
    "NSExceptionMinimumTLSVersion": "minimum_tls_version",
    "NSThirdPartyExceptionMinimumTLSVersion": "third_party_minimum_tls_version",
}
_WEAK_TLS = {"TLSv1.0", "TLSv1.1"}


def ats_facts(ats: Any) -> dict[str, Any]:
    """NSAppTransportSecurity 的可读摘要：全局开关、逐域名例外与风险提示。"""

    config = ats if isinstance(ats, dict) else {}
    flags = {name: config.get(key) is True for key, name in _ATS_FLAGS.items()}
    domains_value = config.get("NSExceptionDomains")
    domains_value = domains_value if isinstance(domains_value, dict) else {}
    domains = []
    for domain, raw in sorted(domains_value.items()):
        raw = raw if isinstance(raw, dict) else {}
        row: dict[str, Any] = {"domain": str(domain)}
        for key, name in _ATS_DOMAIN_FLAGS.items():
            if key in raw:
                row[name] = raw[key] is True
        for key, name in _ATS_DOMAIN_VALUES.items():
            if isinstance(raw.get(key), str):
                row[name] = raw[key]
        domains.append(row)
    risks: list[str] = []
    if flags["allows_arbitrary_loads"]:
        risks.append("NSAllowsArbitraryLoads 为 true：全局关闭 ATS，明文 HTTP 与弱 TLS 均被允许")
    for row in domains:
        if row.get("allows_insecure_http"):
            risks.append(f"{row['domain']} 允许明文 HTTP")
        if row.get("minimum_tls_version") in _WEAK_TLS:
            risks.append(f"{row['domain']} 允许 {row['minimum_tls_version']}")
    return {
        "present": bool(config),
        **flags,
        "exception_domains": domains,
        "risks": risks,
    }


# ---- entitlements -------------------------------------------------------------------------------

_ENTITLEMENT_KEYS = {
    "keychain_access_groups": "keychain-access-groups",
    "application_groups": "com.apple.security.application-groups",
    "associated_domains": "com.apple.developer.associated-domains",
    "get_task_allow": "get-task-allow",
    "aps_environment": "aps-environment",
    "application_identifier": "application-identifier",
    "team_identifier": "com.apple.developer.team-identifier",
}


def entitlement_facts(entitlements: Any) -> dict[str, Any]:
    """从 entitlements 字典取出分析时最常看的键；没有的键为 None。"""

    source = entitlements if isinstance(entitlements, dict) else {}
    return {name: source.get(key) for name, key in _ENTITLEMENT_KEYS.items()}


# ---- 第三方 SDK ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SdkRule:
    name: str
    category: str
    pattern: str  # 对 bundle id 与框架目录名（不含 .framework）不区分大小写的 re.search


# 一行一个 SDK；新增 SDK 只加一行。pattern 对 bundle id 与框架名都试一遍。
SDK_RULES: tuple[SdkRule, ...] = (
    SdkRule("Firebase", "analytics", r"^(com\.google\.)?firebase|^Firebase[A-Z]|^com\.firebase"),
    SdkRule("Google Analytics", "analytics", r"GoogleAppMeasurement|^com\.google\.GoogleAnalytics"),
    SdkRule("Crashlytics", "crash", r"crashlytics|^FirebaseCrashlytics"),
    SdkRule("Facebook SDK", "social", r"^FBSDK|^FBAEMKit|^FBSDKCoreKit|com\.facebook\.sdk"),
    SdkRule("Google Sign-In", "auth", r"^GoogleSignIn|^GTMAppAuth|^GTMSessionFetcher"),
    SdkRule("Google Mobile Ads", "ads", r"^GoogleMobileAds|^UserMessagingPlatform|googlemobileads"),
    SdkRule("Google Maps", "maps", r"^GoogleMaps|^GoogleMapsBase|^GoogleMapsCore"),
    SdkRule("AppsFlyer", "attribution", r"^AppsFlyer|com\.appsflyer"),
    SdkRule("Adjust", "attribution", r"^Adjust(Sdk)?$|com\.adjust"),
    SdkRule("Branch", "attribution", r"^Branch$|io\.branch"),
    SdkRule("Kochava", "attribution", r"^Kochava|com\.kochava"),
    SdkRule("Singular", "attribution", r"^Singular(SDK)?$|com\.singular"),
    SdkRule("Amplitude", "analytics", r"^Amplitude|com\.amplitude"),
    SdkRule("Mixpanel", "analytics", r"^Mixpanel|com\.mixpanel"),
    SdkRule("Segment", "analytics", r"^Segment|^Analytics$|com\.segment"),
    SdkRule("Datadog", "analytics", r"^Datadog|com\.datadoghq"),
    SdkRule("Sentry", "crash", r"^Sentry|io\.sentry"),
    SdkRule("Bugsnag", "crash", r"^Bugsnag|com\.bugsnag"),
    SdkRule("Bugly", "crash", r"^Bugly|com\.tencent\.bugly"),
    SdkRule("New Relic", "crash", r"^NewRelic|com\.newrelic"),
    SdkRule("App Center", "crash", r"^AppCenter|com\.microsoft\.appcenter"),
    SdkRule("Instabug", "crash", r"^Instabug|com\.instabug"),
    SdkRule("OneSignal", "push", r"^OneSignal|com\.onesignal"),
    SdkRule("Braze", "push", r"^Braze|^Appboy|com\.braze|com\.appboy"),
    SdkRule("Airship", "push", r"^Airship|com\.urbanairship"),
    SdkRule("JPush", "push", r"^JPush|^JCore|cn\.jiguang"),
    SdkRule("Umeng", "analytics", r"^UMCommon|^UMAnalytics|^UMPush|com\.umeng"),
    SdkRule("Stripe", "payment", r"^Stripe|com\.stripe"),
    SdkRule("PayPal", "payment", r"^PayPal|^Braintree|com\.paypal|com\.braintree"),
    SdkRule("Alipay", "payment", r"^AlipaySDK|com\.alipay"),
    SdkRule("WeChat OpenSDK", "social", r"^WechatOpenSDK|^WeChatSDK|com\.tencent\.wechat"),
    SdkRule("Tencent QQ SDK", "social", r"^TencentOpenAPI|com\.tencent\.tencentopenapi"),
    SdkRule("Baidu SDK", "maps", r"^BaiduMap|^BMK|com\.baidu"),
    SdkRule("Mapbox", "maps", r"^Mapbox|com\.mapbox"),
    SdkRule("Alamofire", "networking", r"^Alamofire|org\.cocoapods\.Alamofire"),
    SdkRule("AFNetworking", "networking", r"^AFNetworking|org\.cocoapods\.AFNetworking"),
    SdkRule("Moya", "networking", r"^Moya"),
    SdkRule("Apollo GraphQL", "networking", r"^Apollo"),
    SdkRule("gRPC", "networking", r"^grpc|^GRPC"),
    SdkRule("SwiftProtobuf", "serialization", r"^SwiftProtobuf"),
    SdkRule("SDWebImage", "images", r"^SDWebImage"),
    SdkRule("Kingfisher", "images", r"^Kingfisher"),
    SdkRule("Lottie", "ui", r"^Lottie|com\.airbnb\.lottie"),
    SdkRule("SnapKit", "ui", r"^SnapKit"),
    SdkRule("RxSwift", "reactive", r"^Rx(Swift|Cocoa|Relay|Runtime)"),
    SdkRule("Realm", "storage", r"^Realm|io\.realm"),
    SdkRule("SQLCipher", "storage", r"sqlcipher"),
    SdkRule("Keychain wrapper", "storage", r"^KeychainAccess|^SAMKeychain|^Valet"),
    SdkRule("Auth0", "auth", r"^Auth0|^Lock$|com\.auth0"),
    SdkRule("Okta", "auth", r"^Okta|com\.okta"),
    SdkRule("Microsoft MSAL", "auth", r"^MSAL|com\.microsoft\.identity"),
    SdkRule("AWS SDK", "cloud", r"^AWS(Core|Cognito|S3|Mobile)|com\.amazonaws"),
    SdkRule("Intercom", "support", r"^Intercom|io\.intercom"),
    SdkRule("Zendesk", "support", r"^Zendesk|^SupportSDK|com\.zendesk"),
    SdkRule("Twilio", "communication", r"^Twilio|com\.twilio"),
    SdkRule("Agora", "communication", r"^Agora|io\.agora"),
    SdkRule("WebRTC", "communication", r"^WebRTC|org\.webrtc"),
    SdkRule("Flutter", "framework", r"^Flutter$|io\.flutter"),
    SdkRule("React Native", "framework", r"^React$|^RCT|^hermes|org\.cocoapods\.React"),
    SdkRule("Unity", "framework", r"^UnityFramework|com\.unity3d"),
    SdkRule("Cordova / Capacitor", "framework", r"^Cordova|^Capacitor|io\.ionic"),
    SdkRule("Xamarin / Mono", "framework", r"^Mono|xamarin"),
)

_SDK_PATTERNS = tuple((rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in SDK_RULES)


def identify_sdks(bundles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """按 bundle id 与框架目录名在 SDK_RULES 里查表；每个 SDK 汇总命中它的 bundle。"""

    found: dict[str, dict[str, Any]] = {}
    for bundle in bundles:
        if bundle.get("kind") not in {"framework", "app_extension", "dylib"}:
            continue
        stem = str(bundle.get("name_on_disk") or "")
        candidates = [value for value in (stem, bundle.get("bundle_id")) if value]
        for rule, pattern in _SDK_PATTERNS:
            if any(pattern.search(value) for value in candidates):
                entry = found.setdefault(
                    rule.name,
                    {"name": rule.name, "category": rule.category, "version": None, "evidence": []},
                )
                entry["evidence"].append(bundle["path"])
                if entry["version"] is None:
                    entry["version"] = bundle.get("version")
                break
    return sorted(found.values(), key=lambda item: (item["category"], item["name"]))
