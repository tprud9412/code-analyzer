"""앱 점검표: 푼 앱마다 OWASP MASWE(모바일 앱에서 생기는 약점 78가지)의 항목을 한 줄씩 채운다 → app_checklist.json / APP_CHECKLIST.md

  문제           취약해 보이는 코드나 설정을 찾았다 (후보로 이어진다)
  확인           약한 신호만 있다
  양호           설정을 읽어 괜찮은 것을 보았다
  방어 있음      막는 코드가 보인다 (실제로 막는지는 실행해 보아야 안다)
  방어 없음      앱 코드에서 막는 코드를 찾지 못했다
  판단 불가      보호 솔루션이나 글자 암호화 때문에, 또는 로직이 읽지 못하는 파일(Flutter · Hermes · .NET)에 있어 보이지 않는다
  나온 것 없음   규칙으로 보았고 걸린 것이 없다
  직접 확인      코드만으로는 정할 수 없다 (무엇을 볼지 적어 둔다)

정규식을 쓰지 않는다. 앱의 코드 밖으로 아무것도 보내지 않는다."""
from __future__ import annotations

import json
from pathlib import Path

from . import appchecks, appsurface
from .common import read_source

AND, IOS = "android", "ios"
_TLS_RULES = ("tls-any", "tls-host", "android-nsc-user-ca", "java-trust-all*", "java-trust-mgr", "android-trust-all", "android-handler-proceed", "android-hostname-verify-true", "swift-trust-all", "java-weak-tls")
# (번호, 갈래, 제목, 문제로 보는 규칙들, 막는 코드의 이름, 플랫폼, 직접 볼 것)
ITEMS = (
    ("0001", "저장", "앱 전용 저장소에 비밀값을 그대로 둔다", ("store-plain", "file-open", "android-prefs-secret", "android-prefs-tainted", "android-sql-secret", "swift-defaults-secret", "swift-plaintext-store"), "", "", "설정 파일 · DB · 캐시를 열어 토큰 · 비밀번호가 그대로 있는지"),
    ("0002", "저장", "다른 앱이 읽을 수 있는 곳에 비밀값을 둔다", ("store-shared", "android-temp-external", "android-world-mode*", "ios-file-sharing"), "", "", "외부 저장소에 만든 파일의 내용"),
    ("0003", "저장", "암호 열쇠를 열쇠 보관소(Keystore · Keychain) 밖에 둔다", ("key-plain", "key-device"), "keystore", "", "열쇠를 만드는 곳과 꺼내는 곳"),
    ("0004", "저장", "앱 파일에 비밀값이 적혀 있다", ("key-fixed", "secret-local", "app-key-file", "hardcoded-*", "java-hardcoded-*", "mobile-hardcoded-*", "android-strings-secret", "ios-embedded-secret", "android-client-*", "json-secret", "aws-cognito-pool-id"), "", "", "그 값으로 서버나 외부 서비스에 무엇을 할 수 있는지"),
    ("0005", "저장", "로그에 비밀값이 남는다", ("leak-log", "leak-url", "android-log-secret*", "swift-log-secret"), "", "", "배포판에서도 로그가 나오는지"),
    ("0006", "저장", "비밀값이 백업에 들어간다", ("android-backup-debug",), "", "", "백업에서 빼는 설정(allowBackup · dataExtractionRules · isExcludedFromBackup)"),
    ("0007", "암호", "암호화 방식이 약하다", ("iv-fixed", "java-weak-cipher*", "swift-weak-cipher", "android-custom-xor", "java-static-iv"), "", "", "무엇을 암호화하는지, 인증값(GCM)이 붙는지"),
    ("0008", "암호", "해시가 약하다", ("java-weak-hash*", "swift-weak-hash"), "", "", "비밀번호나 서명에 쓰는 해시인지"),
    ("0009 · 0010 · 0011", "암호", "메시지 인증 · 서명을 만들고 확인하는 방법", (), "", "", "요청 서명이 있으면 어떤 값까지 서명에 들어가는지, 서버가 확인하는지"),
    ("0012", "암호", "예측할 수 있는 난수를 쓴다", ("seed-fixed", "java-weak-random*"), "", "", "토큰 · 인증번호를 앱이 만드는지"),
    ("0013", "암호", "암호 열쇠가 짧다", ("key-short", "java-weak-keysize"), "", "", ""),
    ("0014", "암호", "비밀번호로 열쇠를 만드는 방법이 약하다", ("kdf-weak",), "", "", "반복 횟수와 솔트"),
    ("0015", "암호", "열쇠를 바꾸지 않는다", (), "", "", "오래된 열쇠를 버리고 새로 만드는 때가 있는지"),
    ("0016", "암호", "보관소의 열쇠를 조건 없이 쓸 수 있다", ("bio-key-free", "keychain-open", "swift-keychain-always"), "", "", "열쇠마다 인증 조건 · 잠금 해제 조건이 있는지"),
    ("0017", "암호", "기기에 화면 잠금이 있는지 확인한다", (), "lock", "", ""),
    ("0018", "인증", "로그인하지 않아도 열리는 화면 · 기능", ("android-exported*", "android-fragment-injection"), "", AND, "공개된 화면을 바로 열었을 때 로그인 화면으로 보내는지"),
    ("0019", "인증", "비밀번호 자동 채우기를 막지 않는다", (), "", "", "비밀번호 관리자가 채울 수 있는지"),
    ("0020", "인증", "생체 인증 · 앱 잠금을 앱 혼자 판단한다", ("bio-bool", "pin-local", "android-biometric-no-crypto"), "", "", "인증이 끝난 뒤 서버나 보관소의 열쇠를 거치는지"),
    ("0021 · 0022", "인증", "지문 대신 비밀번호로, 또는 새로 등록한 지문으로도 통과된다", ("bio-weak",), "", "", "지문을 새로 등록하면 다시 확인하는지"),
    ("0023", "인증", "중요한 기능 앞에서 다시 인증한다", (), "", "", "송금 · 출금 · 비밀번호 변경 · 기기 등록 앞에서 다시 묻는지"),
    ("0024", "인증", "로그아웃한 뒤에도 데이터가 남는다", (), "logout", "", "로그아웃하는 코드가 토큰 · 쿠키 · 웹뷰 저장소 · 캐시를 지우고 서버의 세션도 끊는지"),
    ("0025", "인증", "거래를 나중에 부인할 수 없게 한다", (), "", "", "거래 요청에 기기 열쇠의 서명이 붙는지"),
    ("0026", "통신", "암호화하지 않은 통신", ("android-cleartext", "cleartext-http-const", "swift-cleartext-http", "android-res-cleartext-url", "ios-ats-*", "ios-cleartext-url", "android-mixed-content*"), "", "", "http:// 주소로 실제 요청이 나가는지"),
    ("0027", "통신", "서버의 인증서를 제대로 확인하지 않는다", _TLS_RULES, "", "", ""),
    ("0028", "통신", "인증서를 고정한다", (), "pinning", "", ""),
    ("0029", "플랫폼", "딥링크로 들어온 값을 믿는다", ("android-deeplink", "android-nav-deeplink", "ios-url-scheme*", "ios-universal-link", "ios-input-handler", "android-webview-url", "swift-webview-load", "swift-open-url", "swift-redirect", "java-weak-host-check"), "", "", "딥링크마다 어떤 화면이 열리고 어떤 값을 쓰는지"),
    ("0030", "플랫폼", "비밀값을 클립보드에 복사한다", ("leak-clip", "android-clipboard-secret"), "", "", ""),
    ("0031", "플랫폼", "앱 확장 · 다른 앱의 키보드", (), "keyboard", IOS, "앱 확장이 로그인 정보를 함께 쓰는지"),
    ("0032", "플랫폼", "앱 사이에 주고받는 요청(인텐트)을 믿는다", ("android-intent-redirect", "android-parse-uri", "android-pendingintent-mutable", "android-implicit-*", "android-dynamic-receiver", "fileprovider-broad", "android-provider-grant-uri", "android-explicit-intent", "sms-out", "android-setresult-intent"), "", AND, ""),
    ("0033", "플랫폼", "웹 페이지에 앱 기능을 내준다", ("bridge-power", "android-js-iface"), "", "", "내준 기능마다 어느 페이지가 부를 수 있는지"),
    ("0034", "플랫폼", "웹뷰가 앱의 파일을 읽을 수 있다", ("android-webview-file", "web-file"), "", "", ""),
    ("0035", "플랫폼", "웹뷰에 믿을 수 없는 페이지가 열린다", ("android-webview-html", "android-webview-dom-xss", "swift-webview-html", "swift-jscontext", "embedded-html-dom-sink", "web-grant", "web-safe-off", "android-webview-url", "swift-webview-load", "android-js-enabled"), "", "", ""),
    ("0036", "플랫폼", "입력칸이 비밀값을 가리지 않거나 키보드가 기억한다", ("android-keyboard-cache",), "", "", ""),
    ("0037", "플랫폼", "알림에 비밀값이 보인다", ("leak-notify",), "", "", "잠금 화면에 보이는 푸시 내용"),
    ("0038", "플랫폼", "화면 캡처 · 최근 앱 화면을 막는다", ("android-no-flag-secure",), "secure_flag", "", ""),
    ("0039", "플랫폼", "다른 앱이 화면을 덮는 것을 막는다", (), "overlay", AND, ""),
    ("0040", "플랫폼", "접근성 서비스를 악용하는 앱을 살핀다", (), "a11y", AND, ""),
    ("0041", "코드", "오래된 기기를 지원한다", (), "@minimum", "", ""),
    ("0042", "코드", "최신 플랫폼의 보호를 쓴다", (), "@target", AND, ""),
    ("0043", "코드", "옛 버전을 쓰지 못하게 업데이트를 강제한다", (), "update", "", "서버가 옛 버전의 요청을 거절하는지"),
    ("0044", "코드", "취약한 라이브러리를 쓴다", ("vulnerable-dependency",), "", "", "함께 들어간 라이브러리의 버전"),
    ("0045", "코드", "컴파일러의 보호를 쓴다", ("binary-hardening",), "", "", ""),
    ("0046", "코드", "더 이상 쓰지 말라는 기능을 쓴다", ("ios-risky-import", "java-default-httpclient"), "", "", ""),
    ("0047", "코드", "보안 기능을 직접 만들어 쓴다", ("android-custom-xor",), "", "", ""),
    ("0048", "코드", "원하지 않는 코드가 들어 있다", (), "", "", "함께 들어간 광고 · 통계 도구가 무엇을 모으는지"),
    ("0049", "코드", "실행 중에 코드를 불러온다", ("android-dynamic-code", "android-dex-load", "android-pkg-context-code"), "", "", ""),
    ("0050", "코드", "밖에서 온 값을 그대로 쓴다", ("@injection", "share-name"), "", "", ""),
    ("0051", "변조 대응", "루팅 · 탈옥한 기기를 알아낸다", (), "root", "", ""),
    ("0053", "변조 대응", "에뮬레이터를 알아낸다", (), "emulator", "", ""),
    ("0054 · 0056", "변조 대응", "기기와 앱이 진짜인지 서버가 확인한다", (), "attest", "", "앱이 받은 증명을 서버가 확인하는지"),
    ("0057", "변조 대응", "앱이 고쳐졌는지 확인한다", ("android-debug-cert", "android-v1-signature-only"), "integrity", "", ""),
    ("0058 · 0065", "변조 대응", "후킹 도구를 알아낸다", (), "hook", "", ""),
    ("0059", "변조 대응", "코드 이름을 난독화한다", (), "@names", "", ""),
    ("0060", "변조 대응", "글자 · 리소스를 난독화한다", (), "@texts", "", ""),
    ("0061", "변조 대응", "디버그 정보 · 시험용 코드가 남아 있다", ("dev-left",), "", "", "숨은 개발자 메뉴"),
    ("0062", "변조 대응", "통신 내용을 한 번 더 암호화한다", (), "", "", "TLS 를 풀어도 요청 본문이 읽히는지"),
    ("0063", "변조 대응", "디버그가 켜진 채 나간다", ("android-app-debuggable", "android-debuggable", "android-app-testonly", "ios-get-task-allow", "android-webview-debug"), "@debug", "", ""),
    ("0064", "변조 대응", "디버거를 알아낸다", (), "antidebug", "", ""),
    ("0052 · 0055", "변조 대응", "앱 복제 도구 · 악성 앱을 알아낸다", (), "", "", "보호 솔루션의 설정"),
    ("0066", "개인정보", "필요 이상의 권한을 받는다", (), "@permissions", "", "권한마다 쓰는 기능이 있는지"),
    ("0068", "개인정보", "기기 번호로 사용자를 추적한다", (), "ids", "", "모은 번호를 어디로 보내는지"),
    ("0067 · 0069–0078", "개인정보", "처리방침 · 동의 · 보관 기간 · 추적 도메인", (), "", "", "문서와 화면을 보고 판단한다 (코드로는 정할 수 없다)"),
)
# 막는 코드의 흔적. Android 는 앱을 풀 때 이미 읽어 둔다 (appchecks.note_protections)
GUARDS = {
    AND: {k: toks for k, _t, toks in (*appchecks.PROTECTIONS, *appchecks.MORE)},
    IOS: {"root": ("Cydia", "cydia://", "/private/jailbreak", "ailbroken", "/usr/sbin/sshd", "MobileSubstrate"), "emulator": ("SIMULATOR_DEVICE_NAME", "isSimulator"), "antidebug": ("ptrace(", "sysctl(", "isDebugged", "P_TRACED"),
          "hook": ("frida", "FridaGadget", "cynject", "DYLD_INSERT_LIBRARIES", "MobileSubstrate"), "integrity": ("embedded.mobileprovision", "DCAppAttestService", "_CodeSignature"), "attest": ("DCAppAttestService", "DCDevice"),
          "pinning": ("SecTrustGetCertificateAtIndex", "SecTrustCopyCertificateChain", "TrustKit", "AFSecurityPolicy", "ServerTrustManager", "pinnedCertificates", "SecCertificateCopyData"),
          "secure_flag": ("userDidTakeScreenshot", "UIApplicationUserDidTakeScreenshot", "isCaptured", "capturedDidChange"), "keystore": ("SecItemAdd", "SecKeyCreateRandomKey", "kSecAttrTokenIDSecureEnclave"),
          "keyboard": ("shouldAllowExtensionPointIdentifier",), "update": ("forceUpdate", "ForceUpdate", "강제 업데이트", "업데이트가 필요", "필수 업데이트"), "lock": ("kSecAttrAccessibleWhenPasscodeSet", "canEvaluatePolicy"),
          "ids": ("identifierForVendor", "advertisingIdentifier")}}
_BY_FILE = ("0006", "0044", "0045")                      # 코드가 아니라 설정과 파일로 정하는 항목
_LOGOUT = ("logout", "signout", "log_out", "sign_out", "dologout", "requestlogout")
_DANGER = ("CAMERA", "RECORD_AUDIO", "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
           "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "SYSTEM_ALERT_WINDOW", "QUERY_ALL_PACKAGES", "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "GET_ACCOUNTS", "BODY_SENSORS")
_INJECT = frozenset(("SQLI", "NOSQLI", "CMDI", "CODE", "PATH", "LFI", "XSS", "SSTI", "XXE", "DESER", "SSRF", "LDAP", "XPATH", "REFLECT", "PROTO"))
STATES = ("문제", "방어 없음", "확인", "직접 확인", "판단 불가", "방어 있음", "양호", "나온 것 없음")


def _what(c: dict) -> str:
    """점검표에 쓸 짧은 말. 값을 따라가지 않고 줄만 찾은 것은 그 줄을 보인다"""
    t = c["title"].rpartition(" — ")[2]
    if t.endswith("(값 추적 없음))"):
        t = next((str(e["code"]).strip() for e in c.get("evidence") or [] if e.get("kind") == "sink" and e.get("code")), t)
    return t[:120]


def _is(rule: str, wants: tuple) -> bool:
    return any(rule == w or w.endswith("*") and rule.startswith(w[:-1]) for w in wants)


class App:
    """앱 하나: 표면 목록 · 푼 기록 · 이 앱의 후보 · 막는 코드의 흔적"""

    def __init__(self, g, repo: str, surface: dict, unpack: dict, cands: list):
        self.g, self.repo, self.s, self.u, self.cands = g, repo, surface, unpack, cands
        self.os = surface.get("platform") or AND
        self.seen = dict(surface.get("protections") or {})
        self.unread = next((f for f in surface.get("frameworks") or [] if f.endswith(appchecks.UNREAD)), "")
        home = "/".join(str(surface.get("package") or "").split(".")[:2]) if self.os == AND else ".swift"
        self.part = len(home) > 3 and sum(home in f for f in g.repo_files.get(repo, ())) > 20          # 읽은 코드도 넉넉한 앱(화면 일부만 Flutter)
        self.hidden = bool(surface.get("protections_hidden") or (unpack.get("scrambled") or {}).get("methods")) and not (unpack.get("shield") or unpack.get("hidden_texts"))
        self._scan()

    def _scan(self) -> None:
        want = {} if self.s.get("guards_read") == len(appchecks.MORE) else {k: v for k, v in GUARDS[self.os].items() if k not in self.seen}
        for file in self.g.repo_files.get(self.repo, ()):
            if not want:
                break
            if not str(file).endswith((".java", ".kt", ".swift")):
                continue
            try:
                text = read_source(Path(self.g.root) / self.repo / file)
            except OSError:
                continue
            for k in list(want):
                t = next((t for t in want[k] if t in text), None)
                if t:
                    self.seen[k] = {"file": file, "line": text.count("\n", 0, text.find(t)) + 1, "token": t}
                    del want[k]
        outs = [f for f in self.g.funcs.values() if f["repo"] == self.repo and f["name"].lower() in _LOGOUT and f.get("has_body", True)]
        if outs:
            self.seen["logout"] = {"file": outs[0]["file"], "line": outs[0]["line"], "token": ", ".join(f"{(f.get('cls') or '').rsplit('.', 1)[-1]}.{f['name']}" for f in outs[:5])}

    # ------------------------------------------------------------------ 설정에서 바로 읽는 것
    def fact(self, key: str) -> tuple:
        s, app, u = self.s, self.s.get("application") or {}, self.u
        num = lambda k: int(s[k]) if str(s.get(k) or "").isdigit() else 0
        if key == "@minimum":
            if self.os == IOS:
                v = str(u.get("min_os") or "")
                return ("확인" if v and int(v.split(".")[0] or 0) < 15 else "양호", f"iOS {v} 부터 설치된다") if v else ("직접 확인", "")
            n = num("min_sdk")
            return ("확인" if n and n < 26 else "양호", f"minSdk {n}" + (" — Android 8.0 이전 기기는 인증서 · 저장소 보호가 약하다" if n and n < 26 else ""))
        if key == "@target":
            n = num("target_sdk")
            return ("확인" if n and n < 34 else "양호", f"targetSdk {n}")
        if key == "@names":
            r = u.get("obfuscated_ratio")
            if self.os == IOS or r is None:
                return "직접 확인", "Swift · Objective-C 의 이름은 앱에 남는다" if self.os == IOS else "클래스와 함수의 이름이 a · b 처럼 바뀌어 있는지 본다"
            return ("방어 있음" if r >= 0.25 or u.get("packers") else "방어 없음", f"짧은 이름 비율 {r:.0%}" + (", 보호 솔루션 " + ", ".join(map(str, u["packers"][:2])) if u.get("packers") else ""))
        if key == "@texts":
            sh = u.get("shield") or {}
            if sh.get("product"):
                return "방어 있음", f"{sh['product']} {sh.get('version') or ''} — 이 도구가 글자 · 숫자 {sh.get('texts') or 0:,}곳을 되돌려 읽었다"
            return ("방어 있음", "글자를 암호화해 두었다") if s.get("string_encryption") or u.get("hidden_texts") else ("방어 없음", "글자가 그대로 보인다")
        if key == "@debug":
            on = app.get("debuggable") if self.os == AND else (s.get("entitlements") or {}).get("get_task_allow")
            return ("문제", "디버그가 켜져 있다") if on else ("양호", "디버그가 꺼져 있다")
        if key == "@permissions":
            if self.os == IOS:
                got = [x.removeprefix("NS").removesuffix("UsageDescription") for x in (s.get("flags") or {}).get("usage_descriptions") or []]
            else:
                got = [x for p in s.get("uses_permissions") or [] if (x := str(p).rsplit(".", 1)[-1]) in _DANGER]
            return ("확인", f"{len(got)}개: " + ", ".join(got[:12])) if got else ("양호", "민감한 권한을 받지 않는다")
        return "직접 확인", ""

    def row(self, item: tuple) -> dict:
        no, group, title, rules, guard, _os, todo = item
        hits = [c for c in self.cands if _is(str((c.get("facts") or {}).get("rule") or ""), rules) or "@injection" in rules and c["type"] == "INJECTION" and c.get("cat") in _INJECT] if rules else []
        strong = [c for c in hits if c["priority"] in ("P1", "P2") and c.get("tier") != "low"]
        at = [{"file": c["file"], "line": c["line"], "key": c["key"], "title": _what(c), "priority": c["priority"]} for c in (strong or hits)[:12]]
        state, why = "", ""
        if strong:
            state, why = "문제", f"{len(strong)}건" + (f" (P1 {n}건)" if (n := sum(c["priority"] == "P1" for c in strong)) else "")
        elif guard.startswith("@"):
            state, why = self.fact(guard)
        elif guard in ("ids", "logout") and guard in self.seen:
            h = self.seen[guard]
            state, why, at = "직접 확인", h["token"], [{"file": h["file"], "line": h["line"]}]
        elif guard and guard in self.seen:
            h = self.seen[guard]
            state, why, at = "방어 있음", str(h["token"]), [{"file": h["file"], "line": h["line"]}]
            if h["file"].startswith("vendor/"):
                state, why = "확인", f"{why} — 앱에 함께 든 외부 코드에 있다. 앱이 그 코드를 부르는지 본다"
        elif guard == "pinning" and (self.s.get("network") or {}).get("pins"):
            state, why = "방어 있음", "네트워크 보안 설정의 pin-set"
        elif guard == "ids":
            state, why = "양호", "기기 번호를 읽는 코드가 없다"
        elif guard and guard != "logout":
            packed = self.u.get("packers") and guard in ("root", "emulator", "antidebug", "integrity", "hook")
            state, why = ("판단 불가", "보호 솔루션이 들어 있다: " + ", ".join(map(str, self.u["packers"][:2]))) if packed else ("판단 불가", "글자가 암호화돼 보이지 않는다") if self.hidden else ("방어 없음", "앱 코드에서 찾지 못했다")
        elif hits:
            state, why = "확인", f"약한 신호 {len(hits)}건"
        elif rules:
            state = "나온 것 없음"
        else:
            state = "직접 확인"
        if self.unread and state in ("나온 것 없음", "방어 없음") and no not in _BY_FILE:
            state, why = (state, "읽은 코드에서는 없다. 읽지 못한 부분: " + self.unread) if self.part else ("판단 불가", "앱의 로직을 읽지 못했다: " + self.unread)
        return {"no": no, "group": group, "title": title, "state": state, "why": why, "places": at, "todo": todo}


def build(g, cands: list, low: list | None = None) -> list:
    """푼 앱(APP_SURFACE.json 이 있는 저장소)마다 점검표 하나"""
    out = []
    for repo in sorted(g.repo_files):
        surface = appsurface.load(Path(g.root) / repo)
        if not surface:
            continue
        try:
            unpack = json.loads((Path(g.root) / repo / "APP_UNPACK.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            unpack = {}
        app = App(g, repo, surface, unpack, [c for c in [*cands, *(low or [])] if c["repo"] == repo])
        rows = [app.row(i) for i in ITEMS if not i[5] or i[5] == app.os]
        out.append({"repo": repo, "platform": app.os, "package": surface.get("package") or "", "rows": rows, "count": {s: n for s in STATES if (n := sum(r["state"] == s for r in rows))}})
    return out


def to_markdown(apps: list) -> str:
    L = ["# 앱 점검표", "", "항목은 [OWASP MASWE](https://mas.owasp.org/MASWE/) 의 번호를 따른다. 디컴파일한 코드와 설정만 보고 채웠다: `방어 있음` 은 막는 코드가 보인다는 뜻이고, 실제로 막는지는 앱을 실행해 확인한다."]
    for a in apps:
        L += ["", f"## {a['repo']} ({'iOS' if a['platform'] == IOS else 'Android'} {a['package']})", "", " · ".join(f"{k} {n}" for k, n in a["count"].items()), "", "| 번호 | 갈래 | 항목 | 상태 | 근거 | 직접 볼 것 |", "|---|---|---|---|---|---|"]
        for r in a["rows"]:
            at = ", ".join(f"{p['file'].rsplit('/', 1)[-1]}:{p['line']}" for p in r["places"][:4])
            L.append("| " + " | ".join(str(x).replace("|", "/").replace("\n", " ") for x in (r["no"], r["group"], r["title"], r["state"], " — ".join(x for x in (r["why"], at) if x), r["todo"])) + " |")
    return "\n".join(L) + "\n"


def write(g, cands: list, low: list | None, out_dir: Path) -> list:
    apps = build(g, cands, low)
    for name in ("app_checklist.json", "APP_CHECKLIST.md"):
        if not apps:
            (out_dir / name).unlink(missing_ok=True)
    if apps:
        (out_dir / "app_checklist.json").write_text(json.dumps(apps, ensure_ascii=False, indent=1), encoding="utf-8")
        (out_dir / "APP_CHECKLIST.md").write_text(to_markdown(apps), encoding="utf-8")
        for a in apps:
            print(f"[app] 점검표 {a['repo']}: " + " · ".join(f"{k} {n}" for k, n in a["count"].items()))
    return apps
