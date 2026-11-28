"""템플릿/SFC 처리.

1) .vue / .svelte 의 <script> 블록만 남기고 나머지는 공백으로 바꿔서 (줄 번호 유지) TS/JS 파서로 넘긴다.
2) 템플릿 파일에서 이스케이프 없이 출력하는 구문(XSS)과 템플릿 엔진 동적 평가(SSTI)를 정규식으로 찾는다.
   - 파서가 없는 영역이라 '후보'로만 남기고, 값 흐름은 AI/사람이 확인한다 (놓치지 않는 것이 목적).
"""
from __future__ import annotations

import re
from pathlib import Path

SFC_EXT = {".vue", ".svelte"}
_SCRIPT_RE = re.compile(rb"(<script\b[^>]*>)(.*?)(</script\s*>)", re.S | re.I)


def sfc_script(src: bytes) -> tuple[bytes, str] | None:
    """SFC 에서 script 블록만 남긴 소스(같은 길이/같은 줄 번호)와 언어."""
    blocks = list(_SCRIPT_RE.finditer(src))
    if not blocks:
        return None
    out = bytearray(b" " * len(src))
    for i, ch in enumerate(src):
        if ch == 0x0A:
            out[i] = 0x0A
    lang = "javascript"
    for m in blocks:
        s, e = m.start(2), m.end(2)
        out[s:e] = src[s:e]
        if re.search(rb"lang\s*=\s*[\"'](ts|tsx|typescript)[\"']", m.group(1)):
            lang = "typescript"
    return bytes(out), lang


# (확장자 집합 또는 None=모든 템플릿 파일, 카테고리, 규칙 id, 정규식, 설명)
TEMPLATE_EXT = {".component.ts", ".jsp", ".jspx", ".jspf", ".tag", ".html", ".htm", ".vue", ".svelte", ".php", ".phtml", ".twig",
                ".blade.php", ".ejs", ".hbs", ".handlebars", ".mustache", ".ftl", ".ftlh", ".vm", ".j2", ".jinja",
                ".jinja2", ".njk", ".erb", ".tpl", ".pug", ".jade", ".cshtml", ".xhtml", ".thtml"}
# 빌드/설정/모바일 파일: 아래 전용 규칙만 적용 (템플릿 공통 규칙 제외)
CONFIG_EXT = {"makefile", ".mk", ".gradle", ".kts", ".sh", ".bash", ".properties", ".plist", ".xml", ".swift", ".kt", ".java"}
TEMPLATE_EXT |= CONFIG_EXT
_CLEAR = r"[\"']http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0|schemas\.|www\.w3\.org|xml\.|ns\.|java\.sun|xmlpull|purl\.org)"
TEMPLATE_RULES = [
    ({".kt", ".java", ".swift"}, "XSS", "embedded-html-dom-sink",
     re.compile(r"[\"][^\"]*(document\.write\s*\(|\.innerHTML\s*=|\.outerHTML\s*=)"),
     "앱/서버 코드 문자열에 담긴 HTML 의 DOM sink (WebView/응답으로 로드 시 DOM XSS)"),
    ({".java"}, "CONFIG", "jsonp-endpoint",
     re.compile(r"(?i)produces\s*=\s*\"application/(x-)?javascript|AbstractJsonpResponseBodyAdvice|setJsonpParameterNames|json2Jsonp\("),
     "JSONP 응답 (Referer/Origin 검증이 없으면 다른 사이트가 사용자 정보를 읽음: JSONP 하이재킹)"),
    ({".java", ".kt"}, "CONFIG", "hardcoded-secret-const",
     re.compile(r"(?i)(static\s+final\s+String|const\s+val|private\s+val|val)\s+"
                r"(?!\w*(HEADER|PARAM|NAME|FIELD|PREFIX|ATTR|COOKIE|URL|PATH|LABEL|HINT|ERROR|MSG|MESSAGE|TYPE|EXPIRE|KEY_ID))"
                r"\w*(SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|SIGNING_?KEY|JWT_?KEY|HMAC_?KEY)\w*\s*(:\s*String\s*)?=\s*"
                r"\"(?!(password|passwd|secret|token|key|pwd|changeme)\w*\")[^\"\s]{4,}\""),
     "코드에 하드코딩된 비밀값/서명 키 (유출 시 토큰 위조·복호화)"),
    ({".kt", ".java", ".swift"}, "CONFIG", "hardcoded-cred-map",
     re.compile(r"(?i)\b\w*(cred|password|passwd|pwd|secret|account|login)\w*\s*\[\s*\"[^\"]+\"\s*\]\s*=\s*\"[^\"]{4,}\""),
     "코드에 하드코딩된 계정/비밀번호"),
    ({".swift", ".kt", ".java", ".m"}, "CONFIG", "credential-plist",
     re.compile(r"(?i)[\"'][^\"']*(credential|password|secret|token)s?\.plist[\"']"), "자격증명을 평문 plist 파일로 저장/사용"),
    ({".kt", ".swift"}, "CONFIG", "cleartext-http-const",
     re.compile(r"(?i)\b\w*(url|host|endpoint|server|base|api)\w*\s*(:\s*\w+\??\s*)?=\s*" + _CLEAR), "평문 HTTP 주소 상수 (TLS 없이 전송)"),
    ({".java"}, "CONFIG", "cleartext-http-const",
     re.compile(r"(?i)\b(static\s+final\s+String|String)\s+\w*(url|host|endpoint|server|base|api)\w*\s*=\s*" + _CLEAR),
     "평문 HTTP 주소 상수 (TLS 없이 전송)"),
    ({".html", ".htm", ".njk", ".swig", ".ejs", ".hbs", ".twig", ".j2", ".jinja", ".jinja2"}, "XSS", "markdown-raw-output",
     re.compile(r"\{\{\s*(marked|markdown|md|markdownify)\s*\(|\|\s*(markdown|marked)\b(?!.*\|\s*(e|escape)\b)"),
     "마크다운을 HTML 로 변환해 그대로 출력 (raw HTML/스크립트 통과)"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-expr-request", re.compile(r"<%=\s*[^%]*request\.getParameter"),
     "JSP 표현식으로 요청 파라미터 직접 출력"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-el-param", re.compile(r"^(?!.*(c:out|escapeXml\()).*\$\{\s*(param|header|cookie)[.\[]"),
     "EL 로 요청 값 직접 출력 (c:out/fn:escapeXml 없음)"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-expr", re.compile(r"<%=(?![^%]*(escape|encode|cleanXSS|htmlEscape))"),
     "JSP 표현식 출력 (이스케이프 함수 없음)"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "XSS", "jsp-escape-off", re.compile(r"escapeXml\s*=\s*[\"']false"),
     "c:out escapeXml=false"),
    ({".jsp", ".jspx", ".jspf"}, "MISC", "jsp-scriptlet", re.compile(r"<%(?![=@\-!])"),
     "JSP 스크립틀릿 (Java 코드, 파서 미적용: 직접 확인 필요)"),
    (None, "XSS", "thymeleaf-utext", re.compile(r"th:utext\s*="), "Thymeleaf th:utext (이스케이프 없음)"),
    (None, "SSTI", "thymeleaf-preprocess", re.compile(r"__\$\{"), "Thymeleaf 전처리 식 __${...}__ (SSTI 가능)"),
    ({".php", ".phtml", ".blade.php"}, "XSS", "blade-raw", re.compile(r"\{!!"), "Blade {!! !!} (이스케이프 없음)"),
    ({".twig", ".j2", ".jinja", ".jinja2", ".njk", ".html", ".htm"}, "XSS", "jinja-safe",
     re.compile(r"\|\s*(safe|raw)\b|autoescape\s+(false|off)|\{%\s*autoescape\s+false"), "Jinja/Twig |safe, |raw, autoescape off"),
    ({".vue", ".html", ".htm"}, "XSS", "vue-v-html", re.compile(r"\bv-html\s*="), "Vue v-html"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "SSRF", "jstl-import-param",
     re.compile(r"<c:import\b[^>]*\burl\s*=\s*['\"]\$\{\s*(param|header|cookie)"), "JSTL c:import 의 URL 을 요청 값으로 결정 (SSRF/원격 XSLT)"),
    ({".jsp", ".jspx", ".jspf", ".tag"}, "CODE", "jstl-xslt",
     re.compile(r"<x:transform\b[^>]*\bxslt\s*=\s*['\"]\$\{"), "JSTL x:transform 스타일시트를 변수로 지정 (요청 값이면 XSLT 인젝션)"),
    # ---- 브라우저 스크립트 (페이지 안 <script>, .js): 클라이언트 측 보안 로직 / DOM XSS
    ({".php", ".phtml", ".html", ".htm", ".jsp", ".twig", ".blade.php", ".ejs", ".hbs", ".vue", ".erb", ".cshtml"}, "AUTH", "client-side-token",
     re.compile(r"(getElementById|querySelector)\(\s*['\"][#.]?(token|csrf|signature|sig|hash|otp|code)['\"]\s*\)\.value\s*=|"
                r"\b(token|signature|hash|otp)\s*=\s*(md5|sha1|sha256|SHA256|hex_sha256|btoa|rot13|CryptoJS\.\w+)\s*\("),
     "브라우저 스크립트가 보안 토큰을 직접 계산 (서버가 이 값을 신뢰하면 클라이언트 조작으로 우회)"),
    ({".php", ".phtml", ".jsp", ".twig", ".blade.php", ".ejs", ".erb"}, "XSS", "inline-dom-xss",
     re.compile(r"(document\.write(ln)?\s*\(|\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|\beval\s*\(|"
                r"\$\([^)]*\)\.html\s*\().{0,200}(location\.(href|hash|search)|document\.(URL|documentURI|referrer|cookie)|"
                r"window\.name|decodeURI(Component)?\s*\(\s*(location|document))"),
     "페이지 안 스크립트의 DOM XSS (URL/해시/referrer 값을 HTML/스크립트로 사용)"),
    ({".php", ".phtml", ".jsp", ".twig", ".blade.php", ".ejs", ".erb", ".html", ".htm"}, "XSS", "inline-dom-xss-var",
     re.compile(r"(?:var|let|const)\s+(\w+)\s*=\s*.{0,80}(location\.(href|hash|search)|document\.(URL|documentURI|referrer))"),
     "페이지 안 스크립트가 URL 값을 변수에 담음 (같은 스크립트에서 document.write/innerHTML 사용 여부 확인)"),
    # ---- 빌드/배포 스크립트 (Makefile, Gradle/Kotlin 스크립트, 쉘)
    ({"makefile", ".mk", ".gradle", ".kts", ".sh", ".bash"}, "CONFIG", "build-curl-pipe-sh",
     re.compile(r"(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b"), "원격 스크립트를 내려받아 바로 실행 (공급망 위험)"),
    ({"makefile", ".mk", ".gradle", ".kts", ".sh", ".bash"}, "CONFIG", "build-insecure-tls",
     re.compile(r"(curl\b[^\n]*\s(-k|--insecure)\b|wget\b[^\n]*--no-check-certificate|GIT_SSL_NO_VERIFY|strict-ssl\s*(=|\s)\s*false|"
                r"--trusted-host|isAllowInsecureProtocol\s*=\s*true|allowInsecureProtocol\s*(=|\()\s*true)"), "TLS 검증 끄기 / 평문 저장소 허용"),
    ({"makefile", ".mk", ".gradle", ".kts"}, "CONFIG", "build-http-repo",
     re.compile(r"(?i)(maven|url|uri|repositories?)[^\n]{0,40}[\"']http://(?!localhost|127\.0\.0\.1)"), "평문 HTTP 저장소/다운로드 주소 (중간자 변조 위험)"),
    ({"makefile", ".mk", ".gradle", ".kts", ".sh", ".bash", ".properties", ".plist", ".xml", ".swift", ".kt"}, "CONFIG", "hardcoded-secret",
     re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)\s*[:=]\s*[\"']?[A-Za-z0-9_\-+/=]{12,}"
                r"|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----|xox[baprs]-[0-9A-Za-z-]{10,}|gh[pousr]_[A-Za-z0-9]{30,}"),
     "하드코딩된 비밀값 (키/토큰/비밀번호)"),
    ({"makefile", ".mk"}, "CMDI", "make-shell-var",
     re.compile(r"\$\(shell\s[^)]*\$\((?!CURDIR|MAKEFILE_LIST|PWD)[A-Z_a-z]+\)"), "$(shell ...) 안에 외부에서 넘어올 수 있는 변수 사용 (make VAR=... 로 명령 주입)"),
    ({".gradle", ".kts"}, "CONFIG", "android-debuggable",
     re.compile(r"(debuggable|isDebuggable)\s*(=\s*)?true|minifyEnabled\s+false|isMinifyEnabled\s*=\s*false"), "릴리스 빌드 설정 점검 (디버그 가능/난독화 꺼짐)"),
    # ---- 모바일 매니페스트
    ({".plist"}, "CONFIG", "ios-ats-disabled",
     re.compile(r"<key>NSAllowsArbitraryLoads(InWebContent|ForMedia)?</key>\s*<true\s*/>|<key>NSExceptionAllowsInsecureHTTPLoads</key>\s*<true\s*/>"),
     "ATS 해제 (평문 HTTP 허용)"),
    ({".plist"}, "CONFIG", "ios-url-scheme",
     re.compile(r"<key>CFBundleURLSchemes</key>"), "커스텀 URL 스킴 (딥링크 입력 → 앱 내부 처리 경로 확인)"),
    ({".xml"}, "CONFIG", "android-exported",
     re.compile(r"<(activity|service|receiver|provider)\b[^>]*android:exported\s*=\s*\"true\"(?![^>]*android:permission)"),
     "권한 없이 외부에 공개된 컴포넌트 (exported=true)"),
    ({".xml"}, "CONFIG", "android-cleartext",
     re.compile(r"android:usesCleartextTraffic\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\""), "평문 HTTP 허용"),
    ({".xml"}, "CONFIG", "android-backup-debug",
     re.compile(r"android:(allowBackup|debuggable)\s*=\s*\"true\""), "백업 허용/디버그 가능 (데이터 추출 위험)"),
    ({".xml"}, "CONFIG", "android-deeplink",
     re.compile(r"<data\b[^>]*android:scheme\s*=\s*\"(?!https?\")[^\"]+\""), "딥링크 스킴 (외부 입력 진입점)"),
    ({".html", ".htm", ".ts"}, "XSS", "angular-innerhtml", re.compile(r"\[(innerHTML|outerHTML|srcdoc)\]\s*="),
     "Angular [innerHTML] 바인딩 (DomSanitizer 우회 여부 확인)"),
    ({".svelte"}, "XSS", "svelte-html", re.compile(r"\{@html\b"), "Svelte {@html}"),
    ({".hbs", ".handlebars", ".mustache", ".html"}, "XSS", "handlebars-triple", re.compile(r"\{\{\{"),
     "Handlebars/Mustache {{{ }}} (이스케이프 없음)"),
    ({".ejs"}, "XSS", "ejs-raw", re.compile(r"<%-"), "EJS <%- (이스케이프 없음)"),
    ({".pug", ".jade"}, "XSS", "pug-raw", re.compile(r"!=|!\{"), "Pug != / !{} (이스케이프 없음)"),
    ({".ftl", ".ftlh"}, "XSS", "ftl-noesc", re.compile(r"\?no_esc|<#noautoesc|\?interpret|\?eval"),
     "FreeMarker no_esc / interpret / eval"),
    ({".ftl", ".ftlh"}, "SSTI", "ftl-new", re.compile(r"\?new\s*\("), "FreeMarker ?new() (클래스 실행 가능)"),
    ({".vm"}, "SSTI", "velocity-eval", re.compile(r"#evaluate\s*\(|\$class\.|\.getClass\(\)"), "Velocity #evaluate / 리플렉션"),
    ({".erb"}, "XSS", "erb-raw", re.compile(r"<%==|\.html_safe|raw\s*\("), "ERB raw/html_safe"),
    ({".cshtml"}, "XSS", "razor-raw", re.compile(r"Html\.Raw\s*\("), "Razor Html.Raw"),
    ({".html", ".htm", ".jsp", ".vue"}, "XSS", "inline-dom-sink",
     re.compile(r"\.innerHTML\s*=|document\.write\s*\(|\beval\s*\(|location\.(hash|search)"),
     "인라인 스크립트의 DOM sink / 위치 값 사용"),
]
SKIP_LINE = re.compile(r"^\s*(//|<!--|\*|#)")


def template_ext(path: Path) -> str:
    n = path.name.lower()
    if n in ("makefile", "gnumakefile") or n.endswith(".mk"):
        return "makefile" if not n.endswith(".mk") else ".mk"
    if n.endswith(".gradle.kts") or n.endswith(".kts"):
        return ".kts"
    if n.endswith(".blade.php"):
        return ".blade.php"
    if n.endswith(".component.ts"):
        return ".component.ts"
    return path.suffix.lower()


def is_template(path: Path) -> bool:
    return template_ext(path) in TEMPLATE_EXT


def scan_template(repo: str, rel: str, path: Path, text: str) -> list[dict]:
    ext = template_ext(path)
    out = []
    is_php = ext in (".php", ".phtml")
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000 or SKIP_LINE.match(line):
            continue
        for exts, cat, rid, rx, desc in TEMPLATE_RULES:
            e2 = ".ts" if ext == ".component.ts" else ext
            if ext == ".component.ts" and rid != "angular-innerhtml":
                continue
            if exts is not None and e2 not in exts:
                continue
            if exts is None and (is_php or ext in CONFIG_EXT):
                continue
            if rx.search(line):
                out.append({"repo": repo, "file": rel, "line": no, "cat": cat, "rule": rid, "desc": desc,
                            "code": line.strip()[:300]})
                break
    return out
