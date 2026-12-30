"""템플릿/SFC 처리.

1) .vue / .svelte 의 <script> 블록만 남기고 나머지는 공백으로 바꿔서 (줄 번호 유지) TS/JS 파서로 넘긴다.
2) 템플릿 파일에서 이스케이프 없이 출력하는 구문(XSS)과 템플릿 엔진 동적 평가(SSTI)를 정규식으로 찾는다.
   - 파서가 없는 영역이라 '후보'로만 남기고, 값 흐름은 AI/사람이 확인한다 (놓치지 않는 것이 목적).
"""
from __future__ import annotations

import functools
import re
from pathlib import Path

from ..common import in_dirs, is_test_file, read_source, trial
from .benign import dev_only_path, label_not_secret, wordy_key
from .words import fold, may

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
# 셸/스크립트 (shscan.py 가 외부 입력 흐름을 본다). .sh/.bash 는 원래부터 빌드 스크립트 규칙 대상
NEW_SHELL_EXT = {".zsh", ".ps1", ".psm1", ".bat", ".cmd"}
CONFIG_EXT |= NEW_SHELL_EXT
TEMPLATE_EXT |= CONFIG_EXT
# 일반 소스/설정 파일: SRC_RULE_IDS 에 든 설정 점검 규칙만 적용 (코드 sink 는 추출기가 따로 본다)
SRC_SCAN_EXT = {".js", ".mjs", ".cjs", ".ts", ".py", ".json", ".yml", ".yaml", ".rb", ".go", ".cs"}
TEMPLATE_EXT |= SRC_SCAN_EXT
_YML_CFG = re.compile(r"(?i)(^|/)(application|bootstrap|config|settings|secrets?|credentials?|values|docker-compose|compose|"
                      r"database|db|\.?env)[\w.-]*\.ya?ml$|(^|/)(config|conf|settings|helm|k8s|deploy\w*)/[^/]*\.ya?ml$")
_JSON_CFG = re.compile(r"(?i)(^|/)([\w.-]*(config|settings|secret|credential|appsettings|database|db)[\w.-]*\.json)$")
_CLEAR = r"[\"']http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0|schemas\.|www\.w3\.org|xml\.|ns\.|java\.sun|xmlpull|purl\.org)"
_NOT_SECRET_NAME = r"(?!\w*(name|field|label|header|placeholder|hint|message|msg|error|path|url|type|param|policy|length|min_?len\w*|max_?len\w*|minimum|maximum|regex|pattern|reset|confirm|input|column|key_?id))"
_NOT_PLACEHOLDER = r"(?!(password|passwd|secret|changeme|true|false|null|none|undefined|your[_-]?\w*|xxx+|\*+|<[^>]*>|\$\{[^}]*\}|%\w+%?)[\"'`])"
SRC_RULES = [
    # CORS: 모든 출처 반사/허용 (Rails rack-cors origins(/.*/) · NestJS enableCors({ origin: (o, cb) => cb(null, o) }) · origin: true)
    ({".rb"}, "CONFIG", "rb-cors-any-origin",
     re.compile(r"""^\s*origins\s*\(?\s*(/\.\*/|/\.\+/|['"]\*['"]|->\s*\(?.*\)?\s*\{\s*true\s*\})"""),
     "CORS 가 모든 출처를 허용 (credentials 와 함께면 다른 사이트가 로그인 사용자 권한으로 API 호출)"),
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "js-cors-reflect-origin",
     re.compile(r"""\borigin\s*:\s*\(\s*\w+\s*,\s*(\w+)\s*\)\s*=>\s*\1\(\s*null\s*,\s*(\w+\s*(\|\||\?\?)\s*)?(true|\w+)\s*\)|"""
                r"""enableCors\(\s*\{[^}]*\borigin\s*:\s*(true\b|['"`]\*['"`])"""),
     "CORS 가 요청 출처를 그대로 허용 (credentials 와 함께면 다른 사이트가 로그인 사용자 권한으로 API 호출)"),
    # JWT 만료 무시 (jsonwebtoken ignoreExpiration / PyJWT verify_exp False)
    ({".js", ".mjs", ".cjs", ".ts"}, "AUTH", "js-jwt-ignore-expiration",
     re.compile(r"""\bignoreExpiration\s*:\s*true\b|\bclockTolerance\s*:\s*\d{5,}"""),
     "JWT 만료(exp)를 검사하지 않음 (탈취된 토큰이 영구히 유효)"),
    ({".py"}, "AUTH", "py-jwt-ignore-expiration",
     re.compile(r"""['"]verify_exp['"]\s*:\s*False|\bverify_exp\s*=\s*False|\bleeway\s*=\s*\d{5,}"""),
     "JWT 만료(exp)를 검사하지 않음 (탈취된 토큰이 영구히 유효)"),
    # 클라이언트가 보낸 헤더를 신원/역할로 믿음 (게이트웨이 뒤라고 가정한 X-User-Id / X-Internal-User 등 — 직접 접근 시 위조 가능)
    ({".go", ".js", ".mjs", ".cjs", ".ts", ".py", ".java", ".kt", ".cs", ".php", ".rb"}, "AUTH", "trusted-identity-header",
     re.compile(r"""(?i)(GetHeader|Header\.Get|headers\.get|headers\[|getHeader|Headers\[|header\(|get_header|request\.headers\.fetch|"""
                r"""\$_SERVER\[\s*['"]HTTP_)\s*\(?\s*['"](X-|HTTP_X_)(Internal|User|Remote-?User|Forwarded-?User|Auth-?User|"""
                r"""Authenticated-?User|User-?Id|UserId|Service-?User|Admin|Role|Roles|Debug-?User|Bypass|Impersonate)[\w-]*['"]"""),
     "요청 헤더 값을 사용자 신원/역할로 사용 (클라이언트가 직접 보내면 인증 우회)"),
    # 환경변수 기본값으로 비밀값 하드코딩 (Go getenv("JWT_SECRET", "…") / PHP env('APP_KEY','…') / Ruby ENV.fetch / C# ?? "…")
    ({".go", ".php", ".rb", ".cs", ".java", ".kt"}, "CONFIG", "env-default-secret",
     re.compile(r"""(?i)\b(getenv|Getenv|getEnv|GetEnv\w*|env|ENV\.fetch|LookupEnv|GetEnvironmentVariable)\(\s*['"][^'"]*"""
                r"""(SECRET|_KEY|TOKEN|PASSW|PRIVATE|SIGNING)[^'"]*['"]\s*,\s*['"](?!(changeme|secret|password|xxx+|\*+)['"])[^'"\s]{6,}['"]|"""
                r"""(Jwt|JWT|Secret|Key|Token)[\w:"\]\[]*\s*\?\?\s*"[^"\s]{8,}"|@Value\(\s*"\$\{[\w.]*(secret|key|token|password)[\w.]*:[^}\s]{6,}\}"\s*\)"""),
     "환경변수/설정이 없을 때 쓰는 비밀값 기본값이 코드에 하드코딩 (운영에서 설정 누락 시 공개된 키 사용)"),
    # Spring Security: 민감해 보이는 경로를 permitAll
    ({".java", ".kt"}, "AUTH", "spring-sensitive-permitall",
     re.compile(r"""(?i)(requestMatchers|antMatchers|mvcMatchers|authorize)\(\s*[^)]*['"][^'"]*/(reports?|admin|export|download|"""
                r"""internal|manage\w*|payroll|backup|config|private|actuator/(env|heapdump|beans|loggers|threaddump)|files?)\b[^)]*\)\s*\.?\s*permitAll"""),
     "민감해 보이는 경로를 인증 없이 허용 (permitAll)"),
    # Python: JWT 를 감싼 함수에 verify=False (decode_token(token, verify=False))
    ({".py"}, "AUTH", "py-jwt-wrapper-noverify",
     re.compile(r"(?i)\b\w*(token|jwt|claims)\w*\([^)]*\bverify(_signature|_exp)?\s*=\s*False"),
     "JWT/토큰 해석 함수를 서명 검증 없이 호출"),
    # 다운스트림 GraphQL 쿼리 문자열에 값을 끼워 넣음 (variables 를 써야 함) — 인자 값 위치의 ${..} / %s / {name} / " + x + "
    ({".js", ".mjs", ".cjs", ".ts", ".py", ".java", ".kt", ".go", ".rb", ".php", ".cs"}, "GRAPHQL", "graphql-query-concat",
     re.compile(r"""(?:[`'"]|f['"]|"""
                r"""\b(?:query|mutation)\s*=\s*['"`])\s*(?:query|mutation|subscription)?\s*\w*\s*(?:\(\s*\))?\s*\{\{?\s*\w+\s*\(\s*\w+\s*:\s*"""
                r"""\\?["']?\s*(?:\$\{|%s|%\(\w+\)s|\{\w+\}|\{\}|["']\s*\+|#\{|%v)"""),
     "GraphQL 쿼리 문자열 조립 — 사용자 값이 들어가면 다른 필드/뮤테이션 주입 (variables 사용)"),
    # GraphQL 개발 도구/스키마 공개 (OWASP GraphQL Cheat Sheet)
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "graphql-introspection-exposed",
     re.compile(r"\b(introspection|graphiql|playground)\s*:\s*true\b|ApolloServerPluginLandingPageGraphQLPlayground\(|"
                r"\bgraphqlHTTP\(\s*\{[^}]*graphiql\s*:\s*true"),
     "운영 GraphQL introspection/GraphiQL/Playground 활성화 (스키마·숨은 필드·뮤테이션 노출)"),
    ({".py"}, "CONFIG", "graphql-introspection-exposed",
     re.compile(r"\bGraphQLView\.as_view\([^)]*graphiql\s*=\s*True|\bGraphQL\([^)]*(debug|graphiql)\s*=\s*True|"
                r"\bGraphQLRouter\([^)]*graphiql\s*=\s*True|\bgraphql_ide\s*=\s*['\"]graphiql"),
     "운영 GraphQL GraphiQL/디버그 활성화 (스키마·숨은 필드 노출)"),
    ({".js", ".mjs", ".cjs", ".ts", ".py"}, "CONFIG", "secret-in-error-message",
     re.compile(r"(?i)(throw\s+new\s+\w*(Exception|Error)|raise\s+\w+|new\s+Error|die|exit)\s*\([^;]*(password=|passwd=|pwd=|jdbc:\w+://|mongodb(\+srv)?://|"
                r"postgres(ql)?://|mysql://|secret=|api_?key=)"),
     "오류 메시지에 비밀번호/연결 문자열 포함 (사용자에게 노출)"),
    ({".js", ".mjs", ".cjs", ".ts", ".py"}, "MASS_ASSIGN", "request-privileged-field",
     re.compile(r"(?i)(\b(req\.body|request\.(json|form|data|POST|get_json\(\)))\s*(\[\s*[\"']|\.get\(\s*[\"']|\.)|"
                r"\b(request_?data|req_?data|payload|body|data|params|form_?data|json_?data)\s*(\[\s*[\"']|\.get\(\s*[\"']))"
                r"(is_?admin|admin|role|roles|is_?staff|is_?superuser|permissions?|user_?type|account_?type|"
                r"balance|credit|is_?verified|verified|plan|tier|vip)[\"']?\b|"
                r"\bObject\.assign\(\s*\w+\s*,\s*req\.body\s*\)|\b\w+\.(create|update|build|insertOne|findByIdAndUpdate|updateOne)\(\s*(\{\s*\.\.\.)?req\.body\s*[,)}]|"
                r"\b[A-Z]\w*\(\s*\*\*\s*(request\.(json|form|data|get_json\(\))|request_?data|data|payload)\s*\)"),
     "권한/금액/상태 필드나 객체 전체를 요청 값에서 받음 (대량 할당 → 권한 상승)"),
    # 요청 값을 모델의 금액/수량/상태/권한 필드에 직접 대입: order.quantity = request_data["quantity"] (crAPI 환불 금액 조작)
    ({".js", ".mjs", ".cjs", ".ts", ".py", ".php"}, "MASS_ASSIGN", "request-sensitive-field-assign",
     re.compile(r"(?i)(?:\$?\b\w+(?:->|\.))(status|state|quantity|qty|price|unit_?price|amount|total|balance|credit|discount|"
                r"role|is_?admin|is_?staff|owner_?id|user_?id|tenant_?id)\s*=\s*(?:int\(|float\(|Number\(|parseInt\(|\(int\)\s*)?"
                r"(?:\$?request_?data|\$?req_?data|req\.body|request\.(?:data|json|form|POST)|\$request->input\(|\$_(?:POST|GET|REQUEST)|"
                r"\$?payload|\$?body)\s*(?:\[\s*[\"']|\.|\(\s*[\"']|->)"),
     "요청 값을 금액/수량/상태/권한 필드에 직접 대입 (서버 측 계산·검증 없이 조작 가능)"),
    ({".js", ".mjs", ".cjs", ".ts", ".py"}, "TRUST", "client-price",
     re.compile(r"(?i)\b(req|request|ctx\.request)\.(body|query|params|form|json|args|data|POST|GET)(\.|\[\s*['\"]|\.get\(\s*['\"])"
                r"\w*(price|amount|total|cost|discount|balance|fee)\w*"),
     "가격/금액을 클라이언트 값 그대로 사용 (변조 가능)"),
    # Ruby/Rails: 파서가 없으므로 패턴 점검만 (진입점/값 추적 없음)
    ({".rb"}, "CONFIG", "rb-hardcoded-secret",
     re.compile(r"(?i)\b\w*(secret|password|passwd|api_?key|private_?key|jwt_?key|hmac_?key)\w*\s*=\s*(ENV\.fetch\([^)]*,\s*|ENV\[[^\]]+\]\s*\|\|\s*)?"
                r"['\"](?!(password|secret|changeme)['\"])[^'\"\s#]{4,}['\"]|"
                r"^\s*(?-i:[A-Z_]*(SECRET|KEY|PASSWORD|TOKEN)[A-Z_]*)\s*=\s*['\"][^'\"\s#]{4,}['\"]"), "코드에 하드코딩된 비밀값/JWT 키"),
    ({".rb"}, "AUTHZ", "rb-find-param-id",
     re.compile(r"\b[A-Z]\w*\.find(_by)?\(\s*(id:\s*)?params\[:\w*id\]"), "params[:id] 로 바로 조회 (현재 사용자 범위 제한 없음 → IDOR 후보)"),
    ({".rb"}, "SQLI", "rb-sql-interp",
     re.compile(r"\.(where|find_by_sql|order|group|having|joins|select|pluck|exec_query|execute)\(\s*(\"[^\"]*#\{|'[^']*#\{)"), "SQL 문자열에 #{} 보간"),
    ({".rb"}, "CMDI", "rb-exec-interp", re.compile(r"(`[^`]*#\{|\b(system|exec|spawn|IO\.popen|Open3\.\w+)\(\s*[\"'][^\"']*#\{)"),
     "셸 명령에 #{} 보간"),
    ({".rb"}, "CODE", "rb-eval", re.compile(r"\b(eval|instance_eval|class_eval|send|public_send|constantize)\(\s*params"), "요청 값으로 코드/메서드 실행"),
    ({".rb"}, "DESER", "rb-unsafe-load", re.compile(r"\b(Marshal\.load|YAML\.load(?!_file)|Psych\.load)\("), "안전하지 않은 역직렬화 (Marshal/YAML.load)"),
    ({".rb"}, "XSS", "rb-html-safe", re.compile(r"\.html_safe\b|\braw\(\s*(params|@)"), "이스케이프 해제 출력 (html_safe/raw)"),
    ({".rb"}, "REDIRECT", "rb-redirect-param", re.compile(r"redirect_to\s*\(?\s*params\["), "요청 값으로 리다이렉트"),
    ({".yml", ".yaml"}, "CONFIG", "yml-secret",
     re.compile(r"(?i)^\s*[\w.-]*(password|passwd|secret|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key)\s*:\s*"
                r"(?![\"']?\$\{)(?![\"']?\{\{)(?![\"']?(true|false|null|~)?[\"']?\s*$)[\"']?[^\s#\"'{][^\s#\"']{3,}[\"']?\s*$"),
     "설정 파일에 하드코딩된 비밀번호/키"),
    ({".yml", ".yaml"}, "CONFIG", "spring-actuator-exposed",
     re.compile(r"^\s*include\s*:\s*[\"']?\*[\"']?\s*$"), "Spring Actuator 엔드포인트 전체 노출 (exposure.include: *)"),
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "js-secret-default",
     re.compile(r"(?i)\b" + _NOT_SECRET_NAME + r"\w*(secret|passw(or)?d|(?-i:(?<![a-z])pass(?![a-z])|Pass(?![a-z])|PASS(?![A-Z]))|pwd|Pwd|api_?key|apiKey|private_?key|jwt_?key|signing_?key|session_?key|client_?secret)\w*[\"']?\s*[:=]\s*"
                r"(process\.env(\.\w+|\[[^\]]+\])\s*(\|\|?|\?\?)\s*)?[\"'`]" + _NOT_PLACEHOLDER + r"[^\"'`\s$]{4,}[\"'`]"),
     "코드에 하드코딩된 비밀값/세션·JWT 시크릿 (환경변수 기본값 포함)"),
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "js-debug-default-on",
     re.compile(r"(?i)debug\w*\s*[:=]\s*\(?\s*process\.env(\.\w+|\[[^\]]+\])\s*(\|\||\?\?)\s*[\"']?(1|true|on)[\"']?|"
                r"debug\w*\s*[:=][^,;\n]*\|\|\s*true\b"),
     "디버그/상세 오류 기본값이 켜짐 (스택트레이스·SQL 오류 노출)"),
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "js-cookie-insecure",
     re.compile(r"(?i)cookie\s*:\s*\{[^}]*(secure\s*:\s*false|httpOnly\s*:\s*false)|\bres\.cookie\(\s*[^,()]+,\s*[^,()]+(\([^()]*\))?\s*\)|"
                r"\bres\.cookie\([^;]*httpOnly\s*:\s*false"), "쿠키 secure/httpOnly 꺼짐 또는 옵션 없이 설정"),
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "js-log-secret",
     re.compile(r"(?i)\b(console|logger|log|winston)\.\w+\(.*(\b(password|passwd|pwd|secret)\w*\s*[=:]?\s*\$\{|"
                r"\+\s*\w*(password|passwd|pwd|pass|Pass|pw)\w*\b|,\s*\w*(password|passwd|pwd|pass|pw)\w*\s*\))"),
     "비밀번호/비밀값을 로그로 출력"),
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "js-weak-random-token",
     re.compile(r"(?i)\b\w*(token|account_?(no|num\w*)?|otp|pin|passw\w*|secret|nonce|session\w*|reset\w*|verif\w*code|code|key|salt|uuid|guid|coupon\w*|invite\w*)\s*[:=]\s*[^;\n]*Math\.random\(\)"),
     "Math.random 으로 토큰/계좌번호/OTP 생성 (예측 가능)"),
    ({".js", ".mjs", ".cjs", ".ts", ".py", ".json"}, "CONFIG", "url-embedded-cred",
     re.compile(r"(?i)[\"'`][a-z][a-z0-9+.-]*://(?!user(name)?:pass(word)?@)[^/\s:@\"'`$]+:[^/\s@\"'`${]{3,}@"),
     "URL 에 계정/비밀번호 포함"),
    ({".js", ".mjs", ".cjs", ".ts"}, "XSS", "js-markdown-html",
     re.compile(r"\.(html|append|innerHTML\s*=)\(?\s*[\w.]*(makeHtml|marked(\.parse)?|markdown(It)?\.render|md\.render)\("),
     "마크다운 변환 결과를 HTML 로 바로 삽입 (raw HTML/스크립트 통과)"),
    ({".py"}, "CONFIG", "py-secret-literal",
     re.compile(r"(\[\s*[\"']\w*(SECRET|PASSWORD|API_KEY|PRIVATE_KEY|TOKEN)\w*[\"']\s*\]|^\s*[A-Z_]*(SECRET|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z_]*)"
                r"\s*=\s*[\"']" + _NOT_PLACEHOLDER + r"[^\"'\s]{3,}[\"']"),
     "코드에 하드코딩된 비밀값 (SECRET_KEY / JWT 키 / 비밀번호)"),
    ({".py"}, "CONFIG", "py-env-default-secret",
     re.compile(r"(?i)\b\w*(PASSWORD|PASSWD|SECRET|API_?KEY|TOKEN|PRIVATE_?KEY)\w*\s*=\s*os\.(getenv|environ\.get)\(\s*[\"'][^\"']+[\"']\s*,\s*"
                r"[\"'](?!(password|secret|changeme)[\"'])[^\"'\s]{4,}[\"']\s*\)"),
     "환경변수 기본값으로 비밀번호/키 하드코딩"),
    ({".py"}, "AUTH", "py-jwt-unverified",
     re.compile(r"(?i)jwt\.decode\([^)]*(verify_signature[\"']\s*:\s*False|verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*[\"']none[\"'])|"
                r"jwt\.get_unverified_claims|jws\.verify\([^)]*verify\s*=\s*False"),
     "JWT 서명 검증을 끄거나 alg none 허용"),
    ({".py"}, "CONFIG", "py-app-run-debug",
     re.compile(r"\.run\([^)]*\bdebug\s*=\s*True|\b\w+\.debug\s*=\s*True\b|config\[\s*[\"']DEBUG[\"']\s*\]\s*=\s*True"),
     "디버그 모드로 서버 실행 (Werkzeug 디버거 원격 코드 실행)"),
    ({".py", ".js", ".ts"}, "CONFIG", "security-header-off",
     re.compile(r"(?i)[\"']X-XSS-Protection[\"']\s*(\]\s*=|[,:])\s*[\"']0[\"']|[\"']Strict-Transport-Security[\"']\s*(\]\s*=|[,:])\s*[\"']max-age=0|"
                r"helmet\([^)]*(contentSecurityPolicy|frameguard|hsts|xssFilter|noSniff)\s*:\s*false"),
     "보안 헤더를 끄는 설정 (X-XSS-Protection 0 / HSTS max-age=0)"),
    ({".py"}, "CONFIG", "py-secret-literal-lower",
     re.compile(r"^\s*(self\.|cls\.)?" + _NOT_SECRET_NAME + r"\w*(secret|password|passwd|pwd|api_key|apikey|private_key|signing_key|jwt_key|client_secret)\w*"
                r"\s*(:\s*str\s*)?=\s*[\"']" + _NOT_PLACEHOLDER + r"[^\"'\s]{4,}[\"']"),
     "코드에 하드코딩된 비밀값"),
    ({".py"}, "CONFIG", "py-debug-default-on",
     re.compile(r"(?i)\w*DEBUG\w*\s*=\s*os\.(environ\.get|getenv)\([^)]*,\s*(True|[\"'](1|true|on)[\"'])\s*\)"),
     "디버그 기본값이 켜짐"),
    ({".py"}, "CONFIG", "py-traceback-response",
     re.compile(r"\[\s*[\"']\w+[\"']\s*\]\s*=\s*traceback\.format_\w+\(|(jsonify|Response|HttpResponse|make_response)\(.*traceback\.format_"),
     "스택트레이스를 응답에 포함 (내부 경로/코드 노출)"),
    ({".py"}, "CONFIG", "py-log-secret",
     re.compile(r"(?i)\b(print|logging\.\w+|logger\.\w+|log\.\w+)\(.*(\{\w*(password|passwd|pwd)\w*\}|\+\s*\w*(password|passwd|pwd)\w*\b|"
                r",\s*\w*(password|passwd|pwd)\w*\s*\)|%\s*\(?\w*(password|passwd|pwd)\w*)"),
     "비밀번호를 로그/출력에 기록"),
    ({".json"}, "CONFIG", "json-secret",
     re.compile(r"(?i)\"\w*(password|passwd|pwd|secret|api_?key|private_?key|access_?key|client_?secret)\w*\"\s*:\s*\"[^\"$%{]{3,}\""),
     "설정 파일에 하드코딩된 비밀번호/키"),
]
SRC_RULE_IDS = {r[2] for r in SRC_RULES}
_LANGS = frozenset("ar bg bn ca cs da de el en es et eu fa fi fr gl he hi hr hu is it ja ka kk km kn ko lt lv mk ml mn mr ms nb nl nn no pa pl pt "
                   "ro ru si sk sl sq sr sv sw ta te th tr uk ur uz vi zh".split())
_I18N_DIR = ("i18n", "l10n", "locale", "locales", "lang", "langs", "translations", "translation", "nls")


def _i18n_bundle(rel: str) -> bool:
    """`.properties` 가 번역 묶음인가: 이름이 `_da`, `_pt_BR` 같은 언어 꼬리로 끝나거나, 번역 폴더 안이거나, `messages*` 다."""
    parts = rel.replace(chr(92), "/").lower().split("/")
    stem = rel.replace(chr(92), "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]
    if any(d in _I18N_DIR for d in parts[:-1]) or stem.lower().startswith(("messages", "message_", "strings", "labels")):
        return True
    seg = stem.split("_")
    if len(seg) >= 3 and len(seg[-1]) == 2 and seg[-1].isupper() and seg[-2] in _LANGS:
        return True                                        # x_pt_BR
    return len(seg) >= 2 and seg[-1] in _LANGS             # x_da



def _for_test(rel: str) -> bool:
    return trial(rel) or is_test_file(rel) or in_dirs(rel, ("mock", "mocks"))


TEMPLATE_RULES = [
    ({".kt", ".java", ".swift"}, "XSS", "embedded-html-dom-sink",
     re.compile(r"[\"][^\"]*(document\.write\s*\(|\.innerHTML\s*=|\.outerHTML\s*=)"),
     "앱/서버 코드 문자열에 담긴 HTML 의 DOM sink (WebView/응답으로 로드 시 DOM XSS)"),
    ({".properties"}, "CONFIG", "spring-actuator-exposed",
     re.compile(r"management\.endpoints\.web\.exposure\.include\s*[=:]\s*\*|management\.security\.enabled\s*[=:]\s*false|"
                r"endpoints\.sensitive\s*[=:]\s*false"), "Spring Actuator 엔드포인트 전체 노출 (env/heapdump 로 비밀값 유출)"),
    # GraphQL 개발 도구/스키마 공개 (OWASP GraphQL Cheat Sheet: 운영에서 introspection·GraphiQL 끄기)
    ({".properties", ".yml", ".yaml"}, "CONFIG", "graphql-introspection-exposed",
     re.compile(r"(?i)^\s*(spring\.)?graphql\.(graphiql\.enabled|schema\.introspection\.enabled)\s*[=:]\s*true\b|"
                r"^\s*(graphiql|introspection|playground)\s*:\s*\n?\s*enabled\s*:\s*true\b|^\s*dgs\.graphql\.graphiql\.enabled\s*[=:]\s*true"),
     "운영 GraphQL introspection/GraphiQL 활성화 (스키마·숨은 필드·뮤테이션 노출)"),
    ({".java", ".kt"}, "CONFIG", "xor-homemade-crypto",
     re.compile(r"\(\s*byte\s*\)\s*\(\s*\w+\[\s*\w+\s*\]\s*\^\s*(0x[0-9a-fA-F]+|\d+|\w*(key|secret|KEY|SECRET)\w*(\[[^\]]*\])?)\s*\)|"
                r"\bxor\b\s*\(?\s*(0x[0-9a-fA-F]+|\d+)"), "자체 XOR 암호화 (고정 키, 복호화 쉬움)"),
    ({".java", ".kt"}, "CONFIG", "hardcoded-password-attr",
     re.compile(r"(?i)\b\w*(password|passwd|secret|apikey|api_key|authtoken)\s*=\s*\"(?!(password|passwd|secret|changeme)\")[^\"\s]{6,}\""),
     "코드/어노테이션 속성에 하드코딩된 비밀번호·키"),
    ({".swift", ".kt", ".java", ".m"}, "CONFIG", "dict-literal-password",
     re.compile(r"(?i)[\"'](password|passwd|pwd|secret|pin)[\"']\s*:\s*[\"'](?!(password|passwd)[\"'])[^\"'\s]{3,}[\"']|"
                r"setValue\(\s*\"[^\"]{3,}\"\s*,\s*forKey:\s*\"(password|passwd|pin|secret)\""),
     "코드에 하드코딩된 비밀번호 값 (사전/저장 리터럴)"),
    ({".php"}, "CONFIG", "php-config-secret",
     re.compile(r"(?i)['\"]\w*(secret|password|passwd|pwd|api_?key|private_?key|access_?key|auth_?key|salt)\w*['\"]\s*=>\s*['\"]"
                r"(?!(password|secret|changeme|your\w*|xxx+)['\"])[^'\"\s$]{6,}['\"]|define\(\s*['\"]\w*(SECRET|PASSWORD|PASS|KEY|SALT)\w*['\"]\s*,\s*['\"][^'\"\s]{6,}['\"]"),
     "설정 배열/상수에 하드코딩된 비밀값"),
    # URL 을 받는 속성(href/src/action)에 요청 값을 HTML 이스케이프만 해서 넣음: 엔티티 인코딩은 javascript: 스킴을 막지 못한다 (RIPS 의 문맥 모델)
    ({".php", ".phtml"}, "XSS", "php-url-attr-escaped",
     re.compile(r"""(?i)\b(?:href|src|action|formaction)\s*=\s*["']\s*<\?(?:php\s+echo|=)\s*(?:htmlspecialchars|htmlentities|esc_html|esc_attr|e)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b"""),
     "URL 속성(href/src/action)에 요청 값을 HTML 이스케이프만 해서 출력 (javascript: 스킴은 그대로 통과 → XSS)"),
    ({".php"}, "XXE", "php-xxe-enabled",
     re.compile(r"libxml_disable_entity_loader\(\s*false\s*\)|LIBXML_NOENT|LIBXML_DTDLOAD|->substituteEntities\s*=\s*true"),
     "XML 외부 엔티티 해석을 켬 (XXE)"),
    ({".php"}, "CONFIG", "php-cookie-no-httponly",
     re.compile(r"\bsetcookie\s*\((?![^;]*,\s*true\s*\)\s*;)(?![^;]*['\"]httponly['\"]\s*=>\s*true)[^;]*\)\s*;"),
     "HttpOnly 없이 쿠키 설정 (스크립트로 탈취 가능)"),
    ({".php"}, "AUTH", "php-session-id-param",
     re.compile(r"(?i)\$_(GET|REQUEST|POST)\[\s*['\"](SID|PHPSESSID|session_?id|sessid|jsessionid)['\"]\s*\]|session_id\(\s*\$_(GET|POST|REQUEST|COOKIE)"),
     "요청 파라미터로 세션 ID 를 받음 (세션 고정)"),
    ({".php"}, "AUTH", "php-weak-auth-cookie",
     re.compile(r"\bsetcookie\s*\([^,]+,\s*[^;]*(strrev|base64_encode|str_rot13|md5|sha1|->encode|::encode)\s*\("),
     "예측/복원 가능한 값으로 인증 쿠키 생성"),
    ({".php"}, "TRUST", "php-client-price",
     re.compile(r"(?i)\$_(POST|GET|REQUEST)\[\s*['\"]\w*(price|amount|total|cost|discount|balance|fee)\w*['\"]\s*\]"),
     "가격/금액을 클라이언트 값 그대로 사용 (변조 가능)"),
    ({".java", ".kt"}, "AUTH", "java-jwt-unverified",
     re.compile(r"JWTParser\.parse\([^)]*\)\s*\.\s*getJWTClaimsSet|\bPlainJWT\.parse\(|\bJWT\.decode\([^)]*\)\s*\.\s*get(Subject|Claim)|"
                r"parseUnsecuredClaims|Jwts\.parser\(\)\s*\.\s*parse\((?!Claims)|\.parseClaimsJwt\(|\.parsePlaintextJwt\(|"
                r"\bDecodedJWT\s+\w+\s*=\s*JWT\.decode\("),
     "서명 검증 없이 JWT 를 파싱해 클레임 사용 (토큰 위조 / alg none)"),
    ({".java", ".kt"}, "SSRF", "java-jwt-jku",
     re.compile(r"\.getJWKURL\(\)|\bjku\w*\s*\.\s*toURL\(\)|JWKSet\.load\(\s*new\s+URL\("),
     "JWT 헤더의 jku URL 에서 키를 받아옴 (SSRF / 공격자 키로 서명 위조)"),
    ({".properties"}, "CONFIG", "properties-password",
     re.compile(r"(?i)^\s*[\w.-]*(password|passwd|secret|api[_-]?key|access[_-]?key|token)\s*[=:]\s*(?!\$\{)(?!\s*$)[^\s#]{4,}\s*$"),
     "설정 파일에 하드코딩된 비밀번호/키"),
    ({".java", ".kt", ".jsp"}, "AUTHZ", "privilege-from-request-param",
     re.compile(r"(?i)get(Parameter|Header)\(\s*\"(is_?admin|admin|role|is_?administrator|user_?type|privilege|access_?level|is_?staff|is_?super\w*)\"|"
                r"getCookies\(\)[^;]*\b(role|admin)\b"),
     "권한/역할을 요청 파라미터·헤더 값으로 판단 (조작해 권한 상승)"),
    ({".java", ".kt", ".jsp", ".js", ".ts", ".py", ".php"}, "CONFIG", "secret-in-error-message",
     re.compile(r"(?i)(throw\s+new\s+\w*(Exception|Error)|raise\s+\w+|new\s+Error|die|exit)\s*\([^;]*(password=|passwd=|pwd=|jdbc:\w+://|mongodb(\+srv)?://|"
                r"postgres(ql)?://|mysql://|secret=|api_?key=)"),
     "오류 메시지에 비밀번호/연결 문자열 포함 (사용자에게 노출)"),
    ({".xml"}, "CONFIG", "struts-devmode", re.compile(r"struts\.devMode\"\s+value=\"true\""), "Struts devMode 켜짐 (OGNL 디버그 기능 노출)"),
    ({".xml"}, "REDIRECT", "struts-redirect-param", re.compile(r"<result[^>]*type=\"redirect(Action)?\"[^>]*>\s*\$\{"),
     "Struts redirect 결과에 요청 파라미터(${...}) 사용 → 오픈 리다이렉트"),
    ({".xml", ".kt", ".java", ".swift"}, "CONFIG", "xml-password-elem",
     re.compile(r"(?i)<\w*(password|passwd|pwd|secret)\w*(\s[^>]*)?>[^<${]{4,}</"), "XML/SOAP 본문에 하드코딩된 비밀번호"),
    ({".xml"}, "CONFIG", "android-strings-secret",
     re.compile(r"(?i)<string\s+name=\"\w*(key|secret|token|password|passwd|api|credential)\w*\"[^>]*>[^<@]{8,}</string>|"
                r"<string[^>]*>[a-z][a-z0-9+.-]*://[^/\s:@<]+:[^/\s@<]{3,}@"),
     "리소스 문자열에 하드코딩된 키/자격증명"),
    ({".xml", ".plist", ".json"}, "CONFIG", "aws-cognito-pool-id",
     re.compile(r"\b(?:us|eu|ap|sa|ca|me|af|cn)-[a-z]{4,9}-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
     "AWS Cognito 자격 증명 풀 ID — 인증 없는(게스트) 역할에 붙은 권한으로 S3 등을 쓸 수 있는지 확인"),
    ({".xml"}, "CONFIG", "fileprovider-broad",
     re.compile(r"<root-path\b|^\s*(<(files|external|cache|external-files)-path\b[^>]*)?\s*path\s*=\s*\"(\.|/)?\"\s*/?>"),
     "FileProvider 가 앱 저장소 전체를 공유 (임의 파일 노출)"),
    ({".java"}, "CONFIG", "jsonp-endpoint",
     re.compile(r"(?i)produces\s*=\s*\"application/(x-)?javascript|AbstractJsonpResponseBodyAdvice|setJsonpParameterNames|json2Jsonp\("),
     "JSONP 응답 (Referer/Origin 검증이 없으면 다른 사이트가 사용자 정보를 읽음: JSONP 하이재킹)"),
    ({".java", ".kt"}, "CONFIG", "hardcoded-secret-const",
     re.compile(r"(?i)(((public|private|protected|static|final)\s+)+String|\bString|const\s+val|private\s+val|val)\s+"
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
    ({".html", ".htm", ".jsp", ".jspf", ".ejs", ".hbs", ".twig"}, "XSS", "markdown-html-insert",
     re.compile(r"\.(html|append)\(\s*[\w.]*(makeHtml|marked(\.parse)?|markdown(It)?\.render|md\.render)\("),
     "마크다운 변환 결과를 jQuery .html() 로 삽입 (DOM XSS)"),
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
    # {!! clean($x) !!} / {!! Purifier::clean(...) !!} / {!! e($x) !!} 는 HTML 정화·이스케이프를 거친 출력
    ({".php", ".phtml", ".blade.php"}, "XSS", "blade-raw",
     re.compile(r"\{!!(?!\s*(clean|Purifier::clean|purify|e|htmlspecialchars|strip_tags|nl2br\(\s*e)\s*\()"), "Blade {!! !!} (이스케이프 없음)"),
    # Spring CORS: 모든 출처 패턴 + 자격 증명 허용 (cfg.allowedOriginPatterns = listOf("*") / allowedOriginPatterns("*"))
    ({".java", ".kt"}, "CONFIG", "spring-cors-any-pattern",
     re.compile(r"""allowedOriginPatterns\s*(=\s*(listOf|mutableListOf|Arrays\.asList|List\.of)\(\s*"\*"|\(\s*"\*"\s*\))|"""
                r"""addAllowedOriginPattern\(\s*"\*"\s*\)|setAllowedOriginPatterns\(\s*(List\.of|Arrays\.asList|listOf)\(\s*"\*\""""),
     "CORS 가 모든 출처 패턴을 허용 (allowCredentials 와 함께면 다른 사이트가 로그인 사용자 권한으로 API 호출)"),
    # 시간/고정 시드 난수 생성기로 토큰·추적 번호 (Random(System.currentTimeMillis()) / new Random(42))
    ({".java", ".kt"}, "CONFIG", "jvm-seeded-random",
     re.compile(r"""(?<![\w.])(new\s+)?(java\.util\.)?Random\(\s*(System\.(currentTimeMillis|nanoTime)\(\)|\d+L?|Instant\.now\(\)\.\w+\(\))\s*\)"""),
     "시간/고정 값으로 시드한 java.util.Random (출력이 예측 가능 — 토큰·추적 번호에 쓰면 안 됨)"),
    # 민감 경로 permitAll / 비밀값 기본값 (SRC_RULES 대상이 아닌 확장자용)
    ({".java", ".kt"}, "AUTH", "spring-sensitive-permitall",
     re.compile(r"""(?i)(requestMatchers|antMatchers|mvcMatchers|authorize)\(\s*[^)]*['"][^'"]*/(reports?|admin|export|download|"""
                r"""internal|manage\w*|payroll|backup|config|private|actuator/(env|heapdump|beans|loggers|threaddump)|files?)\b[^)]*\)\s*\.?\s*permitAll"""),
     "민감해 보이는 경로를 인증 없이 허용 (permitAll)"),
    ({".java", ".kt", ".php"}, "CONFIG", "env-default-secret",
     re.compile(r"""(?i)\b(getenv|getEnv|env|config)\(\s*['"][^'"]*(SECRET|_KEY|TOKEN|PASSW|PRIVATE|SIGNING|jwt\.)[^'"]*['"]\s*,\s*"""
                r"""['"](?!(changeme|secret|password|xxx+|\*+)['"])[^'"\s]{6,}['"]|"""
                r"""@Value\(\s*"\$\{[\w.\-]*(secret|key|token|password)[\w.\-]*:[^}\s]{6,}\}"\s*\)"""),
     "환경변수/설정이 없을 때 쓰는 비밀값 기본값이 코드에 하드코딩"),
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
SKIP_LINE = re.compile(r"^\s*(//|<!--|\*|#|/\*[^*]*$|/\*\*)")


_SAFE_PIPE_PREV = ("json_encode", "tojson", "escape", "e", "escapejs", "url_encode", "urlencode", "striptags", "int", "float",
                   "length", "abs", "round", "number_format", "date")
_SAFE_RAW_CALLS = ("csrf_input", "csrf_field", "csrf_token", "xsrf_form_html", "form_widget", "form_row", "form_start", "form_end",
                   "form_rest", "form_errors", "form_label", "render_esi", "encore_entry_link_tags", "encore_entry_script_tags")


_QS = chr(39) + chr(34)
_PLACEHOLDER_SECRETS = frozenset(("password", "secret", "changeme", "change-me", "change_me", "example", "dummy", "xxx", "xxxx",
                                  "your-password", "your_password", "yourpassword", "placeholder", "<password>", "todo", "none", "null"))
# 프레임워크가 만든 마크업을 돌려주는 Blade 호출 (값이 아니라 뷰/폼/페이지네이션 조각)
_BLADE_HTML_CALLS = ("csrf_field(", "method_field(", "->links(", "->render(", "->toHtml(", "makePartial(", "->partial(", "Form::", "Html::",
                     "form_open(", "form_close(", "json_encode(", "Js::from(", "->renderComponent(", "$slot", "view(")
_BLADE_L10N = ("lang(", "__(", "trans(", "trans_choice(", "@lang(")


def _str_literal(t: str) -> bool:
    t = t.strip()
    return len(t) >= 2 and t[0] in _QS and t[-1] == t[0] and t[0] not in t[1:-1] and "$" not in t and "{" not in t


def _blade_benign(expr: str) -> bool:
    """{!! expr !!} 의 expr 이 외부 값을 그대로 내보내는 것이 아닌 경우: 리터럴만 고르는 삼항, 프레임워크 마크업 호출,
    인자가 리터럴뿐인 번역 호출. 요청 값이 보이면 판단하지 않는다."""
    if not expr or any(w in expr for w in ("$request", "request(", "old(", "$_", "input(")):
        return False
    if "?" in expr and ":" in expr:
        tail = expr.split("?", 1)[1]
        yes, no = tail.rsplit(":", 1) if ":" in tail else (tail, "")
        if _str_literal(yes) and _str_literal(no):
            return True
    if any(c in expr for c in _BLADE_HTML_CALLS):
        return True
    for h in _BLADE_L10N:
        if expr.startswith(h) and expr.endswith(")"):
            inner = expr[len(h):-1]
            if "$" not in inner and "(" not in inner:
                return True
    return False


# 값 모양만으로 비밀값이 아님을 알 수 있는 경우를 거르는 규칙 (하드코딩 비밀값 리터럴 규칙 공통)
_SECRET_LITERAL_RULES = frozenset((
    "php-config-secret", "py-secret-literal", "py-secret-literal-lower", "json-secret", "dict-literal-password",
    "secret-literal-go-cs-rb", "hardcoded-secret-const", "hardcoded-cred-map", "rb-hardcoded-secret", "js-secret-default",
    "hardcoded-password-attr"))
_I18N_DIRS = frozenset(("lang", "lng", "langs", "language", "languages", "locale", "locales", "i18n", "l10n", "translations", "translation"))
_ENVNAME_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PWD", "CREDENTIAL", "CREDENTIALS")


def _last_quoted(line: str) -> str:
    """줄에서 마지막 따옴표 문자열 (대입의 값 쪽). 없으면 ''. 문자열 스캔."""
    best, i, n = "", 0, len(line)
    while i < n:
        q = line[i]
        if q in "'\"`":
            j = i + 1
            while j < n and line[j] != q:
                j += 2 if line[j] == chr(92) else 1
            if j < n:
                best = line[i + 1:j]
                i = j + 1
                continue
        i += 1
    return best


def _not_secret_value(line: str, rel: str = "") -> bool:
    """비밀값 리터럴 규칙에 걸렸지만 값이 비밀일 수 없는 모양:
    - 번역 파일(lang/, locale/, *.lng.php) 의 문구, 공백이나 비ASCII 문자가 든 값 (사람이 읽는 문장)
    - 점으로 이어진 소문자 낱말 경로 = 번역/설정 키 이름 ('modules.hash.sha256.params.text.description')
    - 환경변수 '이름' ("OPENAI_API_KEY") 이나 자리표시자 ("YOUR_WEBHOOK_SECRET")"""
    parts = rel.replace(chr(92), "/").lower().split("/")
    if any(p in _I18N_DIRS for p in parts[:-1]) or (parts and (".lng." in parts[-1] or parts[-1].startswith("messages_"))):
        return True
    if dev_only_path(rel):
        return True
    v = _last_quoted(line)
    if not v:
        return False
    if any(ch.isspace() for ch in v) or any(ord(ch) > 127 for ch in v):
        return True
    # 객체 식별자(OID, "1.2.840.113549.1.12.10.1.5"): 숫자와 점뿐
    if v.count(".") >= 2 and v.replace(".", "").isdigit():
        return True
    # 주소 경로 ("{ApiVersion}/member/cusJoin/password"): / 로 나뉘고 글자·{}-_ 뿐이며 소문자 낱말 마디가 있다
    if "/" in v and all(ch.isalpha() or ch in "/{}-_.:" for ch in v) and             any(len(sg) >= 3 and sg.replace("-", "").isalpha() and sg.islower() for sg in v.split("/")):
        return True
    # 값이 상수 이름과 같다 (LOGIN_USE_TRADEPASSWORD_STATUS = "login_use_tradepassword_status") — 키 '이름' 상수
    q = line.rfind('"' + v + '"')
    eq = line.rfind("=", 0, q) if q > 0 else -1
    if eq > 0:
        j = eq
        while j > 0 and line[j - 1] == " ":
            j -= 1
        k = j
        while k > 0 and (line[k - 1].isalnum() or line[k - 1] == "_"):
            k -= 1
        name = line[k:j]
        if label_not_secret(name, v):
            return True
        if len(name) >= 6 and name.lower().replace("_", "") == v.lower().replace("_", "").replace("-", "").replace(".", ""):
            return True
        # 이름이 KEY_/EXTRA_/ARG_ 로 시작하고 값이 짧은 소문자 낱말 (KEY_CERTPASSWD = "certpasswd") — 필드·파라미터 '이름' 상수
        if name.upper().startswith(("KEY_", "EXTRA_", "ARG_", "PARAM_")) and len(v) <= 20 and v.replace("_", "").isalpha() and v.islower():
            return True
    segs = v.split(".")
    if len(segs) >= 3 and all(s and s[0].isalpha() and s.islower() and s.replace("_", "").replace("-", "").isalnum() and
                              not any(ch.isdigit() for ch in s[:1]) for s in segs) and sum(ch.isdigit() for ch in v) <= 4:
        return True
    if v.isupper() and "_" in v and v.replace("_", "").isalnum() and v[0].isalpha():
        ws = v.split("_")
        if ws[0] in ("YOUR", "MY", "CHANGE", "REPLACE", "INSERT", "EXAMPLE", "DUMMY", "FAKE", "TEST") or (ws[-1] in _ENVNAME_WORDS and not any(ch.isdigit() for ch in v)):
            return True
    return False


def _benign_src_secret(line: str, m, rel: str, rid: str = "") -> bool:
    """소스 줄에서 비밀값 규칙에 걸린 자리(m)가 비밀값이 아닌가. 한 줄에 대입이 여러 개일 수 있어 줄 끝이 아니라 걸린 값만 본다."""
    g = m.group(0)
    if not g or g[-1] not in "'\"`":
        return False
    j = g.rfind(g[-1], 0, len(g) - 1)
    if j < 0:
        return False
    # 삼항 연산의 두 값: visible ? 'text' : 'password' / hidden ? 'password' : 'text' — 이름 자리가 따옴표 안의 값이다
    k = m.start()
    while k > 0 and (line[k - 1].isalnum() or line[k - 1] in "-_"):
        k -= 1
    if k > 0 and line[k - 1] in "'\"`" and line[:k - 1].rstrip().endswith("?"):
        return True
    e = 0
    while e < len(g) and (g[e].isalnum() or g[e] == "_"):
        e += 1
    a = 0
    while a < len(g) and not (g[a].isalnum() or g[a] == "_"):          # 따옴표로 시작하는 배열 키 ('password' => 'required|min:8')
        a += 1
    b = max(a, e)
    while b < len(g) and (g[b].isalnum() or g[b] == "_"):
        b += 1
    # 이름은 걸린 조각의 왼쪽 끝까지 넓혀 본다 (정규식은 낱말 가운데에서 시작할 수 있다: var _keyStr → keyStr)
    name = line[k:m.start()] + g[a:b] if a == 0 else g[a:b]
    if rid == "sg-secret-60" and wordy_key(name, g[j + 1:-1]) or label_not_secret(name, g[j + 1:-1]):
        return True
    return _not_secret_value(g[:e] + ' = "' + g[j + 1:-1] + '"', rel)


def _ambiguous_body_hit(rid: str, hit: str, text: str) -> bool:
    """request-privileged-field 가 data/payload/body 같은 흔한 변수 이름만으로 걸렸고, 파일 어디에도 요청을 읽는 코드가 없다.
    (모델의 from_dict: cls(**data), 저장소 문서 읽기, 화면 코드의 data.get("permissions")) 서비스 계층이 넘겨받은 값일 수는 있다."""
    if rid != "request-privileged-field":
        return False
    low = hit.lower()
    if "req." in low or "request" in low:
        return False
    return not any(w in text for w in ("req.", "request.", "request:", "Request", "ctx.body", "@Body"))


def _benign_template_hit(rid: str, line: str) -> bool:
    """줄 정규식이 걸렸지만 보고할 이유가 없는 경우.

    inline-dom-sink: innerHTML 에 문자열 리터럴 하나만 넣는다 (변수·연결 없음).
    jinja-safe: |raw / |safe 바로 앞 필터가 이미 인코딩이거나(json_encode, e, …), 프레임워크가 만든 폼/CSRF 마크업이거나,
    인자가 리터럴뿐인 번역 호출 {{ _t('KEY')|raw }} 이다."""
    if rid == "inline-dom-sink":
        if not any(w in line for w in (".innerHTML", "document.write", "eval")):
            # location.hash / search 를 읽기만 하는 줄: 값의 출처일 뿐 위험한 출력이 아니다. 주소 이동·선택자·HTML 삽입과 같은 줄이면 올린다
            low = line.replace(" ", "").lower()
            return not any(w in low for w in ("$(", ".html(", ".append(", "location.href=", "location=", "location.replace(", "location.assign(",
                                              "outerhtml", "insertadjacenthtml", "v-html", "href=", ".src=", "open("))
        i = line.find("document.write(")
        if i >= 0 and "innerHTML" not in line and "location" not in line:
            arg = line[i + 15:].strip().rstrip(";").rstrip()
            return arg.endswith(")") and len(arg) > 3 and arg[0] in _QS and arg[-2] == arg[0] and arg[0] not in arg[1:-2] and "{{" not in arg
        i = line.find(".innerHTML")
        if i < 0:
            return False
        rhs = line[i + 10:].strip()
        if not rhs.startswith("=") or rhs.startswith("=="):
            return False
        rhs = rhs[1:].strip().rstrip(";").strip()
        if len(rhs) >= 2 and rhs[0] in "'\"" and rhs[-1] == rhs[0] and rhs[0] not in rhs[1:-1] and "\\" not in rhs:
            return True
        return False
    if rid == "blade-raw":
        segs = line.split("{!!")[1:]
        return bool(segs) and all("!!}" in sg and _blade_benign(sg.split("!!}", 1)[0].strip()) for sg in segs)
    if rid in ("yml-secret", "hardcoded-secret"):
        # 문서용 예시 키 (AWS 문서의 …EXAMPLEKEY / AKIA…EXAMPLE) 와 자리표시자 값
        if "EXAMPLE" in line:
            return True
        val = line.split(":", 1)[-1] if rid == "yml-secret" else line.split("=", 1)[-1]
        val = val.split(" #", 1)[0].strip().strip(_QS).lower()
        if rid == "yml-secret" and (val[:1] in "*&" or val[:1] == "%" == val[-1:] or val.startswith(("change_me", "change-me", "changeme"))):
            return True                                        # YAML 별칭 · 매개변수 참조 · 바꾸라는 표시
        return val in _PLACEHOLDER_SECRETS
    if rid != "jinja-safe":
        return False
    low = line
    hits = 0
    pos = 0
    while True:
        j = low.find("|", pos)
        if j < 0:
            break
        pos = j + 1
        word = low[j + 1:].lstrip()
        if not (word.startswith("raw") or word.startswith("safe")):
            continue
        tail = word[3:] if word.startswith("raw") else word[4:]
        if tail[:1].isalnum() or tail[:1] == "_":
            continue
        hits += 1
        head = low[:j].rstrip()
        k = head.rfind("{{")
        expr = head[k + 2:].strip() if k >= 0 else ""
        if k < 0 or "}}" in head[k:]:
            return False                              # 여러 줄에 걸친 식 — 판단하지 않는다
        prev = expr.rsplit("|", 1)[-1].strip() if "|" in expr else ""
        pname = prev.split("(", 1)[0].strip()
        if pname in _SAFE_PIPE_PREV:
            continue
        cname = expr.split("(", 1)[0].strip()
        if "(" in expr and cname in _SAFE_RAW_CALLS and expr.endswith(")"):
            continue
        if "(" in expr and expr.endswith(")") and "|" not in expr and "~" not in expr:
            inner = expr[expr.find("(") + 1:-1].strip()
            if len(inner) >= 2 and inner[0] in "'\"" and inner[-1] == inner[0] and inner[0] not in inner[1:-1] \
                    and cname in ("_t", "__", "_", "trans", "gettext", "lang", "t"):
                continue
        return False
    return hits > 0 and "autoescape" not in low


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


_MULTI = [
    # 같은 HTML 템플릿 안에서 일부 값은 escapeHtml() 로 감싸고 객체 필드는 그대로 끼워 넣음 (저장형 XSS: DB 값 notes/bio/comment)
    ({".js", ".mjs", ".cjs", ".ts"}, "XSS", "js-html-template-partial-escape",
     re.compile(r"""`(?=[^`]*<[a-zA-Z])(?=[^`]*\$\{\s*(?:escape\w*|esc\w*|sanitize\w*|encode\w*|htmlEscape\w*|xss\w*)\()[^`]*?"""
                r"""(?P<at>\$\{\s*[a-zA-Z_]\w*(?:\.\w+)*\.(?!(?:id|count|total|amount|qty|quantity|price|length|size|year|number|"""
                r"""balance|age|page|limit|offset)\b)\w+\s*(?:(?:\|\||\?\?)\s*['"][^'"]*['"]\s*)?\})"""),
     "HTML 템플릿에서 다른 값은 이스케이프하는데 이 값은 그대로 출력 (저장형 XSS)"),
    # Rails 강한 파라미터 우회: params.permit! / update(params[:ticket]) (permit 없이 전체 대입)
    ({".rb"}, "MASS_ASSIGN", "rb-permit-all",
     re.compile(r"(?P<at>params(?:\[:\w+\])?(?:\.require\(:\w+\))?\.permit!|\.(?:update|update!|create|create!|new|"
                r"assign_attributes|update_attributes|update_columns|insert_all)\(\s*params\[:\w+\]\s*\))"),
     "요청 파라미터 전체를 모델에 대입 (permit! / 강한 파라미터 미사용 → role/admin/user_id 변경)"),
    # Go / C# / Ruby 하드코딩 비밀값 (서명 키·JWT 비밀·API 키·비밀번호 리터럴)
    ({".go", ".cs", ".rb"}, "CONFIG", "secret-literal-go-cs-rb",
     # 줄 앞 공백은 원자적으로 소비 ((?=(..))\1 = Python 3.10 에서도 되는 소유 수량자) — 공백 긴 줄에서 다항 역추적 방지
     re.compile(r"""(?im)^(?=(?P<ws>[ \t]*))(?P=ws)(?:var\s+|const\s+|(?:(?:private|public|internal|protected)\s+)?(?:static\s+)?(?:readonly\s+)?"""
                r"""(?:const\s+)?(?:string|byte\[\])\s+|[A-Z_][A-Z0-9_]*\s*=|@?\w+\s*=)?\s*(?P<at>\w*(?:secret|signing_?key|jwt_?key|"""
                r"""api_?key|private_?key|passw(?:or)?d|token_?key|hmac_?key)\w*)\s*(?::?=|=)\s*(?:\[\]byte\()?\s*["'][^"'\s]{8,}["']"""),
     "소스 코드에 하드코딩된 서명 키/비밀번호/API 키"),
    # 요청 JSON/폼의 모든 키를 객체 속성으로: for k, v in data.items(): setattr(obj, k, v) (role/is_admin/tenant_id 변경)
    ({".py"}, "MASS_ASSIGN", "py-setattr-loop",
     re.compile(r"for\s+(\w+)\s*,\s*(\w+)\s+in\s+(?:request\.(?:get_json\(\)|json|form|args|values)|\w*(?:data|payload|body|params|"
                # 사이 줄의 if 는 허용 목록이면 안전(제외), 차단 목록(PROTECTED/DENY/READ_ONLY…)·hasattr 검사면 여전히 대량 할당
                r"fields|json|form)\w*)(?:\s+or\s+\{\})?\s*\.items\(\)\s*:\s*\n(?:[ \t]*(?!.*\bif\b(?!.*(?i:protect|deny|block|forbid|"
                r"reserved|exclud|black|sensitive|read_?only|immutable|hasattr|startswith\(\s*['\"]_)))[^\n]*\n){0,4}?[ \t]*"
                r"(?P<at>setattr\(\s*[\w.]+\s*,\s*\1\s*,\s*\2\s*\))"),
     "요청 값의 모든 키를 setattr 로 객체에 대입 (권한/소속 필드까지 변경 가능)"),
    # 토큰/OTP/비밀값을 만드는 함수 본문에서 Math.random (함수 이름으로 용도 판단; 보고 위치는 Math.random 줄)
    ({".js", ".mjs", ".cjs", ".ts"}, "CONFIG", "js-weak-random-token-fn",
     re.compile(r"(?i)function\s+\w*(token|otp|nonce|salt|secret|password|passwd|apikey|api_key|invite|coupon|verif\w*code|"
                r"reset\w*|session_?id)\w*\s*\([^)]*\)\s*\{[^}]{0,400}?(?P<at>Math\.random\(\))"),
     "토큰/OTP/비밀값 생성 함수가 Math.random 사용 (예측 가능)"),
    # multer diskStorage 의 filename 에 원본 파일명 그대로 (확장자·경로를 사용자가 결정)
    ({".js", ".mjs", ".cjs", ".ts"}, "UPLOAD", "js-multer-originalname",
     re.compile(r"filename\s*:\s*(?:async\s*)?(?:function\s*)?\([^)]*\)\s*(?:=>)?\s*\{?[^{}]{0,200}?"
                r"(?P<at>(?:cb|callback|done|next)\(\s*null\s*,\s*[^;\n]*\boriginalname\b)"),
     "업로드 파일을 사용자가 보낸 원본 파일명(확장자 포함)으로 저장 (웹 셸/덮어쓰기)"),
    ({".java", ".kt"}, "MASS_ASSIGN", "java-internal-field-from-request",
     re.compile(r"\.set_?(Role|Roles|Admin|IsAdmin|Is_admin|Conversion_?[Pp]arams|Balance|Credit|Available_?[Cc]redit|\w*Price|\w*Amount|Status|"
                r"Permissions?|Authorities|Verified|Enabled|Owner\w*|Level|Grade|Point\w*|Discount\w*)\(\s*\(?\s*"
                r"(?i:\w*(form|dto|request|req|body|input|params?|cmd|command|payload|vo|model|data))\s*\.\s*(get|is)\w*\(|"
                r"BeanUtils\.copyProperties\(\s*(?i:\w*(form|dto|request|req|body|input|params?|cmd|command|payload|vo))\b|"
                r"\b(modelMapper|mapper)\.map\(\s*(?i:\w*(form|dto|request|req|body|input|payload))\b", re.S),
     "내부 관리 필드(권한/금액/상태/변환 옵션)를 요청 객체 값으로 그대로 설정 (대량 할당)"),
    ({".py"}, "AUTHZ", "drf-permission-allow-unsafe",
     re.compile(r"request\.method\s*(==\s*['\"](DELETE|PUT|POST|PATCH)['\"]|in\s*\(\s*['\"](DELETE|PUT|POST|PATCH)['\"][^)]*\))\s*:\s*\n\s*return\s+True"),
     "권한 클래스가 변경 메서드(DELETE/PUT 등)를 무조건 허용"),
    ({".html", ".htm", ".ejs", ".hbs", ".jsp", ".js", ".ts", ".vue", ".php", ".twig", ".j2", ".jinja", ".jinja2"}, "XSS", "jquery-template-html",
     re.compile(r"\.(append|prepend|html|after|before|replaceWith)\(\s*`[^`]{0,600}?<[a-zA-Z][^`]{0,600}?\$\{\s*(?!(\w+\.)?(escape|encode|sanitize|DOMPurify|_\.escape|he\.encode)\b)[\w.\[\]'\"]+\s*\}", re.S),
     "jQuery 로 템플릿 리터럴 HTML(${값}) 삽입 → 값이 저장/외부 데이터면 DOM XSS"),
]

# 알려진 취약 버전 (이 버전 미만이면 취약)
_VULN_LIBS = {
    "struts2-core": ((2, 5, 33), "Struts2 원격 코드 실행 다수 (S2-045/S2-057 등)"),
    "log4j-core": ((2, 17, 1), "Log4Shell (CVE-2021-44228 계열)"),
    "commons-collections": ((3, 2, 2), "역직렬화 가젯 (InvokerTransformer)"),
    "commons-collections4": ((4, 1), "역직렬화 가젯"),
    "fastjson": ((1, 2, 83), "fastjson autoType 원격 코드 실행"),
    "xstream": ((1, 4, 18), "XStream 역직렬화 원격 코드 실행"),
    "jackson-databind": ((2, 10, 0), "Jackson 다형 역직렬화 가젯"),
    "spring-core": ((5, 3, 18), "Spring4Shell 등 (CVE-2022-22965)"),
    "spring-beans": ((5, 3, 18), "Spring4Shell (CVE-2022-22965)"),
    "commons-fileupload": ((1, 3, 3), "역직렬화/DoS (CVE-2016-1000031)"),
    "snakeyaml": ((2, 0), "SnakeYAML 생성자 원격 코드 실행 (CVE-2022-1471)"),
    "shiro-core": ((1, 9, 1), "Shiro 인증 우회/RememberMe 역직렬화"),
}


def _ver(v: str):
    nums = re.findall(r"\d+", v)
    return tuple(int(x) for x in nums[:3]) if nums else None


def _dep_scan(repo: str, rel: str, text: str) -> list[dict]:
    out = []
    props = dict(re.findall(r"<([\w.\-]+)>\s*([^<\s]+)\s*</\1>", text))
    for m in re.finditer(r"<artifactId>\s*([\w.\-]+)\s*</artifactId>\s*<version>\s*([^<\s]+)\s*</version>", text):
        art, ver = m.group(1), m.group(2)
        pm = re.match(r"^\$\{([^}]+)\}$", ver)
        if pm:
            ver = props.get(pm.group(1), "")
        out += _dep_hit(repo, rel, text, m.start(), art, ver)
    for m in re.finditer(r"[\"']([\w.\-]+):([\w.\-]+):([\w.\-]+)[\"']", text):
        out += _dep_hit(repo, rel, text, m.start(), m.group(2), m.group(3))
    return out


def _dep_hit(repo, rel, text, pos, art, ver):
    info = _VULN_LIBS.get(art)
    v = _ver(ver or "")
    if not info or not v or v >= info[0]:
        return []
    line = text.count("\n", 0, pos) + 1
    return [{"repo": repo, "file": rel, "line": line, "cat": "CONFIG", "rule": "vulnerable-dependency",
             "desc": f"취약 버전 라이브러리 {art} {ver}: {info[1]}", "code": f"{art} {ver}"}]


def _struts_actions(repo: str, rel: str, path: Path, text: str) -> list[dict]:
    """struts.xml: redirect 결과에 ${prop} 를 쓰는 action → 그 action 클래스 파일에도 후보를 남긴다"""
    out = []
    root = path
    for _ in rel.split("/"):
        root = root.parent
    for m in re.finditer(r"<action\b[^>]*class=\"([\w.$]+)\"[^>]*>(.*?)</action>", text, re.S):
        body = m.group(2)
        rm = re.search(r"<result[^>]*type=\"redirect(Action)?\"[^>]*>\s*\$\{\s*(\w+)", body)
        if not rm:
            continue
        cls = m.group(1).replace(".", "/") + ".java"
        hits = sorted(root.glob("**/" + cls))[:1]
        if not hits:
            continue
        crel = hits[0].relative_to(root).as_posix()
        line = 1
        try:
            for i, ln in enumerate(read_source(hits[0]).splitlines(), 1):
                if re.search(r"\bset" + re.escape(rm.group(2)[:1].upper() + rm.group(2)[1:]) + r"\s*\(", ln):
                    line = i
                    break
        except OSError:
            pass
        out.append({"repo": repo, "file": crel, "line": line, "cat": "REDIRECT", "rule": "struts-redirect-param",
                    "desc": f"요청 파라미터 {rm.group(2)} 가 struts.xml redirect 결과(${{{rm.group(2)}}})로 그대로 이동 → 오픈 리다이렉트",
                    "code": rm.group(0)[:200]})
    return out


def _live(rules, low: str) -> list:
    """이 파일에서 맞을 수 있는 규칙만"""
    return [r for r in rules if may(r[3], low)]


@functools.lru_cache(maxsize=None)
def _src_rules(ext: str) -> list:
    return [r for r in SRC_RULES if ext in r[0]]


def scan_template(repo: str, rel: str, path: Path, text: str, ext: str = "") -> list[dict]:
    """ext: 확장자를 대신할 값 (#! 로 판별한 확장자 없는 셸 스크립트 → ".sh")"""
    ext = ext or template_ext(path)
    out = []
    if ext in _SHELL_SCAN_EXT:
        from .shscan import scan_shell
        if not _for_test(rel):
            out += scan_shell(repo, rel, text, ext)
    if ext == ".json" and not _JSON_CFG.search(rel):
        return out
    if ext in (".yml", ".yaml") and not _YML_CFG.search(rel):
        return out                      # 시드/테스트 데이터·CI 정의 yml 은 설정 점검 대상 아님
    if ext in (".xml", ".gradle", ".kts") and re.search(r"(^|/)(pom\.xml|build\.gradle(\.kts)?)$", rel):
        out += _dep_scan(repo, rel, text)
    if ext == ".xml" and "<action" in text and "struts" in text:
        out += _struts_actions(repo, rel, path, text)
    low = fold(text)
    for exts, cat, rid, rx, desc in _live(_MULTI, low):
        if ext in exts:
            for m in rx.finditer(text):
                at = m.start("at") if "at" in rx.groupindex else m.start()
                if rid in _SECRET_LITERAL_RULES and (dev_only_path(rel) or label_not_secret(
                        text[at:m.end()].split("=", 1)[0].strip(" :"), _last_quoted(text[at:m.end()]))):
                    continue
                out.append({"repo": repo, "file": rel, "line": text.count("\n", 0, at) + 1, "cat": cat, "rule": rid,
                            "desc": desc, "code": m.group(0)[:300]})
    if ext in SRC_SCAN_EXT and _for_test(rel):
        return out                      # 테스트/목업 코드의 계정·비밀값은 실제 설정이 아님
    if ext in SRC_SCAN_EXT:
        rules = _live(_src_rules(ext), low)
        for no, line in enumerate(text.splitlines() if rules else (), 1):
            if len(line) > 4000 or SKIP_LINE.match(line):
                continue
            for _exts, cat, rid, rx, desc in rules:
                m = rx.search(line)
                if m and (rid in _SECRET_LITERAL_RULES or rid == "sg-secret-60"):
                    m = next((x for x in rx.finditer(line) if not _benign_src_secret(line, x, rel, rid)), None)
                if m and rid == "yml-secret" and (dev_only_path(rel) or _benign_template_hit(rid, line)):
                    continue
                if m:
                    rec = {"repo": repo, "file": rel, "line": no, "cat": cat, "rule": rid, "desc": desc,
                           "code": line.strip()[:300]}
                    if _ambiguous_body_hit(rid, m.group(0), text):
                        rec["prio"] = "P3"
                    out.append(rec)
                    break
        return out
    is_php = ext in (".php", ".phtml")
    i18n = ext == ".properties" and _i18n_bundle(rel)
    e2, rules = ".ts" if ext == ".component.ts" else ext, []
    for rule in _live(TEMPLATE_RULES, low):
        exts, rid = rule[0], rule[2]
        if i18n and rid in ("properties-password", "hardcoded-secret"):
            continue                    # 번역 묶음의 화면 문구(`Password=Adgangskode`)는 설정값이 아니다
        if ext == ".component.ts" and rid != "angular-innerhtml":
            continue
        if exts is not None and e2 not in exts and not (e2 in (".jsp", ".jspx", ".jspf", ".tag") and ".java" in exts):
            continue
        if exts is None and (is_php or ext in CONFIG_EXT):
            continue
        rules.append(rule)
    for no, line in enumerate(text.splitlines() if rules else (), 1):
        if len(line) > 4000 or SKIP_LINE.match(line):
            continue
        for _exts, cat, rid, rx, desc in rules:
            if rx.search(line):
                if rid in ("jinja-safe", "inline-dom-sink", "blade-raw", "yml-secret", "hardcoded-secret") and \
                        (_benign_template_hit(rid, line) or rid == "yml-secret" and dev_only_path(rel)):
                    continue
                if (rid in _SECRET_LITERAL_RULES or rid.startswith("sg-secret-")) and (_not_secret_value(line, rel) or all(
                        _benign_src_secret(line, x, rel, rid) for x in rx.finditer(line))):
                    continue
                if rid == "android-strings-secret" and "://" not in line:
                    # 화면 문구 (<string name="signuppass_password_hint">Enter password</string>): 공백이나 비ASCII 가 든 값은 키가 아니다
                    a_ = line.find(">", line.find("<string"))
                    b_ = line.find("</string>", a_)
                    val = line[a_ + 1:b_].strip() if 0 <= a_ < b_ else ""
                    if not val or any(ch.isspace() for ch in val) or any(ord(ch) > 127 for ch in val) or "%" in val:
                        continue
                    # 값이 이름과 같다 (name="alp_pkey_display_max_retry" → alp.pkey.display.max_retry): 설정 키 '이름'
                    n0 = line.find('name="')
                    n1 = line.find('"', n0 + 6) if n0 >= 0 else -1
                    nm = line[n0 + 6:n1] if n1 > 0 else ""
                    if nm and "".join(ch for ch in nm.lower() if ch.isalnum()) == "".join(ch for ch in val.lower() if ch.isalnum()):
                        continue
                if rid == "hardcoded-secret" and ext in NEW_SHELL_EXT and _not_secret_value(line, rel):
                    continue
                out.append({"repo": repo, "file": rel, "line": no, "cat": cat, "rule": rid, "desc": desc,
                            "code": line.strip()[:300]})
                break
    return out


# Semgrep 줄 단위 규칙 (비밀키 패턴, Ruby, K8s YAML 등)과 템플릿 파일 규칙 (생성 파일)
from .templates_semgrep import SRC_RULES_EXTRA, TEMPLATE_RULES_EXTRA  # noqa: E402

SRC_RULES = SRC_RULES + SRC_RULES_EXTRA
TEMPLATE_RULES = TEMPLATE_RULES + TEMPLATE_RULES_EXTRA
_SHELL_SCAN_EXT = {".sh", ".bash"} | NEW_SHELL_EXT
for _tr in TEMPLATE_RULES:                 # 새로 지원하는 스크립트 확장자를 기존 빌드 스크립트 규칙에 추가 (기존 확장자 동작은 그대로)
    if _tr[2] in ("build-curl-pipe-sh", "build-insecure-tls"):
        _tr[0].add(".zsh")
    elif _tr[2] == "hardcoded-secret":
        _tr[0].update(NEW_SHELL_EXT)
SRC_RULE_IDS = {r[2] for r in SRC_RULES}
