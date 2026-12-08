"""7차 프로젝트 정답표 (분석 전에 소스를 보고 작성). 접두사 일치 + 유형 일치면 탐지. SAFE 는 나오면 안 되는 것 (오탐)."""
import json
import sys
from collections import defaultdict
from pathlib import Path

out = Path(sys.argv[1])
F = json.loads((out / "findings.json").read_text(encoding="utf-8"))
C = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
by = defaultdict(set)
lines = defaultdict(set)
for f in F:
    if f["verdict"] == "SANITIZED":
        continue
    s = f["sink"]
    r = s["repo"].split("/")[-1]
    by[(r, s["file"])].add(s["cat"])
    lines[(r, s["file"], s["line"])].add(s["cat"])
    for st in (f.get("paths") or [{}])[0].get("steps", []):
        if st.get("file"):
            by[((st.get("repo") or s["repo"]).split("/")[-1], st["file"])].add(s["cat"])
for c in C:
    if c["type"] == "INJECTION" and (c.get("facts") or {}).get("verdict") == "SANITIZED":
        continue
    if c.get("facts", {}).get("baseline"):
        continue
    by[(c["repo"].split("/")[-1], c["file"])].add(c["cat"])


VT = "src/vulnpy/trigger/"
VP = "src/vulnpy/"
CI = "services/identity/src/main/java/com/crapi/"
CW = "services/workshop/"
CB = "services/chatbot/src/"
WG = "challenges/single/"
TRUTH = {
    "vulnpy": [
        (VT + "cmdi.py", {"CMDI"}, "os.system / Popen shell=True 사용자 입력 실행"),
        (VT + "deserialization.py", {"DESER"}, "pickle.load(s) / yaml UnsafeLoader 역직렬화"),
        (VT + "pt.py", {"PATH", "LFI"}, "사용자 경로 open/io.open/tarfile/bz2 열기"),
        (VT + "sqli.py", {"SQLI"}, "str.format 으로 만든 SQL execute/executemany/executescript"),
        (VT + "ssrf.py", {"SSRF"}, "사용자 URL/호스트 urlopen / HTTPConnection 요청"),
        (VT + "unsafe_code_exec.py", {"CODE"}, "사용자 입력 exec/eval/compile"),
        (VT + "xpath.py", {"XPATH"}, "사용자 입력 경로식 findall/findtext"),
        (VT + "xxe.py", {"XXE"}, "lxml fromstring / pulldom / sax 외부 엔티티 파싱"),
        (VT + "redos.py", {"DOS"}, "중첩 수량자 ((a)+)+ 정규식에 사용자 입력 매칭 (ReDoS)"),
        (VT + "hash.py", {"CONFIG"}, "md5 / sha1 약한 해시"),
        (VT + "rand.py", {"CONFIG"}, "random 모듈 비암호학적 난수"),
        (VP + "flask/blueprint.py", {"XSS"}, "user_input 을 HTML 에 직접 연결 반사형 XSS"),
        (VP + "django/vulnerable.py", {"XSS"}, "user_input HttpResponse HTML 연결 반사형 XSS"),
        (VP + "fastapi/vulnerable.py", {"XSS"}, "user_input HTMLResponse 연결 반사형 XSS"),
        (VP + "bottle/vulnerable_routes.py", {"XSS"}, "user_input HTML 연결 반사형 XSS"),
        (VP + "wsgi/app.py", {"XSS", "CONFIG"}, "user_input HTML format 반사 + X-XSS-Protection 0 / HSTS max-age=0"),
    ],
    "VAmPI": [
        ("models/user_model.py", {"SQLI"}, "get_user f-string SELECT username SQLi"),
        ("models/user_model.py", {"CONFIG"}, "비밀번호 평문 저장/비교"),
        ("config.py", {"CONFIG", "AUTH"}, "하드코딩 약한 JWT SECRET_KEY 'random'"),
        ("app.py", {"CONFIG"}, "debug=True, 0.0.0.0 바인딩"),
        ("api_views/users.py", {"MASS_ASSIGN"}, "회원가입 시 admin 필드 수용 (권한 상승)"),
        ("api_views/users.py", {"DOS"}, "update_email 중첩 정규식 ReDoS"),
        ("api_views/users.py", {"AUTHZ", "IDOR"}, "update_password URL username 으로 타 사용자 비밀번호 변경"),
        ("api_views/users.py", {"CONFIG", "AUTH"}, "인증 없는 debug 엔드포인트가 비밀번호/관리자 여부 노출"),
        ("api_views/books.py", {"AUTHZ", "IDOR"}, "get_by_title 소유자 검사 없는 책 secret 조회 (BOLA)"),
    ],
    "crAPI": [
        (CI + "utils/BashCommand.java", {"CMDI"}, "bash -c 로 명령 문자열 실행"),
        (CI + "service/Impl/ProfileServiceImpl.java", {"CMDI"}, "conversion_params 를 convertVideo 명령에 포맷 후 실행"),
        (CI + "service/Impl/ProfileServiceImpl.java", {"MASS_ASSIGN"}, "updateProfileVideo 로 내부 conversion_params 수정"),
        (CI + "config/JwtProvider.java", {"AUTH"}, "서명 미검증 파싱 / kid /dev/null 약한 키 / HS256 알고리즘 혼동 / alg none"),
        (CI + "config/JwtProvider.java", {"SSRF", "AUTH"}, "jku 헤더 URL 에서 JWKSet 로드"),
        (CI + "controller/VehicleController.java", {"IDOR", "AUTHZ"}, "carId 로 타 사용자 차량 위치 조회 (BOLA)"),
        ("services/identity/src/main/resources/application.properties", {"CONFIG"}, "api.gateway.password 하드코딩"),
        (CW + "crapi/merchant/views.py", {"SSRF"}, "mechanic_api 사용자 URL requests.get (verify=False)"),
        (CW + "crapi/shop/views.py", {"SQLI"}, "ApplyCoupon coupon_code 문자열 연결 cursor.execute"),
        (CW + "crapi/shop/views.py", {"MASS_ASSIGN"}, "주문 PUT quantity/status 임의 수정으로 환불 금액 조작"),
        (CW + "crapi/shop/views.py", {"AUTH", "AUTHZ", "IDOR"}, "OrderControlView.get 인증/소유자 검사 없음"),
        (CW + "crapi/mechanic/views.py", {"PATH", "LFI"}, "DownloadReport 검증 후 unquote 하여 경로 조작"),
        (CW + "crapi/mechanic/views.py", {"IDOR", "AUTHZ"}, "GetReport report_id 소유자 검사 없음"),
        (CW + "crapi_site/settings.py", {"CONFIG"}, "API_GATEWAY_PASSWORD 하드코딩, ALLOWED_HOSTS *, CORS 전체 허용"),
        (CB + "chatbot/app.py", {"CONFIG"}, "debug=True, CORS allow_origin *"),
        (CB + "mcpserver/config.py", {"CONFIG"}, "기본 관리자 자격증명 Admin!123 하드코딩"),
        (CB + "mcpserver/server.py", {"SSRF", "PATH"}, "debug_web_service path 를 /debug/ 경로에 연결 요청"),
    ],
    "OWASPWebGoatPHP": [
        (WG + "NumericSQLInjection/index.php", {"SQLI"}, "station POST 값 숫자 컨텍스트 문자열 연결 SQL"),
        (WG + "NumericSQLInjection/index.php", {"XSS"}, "$_POST[station] HTML 에 그대로 출력"),
        (WG + "PathBasedAccessControl/index.php", {"PATH", "LFI"}, "file POST 값 디렉터리에 연결 후 file_get_contents"),
        (WG + "XPATHInjection/index.php", {"XPATH"}, "username/pass 를 xpath 식에 직접 삽입"),
        (WG + "XSS1/index.php", {"XSS"}, "pin 값 오류 메시지 반사형 XSS"),
        (WG + "XSS2/index.php", {"XSS"}, "저장된 message 이스케이프 없이 출력 (저장형)"),
        (WG + "LogSpoofing/index.php", {"XSS", "HEADER"}, "urldecode 한 username CRLF 포함 그대로 출력 (로그 위조)"),
        (WG + "HTTPBasics/index.php", {"XSS"}, "$_POST[name] 그대로 출력"),
        (WG + "ForgotPassword/index.php", {"XSS"}, "$_POST[username] 메시지 출력"),
        (WG + "AccessControlMatrix/index.php", {"AUTHZ", "XSS"}, "user/resource 접근 권한 + $_POST[user] 출력"),
        (WG + "WeakAuthenticationCookie/index.php", {"AUTH", "CONFIG"}, "strrev 기반 예측 가능 인증 쿠키"),
        (WG + "SessionFixation/index.php", {"AUTH"}, "GET SID 파라미터 세션 고정"),
        (WG + "FailOpenAuthentication/index.php", {"AUTH"}, "password 파라미터 누락 시 인증 통과 (fail open)"),
        (WG + "HiddenFields/index.php", {"TRUST", "MASS_ASSIGN"}, "hidden price 필드 클라이언트 값 신뢰"),
        (WG + "BusinessLayerAccessControl/index.php", {"AUTHZ"}, "action 파라미터로 역할 검사 없는 기능 실행"),
        (WG + "HTTPOnly/index.php", {"CONFIG"}, "HttpOnly 없는 세션 쿠키 설정"),
        ("app/config/setup.php", {"CODE", "CONFIG"}, "설치 POST 값을 application.php 에 그대로 기록 (PHP 코드 주입)"),
    ],
}
# 오탐 감시: 파라미터 바인딩 쿼리 / ORM
SAFE = [
    ("VAmPI", "models/user_model.py", 80, "SQLI", "filter_by ORM (비취약 분기)"),
    ("OWASPWebGoatPHP", WG + "XSS2/index.php", 111, "SQLI", "INSERT VALUES (?) 바인딩"),
    ("OWASPWebGoatPHP", WG + "BusinessLayerAccessControl/index.php", 265, "SQLI", "id = ? and password = ? 바인딩"),
]
ok = tot = 0
for repo, items in TRUTH.items():
    good = 0
    miss = []
    for prefix, cats, desc in items:
        got = set().union(*[cs for (r, f), cs in by.items() if r == repo and f.startswith(prefix)] or [set()])
        if got & cats:
            good += 1
        else:
            miss.append(f"    MISS {desc:30} {prefix}  (나온 유형: {sorted(got)[:6]})")
    print(f"[{repo}] {good}/{len(items)}")
    for m in miss:
        print(m)
    ok += good
    tot += len(items)
fp = [s for s in SAFE if s[3] in lines.get((s[0], s[1], s[2]), set())]
for s in fp:
    print(f"  FP {s[0]} {s[1]}:{s[2]} {s[3]} {s[4]}")
print(f"전체 {ok}/{tot} = {100 * ok / tot:.1f}점  (오탐 감시 {len(SAFE) - len(fp)}/{len(SAFE)})")
