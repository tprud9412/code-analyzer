"""5차 프로젝트 정답표 (분석 전에 소스를 보고 작성). 접두사 일치 + 유형 일치면 탐지. SAFE 는 나오면 안 되는 것 (오탐)."""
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

DV = "core/"
DJ = "src/main/java/com/appsecco/dvja/"
DJW = "src/main/webapp/WEB-INF/dvja/"
AS = "app/src/main/java/infosecadventures/allsafe/"
ASC = AS + "challenges/"
ASR = "app/src/main/"
BS = "BackendServer/"
BA = "DamnVulnerableBank/app/src/main/"
BJ = BA + "java/com/app/damnvulnerablebank/"
WEBVIEW = {"REDIRECT", "XSS", "SSRF"}
TRUTH = {
    "Damn-Vulnerable-GraphQL-Application": [
        (DV + "views.py", {"CMDI"}, "systemDiagnostics/systemDebug 명령 주입"),
        (DV + "views.py", {"SQLI"}, "pastes filter text() % 포맷 SQLi"),
        (DV + "views.py", {"SSRF", "CMDI"}, "importPaste curl SSRF/명령 주입"),
        (DV + "views.py", {"AUTHZ", "IDOR", "AUTH"}, "editPaste/deletePaste 소유자 검증 없음"),
        (DV + "helpers.py", {"CMDI"}, "run_cmd os.popen"),
        (DV + "helpers.py", {"PATH", "UPLOAD"}, "uploadPaste filename 경로 조작 쓰기"),
        (DV + "helpers.py", {"AUTH", "CONFIG"}, "JWT verify_signature False"),
        ("app.py", {"CONFIG", "AUTH"}, "하드코딩 SECRET_KEY/JWT_SECRET_KEY"),
        ("config.py", {"CONFIG"}, "WEB_DEBUG True"),
        (DV + "view_override.py", {"CONFIG"}, "에러에 스택트레이스 노출"),
        ("templates/paste.html", {"XSS"}, "paste 제목/내용 jQuery append 저장형 XSS"),
    ],
    "vulnerable-node": [
        ("model/db.js", {"SQLI"}, "login/search/sort/updateProfile 문자열 연결 SQLi"),
        ("routes/orders.js", {"AUTHZ", "IDOR"}, "주문 상세 BOLA/IDOR"),
        ("routes/api/v1.js", {"AUTHZ", "IDOR"}, "API ?user_id= BOLA"),
        ("routes/tools.js", {"SSRF"}, "URL fetch SSRF"),
        ("routes/tools.js", {"DOS"}, "사용자 정규식 ReDoS"),
        ("routes/shop.js", {"NOSQLI"}, "Mongo 연산자 주입"),
        ("views/product_detail.ejs", {"XSS"}, "리뷰 <%- %> 저장형 XSS"),
        ("views/products.ejs", {"XSS"}, "검색어 <%- q %> 반사 XSS"),
        ("routes/auth.js", {"REDIRECT"}, "returnurl 오픈 리다이렉트"),
        ("routes/auth.js", {"CONFIG"}, "비밀번호 로그 출력"),
        ("routes/extras.js", {"PATH", "LFI"}, "download ?file= 경로 조작"),
        ("routes/extras.js", {"CMDI"}, "ping exec 명령 주입"),
        ("model/merge.js", {"PROTO"}, "재귀 merge 프로토타입 오염"),
        ("routes/account.js", {"AUTHZ", "SQLI", "PROTO"}, "프로필 mass assignment / preferences merge"),
        ("config.js", {"CONFIG", "AUTH"}, "하드코딩 세션/JWT 시크릿, debug 기본 on"),
        ("server.js", {"CONFIG"}, "세션 쿠키 secure false, 1년 만료"),
        ("sast/seeds/eval-code.js", {"CODE"}, "eval/new Function 코드 주입 (seed)"),
        ("sast/seeds/deserialization.js", {"DESER"}, "node-serialize unserialize (seed)"),
    ],
    "dvja": [
        (DJ + "controllers/PingAction.java", {"CMDI"}, "ping bash -c 명령 주입"),
        (DJ + "services/UserService.java", {"SQLI"}, "findByLoginUnsafe JPQL 인젝션"),
        (DJ + "services/ProductService.java", {"SQLI"}, "findContainingName JPQL 인젝션"),
        (DJ + "services/UserService.java", {"CONFIG", "AUTH"}, "MD5 해시/MD5(login) 리셋키, 비밀번호 로그"),
        (DJ + "controllers/UserAction.java", {"AUTHZ", "IDOR"}, "userId 파라미터로 타인 비밀번호 변경"),
        (DJ + "controllers/ProductAction.java", {"AUTHZ", "IDOR"}, "상품 수정 접근 통제 없음"),
        (DJ + "controllers/ApiAction.java", {"AUTH", "AUTHZ"}, "admin=1 쿠키로 관리자 API"),
        (DJ + "controllers/RedirectAction.java", {"REDIRECT"}, "url 파라미터 오픈 리다이렉트"),
        ("src/main/resources/struts.xml", {"CONFIG", "REDIRECT"}, "devMode true / redirect ${url}"),
        (DJW + "ProductList.jsp", {"XSS"}, "searchQuery <%= %> 및 escape=false XSS"),
        (DJW + "common/Footer.jsp", {"XSS"}, "showdown makeHtml → .html() DOM XSS"),
        ("pom.xml", {"CONFIG"}, "취약 Struts 2.3.30 / log4j 2.3 컴포넌트"),
    ],
    "allsafe": [
        (AS + "ArbitraryCodeExecution.kt", {"CODE", "CONFIG"}, "외부저장소 APK DexClassLoader / 패키지 코드 로딩"),
        (ASC + "SQLInjection.kt", {"SQLI"}, "rawQuery 문자열 연결 SQLi"),
        (ASC + "SQLInjection.kt", {"CONFIG"}, "MD5 비밀번호 해시"),
        (ASC + "WeakCryptography.java", {"CONFIG"}, "AES/ECB 하드코딩 키, MD5, Random"),
        (ASC + "InsecureLogging.java", {"CONFIG"}, "비밀 값 로그 출력"),
        (ASC + "InsecureSharedPreferences.java", {"CONFIG"}, "SharedPreferences 평문 비밀번호"),
        (ASC + "HardcodedCredentials.kt", {"CONFIG"}, "하드코딩 SOAP 자격증명"),
        (ASR + "res/values/strings.xml", {"CONFIG"}, "dev_env URL 자격증명/키 하드코딩"),
        (ASC + "ObjectSerialization.java", {"DESER"}, "외부저장소 ObjectInputStream 역직렬화"),
        (ASC + "VulnerableWebView.java", WEBVIEW | {"LFI"}, "WebView 임의 URL/HTML, 파일 접근 허용"),
        (AS + "ProxyActivity.java", {"REDIRECT", "AUTHZ", "CONFIG"}, "extra_intent 인텐트 리다이렉션"),
        (ASC + "NoteReceiver.java", {"CONFIG", "SSRF"}, "exported 리시버 → 평문 http 임의 host, 하드코딩 토큰"),
        (ASC + "DataProvider.java", {"CONFIG", "SQLI", "AUTHZ"}, "exported ContentProvider selection 그대로 쿼리"),
        (ASR + "AndroidManifest.xml", {"CONFIG"}, "debuggable/allowBackup/exported 컴포넌트"),
        (ASR + "res/xml/network_security_config.xml", {"CONFIG", "TRUST"}, "cleartextTrafficPermitted"),
        (ASR + "res/xml/provider_paths.xml", {"CONFIG", "PATH"}, "FileProvider files-path '.' 전체 노출"),
    ],
    "Damn-vulnerable-bank": [
        (BS + "lib/api/Balance/transfer.js", {"SQLI"}, "Sequelize.literal amount 보간 SQLi"),
        (BS + "middlewares/validateToken.js", {"CONFIG", "AUTH"}, "JWT 하드코딩 시크릿 'secret'"),
        (BS + "lib/api/User/login.js", {"CONFIG", "AUTH"}, "JWT 'secret' 서명, 만료 없음"),
        (BS + "middlewares/crypt.js", {"CONFIG"}, "XOR 암호 + 하드코딩 키"),
        (BS + "config/config.json", {"CONFIG"}, "DB root/password 하드코딩"),
        (BS + "lib/api/User/register.js", {"CONFIG"}, "Math.random 계좌번호"),
        (BJ + "CurrencyRates.java", WEBVIEW, "딥링크 url → WebView loadUrl (JS 허용)"),
        (BJ + "BankLogin.java", {"CONFIG"}, "accessToken 로그/SharedPreferences 평문 저장"),
        (BJ + "EncryptDecrypt.java", {"CONFIG"}, "하드코딩 XOR 키"),
        (BJ + "MainActivity.java", {"CONFIG"}, "복호화 응답 로그 출력"),
        (BA + "AndroidManifest.xml", {"CONFIG"}, "SendMoney/ViewBalance exported, allowBackup"),
        (BA + "res/xml/network_security_config.xml", {"CONFIG", "TRUST"}, "cleartext 허용 + user CA 신뢰"),
    ],
}
# 오탐 감시: 파라미터 바인딩 쿼리
SAFE = [
    ("Damn-Vulnerable-GraphQL-Application", "core/views.py", 303, "SQLI", "search ORM like() 바인딩"),
    ("dvja", DJ + "services/UserService.java", 63, "SQLI", "findByLogin :login 바인딩"),
    ("vulnerable-node", "sast/seeds/clean-parameterized.js", 7, "SQLI", "clean seed $1 바인딩"),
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
