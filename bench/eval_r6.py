"""6차 프로젝트 정답표 (분석 전에 소스를 보고 작성). 접두사 일치 + 유형 일치면 탐지. SAFE 는 나오면 안 되는 것 (오탐)."""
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

DS = "dsvw.py"
TA = "Tiredful-API/"
VJ = "src/main/java/com/datadoghq/workshops/samplevulnerablejavaapp/"
MA = "Android/MSTG-Android-Java-App/app/src/main/"
MJ = MA + "java/sg/vp/owasp_mobile/OMTG_Android/"
MK = "Android/MASTG-Android-Kotlin-App/app/src/main/"
MKJ = MK + "java/owasp/mastgkotlin/"
MI = "iOS/MSTG-JWT/MSTG-JWT/"
MR = "Serverside/rails-api-original/"
TRUTH = {
    "DSVW": [
        (DS, {"SQLI"}, "id 파라미터 문자열 연결 SELECT (blind/UNION SQLi)"),
        (DS, {"XSS"}, "v 반사형 / comment 저장형 / JSONP callback XSS"),
        (DS, {"DESER"}, "object 파라미터 pickle.loads 역직렬화"),
        (DS, {"PATH", "LFI"}, "path 파라미터 open(os.path.abspath) 경로 조작"),
        (DS, {"SSRF"}, "path 에 :// 포함 시 urlopen SSRF"),
        (DS, {"CMDI"}, "domain 파라미터 nslookup shell=True 명령 주입"),
        (DS, {"XXE"}, "lxml XMLParser resolve_entities/load_dtd XXE"),
        (DS, {"XPATH"}, "name 파라미터 xpath 문자열 포맷 주입"),
        (DS, {"DOS"}, "size 파라미터 무제한 메모리/CPU 소비"),
        (DS, {"CODE", "LFI"}, "include 파라미터 원격/로컬 파일 exec 실행"),
        (DS, {"REDIRECT", "HEADER"}, "redir 파라미터 Location 헤더 오픈 리다이렉트"),
        (DS, {"HEADER"}, "charset 파라미터 Content-Type 헤더 CRLF 주입"),
        (DS, {"SSTI", "CODE"}, "tmpl 파라미터 str.format 템플릿 주입"),
    ],
    "Tiredful-API": [
        (TA + "health/views.py", {"SQLI"}, "month raw()/cursor.execute % 포맷 SQLi"),
        (TA + "health/views.py", {"AUTH", "AUTHZ"}, "get_activity 인증/권한 검사 없음"),
        (TA + "exams/views.py", {"IDOR", "AUTHZ"}, "score_card base64 ID 소유자 검증 없는 조회"),
        (TA + "blog/views.py", {"AUTHZ", "AUTH"}, "DELETE 시 클라이언트 IsAdmin 헤더 신뢰"),
        (TA + "blog/permissions.py", {"AUTHZ", "AUTH"}, "UserPermission DELETE 무조건 허용"),
        (TA + "library/views.py", {"CONFIG"}, "traceback 응답 노출 (정보 노출)"),
        (TA + "Tiredful_API/settings.py", {"CONFIG"}, "DEBUG=True, 하드코딩 SECRET_KEY, ALLOWED_HOSTS *"),
        (TA + "advertisements/", {"XSS"}, "광고 info/headline 미필터 저장 후 출력 저장형 XSS"),
    ],
    "Vulnerable-Web-Application": [
        ("CommandExecution/CommandExec-1.php", {"CMDI"}, "username shell_exec 직접 실행"),
        ("CommandExecution/CommandExec-2.php", {"CMDI"}, "블랙리스트 str_replace 후 shell_exec"),
        ("CommandExecution/CommandExec-3.php", {"CMDI"}, "블랙리스트 str_replace 후 shell_exec"),
        ("CommandExecution/CommandExec-4.php", {"CMDI"}, "블랙리스트 str_replace 후 shell_exec"),
        ("FileInclusion/pages/lvl1.php", {"LFI", "PATH"}, "file 파라미터 include 직접"),
        ("FileInclusion/pages/lvl2.php", {"LFI", "PATH"}, "단순 str_replace 필터 후 include"),
        ("FileInclusion/pages/lvl3.php", {"LFI", "PATH"}, "필터 후 include(x + .php)"),
        ("FileInclusion/pages/lvl4.php", {"LFI", "PATH"}, "substr 처리 후 include"),
        ("FileInclusion/info.php", {"CONFIG"}, "phpinfo() 노출"),
        ("FileUpload/fileupload1.php", {"UPLOAD"}, "검증 없는 move_uploaded_file"),
        ("FileUpload/fileupload2.php", {"UPLOAD"}, "클라이언트 Content-Type 만 검사"),
        ("FileUpload/fileupload3.php", {"UPLOAD"}, "getimagesize mime 만 검사, 확장자 미검증"),
        ("SQL/sql1.php", {"SQLI"}, "firstname 문자열 연결 SQLi"),
        ("SQL/sql2.php", {"SQLI"}, "number 정수 컨텍스트 SQLi"),
        ("SQL/sql3.php", {"SQLI"}, "number 따옴표 컨텍스트 SQLi"),
        ("SQL/sql4.php", {"SQLI"}, "작은따옴표만 차단, 정수 컨텍스트 SQLi"),
        ("SQL/sql6.php", {"SQLI"}, "GET number blind SQLi"),
        ("XSS/XSS_level1.php", {"XSS"}, "username 직접 echo"),
        ("XSS/XSS_level2.php", {"XSS"}, "<script> 단순 제거 후 echo"),
        ("XSS/XSS_level3.php", {"XSS"}, "정규식 script 제거 후 echo"),
        ("XSS/XSS_level4.php", {"XSS"}, "원본 값 preg_replace 후 echo"),
        ("XSS/XSS_level5.php", {"XSS"}, "< 제거 후 echo / PHP_SELF form action 반사"),
    ],
    "vulnerable-java-application": [
        (VJ + "service/DomainTestService.java", {"CMDI"}, "sh -c ping + domainName (앵커 없는 정규식 검증)"),
        (VJ + "service/FileService.java", {"PATH", "LFI"}, "startsWith 접두사 검사만 후 FileReader (../ 우회)"),
        (VJ + "service/WebsiteTestService.java", {"SSRF"}, "사용자 URL RestTemplate.exchange"),
        (VJ + "service/WebsiteTestService.java", {"HEADER"}, "사용자 지정 헤더 키/값 그대로 설정"),
        ("src/main/resources/application.properties", {"CONFIG"}, "actuator 엔드포인트 전체 노출 (*)"),
    ],
    "MASTG-Hacking-Playground": [
        (MJ + "OMTG_CODING_003_SQL_Injection.java", {"SQLI"}, "rawQuery 문자열 연결 로그인 SQLi"),
        (MJ + "OMTG_CODING_004_Code_Injection.java", {"CODE", "CONFIG"}, "외부 저장소 jar DexClassLoader 동적 로딩"),
        (MJ + "OMTG_DATAST_001_ExternalStorage.java", {"CONFIG"}, "외부 저장소에 평문 비밀번호 기록"),
        (MJ + "OMTG_DATAST_001_BadEncryption.java", {"CONFIG"}, "XOR 기반 자체 암호화 + 하드코딩 암호문"),
        (MJ + "OMTG_DATAST_002_Logging.java", {"CONFIG"}, "Log.e 로 사용자명/비밀번호 기록"),
        (MJ + "OMTG_DATAST_001_KeyStore.java", {"CONFIG"}, "개인키/암호문 Log.e 출력"),
        (MJ + "MyApplication.java", {"CONFIG"}, "ACRA 하드코딩 Basic Auth 자격증명"),
        (MJ + "OMTG_ENV_005_WebView_Local.java", {"CONFIG", "XSS"}, "JS 활성 + file URL 접근 + addJavascriptInterface"),
        (MJ + "OMTG_ENV_005_WebView_Remote.java", {"CONFIG", "XSS"}, "원격 페이지에 addJavascriptInterface 노출"),
        (MJ + "OMTG_NETW_001_Secure_Channel.java", {"CONFIG"}, "http:// 평문 URL 로드"),
        (MA + "AndroidManifest.xml", {"CONFIG"}, "allowBackup=true"),
        (MK + "AndroidManifest.xml", {"CONFIG"}, "usesCleartextTraffic=true"),
        (MKJ + "InsecureWebViewActivity.kt", {"CONFIG", "XSS"}, "JS 활성 + allowFileAccessFromFileURLs + JS 인터페이스"),
        (MKJ + "MainActivity.kt", {"CONFIG"}, "JWT 평문 SharedPreferences 저장/로그, http 백엔드"),
        (MI + "LoginViewController.swift", {"CONFIG"}, "JWT 를 Documents plist 평문 저장, http 로그인"),
        (MI + "CreateSensitiveData.swift", {"CONFIG"}, "자격증명 평문 plist 저장"),
        (MI + "WebViewController.swift", {"CONFIG"}, "allowFileAccessFromFileURLs + http 로드"),
        (MR + "app/lib/json_web_token.rb", {"CONFIG", "AUTH"}, "하드코딩 약한 JWT 키 12341234"),
        (MR + "app/controllers/todos_controller.rb", {"IDOR", "AUTHZ"}, "Todo.find(params[:id]) 소유자 범위 없음"),
    ],
}
# 오탐 감시: 파라미터 바인딩 쿼리 / ORM
SAFE = [
    ("DSVW", DS, 13, "SQLI", "init executemany ? 바인딩"),
    ("MASTG-Hacking-Playground", MJ + "OMTG_CODING_003_Best_Practice.java", 101, "SQLI", "rawQuery ? 바인딩"),
    ("Tiredful-API", TA + "trains/views.py", 46, "SQLI", "Reservation.objects.get ORM"),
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
