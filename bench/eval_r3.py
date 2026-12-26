"""3차 프로젝트 정답표 (분석 전에 소스를 보고 작성). 경로 접두사 일치 + 유형 일치면 탐지.
경로가 지나는 파일도 인정 (eval_r2 와 동일)."""
import json
import sys
from collections import defaultdict
from pathlib import Path

out = Path(sys.argv[1])
F = json.loads((out / "findings.json").read_text(encoding="utf-8"))
C = json.loads((out / "candidates.json").read_text(encoding="utf-8"))


def at(repo: str, file: str) -> tuple:
    """안쪽 폴더로 나뉜 저장소(grp/앱/안쪽)는 앱 이름과 안쪽부터의 경로로 되돌린다"""
    p = repo.split("/")
    p = p[1:] if p[0] == "grp" and len(p) > 1 else p
    return p[0], "/".join([*p[1:], file])


by = defaultdict(set)
for f in F:
    if f["verdict"] == "SANITIZED":
        continue
    s = f["sink"]
    by[at(s["repo"], s["file"])].add(s["cat"])
    for st in (f.get("paths") or [{}])[0].get("steps", []):
        if st.get("file"):
            by[at(st.get("repo") or s["repo"], st["file"])].add(s["cat"])
for c in C:
    if c["type"] == "INJECTION" and (c.get("facts") or {}).get("verdict") == "SANITIZED":
        continue
    if c.get("facts", {}).get("baseline"):
        continue
    by[at(c["repo"], c["file"])].add(c["cat"])

NG = ""
DV = "sqli/"
DJ = "taskManager/"
VA = "src/main/java/org/sasanlabs/service/vulnerability/"
IG = "iGoat-Swift/iGoat-Swift/Source/Exercises/"
AG = "app/src/main/java/owasp/sat/agoat/"
OV = "app/src/main/java/oversecured/ovaa/"
WEBVIEW = {"REDIRECT", "XSS", "SSRF"}
TRUTH = {
    "NodeGoat": [
        ("app/routes/contributions.js", {"CODE"}, "eval 서버 측 JS 인젝션"),
        ("app/routes/index.js", {"REDIRECT"}, "오픈 리다이렉트"),
        ("app/routes/research.js", {"SSRF"}, "needle SSRF"),
        ("app/data/allocations-dao.js", {"NOSQLI", "CODE"}, "$where NoSQL 인젝션"),
        ("app/routes/profile.js", {"DOS"}, "ReDoS 정규식"),
        ("server.js", {"CONFIG", "XSS"}, "swig autoescape 끔 / 쿠키 설정"),
        ("app/routes/allocations.js", {"AUTHZ", "IDOR"}, "allocations IDOR (params.userId)"),
        ("app/views/memos.html", {"XSS"}, "marked 메모 저장형 XSS"),
    ],
    "dvpwa": [
        (DV + "dao/student.py", {"SQLI"}, "학생 생성 SQLi"),
        (DV + "app.py", {"CONFIG", "XSS"}, "jinja2 autoescape=False"),
        (DV + "dao/user.py", {"CONFIG"}, "MD5 비밀번호"),
        (DV + "middlewares.py", {"CONFIG"}, "세션 쿠키 httponly=False"),
    ],
    "django.nV": [
        (DJ + "views.py", {"SQLI"}, "파일 업로드 SQLi"),
        (DJ + "misc.py", {"CMDI"}, "os.system mv 명령 주입"),
        (DJ + "templates/taskManager/search.html", {"XSS"}, "검색 |safe 반사 XSS"),
        (DJ + "templates/taskManager/task_details.html", {"XSS"}, "task |safe 저장형 XSS"),
        (DJ + "settings.py", {"CONFIG"}, "DEBUG/MD5 해시/하드코딩 SECRET_KEY"),
        (DJ + "views.py", {"REDIRECT"}, "logout 오픈 리다이렉트"),
        (DJ + "views.py", {"CONFIG", "AUTH"}, "@csrf_exempt"),
        (DJ + "views.py", {"AUTHZ", "IDOR"}, "download/profile IDOR"),
    ],
    "VulnerableApp": [
        (VA + "commandInjection/", {"CMDI"}, "명령 주입"),
        (VA + "deserialization/", {"DESER"}, "역직렬화"),
        (VA + "fileupload/", {"UPLOAD", "PATH"}, "파일 업로드"),
        (VA + "jwt/", {"AUTH", "CONFIG"}, "JWT"),
        (VA + "ldapInjection/", {"LDAP"}, "LDAP 인젝션"),
        (VA + "openRedirect/", {"REDIRECT"}, "오픈 리다이렉트"),
        (VA + "pathTraversal/", {"PATH", "LFI"}, "경로 조작"),
        (VA + "sqlInjection/", {"SQLI"}, "SQL 인젝션"),
        (VA + "ssrf/", {"SSRF"}, "SSRF"),
        (VA + "xss/", {"XSS"}, "XSS"),
        (VA + "xxe/", {"XXE"}, "XXE"),
        (VA + "cryptographicFailures/", {"CONFIG"}, "암호 실패"),
        (VA + "idor/", {"AUTHZ", "IDOR", "SQLI"}, "IDOR"),
        (VA + "sessionManagement/", {"CONFIG", "AUTH"}, "세션 관리"),
    ],
    "iGoat-Swift": [
        (IG + "Injection Flaws/SQL Injection/SQLInjectionExerciseVC.swift", {"SQLI"}, "sqlite SQLi"),
        (IG + "Injection Flaws/XSS/CrossSiteScriptingExerciseVC.swift", {"XSS"}, "loadHTMLString XSS"),
        (IG + "InsecureLocalDataStorage/NSUserDefaults/", {"CONFIG"}, "UserDefaults PIN"),
        (IG + "InsecureLocalDataStorage/Realm/", {"CONFIG"}, "Realm 평문 카드 정보"),
        (IG + "InsecureLocalDataStorage/CoreData/CoreDataExerciseVC.swift", {"CONFIG"}, "CoreData 평문 비밀번호"),
        (IG + "Key Management/Hard Coded Keys/", {"CONFIG"}, "하드코딩 키/비밀번호"),
        (IG + "SideChannelDataLeaks/DeviceLogs/", {"CONFIG"}, "NSLog 카드 번호"),
        (IG + "InsecureLocalDataStorage/PlistStorage/", {"CONFIG"}, "plist 자격증명"),
    ],
    "AndroGoat": [
        (AG + "SQLinjectionActivity.kt", {"SQLI"}, "rawQuery SQLi"),
        (AG + "InputValidationsOSCMDInjectionMain2Activity.kt", {"CMDI"}, "Runtime.exec 명령 주입"),
        (AG + "InputValidationsWebViewURLActivity.kt", WEBVIEW, "WebView loadUrl 입력값"),
        (AG + "XSSActivity.kt", {"XSS"}, "WebView XSS"),
        (AG + "QRCodeXSSActivity.kt", {"XSS"}, "QR 코드 XSS"),
        (AG + "InsecureStorageSharedPrefs.kt", {"CONFIG"}, "SharedPreferences 평문 비밀번호"),
        (AG + "InsecureStorageSQLiteActivity.kt", {"CONFIG", "SQLI"}, "SQLite 평문 저장"),
        (AG + "InsecureStorageTempActivity.kt", {"CONFIG"}, "임시 파일 평문"),
        (AG + "InsecureStorageSDCardActivity.kt", {"CONFIG"}, "외부 저장소 평문"),
        (AG + "InsecureLoggingActivity.kt", {"CONFIG"}, "입력값 로그"),
        (AG + "HardCodeActivity.kt", {"CONFIG"}, "하드코딩 프로모 코드 비교"),
        (AG + "CloudServicesActivity.kt", {"CONFIG"}, "하드코딩 AWS 키"),
        (AG + "TrafficActivity.kt", {"CONFIG"}, "평문 HTTP"),
        (AG + "AccessControlIssue1Activity.kt", {"CONFIG"}, "MD5 PIN 해시"),
    ],
    "ovaa": [
        (OV + "activities/WebViewActivity.java", WEBVIEW, "WebView loadUrl 인텐트 값"),
        (OV + "activities/DeeplinkActivity.java", {"REDIRECT"}, "딥링크 URL 리다이렉트"),
        (OV + "activities/LoginActivity.java", {"REDIRECT"}, "인텐트 리다이렉션"),
        (OV + "providers/TheftOverwriteProvider.java", {"PATH"}, "Provider 경로 조작"),
        (OV + "OversecuredApplication.java", {"CODE"}, "sdcard DexClassLoader"),
        (OV + "utils/WeakCrypto.java", {"CONFIG"}, "약한 암호 (AES 기본 ECB/고정 키)"),
        (OV + "utils/LoginUtils.java", {"CONFIG"}, "SharedPreferences 비밀번호"),
        (OV + "network/RetrofitInstance.java", {"CONFIG"}, "평문 HTTP BASE_URL"),
    ],
}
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
print(f"전체 {ok}/{tot} = {100 * ok / tot:.1f}점")
