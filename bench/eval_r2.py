"""2차 프로젝트 정답표 (소스를 보고 작성). 같은 파일(또는 경로가 그 파일을 지나는 결과)에서 해당 유형이 나오면 탐지."""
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


by = defaultdict(list)
for f in F:
    if f["verdict"] == "SANITIZED":
        continue
    s = f["sink"]
    by[at(s["repo"], s["file"])].append(s["cat"])
    for st in (f.get("paths") or [{}])[0].get("steps", []):
        if st.get("file"):
            by[at(st.get("repo") or s["repo"], st["file"])].append(s["cat"])
for c in C:
    if c["type"] == "INJECTION" and (c.get("facts") or {}).get("verdict") == "SANITIZED":
        continue
    if c.get("facts", {}).get("baseline"):
        continue
    by[at(c["repo"], c["file"])].append(c["cat"])

D = "app/src/main/java/jakhar/aseem/diva/"
B = "InsecureBankv2/app/src/main/java/com/android/insecurebankv2/"
V = "DVIA-v2/DVIA-v2/Vulnerabilities/"
TRUTH = {
    "diva-android": [
        (D + "LogActivity.java", {"CONFIG"}, "로그에 카드번호"),
        (D + "HardcodeActivity.java", {"CONFIG"}, "하드코딩 키 비교"),
        (D + "InsecureDataStorage1Activity.java", {"CONFIG"}, "SharedPreferences 평문 비밀번호"),
        (D + "InsecureDataStorage2Activity.java", {"SQLI"}, "execSQL 문자열 결합"),
        (D + "InsecureDataStorage2Activity.java", {"CONFIG"}, "SQLite 평문 비밀번호"),
        (D + "InsecureDataStorage3Activity.java", {"CONFIG"}, "임시 파일 평문 저장"),
        (D + "InsecureDataStorage4Activity.java", {"CONFIG"}, "외부 저장소 평문 저장"),
        (D + "SQLInjectionActivity.java", {"SQLI"}, "rawQuery SQLi"),
        (D + "InputValidation2URISchemeActivity.java", {"REDIRECT", "XSS"}, "WebView loadUrl 입력값"),
        (D + "APICredsActivity.java", {"CONFIG"}, "하드코딩 API 자격증명"),
        ("app/src/main/AndroidManifest.xml", {"CONFIG"}, "exported 컴포넌트/프로바이더"),
    ],
    "Android-InsecureBankv2": [
        (B + "DoLogin.java", {"CONFIG"}, "devadmin 백도어 / 평문 HTTP / 로그"),
        (B + "CryptoClass.java", {"CONFIG"}, "하드코딩 AES 키"),
        (B + "DoLogin.java", {"CONFIG"}, "자격증명 SharedPreferences 저장 (saveCreds)"),
        (B + "ViewStatement.java", {"CONFIG"}, "WebView JS/파일 접근"),
        (B + "MyBroadCastReceiver.java", {"CONFIG"}, "SMS 로 비밀번호 / 로그"),
        (B + "TrackUserContentProvider.java", {"SQLI", "CONFIG"}, "ContentProvider SQL"),
        (B + "DoTransfer.java", {"CONFIG"}, "평문 HTTP 이체"),
        ("InsecureBankv2/app/src/main/AndroidManifest.xml", {"CONFIG"}, "debuggable/backup/exported"),
    ],
    "DVIA-v2": [
        (V + "Insecure Data Storage/Controller/UserDefaultsViewController.swift", {"CONFIG"}, "UserDefaults 평문 저장"),
        (V + "Insecure Data Storage/Controller/PListViewController.swift", {"CONFIG"}, "plist 평문 비밀번호"),
        (V + "Insecure Data Storage/Controller/CoreDataViewController.swift", {"CONFIG"}, "CoreData 평문 비밀번호"),
        (V + "Insecure Data Storage/Controller/RealmViewController.swift", {"CONFIG"}, "Realm 평문 비밀번호"),
        (V + "Client Side Injection/Controller/ClientSideInjectionDetailViewController.swift", {"XSS"}, "WebView loadHTMLString 입력값"),
        (V + "Side Channel Data Leakage/Controller/DeviceLogsViewController.swift", {"CONFIG"}, "로그에 비밀번호"),
        (V + "Side Channel Data Leakage/Controller/CookiesViewController.swift", {"CONFIG"}, "하드코딩 비밀번호 / 평문 HTTP"),
        (V + "Transport Layer Protection/Controller/TransportLayerProtectionViewController.swift", {"CONFIG"}, "평문 HTTP 전송"),
        (V + "Sensitive Information in Memory/Controller/SensitiveInformationInMemoryDetailsViewController.swift", {"CONFIG"}, "하드코딩 비밀번호"),
        ("DVIA-v2/DVIA-v2/Info.plist", {"CONFIG"}, "ATS 해제 / URL 스킴"),
    ],
    "JavaVulnerableLab": [],      # 아래에서 채움 (JSP)
    "Vulnerable-Flask-App": [
        ("app/app.py", {"SSTI"}, "404 페이지 render_template_string"),
        ("app/app.py", {"SQLI"}, "검색 db.engine.execute"),
        ("app/app.py", {"DESER"}, "yaml.load 업로드"),
        ("app/app.py", {"AUTH"}, "jwt.decode verify=False"),
        ("app/app.py", {"AUTHZ", "IDOR"}, "고객 조회 IDOR"),
    ],
    "dvna": [
        ("core/appHandler.js", {"SQLI"}, "사용자 검색 SQLi"),
        ("core/appHandler.js", {"CMDI"}, "ping 명령 주입"),
        ("core/appHandler.js", {"REDIRECT"}, "오픈 리다이렉트"),
        ("core/appHandler.js", {"CODE"}, "mathjs.eval"),
        ("core/appHandler.js", {"XXE"}, "libxmljs noent"),
        ("core/appHandler.js", {"DESER"}, "node-serialize unserialize"),
        ("core/appHandler.js", {"AUTHZ", "IDOR", "MASS_ASSIGN"}, "사용자 수정 IDOR"),
        ("views/app/products.ejs", {"XSS"}, "<%- 출력"),
    ],
}
J = "src/main/webapp/"
JC = "src/main/java/org/cysecurity/cspf/jvl/controller/"
TRUTH["JavaVulnerableLab"] = [
    (J + "vulnerability/sqli/download_id.jsp", {"SQLI"}, "다운로드 id SQLi"),
    (J + "vulnerability/forumposts.jsp", {"SQLI", "XSS"}, "포럼 SQLi/XSS"),
    (J + "vulnerability/xss/search.jsp", {"XSS"}, "검색 반사 XSS"),
    (J + "vulnerability/Injection/ping.jsp", {"CMDI"}, "ping 명령 주입"),
    (J + "vulnerability/Injection/orm.jsp", {"SQLI"}, "HQL 인젝션"),
    (J + "vulnerability/deserialize/preferences.jsp", {"DESER"}, "역직렬화"),
    (J + "vulnerability/idor/download.jsp", {"PATH", "LFI"}, "파일 다운로드 경로"),
    (J + "vulnerability/Injection/xslt.jsp", {"SSRF", "CODE", "SSTI", "XXE"}, "JSTL c:import 사용자 URL XSLT"),
    (JC + "LoginValidator.java", {"SQLI"}, "로그인 SQLi"),
    (JC + "EmailCheck.java", {"SQLI"}, "이메일 확인 SQLi"),
    (JC + "UsernameCheck.java", {"SQLI"}, "사용자명 확인 SQLi"),
    (JC + "XPathQuery.java", {"XPATH"}, "XPath 로그인"),
    (JC + "xxe.java", {"XXE"}, "XXE"),
    (JC + "ForwardMe.java", {"PATH", "REDIRECT", "LFI"}, "사용자 지정 forward"),
    (JC + "Open.java", {"REDIRECT"}, "오픈 리다이렉트"),
    (JC + "AvatarUpload.java", {"UPLOAD", "PATH"}, "아바타 업로드"),
    (JC + "AddPage.java", {"PATH", "UPLOAD"}, "페이지 파일 쓰기"),
    (JC + "SendMessage.java", {"XSS"}, "메시지 저장형 XSS"),
    (JC + "Transfer.java", {"RACE"}, "이체 트랜잭션/경쟁 조건"),
]
total = ok = 0
for repo, items in TRUTH.items():
    k = 0
    miss = []
    for file, cats, desc in items:
        hit = any(c in cats for c in by.get((repo, file), []))
        k += hit
        if not hit:
            miss.append(f"    MISS {desc:30} {file}")
    total += len(items)
    ok += k
    print(f"[{repo}] {k}/{len(items)}")
    print("\n".join(miss))
print(f"전체 {ok}/{total} = {ok * 100 / max(1, total):.1f}점")
