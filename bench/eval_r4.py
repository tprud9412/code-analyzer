"""4차 프로젝트 정답표 (분석 전에 소스를 보고 작성). 접두사 일치 + 유형 일치면 탐지. SAFE 는 나오면 안 되는 것 (오탐)."""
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

JC = "src/main/java/org/joychou/controller/"
DN = "src/"
XV = "vulnerabilities/"
IA = "InjuredAndroid/app/src/main/java/b3nac/injuredandroid/"
IS = "app/src/main/java/com/insecureshop/"
WEBVIEW = {"REDIRECT", "XSS", "SSRF"}
TRUTH = {
    "java-sec-code": [
        (JC + "CommandInject.java", {"CMDI"}, "명령 주입"),
        (JC + "Deserialize.java", {"DESER"}, "Java 역직렬화"),
        (JC + "Fastjson.java", {"DESER"}, "fastjson autotype"),
        (JC + "XStreamRce.java", {"DESER"}, "XStream"),
        (JC + "FileUpload.java", {"UPLOAD", "PATH"}, "파일 업로드"),
        (JC + "PathTraversal.java", {"PATH", "LFI"}, "경로 조작"),
        (JC + "SQLI.java", {"SQLI"}, "SQL 인젝션"),
        (JC + "SSRF.java", {"SSRF"}, "SSRF"),
        (JC + "SSTI.java", {"SSTI"}, "Velocity SSTI"),
        (JC + "SpEL.java", {"CODE", "SSTI"}, "SpEL 인젝션"),
        (JC + "QLExpress.java", {"CODE"}, "QLExpress 표현식"),
        (JC + "URLRedirect.java", {"REDIRECT"}, "URL 리다이렉트"),
        (JC + "XSS.java", {"XSS"}, "XSS"),
        (JC + "XXE.java", {"XXE"}, "XXE"),
        (JC + "Rce.java", {"CMDI", "CODE"}, "RCE"),
        (JC + "Cors.java", {"CONFIG"}, "CORS Origin 반사"),
        (JC + "CRLFInjection.java", {"HEADER"}, "CRLF 헤더 인젝션"),
        ("src/main/java/org/joychou/util/JwtUtils.java", {"AUTH", "CONFIG"}, "JWT 하드코딩 시크릿 (정답표 수정: Jwt.java 는 검증함)"),
        (JC + "Log4j.java", {"JNDI", "CODE", "CONFIG"}, "Log4Shell"),
        (JC + "ClassDataLoader.java", {"CODE"}, "defineClass 임의 클래스 로딩"),
        (JC + "othervulns/ooxmlXXE.java", {"XXE"}, "OOXML XXE"),
        (JC + "othervulns/xlsxStreamerXXE.java", {"XXE"}, "xlsx-streamer XXE"),
        (JC + "Jsonp.java", {"XSS", "CONFIG"}, "JSONP 콜백"),
    ],
    "dvws-node": [
        (DN + "controllers/passphrase.js", {"SQLI"}, "passphrase SQLi"),
        (DN + "controllers/passphrase.js", {"DESER"}, "node-serialize 역직렬화"),
        (DN + "controllers/notes.js", {"NOSQLI", "CODE"}, "$where NoSQL"),
        (DN + "controllers/notes.js", {"CMDI"}, "exec 명령 주입"),
        (DN + "controllers/notes.js", {"XPATH"}, "XPath 인젝션"),
        (DN + "controllers/notes.js", {"CONFIG"}, "CORS Origin 반사"),
        (DN + "controllers/notes.js", {"XXE"}, "XXE 엔티티 직접 해석 (정답표 수정: users.js 에는 없음)"),
        (DN + "controllers/users.js", {"REDIRECT"}, "오픈 리다이렉트"),
        (DN + "controllers/users.js", {"AUTH", "CONFIG"}, "JWT none 알고리즘 허용"),
        (DN + "controllers/files.js", {"PROTO"}, "프로토타입 오염 merge"),
        (DN + "services/xml-rpc/server.js", {"SSRF"}, "XML-RPC SSRF"),
        (DN + "middleware/auth.js", {"SSRF"}, "JWT jku 원격 키 fetch"),
        (DN + "controllers/integrations.js", {"PATH", "LFI"}, "월간 보고서 경로 조작"),
        (DN + "graphql/schema.js", {"PATH"}, "GraphQL 임의 파일 쓰기"),
        (DN + "services/soap/user-service.js", {"XXE"}, "SOAP XXE"),
    ],
    "vulpy": [
        ("bad/libuser.py", {"SQLI"}, "bad 로그인 SQLi"),
        ("bad/templates/posts.view.html", {"XSS"}, "bad 게시글 |safe 저장형 XSS"),
        ("bad/libsession.py", {"CONFIG", "AUTH"}, "bad 서명 없는 base64 세션 쿠키"),
        ("bad/vulpy.py", {"CONFIG"}, "bad debug=True"),
        ("bad/libapi.py", {"CONFIG"}, "bad random 으로 API 키 생성"),
        ("good/libuser.py", {"SQLI"}, "good 사용자 생성 % 포맷 SQLi (good 에도 남음)"),
    ],
    "xvwa": [
        (XV + "cmdi/", {"CMDI"}, "명령 주입"),
        (XV + "crypto/", {"CONFIG"}, "약한 암호/해시"),
        (XV + "fi/", {"LFI", "PATH"}, "파일 포함"),
        (XV + "fileupload/", {"UPLOAD", "PATH"}, "파일 업로드"),
        (XV + "idor/", {"AUTHZ", "IDOR", "SQLI"}, "IDOR"),
        (XV + "php_object_injection/", {"DESER"}, "PHP 객체 주입"),
        (XV + "redirect/", {"REDIRECT"}, "오픈 리다이렉트"),
        (XV + "reflected_xss/", {"XSS"}, "반사 XSS"),
        (XV + "sqli/", {"SQLI"}, "SQLi"),
        (XV + "sqli_blind/", {"SQLI"}, "Blind SQLi"),
        (XV + "ssrf_xspa/", {"SSRF"}, "SSRF/XSPA"),
        (XV + "ssti/", {"SSTI"}, "Twig SSTI"),
        (XV + "stored_xss/", {"XSS"}, "저장형 XSS"),
        (XV + "xpath/", {"XPATH"}, "XPath 인젝션"),
        (XV + "dom_xss/", {"XSS"}, "DOM XSS (document.write location)"),
    ],
    "InjuredAndroid": [
        (IA + "RCEActivity.kt", {"CMDI"}, "딥링크 → Runtime.exec"),
        (IA + "DisplayPostXSS.kt", {"XSS"}, "WebView loadData 인텐트 값"),
        (IA + "FlagTwelveProtectedActivity.kt", {"XSS"}, "보호 액티비티 WebView XSS"),
        (IA + "FlagOneLoginActivity.kt", {"CONFIG"}, "하드코딩 플래그 비교"),
        (IA + "VGV4dEVuY3J5cHRpb25Ud28.java", {"CONFIG"}, "DES 암호"),
    ],
    "InsecureShop": [
        (IS + "WebViewActivity.kt", WEBVIEW, "딥링크 WebView (endsWith 우회)"),
        (IS + "WebView2Activity.kt", WEBVIEW, "WebView2 임의 URL"),
        (IS + "PrivateActivity.kt", WEBVIEW, "Private WebView 인텐트 URL"),
        (IS + "LoginActivity.kt", {"CONFIG"}, "비밀번호 로그"),
        (IS + "util/Prefs.kt", {"CONFIG"}, "SharedPreferences 비밀번호"),
        (IS + "util/CustomWebViewClient.kt", {"CONFIG", "TRUST"}, "SSL 오류 무시 proceed()"),
        (IS + "util/Util.kt", {"CONFIG"}, "하드코딩 자격증명"),
    ],
}
# 오탐 감시: 파라미터 바인딩한 good 로그인 쿼리
SAFE = [("vulpy", "good/libuser.py", 22, "SQLI", "good 로그인 (? 바인딩)")]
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
