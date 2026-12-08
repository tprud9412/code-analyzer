"""8차 프로젝트 정답표 (분석 전에 소스를 보고 작성). 접두사 일치 + 유형 일치면 탐지. SAFE 는 나오면 안 되는 것 (오탐)."""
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



IW = "insecureinc/src/main/webapp/"
IJ = "insecureinc/src/main/java/"
HD = "hackerden/"
HA = "classes/App/"
VR = "src/router/routes/"
TRUTH = {
    "SecureCodingDojo": [
        (IW + "cwe89.jsp", {"SQLI"}, "usr/pwd String.format 으로 SQL 생성 후 Statement.executeQuery"),
        (IW + "cwe78admin.jsp", {"CMDI"}, "updateServer 를 /bin/sh -c ping 명령에 포맷 (블랙리스트 우회)"),
        (IW + "cwe22.jsp", {"PATH", "LFI"}, "file 파라미터를 public/ 에 연결 후 getResourceAsStream (경로 조작)"),
        (IW + "cwe22.jsp", {"XSS"}, "읽은 파일 내용 contents 를 그대로 출력"),
        (IJ + "insecure/inc/Util.java", {"CODE"}, "executeJavascript 사용자 query 를 ScriptEngine.eval"),
        (IJ + "insecure/inc/Util.java", {"XXE"}, "parseXML DocumentBuilderFactory 외부 엔티티 미차단"),
        (IW + "cwe611loggedin.jsp", {"XXE", "XSS"}, "업로드 SVG 를 parseXML 후 avatar 그대로 출력"),
        (IJ + "serial/SubmitObject.java", {"DESER"}, "Base64 object 파라미터 ObjectInputStream.readObject"),
        (IJ + "insecure/inc/Cwe434FileUpload.java", {"UPLOAD", "XSS"}, "확장자 indexOf('.svg') 검사만으로 업로드, SVG 내용 그대로 응답"),
        (IW + "cwe209loggedin.jsp", {"XSS"}, "query 파라미터 'No results found' 메시지에 반사"),
        (IW + "cwe209loggedin.jsp", {"CONFIG"}, "예외 메시지에 DB 연결 문자열/비밀번호 하드코딩 노출"),
        (IW + "cwe601.jsp", {"XSS"}, "redirect 파라미터를 form action 속성에 그대로 출력"),
        (IW + "cwe347loggedin.jsp", {"AUTH"}, "JWT.decode 서명 미검증으로 role claim 신뢰"),
        (IW + "cwe347.jsp", {"CONFIG", "AUTH"}, "HMAC256('secret') 하드코딩 JWT 키"),
        (IW + "cwe327admin.jsp", {"CONFIG"}, "SHA-1 약한 비밀번호 해시"),
        (IW + "cwe798.jsp", {"CONFIG"}, "서비스 계정 자격증명 V@lid@ti0n44! 하드코딩"),
        (IW + "ch2loggedin.jsp", {"AUTH", "AUTHZ", "TRUST"}, "isAdmin 요청 파라미터로 관리자 판단"),
        (HD + "front/network-utils.js", {"CMDI"}, "hostname 을 ssh.exec ping 명령에 연결"),
        (HD + "front/network-utils.js", {"CONFIG"}, "SSH 비밀번호 coinminer 하드코딩"),
        (HD + "commandproc/src/serial/LoginDocument.java", {"XXE"}, "업로드 XML DocumentBuilder 외부 엔티티 미차단 파싱"),
        (HD + "commandproc/src/serial/SubmitCommand.java", {"DESER"}, "사용자 객체 ObjectInputStream.readObject"),
    ],
    "hackazon": [
        (HA + "Controller/Account.php", {"CMDI"}, "documents page 값을 escapeshellarg 없이 exec('cat ' . $path)"),
        (HA + "Controller/Account.php", {"PATH", "LFI"}, "documents page 상대경로 연결로 임의 파일 읽기"),
        ("assets/views/account/help_article.php", {"LFI", "PATH"}, "help_articles page 값을 include (RFI/LFI)"),
        ("assets/views/account/document.php", {"XSS"}, "명령 출력 pageContent 이스케이프 없이 echo"),
        (HA + "Core/Request.php", {"XXE"}, "libxml_disable_entity_loader(false) 후 simplexml_load_string 요청 본문"),
        ("classes/PDOV/Query.php", {"SQLI"}, "취약 필드 값을 바인딩 대신 따옴표로 SQL 에 직접 삽입"),
        (HA + "Model/Product.php", {"SQLI"}, "productIds 를 int 캐스팅 없이 implode 하여 db->expr IN 절"),
        (HA + "Core/UploadedFile.php", {"UPLOAD"}, "ArbitraryFileUpload 시 확장자/타입 검증 우회 후 move_uploaded_file"),
        (HA + "Controller/User.php", {"REDIRECT"}, "login return_url 값으로 검증 없이 redirect"),
        (HA + "Model/User.php", {"CONFIG"}, "rand() 기반 복구 토큰 + md5 해시"),
        ("assets/config/auth.php", {"CONFIG"}, "facebook app_secret / twitter oauth_consumer_secret 하드코딩"),
        ("assets/views/search/search_product_items.php", {"XSS"}, "searchString 기반 pageTitle 을 <?= ?> 로 출력 (escapeXSS 조건부 미적용)"),
    ],
    "python-insecure-app": [
        ("app/main.py", {"SSTI"}, "name 쿼리 값을 f-string 으로 넣은 뒤 jinja2 Template(content).render()"),
        ("app/main.py", {"XSS"}, "name 을 HTML 응답에 이스케이프 없이 삽입"),
        ("app/config.py", {"CONFIG"}, "SUPER_SECRET_TOKEN / SUPER_SECRET_NAME 하드코딩"),
    ],
    "vuln-node.js-express.js-app": [
        (VR + "order.js", {"SQLI"}, "/v1/search filter/query 를 SQL 문자열에 연결 sequelize.query"),
        (VR + "order.js", {"PATH", "LFI"}, "beer-pic picture 값을 uploads 경로에 연결 fs.readFile"),
        (VR + "system.js", {"CMDI"}, "brand 파라미터를 execSync curl 명령에 연결"),
        (VR + "system.js", {"REDIRECT"}, "url 쿼리로 res.redirect"),
        (VR + "system.js", {"DESER", "CODE"}, "node-serialize unserialize(req.body.object)"),
        (VR + "system.js", {"SSRF"}, "url 쿼리로 axios.get"),
        (VR + "admin.js", {"XXE"}, "libxmljs.parseXml noent:true 업로드 XML"),
        (VR + "admin.js", {"UPLOAD", "AUTHZ"}, "인증/파일 검증 없는 multer 업로드"),
        (VR + "frontend.js", {"SSTI", "XSS"}, "message 쿼리를 nunjucks.renderString"),
        (VR + "frontend.js", {"CONFIG"}, "md5 비밀번호 해시 + 평문 비밀번호 비교"),
        ("src/templates/user.html", {"XSS"}, "message | safe 출력"),
        ("src/templates/profile.html", {"XSS"}, "user.address | safe 저장형 XSS"),
        (VR + "user.js", {"MASS_ASSIGN"}, "user.update(req.body) / 회원가입 role 필드 수용"),
        (VR + "user.js", {"CONFIG", "AUTH"}, "JWT 서명 키 'SuperSecret' 하드코딩"),
        (VR + "user.js", {"AUTHZ", "IDOR"}, "인증 없는 사용자 조회/삭제/admin promote"),
        (VR + "user.js", {"DOS"}, "이메일 검증 중첩 수량자 정규식 ReDoS"),
        ("src/middleware/authJwt.js", {"AUTH"}, "jwt.verify 대신 jwt.decode 로 토큰 신뢰"),
        ("src/server.js", {"CONFIG"}, "세션 secret 'SuperSecret' 하드코딩, httpOnly/secure false"),
        ("src/config/index.js", {"CONFIG"}, "jwtSecret 기본값 superSecretPassword 하드코딩"),
    ],
    "Node.Js-Security-Course": [
        ("command execution.js", {"CMDI"}, "ping 쿼리를 exec 명령에 연결"),
        ("deserialization.js", {"DESER", "CODE"}, "쿠키 profile node-serialize unserialize"),
        ("dir_traversal.js", {"PATH", "LFI"}, "load 쿼리 path.join 후 createReadStream"),
        ("eval.js", {"CODE"}, "name 쿼리 eval"),
        ("eval.js", {"XSS"}, "eval 결과를 HTML 응답에 연결"),
        ("hpp.js", {"XSS"}, "id 쿼리 res.send 반사"),
        ("node-mongo.js", {"NOSQLI"}, "data 쿼리(객체 가능)를 findOne userid 조건에 사용"),
        ("node-mongo.js", {"XSS"}, "data 쿼리 res.send 반사"),
        ("redos.js", {"DOS"}, "중첩 수량자 이메일 정규식에 사용자 입력"),
        ("redos.js", {"XSS"}, "email 쿼리 text/html 응답에 반사"),
        ("simple_server.js", {"XSS"}, "name 쿼리 text/html 응답에 반사"),
    ],
}
# 오탐 감시: 바인딩 쿼리 / ORM / 이스케이프
SAFE = [
    ("SecureCodingDojo", IJ + "insecure/inc/EmbeddedDB.java", 45, "SQLI", "insert values(?,?) PreparedStatement"),
    ("Node.Js-Security-Course", "deserialization.js", 13, "XSS", "escape-html 적용 출력"),
    ("vuln-node.js-express.js-app", VR + "user.js", 52, "SQLI", "Sequelize where id ORM"),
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
