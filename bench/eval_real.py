"""실전 앱 정답표 대조. 정답: (레포, 파일, 유형 집합, 설명) — 같은 파일에서 해당 유형 결과(코드 sink 또는 검토 후보)가 있으면 탐지"""
import json
import sys
from collections import defaultdict
from pathlib import Path

out = Path(sys.argv[1])
F = json.loads((out / "findings.json").read_text(encoding="utf-8"))
C = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
by = defaultdict(list)
thru = defaultdict(list)       # path_through: 경로가 지나가는 파일 (래퍼/다른 파일의 위험 지점)
for f in F:
    for st in (f.get("paths") or [{}])[0].get("steps", []):
        if st.get("file"):
            thru[((st.get("repo") or "").split("/")[-1], st["file"])].append((f["sink"]["cat"], f["verdict"], st.get("line")))
for f in F:
    s = f["sink"]
    by[(s["repo"].split("/")[-1], s["file"])].append((s["cat"], f["verdict"], s["line"]))
for c in C:
    if c["type"] == "INJECTION" and (c.get("facts") or {}).get("verdict") == "SANITIZED":
        continue
    if c["type"] in ("TEMPLATE", "INJECTION", "RACE", "AUTHZ", "MASS_ASSIGN", "STATE_SKIP", "CLIENT_STATE") and not c.get("facts", {}).get("baseline"):
        by[(c["repo"].split("/")[-1], c["file"])].append((c["cat"], "cand:" + c["priority"], c["line"]))

JUICE = [
    ("routes/login.ts", {"SQLI"}, "로그인 SQLi"),
    ("routes/search.ts", {"SQLI"}, "상품 검색 UNION SQLi"),
    ("routes/updateProductReviews.ts", {"NOSQLI"}, "리뷰 수정 NoSQLi (multi update)"),
    ("routes/trackOrder.ts", {"NOSQLI"}, "주문 추적 $where NoSQLi"),
    ("routes/showProductReviews.ts", {"NOSQLI"}, "리뷰 조회 $where NoSQLi"),
    ("routes/b2bOrder.ts", {"CODE"}, "B2B 주문 vm/safeEval RCE"),
    ("routes/userProfile.ts", {"CODE", "SSTI"}, "프로필 eval + pug SSTI"),
    ("routes/profileImageUrlUpload.ts", {"SSRF"}, "프로필 이미지 URL SSRF"),
    ("routes/fileUpload.ts", {"XXE"}, "파일 업로드 XXE (noent)"),
    ("routes/fileUpload.ts", {"PATH"}, "ZIP 업로드 Zip Slip"),
    ("routes/fileUpload.ts", {"DESER", "DOS"}, "YAML 업로드 (yaml bomb / load)"),
    ("routes/fileServer.ts", {"PATH"}, "FTP 파일 서버 경로 (null byte)"),
    ("routes/keyServer.ts", {"PATH"}, "키 서버 파일 경로"),
    ("routes/logfileServer.ts", {"PATH"}, "로그 파일 서버 경로"),
    ("routes/quarantineServer.ts", {"PATH"}, "격리 파일 서버 경로"),
    ("routes/redirect.ts", {"REDIRECT"}, "오픈 리다이렉트"),
    ("routes/dataErasure.ts", {"PATH", "SSTI", "LFI"}, "데이터 삭제 layout LFI"),
    ("routes/videoHandler.ts", {"XSS", "SSTI"}, "자막 템플릿 XSS"),
    ("lib/insecurity.ts", {"CONFIG"}, "하드코딩 JWT 키 / MD5 / 쿠키"),
    ("routes/authenticatedUsers.ts", {"AUTH"}, "JWT decode 검증 없음"),
    ("routes/likeProductReviews.ts", {"RACE"}, "좋아요 경쟁 조건"),
    ("routes/basket.ts", {"AUTHZ", "IDOR"}, "장바구니 IDOR"),
    ("routes/createProductReviews.ts", {"AUTHZ", "MASS_ASSIGN"}, "리뷰 작성자 위조"),
    ("routes/changePassword.ts", {"AUTHZ", "AUTH", "CONFIG"}, "비밀번호 변경 (현재 비밀번호 미검증)"),
    ("frontend/src/app/search-result/search-result.component.ts", {"XSS"}, "DOM XSS (bypassSecurityTrustHtml)"),
]
DVWA = []
for vt, cats in (("sqli", {"SQLI"}), ("sqli_blind", {"SQLI"}), ("exec", {"CMDI"}), ("fi", {"PATH", "LFI"}), ("upload", {"PATH", "UPLOAD"}),
                 ("xss_r", {"XSS"}), ("xss_s", {"XSS"}), ("xss_d", {"XSS"}), ("open_redirect", {"REDIRECT"}), ("csrf", {"CONFIG", "AUTHZ", "AUTH", "STATE_SKIP"}),
                 ("javascript", {"XSS", "CODE", "AUTH"}), ("weak_id", {"CONFIG"}), ("cryptography", {"CONFIG"})):
    for lv in ("low", "medium", "high"):
        DVWA.append((f"vulnerabilities/{vt}/source/{lv}.php", cats, f"{vt} {lv}"))
DVWA_SAFE = [(f"vulnerabilities/{vt}/source/impossible.php", cats, f"{vt} impossible")
             for vt, cats in (("sqli", {"SQLI"}), ("sqli_blind", {"SQLI"}), ("exec", {"CMDI"}), ("fi", {"PATH", "LFI"}),
                              ("xss_r", {"XSS"}), ("xss_s", {"XSS"}), ("open_redirect", {"REDIRECT"}))]


def check(repo, items, safe=False):
    ok = 0
    rows = []
    for file, cats, desc in items:
        got = [x for x in by.get((repo, file), []) if x[0] in cats and x[1] != "SANITIZED"]
        if not got and not safe:
            got = [x for x in thru.get((repo, file), []) if x[0] in cats and x[1] != "SANITIZED"]
        if not got and repo == "DVWA" and not safe:   # include 구조: 같은 취약점 폴더의 index.php 에서 탐지 (same_dir)
            d = file.split("/source/")[0]
            lv = file.rsplit("/", 1)[-1].split(".")[0]
            got = [x for (r, f2), lst in by.items() if r == repo and (f2 == d + "/index.php" or
                   (f2.startswith(d + "/source/") and ("_" + lv + "." in f2 or "_" + lv + "_" in f2)))
                   for x in lst if x[0] in cats and x[1] != "SANITIZED"]
        hit = bool(got)
        good = (not hit) if safe else hit
        ok += good
        rows.append(f"  {'OK ' if good else ('FP ' if safe else 'MISS')} {desc:36} {file}  {got[:3]}")
    return ok, rows


for repo, items, label in (("juice-shop", JUICE, "Juice Shop (Node/TS)"), ("DVWA", DVWA, "DVWA 취약 (low/medium/high)")):
    ok, rows = check(repo, items)
    print(f"[{label}] {ok}/{len(items)}")
    print("\n".join(r for r in rows if not r.startswith("  OK") or "-v" in sys.argv))
ok, rows = check("DVWA", DVWA_SAFE, safe=True)
print(f"[DVWA impossible(안전)] 오탐 없음 {ok}/{len(DVWA_SAFE)}")
print("\n".join(r for r in rows if not r.startswith("  OK")))
