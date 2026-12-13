"""WebGoat / PyGoat 회귀 감시: 레슨(폴더) 단위로 해당 유형이 나오는지"""
import json
import sys
from collections import defaultdict
from pathlib import Path

out = Path(sys.argv[1])
F = json.loads((out / "findings.json").read_text(encoding="utf-8"))
C = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
hits = defaultdict(set)
for f in F:
    if f["verdict"] == "SANITIZED":
        continue
    s = f["sink"]
    hits[(s["repo"].split("/")[-1], s["file"])].add(s["cat"])
for c in C:
    if not c.get("facts", {}).get("baseline") and not (c["type"] == "INJECTION" and (c.get("facts") or {}).get("verdict") == "SANITIZED"):
        hits[(c["repo"].split("/")[-1], c["file"])].add(c["cat"])
W = "src/main/java/org/owasp/webgoat/lessons/"
P = "dockerized_labs/"
TRUTH = [
    ("WebGoat", W + "sqlinjection/", {"SQLI"}, "SQL 인젝션 레슨"),
    ("WebGoat", W + "pathtraversal/", {"PATH"}, "경로 조작 레슨"),
    ("WebGoat", W + "xxe/", {"XXE"}, "XXE 레슨"),
    ("WebGoat", W + "deserialization/", {"DESER"}, "역직렬화 레슨"),
    ("WebGoat", W + "xss/", {"XSS"}, "XSS 레슨"),
    ("WebGoat", W + "jwt/", {"AUTH", "CONFIG"}, "JWT 레슨"),
    ("WebGoat", W + "cryptography/", {"CONFIG"}, "암호 레슨"),
    ("WebGoat", W + "vulnerablecomponents/", {"DESER"}, "XStream 역직렬화"),
    ("WebGoat", W + "idor/", {"AUTHZ", "IDOR"}, "IDOR 레슨"),
    ("WebGoat", W + "missingac/", {"AUTHZ"}, "접근 제어 누락"),
    ("pygoat", P + "command_injection_lab/", {"CMDI"}, "명령 주입"),
    ("pygoat", P + "insec_des_lab/", {"DESER"}, "pickle 역직렬화"),
    ("pygoat", P + "ssrf_lab/", {"SSRF"}, "SSRF"),
    ("pygoat", P + "xxe_lab/", {"XXE"}, "XXE"),
    ("pygoat", P + "sql_injection_lab/", {"SQLI"}, "SQLi"),
    ("pygoat", P + "xss_lab/", {"XSS"}, "XSS (|safe)"),
    ("pygoat", P + "software_integrity_lab/", {"DESER"}, "pickle 무결성"),
    ("pygoat", P + "a9_uckv_lab/", {"DESER", "CODE"}, "yaml/ImageMath.eval"),
    ("pygoat", P + "template_injection_lab/", {"SSTI", "XSS"}, "템플릿 인젝션"),
]
ok = 0
for repo, prefix, cats, desc in TRUTH:
    got = {c for (r, f), cs in hits.items() if r == repo and f.startswith(prefix) for c in cs}
    good = bool(got & cats)
    ok += good
    if not good:
        print(f"  MISS {repo:9} {desc:22} {prefix}  (나온 유형: {sorted(got)[:6]})")
print(f"[WebGoat/PyGoat] {ok}/{len(TRUTH)}")
