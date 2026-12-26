"""OWASP Benchmark 채점: TPR / FPR / Youden(= TPR - FPR), 카테고리별 + 비교 도구.
usage: owasp_score.py <expected.csv> <findings_out_dir> [--sonar xml] [--bandit sarif] [--rows out.txt]"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

CAT = {"SQLI": "sqli", "CMDI": "cmdi", "PATH": "pathtraver", "LDAP": "ldapi", "XPATH": "xpathi", "XSS": "xss", "TRUST": "trustbound",
       "CODE": "codeinj", "DESER": "deserialization", "REDIRECT": "redirect", "XXE": "xxe", "TRUST": "trustbound"}
RULE_CAT = [(r"weak-hash|hash-weak", "hash"), (r"weak-cipher|cipher", "crypto"), (r"weak-random|random", "weakrand"),
            (r"cookie", "securecookie")]
SONAR = {"squid:S2076": "cmdi", "squid:S2078": "ldapi", "squid:S2245": "weakrand", "squid:S2070": "hash",
         "squid:S2278": "crypto", "squid:S2092": "securecookie"}
BANDIT = {"B602": "cmdi", "B603": "cmdi", "B604": "cmdi", "B605": "cmdi", "B607": "cmdi", "B608": "sqli", "B301": "deserialization",
          "B403": "deserialization", "B506": "deserialization", "B311": "weakrand", "B303": "hash", "B324": "hash", "B307": "codeinj",
          "B102": "codeinj", "B314": "xxe", "B318": "xxe", "B320": "xxe", "B405": "xxe", "B410": "xxe", "B701": "xss", "B703": "xss",
          "B704": "xss", "B320x": "xpathi"}
TID = re.compile(r"BenchmarkTest\d{5}")


def expected(p):
    out = {}
    for l in Path(p).read_text(encoding="utf-8").splitlines():
        if l.startswith("#") or not l.strip():
            continue
        t, c, real = l.split(",")[:3]
        out[t] = (c, real.strip() == "true")
    return out


def ours(d):
    flagged = defaultdict(set)
    F = json.loads((Path(d) / "findings.json").read_text(encoding="utf-8"))
    half = 0
    for f in F:
        if f["verdict"] in ("SANITIZED",):
            continue
        if any(st.get("half") for st in (f["paths"][0]["steps"] if f.get("paths") else ())):
            half += 1                                        # 윈도우 서버에서만 지나가는 것: 도구가 보여 주는 목록에 넣지 않고 참고 목록으로 보낸다
            continue
        s = f["sink"]
        m = TID.search(s["file"])
        if not m:
            continue
        c = CAT.get(s["cat"])
        if s["cat"] in ("CONFIG", "AUTH"):
            c = next((v for rx, v in RULE_CAT if re.search(rx, s["rule"])), None)
        if c:
            flagged[m.group(0)].add(c)
    if half:
        print(f"(윈도우 서버에서만 되는 것 {half}건은 참고 목록에 있어 세지 않음)")
    return flagged


def sonar(p):
    flagged = defaultdict(set)
    x = Path(p).read_text(encoding="utf-8", errors="replace")
    for comp, rule in re.findall(r"<component>[^<]*?(BenchmarkTest\d{5})\.java</component><rule>([^<]+)</rule>", x):
        if rule in SONAR:
            flagged[comp].add(SONAR[rule])
    return flagged


def bandit(p):
    flagged = defaultdict(set)
    d = json.loads(Path(p).read_text(encoding="utf-8"))
    for run in d.get("runs", []):
        for r in run.get("results", []):
            rid = r.get("ruleId", "")
            for loc in r.get("locations", []):
                uri = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                m = TID.search(uri)
                if m and rid in BANDIT:
                    flagged[m.group(0)].add(BANDIT[rid])
    return flagged


def score(exp, flagged):
    st = defaultdict(lambda: {"TP": 0, "FN": 0, "FP": 0, "TN": 0})
    rows = []
    for t, (c, real) in exp.items():
        hit = c in flagged.get(t, set())
        k = ("TP" if hit else "FN") if real else ("FP" if hit else "TN")
        st[c][k] += 1
        if k in ("FN", "FP"):
            rows.append(f"{k} {t} {c}")
    return st, rows


def summarize(name, st):
    tot = {"TP": 0, "FN": 0, "FP": 0, "TN": 0}
    lines = []
    yt = []
    for c in sorted(st):
        s = st[c]
        for k in tot:
            tot[k] += s[k]
        tpr = s["TP"] / max(1, s["TP"] + s["FN"])
        fpr = s["FP"] / max(1, s["FP"] + s["TN"])
        yt.append(tpr - fpr)
        lines.append(f"  {c:16} TPR {tpr*100:5.1f}%  FPR {fpr*100:5.1f}%  점수 {(tpr-fpr)*100:6.1f}   (TP {s['TP']} FN {s['FN']} FP {s['FP']} TN {s['TN']})")
    tpr = tot["TP"] / max(1, tot["TP"] + tot["FN"])
    fpr = tot["FP"] / max(1, tot["FP"] + tot["TN"])
    print(f"[{name}] 전체 TPR {tpr*100:.1f}%  FPR {fpr*100:.1f}%  카테고리 평균 점수 {sum(yt)/max(1,len(yt))*100:.1f}")
    print("\n".join(lines))


if __name__ == "__main__":
    a = sys.argv[1:]
    exp = expected(a[0])
    st, rows = score(exp, ours(a[1]))
    summarize("code-analyzer", st)
    if "--rows" in a:
        Path(a[a.index("--rows") + 1]).write_text("\n".join(rows), encoding="utf-8")
    if "--sonar" in a:
        summarize("SonarQube Java 3.14 (공개 결과)", score(exp, sonar(a[a.index("--sonar") + 1]))[0])
    if "--bandit" in a:
        summarize("Bandit (공개 결과)", score(exp, bandit(a[a.index("--bandit") + 1]))[0])
