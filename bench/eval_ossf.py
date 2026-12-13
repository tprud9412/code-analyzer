"""OpenSSF CVE Benchmark 채점 (공식 취약 위치 = CVE JSON 의 prePatch.weaknesses 파일·줄)
- 탐지: 패치 전 코드에서 그 파일의 공식 줄 ±WIN 안에 해당 유형 결과가 있으면 TP
- 패치 후 잔존(오탐): 패치 후 코드의 같은 파일에서 공식 줄 ±WIN 안에 같은 유형 결과가 여전히 있으면 FP (고친 코드를 구분 못 함)
OpenSSF 벤치마크 자체의 판정 방식(패치 전 경보 = TP, 패치 후에도 같은 경보 = FP)을 줄 근접으로 단순화."""
import json
import sys
from collections import defaultdict
from pathlib import Path

S = Path(r"C:\Users\B-USER\AppData\Local\Temp\claude\d49170530598470d\bb13efac-c58b-46ac-bfda-89bc32791640\scratchpad")
CATS = {"CMDI": {"CMDI"}, "CODE": {"CODE", "SSTI"}, "PATH": {"PATH", "LFI"}, "PROTO": {"PROTO", "MASS_ASSIGN"},
        "DOS": {"DOS"}, "XSS": {"XSS"}, "REDIRECT": {"REDIRECT"}, "SQLI": {"SQLI", "NOSQLI"}, "SSRF": {"SSRF"}}
WIN = int(sys.argv[3]) if len(sys.argv) > 3 else 5
GROUPS = {"CMDI": {"CWE-78", "CWE-88"}, "CODE": {"CWE-94", "CWE-95"}, "PATH": {"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-99"},
          "PROTO": {"CWE-915", "CWE-1321"}, "DOS": {"CWE-400", "CWE-730", "CWE-1333"}, "XSS": {"CWE-79"},
          "REDIRECT": {"CWE-601"}, "SQLI": {"CWE-89"}, "SSRF": {"CWE-918"}}


def load(out: Path):
    res = defaultdict(list)
    F = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    for f in F:
        if f["verdict"] == "SANITIZED":
            continue
        s = f["sink"]
        res[(s["repo"].split("/")[-1], s["file"])].append((s["line"], s["cat"], f["verdict"]))
    C = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    for c in C:
        if c["type"] == "INJECTION" or (c.get("facts") or {}).get("baseline"):
            continue
        res[(c["repo"].split("/")[-1], c["file"])].append((c.get("line") or 0, c["cat"], "CAND"))
    return res


def main():
    pre, post = load(Path(sys.argv[1])), load(Path(sys.argv[2]))
    pick = json.loads((S / "ossf_pick.json").read_text(encoding="utf-8"))
    stat = defaultdict(lambda: {"n": 0, "tp": 0, "fp": 0})
    rows = []
    for j in pick:
        name = j["CVE"]
        if not (S / "real11" / "grp" / name / ".git").exists():
            continue
        cw = {c.replace("CWE-0", "CWE-") for c in j.get("CWEs", [])}
        expl = " ".join(w.get("explanation", "") for w in j["prePatch"]["weaknesses"]).lower()
        if "CWE-915" in cw or "prototype" in expl:       # OpenSSF 는 프로토타입 오염에 78/79/94/400/915 묶음을 붙임 → 설명 기준
            g = "PROTO"
            cats = CATS["PROTO"]
        else:
            groups = [k for k, v in GROUPS.items() if cw & v]
            g = groups[0] if groups else j["_group"]
            cats = set().union(*[CATS[k] for k in groups]) if groups else CATS[g]
        ws = j["prePatch"]["weaknesses"]
        tp = any(c in cats and abs(ln - w["location"]["line"]) <= WIN
                 for w in ws for ln, c, _v in pre.get((name, w["location"]["file"]), []))
        fp = tp and any(c in cats and abs(ln - w["location"]["line"]) <= WIN
                        for w in ws for ln, c, _v in post.get((name, w["location"]["file"]), []))
        got = sorted({c for w in ws for _l, c, _v in pre.get((name, w["location"]["file"]), [])})
        st = stat[g]
        st["n"] += 1
        st["tp"] += tp
        st["fp"] += fp
        rows.append((name, g, tp, fp, ws[0]["location"]["file"], ws[0]["location"]["line"], got))
    T = {"n": 0, "tp": 0, "fp": 0}
    print(f"{'유형':9} {'CVE':>4} {'탐지':>6} {'패치후잔존':>10}")
    for g, st in stat.items():
        for k in T:
            T[k] += st[k]
        print(f"{g:9} {st['n']:4} {st['tp']:3}/{st['n']:<3} {st['fp']:5}")
    print(f"전체: 탐지 {T['tp']}/{T['n']} = {100 * T['tp'] / max(1, T['n']):.1f}%  "
          f"패치 후에도 남은 경보 {T['fp']}/{max(1, T['tp'])} (탐지한 것 중 고친 코드를 구분 못 한 비율 {100 * T['fp'] / max(1, T['tp']):.1f}%)"
          f"  ±{WIN}줄 기준")
    for r in rows:
        if not r[2]:
            print(f"  놓침 {r[0]:16} {r[1]:8} {r[4]}:{r[5]}  (그 파일에서 나온 유형: {r[6]})")
    for r in rows:
        if r[3]:
            print(f"  패치후잔존 {r[0]:16} {r[1]:8} {r[4]}:{r[5]}")


if __name__ == "__main__":
    main()
