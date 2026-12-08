"""공식 정답 기반 엄격 채점 (제가 만든 정답표가 아님)
- Juliet (NIST SARD Java 1.3): 각 파일의 bad*() 메서드 = 취약, good*() 메서드 = 안전. 해당 CWE 유형의 결과가
  bad 메서드 줄 범위 안에 있으면 탐지(TP), good 메서드 줄 범위 안에 있으면 오탐(FP). 파일 단위로 집계.
- vulnerable-node sast/seeds (저자 제공 ground-truth.yaml): 시드 파일의 지정 함수 안에 해당 CWE 유형 결과가 있으면 TP,
  clean-*.js 에 결과가 하나라도 있으면 FP, 정답에 없는 유형의 결과는 '기타 결과'로 따로 센다.
사용: eval_strict.py juliet <out_dir> <juliet_root>  /  eval_strict.py seeds <out_dir> <seeds_dir>"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

CWE_CAT = {"78": {"CMDI"}, "89": {"SQLI"}, "80": {"XSS"}, "81": {"XSS"}, "83": {"XSS"}, "90": {"LDAP"}, "643": {"XPATH"},
           "23": {"PATH", "LFI"}, "36": {"PATH", "LFI"}, "113": {"HEADER"}, "601": {"REDIRECT"}, "470": {"REFLECT", "CODE"},
           "327": {"CONFIG"}, "328": {"CONFIG"}, "338": {"CONFIG"}, "614": {"CONFIG"}, "259": {"CONFIG", "AUTH"},
           "321": {"CONFIG"}, "95": {"CODE"}, "943": {"NOSQLI"}, "22": {"PATH", "LFI"}, "918": {"SSRF"}, "798": {"CONFIG"},
           "1333": {"DOS"}, "1321": {"PROTO"}, "502": {"DESER"}, "79": {"XSS"}}


# CONFIG 로 묶이는 CWE 는 규칙 종류가 맞아야 인정 (약한 암호 결과가 하드코딩 키 CWE 로 집계되지 않게)
CWE_RULE = {"321": r"(?i)hardcoded|secret|key", "327": r"(?i)cipher|crypto|des|ecb|hash|md5|sha", "328": r"(?i)hash|digest|md5|sha",
            "338": r"(?i)random|prng", "614": r"(?i)cookie|secure", "259": r"(?i)hardcoded|password|cred|secret"}


def _match(cwe, cat, rule):
    if cat not in CWE_CAT.get(cwe, set()):
        return False
    rx = CWE_RULE.get(cwe)
    return True if not rx else bool(re.search(rx, rule or ""))


def load_results(out: Path):
    F = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    C = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    res = defaultdict(list)          # file 끝부분 → [(line, cat)]
    for f in F:
        if f["verdict"] == "SANITIZED":
            continue
        s = f["sink"]
        res[s["file"]].append((s["line"], s["cat"], s.get("rule", "")))
    for c in C:
        if c["type"] == "INJECTION" or (c.get("facts") or {}).get("baseline"):
            continue
        res[c["file"]].append((c.get("line") or 0, c["cat"], c.get("rule") or (c.get("facts") or {}).get("rule") or ""))
    return res


def _long(p) -> str:
    """Windows 260자 경로 제한 우회"""
    import os
    s = os.path.abspath(str(p))
    return "\\\\?\\" + s if len(s) > 240 and os.name == "nt" else s


def method_spans(text: str):
    """Java 메서드 이름 → (시작, 끝) 줄 범위 (중괄호 균형으로 계산)"""
    lines = text.split("\n")
    spans = []
    i = 0
    rx = re.compile(r"^\s*(public|private|protected)\s+[\w<>\[\], ]+\s+(\w+)\s*\(")
    while i < len(lines):
        m = rx.match(lines[i])
        if m:
            name, depth, started, j = m.group(2), 0, False, i
            while j < len(lines):
                depth += lines[j].count("{") - lines[j].count("}")
                if "{" in lines[j]:
                    started = True
                if started and depth <= 0:
                    break
                j += 1
            spans.append((name, i + 1, j + 1))
            i = j + 1
            continue
        i += 1
    return spans


def juliet(out: Path, root: Path):
    res = load_results(out)
    stat = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "files": 0})
    for p in sorted(root.rglob("*.java")):
        m = re.match(r"CWE(\d+)_", p.name)
        if not m or m.group(1) not in CWE_CAT:
            continue
        cwe, cats = m.group(1), CWE_CAT[m.group(1)]
        rel = p.as_posix()
        hits = next((v for k, v in res.items() if rel.endswith(k)), [])
        lp = _long(p)
        with open(lp, encoding="utf-8", errors="replace") as fh:
            spans = method_spans(fh.read())
        if re.search(r"_base\.java$|_\d+[a-e]\.java$", p.name):
            continue                                       # 분할 변형의 공통 추상 클래스 (판정 대상 아님)
        whole = (1, 10 ** 6)
        if re.search(r"_bad\.java$", p.name):            # 분할 변형: 파일 전체가 bad / good
            bad, good = [whole], []
        elif re.search(r"_good\w*\.java$", p.name):
            bad, good = [], [whole]
        else:
            bad = [(a, b) for n, a, b in spans if n.startswith("bad")]
            good = [(a, b) for n, a, b in spans if n.startswith("good")]
        hit_bad = any(_match(cwe, c, r) and any(a <= ln <= b for a, b in bad) for ln, c, r in hits)
        hit_good = any(_match(cwe, c, r) and any(a <= ln <= b for a, b in good) for ln, c, r in hits)
        if not bad:                                        # good 전용 파일: 탐지 대상 없음 → 오탐만 집계
            st = stat[cwe]
            st["good_files"] = st.get("good_files", 0) + 1
            st["fp"] += int(hit_good)
            continue
        st = stat[cwe]
        st["files"] += 1
        st["tp" if hit_bad else "fn"] += 1
        st["fp"] += int(hit_good)
    T = {"tp": 0, "fn": 0, "fp": 0, "files": 0}
    print(f"{'CWE':8} {'파일':>5} {'탐지율':>7} {'오탐률':>7}   (탐지/파일, 안전 메서드 오탐 파일)")
    for cwe in sorted(stat, key=int):
        st = stat[cwe]
        for k in ("tp", "fn", "fp", "files"):
            T[k] += st[k]
        tot_files = st["files"] + st.get("good_files", 0)
        T["all"] = T.get("all", 0) + tot_files
        print(f"CWE-{cwe:5} {st['files']:5} {100 * st['tp'] / max(1, st['files']):6.1f}% {100 * st['fp'] / max(1, tot_files):6.1f}%   ({st['tp']}/{st['files']}, FP {st['fp']}/{tot_files})")
    prec = T["tp"] / (T["tp"] + T["fp"]) if T["tp"] + T["fp"] else 0
    print(f"전체: 탐지율(재현율) {100 * T['tp'] / T['files']:.1f}%  오탐률 {100 * T['fp'] / T['all']:.1f}%  정밀도 {100 * prec:.1f}%  "
          f"(파일 {T['files']}, 탐지 {T['tp']}, 오탐 {T['fp']})")


def seeds(out: Path, sdir: Path):
    res = load_results(out)
    gt = (sdir.parent / "ground-truth.yaml").read_text(encoding="utf-8")
    items = re.findall(r"-\s*file:\s*(\S+)\s*\n\s*cwe:\s*CWE-(\d+)\s*\n\s*title:\s*(.*)\n\s*sink:\s*(\w+)", gt)
    tp = fn = 0
    for f, cwe, title, sink in items:
        src = (sdir / f).read_text(encoding="utf-8", errors="replace").split("\n")
        a = next((i + 1 for i, ln in enumerate(src) if re.search(r"\b(function\s+" + sink + r"\b|" + sink + r"\s*[=:]\s*(async\s*)?(function|\())", ln)), None)
        b = a
        if a:
            depth, started = 0, False
            for j in range(a - 1, len(src)):
                depth += src[j].count("{") - src[j].count("}")
                started = started or "{" in src[j]
                if started and depth <= 0:
                    b = j + 1
                    break
        hits = next((v for k, v in res.items() if k.endswith("seeds/" + f)), [])
        note = ""
        if a is None:       # 공식 정답이 가리키는 함수가 파일에 없음 → README 기준(파일 + CWE)으로 판정하고 표시
            ok = any(_match(cwe, c, r) for _, c, r in hits)
            note = " [공식 정답 오류: 함수 없음 → 파일 단위 판정]"
        else:
            ok = any(_match(cwe, c, r) and a <= ln <= (b or a) for ln, c, r in hits)
            if not ok and any(_match(cwe, c, r) for _, c, r in hits):
                note = " [같은 파일의 다른 위치에서만 탐지]"
        tp += ok
        fn += not ok
        print(f"  {'탐지' if ok else '놓침'}  CWE-{cwe:5} {f:28} {sink}()  {'' if ok else '(나온 유형: ' + str(sorted({c for _, c, _r in hits})) + ')'}{note}")
    fp_files = []
    for p in sorted(sdir.glob("clean-*.js")):
        hits = next((v for k, v in res.items() if k.endswith("seeds/" + p.name)), [])
        if hits:
            fp_files.append((p.name, sorted({c for _, c, _r in hits})))
    print(f"시드 탐지 {tp}/{tp + fn}, clean 시드 오탐 {len(fp_files)}/{len(list(sdir.glob('clean-*.js')))} {fp_files}")


if __name__ == "__main__":
    mode, out, root = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    juliet(out, root) if mode == "juliet" else seeds(out, root)
