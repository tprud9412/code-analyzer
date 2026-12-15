"""AI 점검표(skills) 시험 준비·채점. 정답이 새지 않도록 CVE 번호가 없는 폴더로 옮긴다.

  python aitest.py prep <set> <pfx> <tag> <CVE> [...]   → H:/ca-bench/aitest/<tNN>/{src(정션),out(산출물 사본)} + key.json(폴더 밖)
  python aitest.py score <tNN> [...]                    → answer.json 을 truth 와 대조
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path("H:/ca-bench/aitest")
KEY = Path("H:/ca-bench/aitest_key.json")
BENCH = Path("H:/업무자료/code-analyzer/bench")
KEEP = ("candidates.json", "candidates_low.json", "findings.json", "summary.json")


def loadj(p):
    s = p.read_text(encoding="utf-8")
    try:
        return json.loads(s)
    except ValueError:
        bs = chr(92)
        out, i = [], 0
        while i < len(s):
            if s[i] == bs:
                nx = s[i + 1:i + 2]
                if nx and nx in '"/bfnrtu' + bs:
                    out.append(s[i:i + 2]); i += 2; continue
                out.append(bs + bs); i += 1; continue
            out.append(s[i]); i += 1
        try:
            return json.loads("".join(out))
        except ValueError:                                 # 그래도 깨져 있으면 묶음 번호와 판정만 건진다 (답을 잃는 것은 놓친 것과 같다)
            packs, i = [], s.find('"packet"')
            while i != -1:
                nx = s.find('"packet"', i + 8)
                seg = s[i:nx if nx != -1 else len(s)]
                q = seg.find('"', seg.find(":") + 1)
                pid = seg[q + 1:seg.find('"', q + 1)]
                v = seg.find('"verdict"')
                vd = ""
                if v != -1:
                    q = seg.find('"', seg.find(":", v) + 1)
                    vd = seg[q + 1:seg.find('"', q + 1)]
                packs.append({"packet": pid, "verdict": vd, "salvaged": True})
                i = nx
            return {"packets": packs}


def key():
    return json.loads(KEY.read_text(encoding="utf-8")) if KEY.exists() else {}


def prep(st, pfx, tag, cves):
    k = key()
    ROOT.mkdir(parents=True, exist_ok=True)
    for cve in cves:
        tid = next((t for t, v in k.items() if v["cve"] == cve), None) or f"t{len(k) + 1:02d}"
        d = ROOT / tid
        d.mkdir(exist_ok=True)
        src = Path(f"H:/ca-bench/{st}/pre/grp/{cve}")
        if not (d / "src").exists():
            shutil.copytree(src, d / "src", ignore=shutil.ignore_patterns(".git"), symlinks=False, ignore_dangling_symlinks=True)
        (d / "out").mkdir(exist_ok=True)
        o = Path(f"H:/ca-bench/bench_out/{pfx}_parts/{tag}/pre/{cve}")
        for n in KEEP:
            if (o / n).exists():
                (d / "out" / n).write_text(re.sub(r"CVE-20\d\d-\d+", "repo", (o / n).read_text(encoding="utf-8")), encoding="utf-8")
        k[tid] = {"cve": cve, "set": st}
        print(tid, cve, src.exists(), sorted(p.name for p in (d / "out").iterdir()))
    KEY.write_text(json.dumps(k, indent=1), encoding="utf-8")


def score(tids):
    k = key()
    hit = 0
    for tid in tids:
        v = k[tid]
        t = next(x for x in json.loads((BENCH / v["set"] / "truth.json").read_text(encoding="utf-8")) if x["cve"] == v["cve"])
        a = ROOT / tid / "answer.json"
        if not a.exists():
            print(tid, v["cve"], "답 없음"); continue
        try:
            ans = loadj(a)
        except ValueError as e:
            print(tid, v["cve"], "답 형식 오류", e); continue
        ans = ans.get("findings", ans) if isinstance(ans, dict) else ans
        files = {f["path"].replace("\\", "/").lower(): f for f in t["files"] if f.get("pre_exists", True)}
        best = ""
        for i, f in enumerate(ans, 1):
            p = str(f.get("file", "")).replace("\\", "/").lower()
            tf = files.get(p) or (files.get(p[4:]) if p.startswith("src/") else None) or files.get("src/" + p)
            if not tf:
                continue
            ln = int(f.get("line") or 0)
            fn = str(f.get("function") or "").split(".")[-1].split("::")[-1].lower()
            spans = [(s["start"], s["end"]) for s in tf.get("function_spans") or [] if isinstance(s, dict)]
            near = any(a0 - 15 <= ln <= b0 + 15 for a0, b0 in tf.get("pre_ranges") or [])
            infn = any(a0 <= ln <= b0 for a0, b0 in spans if isinstance(a0, int))
            name = fn and (any(fn == str(x).split(".")[-1].lower() for x in tf.get("functions") or [])
                           or any(fn + "(" in h.lower() for h in tf.get("hunk_context") or []))
            lvl = "정답 줄/함수" if (near or infn or name) else "정답 파일"
            if lvl == "정답 줄/함수" or not best:
                best = f"{lvl} (#{i} {f.get('category')} {f.get('file')}:{ln} {f.get('function')})"
            if lvl == "정답 줄/함수":
                break
        hit += best.startswith("정답 줄")
        print(tid, v["cve"], f"답 {len(ans)}건 →", best or "못 찾음")
    print(f"정답 줄/함수 적중 {hit}/{len(tids)}")


def triage(tids):
    """정답 파일·줄에 걸린 후보를 AI 가 무엇으로 판정했는지. FP 로 버렸으면 정탐 손실."""
    k = key()
    lost = kept = 0
    for tid in tids:
        v = k[tid]
        t = next(x for x in json.loads((BENCH / v["set"] / "truth.json").read_text(encoding="utf-8")) if x["cve"] == v["cve"])
        cands = json.loads((ROOT / tid / "out" / "candidates.json").read_text(encoding="utf-8"))
        cands = cands if isinstance(cands, list) else cands.get("candidates", [])
        a = ROOT / tid / "triage.json"
        if not a.exists():
            print(tid, v["cve"], "답 없음"); continue
        tri = loadj(a)
        tri = tri.get("triage", tri) if isinstance(tri, dict) else tri
        by = {str(x.get("key")): x for x in tri}
        files = {f["path"].replace("\\", "/").lower(): f for f in t["files"]}
        cnt = {}
        for x in tri:
            cnt[x.get("verdict")] = cnt.get(x.get("verdict"), 0) + 1
        print(tid, v["cve"], f"후보 {len(cands)} / 판정 {len(tri)}", cnt)
        for c in cands:
            tf = files.get(str(c.get("file", "")).replace("\\", "/").lower())
            if not tf:
                continue
            ln = int(c.get("line") or 0)
            spans = [(s["start"], s["end"]) for s in tf.get("function_spans") or [] if isinstance(s, dict)]
            hitln = any(a0 - 3 <= ln <= b0 + 3 for a0, b0 in tf.get("pre_ranges") or []) or                 any(isinstance(a0, int) and a0 <= ln <= b0 for a0, b0 in spans)
            x = by.get(str(c.get("key")))
            vd = x.get("verdict") if x else "판정 없음"
            if hitln:
                lost += vd == "FP"
                kept += vd in ("TP", "UNSURE")
            print("   ", "정답 줄" if hitln else "정답 파일", c.get("cat"), f"{c.get('file')}:{ln}", c.get("fn"), "→", vd, "|", (x or {}).get("why", "")[:150])
    print(f"정답 줄 후보: 남김 {kept}, FP 로 버림 {lost}")


if __name__ == "__main__":
    if sys.argv[1] == "prep":
        prep(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:])
    elif sys.argv[1] == "triage":
        triage(sys.argv[2:])
    else:
        score(sys.argv[2:] or sorted(key()))
