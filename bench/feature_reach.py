"""남용 기능 목록(analyzer/code/features.py)에 정답 기능이 실리는지, 목록이 얼마나 긴지 잰다. AI 를 부르지 않는다.

usage: python feature_reach.py <그래프 parts 폴더(pre)> <결과 폴더> --split dev|held [--jobs 2] [--more <모자란 사례의 parts>]
       그래프는 KEEP_SNAP=1 로 돌린 run_cve2.sh 의 결과. 소스는 <CA_BENCH>/abuse/{pre,post}/grp/<CVE>.

코드 닿음: 목록의 함수가 권고의 수정 커밋이 고친 줄과 겹친다 (엄격)
기능 닿음: 목록의 함수·진입점 이름에 권고가 지목한 기능의 낱말이 있다 (제한을 라우트 설정에 넣어 고친 것은 이쪽으로만 잡힌다. 느슨함)
새 묶음(--truth bench/abuse/truth_fresh.json --set abusen --split fresh)은 정답 함수(funcs: [파일 끝, 함수 이름])를 목록을 보기 전에 적어 둔 것이고,
중복 처리를 묻는 자리는 once 와 guess(일회용 값의 재사용도 묻는다) 둘 다 인정한다.
흐름 묶음: --truth bench/flow/truth.json --set flow --split dev|held --by-kind (step·trust, 정답 함수 방식)
실린다는 것은 AI 가 읽게 된다는 뜻이지 찾아낸다는 뜻이 아니다.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
CA = Path(os.environ.get("CA") or HERE.parent)
WORK = Path(os.environ.get("CA_BENCH", "H:/ca-bench"))
KIND = {"guess": ("guess",), "send": ("send",), "dup": ("once",)}
SKIP = (".md", ".yml", ".yaml", ".json", ".lock", ".txt", ".css", ".xml", ".po", "ignore", "lng.php")


def one(src: str, dst: str) -> None:
    sys.path.insert(0, str(CA))
    from analyzer.code import features, gsnap
    from analyzer.code.logic import LogicAnalyzer
    g = gsnap.load(Path(src), None)
    if g is None:
        sys.exit("그래프 없음")
    t = time.time()
    rows = features.feature_list(LogicAnalyzer(g))
    Path(dst).write_text(json.dumps({"sec": round(time.time() - t, 1), "funcs": len(g.funcs), "rows": rows}, ensure_ascii=False), encoding="utf-8")


def changed(cve: str, files: list, folder: str = "abuse") -> dict:
    """수정 전 소스에서 고쳐진 줄 범위"""
    out = {}
    for f in files:
        a, b = (WORK / folder / s / "grp" / cve / f for s in ("pre", "post"))
        if f.lower().endswith(SKIP) or not a.is_file() or not b.is_file():
            continue
        x, y = (p.read_text(encoding="utf-8", errors="replace").splitlines() for p in (a, b))
        out[f] = [(i1 + 1, max(i1 + 1, i2)) for tag, i1, i2, _j, _k in difflib.SequenceMatcher(None, x, y, autojunk=False).get_opcodes() if tag != "equal"]
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path)
    ap.add_argument("dst", type=Path)
    ap.add_argument("--split", default="dev")
    ap.add_argument("--more", type=Path)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--top", type=int, nargs="*", default=[10, 20, 40])
    ap.add_argument("--truth", type=Path, default=HERE / "abuse" / "truth.json")
    ap.add_argument("--set", default="abuse")
    ap.add_argument("--by-kind", action="store_true", help="순위를 종류 안에서 센다 (feature_pack.py 가 종류별로 싣는 것과 같다)")
    ap.add_argument("--score-only", action="store_true")
    if os.environ.get("_ONE"):
        return one(sys.argv[1], sys.argv[2])
    a = ap.parse_args()
    truth = [t for t in json.loads(a.truth.read_text(encoding="utf-8")) if t["split"] == a.split]
    a.dst.mkdir(parents=True, exist_ok=True)

    def job(t):
        d = next((p / t["cve"] for p in (a.more, a.src) if p and (p / t["cve"] / "graph.snapshot.pkl").exists()), None)
        if d is None:
            return t["cve"], "그래프 없음"
        r = subprocess.run([sys.executable, __file__, str(d), str(a.dst / (t["cve"] + ".json"))], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", env={**os.environ, "_ONE": "1", "PYTHONIOENCODING": "utf-8"})
        return t["cve"], r.stderr[-400:] if r.returncode else ""
    if not a.score_only:
        with ThreadPoolExecutor(a.jobs) as ex:
            for c, err in ex.map(job, truth):
                if err:
                    print("실패", c, err, flush=True)
    tot, code_at, feat_at = 0, [], []
    for t in truth:
        p = a.dst / (t["cve"] + ".json")
        if not p.exists():
            print(t["cve"], "미실행")
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        rows = d["rows"]
        ch = changed(t["cve"], t.get("files", []), a.set)
        kinds = KIND[t["kind"]] if "words" in t else ("trust",) if t["kind"] == "hdr" else ("step", "trust") if t["kind"] == "step" else ("once", "guess")
        code = next((i for i, r in enumerate(rows, 1) if any(s <= r["end_line"] and r["line"] <= e for s, e in ch.get(r["file"].replace("\\", "/"), ()))
                     and r["kind"] in kinds), 0)
        feat = next((i for i, r in enumerate(rows, 1) if r["kind"] in kinds and (
            any(w in (r["fn"] + " " + " ".join(r["entries"])).lower() for w in t["words"]) if "words" in t else
            any(f in r["file"].replace("\\", "/") and (not n or r["fn"].split(".")[-1] == n or "/" + n in " ".join(r["entries"])) for f, n in t["funcs"]))), 0)
        if a.by_kind:                                          # 자료를 종류별로 나누므로 순위도 그 종류 안에서
            at = lambda i: sum(r["kind"] == rows[i - 1]["kind"] for r in rows[:i]) if i else 0
            if "words" not in t:                               # 여러 자리·종류 중 가장 앞선 것
                hit = [at(i) for i, r in enumerate(rows, 1) if r["kind"] in kinds and any(
                    f in r["file"].replace("\\", "/") and (not n or r["fn"].split(".")[-1] == n or "/" + n in " ".join(r["entries"])) for f, n in t["funcs"])]
                feat_r = min(hit, default=0)
            else:
                feat_r = at(feat)
            code_r = at(code)
        else:
            feat_r, code_r = feat, code
        tot += len(rows)
        code_at.append(code_r), feat_at.append(feat_r)
        n = {k: sum(r["kind"] == k for r in rows) for k in ("guess", "send", "once", "step", "trust")}
        print(f"{t['cve']:<20} {t['kind']:<6} 코드 {code_r or '-':>4}  기능 {feat_r or '-':>4}  목록 {len(rows):>4} {n}  함수 {d['funcs']:,} {d['sec']}s  "
              + (" · ".join(dict.fromkeys(f"{rows[i - 1]['fn'][:46]}[{rows[i - 1]['kind']}]" for i in (feat, code) if i)) if code or feat else ""))
    print(f"\n{a.split} {len(code_at)}건  목록 합 {tot}")
    for k in a.top + [10 ** 9]:
        nm = "전부" if k == 10 ** 9 else f"저장소마다 위 {k}개"
        print(f"  {nm}: 코드 닿음 {sum(0 < x <= k for x in code_at)}  기능 닿음 {sum(0 < x <= k for x in feat_at)}  둘 중 하나 "
              f"{sum(0 < x <= k or 0 < y <= k for x, y in zip(code_at, feat_at))}")


if __name__ == "__main__":
    main()
