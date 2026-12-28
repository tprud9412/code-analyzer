"""남용 규칙(analyzer/code/abuse.py)과 RACE 만 저장된 그래프로 다시 돌린다 — 분석을 처음부터 다시 하지 않는다.

usage: [CA=<분석기 사본>] python abuse_replay.py <parts 폴더(pre 또는 post)> <새 결과 폴더> [--only A,B] [--jobs 3]
       parts 는 KEEP_SNAP=1 로 돌린 run_cve2.sh 의 결과. 결과는 <새 폴더>/<이름>/candidates.json (ABUSE·RACE 만) → eval_abuse.py 로 채점.
그래프를 만드는 코드(graph.py 등)를 바꿨으면 이 도구로는 볼 수 없다. 처음부터 다시 돌려야 한다.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CA = Path(os.environ.get("CA") or Path(__file__).resolve().parent.parent)


def one(src: str, dst: str) -> None:
    sys.path.insert(0, str(CA))
    from analyzer.code import abuse, gsnap
    from analyzer.code.logic import LogicAnalyzer
    from analyzer.common import trial
    g = gsnap.load(Path(src), None)
    if g is None:
        sys.exit("그래프 없음")
    L, out = LogicAnalyzer(g), []
    for fid in list(g.entries):
        if fid not in g.funcs or L._non_http_entry(g.entries[fid]):
            continue
        p = L.profile(fid)
        out += [c for c in L._race(fid, p) if c]
        out += abuse.abuse_candidates(L, fid, p)
    if hasattr(abuse, "repo_candidates"):
        out += abuse.repo_candidates(L, out)
    out = [c for c in out if not trial(c.get("file") or "")]
    Path(dst).mkdir(parents=True, exist_ok=True)
    # 전체 분석과 같게: RACE 는 뒤로 미룬 목록으로 간다
    for name, part in (("candidates.json", [c for c in out if c["type"] != "RACE"]), ("candidates_low.json", [c for c in out if c["type"] == "RACE"])):
        (Path(dst) / name).write_text(json.dumps(part, ensure_ascii=False), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path)
    ap.add_argument("dst", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=3)
    a = ap.parse_args()
    if os.environ.get("_ONE"):
        return one(str(a.src), str(a.dst))
    names = [d.name for d in sorted(a.src.iterdir()) if (d / "graph.snapshot.pkl").exists() and (not a.only or d.name in a.only.split(","))]

    def job(n):
        t = time.time()
        r = subprocess.run([sys.executable, __file__, str(a.src / n), str(a.dst / n)], capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env={**os.environ, "_ONE": "1", "PYTHONIOENCODING": "utf-8"})
        return n, r.returncode, time.time() - t, r.stderr[-300:]
    with ThreadPoolExecutor(a.jobs) as ex:
        for n, rc, sec, err in ex.map(job, names):
            print(f"{n:<22} {sec:5.1f}s" + (f" 실패 {err}" if rc else ""), flush=True)


if __name__ == "__main__":
    main()
