"""검토 팩(skills/review_pack.py)에 정답 코드가 실리는지 CVE 세트로 잰다. AI 를 부르지 않는다 — 실행마다 같은 값이 나온다.

  python bench/pack_reach.py [--set c3:d94 ...] [--jobs 4] [--out reach.json] [--base 이전 reach.json]
         --out 을 주면 끝난 사례를 바로 <out>.part 에 적는다. 끊기면 같은 명령으로 이어서 돈다 (팩 코드를 고쳤으면 .part 를 지울 것 — 다 끝나면 스스로 지운다).

사례마다: 분석기가 잡았는가(det/miss), 정답 줄이 실린 묶음의 종류와 batch 번호, 팩의 묶음 수.
PACK_MEMORY=1 이면 팩의 --memory 를 켜고 잰다.
"닿음" 은 AI 가 그 코드를 읽게 된다는 뜻일 뿐, 찾아낸다는 뜻이 아니다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter, defaultdict
from multiprocessing import Pool
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "skills"))
sys.path.insert(0, str(HERE))
WORK = Path(os.environ.get("CA_BENCH", "H:/ca-bench"))


def truth_files(t: dict) -> dict:
    out = {}
    for f in t["files"]:
        if not f.get("primary") or "test" in f["path"].lower():
            continue
        fsp = [(x["start"], x["end"]) for x in f.get("function_spans") or [] if x.get("kind") != "class"]
        out[f["path"]] = ([(a, b) for a, b in f.get("pre_ranges") or [] if not fsp or any(s <= b and a <= e for s, e in fsp)],
                          [x["name"] for x in f.get("function_spans") or [] if x.get("kind") != "class"])
    return out


def on_truth(p: dict, files: dict) -> bool:
    if p.get("list"):
        return any(f in files and any(a - 3 <= n <= b + 3 for a, b in files[f][0]) for f, n in p["list"])
    rng = files.get(p["file"], ((), ()))[0]
    return any(a <= e and s <= b for a, b in rng for s, e in p["shown"])


def one(job: tuple) -> dict:
    import review_pack as RP
    st, t, root, an, det = job
    RP.STAGES.clear()
    t0 = time.time()
    files = truth_files(t)
    r = {"set": st, "cve": t["cve"], "det": det, "lang": t.get("lang"), "cwe": t.get("cwe"), "summary": (t.get("summary") or "")[:160],
         "truth": {k: {"ranges": v[0][:6], "fns": v[1][:6]} for k, v in list(files.items())[:4]}}
    try:
        ix = RP.make(Path(root), Path(an), None, memory=bool(os.environ.get("PACK_MEMORY")))
    except Exception as e:  # noqa: BLE001 — 한 저장소의 실패를 0 으로 숨기지 않고 적는다
        return {**r, "error": f"{type(e).__name__}: {e}", "packets": 0, "hit": []}
    hits = [p for p in ix["packets"] if on_truth(p, files)]
    return {**r, "packets": len(ix["packets"]), "kinds": Counter(p["kind"] for p in ix["packets"]), "left": ix["left_out"],
            "hit": sorted({k for p in hits for k in p["kinds"]}), "batches": ix["batches"], "batch": min((p["batch"] for p in hits), default=0),
            "sec": round(time.time() - t0, 1)}


def main() -> int:
    from whatif import DEFAULT_SETS
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", nargs="*", default=list(DEFAULT_SETS))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out")
    ap.add_argument("--base")
    a = ap.parse_args()
    jobs, absent = [], []
    for s in a.set:
        pfx, tag = s.split(":")
        st = "cve" + pfx[1:]
        det = {r["cve"]: bool(r["tp_strict"]) for r in json.loads((WORK / f"{pfx}_{tag}.json").read_text(encoding="utf-8"))["rows"]}
        for t in json.loads((HERE / st / "truth.json").read_text(encoding="utf-8")):
            c = t["cve"]
            if c not in det:
                continue
            root, an = WORK / st / "pre" / "grp" / c, WORK / "bench_out" / f"{pfx}_parts" / tag / "pre" / c
            if root.exists() and (an / "candidates.json").exists():
                jobs.append((st, t, str(root), str(an), det[c]))
            else:
                absent.append(c)
    part = Path(a.out + ".part") if a.out else None
    rows = [json.loads(x) for x in part.read_text(encoding="utf-8").splitlines()] if part and part.exists() else []
    done = {(r["set"], r["cve"]) for r in rows}
    with Pool(a.jobs, maxtasksperchild=8) as p:
        for r in p.imap_unordered(one, [j for j in jobs if (j[0], j[1]["cve"]) not in done], chunksize=1):
            rows.append(r)
            if part:
                with part.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
    rows.sort(key=lambda r: (r["set"], r["cve"]))
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        k = (r["set"], "잡은 것" if r["det"] else "놓친 것")
        by[k][1] += 1
        by[k][0] += bool(r["hit"])
    for k, (h, n) in sorted(by.items()):
        print(f"{k[0]} {k[1]}  팩에 실림 {h}/{n}")
    print(f"합계  {sum(bool(r['hit']) for r in rows)}/{len(rows)}   묶음 {sum(r['packets'] for r in rows)}   "
          f"종류 {dict(sum((Counter(r.get('kinds') or {}) for r in rows), Counter()))}")
    print("한 종류로만 닿는 사례", dict(Counter(r["hit"][0] for r in rows if len(r["hit"]) == 1)))
    if absent:
        print("소스나 결과가 없어 못 잰 것", len(absent), absent[:5])
    for r in rows:
        if r.get("error"):
            print("오류", r["cve"], r["error"])
    if a.base:
        old = {r["cve"]: r for r in json.loads(Path(a.base).read_text(encoding="utf-8"))}
        print("잃음", [r["cve"] for r in rows if not r["hit"] and old.get(r["cve"], {}).get("hit")])
        print("얻음", [r["cve"] for r in rows if r["hit"] and r["cve"] in old and not old[r["cve"]]["hit"]])
        print("묶음", sum(old[r["cve"]]["packets"] for r in rows if r["cve"] in old), "→", sum(r["packets"] for r in rows if r["cve"] in old))
    if a.out:
        Path(a.out).write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        part.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
