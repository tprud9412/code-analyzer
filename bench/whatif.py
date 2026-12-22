"""재채점(what-if): 이미 저장된 CVE 세트 결과에 '걸러내기/되살리기' 규칙만 다시 적용해 채점한다 (분석을 다시 돌리지 않음).

usage:
  python -I whatif.py --rules <규칙.py> [--set c3:d78 ...] [--bench H:/ca-bench] [--show 20]
  python -I whatif.py --selfcheck            # 규칙 없이 채점해 저장된 점수와 같은지 확인
  python -I whatif.py --survey rule|reason   # 탈락 기록을 규칙(또는 사유)별로 통째로 되살리면 놓친 CVE 가 몇 건 잡히는지
(whatif_drop.py 는 cve2 한 세트에서 규칙 이름으로 빼 보는 예전 도구다. 이 파일은 모든 세트 · 조건식 · 되살리기를 다룬다.)

규칙 파일(파이썬)에 아래 함수 중 필요한 것만 정의한다. 인자 v 는 한 건을 같은 모양으로 편 dict:
  kind('candidate'|'finding'|'dropped') type cat rule sev repo file line fn code verdict priority stage reason
  def drop(v) -> bool            # 후보/결과에서 뺄 것 (kind 가 candidate·finding 인 건에 호출)
  def rescue(v) -> bool | str    # 탈락 기록(kind='dropped')을 후보로 되살릴 것. 문자열을 돌려주면 그 유형으로 센다

무엇을 재는가: 탈락·우선순위 단계의 규칙을 바꾸면 적중(STRICT)·수정 후에도 남음·후보 수가 어떻게 변하는지의 '추정'.
재지 못하는 것: 위험 호출을 새로 찾는 규칙(저장된 기록에 없는 것), 추적 결과가 달라지는 변경, 묶음·순위 변화.
  → 여기서 고른 규칙은 분석기에 넣은 뒤 영향받는 저장소만이라도 실제로 다시 돌려 확인한다 (--affected 로 목록을 받는다).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import eval_cve2 as E  # noqa: E402

_BASE = {"AC_INJ_CATS": set(E.AC_INJ_CATS), "REL": dict(E.REL), "ac_items": E.ac_items}
import eval_cve3  # noqa: E402,F401  (E 를 넓힌 설정으로 바꿔 둔다 — 아래에서 세트별로 되돌린다)

_WIDE = {"AC_INJ_CATS": set(E.AC_INJ_CATS), "REL": dict(E.REL), "ac_items": E.ac_items}

# 세트별 최신 기준 실행 (HANDOFF 의 기준 표와 같게 유지)
DEFAULT_SETS = ("c2:d94", "c3:d94", "c4:d94", "c5:d94", "c6:d94", "c7:d94", "c8:d94")


def _mode(pfx: str) -> None:
    for k, val in (_BASE if pfx == "c2" else _WIDE).items():
        setattr(E, k, val)


def _slim_cand(c: dict) -> dict:
    f = c.get("facts") or {}
    p0 = (f.get("path") or [{}])[0] if isinstance(f.get("path"), list) else {}
    e = c.get("entry") or None
    return {"type": c.get("type"), "cat": c.get("cat"), "priority": c.get("priority"), "repo": c.get("repo"), "file": c.get("file"),
            "line": c.get("line"), "fn": c.get("fn"), "flags": (c.get("flags") or [])[:6],
            "entry": {k: e.get(k) for k in ("method", "path", "file", "line")} if e else None,
            "facts": {"baseline": f.get("baseline"), "verdict": f.get("verdict"), "rule": f.get("rule"), "sev": f.get("sev"),
                      "code": (p0.get("code") or "")[:300]}}


def _slim_find(f: dict) -> dict:
    s = f.get("sink") or {}
    return {"sink": {k: (s.get(k) if k != "code" else (s.get(k) or "")[:300])
                     for k in ("repo", "file", "line", "cat", "rule", "sev", "code", "detail", "require_source")},
            "fn_label": f.get("fn_label"), "verdict": f.get("verdict"), "confidence": f.get("confidence"),
            "source_confirmed": f.get("source_confirmed"), "lang": f.get("lang")}


def load_side(bench: Path, pfx: str, tag: str, side: str) -> dict:
    """한 세트·한쪽(pre/post)의 저장 결과를 가볍게 줄여 읽는다 (줄인 것은 whatif_cache 에 두고 다시 쓴다)."""
    merged = bench / "bench_out" / f"{pfx}_{tag}_{side}"
    parts = bench / "bench_out" / f"{pfx}_parts" / tag / side
    src = merged / "candidates.json"
    if not src.exists():
        raise SystemExit(f"저장 결과 없음: {src}")
    cache = bench / "whatif_cache" / f"{pfx}_{tag}_{side}.json"
    stamp = [src.stat().st_mtime, (merged / "findings.json").stat().st_mtime if (merged / "findings.json").exists() else 0]
    if cache.exists():
        try:
            d = json.loads(cache.read_text(encoding="utf-8"))
            if d.get("stamp") == stamp:
                return d
        except ValueError:
            pass
    d = {"stamp": stamp,
         "cands": [_slim_cand(c) for c in E.load_json(src, [])],
         "finds": [_slim_find(f) for f in E.load_json(merged / "findings.json", [])],
         "dropped": []}
    if parts.is_dir():
        for p in sorted(parts.glob("*/dropped.jsonl")):
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    d["dropped"].append(json.loads(ln))
                except ValueError:
                    pass
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
    return d


def view(rec: dict, kind: str) -> dict:
    if kind == "candidate":
        f = rec.get("facts") or {}
        return {"kind": kind, "type": rec.get("type"), "cat": rec.get("cat"), "rule": f.get("rule"), "sev": f.get("sev"),
                "repo": rec.get("repo"), "file": rec.get("file"), "line": rec.get("line"), "fn": rec.get("fn") or "",
                "code": f.get("code") or "", "verdict": f.get("verdict"), "priority": rec.get("priority"), "stage": None,
                "reason": None, "raw": rec}
    if kind == "finding":
        s = rec.get("sink") or {}
        return {"kind": kind, "type": "FINDING", "cat": s.get("cat"), "rule": s.get("rule"), "sev": s.get("sev"), "repo": s.get("repo"),
                "file": s.get("file"), "line": s.get("line"), "fn": rec.get("fn_label") or "", "code": s.get("code") or "",
                "verdict": rec.get("verdict"), "priority": None, "stage": None, "reason": None, "raw": rec}
    return {"kind": kind, "type": "DROPPED", "cat": rec.get("cat"), "rule": rec.get("rule"), "sev": rec.get("sev"),
            "repo": rec.get("repo"), "file": rec.get("file"), "line": rec.get("line"), "fn": rec.get("fn") or "",
            "code": rec.get("code") or "", "verdict": None, "priority": None, "stage": rec.get("stage"), "reason": rec.get("reason"),
            "raw": rec}


def apply(d: dict, rules, log: Counter, touched: set) -> tuple[list, list]:
    drop, rescue = getattr(rules, "drop", None), getattr(rules, "rescue", None)
    cands, finds = d["cands"], d["finds"]
    if drop:
        kc, kf = [], []
        for c in cands:
            if drop(view(c, "candidate")):
                log["뺌(후보)"] += 1
                touched.add(c.get("repo"))
            else:
                kc.append(c)
        for f in finds:
            if drop(view(f, "finding")):
                log["뺌(결과)"] += 1
                touched.add((f.get("sink") or {}).get("repo"))
            else:
                kf.append(f)
        cands, finds = kc, kf
    if rescue:
        seen, add = set(), []
        for r in d["dropped"]:
            got = rescue(view(r, "dropped"))
            if not got:
                continue
            cat = got if isinstance(got, str) else r.get("cat")
            k = (r.get("repo"), r.get("file"), r.get("line"), cat)
            if not cat or k in seen:
                continue
            seen.add(k)
            log["되살림"] += 1
            touched.add(r.get("repo"))
            add.append({"type": "INJECTION", "cat": cat, "priority": "P3", "repo": r.get("repo"), "file": r.get("file"),
                        "line": r.get("line"), "fn": r.get("fn") or "", "flags": [], "entry": None, "facts": {}})
        cands = cands + add
    return cands, finds


def items(cands: list, finds: list) -> list:
    with tempfile.TemporaryDirectory() as td:
        Path(td, "candidates.json").write_text(json.dumps(cands, ensure_ascii=False), encoding="utf-8")
        Path(td, "findings.json").write_text(json.dumps(finds, ensure_ascii=False), encoding="utf-8")
        return E.ac_items(Path(td))


def score_set(bench: Path, pfx: str, tag: str, rules, log: Counter, touched: set) -> dict:
    _mode(pfx)
    tp = HERE / f"cve{pfx[1:]}" / "truth.json"
    truth = E.load_json(tp, [])
    tcat = {t["cve"]: t.get("cat") or "A" for t in truth}
    keep = lambda its: [i for i in its if i["kcat"] in E.REL.get(tcat.get(i["cve"], "A"), E.REL["A"])]
    out = {}
    for name, rl in (("base", None), ("new", rules)):
        if name == "new" and rules is None:
            out["new"] = out["base"]
            break
        sides = {}
        for side in ("pre", "post"):
            d = load_side(bench, pfx, tag, side)
            c, f = apply(d, rl, log if side == "pre" else Counter(), touched) if rl else (d["cands"], d["finds"])
            sides[side] = keep(items(c, f))
        res = E.score(truth, sides["pre"], sides["post"])
        out[name] = {"rows": {r["cve"]: r for r in res["rows"]}, "prec": res["precision"], "n_pre": len(sides["pre"])}
    return out


def survey(bench: Path, sets, key: str) -> None:
    """탈락 기록을 key(rule|reason)별로 되살린다고 가정했을 때: 기록 수(=늘어날 후보) · 새로 잡힐 CVE · 그중 수정 후에도 남을 CVE.
    '수정 후에도 남음'이 대부분이면 그 되살리기는 취약한 코드와 고친 코드를 구분하지 못한다는 뜻이다."""
    agg: dict = {}
    for st in sets:
        pfx, tag = st.split(":")
        _mode(pfx)
        tmap = {t["cve"]: t for t in E.load_json(HERE / f"cve{pfx[1:]}" / "truth.json", [])}
        stored = {x["cve"]: x for x in (E.load_json(bench / f"{pfx}_{tag}.json", None) or {"rows": []})["rows"]}
        for side in ("pre", "post"):
            for r in load_side(bench, pfx, tag, side)["dropped"]:
                k = (r.get("stage"), (r.get("reason") or "")[:44] if key == "reason" else r.get(key))
                a = agg.setdefault(k, {"n": 0, "gain": set(), "post": set()})
                if side == "pre":
                    a["n"] += 1
                cve = E.cve_of(r.get("repo") or "", r.get("file") or "")
                t = tmap.get(cve)
                if not t or (stored.get(cve) or {}).get("tp_strict") or r.get("cat") not in E.REL.get(t.get("cat") or "A", E.REL["A"]):
                    continue
                it = {"file": E.strip_repo_prefix(r.get("repo") or "", r.get("file") or ""), "lines": [int(r.get("line") or 0)], "fn": ""}
                if any(E.hit(it, tf, side) for tf in t["files"]):
                    a["gain" if side == "pre" else "post"].add(cve)
    print(f"{'단계 / ' + key:60} {'탈락 기록':>8} {'새 CVE':>6} {'수정 후 남음':>10}")
    for k, a in sorted(agg.items(), key=lambda kv: (-len(kv[1]["gain"]), kv[1]["n"])):
        if a["gain"]:
            print(f"{str(k[0]) + ' / ' + str(k[1]):60} {a['n']:>8} {len(a['gain']):>6} {len(a['gain'] & a['post']):>10}")
    allg = set().union(*[a["gain"] for a in agg.values()]) if agg else set()
    allp = set().union(*[a["gain"] & a["post"] for a in agg.values()]) if agg else set()
    print(f"전부 되살려도 새로 잡히는 CVE {len(allg)}건 (그중 수정 후에도 남음 {len(allp)}건) / 탈락 기록 {sum(a['n'] for a in agg.values()):,}건")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules")
    ap.add_argument("--set", action="append", help="<접두>:<태그> (예: c3:d78). 생략하면 세트별 최신 기준 전부")
    ap.add_argument("--bench", default="H:/ca-bench")
    ap.add_argument("--selfcheck", action="store_true")
    ap.add_argument("--survey", choices=("rule", "reason"))
    ap.add_argument("--affected", help="규칙이 건드린 저장소 목록을 이 파일에 쓴다 (실제 재실행 대상)")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    rules = None
    if a.rules:
        sp = importlib.util.spec_from_file_location("whatif_rules", a.rules)
        rules = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(rules)
    bench = Path(a.bench)
    if a.survey:
        survey(bench, a.set or DEFAULT_SETS, a.survey)
        return 0
    log, touched = Counter(), set()
    tot = Counter()
    bad = 0
    for st in a.set or DEFAULT_SETS:
        pfx, tag = st.split(":")
        r = score_set(bench, pfx, tag, rules, log, touched)
        b, n = r["base"], r["new"]
        sb = {c for c, x in b["rows"].items() if x["tp_strict"]}
        sn = {c for c, x in n["rows"].items() if x["tp_strict"]}
        pb = sum(1 for c in sb if b["rows"][c]["post_strict"])
        pn = sum(1 for c in sn if n["rows"][c]["post_strict"])
        stored = E.load_json(bench / f"{pfx}_{tag}.json", None)
        note = ""
        if stored:
            ss = {x["cve"] for x in stored["rows"] if x["tp_strict"]}
            if ss != sb:
                bad += 1
                note = f"  ! 저장된 점수({len(ss)})와 다시 계산한 기준({len(sb)})이 다름"
        print(f"{pfx}:{tag}  적중 {len(sb)} → {len(sn)}/{len(b['rows'])}   수정 후에도 남음 {pb} → {pn}   "
              f"후보 {b['n_pre']} → {n['n_pre']}   정답 위치 후보 {b['prec']['in_truth_loc']} → {n['prec']['in_truth_loc']}{note}")
        if sn - sb:
            print("    새로 잡음: " + " ".join(sorted(sn - sb)))
        if sb - sn:
            print("    놓침    : " + " ".join(sorted(sb - sn)))
        for k, val in (("n", len(b["rows"])), ("sb", len(sb)), ("sn", len(sn)), ("pb", pb), ("pn", pn), ("cb", b["n_pre"]),
                       ("cn", n["n_pre"]), ("gain", len(sn - sb)), ("lost", len(sb - sn))):
            tot[k] += val
    print(f"합계  적중 {tot['sb']} → {tot['sn']}/{tot['n']} (새로 {tot['gain']}, 놓침 {tot['lost']})   수정 후에도 남음 {tot['pb']} → {tot['pn']}   "
          f"후보 {tot['cb']} → {tot['cn']} ({tot['cn'] - tot['cb']:+d})")
    if rules:
        print("규칙 적용(수정 전 쪽): " + (", ".join(f"{k} {v}" for k, v in log.items()) or "해당 없음") + f" / 건드린 저장소 {len(touched)}개")
        if a.affected:
            Path(a.affected).write_text("\n".join(sorted(x for x in touched if x)) + "\n", encoding="utf-8")
    if a.selfcheck:
        print("자체 확인: " + ("저장된 점수와 일치" if not bad else f"불일치 {bad}개 세트"))
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
