"""남용(발송 폭탄·인증값 대입·중복 처리) 정답 세트 채점.

usage: python eval_abuse.py --truth abuse/truth.json --pre <수정 전 결과> --post <수정 후 결과> [--split dev|held] [--json out.json]
       결과 폴더는 <폴더>/<CVE>/candidates.json 꼴 (run_cve2.sh 의 parts) 또는 합친 candidates.json.

정답: 실제 권고 46건. '제한이 아예 없음'과 '한 번만이어야 하는데 동시 요청으로 중복'만 골랐다 (있는 제한을 헤더 위조로 피하는 것은 뺐다).
적중: 유형이 맞는 후보의 경로·함수 이름에 권고가 지목한 기능의 낱말(words)이 있고, 수정된 파일이거나 (진입점 이름이 그 기능인 후보).
  guess → ABUSE guess   send → ABUSE send   dup → ABUSE dup·unlimited 또는 RACE
사라짐: 적중 후보가 수정 후 소스에서는 나오지 않음 — 결함을 본 것이지 이름만 맞은 것이 아니라는 근거. 고친 뒤에도 나오면 '이름만'.
split 은 규칙을 만들기 전에 권고 번호의 해시로 정했다: dev 를 보고 규칙을 고치고 held 는 끝에 한 번만 잰다.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

KINDS = {"guess": {"guess"}, "send": {"send"}, "dup": {"dup", "unlimited", "race"}}


def load(root: Path, cve: str) -> list[dict] | None:
    p = root / cve / "candidates.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    p = root / "candidates.json"
    return [c for c in json.loads(p.read_text(encoding="utf-8")) if cve in c.get("repo", "")] if p.exists() else None


def sub_of(c: dict) -> str:
    return (c.get("facts") or {}).get("abuse", "") if c.get("type") == "ABUSE" else "race" if c.get("type") == "RACE" and "트랜잭션으로 묶이지" not in c.get("title", "") else ""


def hits(cands, t) -> list[dict]:
    out = []
    for c in cands or []:
        if sub_of(c) not in KINDS[t["kind"]]:
            continue
        e = c.get("entry") or {}
        name = " ".join(str(x) for x in (e.get("path"), e.get("method"), c.get("fn"), c.get("title", "").split("—")[0])).lower()
        files = {str(c.get("file"))} | {str(v.get("file")) for v in c.get("evidence") or []} | {str(e.get("file"))}
        in_file = any(f and any(f.endswith(x) or x.endswith(f) for x in t["files"]) for f in files if f != "None")
        if any(w in name for w in t["words"]):
            out.append({"file": c.get("file"), "line": c.get("line"), "title": c.get("title"), "sub": sub_of(c), "in_fix_file": in_file, "priority": c.get("priority")})
    return out


def score(truth, pre: Path, post: Path) -> dict:
    rows = []
    for t in truth:
        a, b = load(pre, t["cve"]), load(post, t["cve"])
        h, hb = hits(a, t), hits(b, t)
        k = lambda x: (x["file"], x["title"], x["sub"])
        still = {k(x) for x in hb}
        gone = [x for x in h if k(x) not in still]
        rows.append({"cve": t["cve"], "kind": t["kind"], "split": t["split"], "ran": a is not None and b is not None, "hit": bool(h), "gone": bool(gone) if b is not None else None,
                     "hits": h[:5], "abuse_total": sum(1 for c in a or [] if c.get("type") == "ABUSE")})
    return {"rows": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--truth", type=Path, required=True)
    ap.add_argument("--pre", type=Path, required=True)
    ap.add_argument("--post", type=Path, required=True)
    ap.add_argument("--split", default="")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    truth = [t for t in json.loads(a.truth.read_text(encoding="utf-8")) if not a.split or t["split"] == a.split]
    r = score(truth, a.pre, a.post)
    for x in r["rows"]:
        print(f"{x['cve']:<22}{x['split']:<5}{x['kind']:<6}" + ("미실행" if not x["ran"] else ("적중" if x["hit"] else "놓침") + (" (고친 뒤 사라짐)" if x["gone"] else " (고친 뒤에도 나옴)" if x["hit"] else ""))
              + f"  남용 후보 {x['abuse_total']}" + ("  " + x["hits"][0]["title"][:90] if x["hits"] else ""))
    for sp in ("dev", "held"):
        for k in ("guess", "send", "dup", ""):
            v = [x for x in r["rows"] if x["split"] == sp and (not k or x["kind"] == k) and x["ran"]]
            if v:
                print(f"{sp:<5}{k or '전체':<6} 적중 {sum(x['hit'] for x in v)}/{len(v)}  고친 뒤 사라짐 {sum(bool(x['gone']) for x in v)}  남용 후보 합 {sum(x['abuse_total'] for x in v)}")
    if a.json:
        a.json.write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
