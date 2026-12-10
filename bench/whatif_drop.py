"""'이 규칙들의 외부입력 미확인 건을 버리면' 정탐이 몇 건 줄고 후보가 몇 건 줄어드는지 전체 실행 없이 계산한다.

usage: python whatif_drop.py --pre <pre 출력> --post <post 출력> --rules r1,r2,...   [--verdict NO_CALLER]
       python whatif_drop.py --pre <pre 출력> --post <post 출력> --scan              (규칙별로 하나씩 가정)

require_source 를 붙이기 전에 재현율 영향을 미리 본다 (전체 실행은 2~3시간). 실제 적용 결과와 완전히 같지는 않다
— require_source 는 trace 단계에서 동작하지만 여기서는 findings.json 의 source_confirmed 로 근사한다.
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_cve2 import REL, ac_items, score  # noqa: E402


def load(d: Path):
    return (json.loads((d / "candidates.json").read_text(encoding="utf-8")),
            json.loads((d / "findings.json").read_text(encoding="utf-8")))


def filtered(cands, finds, drop):
    """drop(finding) 이 참인 finding 과 그 finding 에서 나온 후보를 뺀다."""
    gone = {i for i, f in enumerate(finds) if drop(f)}
    keep_f = [f for i, f in enumerate(finds) if i not in gone]
    # 병합된 출력에서는 finding_idx 가 레포별 번호라 쓸 수 없다 → (레포, 파일, 줄, 규칙) 으로 잇는다
    gk = {((f.get("sink") or {}).get("repo"), (f.get("sink") or {}).get("file"), (f.get("sink") or {}).get("line"),
           (f.get("sink") or {}).get("rule")) for i, f in enumerate(finds) if i in gone}
    keep_c = [c for c in cands if not (c.get("type") == "INJECTION" and
                                       (c.get("repo"), c.get("file"), c.get("line"), (c.get("facts") or {}).get("rule")) in gk)]
    return keep_c, keep_f, len(gone)


def run_score(truth, tcat, pre, post):
    def items(cf):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "candidates.json").write_text(json.dumps(cf[0]), encoding="utf-8")
            (Path(td) / "findings.json").write_text(json.dumps(cf[1]), encoding="utf-8")
            its = ac_items(Path(td))
        return [i for i in its if i["kcat"] in REL.get(tcat.get(i["cve"], "A"), REL["A"])]
    res = score(truth, items(pre), items(post))
    tp = {r["cve"] for r in res["rows"] if r["tp_strict"]}
    still = {r["cve"] for r in res["rows"] if r.get("post_strict")}
    return tp, still


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--truth", default=str(Path(__file__).resolve().parent / "cve2" / "truth.json"))
    ap.add_argument("--pre", required=True)
    ap.add_argument("--post", required=True)
    ap.add_argument("--rules", default="")
    ap.add_argument("--verdict", default="", help="이 판정인 것만 버린다 (예: NO_CALLER). 비우면 source_confirmed=False 전부")
    ap.add_argument("--scan", action="store_true", help="외부입력 미확인 건이 많은 규칙을 하나씩 가정해 본다")
    ap.add_argument("--min", type=int, default=40)
    a = ap.parse_args()
    truth = json.loads(Path(a.truth).read_text(encoding="utf-8"))
    tcat = {t["cve"]: t.get("cat") or "A" for t in truth}
    pre, post = load(Path(a.pre)), load(Path(a.post))
    base_tp, base_still = run_score(truth, tcat, pre, post)
    print(f"기준: STRICT {len(base_tp)} / post 잔존 {len(base_still)} / findings {len(pre[1])} / candidates {len(pre[0])}")

    def pred(rules):
        def drop(f):
            s = f.get("sink") or {}
            if s.get("rule") not in rules:
                return False
            if a.verdict:
                return f.get("verdict") == a.verdict
            return not f.get("source_confirmed")
        return drop

    def one(rules, label):
        p2 = filtered(*pre, pred(rules))
        q2 = filtered(*post, pred(rules))
        tp, still = run_score(truth, tcat, p2[:2], q2[:2])
        lost = sorted(base_tp - tp)
        print(f"{label:28} findings −{p2[2]:5}  STRICT {len(tp)} (잃음 {len(lost)}{': ' + ' '.join(lost) if lost else ''})"
              f"  post 잔존 {len(still)} ({len(still) - len(base_still):+d})")

    if a.scan:
        cnt = collections.Counter()
        for f in pre[1]:
            if (a.verdict and f.get("verdict") == a.verdict) or (not a.verdict and not f.get("source_confirmed")):
                cnt[(f.get("sink") or {}).get("rule")] += 1
        for r, n in cnt.most_common(30):
            if n < a.min:
                break
            one({r}, r)
    if a.rules:
        rs = {x.strip() for x in a.rules.split(",") if x.strip()}
        one(rs, "지정한 규칙 전체")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
