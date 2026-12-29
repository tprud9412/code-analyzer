"""해석률 리포트: 정적 해석이 실제 코드에서 얼마나 연결됐는지 숫자로 보여준다.

호출 하나를 다음 중 하나로 분류한다.
  resolved_high / resolved_medium / resolved_low : 연결됨 (신뢰도별)
  unresolved   : 프로젝트 안에 같은 이름의 함수가 있는데 연결 못 함  ← 해석 실패 (분모에 포함)
  common       : get/save/find 같은 흔한 이름이라 수신자 타입 없이는 연결 안 함 (실패 가능성 있음, 별도 표시)
  external     : 외부 라이브러리/프레임워크 호출로 판단 (String, List, axios …) → 분모에서 제외

해석률 = resolved / (resolved + unresolved)
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

EXTERNAL_HOW = {"typed_external", "import_external", "constructor", "lombok"}
HOW_LABEL = {
    "same_class": "같은 클래스", "typed": "선언 타입", "import_type": "import 타입", "chain_return": "체인 반환 타입",
    "assign_return": "대입 반환 타입", "field_chain": "필드 체인", "static_class": "정적 클래스",
    "import_module": "모듈 별칭", "same_file": "같은 파일", "import": "import", "static_import": "static import",
    "name_unique": "이름 유일", "name_multi": "이름 후보 다수", "library_name": "라이브러리 이름", "inline": "콜백",
    "include": "include",
}


def compute(g, findings: list[dict]) -> dict:
    from .graph import COMMON_NAMES
    project_names = {n for (_, n) in g.by_name.keys()}
    best_conf: dict[int, str] = {}
    rank = {"high": 3, "medium": 2, "low": 1}
    for e in g.edges:
        i = e.get("call_idx")
        if i is not None and e["type"] == "call":
            c = e.get("confidence", "low")
            if rank.get(c, 0) > rank.get(best_conf.get(i, ""), 0):
                best_conf[i] = c
    per = defaultdict(lambda: Counter())
    how_cnt = defaultdict(lambda: Counter())
    miss = defaultdict(Counter)
    lang_of_repo = defaultdict(Counter)
    for idx, call in enumerate(g.calls):
        if call["kind"] in ("inline", "output", "shell"):
            continue
        fn = g.funcs.get(call["caller"])
        if fn is None:
            continue
        key = (fn["repo"], fn["lang"])
        lang_of_repo[fn["repo"]][fn["lang"]] += 1
        how = g.call_how[idx] if idx < len(g.call_how) else ""
        if idx in best_conf:
            per[key]["resolved_" + best_conf[idx]] += 1
            how_cnt[key][how or "?"] += 1
        elif how in EXTERNAL_HOW:
            per[key]["external"] += 1
        elif call["name"] in project_names:
            if call["name"] in COMMON_NAMES:
                per[key]["common"] += 1
            else:
                per[key]["unresolved"] += 1
                miss[fn["repo"]][call["name"]] += 1
        else:
            per[key]["external"] += 1

    def summarize(c: Counter) -> dict:
        res = c["resolved_high"] + c["resolved_medium"] + c["resolved_low"]
        denom = res + c["unresolved"]
        return {"resolved": res, "high": c["resolved_high"], "medium": c["resolved_medium"], "low": c["resolved_low"],
                "unresolved": c["unresolved"], "common": c["common"], "external": c["external"],
                "rate": round(res / denom * 100, 1) if denom else None,
                "high_rate": round(c["resolved_high"] / denom * 100, 1) if denom else None}

    rows = []
    by_repo = defaultdict(Counter)
    by_lang = defaultdict(Counter)
    for (repo, lang), c in per.items():
        by_repo[repo].update(c)
        by_lang[lang].update(c)
    nf = defaultdict(Counter)
    for f in findings:
        nf[f["sink"]["repo"]][f["verdict"]] += 1
    for repo, c in by_repo.items():
        s = summarize(c)
        tot_f = sum(nf[repo].values())
        rows.append({"repo": repo, "lang": lang_of_repo[repo].most_common(1)[0][0] if lang_of_repo[repo] else "",
                     **s, "how": dict(sum((how_cnt[(repo, l)] for l in lang_of_repo[repo]), Counter())),
                     "findings": tot_f, "no_caller": nf[repo].get("NO_CALLER", 0),
                     "no_caller_rate": round(nf[repo].get("NO_CALLER", 0) / tot_f * 100, 1) if tot_f else None,
                     "top_missing": [{"name": n, "count": k} for n, k in miss[repo].most_common(8)]})
    rows.sort(key=lambda r: (r["rate"] if r["rate"] is not None else 101, -r["unresolved"]))
    total = summarize(sum(by_repo.values(), Counter()))
    langs = {lang: summarize(c) for lang, c in by_lang.items()}
    how_total = Counter()
    for c in how_cnt.values():
        how_total.update(c)
    return {"total": total, "languages": langs, "repos": rows,
            "how": {HOW_LABEL.get(k, k): v for k, v in how_total.most_common()}}


def write(cov: dict, out_dir: Path) -> None:
    (out_dir / "coverage.json").write_text(json.dumps(cov, ensure_ascii=False, indent=1), encoding="utf-8")
    with open(out_dir / "coverage.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "lang", "rate%", "high%", "resolved", "high", "medium", "low", "unresolved", "common",
                    "external", "findings", "no_caller", "no_caller%", "top_missing"])
        for r in cov["repos"]:
            w.writerow([r["repo"], r["lang"], r["rate"], r["high_rate"], r["resolved"], r["high"], r["medium"], r["low"],
                        r["unresolved"], r["common"], r["external"], r["findings"], r["no_caller"], r["no_caller_rate"],
                        " ".join(f"{m['name']}({m['count']})" for m in r["top_missing"])])


def print_summary(cov: dict) -> None:
    t = cov["total"]
    print(f"[coverage] 내부 호출 해석률 {t['rate']}% (high {t['high_rate']}%) — 연결 {t['resolved']:,} / "
          f"미해석 {t['unresolved']:,} / 흔한이름 미해석 {t['common']:,} / 외부 {t['external']:,}")
    for lang, s in sorted(cov["languages"].items()):
        print(f"[coverage]   {lang:11} {s['rate']}% (high {s['high_rate']}%)  연결 {s['resolved']:,} 미해석 {s['unresolved']:,}")
    worst = [r for r in cov["repos"] if r["rate"] is not None and r["rate"] < 90][:5]
    if worst:
        print("[coverage]   해석률 낮은 레포: " + ", ".join(f"{r['repo']}({r['rate']}%)" for r in worst))
