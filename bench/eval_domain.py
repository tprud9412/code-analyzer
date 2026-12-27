"""분야별 세트(웹3·결제, AI 서비스) 채점: eval_cve3 의 채점을 그대로 쓰고 인정 범주와 권고 번호만 넓힌다.

usage: python eval_domain.py --truth <세트/truth.json> --pre <pre 출력> [--post <post 출력>] [--json out.json] [--why]

  * CVE 번호가 없는 권고(GHSA-…)도 폴더 이름으로 알아본다.
  * 거래 규칙(P), 정보 노출(R), 자원 고갈(S), 약한 암호·서명(Q) 유형을 더했다. 경쟁 조건·남용 후보도 센다.
  * 맞은 것의 기준은 다른 CVE 세트와 같다: 고친 파일이면서 고친 함수 안 / 같은 이름 / 고친 줄 ±10줄, 그리고 유형이 맞는 것.
    유형이 맞아도 '왜 맞았는지'는 사람이 봐야 한다 → --why 는 맞은 후보의 근거를 함께 적는다.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))      # -I 로 실행해도 옆 모듈을 찾도록

import eval_cve2 as E  # noqa: E402
import eval_cve3 as E3  # noqa: E402

ID = r"(?:CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3})"
E.CVE_RE = re.compile(f"({ID})")
IN_REPO = re.compile(ID + r"/(.*)$")
# 어떤 유형에든 인정하지 않는 것: 진입점 전수 목록(baseline)은 원래 채점기가 strict 에서 뺀다
E.AC_INJ_CATS = set(E.AC_INJ_CATS) | {"LOG", "UPLOAD", "MASS_ASSIGN", "JNDI", "PAY", "CRYPTO", "SECRET", "PROMPT"}
MORE = {"ABUSE", "RACE", "PAY", "LLM", "CONTRACT", "GUARD"}             # 후보 유형이 곧 범주인 것
E.REL = {**E.REL,
         "A": {"AUTH", "TRUST", "AC", "CONFIG", "ABUSE", "PAY", "CRYPTO", "LLM", "CONTRACT", "GUARD"},
         "P": {"AC", "AUTH", "TRUST", "RACE", "ABUSE", "MASS_ASSIGN", "PAY", "CRYPTO", "CONFIG", "PROTO", "CMDI", "CODE", "DOS", "LLM", "CONTRACT", "GUARD"},
         "R": {"SECRET", "LOG", "CONFIG", "AC", "AUTH", "TRUST", "LLM"},
         "S": {"DOS", "ABUSE", "MEMORY"},
         "Q": {"CRYPTO", "AUTH", "TRUST", "CONFIG", "PAY", "CONTRACT"},
         "D": E.REL["D"] | {"UPLOAD"}, "H": E.REL["H"] | {"SQLI", "PROMPT", "LLM", "GUARD"}, "R2": set()}
_load = E.load_json


def load_json(p, default=None):
    """고치기 전 판에 고친 파일이 하나도 없는 권고(새 파일만 더한 뒤처리)는 맞힐 수 없으므로 뺀다"""
    got = _load(p, default)
    if Path(p).name != "truth.json" or not isinstance(got, list):
        return got
    out = [t for t in got if any(f.get("pre_exists", True) for f in t["files"])]
    if len(out) < len(got):
        print(f"고치기 전 판에 고친 파일이 없어 뺀 것 {len(got) - len(out)}건: {', '.join(t['cve'] for t in got if t not in out)}")
    return out


E.load_json = load_json
_items = E3._items_with_templates


def strip_prefix(repo: str, file: str) -> str:
    f = E.norm(file)
    m = IN_REPO.search(f)
    return m.group(1) if m else f


def items(out_dir):
    got = _items(out_dir)
    seen = {(i["cve"], i["file"], tuple(i["lines"]), i["kcat"]) for i in got}
    for c in E.load_json(Path(out_dir) / "candidates.json", []):
        if c.get("type") not in MORE and not (c.get("type") == "INJECTION" and c.get("cat") not in E.AC_INJ_CATS):
            continue
        cve = E.cve_of(c.get("repo", ""), c.get("file", ""))
        if not cve:
            continue
        ent = c.get("entry") or {}
        lines = {int(c.get("line") or 0)} | ({int(ent["line"])} if ent.get("line") and E.norm(ent.get("file", "")) == E.norm(c.get("file", "")) else set())
        # 폴더 이름의 앞글자만 보는 확인(guard/edge, CWE-22)은 경로 이탈로 센다
        kcat = {22: "PATH", 918: "SSRF"}.get(c.get("cwe"), "GUARD") if c["type"] == "GUARD" else c["type"] if c["type"] in MORE else c["cat"]
        it = {"src": "candidate", "type": c["type"], "sub": f"{c['type']}:{c['cat']}", "kcat": kcat, "cve": cve,
              "file": strip_prefix(c.get("repo", ""), c.get("file", "")), "lines": sorted(x for x in lines if x > 0), "fn": c.get("fn") or "",
              "priority": c.get("priority"), "baseline": False, "route": "", "flags": (c.get("flags") or [])[:4]}
        k = (it["cve"], it["file"], tuple(it["lines"]), it["kcat"])
        if k not in seen:
            seen.add(k)
            got.append(it)
    return got


E.strip_repo_prefix = strip_prefix
E.ac_items = items


def why(truth: list, pre: list, post: list | None) -> None:
    for t in truth:
        rel = E.REL.get(t.get("cat") or "A", E.REL["A"])
        for side, its in (("전", pre), ("후", post or [])):
            for it in its:
                if it["cve"] == t["cve"] and it["kcat"] in rel and not it["baseline"]:
                    h = next((h for tf in t["files"] if (h := E.hit(it, tf, "pre" if side == "전" else "post"))), None)
                    if h:
                        print(f"{side} {t['cve']:20} {t['cat']} {it['sub']:20} {it['priority'] or '':3} {it['file'][-60:]}:{it['lines'][0] if it['lines'] else 0} [{h}] {' / '.join(str(f) for f in it['flags'][:2])[:170]}")


if __name__ == "__main__":
    if "--why" in sys.argv:
        sys.argv.remove("--why")
        a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
        why(E.load_json(Path(a["--truth"]), []), items(Path(a["--pre"])), items(Path(a["--post"])) if "--post" in a else None)
    else:
        E.main()
