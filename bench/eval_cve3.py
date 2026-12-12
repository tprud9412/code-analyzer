"""cve3(유형 확장 검증 세트) 채점: eval_cve2 의 채점 로직을 그대로 쓰고 인정 범주만 넓힌다.

usage: python eval_cve3.py --truth <cve3/truth.json> --pre <pre 출력> --post <post 출력> [--json out.json]

cve2 는 정답표 cat 이 A/B/C 뿐이라 REL 도 그 셋만 있다. cve3 는 경로 조작·SSRF·XSS·역직렬화·코드 실행·SQLi·XXE/리다이렉트를
더하므로 유형별 인정 범주를 추가한다. (cve2 점수의 연속성을 위해 eval_cve2 자체는 건드리지 않는다.)
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))      # -I 로 실행해도 옆 모듈을 찾도록

import eval_cve2 as E  # noqa: E402

E.AC_INJ_CATS = set(E.AC_INJ_CATS) | {"PATH", "LFI", "DESER", "XXE", "REDIRECT", "REFLECT", "DOS", "MEMORY", "FORMAT"}
E.REL = {**E.REL,
         "D": {"PATH", "LFI", "REQ_PATH"},
         "E": {"SSRF"},
         "F": {"XSS"},
         "G": {"DESER", "CODE"},
         "H": {"CMDI", "CODE", "SSTI", "REFLECT", "DESER"},
         "I": {"SQLI", "NOSQLI"},
         "J": {"XXE", "REDIRECT", "SSRF", "PATH", "LFI"},
         # cve7 (C/C++): K 버퍼 넘침 · L 정수 넘침 · M 해제 후 사용/이중 해제 · N 형식 문자열 · O NULL 역참조
         "K": {"MEMORY"}, "L": {"MEMORY", "DOS"}, "M": {"MEMORY"}, "N": {"FORMAT"}, "O": {"MEMORY"}}

_base_items = E.ac_items


def _items_with_templates(out_dir):
    """템플릿 스캔 후보(type TEMPLATE: Blade {!! !!}, Twig |raw …)도 센다. eval_cve2 는 접근통제·인젝션 후보만 모으는데,
    XSS 권고의 수정 지점이 템플릿 파일이면 그 줄의 템플릿 후보가 곧 탐지다 (cve4 77515). 중복 제거는 원 함수가 이미 했으므로
    같은 위치(파일·줄·범주)가 이미 있으면 더하지 않는다."""
    items = _base_items(out_dir)
    seen = {(i["cve"], i["file"], tuple(i["lines"]), i["kcat"]) for i in items}
    for c in E.load_json(Path(out_dir) / "candidates.json", []):
        if c.get("type") != "TEMPLATE" or not c.get("cat"):
            continue
        cve = E.cve_of(c.get("repo", ""), c.get("file", ""))
        if not cve:
            continue
        it = {"src": "candidate", "type": "TEMPLATE", "sub": "TEMPLATE:" + c["cat"], "kcat": c["cat"], "cve": cve,
              "file": E.strip_repo_prefix(c.get("repo", ""), c.get("file", "")), "lines": [int(c.get("line") or 0)],
              "fn": c.get("fn") or "", "priority": c.get("priority"), "baseline": False, "route": "", "flags": []}
        k = (it["cve"], it["file"], tuple(it["lines"]), it["kcat"])
        if k not in seen:
            seen.add(k)
            items.append(it)
    return items


E.ac_items = _items_with_templates

if __name__ == "__main__":
    E.main()
