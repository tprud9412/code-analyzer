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

E.AC_INJ_CATS = set(E.AC_INJ_CATS) | {"PATH", "LFI", "DESER", "XXE", "REDIRECT", "REFLECT", "DOS"}
E.REL = {**E.REL,
         "D": {"PATH", "LFI", "REQ_PATH"},
         "E": {"SSRF"},
         "F": {"XSS"},
         "G": {"DESER", "CODE"},
         "H": {"CMDI", "CODE", "SSTI", "REFLECT", "DESER"},
         "I": {"SQLI", "NOSQLI"},
         "J": {"XXE", "REDIRECT", "SSRF", "PATH", "LFI"}}

if __name__ == "__main__":
    E.main()
