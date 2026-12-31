"""검사 하나가 돌지 않아 여러 주소가 한꺼번에 열렸을 때 대표 몇 곳만 앞에 두는가.

실행: python tests/same_cause_test.py   (외부 접속 없음)"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code.logic import same_cause  # noqa: E402


def cand(n: int, score: int, line: int, kind: str = "gate-off:method-security-off") -> dict:
    return {"type": "AUTHZ", "key": f"k{n:02}", "title": f"DELETE /a/{n} — 인가 검토", "score": score, "priority": "P1", "flags": [], "evidence": [{"kind": kind, "repo": "r", "file": "Sec.java", "line": line}]}


def main() -> int:
    many = [cand(i, 12 if i < 3 else 11, 10) for i in range(9)]
    few = [cand(20 + i, 12, 30) for i in range(5)]
    other = [cand(40 + i, 12, 50, "auth:annotation") for i in range(9)] + [{"type": "RACE", "key": "x", "title": "x", "score": 9, "priority": "P2", "flags": [], "evidence": []}]
    none = [cand(60 + i, 12, 70 + i, "auth:no-auth-mechanism") for i in range(7)]            # 로그인을 보는 장치가 아예 없는 서비스: 줄은 저마다 달라도 까닭은 하나다
    for c in none:
        c["evidence"][0]["detail"] = "이 서비스(api)에서 인증 장치를 찾지 못함"
    held = [cand(80 + i, 12, 90, "ajar") for i in range(6)]                                  # 여럿이 함께 쓰는 확인 함수에 길이 남았다: 주소마다 위험은 그대로다
    same_cause(many + few + other + none + held)
    ps = [c["priority"] for c in sorted(many, key=lambda c: c["key"])]
    bad = [w for w, ok in (("앞의 다섯은 그대로", ps[:5] == ["P1"] * 5), ("나머지는 뒤로", ps[5:] == ["P2"] * 4), ("다섯 개까지는 줄이지 않는다", all(c["priority"] == "P1" and not c["flags"] for c in few)),
                           ("돌지 않는 검사가 아니면 상관없다", all(not c["flags"] for c in other)), ("모두 몇 개인지 적는다", all("9개" in c["flags"][0] for c in many)),
                           ("로그인 장치가 없는 서비스도 대표만 앞에", [c["priority"] for c in none] == ["P1"] * 5 + ["P2"] * 2 and all("7개" in c["flags"][0] for c in none)),
                           ("함께 쓰는 확인 함수에 길이 남으면 차례는 두고 개수만 적는다", all(c["priority"] == "P1" and c["score"] == 12 and len(c["flags"]) == 1 and "6개" in c["flags"][0] for c in held)),
                           ("뒤로 간 것에는 대표를 적는다", all("DELETE /a/0" in c["flags"][0] for c in many if c["priority"] == "P2"))) if not ok]
    print("같은 까닭 묶기:", "모두 맞음" if not bad else "틀림 " + " · ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
