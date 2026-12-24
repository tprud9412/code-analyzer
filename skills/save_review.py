"""AI 분석 결과를 대시보드에 남긴다 — 검토 팩 없이 소스를 직접 읽고 분석했을 때 마지막에 한 번 부른다.

  python skills/save_review.py <결과.json | -> --src <소스 폴더> [--analysis <분석기 결과 폴더>] [--model 모델이름] [--name 제목] [--summary "한두 문장"]
  python skills/save_review.py <결과.json> --session <기록 id>        같은 기록에 이어서 더하기
  python skills/save_review.py --pack <팩 폴더>                       예전에 만든 팩을 등록 (answers_*.json 이 든 폴더)

팩(review_pack.py · feature_pack.py)으로 분석했으면 부를 필요가 없다. 팩 폴더에 답을 쓰면 대시보드가 알아서 읽는다.
분석기를 돌린 적이 없어도 된다. 본 것은 전부 적는다 — 문제가 없다고 본 것도 남아야 무엇을 봤는지 알 수 있다.

결과.json 은 배열 하나:
  [{"verdict": "FINDING", "file": "src/a.py", "line": 12, "category": "SQLI", "title": "주문 목록에서 다른 고객 주문까지 조회됨",
    "summary": "쉬운 말 두세 문장. 코드 위치·함수 이름은 넣지 않는다", "why": "자세한 설명 (막는 줄이 없음을 확인한 줄 번호)",
    "locations": [{"file": "src/a.py", "line": 12, "what": "값을 그대로 이어 붙이는 곳"}],
    "access": {"menu": "주문 관리 > 주문 목록", "url": "/order/list", "action": "정렬을 누른다"}, "request": "POST /api/orders HTTP/1.1\\nHost: {{HOST}}\\n…",
    "input": "통과하는 구체적 입력", "key": "분석기 후보면 그 key"}]
문제로 본 항목(TP · FINDING)은 summary 가 있어야 저장된다. 적는 법은 --rules
verdict: TP(분석기 후보가 진짜) · FINDING(새로 찾음) · FP · OK(문제없음) · UNSURE(더 봐야 함). file 은 소스 폴더 기준 경로.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main(a: list[str]) -> int:
    def opt(k, d=""):
        return a[a.index(k) + 1] if k in a and a.index(k) + 1 < len(a) else d
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if a[0] == "--rules":
        from analyzer.review.plain import RULES
        print(RULES)
        return 0
    from analyzer.review import sessions as S
    if "--pack" in a:
        pack = Path(opt("--pack"))
        if not pack.is_dir():
            print(f"폴더가 없다: {pack}")
            return 2
        ix = S._load(pack / "index.json") or {}
        sid = S.register("features" if ix.get("kinds") else "review", opt("--src") or ix.get("source") or "",
                         opt("--analysis") or ix.get("analysis") or "", pack, opt("--name"), opt("--model"))
        n = len(S._files(pack))
    else:
        try:
            text = sys.stdin.read() if a[0] == "-" else Path(a[0]).read_text(encoding="utf-8")
            rows = S._rows(S.parse(text))
        except (OSError, ValueError) as e:
            print(f"결과를 읽지 못했다: {e}")
            return 2
        bad = [i for i, r in enumerate(rows, 1) if not isinstance(r, dict) or str(r.get("verdict", "")).upper() not in S.VERDICT]
        if not rows or bad:
            print(f"verdict 가 없거나 모르는 값인 항목: {bad}" if bad else "항목이 없다")
            print("verdict 는 TP · FINDING · FP · OK · UNSURE 중 하나. 형식은 --help")
            return 2
        from analyzer.review import plain
        fix = [(i, p) for i, r in enumerate(rows, 1) if S.VERDICT[str(r["verdict"]).upper()] in S.BAD and (p := plain.problems(r))]
        if fix:
            print("저장하지 않았다. 아래 항목을 고쳐 다시 부른다:")
            for i, p in fix:
                print(f"  {i}번째: {' · '.join(p)}")
            print("\n" + plain.RULES)
            return 2
        sid = opt("--session")
        if not sid and not Path(opt("--src") or "?").is_dir():
            print("--src 에 소스 폴더를 적는다")
            return 2
        if sid and not (S.folder() / f"{sid}.json").exists():
            print(f"그런 기록이 없다: {sid}")
            return 2
        sid = S.register("" if sid else "direct", opt("--src"), opt("--analysis"), "", opt("--name"), opt("--model"), rows, opt("--summary"), sid)
        n = len(rows)
    if not sid:
        print("기록하지 않았다 (CA_NO_HISTORY=1 이거나 임시 폴더)")
        return 0
    print(f"기록 {sid} — {n}건. 대시보드 'AI 분석 기록' 에서 볼 수 있다. 이어서 더하려면 --session {sid}")
    return 0


if __name__ == "__main__":
    for _st in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main(sys.argv[1:]))
