"""스킬 모음집 색인 만들기 + 형식 검사.

  python skills/build_index.py          # types/*.md, gates/*.md → index.json, INDEX.md
  python skills/build_index.py --check  # 형식 오류가 있거나 색인이 원본과 다르면 실패 (테스트·커밋 전 확인용)
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import skilllib as L  # noqa: E402


def index_md(idx: dict) -> str:
    out = ["# 소스코드 정적 분석 스킬 모음 — 색인", "",
           "자동 생성 (`python skills/build_index.py`). 직접 고치지 말 것.", "",
           f"유형 {len(idx['types'])}개 · 인증 안내 {len(idx['gates'])}개 스택 · 섹션 {len(idx['sections'])}개", "",
           "| 유형 | 분류 | 섹션 |", "|---|---|---|"]
    for t in idx["types"]:
        out.append(f"| [{t['title']}]({t['file']}) | {', '.join(t['cats'])} | {len(t['sections'])} |")
    for t in idx["types"]:
        out += ["", f"## {t['title']}", ""]
        if t["summary"]:
            out += [t["summary"], ""]
        for sid in t["sections"]:
            s = idx["sections"][sid]
            out.append(f"- `{sid}` — {s['title']}  ({s['file']}:{s['line']})")
    out += ["", "# 요청이 지나는 문 — 스택별 인증·인가 안내", "", "검토 팩과 대시보드 AI 가 코드에 보이는 신호로 골라 검토할 코드 옆에 붙인다. 직접 찾아 읽어도 된다."]
    for t in idx["gates"]:
        out += ["", f"## {t['title']}", ""]
        for sid in t["sections"]:
            s = idx["sections"][sid]
            out.append(f"- `{sid}` — {s['title']}  ({s['file']}:{s['line']})")
    return "\n".join(out) + "\n"


def main() -> int:
    check = "--check" in sys.argv
    idx, errs = L.build()
    for e in errs:
        print("형식 오류:", e)
    if errs:
        return 1
    js = json.dumps(idx, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    md = index_md(idx)
    if check:
        same = L.INDEX.exists() and io.open(L.INDEX, encoding="utf-8").read() == js and \
            (L.ROOT / "INDEX.md").exists() and io.open(L.ROOT / "INDEX.md", encoding="utf-8").read() == md
        if not same:
            print("색인이 원본과 다름 — python skills/build_index.py 를 다시 실행할 것")
            return 1
        print(f"OK 스킬 모음집: 유형 {len(idx['types'])}개, 인증 안내 {len(idx['gates'])}개 스택, 섹션 {len(idx['sections'])}개")
        return 0
    io.open(L.INDEX, "w", encoding="utf-8", newline="\n").write(js)
    io.open(L.ROOT / "INDEX.md", "w", encoding="utf-8", newline="\n").write(md)
    print(f"색인 작성: 유형 {len(idx['types'])}개, 인증 안내 {len(idx['gates'])}개 스택, 섹션 {len(idx['sections'])}개 → index.json, INDEX.md")
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):                   # 콘솔이 cp949 여도 깨지지 않게
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
