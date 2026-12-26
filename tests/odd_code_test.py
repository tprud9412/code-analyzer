"""적다 만 코드 때문에 파일이 통째로 빠지지 않는가.

`router.HandleFunc()` 처럼 인자가 빠진 부르기 하나에 읽는 쪽이 멈추면 그 파일의 주소와 후보가 모두 사라지는데, 결과만 봐서는 알 수 없다.
다른 시험의 표본을 가져와 인자를 비우고 · 앞의 것을 빼고 · 하나만 남기고 · 파일을 중간에서 끊은 뒤 한꺼번에 분석한다.
  · 건너뛴 파일이나 일부만 읽은 파일이 없어야 한다
  · 어느 단계도 실패해 '건너뜀' 을 적지 않아야 한다

  python tests/odd_code_test.py
"""
from __future__ import annotations

import json
import random
import subprocess
import sys

import ask_samples
import door_samples
import flow_samples
import pay_samples
import tmpdir

ROOT = tmpdir.Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
CODE = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".py", ".java", ".kt", ".go", ".php", ".rb", ".cs")
KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "def", "func", "fun", "return", "match", "foreach", "using", "lock", "fixed", "elseif", "with", "class", "record"}


def calls(text: str) -> list:
    """안에 다른 괄호가 없는 부르기의 인자 자리 [(시작, 끝)]"""
    out, stack = [], []
    for i, ch in enumerate(text):
        if ch == "(":
            j = i
            while j and (text[j - 1].isalnum() or text[j - 1] == "_"):
                j -= 1
            name = text[j:i]
            stack.append((i, bool(name) and name not in KEYWORDS and not text[:j].rstrip().endswith(("def", "func", "fun", "function", "class", "record", "new")), len(out)))
        elif ch == ")" and stack:
            at, ok, before = stack.pop()
            if ok and len(out) == before and "\n" not in text[at:i]:
                out.append((at + 1, i))
        elif ch == "\n" and len(stack) > 40:
            stack.clear()
    return out


def cut(text: str, how: str, rnd: random.Random) -> str:
    if how.startswith("tail"):                               # 저장하다 만 파일
        return text[:rnd.randrange(len(text) // 3, len(text))] if len(text) > 60 else text
    out, last = [], 0
    for a, b in calls(text):
        inner = text[a:b]
        parts = inner.split(",") if not any(q in inner for q in "[{") else [inner]
        new = "" if how == "none" else ",".join(parts[1:]) if how == "rest" else parts[0]
        out += [text[last:a], new]
        last = b
    return "".join(out) + text[last:]


def main() -> int:
    rnd, n, bad = random.Random(7), 0, []
    with tmpdir.folder("ca_odd_") as td:
        td = tmpdir.Path(td)
        for part, src in (("ask", ask_samples.SRC), ("door", door_samples.SRC), ("flow", flow_samples.SRC), ("pay", pay_samples.SRC)):
            for repo, files in src.items():
                for how in ("none", "rest", "first", "tail", "tail2"):
                    for rel, text in files.items():
                        code = rel.endswith(CODE)
                        n += code
                        p = td / "src" / f"{part}_{repo}_{how}" / rel
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_text(cut(text, how, rnd) if code else text, encoding="utf-8", newline="\n")
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "3"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        said = r.stdout + r.stderr
        bad += [x.strip()[:300] for x in said.split("\n") if any(w in x for w in ("Traceback", "건너뜀:", "판정을 돕는 함수가", "일부만 읽은", "Error:"))]
        if r.returncode:
            print(said[-3000:])
            return 1
        blind = json.loads((td / "o" / "blindspots.json").read_text(encoding="utf-8"))
        bad += [f"건너뛴 파일 {repo}: {x['skipped']}" for repo, x in (blind.get("repos") or {}).items() if x.get("skipped")]
    print("\n".join(bad[:40]))
    print(f"적다 만 파일 {n}개, 못 읽거나 실패한 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
