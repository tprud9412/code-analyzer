"""담은 값이 어느 줄까지 닿는가.

  if (m) d = req.query.q; else d = "v";  exec(d)               한 갈래에서 담은 것도 닿는다
  d = req.query.q; if (m) d = "a"; else d = "b"; exec(d)       모든 갈래가 덮었으면 닿지 않는다
  for (…) { if (x) { d = req.query.q; break } d = "v" }        break 로 빠져나오면 덮이지 않는다
  const o = req.body; if (!o.cmd) o.cmd = "ls"; exec(o.cmd)    비었을 때만 채운 칸에는 보낸 값도 남아 있다
  let d = "x"; { let d = req.query.q } exec(d)                 블록 안의 같은 이름은 다른 것이다

8개 언어의 if · switch · try · 반복문 · break · continue · 칸 · 이어 붙이기를 표본으로 둔다.

  python tests/reach_test.py
"""
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
from marked import check  # noqa: E402
from reach_samples import SRC  # noqa: E402


def main() -> int:
    bad, want, _known = check(SRC, "ca_reach_")
    for x in bad:
        print("틀림", x)
    n = sum(w == "RUN" for w, _ in want.values())
    print(f"보낸 값이 닿는 줄 {n}곳 · 덮어써서 닿지 않는 줄 {len(want) - n}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
