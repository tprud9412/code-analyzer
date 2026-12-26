"""콜백과 변수에 담은 함수를 지나는 값을 끝까지 잇는가 (analyzer/code/fnvars.py · callbacks.py).

  go func() { exec(r.cmd) }()                       안쪽 함수도 바깥 함수의 것이고, 그 안의 r · this 는 바깥 메서드의 객체다
  run := func(c string) { … }; run(q)               변수에 담은 함수를 부르면 q 가 c 로 간다. two("ls") 의 것은 고정값이다
  readBody(req, (body) => exec(body))               body 는 readBody 안에서 cb( … ) 에 적은 값이다
  each(q, log); each("ls", run)                     같은 함수에 넘긴 콜백이라도 서로의 값이 섞이지 않는다
  run(config.name); run(req.query.cmd)              출처를 모르는 부르기가 앞에 있어도 뒤의 것을 놓치지 않는다

  python tests/callbacks_test.py
"""
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
from callbacks_samples import SRC  # noqa: E402
from marked import check  # noqa: E402


def main() -> int:
    bad, want, _known = check(SRC, "ca_callbacks_")
    for x in bad:
        print("틀림", x)
    n = sum(w == "RUN" for w, _ in want.values())
    print(f"콜백으로 값이 닿는 줄 {n}곳 · 닿지 않는 줄 {len(want) - n}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
