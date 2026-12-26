"""객체 없이 담아 둔 값을 담은 자리와 꺼낸 자리로 잇는가 (PHP 의 정적 속성 · 전역 변수, analyzer/code/held.py).

  Box::$req = $_GET["q"];  …  system(Box::$req);                       같은 자리다
  function run($req) { $req = Box::$req; system($req); }               받은 인자는 덮였고, 담아 둔 값이 닿는다
  function go() { global $cmd; system($cmd); }                         불러들인 파일들이 나눠 쓰는 변수다
  class Other { static $req = "ls"; }  system(Other::$req);            이름만 같은 다른 자리다

  python tests/held_test.py
"""
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
from held_samples import SRC  # noqa: E402
from marked import check  # noqa: E402


def main() -> int:
    bad, want, _known = check(SRC, "ca_held_")
    for x in bad:
        print("틀림", x)
    n = sum(w == "RUN" for w, _ in want.values())
    print(f"담아 둔 값이 닿는 줄 {n}곳 · 닿지 않는 줄 {len(want) - n}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
