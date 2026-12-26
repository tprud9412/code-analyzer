"""값을 확인한 자리를 제대로 가리는가.

  if (!ALLOWED.includes(q)) return;  exec(q)          목록에 있는 것만 지나간다
  exec(q);  if (!ALLOWED.includes(q)) return           이미 쓴 뒤의 확인은 막지 못한다
  if (!/^[a-z]+/.test(q)) return;  exec(q)             앞부분만 보는 정규식은 막지 못한다
  if (!isValidUrl(u)) return;  axios.get(u)            주소 꼴만 보는 함수는 어느 서버로 갈지를 정하지 않는다
  if (name.includes("/")) return;  open(name)         리눅스에서는 막히고 윈도우에서는 ..\\ 로 지나간다

9개 언어의 조건문 · 갈래 · 도우미 함수 · 던지는 확인 · 참거짓을 담아 둔 이름 · 도우미가 돌려주는 값을 표본으로 둔다.

  python tests/checks_test.py
"""
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
from checks_samples import SRC  # noqa: E402
from marked import check  # noqa: E402

# 알면서 둔 것 → 이유
KNOWN = {
    ("more_js", "mw"): "확인이 앞에 끼운 미들웨어에 있다",
    ("more_py", "deco"): "확인이 데코레이터에 있다",
    ("back_go", "later"): "돌려받은 함수를 그 자리에서 부른다: make(q)()",
    ("back_go", "fill"): "받은 자리에 값을 써 주는 함수: fill(&s, q)",
    ("back_cs", "Out"): "out 인자로 돌려준다",
    ("back_cs", "Outbool"): "out 인자로 돌려준다",
}


def main() -> int:
    bad, want, known = check(SRC, "ca_checks_", KNOWN)
    for x in bad:
        print("틀림", x)
    n = {k: sum(w == k for w, _ in want.values()) for k in ("RUN", "SOFT", "NOT")}
    print(f"확인을 거치지 않은 값이 닿는 줄 {n['RUN']}곳 · 빗금만 막은 줄 {n['SOFT']}곳 · 확인한 값만 닿는 줄 {n['NOT']}곳 (알면서 둔 것 {known}), 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
