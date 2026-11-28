"""ReDoS 판정기 검증 벡터 (실제 CVE 패치 전/후 정규식 + 교과서 예시)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code.redos import analyze  # noqa: E402

CASES = [
    (r"^(?:\.?[a-zA-Z_][a-zA-Z_0-9]*)+$", "", "EXP"),                                   # protobuf CVE-2018-3738 pre
    (r"^(?:\.?[a-zA-Z_][a-zA-Z_0-9]*)(?:\.[a-zA-Z_][a-zA-Z_0-9]*)*$", "", "SAFE"),     # post
    (r"^(?:\.[a-zA-Z_][a-zA-Z_0-9]*)+$", "", "SAFE"),
    (r"^(?![eE])[0-9]*(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?$", "", "SAFE"),
    (r" *, *", "", "POLY"),                                                              # method-override CVE-2017-16136
    (r"(MSIE) (\d+)\.(\d+).*XBLWP7", "", "POLY"),                                        # useragent CVE-2017-16030
    (r"^0\.\d+E?\d+$", "", "POLY"),
    (r"(a+)+$", "", "EXP"),
    (r"(a|a)*$", "", "EXP"),
    (r"(a*)*b", "", "EXP"),
    (r"(\w+\s?)*$", "", "EXP"),
    (r"^(a+)+", "", "SAFE"),
    (r"a+", "", "SAFE"),
    (r"^\s+", "", "SAFE"),
    (r"^\s+|\s+$", "", "POLY"),
    (r"(a)\1+", "", "BAIL"),
    (r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", "i", "SAFE"),
    (r"^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$", "", "EXP"),
    (r"^\d{4}-\d{2}-\d{2}$", "", "SAFE"),
    (r"^(\d+)*$", "", "EXP"),
    (r"\s*,\s*", "", "POLY"),
    (r"^[\w.-]+$", "", "SAFE"),
    (r"<!--[\s\S]*?-->", "", "POLY"),          # 닫힘 없는 <!--<!--... 각 시작점마다 끝까지 스캔 → n^2
    (r"^(?:[a-z]+:)?//", "i", "SAFE"),
]

bad = 0
for pat, fl, want in CASES:
    got = analyze(pat, fl)
    ok = got["kind"] == want
    bad += not ok
    if not ok or "-v" in sys.argv:
        print(("OK  " if ok else "FAIL"), want, got["kind"], pat, {k: v for k, v in got.items() if k != "kind"})
print(f"redos {len(CASES) - bad}/{len(CASES)}")
sys.exit(1 if bad else 0)
