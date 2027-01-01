"""ReDoS 판정기 검증 벡터 (실제 CVE 패치 전/후 정규식 + 교과서 예시)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code.redos import analyze, extract_php, wander  # noqa: E402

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

# 이 꼴에 통째로 맞는 글이 할 수 있는 일: 위 폴더로(UP) · / 로 시작(ROOT) · 점으로 시작(DOT) · 콜론(COLON)
WAYS = [
    (r"^[\w-]+(/[\w-]+)*\.json$", set()),
    (r"^@?[a-z0-9-]+(/[a-z0-9-]+)?$", set()),
    (r"^[a-z]+(\.[a-z]+)*$", set()),
    (r"^[\w./-]+$", {"UP", "ROOT", "DOT"}),
    (r"^\.\./x$", {"UP", "DOT"}),
    (r"^https?://x$", {"COLON"}),
    (r"(a)\1", None),
]

# PHP 는 정규식을 문자열로 적는다: 구분 기호 · 플래그를 떼고, 역슬래시를 살려 읽는다. None: 이 읽기로는 말하지 않는다
PHP = [
    (r"""'/^[a-z0-9\_\-\.\/]+$/i'""", "SAFE"),
    (r"""'/^([0-9]+\.[0-9]+\.[0-9]+|patch)$/'""", "SAFE"),
    (r"""'#^\w+(\.\w+)*$#'""", "SAFE"),
    (r"""'/\A\d+(\.\d+)?\z/'""", "SAFE"),
    (r"""'/(.*)_path$/A'""", "SAFE"),
    (r"""'/(.*)_path$/'""", "POLY"),
    (r"""'/^[\p{L}\x{300}]+$/u'""", "SAFE"),
    (r"""'/^(\p{L}+)+$/u'""", "EXP"),
    (r"""'/^([^\]]+)(?:\[(.+)\])+$/'""", "EXP"),
    (r"""'(^(a|a)*$)iu'""", "EXP"),
    (r"""'/\s+$/'""", "POLY"),
    (r'''"/^\\d+$/"''', "SAFE"),
    (r'''"/(a+)+\$/"''', "EXP"),
    (r'''"/^$name+$/"''', None),                    # 값을 끼웠다
    (r"""'/^' . $name . '+$/'""", None),              # 이어 붙였다
    (r"""'/^([^ ()]++|[(][^ )]+[)])++$/'""", None),   # 되돌아가지 않는 반복
    (r"""'/^(?>a+)+$/'""", None),
    (r"""'/^[[:space:]]+$/'""", "SAFE"),                # POSIX 묶음은 같은 뜻의 글자 묶음으로 읽는다
    (r"""'/^DELIMITER[[:space:]]*([^[:space:]]+)$/i'""", "SAFE"),
    (r"""'%^((?:[[:alpha:]]:[/]|[[:print:]]{2,}:[/]{2})?)((.*))$%u'""", "POLY"),
    (r"""'/^[[:^alpha:]]+$/'""", None),               # 뒤집은 POSIX 묶음
    (r"""'~^(\{+)(.*)(}+)$~'""", "POLY"),             # 글자 } 뒤의 + 는 보통 반복이다
    (r"""'/^a{2}+b$/'""", None),                      # 횟수 뒤의 + 는 되돌아가지 않는 반복
    (r"""'(a+)+ of them'""", None),                   # 구분 기호 뒤가 플래그가 아니다
]

bad = 0
for text, want in PHP:
    got = extract_php(text)
    if (got := analyze(*got[0])["kind"] if got else None) != want:
        bad += 1
        print("틀림", text, got, "바란 것", want)
for pat, want in WAYS:
    if (got := wander(pat)) != want:
        bad += 1
        print("틀림", pat, got, "바란 것", want)
for pat, fl, want in CASES:
    got = analyze(pat, fl)
    ok = got["kind"] == want
    bad += not ok
    if not ok or "-v" in sys.argv:
        print(("OK  " if ok else "FAIL"), want, got["kind"], pat, {k: v for k, v in got.items() if k != "kind"})
print(f"redos {len(CASES) - bad}/{len(CASES)}")
sys.exit(1 if bad else 0)
