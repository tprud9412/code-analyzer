"""검증 함수 묶음을 본문 모양으로 거르는 규칙 (skills/review_pack.validator_shape)."""
import sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills"))
import review_pack as RP

SRC = '''def is_enabled(self):
    return self._enabled


def is_valid_level(level):
    n = int(level)
    m = n + 1
    return m > 3


def check_origin(origin):
    return other_check(origin)


def is_safe_url(url):
    return url.startswith("/")


def is_allowed(user):
    return True


def is_valid_location(location):
    host = parse(location).host
    if host in BLOCKED:
        return False
    return True
'''
WANT = {"is_enabled": "받는 값", "is_valid_level": "본문에", "check_origin": "", "is_safe_url": "", "is_allowed": "", "is_valid_location": ""}


def main():
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "m.py").write_text(SRC, encoding="utf-8")
        src = RP.Src(Path(d))
        for i, l in enumerate(SRC.split("\n"), 1):
            if l.startswith("def "):
                nm = l[4:l.index("(")]
                why, stub = RP.validator_shape(src, "m.py", i)
                assert why.startswith(WANT[nm]) and bool(why) == bool(WANT[nm]), (nm, why)
                assert stub == (nm == "is_allowed"), (nm, stub)
    for f, want in (("a/x_test.go", True), ("src/a.test.ts", True), ("t/FooTest.java", True), ("t/test_x.py", True), ("spec/a_spec.rb", True),
                    ("src/core/test-suggester.ts", False), ("lib/proxyTest.js", False), ("p/design_spec.py", False), ("app/Contest.java", False)):
        assert RP.is_test_code(f) == want, f
    for cat, f, code, want in (
            ("SSRF", "a.go", "err := k8sClient.Get(ctx, types.NamespacedName{Name: n}, obj)", True),
            ("SSRF", "a.go", "err := c.Get(context.Background(), key, u)", True),
            ("SSRF", "a.go", "resp, err := http.Get(endpoint)", False),
            ("SSRF", "a.go", "resp, err := client.Post(url, ct, body)", False),
            ("SSRF", "a.py", "r = client.Get(ctx, url)", False),
            ("CODE", "a.js", "await new Promise((r) => setTimeout(r, 400));", True),
            ("CODE", "a.js", "setInterval(ping, 1000)", True),
            ("CODE", "a.js", "setTimeout('run(' + x + ')', 0)", False),
            ("CODE", "a.js", "setTimeout(`go(${x})`, 0)", False),
            ("CODE", "a.js", "eval(x)", False)):
        assert bool(RP.not_a_sink(cat, f, code)) == want, code
    print(f"OK validator_shape ({len(WANT)}건)")


if __name__ == "__main__":
    main()
