"""C/C++ 함수 범위와 메모리 모양 (skills/find_memory.py), 형식 문자열로 만든 HTML (skills/find_sinks.py)."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills"))
import find_memory as FM  # noqa: E402
import find_sinks as FS  # noqa: E402
import review_pack as RP  # noqa: E402

C = r'''#include <x.h>
#define WRAP(a) do { \
    a; } while (0)
static int table[] = { 1, 2 };
static int
split_ret (int a,
           char *b)
{
  if (a) { b[0] = '}'; }
  return a;
}
char *grow(size_t n, const char *src, size_t len) {
    char *p = malloc(n * sizeof(int) + 1);
    memcpy(p, src, len);
    return p;
}
int fixed(char *d, const char *s) {
    char *p = malloc(sizeof(struct x) * 4);
    memcpy(d, s, sizeof(d));
    memcpy(d, s, MAX_LEN);
    return 0;
}
void rel(struct s *o) {
    free(o->a);
    o->a = NULL;
    free(o->b);
}
#ifdef A
int branchy(int x) {
#else
int branchy(int x, int y) {
#endif
    while (x--) { *out++ = *in++; }
    return 0;
}
int last(void) { return 1; }
'''
CPP = "namespace n {\nclass K {\n  int get() const { return 1; }\n};\nvoid K::fill(int c)\n{\n  buf = new char[c * 4];\n}\n}\n"
PHP = """<?php
function a($t, $u) {
  $x = sprintf('<a href="%s">%s</a>', $u, $t);
  $safe = htmlspecialchars($t);
  $y = sprintf('<b>%s</b>', $safe);
  $z = sprintf('<b>%d</b>', $t);
  $w = sprintf('%s < %s', $t, $u);
  $o->writeln(sprintf('<info>%s done</info>', $t));
  $v = sprintf('<b>%s</b>', esc_html($t));
}
"""


def main() -> int:
    bad = []

    def ck(name, ok, info=""):
        if not ok:
            bad.append(f"{name}: {info}")

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "a.c").write_text(C, encoding="utf-8")
        (root / "k.cc").write_text(CPP, encoding="utf-8")
        (root / "h.php").write_text(PHP, encoding="utf-8")
        src = RP.Src(root)
        sp = {nm: (s, e) for s, e, nm in src.spans("a.c")}
        ck("반환형이 윗줄·인자 여러 줄", sp.get("split_ret") == (5, 11), sp)
        ck("전처리 분기 뒤에도 다음 함수를 찾음", "last" in sp and "branchy" in sp, sp)
        ck("배열·매크로는 함수가 아님", not {"table", "WRAP"} & set(sp), sp)
        names = [x[2] for x in src.spans("k.cc")]
        ck("C++ 이름공간·클래스 안", names == ["get", "K::fill"], names)
        got = {r["name"]: {k for _, k in r["signals"]} for r in FM.scan(src, ["a.c", "k.cc"], 1)}
        ck("변수 크기 할당·복사", got.get("grow") == {"ALLOC", "COPY"}, got)
        ck("상수 크기는 아님", "fixed" not in got, got)
        ck("비우지 않은 필드 해제", got.get("rel") == {"FREE"}, got)
        ck("반복문 쓰기", "WRITE" in got.get("branchy", ()), got)
        ck("new 배열", got.get("K::fill") == {"ALLOC"}, got)
        rel = [ln for ln, k in next(r for r in FM.scan(src, ["a.c"], 1) if r["name"] == "rel")["signals"]]
        ck("해제 자리는 비우지 않은 쪽만", rel == [26], rel)
        html = {r["line"] for r in FS.scan(root) if r["cat"] == "HTML"}
        ck("형식 문자열 HTML", html == {3}, html)
    if bad:
        print("FAIL find_memory")
        for b in bad:
            print("  -", b)
        return 1
    print("OK find_memory (C 범위 4, 메모리 모양 6, HTML 형식 문자열 5)")
    return 0


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):
        _s.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
