"""PHP 의 include · require 가 가리키는 파일.

  include('home.php')                          이 파일의 폴더
  include('../../config.php')                  두 단계 위
  require_once dirname(__DIR__) . '/a.php'     한 단계 위
  require ROOT . "source/{$level}.php"         앞의 상수를 모른다: 끝이 맞는 파일 모두

PHP 는 이름만 적은 파일을 include_path · 부른 파일의 폴더 · 지금 폴더에서 찾는다. include_path 는 코드만 보고 알 수 없으므로,
이 파일의 폴더에 맞는 것이 있으면 그것만, 없으면 끝이 맞는 파일 모두로 본다. __DIR__ 로 적은 것은 그 자리에 없으면 없는 것이다."""
from __future__ import annotations

_ANY = "\0"                                                   # 모르는 조각
_HERE = ("__DIR__", "plugin_dir_path(__FILE__)")
_SEP = ("DIRECTORY_SEPARATOR", "DS", "\\DIRECTORY_SEPARATOR")


def _cut(t: str) -> list:
    """따옴표와 괄호 밖의 점에서 자른 조각들: ROOT . 'a.php' → [ROOT, 'a.php']"""
    out, at, i, q, deep = [], 0, 0, "", 0
    while i < len(t):
        ch = t[i]
        if q:
            if ch == "\\":
                i += 1
            elif ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch in "([{":
            deep += 1
        elif ch in ")]}":
            deep -= 1
        elif not deep and ch == ".":
            out.append(t[at:i].strip())
            at = i + 1
        elif not deep and (t.startswith((" or ", "||"), i)):    # include 'x.php' or die(…)
            break
        i += 1
    return [*out, t[at:i].strip()]


def _shut(t: str) -> int:
    """맨 앞의 ( 를 닫는 자리"""
    deep, q, i = 0, "", 0
    while i < len(t):
        ch = t[i]
        if q:
            i += ch == "\\"
            q = "" if ch == q else q
        elif ch in "\"'":
            q = ch
        elif ch in "()":
            deep += 1 if ch == "(" else -1
            if not deep:
                return i
        i += 1
    return -1


def _bare(t: str) -> str:
    t = t.strip()
    while t[:1] == "(" and _shut(t) == len(t) - 1:
        t = t[1:-1].strip()
    return t


def _word(s: str, i: int) -> int:
    while i < len(s) and (s[i].isalnum() or s[i] == "_"):
        i += 1
    return i


def _literal(s: str) -> str | None:
    """'a/b.php' → a/b.php · "x/{$lv}.php" → x/\\0.php · 글이 아니면 None"""
    if len(s) < 2 or s[0] not in "\"'" or s[-1] != s[0]:
        return None
    if s[0] == "'":
        return s[1:-1]
    body, out, i = s[1:-1], "", 0
    while i < len(body):
        ch, nxt = body[i], body[i + 1:i + 2]
        if ch == "{" and nxt == "$" or ch == "$" and nxt == "{":
            z = body.find("}", i)
            out, i = out + _ANY, z + 1 if z > 0 else len(body)
        elif ch == "$" and (nxt.isalpha() or nxt == "_"):
            i = _word(body, i + 1)
            if body[i:i + 1] == "[":
                i = body.find("]", i) + 1 or len(body)
            elif body.startswith("->", i):
                i = _word(body, i + 2)
            out += _ANY
        else:
            out, i = out + ch, i + 1
    return out


def _above(s: str) -> int | None:
    """이 파일의 폴더에서 몇 단계 위인가: __DIR__ 0 · dirname(__FILE__) 0 · dirname(__DIR__) 1 · dirname(__DIR__, 2) 2. 다른 것이면 None"""
    s = _bare(s).replace(" ", "")
    if s in _HERE:
        return 0
    if s == "__FILE__":
        return -1
    for w in ("realpath(", "dirname(", "\\dirname("):
        if s.startswith(w) and s.endswith(")"):
            inner, _, many = s[len(w):-1].rpartition(",")
            if not many.isdigit():
                inner, many = s[len(w):-1], "1"
            up = _above(inner)
            return None if up is None else up + (0 if w == "realpath(" else int(many))
    return None


def said(text: str) -> tuple:
    """include 의 인자 → (이 파일의 폴더에서 몇 단계 위에서 시작하나 | None 모른다, 틀림없는가, 경로)"""
    ps = [_bare(p) for p in _cut(_bare(text))]
    up, first, path = _above(ps[0]), _literal(ps[0]), ""
    sure = up is not None and up >= 0
    if sure:
        ps = ps[1:]
    elif first is not None and not first.startswith("/") and (first[:1] != _ANY or "/" not in first):
        up = 0
    else:
        up = None
    for p in ps:
        one = "/" if p in _SEP else _literal(p)
        path += one if one is not None else _ANY if path or up is not None else ""
    if up is None and path.startswith(_ANY):                # "{$dir}/x.php": 모르는 폴더 아래
        path = path.partition("/")[2]
    return up, sure, path


def _fits(seg: str, want: str) -> bool:
    if _ANY not in want:
        return seg == want
    first, *mid, last = want.split(_ANY)
    if not seg.startswith(first) or not seg.endswith(last) or len(seg) < len(first) + len(last):
        return False
    i, end = len(first), len(seg) - len(last)
    for m in mid:
        i = seg.find(m, i, end)
        if i < 0:
            return False
        i += len(m)
    return True


class Includes:
    """한 저장소의 PHP 파일들 가운데 include 가 가리키는 것"""

    def __init__(self, files):
        self.files, self.last = list(files), {}
        for f in self.files:
            self.last.setdefault(f.rpartition("/")[2], []).append(f)

    def of(self, file: str, text: str) -> list:
        up, sure, path = said(text)
        if not path:
            return []
        if up is not None:
            got = self._at(file, up, path)
            if got or sure:
                return got
        want = [s for s in path.split("/") if s not in ("", ".", "..")]
        if not any(s.replace(_ANY, "").removesuffix(".php").strip("._-") for s in want):
            return []                                        # $dir . '/' . $name . '.php': 아무 파일이나 될 수 있다
        return [f for f in self._pool(want[-1]) if self._ends(f, want)]

    def _pool(self, name: str) -> list:
        return self.files if _ANY in name else self.last.get(name, [])

    @staticmethod
    def _ends(file: str, want: list) -> bool:
        segs = file.split("/")
        return len(segs) >= len(want) and all(_fits(s, w) for s, w in zip(segs[len(segs) - len(want):], want))

    def _at(self, file: str, up: int, path: str) -> list:
        """이 파일의 폴더에서 up 단계 위를 기준으로"""
        want = file.split("/")[:-1]
        if up > len(want):
            return []
        want = want[:len(want) - up]
        for s in path.split("/"):
            if s == "..":
                if not want:
                    return []
                want.pop()
            elif s not in ("", "."):
                want.append(s)
        return [f for f in self._pool(want[-1]) if f.count("/") == len(want) - 1 and self._ends(f, want)] if want else []
