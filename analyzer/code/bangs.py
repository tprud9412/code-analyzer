"""문법 해석기가 뜻을 잘못 잡는 글을, 뜻이 같고 바르게 읽히는 글로 적어 준다. 줄은 바뀌지 않는다.

`!a.b(c)` → `!(a.b(c))` (Kotlin · Swift)

두 언어의 문법 해석기는 `!` 를 맨 앞 이름에만 붙인다: Kotlin 은 ((!a).b)(c), Swift 는 (!(a.b))(c) 로 읽는다. 그대로 두면 부르는 쪽 이름이 "!a" 가 되어
부른 함수를 찾지 못하고, `!` 가 조건에서 사라져 "로그인하지 않았으면 거절" 이 "로그인했으면 거절" 로 읽힌다.

`f<T>(x)` → `f<T>(x,)` · `f<T> { … }` → `f<T>() { … }` · `a + f<T>(x)` → `a + (f<T>(x,))` (Kotlin)
인자가 하나뿐이면 `(f < T) > (x)` 라는 비교로 읽는다. findViewById<EditText>(R.id.name) 의 값이 참거짓이 되고 부르기로 적히지 않는다. 끝에 쉼표를 두면 부르기로만 읽힌다.
더하기 · ?: · 앞에 붙인 빼기보다 느슨하게 묶어 (a + f)<T>(x) 로도 읽으므로 그 자리에서는 괄호로 묶는다.

`open(x)` → `(open(x))` (Kotlin)
open · internal 같은 낱말은 선언 앞에 붙는 말이기도 해서, 문장 맨 앞에 오면 선언으로 읽다가 실패하고 부르기가 사라진다.

`a !== b!.c` → `a !== b.c` (TypeScript)
비어 있지 않다고 적는 `!` 가 붙으면 앞의 연산자까지 한데 묶어 (a !== b)!.c 로 읽는다. !b!.c() 는 (!b)!.c() 가 된다. 조건이 조건으로 보이지 않고 부르는 쪽 이름도 "a && b!" 가 된다."""
from __future__ import annotations

from functools import lru_cache
import re

LANGS = ("kotlin", "swift")
_SURE = re.compile(rb"[\w$)\]]![^=]")                         # TypeScript: user!.id · items![0] · find()!
_STOP = re.compile("[\"'/!]")
_TOKEN = re.compile(r"\w+|\?\.|\?:|!!|::|\.\.|->|!in\b|[^\s\w]|\n")
_BOX = re.compile("[\"'/()\\[\\]{}]")
_CLOSE = {"(": ")", "[": "]", "{": "}"}
_WORDS = frozenset(("if", "when", "try", "object", "fun", "throw", "return", "in", "is", "as", "func", "await", "where", "else", "switch"))
_CONDS = ("if", "guard", "while", "else", "for", "switch", "where", ",")


def _string(t: str, i: int, lang: str) -> int:
    """따옴표로 묶은 글의 끝. "…${ 식 }…" · "…\\( 식 )…" 안의 따옴표는 그 식의 것이다"""
    if t.startswith('"""', i):
        z = t.find('"""', i + 3)
        return len(t) if z < 0 else z + 3 + (t[z + 3:z + 4] == '"')
    if t[i] == "'":
        if lang == "swift":
            return i + 1                                     # Swift 에는 '글자' 가 없다
        z = i + 1
        while z < len(t) and t[z] not in "'\n":
            z += 2 if t[z] == "\\" else 1
        return z + 1
    j = i + 1
    while j < len(t):
        c = t[j]
        if c == '"':
            return j + 1
        if c == "\n":
            return j                                         # 닫지 않은 글
        if lang == "kotlin" and c == "$" and t[j + 1:j + 2] == "{":
            j = _match(t, j + 1, lang)
        elif lang == "swift" and c == "\\" and t[j + 1:j + 2] == "(":
            j = _match(t, j + 1, lang)
        else:
            j += 2 if c == "\\" else 1
    return j


def _comment(t: str, i: int) -> int:
    """주석의 끝 (주석이 아니면 다음 글자). 두 언어의 /* */ 는 겹친다"""
    if t.startswith("//", i):
        z = t.find("\n", i)
        return len(t) if z < 0 else z
    if not t.startswith("/*", i):
        return i + 1
    lvl, j = 1, i + 2
    while lvl:
        a, z = t.find("/*", j), t.find("*/", j)
        if z < 0:
            return len(t)
        lvl, j = (lvl + 1, a + 2) if 0 <= a < z else (lvl - 1, z + 2)
    return j


def _match(t: str, i: int, lang: str) -> int:
    """i 의 괄호가 닫히는 곳의 다음 (닫히지 않으면 글의 끝)"""
    lvl, j = 0, i
    while (m := _BOX.search(t, j)) is not None:
        j, c = m.start(), m.group()
        if c in "\"'":
            j = _string(t, j, lang)
        elif c == "/":
            j = _comment(t, j)
        else:
            lvl += 1 if c in "([{" else -1
            j += 1
            if lvl <= 0:
                return j
    return len(t)


def _name(t: str, i: int) -> int:
    if t[i:i + 1] == "`":
        z = t.find("`", i + 1)
        return z + 1 if z > 0 else i
    j = i
    while j < len(t) and (t[j].isalnum() or t[j] in "_$"):
        j += 1
    return j


def _generic(t: str, i: int) -> int:
    """<T, List<U>> 뒤에 ( 나 { 가 오면 그 끝"""
    lvl, j = 0, i
    while j < len(t) and j - i < 200 and (t[j].isalnum() or t[j] in "<>_.,?* :[]"):
        lvl += (t[j] == "<") - (t[j] == ">")
        j += 1
        if not lvl:
            return j if t[j:j + 1] == "(" or t[j:j + 40].lstrip(" \t")[:1] == "{" else i
    return i


def _operand(t: str, i: int, lang: str) -> tuple:
    """! 뒤의 식 → (시작, 끝, 이름 하나뿐인가)"""
    while t[i:i + 1] in (" ", "\t"):
        i += 1
    c = t[i:i + 1]
    if c == "(":
        j = _match(t, i, lang)
    elif c == '"':
        j = _string(t, i, lang)
    else:
        j = _name(t, i)
        if j == i or t[i:j] in _WORDS:
            return i, i, True
        if t[j:j + 1] == "@" and lang == "kotlin":           # this@Desk
            j = _name(t, j + 1)
    alone = True
    while j < len(t):
        m = j
        while m < len(t) and t[m] in " \t\r\n":
            m += 1
        if t[m:m + 1] == "." and t[m + 1:m + 2] != "." or t.startswith(("?.", "!."), m):
            k = m + (1 if t[m] == "." else 2)
            while t[k:k + 1] in (" ", "\t", "\n"):
                k += 1
            z = _name(t, k)
            if z == k:
                break
            j, alone = z, False
        elif t[j] in "([":
            j, alone = _match(t, j, lang), False
        elif t.startswith("!!", j) and lang == "kotlin":
            j, alone = j + 2, False
        elif t[j] == "!" and lang == "swift" and t[j + 1:j + 2] != "=" or t[j] == "?" and lang == "swift" and t[j + 1:j + 2] in (".", "[", "("):
            j, alone = j + 1, False
        elif t.startswith("::", j) and lang == "kotlin":
            j, alone = _name(t, j + 2), False
        elif t[j] == "<" and (k := _generic(t, j)) > j:
            j = k
        elif t[m] == "{" and "\n" not in t[j:m] and not alone and (lang == "kotlin" or not _asking(t, i)):
            j = _match(t, m, lang)
        else:
            break
    return i, j, alone


def _asking(t: str, i: int) -> bool:
    """Swift: if · guard · while 의 조건 안인가. 거기서 { 는 갈래의 시작이다"""
    a = t.rfind("\n", 0, i) + 1
    line = t[a:i].split()
    return any(w in _CONDS for w in line) or (t[:a].rstrip()[-1:] in (",", "&", "|"))


# 이 말 다음의 이름은 새 식이다. 여기 없는 낱말 다음의 이름은 사이에 적는 함수의 오른쪽이다 (a to f<T>(x))
_MARKS = frozenset(("open", "infix", "inline", "override", "final", "external", "sealed", "lateinit", "public", "private", "internal", "protected", "abstract", "noinline", "crossinline", "tailrec"))
_MARKED = re.compile(rb"\b(open|infix|inline|override|final|external|sealed|lateinit|public|private|internal|protected|abstract|noinline|crossinline|tailrec)\(")
_KEYS = frozenset(("return", "in", "else", "do", "throw", "try", "by", "class", "interface", "object", "fun", "val", "var", "if", "when", "while", "for", "is", "as", "typealias", "package",
                   "import", "where", "out", "init", "constructor", "get", "set", "finally", "catch", "suspend", "override", "private", "public", "internal", "protected", "lateinit", "const"))
_TIGHT = frozenset(("+", "-", "*", "/", "%", "?:", "..", "in", "!in", "!"))                               # 이 표시의 오른쪽에 오면 앞의 식까지 함께 부른 것으로 읽는다
_TYPE = frozenset((":", ",", "class", "interface", "object", "fun", "is", "as", "@", "typealias"))        # 이 다음은 형의 이름이다: fun all(): List<T> {


def _generics(t: str) -> list:
    """이름<타입>(값) 을 부르기로 읽히게 할 자리들. 식의 처음(begin)과 그 앞의 표시(op)를 괄호마다 기억하며 앞에서부터 읽는다"""
    out, stack, j = [], [], 0
    begin, op, prev, nl, commas, gen = 0, "", "", True, 0, None
    while (m := _TOKEN.search(t, j)) is not None:
        i, c, j = m.start(), m.group(), m.end()
        if c == "\n":
            nl = True
            continue
        if c in ("\"", "'"):
            j, c = _string(t, i, "kotlin"), "\""
        elif c == "/" and t[j:j + 1] in ("/", "*"):
            j = _comment(t, i)
            continue
        elif c == "`":
            j, c = _name(t, i), "`"
        word = c[0].isalnum() or c[0] in "_`"
        if (word or c == "\"") and prev not in (".", "?.", "::"):
            begin, op = i, "\n" if nl and _ended(prev) else prev
        elif c in ("(", "[", "{"):
            if c != "[" and (nl or not _ended(prev)):         # 묶은 식 · 중괄호로 묶은 문장들
                begin, op = i, "\n" if nl and _ended(prev) else prev
            stack.append((begin, op, commas, gen, prev))
            begin, op, prev, nl, commas, gen = j, c, c, False, 0, None
            continue
        elif c in (")", "]", "}"):
            if stack:
                many, empty = commas, prev in ("(", "[", "{")
                begin, op, commas, gen, _ = stack.pop()
                if gen is not None and c == ")":
                    if not many and not empty and prev != ",":
                        out.append((i, ","))
                    if gen:
                        k = j + len(t[j:j + 40]) - len(t[j:j + 40].lstrip(" \t"))
                        out += [(begin, "("), (_match(t, k, "kotlin") if t[k:k + 1] == "{" else j, ")")]
                    gen = None
            prev, nl = c, False
            continue
        elif c == ",":
            commas += 1
        if word and t[j:j + 1] == "<" and op not in ("class", "interface", "fun", "typealias") and (k := _generic(t, j)) > j:
            b = k + len(t[k:k + 40]) - len(t[k:k + 40].lstrip(" \t"))
            tight = op in _TIGHT and not (op == "in" and stack and stack[-1][4] == "for") or op[:1].isalnum() and op not in _KEYS
            if t[b:b + 1] == "{":                            # f<T> { … } → f<T>() { … }
                if op not in _TYPE:
                    out.append((k, "()"))
                    if tight:
                        out += [(begin, "("), (_match(t, b, "kotlin"), ")")]
            else:
                gen = tight
            j = k
        elif c in _MARKS and t[j:j + 1] == "(" and begin == i and op in ("", "\n", "{", ";", "}", "->"):
            z = _match(t, j, "kotlin")
            k = z + len(t[z:z + 40]) - len(t[z:z + 40].lstrip(" \t"))
            out += [(i, "("), (_match(t, k, "kotlin") if t[k:k + 1] == "{" else z, ")")]
        prev, nl = c, False
    return out


def _ended(prev: str) -> bool:
    """바로 앞의 조각이 식의 끝일 수 있는가"""
    return prev[:1].isalnum() and prev not in _KEYS or prev[:1] in ("_", "`", "\"", ")", "]", "}") or prev == "!!"


@lru_cache(None)
def _marks(lang: str) -> tuple:
    from tree_sitter import Query

    from .extract import _parser
    p = _parser(lang)
    return p, Query(p.language, '(non_null_expression "!" @at)')


def _surely(src: bytes, lang: str) -> bytes:
    """TypeScript 의 비어 있지 않다는 표시를 지운다. 글자 안의 ! 와 헷갈리지 않게 나무에서 자리를 찾는다"""
    from tree_sitter import QueryCursor
    p, q = _marks(lang)
    got = QueryCursor(q).captures(p.parse(src).root_node).get("at") or ()
    out, last = [], 0
    for n in sorted(got, key=lambda n: n.start_byte):
        out.append(src[last:n.start_byte])
        last = n.end_byte
    return b"".join([*out, src[last:]])


def fixed(src: bytes, lang: str) -> bytes:
    if lang in ("typescript", "tsx"):
        return _surely(src, lang) if _SURE.search(src) else src
    odd = lang == "kotlin" and (b">(" in src or b"> {" in src or _MARKED.search(src))
    if lang not in LANGS or b"!" not in src and not odd:
        return src
    t = src.decode("utf-8", errors="replace")
    puts, j = _generics(t) if odd else [], 0
    while (m := _STOP.search(t, j)) is not None:
        i, c = m.start(), m.group()
        if c in "\"'":
            j = _string(t, i, lang)
            continue
        if c == "/":
            j = _comment(t, i)
            continue
        j = i + 1
        up, nx = t[i - 1:i] if i else "", t[i + 1:i + 2]
        if nx in ("=", "!", "") or up and (up.isalnum() or up in "_)]}!`\"?"):
            j += nx == "!"
            continue                                         # != · !! · x! (꼭 있다고 여기는 표시)
        a, z, alone = _operand(t, i + 1, lang)
        if not alone:
            puts += [(a, "("), (z, ")")]
    if not puts:
        return src
    out, last = [], 0
    for at, c in sorted(puts, key=lambda p: (p[0], ")" != p[1], p[1] == "(")):                    # 같은 자리면 닫는 것 먼저, 여는 것 나중
        out += [t[last:at], c]
        last = at
    return "".join([*out, t[last:]]).encode("utf-8")
