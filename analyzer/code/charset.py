"""글자를 걸러 내는 식: q.replace(/[^a-z0-9]/gi, "") · re.sub(r"[^\\w-]", "", q) · q.replace("\\r", "").replace("\\n", "") · "".join(c for c in q if c.isalnum())

지우거나 바꾼 뒤에 남을 수 있는 글자를 셈한다(left). 남는 글자로 그 자리를 벗어날 수 있는지가 곧 안전한지다(safe).
읽지 못한 조각은 아무것도 지우지 않은 것으로 친다. ASCII 만 본다: 명령문 · SQL · HTML · 경로에서 뜻을 갖는 글자는 모두 그 안에 있다.
"""
from __future__ import annotations

ALL = frozenset(map(chr, range(128)))
_DIGIT = frozenset("0123456789")
_LETTER = frozenset(c for c in ALL if c.isalpha())
_LOWER, _UPPER = frozenset(c for c in _LETTER if c.islower()), frozenset(c for c in _LETTER if c.isupper())
_WORD = _LETTER | _DIGIT | {"_"}
_SPACE = frozenset(" \t\r\n\f\v")
_CTRL = frozenset(map(chr, (*range(32), 127)))
_ESC = {"w": _WORD, "W": ALL - _WORD, "d": _DIGIT, "D": ALL - _DIGIT, "s": _SPACE, "S": ALL - _SPACE, "h": frozenset(" \t"), "R": frozenset("\r\n"),
        "t": frozenset("\t"), "n": frozenset("\n"), "r": frozenset("\r"), "f": frozenset("\f"), "v": frozenset("\v"), "0": frozenset("\0")}
KINDS = {"alnum": _LETTER | _DIGIT, "alpha": _LETTER, "digit": _DIGIT, "lower": _LOWER, "upper": _UPPER, "space": _SPACE, "word": _WORD, "xdigit": frozenset("0123456789abcdefABCDEF"), "cntrl": _CTRL,
          "punct": frozenset(c for c in ALL if c.isprintable() and not c.isalnum() and c != " "), "l": _LETTER, "lu": _UPPER, "ll": _LOWER, "n": _DIGIT, "nd": _DIGIT, "hangul": frozenset(), "han": frozenset(), "ishangul": frozenset()}

# 그 유형의 자리를 벗어나는 데 쓰는 글자. 여기 없는 유형은 거른 것으로 치지 않는다 (고른 이름만으로 위험한 CODE · REFLECT, 어디로 갈지를 고르는 SSRF)
_BREAK = {
    "SQLI": frozenset("'\"`\\();=<>*#|&") | _SPACE | {"\0"},
    "NOSQLI": frozenset("'\"`\\(){}[]$;:"),
    "NOQL": frozenset("'\"`\\(){}[]$;:=<>*#|&/") | _SPACE,
    "CMDI": frozenset("'\"`\\(){}[]<>|&;$!*?~#^%") | _SPACE,
    "XSS": frozenset("<>\"'`"),
    "SSTI": frozenset("'\"`\\(){}[]<>$%#@*"),
    "HEADER": frozenset("\r\n"),
    "LOG": frozenset("\r\n"),
    "LDAP": frozenset("*()\\|&!=<>,\"+;#\0"),
    "XPATH": frozenset("'\"()[]/@=|*<>!:") | _SPACE,
    "REDIRECT": frozenset("/\\:.@"),
    "GOTO": frozenset("/\\:.@"),
    **dict.fromkeys(("PATH", "LFI", "REQ_PATH"), frozenset("/\\")),
    "LABEL": frozenset("/\\?#@:%&;=,!*'\"`()[]{}<>|^$~+") | _SPACE | _CTRL,          # https://api.${region}.example.com 에서 서버 이름의 한 마디
    "PATH~": frozenset("/"),                                 # 윈도우가 아닌 서버에서만 막히는가
}
_NUMBER = _DIGIT | frozenset("-.+,: ")


def safe(left: str, cat: str) -> bool:
    """이 글자들만으로는 그 유형의 자리를 벗어날 수 없는가. 유형 뒤의 표시: % 주소로 적은 것을 푼 다음 · & HTML 로 적은 것을 푼 다음 · * 64진법 · 16진수를 푼 다음"""
    have, how = set(left), cat[-1:]
    if how in ("%", "&", "*"):
        cat = cat[:-1]
        if how == "*" or how in have:
            return False                                     # %2e%2e · &lt; 가 풀린다. 64진법은 무엇이든 된다
        have |= {" "} if how == "%" and "+" in have else set()
    if have <= _DIGIT | {"-"} and cat in ("SSRF", "CODE", "REFLECT", *_BREAK) or have <= _NUMBER and cat in ("CODE", "REFLECT"):
        return True
    return cat in _BREAK and not have & _BREAK[cat]


# ------------------------------------------------------------------ 정규식
def _items(body: str) -> frozenset | None:
    """[ ] 안에 적은 글자들: a-z\\w.\\-[:alnum:]\\p{L}. 읽지 못하면 None"""
    out, i, last = set(), 0, None
    while i < len(body):
        c = body[i]
        if c == "[" and body[i:i + 2] == "[:" and (end := body.find(":]", i)) > 0:
            if (got := KINDS.get(body[i + 2:end])) is None:
                return None
            out |= got
            i, last = end + 2, None
            continue
        if c == "[" or body[i:i + 2] == "&&":                # 자바의 묶음 안 묶음 · 겹치는 부분
            return None
        one, step = _escaped(body, i) if c == "\\" else (c, 1)
        if one is None:
            return None
        i += step
        if isinstance(one, frozenset):
            out |= one
            last = None
        elif one == "-" and c == "-" and last is not None and i < len(body):
            to, step = _escaped(body, i) if body[i] == "\\" else (body[i], 1)
            if not isinstance(to, str) or ord(to) < ord(last):
                return None
            out |= {chr(x) for x in range(ord(last), min(ord(to), 127) + 1)}
            i, last = i + step, None
        else:
            out.add(one)
            last = one
    return frozenset(out) & ALL


def _escaped(s: str, i: int) -> tuple:
    """역빗금으로 적은 것 하나 → (글자 또는 글자들, 차지한 길이)"""
    c = s[i + 1:i + 2]
    if c in ("x", "u"):
        n = 2 if c == "x" else 4
        code = s[i + 3:s.find("}", i)] if s[i + 2:i + 3] == "{" and s.find("}", i) > 0 else s[i + 2:i + 2 + n]
        try:
            return chr(int(code, 16)), len(code) + (4 if s[i + 2:i + 3] == "{" else 2)
        except (ValueError, OverflowError):
            return None, 0
    if c == "p" and s[i + 2:i + 3] == "{" and (end := s.find("}", i)) > 0:
        return KINDS.get(s[i + 3:end].lower().removeprefix("is").removeprefix("script=")), end + 1 - i
    if c in _ESC:
        return _ESC[c], 2
    return (c, 2) if c and not c.isalnum() else (None, 0)


def kept(pattern: str, deep: int = 0) -> frozenset:
    """이 정규식에 걸리는 것을 모두 지웠을 때 남을 수 있는 글자들. 한 글자씩 걸리는 갈래만 셈한다: [^a-z]+ · \\W · <|> · [/\\\\]"""
    out = ALL
    for x in _ways(pattern) or ():
        out &= _atom(x, deep)
    return out


def _ways(pattern: str) -> list | None:
    """| 로 나눈 갈래들. 괄호가 맞지 않으면 None"""
    if pattern.startswith("(?") and (end := pattern.find(")")) > 0 and pattern[2:end].isalpha():
        pattern = pattern[end + 1:]                          # (?i)[^a-z]
    parts, i, start, lvl, at = [], 0, 0, 0, -1
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 1
        elif at >= 0:
            if pattern[i:i + 2] == "[:" and (end := pattern.find(":]", i)) > 0:
                i = end + 1
            elif c == "]" and i > at + 1 + (pattern[at + 1:at + 2] == "^"):
                at = -1
        elif c == "[":
            at = i
        elif c in "()":
            lvl += 1 if c == "(" else -1
        elif c == "|" and not lvl:
            parts.append(pattern[start:i])
            start = i + 1
        i += 1
        if lvl < 0:
            return None
    return None if at >= 0 or lvl else [*parts, pattern[start:]]


def end_of(p: str, i: int) -> int:
    """[ 나 ( 를 닫는 자리. 없으면 -1"""
    if p[i] == "[":
        j = i + 1 + (p[i + 1:i + 2] == "^")
        j += p[j:j + 1] == "]"
        while j < len(p) and p[j] != "]":
            j = p.find(":]", j) + 2 if p[j:j + 2] == "[:" and p.find(":]", j) > 0 else j + (2 if p[j] == "\\" else 1)
        return j if j < len(p) else -1
    lvl, j = 0, i
    while 0 <= j < len(p):
        if p[j] == "[":
            j = end_of(p, j)
            if j < 0:
                return -1
        elif p[j] in "()":
            lvl += 1 if p[j] == "(" else -1
            if not lvl:
                return j
        j += 2 if p[j] == "\\" else 1
    return -1


def whole(pattern: str, full: bool = False) -> frozenset | None:
    """이 정규식에 통째로 맞는 글에 들어갈 수 있는 글자들. 앞뒤를 묶지 않아 일부만 맞아도 되거나(full 이 아닐 때) 아무 글자나 되면 None"""
    out: set = set()
    for x in _ways(pattern) or (".",):
        if not full and not (x.startswith(("^", "\\A")) and x.endswith(("$", "\\z", "\\Z")) and not x.endswith("\\$")):
            return None
        if (got := _uses(x)) is None:
            return None
        out |= got
    return frozenset(out) & ALL


def _uses(x: str, deep: int = 0) -> set | None:
    out, i = set(), 0
    while i < len(x):
        c = x[i]
        if c in "^$*+?":
            i += 1
        elif c == "{":
            i = x.find("}", i) + 1 or len(x)
        elif c == "\\":
            d = x[i + 1:i + 2]
            if d in ("b", "B", "A", "z", "Z", "G") or d.isdigit() and d != "0":              # 자리만 보거나 앞에서 맞은 것을 다시 쓴다
                i += 2
                continue
            got, n = _escaped(x, i)
            if got is None:
                return None
            out |= got if isinstance(got, frozenset) else {got}
            i += n
        elif c in "[(":
            end = end_of(x, i)
            if end < 0 or deep > 6:
                return None
            body = x[i + 1:end]
            i = end + 1
            if c == "[":
                got = _items(body[body[:1] == "^":])
                if got is None or not body:
                    return None
                out |= ALL - got if body[0] == "^" else got
                continue
            if body.startswith(("?=", "?!", "?<=", "?<!")):  # 앞뒤를 보기만 한다
                continue
            if body[:1] == "?":
                body = body[2:] if body[1:2] in ":>" else body.partition(">")[2] if body[1:2] in "<P" else "."
            for y in _ways(body) or (".",):
                if (got := _uses(y, deep + 1)) is None:
                    return None
                out |= got
        elif c in ".|)":
            return None
        else:
            out.add(c)
            i += 1
    return out


def _atom(x: str, deep: int) -> frozenset:
    if x[-1:] == "}" and (k := x.rfind("{")) > 0 and x[k - 1] != "\\" and (n := x[k + 1:-1].split(",")[0]).isdigit():
        if int(n) > 1:
            return ALL                                       # -{2,}: 하나짜리는 남는다
        x = x[:k]
    for _ in range(2):                                       # [^a-z]+?
        if len(x) > 1 and x[-1] in "+*?" and (x[:-1] == "\\\\" or x[-2] != "\\"):
            if x[-1] == "?" and x[-2] not in "+*":
                return ALL
            x = x[:-1]
    if len(x) == 1:
        return ALL if x in ".^$|()[]{}?*+" else ALL - {x}
    if x[:1] == "\\":
        got, n = _escaped(x, 0)
        return ALL if got is None or n != len(x) else ALL - (got if isinstance(got, frozenset) else {got})
    if x[:1] == "(" and x[-1] == ")" and deep < 3:
        x = x[1:-1].removeprefix("?:")
        return ALL if x[:1] == "?" or ")" in x.replace("\\)", "") and "(" not in x else kept(x, deep + 1)
    if x[:1] != "[" or x[-1] != "]":
        return ALL
    no = x[1:2] == "^"
    body, i = x[1 + no:-1], 0
    while i < len(body):                                     # [a-z][0-9]: 묶음 둘은 두 글자가 이어질 때만 걸린다
        if body[i:i + 2] == "[:" and (end := body.find(":]", i)) > 0:
            i = end + 1
        elif body[i] == "]" and i:
            return ALL
        i += 2 if body[i] == "\\" else 1
    got = _items(body)
    return ALL if got is None or not body else got if no else ALL - got


# ------------------------------------------------------------------ 글자로 적은 것
_STR = frozenset(("string", "string_literal", "interpreted_string_literal", "raw_string_literal", "verbatim_string_literal", "encapsed_string", "template_string", "character_literal", "rune_literal", "character",
                  "line_string_literal", "multiline_string_literal"))
_SAID = frozenset(("string_start", "string_content", "string_end", "string_fragment", "escape_sequence", "string_literal_content", "character_literal_content", "interpreted_string_literal_content",
                   "raw_string_literal_content", "raw_string_start", "raw_string_end", "string_value"))
_PLAIN = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "v": "\v", "f": "\f"}
_NAMES = frozenset(("identifier", "simple_identifier", "constant", "variable_name", "member_expression", "attribute", "field_access", "selector_expression", "scope_resolution", "navigation_expression",
                    "member_access_expression", "class_constant_access_expression", "scoped_property_access_expression"))
_CALLS = frozenset(("call_expression", "call", "method_invocation", "new_expression", "object_creation_expression", "invocation_expression", "implicit_object_creation_expression"))
_WRAPS = frozenset(("arguments", "argument_list", "value_arguments", "argument", "value_argument", "expression_list", "parenthesized_expression", "keyword_argument"))


class Cut:
    """한 파일에서 글자를 거르는 식을 읽는다. call(마디) = 부르기의 (이름, 조각들), look(이름) = 그 이름에 한 번만 넣은 식의 마디"""

    def __init__(self, src: bytes, fam: str, call, root):
        self.src, self.fam, self.call, self.root = src, fam, call, root
        self._vals: dict | None = None
        self._steps: list = []                               # 방금 읽은 부르기가 바꾸는 것: [(없어지는 글자들, 대신 적는 글)]

    def t(self, n) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", errors="replace")

    def look(self, name: str):
        if self._vals is None:
            self._vals = _values(self.root, self.t)
        return self._vals.get(name.replace("->", ".").replace("::", ".").rpartition(".")[2].lstrip("$@"))

    @staticmethod
    def args(n) -> list:
        """괄호 안에 적은 것들"""
        box = n.child_by_field_name("arguments") or next((c for c in n.named_children if c.type in ("arguments", "argument_list", "value_arguments")), None)
        return [_bare(c) for c in box.named_children if c.type != "comment"] if box is not None else []

    def word(self, n) -> str | None:
        """따옴표 안의 글. 끼워 넣은 값이 있으면 None"""
        n = _bare(n)
        if n.type not in _STR or any(c.type not in _SAID for c in n.named_children):
            return None
        s = self.t(n)
        at = next((i for i, c in enumerate(s) if c in "\"'`"), -1)
        pre, s = s[:max(at, 0)].lower(), s[max(at, 0):]
        q = next((q for q in ('"""', "'''", '"', "'", "`") if s.startswith(q) and s.endswith(q) and len(s) >= 2 * len(q)), "")
        s = s[len(q):len(s) - len(q)]
        if not q or self.fam == "kotlin" and "$" in s:
            return None
        if "@" in pre:
            return s.replace('""', '"')
        if "r" in pre or n.type == "raw_string_literal" or q == '"""' and self.fam == "kotlin":
            return s
        if q == "'" and self.fam in ("php", "ruby"):         # 홑따옴표: \\ 와 \' 만 바뀐다
            return s.replace("\\\\", "\0").replace("\\'", "'").replace("\0", "\\")
        out, i = [], 0
        while i < len(s):
            c, d = s[i], s[i + 1:i + 2]
            out.append(c if c != "\\" else _PLAIN.get(d) or (d if d in "\\\"'`/$" else "\\" + d))
            i += 2 if c == "\\" else 1
        return "".join(out)

    def rule(self, n, deep: int = 0) -> tuple | None:
        """정규식을 적은 마디 → (정규식, 모두 바꾸는가). JS 는 g 가 없으면 처음 하나만 바꾼다"""
        n = _bare(n)
        if n.type == "regex":
            got = _slashed(self.t(n))
            return got and (got[0], self.fam != "js" or "g" in got[1])
        if (s := self.word(n)) is not None:
            got = _slashed(s) if self.fam == "php" else (s, "")
            return got and (got[0], self.fam != "js")
        if n.type in _CALLS:
            head = self.t(n).split("(")[0].lower()
            args = self.args(n)
            if head.endswith(("compile", "regex", "regexp", "regexp.new")) and args:
                got = self.rule(args[0], deep + 1) if deep < 3 else None
                return got and (got[0], got[1] or self.fam == "js" and len(args) > 1 and "g" in (self.word(args[1]) or ""))
            name, parts = self.call(n)
            recv = next((c for c, k in parts if k == "recv" and c is not None), None)
            return self.rule(recv, deep + 1) if name in ("toRegex", "toPattern") and recv is not None and deep < 3 else None
        if n.type in _NAMES and deep < 3 and (v := self.look(self.t(n))) is not None:
            return self.rule(v, deep + 1)
        return None

    def words(self, n) -> list | None:
        """글 하나 또는 글의 배열: "/" · ["\\r", "\\n"]"""
        n = _bare(n)
        if n.type in ("array_creation_expression", "array", "list", "tuple"):
            got = [self.word(c.named_children[-1] if c.type == "array_element_initializer" and c.named_child_count else c) for c in n.named_children]
            return None if None in got else got
        got = self.word(n)
        return None if got is None else [got]

    # -------------------------------------------------------------- 남는 글자
    def left(self, n, deep: int = 0) -> frozenset:
        """이 식의 값에 남을 수 있는 글자들. 거르지 않으면 ALL"""
        n = _bare(n)
        if deep > 20:
            return ALL
        name, parts = self.call(n)
        if not name:
            return ALL
        recv = next((c for c, k in parts if k in ("recv", "pkg") and c is not None), None)
        args = self.args(n)
        if name in _SAME:
            return self.left(recv, deep + 1) if recv is not None else ALL
        if name not in NAMES.get(self.fam, ()):
            return ALL
        way = getattr(self, "_" + self.fam)(name, recv, args, n)
        if way is None:
            return ALL
        seq, keep, to = way
        if to is None:                                       # 무엇으로 바꾸는지 모른다
            return ALL
        if any(c in "$\\" and to[i + 1:i + 2] and (to[i + 1] in "&{<g" or to[i + 1].isdigit()) for i, c in enumerate(to)):
            keep = ALL                                       # $& · \\0 · $1: 걸린 글자를 도로 넣는다
        return self.left(seq, deep + 1) & keep | (set(to) & ALL) if seq is not None else keep | (set(to) & ALL)

    # -------------------------------------------------------------- 따옴표를 바꿔 적기
    def esc(self, n, deep: int = 0) -> dict:
        """안에 든 따옴표를 바꿔 적은 식 → {따옴표: d 두 번 적기 · s 앞에 \\ · h 셸의 홑따옴표를 닫았다 다시 열기}. \\ 를 먼저 바꾸지 않았으면 s 가 아니다"""
        n = _bare(n)
        name, parts = self.call(n) if deep < 12 else ("", [])
        recv, args = next((c for c, k in parts if k in ("recv", "pkg") and c is not None), None), self.args(n) if name else []
        if name in _SAME or name in ("str", "String", "strval", "toString", "to_s", "string", "ToString"):
            x = recv if recv is not None and not args else args[0] if args else None
            return self.esc(x, deep + 1) if x is not None else {}
        if name not in NAMES.get(self.fam, ()):
            return {}
        self._steps = []
        way = getattr(self, "_" + self.fam)(name, recv, args, n)
        steps, self._steps = self._steps, []
        if way is None or way[0] is None or not steps:
            return {}
        have = self.esc(way[0], deep + 1)
        for olds, new in steps:
            have = _marked(have, olds, new)
        return have

    def _rx(self, seq, rx, to) -> tuple | None:
        got, new = self.rule(rx), self.word(to)
        if got and got[1] and new is not None:
            if self.fam in ("python", "java", "kotlin", "php"):                  # 바꿔 넣는 글에서도 \\ 가 \ 하나다
                new = new.replace("\\\\", "\0\0").replace("\\1", "$1").replace("\\g<0>", "$0").replace("\\g<1>", "$1").replace("\\0", "$0").replace("\0\0", "\\")
            self._steps.append((ALL - kept(got[0]), new))
        return seq, kept(got[0]) if got and got[1] else ALL, self.word(to)

    def _lit(self, seq, olds, news) -> tuple | None:
        """글자 그대로 바꾸기: 한 글자짜리만 없어진다"""
        a, b = self.words(olds), self.words(news)
        if a and b and len(b) in (1, len(a)):
            self._steps += [(frozenset(x) if len(x) == 1 else frozenset(), b[i if len(b) > 1 else 0]) for i, x in enumerate(a)]
        return seq, ALL - {x for x in a or () if len(x) == 1}, None if b is None else _plain("".join(b))

    def _js(self, name, recv, args, n):
        if name in ("replace", "replaceAll"):
            if recv is None or len(args) < 2:
                return None
            if _bare(args[0]).type in _STR:                  # 글자 그대로. replace 는 처음 하나만 바꾼다
                return self._lit(recv, args[0], args[1]) if name == "replaceAll" else (recv, ALL, self.word(args[1]))
            return self._rx(recv, args[0], args[1])
        cut = "".join(self.t(recv).split()) if recv is not None else ""          # [...q].filter((c) => …) · q.split("").map(…)
        one = cut.startswith("[...") and cut.endswith("]") and "," not in cut or cut.endswith(('.split("")', ".split('')", ".split(``)")) or cut.startswith("Array.from(") and cut.endswith(")") and "," not in cut
        return self._each(name == "filter", None, args[-1], True) if one and args else None

    def _python(self, name, recv, args, n):
        if name == "sub":
            if recv is not None and self.t(recv) in ("re", "regex") or recv is None:
                return self._rx(args[2], args[0], args[1]) if len(args) == 3 or len(args) == 4 and self.t(args[3].parent).startswith("flags") else None
            return self._rx(args[1], recv, args[0]) if len(args) == 2 else None
        if name == "replace":
            return self._lit(recv, args[0], args[1]) if len(args) == 2 else None
        if name == "translate":                              # q.translate(str.maketrans("", "", "/\\"))
            got = self.args(args[0]) if args and self.t(args[0]).startswith("str.maketrans(") else []
            gone = self.word(got[2]) if len(got) == 3 else None
            return (recv, ALL - set(gone), "") if gone and self.word(got[0]) == "" else None
        if recv is None or (sep := self.word(recv)) is None:
            return None
        body = next((c for c in n.named_children if c.type == "generator_expression"), args[0] if len(args) == 1 else None)          # "".join(c for c in q if …)
        if body is not None and body.type in ("generator_expression", "list_comprehension"):
            loops = [c for c in body.named_children if c.type == "for_in_clause"]
            if len(loops) != 1 or (one := loops[0].child_by_field_name("left")) is None or one.type != "identifier":
                return None
            who, have = {self.t(one)}, ALL
            for c in body.named_children:
                if c.type == "if_clause" and (got := self._pred(c.named_children[0], who, self.t(one) in _ONE)) is not None:
                    have &= got[0]
            return loops[0].child_by_field_name("right"), self._gives(body.child_by_field_name("body"), who, have, self.t(one) in _ONE), sep
        if body is not None and body.type == "call" and self.t(body.child_by_field_name("function")) == "filter" and len(got := self.args(body)) == 2:
            way = self._each(True, got[1], got[0], False)
            return way and (way[0], way[1], sep)
        return None

    def _php(self, name, recv, args, n):
        if name == "strtr":
            a, b = (self.word(args[1]), self.word(args[2])) if len(args) == 3 else (None, None)
            return (args[0], ALL - set(a), "".join(sorted(set(b)))) if a and b and len(a) == len(b) else None
        if len(args) != 3:                                   # 넷째 인자는 몇 번 바꿀지다
            return None
        if name in ("str_replace", "str_ireplace"):
            return self._lit(args[2], args[0], args[1])
        rx = _bare(args[0])
        if rx.type != "array_creation_expression":
            return self._rx(args[2], rx, args[1])
        to, keep = self.words(args[1]), ALL
        for c in rx.named_children:
            got = self.rule(c.named_children[-1]) if c.named_child_count else None
            keep &= kept(got[0]) if got else ALL
        return args[2], keep, None if to is None else "".join(to)

    def _java(self, name, recv, args, n):
        if name == "replaceAll" and recv is not None and _bare(recv).type == "method_invocation" and self.t(_bare(recv).child_by_field_name("name")) == "matcher" and len(args) == 1:
            m = _bare(recv)                                  # P.matcher(q).replaceAll("")
            return self._rx(self.args(m)[0], m.child_by_field_name("object"), args[0]) if self.args(m) and m.child_by_field_name("object") is not None else None
        if len(args) != 2 or recv is None:
            return None
        return self._rx(recv, args[0], args[1]) if name == "replaceAll" else self._lit(recv, args[0], args[1])

    def _kotlin(self, name, recv, args, n):
        if name in ("filter", "filterNot", "map"):
            cb = next((c for c in n.named_children if c.type == "annotated_lambda"), args[-1] if args else None)
            return self._each(name != "map", recv, cb, False, name == "filterNot") if cb is not None and recv is not None else None
        if len(args) != 2 or recv is None:
            return None
        if self.rule(recv) and _bare(recv).type not in _STR:                     # Regex("[^a-z]").replace(q, "")
            return self._rx(args[0], recv, args[1])
        return self._lit(recv, args[0], args[1]) if _bare(args[0]).type in _STR else self._rx(recv, args[0], args[1])

    def _csharp(self, name, recv, args, n):
        if recv is None:
            return None
        if name in ("Where", "Select"):
            return self._each(name == "Where", recv, args[0], False) if len(args) == 1 else None
        if self.t(recv).rpartition(".")[2] == "Regex":
            return self._rx(args[0], args[1], args[2]) if len(args) >= 3 else None
        if len(args) != 2:
            return None
        return self._rx(args[0], recv, args[1]) if _bare(recv).type not in _STR and self.rule(recv) else self._lit(recv, args[0], args[1])

    def _go(self, name, recv, args, n):
        if name in ("ReplaceAllString", "ReplaceAllLiteralString"):
            return self._rx(args[0], recv, args[1]) if len(args) == 2 and recv is not None else None
        if name == "Map":
            return self._each(False, args[1], args[0], True) if len(args) == 2 and recv is not None and self.t(recv) == "strings" else None
        if recv is not None and _bare(recv).type in _CALLS and self.t(recv).startswith("strings.NewReplacer(") and len(args) == 1:
            got = [self.word(x) for x in self.args(_bare(recv))]
            return None if None in got else (args[0], ALL - {x for x in got[::2] if len(x) == 1}, "".join(got[1::2]))
        if recv is None or self.t(recv) != "strings" or len(args) != (3 if name == "ReplaceAll" else 4) or len(args) == 4 and self.t(args[3]) != "-1":
            return None
        return self._lit(args[0], args[1], args[2])

    def _ruby(self, name, recv, args, n):
        if recv is None or not args:
            return None
        if name in ("tr", "delete"):
            s = self.word(args[0])
            got = _items(s[1:] if s[0] == "^" and len(s) > 1 else s) if s else None
            keep = ALL if got is None else got if s[0] == "^" and len(s) > 1 else ALL - got
            to = "" if name == "delete" else self.word(args[1]) if len(args) == 2 else None
            return recv, keep, to and _plain(_items(to) or ALL)
        if len(args) != 2:
            return None
        return self._lit(recv, args[0], args[1]) if _bare(args[0]).type in _STR else self._rx(recv, args[0], args[1])

    # -------------------------------------------------------------- 한 글자씩 고르기
    def _each(self, picks: bool, seq, cb, one: bool, flip: bool = False) -> tuple | None:
        """글자마다 부르는 콜백. picks: 참인 것만 남긴다 · 아니면 콜백이 돌려준 것으로 바꾼다"""
        cb = _bare(cb)
        if cb.type == "annotated_lambda":
            cb = next((c for c in cb.named_children if c.type == "lambda_literal"), cb)
        if cb.type in _NAMES or cb.type in ("callable_reference", "method_reference"):            # char.IsDigit · str.isalnum · Char::isDigit
            got = _ASKS.get(self.t(cb).replace("::", ".").rpartition(".")[2].lower().replace("_", ""))
            return (seq, ALL - got if flip else got, "") if picks and got is not None else None
        ps = cb.child_by_field_name("parameters") or cb.child_by_field_name("parameter") or next((c for c in cb.named_children if "parameter" in c.type), None)
        who = {x for x in self.t(ps).replace("(", " ").replace(")", " ").replace(",", " ").replace(":", " ").split() if x.isidentifier()} if ps is not None else {"it"}
        body = cb.child_by_field_name("body") or next((c for c in reversed(cb.named_children) if c != ps), None)
        if body is None:
            return None
        if self.fam == "go":
            return seq, self._ways(body, who, ALL), ""
        if body.type in ("statement_block", "block", "statements", "compound_statement"):
            got = [c for c in body.named_children if c.type != "comment"]
            if len(got) != 1:
                return None
            body = got[0].named_children[0] if got[0].type == "return_statement" and got[0].named_child_count else got[0]
        if not picks:
            return seq, self._gives(body, who, ALL, one), ""
        got = self._pred(body, who, one)
        if got is None or flip and not got[1]:
            return None
        return seq, ALL - got[0] if flip else got[0], ""

    def _gives(self, n, who: set, have: frozenset, one: bool) -> frozenset:
        """한 글자를 받아 내놓는 식에 남는 글자: c · "_" · c if c.isalnum() else "_\""""
        n = _bare(n)
        if n.type in ("identifier", "simple_identifier"):
            return have if self.t(n) in who else ALL
        if (s := self.word(n)) is not None:
            return frozenset(s) & ALL
        if n.type in ("conditional_expression", "ternary_expression", "if_expression"):
            if self.fam == "python":
                yes, ask, no = n.named_children if n.named_child_count == 3 else (None, None, None)
            else:
                ask, yes, no = (n.child_by_field_name(x) for x in ("condition", "consequence", "alternative"))
                if yes is None and n.named_child_count == 3:
                    ask, yes, no = n.named_children
            if yes is None or no is None:
                return ALL
            got = self._pred(ask, who, one)
            return self._gives(yes, who, have & got[0] if got else have, one) | self._gives(no, who, have - got[0] if got and got[1] else have, one)
        name, parts = self.call(n)
        recv = next((c for c, k in parts if k == "recv" and c is not None), None)
        if name in _SAME and recv is not None:
            return self._gives(recv, who, have, one)
        return ALL

    def _ways(self, n, who: set, have: frozenset) -> frozenset:
        """Go 의 함수 본문에서 돌려주는 글자: if unicode.IsLetter(r) { return r }; return -1"""
        out = frozenset()
        todo = [x for c in n.named_children for x in (c.named_children if c.type == "statement_list" else (c,)) if x.type != "comment"]
        for x in todo:
            if x.type == "return_statement":
                v = _bare(x.named_children[0]) if x.named_child_count else None
                if v is None or v.type == "unary_expression":                    # return -1: 버린다
                    return out
                if v.type == "call_expression" and (got := self.args(v)) and self.t(v).startswith("unicode.To"):
                    v = got[0]
                return out | self._gives(v, who, have, True)
            if x.type == "if_statement" and x.child_by_field_name("alternative") is None and x.child_by_field_name("initializer") is None:
                got = self._pred(x.child_by_field_name("condition"), who, True)
                out |= self._ways(x.child_by_field_name("consequence"), who, have & got[0] if got else have)
                have = have - got[0] if got and got[1] else have
            elif x.type == "expression_switch_statement" and x.child_by_field_name("value") is None:
                for c in x.named_children:
                    if c.type == "default_case":
                        out |= self._ways(c, who, have)
                    elif c.type == "expression_case":
                        some = [self._pred(e, who, True) for e in c.child_by_field_name("value").named_children]
                        hit = frozenset().union(*(g[0] for g in some)) if None not in some else ALL
                        out |= self._ways(_Body(c), who, have & hit)
                        have = have - hit if None not in some and all(g[1] for g in some) else have
            else:
                return ALL
        return out

    def _pred(self, n, who: set, one: bool) -> tuple | None:
        """이 물음에 참인 글자들 → (글자들, 꼭 맞는가). 모르면 None. one: 받는 것이 한 글자인 것이 분명하다"""
        n = _bare(n)
        t, kids = n.type, n.named_children
        op = next((self.t(c) for c in n.children if not c.is_named and c.type not in ("(", ")")), "")
        if t in ("boolean_operator", "binary_expression", "conjunction_expression", "disjunction_expression") and len(kids) == 2 and op in ("or", "||", "and", "&&"):
            a, b = self._pred(kids[0], who, one), self._pred(kids[1], who, one)
            if op in ("or", "||"):
                return (a[0] | b[0], a[1] and b[1]) if a and b else None
            return (a[0] & b[0], a[1] and b[1]) if a and b else (a or b) and ((a or b)[0], False)
        if t in ("not_operator", "unary_expression", "prefix_unary_expression", "prefix_expression") and len(kids) == 1 and op in ("not", "!"):
            got = self._pred(kids[0], who, one)
            return (ALL - got[0], True) if got and got[1] else None
        if t == "comparison_operator" and len(kids) == 3:    # "a" <= c <= "z"
            signs = [self.t(c) for c in n.children if not c.is_named]
            pair = [self._cmp(kids[i], signs[i], kids[i + 1], who) for i in (0, 1)] if len(signs) == 2 else [None]
            return (pair[0] & pair[1], True) if None not in pair else None
        if t in ("comparison_operator", "binary_expression", "in_expression", "equality_expression", "comparison_expression") and len(kids) == 2:
            sign = " ".join(self.t(c) for c in n.children if not c.is_named)
            got = self._cmp(kids[0], sign, kids[1], who)
            return None if got is None else (got, True)
        name, parts = self.call(n)
        if not name:
            return None
        recv, args = next((c for c, k in parts if k in ("recv", "pkg") and c is not None), None), self.args(n)
        mine = [x for x in ([recv] if recv is not None else []) + args if self.t(_bare(x)) in who]
        if len(mine) != 1:
            return None
        if (got := _ASKS.get(name.lower().replace("_", ""))) is not None:
            return got, True
        if recv is None or not args or mine[0] == recv:
            return None
        if name in ("includes", "contains", "Contains", "has", "ContainsRune", "include?"):
            got = self.chars(args[0] if self.t(recv) == "strings" else recv)
            return None if got is None else (got, True)
        if one and name in ("test", "match", "search", "fullmatch", "matches", "IsMatch", "MatchString"):
            got = self.rule(args[0] if self.t(recv) in ("re", "Regex") and len(args) == 2 else recv)
            left = kept(got[0]) if got else ALL
            return None if left == ALL else (ALL - left, True)
        return None

    def _cmp(self, a, op: str, b, who: set) -> frozenset | None:
        a, b = _bare(a), _bare(b)
        if op in ("in", "not in", "!in"):
            got = self.chars(b) if self.t(a) in who else None
            return got if got is None or op == "in" else ALL - got
        if self.t(b) in who:
            a, b, op = b, a, {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, op)
        s = self.word(b) if self.t(a) in who else None
        if s is None or len(s) != 1:
            return None
        way = {"==": s, "===": s, "!=": ALL - {s}, "!==": ALL - {s}, "<": {c for c in ALL if c < s}, "<=": {c for c in ALL if c <= s}, ">": {c for c in ALL if c > s}, ">=": {c for c in ALL if c >= s}}.get(op)
        return None if way is None else frozenset(way)

    def chars(self, n, deep: int = 0) -> frozenset | None:
        """글자를 모아 둔 것: "-_." · string.ascii_letters + "-" · set("abc") · 'a'..'z' · ALLOWED"""
        n = _bare(n)
        if (s := self.word(n)) is not None:
            return frozenset(s) & ALL
        text = self.t(n)
        if text in _BOXES:
            return _BOXES[text]
        kids = n.named_children
        if deep > 8:
            return None
        if n.type in ("binary_operator", "binary_expression") and len(kids) == 2 and any(self.t(c) in ("+", "|") for c in n.children if not c.is_named):
            a, b = self.chars(kids[0], deep + 1), self.chars(kids[1], deep + 1)
            return None if a is None or b is None else a | b
        if n.type == "range_expression" and len(kids) == 2:
            a, b = self.word(kids[0]), self.word(kids[1])
            return frozenset(c for c in ALL if a <= c <= b) if a and b and len(a) == len(b) == 1 else None
        if n.type in ("list", "set", "tuple", "array", "array_creation_expression", "collection_expression"):
            got = [self.word(c) for c in kids]
            return None if None in got or any(len(x) != 1 for x in got) else frozenset(got) & ALL
        if n.type in _CALLS and text.split("(")[0].rpartition(".")[2] in ("set", "frozenset", "list", "tuple", "Set", "setOf", "listOf", "charArrayOf"):
            got = [self.chars(c, deep + 1) for c in self.args(n)]
            return None if None in got or not got else frozenset().union(*got)
        if n.type in _NAMES and (v := self.look(text)) is not None:
            return self.chars(v, deep + 1)
        return None


class _Body:
    """switch 의 한 갈래를 본문처럼 읽는다 (물은 식은 뺀다)"""

    def __init__(self, case):
        self.named_children = case.named_children[1:]


def _marked(have: dict, olds: frozenset, new: str) -> dict:
    """한 번 바꾼 뒤의 {따옴표: 방법}. \\ 도 열쇠로 둔다: 이미 바꿔 적었다는 뜻이다"""
    if not olds:
        return {}                                            # 무엇을 바꾸는지 모른다
    q = next(iter(olds)) if len(olds) == 1 else ""
    if new in ("\\$&", "\\$0", "\\$1") or q and new == "\\" + q:             # 걸린 글자마다 앞에 \ 를 붙인다
        if "\\" in olds:                                     # 따옴표를 먼저 바꿨으면 그때 붙인 \ 까지 둘이 된다
            have = {**{k: v for k, v in have.items() if v != "s"}, "\\": "s"}
        return {**have, **{c: "s" for c in olds if c in "'\"`"}} if "\\" in have else {k: v for k, v in have.items() if k not in olds}
    if q and q in "'\"`" and new == q * 2:
        return {**have, q: "d"}
    if q == "'" and new in ("'\\''", "'\"'\"'"):
        return {**have, q: "h"}
    if new.replace("\\\\", "").endswith("\\") or any(c in new for c in "'\"`"):
        return {}
    return {k: v for k, v in have.items() if k not in olds}


def _bare(n):
    """괄호 · 인자 껍질을 벗긴다"""
    while n.type in _WRAPS and n.named_child_count and (n.named_child_count == 1 or n.type in ("value_argument", "argument", "keyword_argument")):
        n = n.named_children[-1]
    return n


def _plain(chars) -> str:
    """바꿔 넣는 글자들. 걸린 글자를 도로 넣는 표시($& · $1)로 읽히지 않게 $ 와 역빗금은 끝에 둔다"""
    return "".join(sorted(set(chars), key=lambda c: (c in "$\\", c)))


def _slashed(s: str) -> tuple | None:
    """/[^a-z]/gi · ~[^a-z]~u → (정규식, 깃발)"""
    if len(s) < 3 or s[0].isalnum() or s[0] in "\\ ":
        return None
    at = s.rfind({"(": ")", "{": "}", "[": "]", "<": ">"}.get(s[0], s[0]))
    return (s[1:at], s[at + 1:]) if at > 0 and (s[at + 1:] or "i").isalpha() else None


_SETS = frozenset(("variable_declarator", "assignment", "assignment_expression", "var_spec", "const_spec", "short_var_declaration", "property_declaration", "const_element", "property_element",
                   "public_field_definition", "field_definition"))


def _values(root, t) -> dict:
    """이 파일에서 이름에 넣은 식: {이름: 마디}. 서로 다른 것을 넣으면 None"""
    out, stack = {}, [root]
    while stack:
        n = stack.pop()
        stack.extend(n.named_children)
        if n.type not in _SETS or n.named_child_count < 2:
            continue
        left = n.child_by_field_name("name") or n.child_by_field_name("left") or n.child_by_field_name("property") or next((c for c in n.named_children if c.type == "variable_declaration"), n.named_children[0])
        right = n.child_by_field_name("value") or n.child_by_field_name("right") or n.named_children[-1]
        if right == left:
            continue
        name = t(left).split(":")[0].strip().replace("->", ".").rpartition(".")[2].lstrip("$@")
        out[name] = _bare(right) if name not in out or out[name] is not None and t(out[name]) == t(_bare(right)) else None
    return out


_SAME = frozenset("trim strip lstrip rstrip toLowerCase toUpperCase lower upper lowercase uppercase ToLower ToUpper Trim TrimSpace downcase upcase toString normalize toLocaleLowerCase chomp ToLowerInvariant ToUpperInvariant".split())
_ONE = frozenset(("c", "ch", "char", "chr", "letter", "r"))
_ASKS = {"isalnum": KINDS["alnum"], "isletterordigit": KINDS["alnum"], "isalpha": _LETTER, "isletter": _LETTER, "isalphabetic": _LETTER, "isdigit": _DIGIT, "isnumeric": _DIGIT, "isdecimal": _DIGIT, "isnumber": _DIGIT,
         "isspace": _SPACE, "iswhitespace": _SPACE, "iscontrol": _CTRL, "isisocontrol": _CTRL, "isprintable": ALL - _CTRL, "isidentifier": _WORD, "islower": _LOWER, "isupper": _UPPER, "islowercase": _LOWER, "isuppercase": _UPPER,
         "isasciiletter": _LETTER, "isasciidigit": _DIGIT, "isasciiletterordigit": KINDS["alnum"], "isasciihexdigit": KINDS["xdigit"]}
_BOXES = {"string.ascii_letters": _LETTER, "string.ascii_lowercase": _LOWER, "string.ascii_uppercase": _UPPER, "string.digits": _DIGIT, "string.hexdigits": KINDS["xdigit"],
          "string.punctuation": KINDS["punct"], "string.whitespace": _SPACE, "string.printable": ALL - _CTRL | _SPACE, "ascii_letters": _LETTER, "digits": _DIGIT}
# 글자를 거를 수 있는 부르기의 이름
NAMES = {"js": frozenset(("replace", "replaceAll", "filter", "map")), "python": frozenset(("sub", "replace", "translate", "join")), "php": frozenset(("preg_replace", "str_replace", "str_ireplace", "strtr")),
         "java": frozenset(("replaceAll", "replace")), "kotlin": frozenset(("replace", "filter", "filterNot", "map")), "csharp": frozenset(("Replace", "Where", "Select")),
         "go": frozenset(("ReplaceAllString", "ReplaceAllLiteralString", "ReplaceAll", "Replace", "Map")), "ruby": frozenset(("gsub", "gsub!", "tr", "delete"))}
