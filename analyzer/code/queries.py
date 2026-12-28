"""조회 조건을 적은 글에서 '연산자로 읽힐 수 있는 자리' 에 놓인 값만 고른다 (몽고DB 계열 · Prisma).

  { token: req.body.token }            보낸 것이 {"$ne": null} 이면 연산자가 된다          → 본다
  { token: { $eq: req.body.token } }   $eq 안의 것은 견주는 값일 뿐이다                    → 보지 않는다
  { token: `${req.body.token}` }       글로 이어 붙이면 객체가 남지 않는다                 → 보지 않는다
  { ...req.body } · { [name]: x }      이름까지 보내는 쪽이 정한다                         → 본다

글만 읽는다. 읽지 못한 것은 본다고 답한다."""
from __future__ import annotations

from .pathrules import close, split

# 그 안의 것이 값으로만 쓰이는 연산자
_VALUES = frozenset(("$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$all", "$size", "$exists", "$type", "$mod", "$options", "$regex", "$text", "$search", "$near", "$nearSphere", "$geoWithin", "$geoIntersects",
                     "$maxDistance", "$minDistance", "$limit", "$skip", "$count", "$sample"))
# 그 안에 다시 조건이 들어가는 연산자
_NESTS = frozenset(("$and", "$or", "$nor", "$not", "$match", "$elemMatch", "$facet"))
_QUOTES = "'\"`"


def key_name(text: str) -> bool:
    """질의문이 아니라 열쇠를 적은 글인가: `pad:${id}` · "user:" + id. SQL 은 낱말 사이에 빈칸이 있다"""
    said, i, n = [], 0, len(text)
    while i < n:
        q = text[i]
        i += 1
        if q not in "\"'`":
            continue
        while i < n and text[i] != q:
            if q == "`" and text[i:i + 2] == "${":
                i = close(text, i + 1)
            elif text[i] == "\\":
                i += 1
                said.append(" ")
            else:
                said.append(text[i])
            i += 1
        i += 1
    s = "".join(said)
    return bool(s) and any(c in s for c in ":/_|#-") and all(c.isalnum() or c in ":/_|#-.@" for c in s)


def cells(text: str) -> list:
    """객체를 적은 글의 칸들 [(이름, 값의 글)]. { token } 은 값도 그 이름이다. 펼친 것(...x)과 계산한 이름([k]: v)은 이름이 빈 글이다. 객체를 적은 글이 아니면 빈 목록"""
    s = text.strip()
    if not s.startswith("{") or not s.endswith("}") or close(s, 0) < len(s) - 1:
        return []
    out = []
    for x in split(s[1:-1]):
        if x.startswith("..."):
            out.append(("", x[3:].strip()))
        elif x.startswith("["):
            j = close(x, 0)
            out += [("", x[1:j].strip()), ("", x[j + 1:].lstrip(" :").strip())]
        else:
            q = x[:1] if x[:1] in _QUOTES else ""
            name, colon, value = (x[1:].partition(q)[0], ":", x[1:].partition(q)[2].lstrip(" :")) if q else x.partition(":")
            out.append((name.strip(), value.strip() if colon else name.strip()))
    return out


def texty(text: str) -> bool:
    """이 식의 값이 객체일 수 없는가: 따옴표로 적은 글 · `…${x}` · x + "" · 수"""
    s = text.strip()
    while s.startswith("(") and close(s, 0) == len(s) - 1:
        s = s[1:-1].strip()
    if not s:
        return False
    if s[0].isdigit() or s in ("true", "false", "null", "undefined"):
        return True
    parts, start, i, n = [], 0, 0, len(s)
    while i < n:
        c = s[i]
        if c in _QUOTES:
            i = _shut(s, i)
        elif c in "([{":
            i = close(s, i)
        elif c in "?|&<>=" or c == "/" and s[i:i + 2] == "//":          # 갈래가 있는 식은 읽지 않는다
            return False
        elif c == "+" and s[i:i + 2] != "++":
            parts.append(s[start:i])
            start = i + 1
        i += 1
    parts.append(s[start:])
    return any(len(p.strip()) > 1 and p.strip()[0] in _QUOTES and _shut(p.strip(), 0) == len(p.strip()) - 1 for p in parts)


def _shut(s: str, i: int) -> int:
    """따옴표가 닫히는 자리. `…${ `…` }…` 처럼 안에 또 적은 것은 건너뛴다"""
    q, j, n = s[i], i + 1, len(s)
    while j < n:
        if s[j] == "\\":
            j += 1
        elif q == "`" and s.startswith("${", j):
            d, j = 1, j + 2
            while j < n and d:
                if s[j] in _QUOTES:
                    j = _shut(s, j)
                d += (s[j:j + 1] == "{") - (s[j:j + 1] == "}")
                j += 1
            continue
        elif s[j] == q:
            return j
        j += 1
    return n


def loose(text: str) -> list | None:
    """몽고 조건에서 연산자로 읽힐 수 있는 자리의 식들. 조건을 적은 글이 아니어서 고를 수 없으면 None"""
    s = text.strip()
    if texty(s):
        return []
    if not s.startswith(("{", "[")) or close(s, 0) < len(s) - 1:
        return None
    out, work = [], [("", s)]
    for key, v in work:                                      # work 는 도는 동안 길어진다
        if len(work) > 400:
            return None
        if texty(v) or key in _VALUES:
            continue
        if v.startswith("{") and close(v, 0) == len(v) - 1:
            for k, x in cells(v):
                if k.startswith("$") and k not in _VALUES and k not in _NESTS:          # $project · $group · $expr: 글 하나로도 다른 칸을 가리킨다
                    out.append(x)
                else:
                    work.append((k, x))
        elif v.startswith("[") and close(v, 0) == len(v) - 1:
            if key in _NESTS or v is s:
                work += [("", x) for x in split(v[1:-1])]    # 보통 칸에 적은 목록은 통째로 견준다
        else:
            out.append(v)
    return out


def scripts(text: str) -> list | None:
    """몽고 조건에서 코드로 읽히는 칸의 식들: { $where: "this.a == '" + x + "'", b: y } → ["this.a == '" + x + "'"]. 그런 칸이 보이지 않으면 None"""
    s = text.strip()
    if not s.startswith(("{", "[")) or close(s, 0) < len(s) - 1:
        return None
    out, work = [], [s]
    for v in work:                                           # work 는 도는 동안 길어진다
        if len(work) > 400:
            return None
        if v.startswith("[") and close(v, 0) == len(v) - 1:
            work += split(v[1:-1])
        for k, x in cells(v):
            if k in ("$where", "$function", "$accumulator"):
                out.append(x)
            elif x[:1] in "{[" and x:
                work.append(x)
    return out or None


def direct(text: str) -> list:
    """Prisma 의 where 칸에 그대로 놓인 값들: { where: { token: req.body.token, email } } → [req.body.token, email]. 이미 연산자를 적은 것({ name: { contains: q } })은 뺀다"""
    out, work = [], [v for k, v in cells(text) if k == "where"]
    for w in work:
        for k, v in cells(w):
            if k in ("AND", "OR", "NOT"):
                work += split(v[1:-1]) if v.startswith("[") and v.endswith("]") else [v]
            elif v.startswith("{"):
                out += [y for n, y in cells(v) if n == "equals" and not texty(y)]
            elif not v.startswith("[") and not texty(v):
                out.append(v)
    return out
