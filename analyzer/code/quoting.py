"""따옴표 안에 넣을 값을 스스로 바꿔 적은 것이 정말 그 따옴표 안에 놓였는가

  value.replace(/"/g, '""')                    안에 든 " 를 두 번 적었다     → `… == "${esc(q)}"` 만 안전하다. `… == ${esc(q)}` 는 아니다
  "'" + str(v).replace("'", "''") + "'"        따옴표까지 스스로 붙였다      → 어디에 놓아도 안전하다

어느 따옴표를 어떻게 바꿨는지는 읽을 때 정해 둔다 (charset.Cut.esc). d 두 번 적기 · s 앞에 역빗금(역빗금을 먼저 바꿨을 때만) · h 셸의 홑따옴표를 닫았다 다시 열기.
여기서는 글을 만드는 식에서 그 자리가 어느 따옴표 안인지를 본다. 이어 붙이기(+ . &)와 끼워 넣기(${} #{} {}), %s 자리까지 읽고 그 밖은 모른다고 한다.
"""
from __future__ import annotations

from .pathrules import close, split

_Q = "'\"`"
# 유형마다 통하는 방법
GOOD = {"SQLI": "ds", "NOQL": "ds", "CODE": "s", "CMDI": "h", "XPATH": "d"}


def _opens(fam: str, t: str, k: int, q: str, pre: str) -> int:
    """글 안의 k 자리에서 값을 끼워 넣기 시작하는가 → 여는 괄호의 자리. 이름만 적은 것($name)은 -2, 아니면 -1"""
    two = t[k:k + 2]
    if fam == "js":
        return k + 1 if q == "`" and two == "${" else -1
    if fam == "python":
        return k if "f" in pre.lower() and t[k] == "{" and two != "{{" else -1
    if fam == "csharp":
        return k if "$" in pre and t[k] == "{" and two != "{{" else -1
    if fam == "ruby":
        return k + 1 if q in "\"`" and two == "#{" else -1
    if fam in ("php", "kotlin") and q == '"':
        return k + 1 if two == "${" else k if fam == "php" and two == "{$" else -2 if t[k] == "$" and (two[1:].isalpha() or two[1:] == "_") else -1
    return k + 1 if fam == "swift" and two == "\\(" else -1


def said(t: str, at: int, fam: str) -> str | None:
    """글을 만드는 식 t 에서 at 자리 앞에 글자로 적힌 것. 끼워 넣거나 이어 붙인 값은 \\0 으로 남긴다. 읽지 못하면 None"""
    out: list = []
    marks, k, n = [], 0, min(at, len(t))                     # marks: 괄호를 연 자리까지 모은 것의 길이
    while k < n:
        c = t[k]
        if c in _Q and not (fam in ("java", "go") and c == "'"):
            q = t[k:k + 3] if t[k:k + 3] in ('"""', "'''") else c
            j = k - 1
            while j >= 0 and (t[j].isalpha() or t[j] in "$@"):
                j -= 1
            pre, k = t[j + 1:k], k + len(q)
            raw = "r" in pre.lower() and fam == "python" or fam == "go" and c == "`" or "@" in pre
            while k < n and not t.startswith(q, k):
                i = _opens(fam, t, k, q[0], pre)
                if i >= 0:
                    e = close(t, i)
                    if e >= n:                               # 이 자리는 끼워 넣은 식 안이다
                        k = i + 1
                        got = said(t[k:], at - k, fam) if any(x in _Q for x in t[k:at]) else ""
                        return None if got is None else "".join(out) + got
                    out.append("\0")
                    k = e + 1
                elif i == -2:
                    out.append("\0")
                    k += 1
                    while k < n and (t[k].isalnum() or t[k] == "_"):
                        k += 1
                elif t[k] == "\\" and not raw:
                    out.append(t[k + 1:k + 2] if t[k + 1:k + 2] in "\"'`\\" else "\0")
                    k += 2
                else:
                    out.append(t[k])
                    k += 1
            if k >= n and not t.startswith(q, k):
                return "".join(out)                          # 이름만 끼워 넣은 자리: "… '$q'"
            k += len(q)
            continue
        if c in "([{":
            marks.append(len(out))
        elif c in ")]}":
            if not marks:
                return None
            del out[marks.pop():]
            out.append("\0")
        elif c == ",":
            if not marks:
                return None
            del out[marks[-1]:]
        elif c in "?:;<>=|" and not marks:                   # 고르는 식 · 견주는 식은 어느 쪽인지 모른다
            return None
        k += 1
    return "".join(out)


def inside(text: str) -> str:
    """이 글이 끝난 자리에서 열려 있는 따옴표"""
    q, i = "", 0
    while i < len(text):
        c = text[i]
        if q and c == "\\":
            i += 1
        elif q == c:
            q = ""
        elif not q and c in _Q:
            q = c
        i += 1
    return q


def _verb(fmt: str, nth: int) -> str | None:
    """nth 번째 %s 앞까지의 글"""
    i = 0
    while (i := fmt.find("%", i)) >= 0:
        if fmt[i + 1:i + 2] == "%":
            i += 2
            continue
        if nth == 0:
            return fmt[:i] if fmt[i + 1:i + 2] in ("s", "v") else None
        nth, i = nth - 1, i + 1
    return None


def quote_at(t: str, at: int, fam: str) -> str:
    """글을 만드는 식 t 의 at 자리가 놓인 따옴표. 따옴표 밖이거나 모르면 "" """
    i = t.find("(")
    if i > 0 and t[:i].rpartition(".")[2].lower() in ("sprintf", "format", "vsprintf") and close(t, i) >= at > i:          # sprintf("… '%s'", x)
        parts, k = split(t[i + 1:close(t, i)]), i + 1
        for n, x in enumerate(parts):
            k = t.find(x, k)
            if n and k <= at < k + len(x) and (fmt := said(parts[0], len(parts[0]), fam)) is not None:
                head = _verb(fmt, n - 1) if x.lstrip("(").startswith(t[at:at + 8]) else None
                return inside(head) if head is not None else ""
            k += len(x)
        return ""
    if fam == "python" and (i := t.rfind(" % ", 0, at)) > 0 and (fmt := said(t[:i], i, fam)) is not None:          # "… '%s'" % x
        rest = t[i + 3:].strip()
        parts = split(rest[1:-1]) if rest.startswith("(") and close(rest, 0) == len(rest) - 1 else [rest]
        nth = next((n for n, x in enumerate(parts) if x.startswith(t[at:at + 8])), -1)
        head = _verb(fmt, nth) if nth >= 0 else None
        return inside(head) if head is not None else ""
    got = said(t, at, fam)
    return inside(got) if got is not None else ""


def fenced(t: str, what: str, esc: str, cat: str, fam: str) -> bool:
    """식 t 에서 what 이 나오는 자리가 모두, 바꿔 적은 따옴표 안인가. esc: 따옴표와 방법을 차례로 적은 글 ("s 'd)"""
    good = {esc[i] for i in range(0, len(esc) - 1, 2) if esc[i + 1] in GOOD.get(cat, "")}
    i, seen = t.find(what) if good else -1, 0
    while i >= 0:
        j = i + len(what)
        if not (i and (t[i - 1].isalnum() or t[i - 1] in "_.") or t[j:j + 1].isalnum() or t[j:j + 1] == "_"):
            if (q := quote_at(t, i - (t[i - 1:i] in "$@" and i > 0), fam)) not in good or not q:
                return False
            if t.startswith((".join(", "->join("), j):       # 사이에 끼우는 글이 따옴표를 닫았다 다시 연다: "*${names.join('*" OR "*')}*"
                sep = said(x := t[j + t[j:].find("(") + 1:], close("(" + x, 0) - 1, fam)
                if sep is None or inside(q + sep) != q:
                    return False
            seen += 1
        i = t.find(what, j)
    return seen > 0
