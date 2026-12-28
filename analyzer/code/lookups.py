"""고정된 표에서 고른 값: ORDER BY 뒤의 COLS[입력] 은 입력이 아니라 표에 적힌 글이다.

표를 만든 자리를 찾아 읽는다. 내용이 적혀 있고 그 밖에 바깥 값을 넣는 곳이 보이지 않을 때만 고정된 표로 본다. 못 찾으면 전처럼 키가 그대로 나올 수 있다고 본다."""
from __future__ import annotations

import re

from .pathrules import close, split
from .held import Held
from .routeforms import Forms
from .typed import Enums

# 표를 만드는 말: Object.freeze({…}) · Map.of(…) · new Dictionary<string, string> {…} · map[string]string{…} · array(…)
_MAKE = frozenset(("new", "object", "freeze", "map", "of", "ofentries", "entry", "copyof", "collections", "unmodifiablemap", "unmodifiablelist", "unmodifiableset", "immutablemap", "immutablelist",
                   "immutableset", "arrays", "aslist", "mapof", "mutablemapof", "hashmapof", "linkedmapof", "listof", "setof", "arrayof", "dict", "ordereddict", "mappingproxytype", "types",
                   "frozenset", "set", "tuple", "list", "array", "hashmap", "treemap", "linkedhashmap", "concurrenthashmap", "dictionary", "sorteddictionary", "readonlydictionary", "immutabledictionary",
                   "hashset", "string", "int", "int64", "bool", "rune", "byte", "any", "interface", "w", "i"))
_WRITES = frozenset(("set", "put", "add", "push", "append", "update", "unshift", "insert", "extend", "merge", "merge!", "putall", "addall", "setdefault", "tryadd", "store", "putifabsent",
                     "computeifabsent", "compute", "splice", "addrange", "offsetset", "replaceall"))
_INTO = ("assign(", "extend(", "merge(", "defaults(", "array_push(", "array_unshift(", "array_splice(", "setattr(")
_WORD = re.compile(r"\w+")


def _literal(t: str) -> bool:
    """글자 · 숫자만 적혀 있는가"""
    out, i, n = [], 0, len(t)
    while i < n:
        if t[i] in "\"'`":
            q, a = t[i], i + 1
            i += 1
            while i < n and t[i] != q:
                i += 2 if t[i] == "\\" else 1
            if q != "'" and any(x in t[a:i] for x in ("${", "#{", "$")):
                return False
        else:
            out.append(t[i])
        i += 1
    return all(w.isdigit() or w.lower() in ("true", "false", "null", "none", "nil") for w in _WORD.findall("".join(out)))


def _plain(v: str) -> bool:
    """표에 글자와 숫자만 적혀 있는가: { a: "name", b: 3 }"""
    out, i, n = [], 0, len(v)
    while i < n:
        if v[i] in "\"'`":
            q, a = v[i], i + 1
            i += 1
            while i < n and v[i] != q:
                i += 2 if v[i] == "\\" else 1
            if q != "'" and any(x in v[a:i] for x in ("${", "#{", "$")):
                return False
            out.append('"')
        else:
            out.append(v[i])
        i += 1
    t = "".join(out)
    if t[:3] in ("%w[", "%i[", "%w("):
        return True
    for m in _WORD.finditer(t):
        w, after, before = m.group(0), t[m.end():].lstrip()[:2], t[:m.start()][-1:]
        if not (w.isdigit() or w.lower() in ("true", "false", "null", "none", "nil") or w.lower() in _MAKE or after[:1] == ":" and after != "::" or after == "=>" or before == ":" and t[:m.start()][-2:] != "::"):
            return False
    return True


def _statement(t: str, i: int) -> str:
    """t[i] 부터 그 문장의 끝까지"""
    a, n = i, len(t)
    while i < n:
        c = t[i]
        if c in "([{":
            i = close(t, i)
        elif c in "\"'":
            i += 1
            while i < n and t[i] != c and t[i] != "\n":
                i += 2 if t[i] == "\\" else 1
        elif c in ";)]}" or c == "\n" and t[a:i].strip() and not t[a:i].rstrip().endswith(("=", "(", ",", "new", "{")) and not t[i:].lstrip()[:1] in (".", "{"):
            break
        i += 1
    return t[a:i].strip()


def _filled(v: str) -> bool | None:
    """표를 적은 식인가. True 내용이 있다 · False 빈 표 · None 표가 아니다"""
    v = v.strip()
    while v[:1] == "&":
        v = v[1:]
    if v[:3] in ("%w[", "%i[", "%w("):
        return bool(v[3:].strip("]) \n"))
    while v.startswith(("map[", "[")) and (j := close(v, v.find("["))) < len(v) - 1 and (v[j + 1:j + 2].isalpha() or v[j + 1:j + 2] in "*[" and v[j + 1:j + 2]):          # map[string][]string{…} · []string{…}
        v = v[j + 1:].lstrip("*")
        if (k := v.find("{")) > 0 and all(ch.isalnum() or ch in "_." for ch in v[:k]):
            v = v[k:]
    i = min((k for k in (v.find("("), v.find("["), v.find("{")) if k >= 0), default=-1)
    if i < 0:
        return None
    head, d = "", 0
    for ch in v[:i]:                                         # Dictionary<string, List<int>> 의 꺾쇠 안은 형이다
        d += (ch == "<") - (ch == ">")
        head += ch if d == 0 and ch != ">" else " "
    if any(w.lower() not in _MAKE for w in _WORD.findall(head)):
        return None
    j = close(v, i)
    body, rest = v[i + 1:j].strip(), v[j + 1:].strip()
    if v[i] == "(" and body[:1] in ("[", "{") or v[i] == "(" and body.split("(")[0].split(".")[-1].strip().lower() in _MAKE and "(" in body:          # Object.freeze({…}) · new Map([[…]]) · unmodifiableMap(Map.of(…))
        inner = _filled(body)
        return inner if inner is not None else bool(body)
    if not body and rest[:1] in ("{", "["):                  # new() { ["a"] = "b" } · new Dictionary<string, string>() { … }
        return _filled(rest)
    return bool(body.strip("[]{}() \n"))


def asked(cond: str) -> tuple | None:
    """표에 있는 키인지 묻는 조건 → (표, 키, 없을 때 들어가는가). !COLS[s] · !(s in COLS) · !isset($cols[$s]) · COLS[s] === undefined"""
    t, no = cond.strip(), False
    for _ in range(4):
        if t[:1] == "(" and close(t, 0) == len(t) - 1:
            t = t[1:-1].strip()
        elif t[:1] == "!" and t[1:2] != "=":
            t, no = t[1:].strip(), not no
        elif t.startswith("not "):
            t, no = t[4:].strip(), not no
    for end in ("=== undefined", "== undefined", "=== null", "== null", "is None", "=== 'undefined'", "=== \"undefined\"", "== nil", ".nil?"):
        if t.endswith(end):
            t, no = t[:-len(end)].strip().removeprefix("typeof ").strip(), not no
            break
    for fn in ("isset(", "Object.hasOwn(", "array_key_exists("):
        if t.startswith(fn) and close(t, len(fn) - 1) == len(t) - 1:
            t = t[len(fn):-1].strip()
            if fn != "isset(":
                xs = split(t)
                if len(xs) != 2:
                    return None
                t = f"{xs[0]}[{xs[1]}]" if fn == "Object.hasOwn(" else f"{xs[1]}[{xs[0]}]"
    if ".hasOwnProperty(" in t and t.endswith(")"):
        a, _, b = t.partition(".hasOwnProperty(")
        t = f"{a}[{b[:-1]}]"
    a, word, b = t.partition(" in ")
    if word:
        table, key = b.strip(), a.strip()
    elif t.endswith("]") and (i := t.find("[")) > 0 and close(t, i) == len(t) - 1:
        table, key = t[:i], t[i + 1:-1].strip()
    else:
        return None
    key = key.removeprefix("$")
    return (table, key, no) if key.isidentifier() and table.replace("$", "").replace("::", ".").replace("->", ".").replace(".", "").isidentifier() else None


class Lookups:
    def __init__(self, g):
        self.g, self.memo, self.seen, self.enums, self.forms, self.held = g, {}, {}, Enums(g), Forms(g), Held(g)

    def known(self, fn: dict, recv: str) -> int:
        """이 함수에서 recv 라고 적은 것이 고정된 표인가. 0 모른다 · 1 값이 표에서만 온다 · 2 표의 값이 모두 글자 · 숫자다"""
        k = (fn["id"], recv)
        if k not in self.memo:
            self.memo[k] = 0
            try:
                self.memo[k] = self._known(fn, recv)
            except (IndexError, KeyError, OSError):
                pass
        return self.memo[k]

    def _known(self, fn: dict, recv: str) -> int:
        r = recv.strip()
        while r.startswith("(") and r.endswith(")"):
            r = r[1:-1].split(" as ")[0].strip()
        r = r.rstrip("?!").replace("$", "")
        repo, file, g = fn["repo"], fn["file"], self.g
        if fn["lang"] == "php" and (r == "GLOBALS" or r.startswith("GLOBALS[")):          # $GLOBALS["cfg"][$k]: 담아 둔 것 가운데 하나다. 무엇을 담았는지는 $GLOBALS 로 따라간다
            return 1
        if len(r) < 400 and r[-1:] in ("}", "]", ")") and _filled(r):          # ({ a: "x" })[k]: 그 자리에 적은 표
            return 1 + _plain(r)
        for own in ("this.", "self.", "this->", "this?->", "self::", "static::", "@@", "@", "cls."):
            if r.startswith(own):
                name = r[len(own):]
                return self.fixed(repo, file, 0, 0, name) if name.isidentifier() else 0
        for sep in ("::", "."):                              # Config::COLS · Sorts.COLS
            cls, dot, name = r.rpartition(sep)
            if dot:
                cls = cls.replace("::", "\\").split("\\")[-1].split(".")[-1]
                if not name.isidentifier() or not cls.isidentifier():
                    return 0
                cs = g.classes.get((repo, cls)) or []
                if len(cs) == 1:
                    return self.fixed(repo, cs[0]["file"], 0, 0, name)
                at = self._imported(repo, file, cls) if not cs else []
                return self.fixed(repo, at[0][1], 0, 0, name) if len(at) == 1 else 0
        if not r.isidentifier():
            return 0
        if self.enums.has(repo, r):                          # Color[q]: 열거형의 값 가운데 하나
            return 1
        a, z = fn["line"], fn.get("end_line") or fn["line"]
        around = [fn] if fn["kind"] == "file" else sorted((f for f in g.funcs_in_file(repo, file) if f["kind"] != "file" and f["line"] <= a and (f.get("end_line") or f["line"]) >= z), key=lambda f: ((f.get("end_line") or 0) - f["line"], f["id"] != fn["id"]))
        for f in around:
            if r in [str(p).lstrip("$*&").split("=")[0].split(":")[0].strip() for p in f.get("params") or ()]:
                return 0
            if rows := (f.get("assigns") or {}).get(r):
                outs = {a.get("from_include") for a in rows}
                if None not in outs:                         # PHP: include 한 파일에 적어 둔 표
                    return min(self.fixed(repo, o, 0, 0, r) for o in sorted(outs))
                return self.fixed(repo, file, *((0, 0) if f["kind"] == "file" else (f["line"], f.get("end_line") or f["line"])), r)
        if fn["lang"] == "php" and fn["kind"] != "file" and "$" in recv:
            return 0                                         # PHP 함수 안에서는 바깥 변수가 보이지 않는다
        if got := self.fixed(repo, file, 0, 0, r):
            return got
        if fn["lang"] == "go":
            here = file.rpartition("/")[0]
            return max((self.fixed(repo, f, 0, 0, r) for f in g.repo_files.get(repo, ()) if f != file and f.endswith(".go") and f.rpartition("/")[0] == here), default=0)
        at = self._imported(repo, file, r)
        return self.fixed(repo, at[0][1], 0, 0, at[0][2] or r) if len(at) == 1 else 0

    def _imported(self, repo: str, file: str, name: str) -> list:
        imp = ((self.g.funcs.get(self.g.file_scope.get((repo, file)) or "") or {}).get("imports") or {}).get(name)
        return [x for x in self.g._target_files(repo, file, name) if x[1] != file] if imp else []

    def fixed(self, repo: str, file: str, a: int, z: int, name: str) -> int:
        """이 줄들(0 이면 파일 전체)에서 그 이름의 표를 만든 자리와 넣는 자리를 모두 읽는다"""
        k = (repo, file, a, z, name)
        if k not in self.seen:
            self.seen[k] = self._fixed(repo, file, a, z, name)
        return self.seen[k]

    def _fixed(self, repo: str, file: str, a: int, z: int, name: str) -> int:
        ls = self.g._file_lines(repo, file) or []
        t = "\n".join(ls[a - 1:z] if a else ls)
        i, n, made, full, put, plain = t.find(name), len(name), False, False, False, True
        while i >= 0:
            j = i + n
            at, i = i, t.find(name, i + n)
            if at and (t[at - 1].isalnum() or t[at - 1] == "_") or t[j:j + 1].isalnum() or t[j:j + 1] == "_":
                continue
            line = t[t.rfind("\n", 0, at) + 1:at]
            head = line.strip()
            if head.startswith(("//", "#", "*", "/*", "--")) or head.endswith((".", "->", "::")) and not head.endswith(("this.", "self.", "this->", "self::", "static::", "cls.")):
                continue                                     # 주석 · 남의 것
            if head.rstrip("$ ").endswith(_INTO):
                return 0
            rest = t[j:j + 4000]
            if head.split(" ")[-1:] == ["enum"]:
                made = full = True
                continue
            r = rest.lstrip("!?")
            deep = False
            while r[:1] == "[" or r[:2] == "?.":
                if r[0] == "[":
                    e = close(r, 0)
                    deep, sub, r = True, r[1:e], r[e + 1:].lstrip("!?")
                else:
                    r = r[1:]
                    break
            r = r.lstrip(" ") if r[:1] == " " else r
            if r[:2] in ("==", "=>", "=~") or r[:1] in ("", ",", ")", "]", "}", ";", "\n") and not deep:
                continue
            if r[:1] in (".", "-") and (r[:1] == "." or r[:2] == "->"):
                w = _WORD.match(r[1:] if r[0] == "." else r[2:])
                m = w.group(0).lower() if w else ""
                p = r.find("(")
                if m in _WRITES and p >= 0 and not r[1:p].strip("->.! ").replace(w.group(0), "").strip("! "):
                    if deep or not _literal(r[p + 1:close(r, p)]):
                        return 0
                    put = True
                elif deep and "=" in (tail := r.split("\n")[0].split(";")[0]) and tail.lstrip("->.").lstrip("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789 ")[:1] == "=" and "==" not in tail and "=>" not in tail:
                    return 0                                 # COLS[k].label = …
                continue
            if r[:2] in ("<<", "+=", ".=", "||", "??", "|=", "&=") and (r[:2] in ("<<", "+=", ".=", "|=", "&=") or r[2:3] == "="):
                return 0
            if not deep and r[:1] == ":" and r[:2] not in ("::", ":="):          # COLS: Record<string, string> = {…}
                e = _typed(r)
                if e < 0:
                    continue
                r = r[e:]
            if r[:2] == ":=":
                r = r[1:]
            if r[:1] != "=":
                continue
            v = _statement(r, 1)
            if deep:
                if not (_literal(sub) and _literal(v)):
                    return 0
                put = True
                continue
            if file.endswith(".py") and head and head not in ("self.", "cls."):
                continue                                     # f(cols=x): 이름 붙인 인자다
            got = _filled(v)
            if got is None:
                return 0
            made, full, plain = True, full or got, plain and _plain(v)
        return 1 + plain if made and (full or put) else 0


def _typed(r: str) -> int:
    """': 형 = 값' 에서 = 의 자리. 형을 적은 것이 아니면 -1 ({ COLS: x } 의 쌍 · 라벨)"""
    i, n, deep = 1, min(len(r), 300), 0
    while i < n:
        c = r[i]
        if c in "([{":
            i = close(r, i)
        elif c == "<" or c == ">" and r[i - 1] != "=":       # Record<string, string>
            deep += 1 if c == "<" else -1
        elif c in ",;)}\n" and (c != "," or deep <= 0):
            return -1
        elif c == "=" and r[i + 1:i + 2] not in ("=", ">"):
            return i
        i += 1
    return -1
