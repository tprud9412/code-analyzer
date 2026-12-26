"""솔리디티(.sol) 읽기: 글자 → 낱말 → 계약 · 함수 · 상태 변수 · 문장 나무.

구문 분석기(tree-sitter)에 솔리디티가 들어 있지 않아 규칙에 필요한 만큼만 직접 읽는다. 문장은 (종류, 낱말 범위, 안쪽 문장)이고,
walk 는 문장마다 '여기까지 왔다면 이미 참인 조건'을 함께 준다: 앞선 require · 감싼 if · 맞지 않으면 끝내는 if."""
from __future__ import annotations

import re
from pathlib import Path

from ..common import to_utf8

_TOK = re.compile(r"""[A-Za-z_$][\w$]*|0[xX][0-9a-fA-F_]+|\d[\w.]*|=>|\*\*|&&|\|\||\+\+|--|[-+*/%&|^<>=!]=|<<|>>|->|\S""")
_VIS = {"public", "external", "internal", "private"}
_MUT = {"view", "pure", "payable", "constant"}
_PLACE = {"memory", "storage", "calldata", "indexed", "payable"}
_CLOSE = {"(": ")", "[": "]", "{": "}"}
_WORDS = {"if", "else", "for", "while", "do", "return", "emit", "throw", "try", "catch", "assembly", "unchecked", "new", "delete", "revert", "require", "assert", "break", "continue"}


def tokens(src: str) -> tuple:
    """→ (낱말들, 줄 번호들). 주석은 버리고 글은 따옴표째 한 낱말로 둔다"""
    T, N, i, line, n = [], [], 0, 1, len(src)
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += src.count("\n", i, j)
            i = j
        elif ch in "\"'":
            j = i + 1
            while j < n and src[j] != ch and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            T.append(src[i:min(j + 1, n)])
            N.append(line)
            i = j + 1
        else:
            m = _TOK.match(src, i)
            T.append(m.group())
            N.append(line)
            i = m.end()
    return T, N


class Stmt:
    """k: if for while do try unchecked block asm return throw expr. a~z: 그 문장(또는 조건)의 낱말 범위"""
    __slots__ = ("k", "a", "z", "body", "other", "line")

    def __init__(self, k, a, z, line, body=None, other=None):
        self.k, self.a, self.z, self.line, self.body, self.other = k, a, z, line, body or [], other or []


class Var:
    __slots__ = ("name", "type", "vis", "fixed", "line", "init", "home")

    def __init__(self, name, type_, vis, fixed, line, init, home):
        self.name, self.type, self.vis, self.fixed, self.line, self.init, self.home = name, type_, vis, fixed, line, init, home


class Fn:
    __slots__ = ("name", "kind", "params", "vis", "mut", "mods", "rets", "line", "end", "a", "z", "home", "_tree", "over", "head")

    def __init__(self, name, kind, home, line):
        self.name, self.kind, self.home, self.line, self.end = name, kind, home, line, line
        self.params, self.rets, self.vis, self.mut, self.mods, self.a, self.z, self._tree, self.over, self.head = [], [], "", set(), [], 0, 0, None, False, (0, 0)

    @property
    def open(self) -> bool:
        """누구나 거래를 보내 부를 수 있는 함수인가"""
        return self.kind in ("fallback", "receive") or self.kind == "function" and (self.vis in ("public", "external") or not self.vis and self.home.kind == "contract")

    @property
    def label(self) -> str:
        return f"{self.home.name}.{self.name}"

    @property
    def tree(self) -> list:
        if self._tree is None:
            self._tree = self.home.file.block(self.a, self.z)
        return self._tree

    def type_of(self, name: str) -> str:
        return next((t for t, n in [*self.params, *self.rets] if n == name), "")


class Contract:
    __slots__ = ("name", "kind", "abstract", "bases", "vars", "fns", "mods", "structs", "line", "end", "file", "using")

    def __init__(self, name, kind, abstract, file, line):
        self.name, self.kind, self.abstract, self.file, self.line, self.end = name, kind, abstract, file, line, line
        self.bases, self.vars, self.fns, self.mods, self.structs, self.using = [], {}, [], {}, {}, set()


class SolFile:
    def __init__(self, repo: str, path: str, src: str):
        self.repo, self.path, self.lines = repo, path, src.split("\n")
        self.T, self.N = tokens(src)
        self.pair = self._pairs()
        self.old, self.pragma, self.contracts, self.loose = False, "", [], []
        self._top()

    # ------------------------------------------------------------------ 낱말 다루기
    def _pairs(self) -> dict:
        out, stack = {}, []
        for i, t in enumerate(self.T):
            if t in _CLOSE:
                stack.append(i)
            elif t in (")", "]", "}"):
                while stack and _CLOSE[self.T[stack[-1]]] != t:
                    stack.pop()                              # 짝이 어긋난 글은 건너뛴다
                if stack:
                    j = stack.pop()
                    out[j] = i
                    out[i] = j
        return out

    def text(self, a: int, z: int) -> str:
        """낱말 범위 a ~ z(앞까지)를 읽기 좋은 글로"""
        out, last = [], ""
        for t in self.T[a:z]:
            if last and (last[-1].isalnum() or last[-1] in "_$\"'") and (t[0].isalnum() or t[0] in "_$\"'"):
                out.append(" ")
            out.append(t)
            last = t
        return "".join(out)

    def code(self, no: int) -> str:
        return self.lines[no - 1].strip() if 0 < no <= len(self.lines) else ""

    def upto(self, i: int, z: int, stop: str) -> int:
        """i 부터 괄호를 건너뛰며 stop 을 찾는다 (없으면 z)"""
        while i < z:
            t = self.T[i]
            if t == stop:
                return i
            i = self.pair.get(i, i) + 1 if t in _CLOSE else i + 1
        return z

    def split(self, a: int, z: int, sep: str = ",") -> list:
        """괄호 바깥의 sep 로 나눈 (a, z) 들"""
        out, i, start = [], a, a
        while i < z:
            t = self.T[i]
            if t == sep:
                out.append((start, i))
                start = i = i + 1
            else:
                i = self.pair.get(i, i) + 1 if t in _CLOSE else i + 1
        if start < z or out:
            out.append((start, z))
        return [x for x in out if x[0] < x[1]]

    # ------------------------------------------------------------------ 계약
    def _top(self) -> None:
        T, i, n = self.T, 0, len(self.T)
        while i < n:
            t = T[i]
            if t == "pragma":
                j = self.upto(i, n, ";")
                if i + 1 < n and T[i + 1] == "solidity":
                    self.pragma = "".join(T[i + 2:j])
                    self.old = _old(T[i + 2:j])
                i = j + 1
            elif t in ("contract", "library", "interface") and i + 2 < n and T[i + 1].isidentifier():
                j = i + 2
                while j < n and T[j] != "{":
                    j = self.pair.get(j, j) + 1 if T[j] == "(" else j + 1
                c = Contract(T[i + 1], t, i > 0 and T[i - 1] == "abstract", self, self.N[i])
                if j > i + 2 and T[i + 2] == "is":
                    c.bases = [T[self._last(a, z)] for a, z in self.split(i + 3, j)]
                end = self.pair.get(j, n)
                c.end = self.N[min(end, n - 1)]
                self.contracts.append(c)
                self._members(c, j + 1, end)
                i = end + 1
            else:
                i += 1

    def _last(self, a: int, z: int) -> int:
        """Base(인자) · pkg.Base → 이름 낱말의 자리"""
        at = a
        for i in range(a, z):
            if self.T[i] == "(":
                break
            if self.T[i].isidentifier():
                at = i
        return at

    def _members(self, c: Contract, a: int, z: int) -> None:
        T, i = self.T, a
        while i < z:
            t = T[i]
            nxt = T[i + 1] if i + 1 < z else ""
            if t == "function" or t in ("constructor", "fallback", "receive") and nxt == "(" or t == "modifier":
                i = self._function(c, i, z)
            elif t == "struct" and nxt.isidentifier():
                j = i + 2
                end = self.pair.get(j, z)
                c.structs[nxt] = {n: ty for p, q in self.split(j + 1, end, ";") for ty, n in [self._param(p, q)] if n}
                i = end + 1
            elif t == "enum":
                i = self.pair.get(self.upto(i, z, "{") if "{" in T[i:i + 3] else i + 2, z) + 1
            elif t in ("event", "error", "type", "using"):
                j = self.upto(i, z, ";")
                if t == "using":
                    c.using.add(nxt)
                i = j + 1
            elif t in (";", "}"):
                i += 1
            else:
                j = self.upto(i, z, ";")
                self._var(c, i, j)
                i = j + 1

    def _var(self, c: Contract, a: int, z: int) -> None:
        e = next((i for i in range(a, z) if self.T[i] == "="), z) if "(" not in self.T[a:z] else self.upto(a, z, "=")
        names = [i for i in range(a, e) if self.T[i].isidentifier()]
        i = a
        while i < e and self.T[i] in ("mapping", "function") and i + 1 < e and self.T[i + 1] == "(":
            i = self.pair.get(i + 1, i + 1) + 1
        names = [k for k in names if k >= i and self.T[k] not in _VIS | _MUT | {"constant", "immutable", "override", "transient"}]
        if not names or names[-1] == a:
            return
        k = names[-1]
        head = self.T[a:e]
        c.vars[self.T[k]] = Var(self.T[k], self.text(a, k), next((w for w in head if w in _VIS), "internal"), bool({"constant", "immutable"} & set(head)), self.N[k], (e + 1, z) if e < z else None, c)

    def _param(self, a: int, z: int) -> tuple:
        """(형, 이름)"""
        ids = [i for i in range(a, z) if self.T[i] not in _PLACE]
        if not ids:
            return "", ""
        if len(ids) > 1 and self.T[ids[-1]].isidentifier() and self.T[ids[-2]] != ".":
            return self.text(a, ids[-1]).replace(" memory", "").replace(" calldata", "").replace(" storage", "").replace(" indexed", ""), self.T[ids[-1]]
        return self.text(a, z), ""

    def _function(self, c: Contract, i: int, z: int) -> int:
        T, t = self.T, self.T[i]
        j = i + 1
        kind, name = t, t
        if t in ("function", "modifier"):
            if j < z and T[j].isidentifier() and T[j] != "(":
                name = T[j]
                j += 1
            elif t == "function":
                kind = name = "fallback"                     # function () payable { … } — 이름 없는 옛 대체 함수
        f = Fn(name, kind, c, self.N[i])
        if j < z and T[j] == "(":
            end = self.pair.get(j, z)
            f.params = [self._param(p, q) for p, q in self.split(j + 1, end)]
            j = end + 1
        f.head = (i, j)
        while j < z and T[j] not in ("{", ";"):
            w = T[j]
            if w in _VIS:
                f.vis = w
            elif w in _MUT:
                f.mut.add("view" if w == "constant" else w)
            elif w == "returns" and j + 1 < z and T[j + 1] == "(":
                end = self.pair.get(j + 1, z)
                f.rets = [self._param(p, q) for p, q in self.split(j + 2, end)]
                j = end
            elif w == "override":
                f.over = True
                if j + 1 < z and T[j + 1] == "(":
                    j = self.pair.get(j + 1, z)
            elif w.isidentifier() and w != "virtual":
                args = (0, 0)
                while j + 2 < z and T[j + 1] == ".":
                    j += 2
                if j + 1 < z and T[j + 1] == "(":
                    end = self.pair.get(j + 1, z)
                    args = (j + 2, end)
                    j = end
                f.mods.append((T[j] if args == (0, 0) else T[args[0] - 2], args))
            j += 1
        if j < z and T[j] == "{":
            end = self.pair.get(j, z)
            f.a, f.z, f.end = j + 1, end, self.N[min(end, len(T) - 1)]
            j = end
        if kind == "modifier":
            c.mods[name] = f
        else:
            if self.old and kind == "function" and name == c.name:
                f.kind = "constructor"                       # 옛 문법: 계약과 이름이 같은 함수가 생성자다
            c.fns.append(f)
        return j + 1

    # ------------------------------------------------------------------ 문장
    def block(self, a: int, z: int) -> list:
        out, i = [], a
        while i < z:
            s, j = self._stmt(i, z)
            if s is not None:
                out.append(s)
            i = max(j, i + 1)
        return out

    def _body(self, i: int, z: int) -> tuple:
        """중괄호 묶음이나 문장 하나 → (문장들, 다음 자리)"""
        if i < z and self.T[i] == "{":
            end = self.pair.get(i, z)
            return self.block(i + 1, end), end + 1
        s, j = self._stmt(i, z) if i < z else (None, i + 1)
        return [s] if s else [], j

    def _stmt(self, i: int, z: int) -> tuple:
        T, t, no = self.T, self.T[i], self.N[i]
        if t == ";":
            return None, i + 1
        if t == "{":
            body, j = self._body(i, z)
            return Stmt("block", i, i, no, body), j
        if t in ("if", "while", "for") and i + 1 < z and T[i + 1] == "(":
            end = self.pair.get(i + 1, z)
            body, j = self._body(end + 1, z)
            other = []
            if t == "if" and j < z and T[j] == "else":
                other, j = self._body(j + 1, z)
            return Stmt(t, i + 2, end, no, body, other), j
        if t == "do":
            body, j = self._body(i + 1, z)
            end = self.upto(j, z, ";")
            return Stmt("while", j + 2, max(j + 2, end - 1), no, body), end + 1
        if t == "unchecked" and i + 1 < z and T[i + 1] == "{":
            body, j = self._body(i + 1, z)
            return Stmt("unchecked", i, i, no, body), j
        if t == "assembly":
            j = self.upto(i, z, "{") if "{" in T[i:i + 6] else i
            j = next((k for k in range(i, min(i + 7, z)) if T[k] == "{"), i)
            end = self.pair.get(j, z)
            return Stmt("asm", j + 1, end, no), end + 1
        if t == "try":
            j = i + 1
            while j < z and T[j] != "{":                      # try a.f{value: x}(…) returns (…) { … }
                j = self.pair.get(j, j) + 1 if T[j] in "([" else j + 1
                if j < z and T[j] == "{" and j + 2 < z and T[j + 2] == ":":
                    j = self.pair.get(j, j) + 1
            body, k = self._body(j, z)
            other = []
            while k < z and T[k] == "catch":
                while k < z and T[k] != "{":
                    k += 1
                more, k = self._body(k, z)
                other += more
            return Stmt("try", i + 1, j, no, body, other), k
        j = self.upto(i, z, ";")
        k = "return" if t == "return" else "throw" if t in ("throw",) or t == "revert" else "emit" if t == "emit" else "expr"
        return Stmt(k, i + (1 if k == "return" else 0), j, no), j + 1


def _old(ver: list) -> bool:
    """넘침을 스스로 막지 않는 판(0.8 앞)으로만 컴파일되는가"""
    s = "".join(ver)
    nums = [x for x in re.split(r"[^\d.]", s) if x.count(".") >= 1]
    minor = [int(x.split(".")[1] or 0) for x in nums if x.split(".")[1:] and x.split(".")[0] == "0" and x.split(".")[1].isdigit()]
    if not minor:
        return False
    return max(minor) < 8 if "<" in s and "<=" not in s.replace("<=0.8", "x") or "||" in s else minor[0] < 8 and not (">=" in s and "<" not in s.replace("<=", ""))


# ---------------------------------------------------------------------- 저장소 하나의 계약들
class Repo:
    def __init__(self, files: list):
        self.files, self.by = files, {}
        for f in files:
            for c in f.contracts:
                self.by.setdefault(c.name, []).append(c)
        self._fam, self._names = {}, {}

    def base(self, c: Contract, name: str):
        """상속한 이름의 계약: 같은 파일 → 가까운 폴더"""
        cs = [x for x in self.by.get(name, []) if x is not c]
        if len(cs) < 2:
            return cs[0] if cs else None
        here = c.file.path.split("/")
        def far(x):
            p = x.file.path.split("/")
            n = next((i for i, (u, v) in enumerate(zip(p, here)) if u != v), min(len(p), len(here)))
            return x.file is not c.file, -n, len(p)
        return min(cs, key=far)

    def family(self, c: Contract) -> list:
        """이 계약과 윗대 계약들 (가까운 것부터)"""
        k = id(c)
        if k not in self._fam:
            out, todo = [c], [c]
            while todo and len(out) < 40:
                x = todo.pop(0)
                for b in reversed(x.bases):
                    y = self.base(x, b)
                    if y is not None and y not in out:
                        out.append(y)
                        todo.append(y)
            self._fam[k] = out
        return self._fam[k]

    def missing(self, c: Contract) -> set:
        """저장소에서 찾지 못한 윗대 계약의 이름 (설치해 쓰는 라이브러리)"""
        return {b for x in self.family(c) for b in x.bases if self.base(x, b) is None}

    def _table(self, c: Contract) -> tuple:
        k = id(c)
        if k not in self._names:
            vs, fs, ms, ss = {}, {}, {}, {}
            for x in self.family(c):
                for n, v in x.vars.items():
                    vs.setdefault(n, v)
                for f in x.fns:
                    if f.z > f.a or f.name not in fs:
                        fs.setdefault(f.name, []).append(f)
                for n, m in x.mods.items():
                    ms.setdefault(n, m)
                for n, s in x.structs.items():
                    ss.setdefault(n, s)
            self._names[k] = vs, fs, ms, ss
        return self._names[k]

    def vars(self, c) -> dict:
        return self._table(c)[0]

    def fns(self, c) -> dict:
        return self._table(c)[1]

    def mods(self, c) -> dict:
        return self._table(c)[2]

    def structs(self, c) -> dict:
        return self._table(c)[3]


def load(root: Path, repo: str, files: list) -> Repo:
    out = []
    for f in files:
        try:
            src = to_utf8((root / repo / f).read_bytes()).decode("utf-8", "replace")
        except OSError:
            continue
        if len(src) < 2_000_000:
            out.append(SolFile(repo, f, src))
    return Repo(out)
