"""정규식 ReDoS 판정 (역추적 엔진 기준) — Glushkov NFA 위에서 EDA(지수형)/IDA(다항식) 모호성 검사.

원리 (Weideman et al. 2016 "Analyzing Matching Time Behavior of Backtracking Regular Expression Matchers",
CodeQL javascript ReDoS/PolynomialReDoS 의 NFA 분석과 같은 방식):
- EDA: 같은 루프(SCC) 안에서 상태 p 에서 p 로 돌아오는 서로 다른 두 경로가 같은 문자열을 읽으면 → 지수 시간.
  (1) 다중 간선: (a*)*, (a+)+ 처럼 같은 상태쌍 사이 경로가 둘 이상
  (2) 쌍 그래프 (p,q)→(p',q') 에서 대각 (r,r) 과 비대각 (s,t) 가 같은 SCC
- IDA: 루프 p 에서 루프 q 로 가는 경로와 p,q 각각의 자기 순환이 같은 문자열 w 를 읽으면 → 다항 시간 (n^2 이상).
  삼중 (x,y,z) 를 (p,p,q) 에서 (p,q,q) 로 동시 진행.
- 거부 접미사: 펌프 후 상태들에서 매칭을 실패시키는 문자가 있어야 역추적이 실제로 일어남 (^(a+)+ 처럼 항상
  성공하면 보고하지 않음).
결과: analyze(pattern, flags) -> {"kind": "EXP"|"POLY"|"SAFE"|"BAIL", "pump": str, "prefix": str, "suffix": str}
"""
from __future__ import annotations

import bisect
from collections import Counter, deque

MAXC = 0xFFFF
_DIG = [(0x30, 0x39)]
_WORD = [(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)]
_SPACE = [(0x09, 0x0D), (0x20, 0x20), (0xA0, 0xA0), (0x1680, 0x1680), (0x2000, 0x200A), (0x2028, 0x2029),
          (0x202F, 0x202F), (0x205F, 0x205F), (0x3000, 0x3000), (0xFEFF, 0xFEFF)]
_NL = [(0x0A, 0x0A), (0x0D, 0x0D), (0x2028, 0x2029)]
MAX_POS = 300


class Bail(Exception):
    pass


def _norm(iv):
    iv = sorted(iv)
    out = []
    for lo, hi in iv:
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _neg(iv):
    out, cur = [], 0
    for lo, hi in _norm(iv):
        if lo > cur:
            out.append((cur, lo - 1))
        cur = hi + 1
    if cur <= MAXC:
        out.append((cur, MAXC))
    return out


def _icase(iv):
    extra = []
    for lo, hi in iv:
        for a, b, d in ((0x41, 0x5A, 32), (0x61, 0x7A, -32)):
            s, e = max(lo, a), min(hi, b)
            if s <= e:
                extra.append((s + d, e + d))
    return _norm(list(iv) + extra)


# ---------------------------------------------------------------- 파서 → AST
# ('set', iv) ('eps',) ('bol',) ('eol',) ('seq', [..]) ('alt', [..]) ('star', n) ('plus', n) ('opt', n)
class _P:
    def __init__(self, s: str, flags: str):
        self.s, self.i, self.f = s, 0, flags
        self.npos = 0

    def peek(self):
        return self.s[self.i] if self.i < len(self.s) else None

    def eat(self):
        c = self.s[self.i]
        self.i += 1
        return c

    def parse(self):
        n = self.alt()
        if self.i < len(self.s):
            raise Bail("trailing")
        return n

    def alt(self):
        opts = [self.seq()]
        while self.peek() == "|":
            self.eat()
            opts.append(self.seq())
        return opts[0] if len(opts) == 1 else ("alt", opts)

    def seq(self):
        items = []
        while self.peek() is not None and self.peek() not in "|)":
            a = self.atom()
            items.append(self.quant(a))
        return ("seq", items)

    def quant(self, a):
        c = self.peek()
        if c is None:
            return a
        if c in "*+?":
            self.eat()
            if self.peek() == "?":
                self.eat()
            return {"*": ("star", a), "+": ("plus", a), "?": ("opt", a)}[c]
        if c == "{":
            j = self.s.find("}", self.i)
            body = self.s[self.i + 1:j] if j > 0 else ""
            parts = body.split(",")
            if j > 0 and parts[0].isdigit() and len(parts) <= 2 and (len(parts) == 1 or parts[1] == "" or parts[1].isdigit()):
                self.i = j + 1
                if self.peek() == "?":
                    self.eat()
                n = int(parts[0])
                m = n if len(parts) == 1 else (None if parts[1] == "" else int(parts[1]))
                return self.rep(a, n, m)
        return a

    def rep(self, a, n, m):
        n = min(n, 12)
        items = [a] * n
        if m is None:
            items.append(("star", a))
        elif m - n > 0:
            items += [("opt", a)] * min(m - n, 10)
            if m - n > 10:
                items.append(("star", a))
        if _count_pos(("seq", items)) > MAX_POS:
            raise Bail("too large")
        return ("seq", items)

    def atom(self):
        c = self.eat()
        if c == "(":
            look = False
            if self.s.startswith("?:", self.i):
                self.i += 2
            elif self.s.startswith("?=", self.i) or self.s.startswith("?!", self.i):
                self.i += 2
                look = True
            elif self.s.startswith("?<=", self.i) or self.s.startswith("?<!", self.i):
                self.i += 3
                look = True
            elif self.s.startswith("?<", self.i) or self.s.startswith("?P<", self.i):
                j = self.s.find(">", self.i)
                if j < 0:
                    raise Bail("group")
                self.i = j + 1
            n = self.alt()
            if self.peek() != ")":
                raise Bail("paren")
            self.eat()
            return ("eps",) if look else n
        if c == "[":
            return ("set", self.cls())
        if c == ".":
            return ("set", [(0, MAXC)] if "s" in self.f else _neg(_NL))
        if c == "^":
            return ("bol",)
        if c == "$":
            return ("eol",)
        if c == "\\":
            return self.esc(in_cls=False)
        return ("set", self.lit(ord(c)))

    def lit(self, o):
        iv = [(o, o)]
        return _icase(iv) if "i" in self.f else iv

    def esc(self, in_cls):
        if self.peek() is None:
            raise Bail("esc")
        c = self.eat()
        m = {"d": _DIG, "w": _WORD, "s": _SPACE}
        if c in m:
            return ("set", m[c])
        if c.lower() in m:
            return ("set", _neg(m[c.lower()]))
        if c in "bB" and not in_cls:
            return ("eps",)
        if c.isdigit() and c != "0" and not in_cls:
            raise Bail("backref")
        if c == "k" and self.peek() == "<":
            raise Bail("backref")
        simple = {"n": 10, "r": 13, "t": 9, "v": 11, "f": 12, "0": 0, "b": 8}
        if c in simple:
            return ("set", self.lit(simple[c]))
        if c == "x" and len(self.s) >= self.i + 2:
            h = self.s[self.i:self.i + 2]
            self.i += 2
            return ("set", self.lit(int(h, 16)))
        if c == "u":
            if self.peek() == "{":
                j = self.s.find("}", self.i)
                h = self.s[self.i + 1:j]
                self.i = j + 1
            else:
                h = self.s[self.i:self.i + 4]
                self.i += 4
            try:
                return ("set", self.lit(min(int(h, 16), MAXC)))
            except ValueError:
                raise Bail("u")
        if c == "c" and self.peek():
            return ("set", self.lit(ord(self.eat()) % 32))
        if c in "pP" and self.peek() == "{":            # 유니코드 속성: 넓은 문자 집합으로 근사
            self.i = self.s.find("}", self.i) + 1
            return ("set", [(0x41, 0x5A), (0x61, 0x7A), (0xC0, MAXC)])
        return ("set", self.lit(ord(c)))

    def cls(self):
        neg = False
        if self.peek() == "^":
            self.eat()
            neg = True
        iv = []
        first = True
        while True:
            c = self.peek()
            if c is None:
                raise Bail("class")
            if c == "]" and not first:
                self.eat()
                break
            first = False
            self.eat()
            if c == "\\":
                lo = self.esc(in_cls=True)[1]
            else:
                lo = self.lit(ord(c))
            if self.peek() == "-" and self.i + 1 < len(self.s) and self.s[self.i + 1] != "]" and len(lo) <= 2:
                self.eat()
                d = self.eat()
                hi = self.esc(in_cls=True)[1] if d == "\\" else [(ord(d), ord(d))]
                a, b = lo[0][0], hi[-1][1]
                if a <= b:
                    rng = [(a, b)]
                    iv += _icase(rng) if "i" in self.f else rng
                continue
            iv += lo
        iv = _norm(iv)
        return _neg(iv) if neg else iv


def _count_pos(n):
    t = n[0]
    if t == "set":
        return 1
    if t in ("seq", "alt"):
        return sum(_count_pos(x) for x in n[1])
    if t in ("star", "plus", "opt"):
        return _count_pos(n[1])
    return 0


# ---------------------------------------------------------------- Glushkov NFA
class _NFA:
    def __init__(self):
        self.cls: list[list] = [None]          # 위치 0 = 시작
        self.follow: dict[int, Counter] = {0: Counter()}
        self.anyloop: set[int] = set()

    def new(self, iv):
        self.cls.append(iv)
        p = len(self.cls) - 1
        self.follow[p] = Counter()
        return p

    def build(self, n):
        t = n[0]
        if t == "set":
            p = self.new(n[1])
            return False, {p}, {p}
        if t in ("eps", "bol", "eol"):
            return True, set(), set()
        if t == "seq":
            nul, first, last = True, set(), set()
            for x in n[1]:
                xn, xf, xl = self.build(x)
                for l in last:
                    self.follow[l].update(xf)
                if nul:
                    first |= xf
                last = xl | (last if xn else set())
                nul = nul and xn
            return nul, first, last
        if t == "alt":
            nul, first, last = False, set(), set()
            for x in n[1]:
                xn, xf, xl = self.build(x)
                nul, first, last = nul or xn, first | xf, last | xl
            return nul, first, last
        xn, xf, xl = self.build(n[1])
        if t in ("star", "plus"):
            for l in xl:
                self.follow[l].update(xf)
        return (True if t in ("star", "opt") else xn), xf, xl


def _ends_eol(seq) -> bool:
    items = seq[1] if seq[0] == "seq" else [seq]
    for x in reversed(items):
        if x[0] == "eol":
            return True
        if x[0] in ("eps", "bol"):
            continue
        return False
    return False


def _starts_bol(seq) -> bool:
    items = seq[1] if seq[0] == "seq" else [seq]
    for x in items:
        if x[0] == "bol":
            return True
        if x[0] == "eps":
            continue
        return False
    return False


def _tarjan(nodes, succ):
    idx, low, on, st, comps, counter = {}, {}, set(), [], [], [0]
    for root in nodes:
        if root in idx:
            continue
        stack = [(root, iter(succ(root)))]
        idx[root] = low[root] = counter[0]
        counter[0] += 1
        st.append(root)
        on.add(root)
        while stack:
            v, it = stack[-1]
            adv = False
            for w in it:
                if w not in idx:
                    idx[w] = low[w] = counter[0]
                    counter[0] += 1
                    st.append(w)
                    on.add(w)
                    stack.append((w, iter(succ(w))))
                    adv = True
                    break
                if w in on:
                    low[v] = min(low[v], idx[w])
            if adv:
                continue
            stack.pop()
            if stack:
                low[stack[-1][0]] = min(low[stack[-1][0]], low[v])
            if low[v] == idx[v]:
                comp = []
                while True:
                    w = st.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                comps.append(comp)
    return comps


def analyze(pattern: str, flags: str = "") -> dict:
    try:
        ast = _P(pattern, flags).parse()
    except (Bail, ValueError, IndexError) as e:
        return {"kind": "BAIL", "why": str(e)}
    if _count_pos(ast) > MAX_POS:
        return {"kind": "BAIL", "why": "too large"}
    alts = ast[1] if ast[0] == "alt" else [ast]
    anymask = [(0, MAXC)]
    roots = []
    for a in alts:
        unanch = "y" not in flags and ("m" in flags or not _starts_bol(a))
        roots.append((("seq", [("star", ("set", anymask)), a]) if unanch else a, _ends_eol(a)))
    nfa = _NFA()
    F_all, F_open, first0 = set(), set(), set()
    for r, eol in roots:
        before = len(nfa.cls)
        nul, f, l = nfa.build(r)
        if r[0] == "seq" and r[1] and r[1][0][0] == "star" and r[1][0][1][1] is anymask:
            nfa.anyloop.add(before)
        first0 |= f
        acc = set(l) | ({0} if nul else set())
        F_all |= acc
        if not eol:
            F_open |= acc
    nfa.follow[0].update(first0)
    npos = len(nfa.cls)
    if npos > MAX_POS + 1:
        return {"kind": "BAIL", "why": "too large"}
    # 원자 분할
    bounds = {0, MAXC + 1}
    for iv in nfa.cls[1:]:
        for lo, hi in iv:
            bounds.add(lo)
            bounds.add(hi + 1)
    bl = sorted(bounds)
    atoms = list(zip(bl[:-1], [b - 1 for b in bl[1:]]))
    los = [a[0] for a in atoms]
    U = (1 << len(atoms)) - 1

    def mask(iv):
        m = 0
        for lo, hi in iv:
            i = bisect.bisect_left(los, lo)
            while i < len(atoms) and atoms[i][1] <= hi:
                m |= 1 << i
                i += 1
        return m
    M = [0] + [mask(iv) for iv in nfa.cls[1:]]
    succ = {p: [q for q in nfa.follow[p]] for p in range(npos)}

    def rep(m):
        """마스크에서 대표 문자: 출력 가능한 ASCII 우선"""
        best = None
        i = 0
        while m:
            if m & 1:
                lo, hi = atoms[i]
                for cand in (0x61, 0x30, 0x20, 0x41):
                    if lo <= cand <= hi:
                        return chr(cand)
                c = lo if lo >= 0x20 else (0x20 if hi >= 0x20 else lo)
                if best is None or (0x20 <= c < 0x7F and not (0x20 <= ord(best) < 0x7F)):
                    best = chr(c)
            m >>= 1
            i += 1
        return best or "a"

    def lowbit(m):
        return (m & -m).bit_length() - 1

    def step(S, a):
        return {q for p in S for q in succ[p] if M[q] >> a & 1}

    def path_to(target):
        """시작 → target 최단 경로 (원자 목록)"""
        prev = {0: None}
        dq = deque([0])
        while dq:
            v = dq.popleft()
            if v == target:
                break
            for q in succ[v]:
                if q not in prev:
                    prev[q] = (v, lowbit(M[q]))
                    dq.append(q)
        if target not in prev:
            return None
        out, v = [], target
        while prev[v]:
            v, a = prev[v]
            out.append(a)
        return out[::-1]

    def rejectable(pivot, pump):
        T = {pivot}
        for _ in range(2):
            for a in pump:
                T = step(T, a)
                if T & F_open:
                    return None
        if not T or T & F_open:
            return None
        for a in range(len(atoms)):
            if not (step(T, a) & F_all):
                return a
        return None

    def result(kind, pivot, pump):
        a = rejectable(pivot, pump)
        if a is None:
            return None
        pre = path_to(pivot) or []
        return {"kind": kind, "prefix": "".join(rep(1 << x) for x in pre),
                "pump": "".join(rep(1 << x) for x in pump), "suffix": rep(1 << a)}

    comps = _tarjan(range(npos), lambda v: succ[v])
    comp_of = {}
    for i, c in enumerate(comps):
        for v in c:
            comp_of[v] = i
    cyc = [c for c in comps if len(c) > 1 or c[0] in succ[c[0]]]
    loops = set()
    for C in cyc:
        loops |= set(C)
    # ---- EDA
    for C in cyc:
        Cs = set(C)
        if Cs <= nfa.anyloop:
            continue
        for p in C:
            for q, k in nfa.follow[p].items():
                if k >= 2 and q in Cs:
                    r = result("EXP", p, [lowbit(M[q])])
                    if r:
                        return r
        if len(C) > 60:
            continue

        def psucc(pq, Cs=Cs):
            p, q = pq
            out = []
            for p2 in succ[p]:
                if p2 not in Cs:
                    continue
                for q2 in succ[q]:
                    if q2 in Cs and M[p2] & M[q2]:
                        out.append((min(p2, q2), max(p2, q2)))
            return out
        pnodes = [(p, q) for p in C for q in C if p <= q]
        for comp in _tarjan(pnodes, psucc):
            if len(comp) < 2:
                continue
            diag = [x for x in comp if x[0] == x[1]]
            off = [x for x in comp if x[0] != x[1]]
            if diag and off:
                r0 = diag[0][0]
                pump = _cycle_path(r0, off[0], set(comp), succ, M, Cs, lowbit)
                r = result("EXP", r0, pump or [lowbit(M[r0])])
                if r:
                    return r
    # ---- IDA
    reach = {}

    def reach_from(p):
        if p not in reach:
            seen, dq = set(), deque(succ[p])
            while dq:
                v = dq.popleft()
                if v in seen:
                    continue
                seen.add(v)
                dq.extend(succ[v])
            reach[p] = seen
        return reach[p]

    def loopmask(p):
        cid = comp_of[p]
        m = 0
        for q in succ[p]:
            if comp_of[q] == cid:
                m |= M[q]
        return m
    cand = 0
    for p in sorted(loops):
        for q in sorted(loops):
            if p == q or comp_of[p] == comp_of[q] or q not in reach_from(p):
                continue
            if not (loopmask(p) & loopmask(q)):
                continue
            cand += 1
            if cand > 2000:
                return {"kind": "BAIL", "why": "too many pairs"}
            cp, cq = comp_of[p], comp_of[q]
            start = (p, p, q)
            prev = {start: None}
            dq = deque([start])
            hit = None
            visits = 0
            while dq and hit is None:
                x, y, z = dq.popleft()
                visits += 1
                if visits > 200000:
                    break
                for x2 in succ[x]:
                    if comp_of[x2] != cp:
                        continue
                    for z2 in succ[z]:
                        if comp_of[z2] != cq:
                            continue
                        mxz = M[x2] & M[z2]
                        if not mxz:
                            continue
                        for y2 in succ[y]:
                            m = mxz & M[y2]
                            if not m:
                                continue
                            nxt = (x2, y2, z2)
                            if nxt in prev:
                                continue
                            prev[nxt] = ((x, y, z), lowbit(m))
                            if nxt == (p, q, q):
                                hit = nxt
                                break
                            dq.append(nxt)
                        if hit:
                            break
                    if hit:
                        break
            if hit:
                pump, v = [], hit
                while prev[v]:
                    v, a = prev[v]
                    pump.append(a)
                pump.reverse()
                r = result("POLY", q, pump)
                if r:
                    return r
    return {"kind": "SAFE"}


def _cycle_path(r0, off, comp, succ, M, Cs, lowbit):
    """쌍 그래프에서 (r0,r0) → off → (r0,r0) 경로의 원자 목록 (펌프 문자열)"""
    def bfs(src, dst):
        prev = {src: None}
        dq = deque([src])
        while dq:
            v = dq.popleft()
            if v == dst:
                break
            p, q = v
            for p2 in succ[p]:
                for q2 in succ[q]:
                    if p2 in Cs and q2 in Cs and M[p2] & M[q2]:
                        w = (min(p2, q2), max(p2, q2))
                        if w in comp and w not in prev:
                            prev[w] = (v, lowbit(M[p2] & M[q2]))
                            dq.append(w)
        if dst not in prev:
            return None
        out, v = [], dst
        while prev[v]:
            v, a = prev[v]
            out.append(a)
        return out[::-1]
    a = bfs((r0, r0), off)
    b = bfs(off, (r0, r0))
    return (a or []) + (b or []) if a is not None and b is not None else None


import re as _re

_JS_LIT = _re.compile(r"""(?:^|[=(,:!&|?;{}\[+]|\breturn|\btypeof|\bcase)\s*/((?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/([dgimsuvy]*)""")
_JS_NEW = _re.compile(r"""\bRegExp\(\s*(?:(['"])((?:\\.|(?!\1)[^\\\n])*)\1|`((?:\\.|[^`\\$])*)`)\s*(?:,\s*['"]([dgimsuvy]*)['"])?""")
_PY_RE = _re.compile(r"""\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|subn|split)\(\s*([rRbBuU]{0,2})(['"])((?:\\.|(?!\2)[^\\\n])*)\2""")


# 글을 읽어 나가며 기억할 것: 0 처음 · 1 조각의 처음(바로 앞이 / 또는 \\) · 2 조각이 . 하나 · 3 조각이 .. · 4 그 밖
_WALK = {"/": {0: "ROOT", 1: 1, 2: 1, 3: "UP", 4: 1}, ".": {0: 2, 1: 2, 2: 3, 3: 4, 4: 4}, ":": {0: 4, 1: 4, 2: 4, 3: 4, 4: "COLON"}}


def wander(pattern: str, flags: str = "") -> set | None:
    """이 정규식에 통째로 맞는 글이 할 수 있는 일: UP 위 폴더로(..) · ROOT / 나 \\ 로 시작 · DOT . 으로 시작 · COLON 콜론이 든다. 읽지 못하면 None.
    글자 묶음으로 보면 / 와 . 이 다 들어 있어도 ^[\\w-]+(/[\\w-]+)*\\.json$ 으로는 .. 를 만들 수 없다"""
    try:
        ast = _P(pattern, flags).parse()
        if _count_pos(ast) > MAX_POS:
            return None
        nfa = _NFA()
        nul, first, last = nfa.build(ast)
    except (Bail, ValueError, IndexError, RecursionError):
        return None
    marks = {c: {p for p in range(1, len(nfa.cls)) if any(lo <= ord(x) <= hi for x in chars for lo, hi in nfa.cls[p])} for c, chars in (("/", "/\\"), (".", "."), (":", ":"))}
    rest = {p for p in range(1, len(nfa.cls)) if sum(hi - lo + 1 for lo, hi in nfa.cls[p]) > sum(any(lo <= ord(x) <= hi for lo, hi in nfa.cls[p]) for x in "/\\.:")}
    out, seen, todo = set(), set(), [(p, 0) for p in first]
    while todo:
        p, st = todo.pop()
        if (p, st) in seen:
            continue
        seen.add((p, st))
        nexts = {4} if p in rest else set()
        for c in "/.:":
            if p in marks[c]:
                to = _WALK[c][st]
                if isinstance(to, str):
                    out.add(to)
                    to = 1 if c == "/" else 4
                if st == 0 and c == ".":
                    out.add("DOT")
                nexts.add(to)
        if 3 in nexts and p in last:
            out.add("UP")
        todo += [(q, s) for q in nfa.follow[p] for s in nexts]
    return out


def extract_js(line: str) -> list[tuple[str, str]]:
    """JS 한 줄에서 정규식 (패턴, 플래그) 목록: 리터럴 /../f 와 new RegExp('..', 'f')"""
    out = []
    s = line.strip()
    if s.startswith("//") or s.startswith("*") or s.startswith("/*"):
        return out
    for m in _JS_LIT.finditer(line):
        out.append((m.group(1), m.group(2)))
    for m in _JS_NEW.finditer(line):
        body = m.group(2) if m.group(2) is not None else m.group(3)
        out.append((js_unescape(body), m.group(4) or ""))
    return out


def extract_py(line: str) -> list[tuple[str, str]]:
    out = []
    for m in _PY_RE.finditer(line):
        body = m.group(3)
        if "r" not in m.group(1).lower():
            body = js_unescape(body)
        out.append((body, ""))
    return out


_PHP_END = {"(": ")", "[": "]", "{": "}", "<": ">"}
_PHP_AS = {"\\A": "^", "\\z": "$", "\\Z": "$", "\\h": "[ \\t]"}
# [..] 안에 적는 POSIX 묶음 → 같은 뜻의 글자 묶음
_PHP_POSIX = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z", "space": "\\s", "blank": " \\t",
              "punct": "!-\\/:-@\\[-`{-~", "print": " -~", "graph": "!-~", "xdigit": "0-9a-fA-F", "word": "\\w", "cntrl": "\\x00-\\x1f\\x7f"}


def _counted(s: str, i: int) -> bool:
    """s[i] 의 } 가 {2} · {2,} · {2,5} 같은 횟수를 닫는가. 그러면 뒤의 + 는 되돌아가지 않는 반복이고, 글자 } 면 보통 반복이다"""
    mid = s[s.rfind("{", 0, i) + 1:i]
    return "{" in s[:i] and mid[:1].isdigit() and mid.replace(",", "", 1).isdigit()


def extract_php(text: str) -> list[tuple[str, str]]:
    """PHP 정규식 문자열 하나 ('/../i', "~..~", '(..)u') → [(패턴, 플래그)]. 역슬래시는 \\\\ 와 따옴표 앞에서만 풀린다.
    [[:alpha:]] 같은 POSIX 묶음은 같은 뜻의 글자 묶음으로 옮긴다.
    이어 붙이거나 값을 끼운 문자열, 되돌아가지 않는 반복(a++, a{2}+, (?>..)) 처럼 여기서 다루지 않는 문법은 빈 목록"""
    s = text.strip()
    q = s[:1]
    if len(s) < 4 or q not in ("'", '"') or s[-1] != q:
        return []
    got, i = [], 1
    while i < len(s) - 1:
        c, d = s[i], s[i + 1]
        if c == q or q == '"' and (c == "$" and (d.isalpha() or d in "_{") or c == "{" and d == "$"):
            return []
        bare = c == "\\" and (d == "\\" or d == q or q == '"' and d == "$")
        got.append(d if bare else c + d if c == "\\" else c)
        i += 2 if c == "\\" else 1
    s = "".join(got).lstrip()
    z = s.rfind(_PHP_END.get(s[:1], s[:1]))
    flags = s[z + 1:].strip()
    if z < 1 or s[0].isalnum() or s[0] == "\\" or flags.strip("imsuADSUXJ"):
        return []
    s, out, i, box = s[1:z], [], 0, -1                  # box: 지금 들어 있는 [..] 이 열린 자리
    while i < len(s):
        c, two = s[i], s[i:i + 2]
        if c == "\\":
            if two[1:] in tuple("HVRKXQEgGN") or two == "\\h" and box >= 0:
                return []
            z = s.find("}", i) + 1 if two in ("\\x", "\\p", "\\P") and s[i + 2:i + 3] == "{" else 0      # \\x{1F600} · \\p{L}
            out.append(s[i:z].replace("\\x", "\\u") if z else two if box >= 0 else _PHP_AS.get(two, two))
            i = z or i + 2
            continue
        if two == "[:" and box >= 0:
            z = s.find(":]", i + 2)
            if z < 0 or s[i + 2:z] not in _PHP_POSIX:
                return []
            out.append(_PHP_POSIX[s[i + 2:z]])
            i = z + 2
            continue
        if box < 0 and (two in ("*+", "++", "?+") or two == "}+" and _counted(s, i) or two == "(?" and s[i + 2:i + 3] not in (":", "=", "!", "<", "P")):
            return []
        if c == "[" and box < 0:
            box = i + (2 if two == "[^" else 1)
        elif c == "]" and box >= 0 and i > box:
            box = -1
        out.append(c)
        i += 1
    return [("".join(out), "".join(f for f in flags if f in "ims") + ("y" if "A" in flags else ""))]


def js_unescape(s: str) -> str:
    """JS 문자열 리터럴 내용 → 실제 문자열 (new RegExp("...") 인자용)"""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            d = s[i + 1]
            if d in "nrtvfb0":
                out.append({"n": "\n", "r": "\r", "t": "\t", "v": "\v", "f": "\f", "b": "\b", "0": "\0"}[d])
                i += 2
                continue
            if d == "x" and i + 3 < len(s) + 1:
                try:
                    out.append(chr(int(s[i + 2:i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            if d == "u":
                try:
                    if s[i + 2:i + 3] == "{":
                        j = s.index("}", i)
                        out.append(chr(int(s[i + 3:j], 16)))
                        i = j + 1
                    else:
                        out.append(chr(int(s[i + 2:i + 6], 16)))
                        i += 6
                    continue
                except ValueError:
                    pass
            if d == "\n":
                i += 2
                continue
            out.append(d)
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)
