"""Swift 심볼에 줄여 적힌 이름을 읽는다: $s10Foundation3URLV6stringACSgSSh_tcfC → Foundation.URL.init(string: String) -> URL?

  read(심볼) → Name 또는 None
    .kind     func init deinit get set let(전역·속성 그 자체) closure thunk type other
    .ctx      ("Foundation", "URL")     든 곳
    .base     이름 · .labels 받는 이름들("" 은 이름 없음) · .params 받는 종류들 · .ret 돌려주는 종류 · .static
    .sizes .size .own    받는 값 · 돌려주는 값 · 자기 자신을 넘길 때 쓰는 칸의 수 (0 소수 칸 · -1 값을 둔 곳의 주소 · .own 이 -2 면 약속에 덧붙인 것)

자주 나오는 꼴만 안다. 모르는 꼴이면 앞부분(든 곳과 이름)만이라도 돌려준다."""
from __future__ import annotations

from functools import lru_cache

STD = {"a": "Array", "b": "Bool", "c": "UnicodeScalar", "d": "Double", "f": "Float", "h": "Set", "I": "DefaultIndices", "i": "Int", "J": "Character", "N": "ClosedRange", "n": "Range",
       "O": "ObjectIdentifier", "P": "UnsafePointer", "p": "UnsafeMutablePointer", "R": "UnsafeBufferPointer", "r": "UnsafeMutableBufferPointer", "S": "String", "s": "Substring", "u": "UInt",
       "V": "UnsafeRawPointer", "v": "UnsafeMutableRawPointer", "W": "UnsafeRawBufferPointer", "w": "UnsafeMutableRawBufferPointer", "q": "Optional", "D": "Dictionary",
       "B": "BinaryFloatingPoint", "E": "Encodable", "e": "Decodable", "F": "FloatingPoint", "G": "RandomNumberGenerator", "H": "Hashable", "j": "Numeric", "K": "BidirectionalCollection",
       "k": "RandomAccessCollection", "L": "Comparable", "l": "Collection", "M": "MutableCollection", "m": "RangeReplaceableCollection", "Q": "Equatable", "T": "Sequence", "t": "IteratorProtocol",
       "U": "UnsignedInteger", "X": "RangeExpression", "x": "Strideable", "Y": "RawRepresentable", "y": "StringProtocol", "Z": "SignedInteger", "z": "BinaryInteger"}
PROTO = set("BEeFGHjKkLlMmQTtUXxYyZz")
ACCESS = {"g": "get", "s": "set", "M": "modify", "r": "read", "p": "let", "w": "willSet", "W": "didSet", "a": "addr", "G": "get"}


class Bad(Exception):
    pass


class Name:
    __slots__ = ("kind", "ctx", "base", "labels", "params", "ret", "static", "extra", "sizes", "size", "own")

    def __init__(self, kind, ctx=(), base="", labels=(), params=None, ret="", static=False, extra=""):
        self.kind, self.ctx, self.base, self.labels, self.params, self.ret, self.static, self.extra = kind, tuple(ctx), base, tuple(labels), params, ret, static, extra
        self.sizes, self.size, self.own = (), 1, 1

    def of(self, owner: str):
        """든 곳만 바꾼 같은 이름"""
        n = Name(self.kind, (*self.ctx[:-1], owner), self.base, self.labels, self.params, self.ret, self.static, self.extra)
        n.sizes, n.size, n.own = self.sizes, self.size, self.own
        return n

    def __repr__(self):
        ps = ", ".join((f"{a}: " if a else "") + t for a, t in zip((*self.labels, *[""] * 40), self.params or ()))
        return f"{'static ' if self.static else ''}{self.kind} {'.'.join((*self.ctx, self.base))}({ps}) -> {self.ret}{' ' + self.extra if self.extra else ''}"


def show(t) -> str:
    """종류를 글로"""
    k = t[0]
    if k == "nom":
        return t[1][-1]
    if k == "bound":
        base, args = show(t[1]), [show(x) for x in t[2]]
        if base == "Optional" and args:
            return args[0] + "?" if t[2][0][0] != "fun" else f"({args[0]})?"
        if base == "Array" and args:
            return f"[{args[0]}]"
        if base == "Dictionary" and len(args) == 2:
            return f"[{args[0]}: {args[1]}]"
        return f"{base}<{', '.join(args)}>"
    if k == "tuple":
        return "(" + ", ".join((f"{n}: " if n else "") + show(x) for n, x in t[1]) + ")"
    if k == "fun":
        return f"{show(('tuple', t[1]))} -> {show(t[2]) if t[2] != ('tuple', ()) else 'Void'}"
    if k == "wrap":
        return show(t[2]) if t[1] in ("shared", "owned", "") else f"inout {show(t[2])}" if t[1] == "inout" else show(t[2]) + ".Type" if t[1] == "meta" else show(t[2])
    return t[1]


def width(t) -> int:
    """그 종류의 값을 넘길 때 쓰는 칸의 수. 0: 소수 칸 하나 · -1: 값을 둔 곳의 주소로 넘긴다"""
    k = t[0]
    if k == "nom":
        path, kind = t[1], t[2] if len(t) > 2 else ""
        n = path[-1]
        if n in SIZES:
            return SIZES[n]
        return -1 if kind == "P" or not kind and n in PROTOS or kind in ("V", "O") and t[3] in SDK else 1
    if k == "bound":
        n = t[1][1][-1]
        if n == "Optional" and t[2]:
            w = width(t[2][0])
            one = t[2][0]
            return 2 if w == 0 or one[0] == "nom" and one[1][-1] in NUMBERS else w
        return 2 if "Buffer" in n else 1 if n in SIZES or t[1][1][0] == "Swift" and n in ("Array", "Dictionary", "Set") or "Pointer" in n else width(t[1]) if len(t[1]) > 2 and t[1][2] == "C" else -1 if t[1][1][0] in SDK else 1
    if k == "tuple":
        ws = [width(x) for _, x in t[1]]
        return 0 if ws == [0] else -1 if any(w < 0 for w in ws) else sum(max(w, 1) for w in ws)
    if k == "fun":
        return 2
    if k == "wrap":
        return 1 if t[1] in ("inout", "meta") else width(t[2])
    return 1 if t[1] in ("Error", "AnyObject", "Builtin", "Box") else -1


PROTOS = {STD[c] for c in PROTO}
NUMBERS = {"Int", "UInt", "Int64", "UInt64", "Double", "Float", "CGFloat"}
SIZES = {"String": 2, "Substring": 4, "Data": 2, "Double": 0, "Float": 0, "CGFloat": 0, "StaticString": 3, "Character": 2, "UnsafeBufferPointer": 2, "UnsafeMutableBufferPointer": 2, "UnsafeRawBufferPointer": 2,
         "UnsafeMutableRawBufferPointer": 2, "CGRect": 0, "CGPoint": 0, "CGSize": 0, "Range": -1, "ClosedRange": -1, "AnyHashable": -1, "Mirror": -1, "Selector": 1, "ObjCBool": 1, "Unmanaged": 1, "DefaultStringInterpolation": 2}
SDK = {"Foundation", "Dispatch", "SwiftUI", "Combine", "os", "OSLog", "Network", "CryptoKit", "StoreKit", "AppTrackingTransparency", "UserNotifications", "WidgetKit", "RegexBuilder", "Observation", "ActivityKit", "AppIntents",
       "Swift_Concurrency", "_Concurrency", "Security", "LocalAuthentication", "CoreFoundation", "ObjectiveC", "MapKit", "PhotosUI", "WebKit", "SwiftData", "Charts", "TipKit", "Darwin", "_StringProcessing", "Synchronization"}


class Reader:
    def __init__(self, s: str):
        self.s, self.i, self.subs, self.words, self.st, self.home = s, 0, [], [], [], ("mod", "")

    # -------------------------------------------------------------- 글자
    def peek(self) -> str:
        return self.s[self.i:self.i + 1]

    def next(self) -> str:
        if self.i >= len(self.s):
            raise Bad
        self.i += 1
        return self.s[self.i - 1]

    def num(self) -> int:
        j = self.i
        while self.s[j:j + 1].isdigit():
            j += 1
        if j == self.i:
            return -1
        n = int(self.s[self.i:j])
        self.i = j
        return n

    def index(self) -> int:
        """_ = 0 · 3_ = 4"""
        if self.peek() == "_":
            self.i += 1
            return 0
        n = self.num()
        if n < 0 or self.next() != "_":
            raise Bad
        return n + 1

    def ident(self):
        words = puny = False
        if self.peek() == "0":
            self.i += 1
            if self.peek() == "0":
                self.i += 1
                puny = True
            else:
                words = True
        out = ""
        while True:
            while words and self.peek().isalpha():
                c = self.next()
                n = ord(c) - (97 if c.islower() else 65)
                words = c.islower()
                if n >= len(self.words):
                    raise Bad
                out += self.words[n]
            if self.peek() == "0":
                self.i += 1
                break
            n = self.num()
            if n <= 0:
                raise Bad
            if puny and self.peek() == "_":
                self.i += 1
            t = self.s[self.i:self.i + n]
            if len(t) < n:
                raise Bad
            if not puny:
                at = -1
                for j in range(len(t) + 1):
                    c = t[j] if j < len(t) else ""
                    if at >= 0 and (c in ("_", "") or not t[j - 1].isupper() and c.isupper()):
                        if j - at >= 2 and len(self.words) < 26:
                            self.words.append(t[at:j])
                        at = -1
                    if at < 0 and c and not c.isdigit() and c != "_":
                        at = j
            out += t
            self.i += n
            if not words:
                break
        node = "id", out
        self.subs.append(node)
        return node

    # -------------------------------------------------------------- 쌓아 둔 것
    def pop(self, *kinds):
        if self.st and (not kinds or self.st[-1][0] in kinds):
            return self.st.pop()
        return None

    def need(self, *kinds):
        got = self.pop(*kinds)
        if got is None:
            raise Bad
        return got

    TYPES = ("nom", "bound", "tuple", "fun", "wrap", "raw")

    def type(self):
        return self.need(*self.TYPES)

    def ctx(self) -> tuple:
        """든 곳: 모듈 · 종류 · 덧붙인 곳 · 함수 안"""
        n = self.pop("id", "mod", "nom", "bound", "ext", "ent")
        if n is None:
            raise Bad
        self.home = n
        if n[0] in ("id", "mod"):
            return (n[1],)
        if n[0] == "bound":
            return n[1][1]
        if n[0] == "ent":
            e = n[1]
            return (*e.ctx, e.base or "init")
        return n[1]

    def named(self) -> str:
        return self.need("id", "priv")[1]

    def params(self):
        """받는 것 하나 또는 묶음 → [(이름, 종류)]"""
        if self.pop("empty"):
            return ()
        t = self.type()
        return t[1] if t[0] == "tuple" else (("", t),)

    def signature(self):
        """→ (받는 것들, 돌려주는 것). async · throws 표시는 지나친다"""
        while self.pop("mark"):
            pass
        ps = self.params()
        rs = self.params()
        ret = rs[0][1] if len(rs) == 1 and not rs[0][0] else ("tuple", rs)
        return ps, ret

    def labels(self, n: int) -> list:
        if not n or self.pop("empty"):
            return [""] * n
        out = []
        for _ in range(n):
            x = self.need("id", "first")
            out.append(x[1] if x[0] == "id" else "")
        return out[::-1]

    def push(self, n, sub=False):
        if sub:
            self.subs.append(n)
        self.st.append(n)

    # -------------------------------------------------------------- 읽기
    def run(self):
        while self.i < len(self.s):
            self.step()
        return self

    def step(self) -> None:
        c = self.peek()
        if c.isdigit():
            self.push(self.ident())
            return
        c = self.next()
        f = getattr(self, "_" + c, None) if c.isalpha() else None
        if f is not None:
            f()
        elif c == "_":
            self.push(("first",))
        elif c == ".":
            self.i = len(self.s)
        else:
            raise Bad

    def _s(self): self.push(("mod", "Swift"))
    def _y(self): self.push(("empty",))
    def _x(self): self.push(("raw", "T"))
    def _K(self): self.push(("mark",))
    def _d(self): self.push(("many",))
    def _Z(self):
        if self.st and self.st[-1][0] == "ent":
            self.st[-1][1].static = True

    def _C(self): self._nominal()
    def _V(self): self._nominal()
    def _O(self): self._nominal()
    def _a(self): self._nominal()

    def _P(self): self._nominal()

    def _nominal(self):
        kind, name = self.s[self.i - 1], self.named()
        if name.startswith("OS_dispatch_"):
            name = "Dispatch" + "".join(w.title() for w in name[12:].split("_"))
        ctx = self.ctx()
        self.push(("nom", (*ctx, name), kind, self.home[3] if self.home[0] in ("ext", "nom") and len(self.home) > 3 else ctx[0]), True)

    def _A(self):
        rep = -1
        while True:
            c = self.next()
            if c.isalpha():
                n = ord(c) - (97 if c.islower() else 65)
                if n >= len(self.subs):
                    raise Bad
                for _ in range(max(rep, 1)):
                    self.st.append(self.subs[n])
                rep = -1
                if c.isupper():
                    return
            elif c == "_":
                if rep + 27 >= len(self.subs):
                    raise Bad
                self.st.append(self.subs[rep + 27])
                return
            else:
                self.i -= 1
                rep = self.num()
                if rep < 0:
                    raise Bad

    def _S(self):
        c = self.next()
        if c == "o" or c == "C":
            self.push(("mod", "__C"))
        elif c == "g":
            self.push(("bound", ("nom", ("Swift", "Optional")), (self.type(),)), True)
        else:
            self.i -= 1
            n = self.num()
            c = self.next()
            if c == "c":                                       # 동시성 쪽의 줄임
                self.push(("nom", ("Swift", "Concurrency" + self.next())))
                return
            if c not in STD:
                raise Bad
            for _ in range(max(n, 1)):
                self.st.append(("nom", ("Swift", STD[c])))

    def _B(self):
        c = self.next()
        if c in "ifv":
            self.num()
            if self.peek() == "_":
                self.i += 1
        self.push(("raw", "Builtin"))

    def _G(self):
        lists = []
        while True:
            got = []
            while (t := self.pop(*self.TYPES)) is not None:
                got.append(t)
            lists += got
            if self.pop("empty"):
                break
            if not self.pop("first"):
                raise Bad
        base = self.type()
        self.push(("bound", base, tuple(lists[::-1])), True)

    def _t(self):
        out = []
        if not self.pop("empty"):
            while True:
                first = self.pop("first")
                many = self.pop("many")
                label = self.pop("id")
                t = self.type()
                out.append((label[1] if label else "", ("raw", show(t) + "...") if many else t))
                if first:
                    break
        self.push(("tuple", tuple(out[::-1])))

    def _p(self):
        if self.pop("empty"):
            self.push(("raw", "Any"))
            return
        names = []
        while True:
            first = self.pop("first")
            t = self.pop("nom", "raw")
            names.append(show(t) if t else self._proto())
            if first:
                break
        self.push(("raw", " & ".join(names[::-1])))

    def _proto(self) -> str:
        name = self.named()
        self.ctx()
        return name

    def _c(self):
        ps, ret = self.signature()
        self.push(("fun", ps, ret))

    def _X(self):
        c = self.next()
        if c in "ECBKU":
            ps, ret = self.signature()
            self.push(("fun", ps, ret))
        elif c == "l":
            if not self.pop("empty"):
                self._p()
                return
            self.push(("raw", "AnyObject"))
        elif c == "p":
            self.push(("wrap", "meta", self.type()))
        elif c in "wou":
            self.push(("wrap", "", self.type()))
        elif c == "x":                                         # 상자
            self.push(("raw", "Box"))
        else:
            raise Bad

    def _Y(self):
        c = self.next()
        if c == "c":                                           # @MainActor
            self.type()
        elif c in "abDJKTu":
            self.push(("mark",))
        elif c not in "iklm":
            raise Bad

    def _h(self): self.push(("wrap", "shared", self.type()))
    def _n(self): self.push(("wrap", "owned", self.type()))
    def _z(self): self.push(("wrap", "inout", self.type()))
    def _m(self): self.push(("wrap", "meta", self.type()))

    def _q(self):
        if self.peek() == "d":
            self.i += 1
            self.index()
            self.index()
        elif self.peek() == "z":
            self.i += 1
        else:
            self.index()
        self.push(("raw", "T"))

    def _which(self) -> None:
        """몇째 매개 종류인가: z · 0_ · d_0_"""
        if self.peek() == "z":
            self.i += 1
        elif self.peek() == "d":
            self.i += 1
            self.index()
            self.index()
        else:
            self.index()

    def _member(self, many: bool) -> str:
        """딸린 종류의 이름: Element · 여럿이면 Base.Element"""
        out = []
        while True:
            first = not many or self.pop("first")
            self.pop("nom")                                    # 어느 약속의 것인가
            out.append(self.need("id")[1])
            if first:
                return ".".join(out[::-1])

    def _Q(self):
        c = self.next()
        if c in "xXyYzZ":                                      # T.Element
            if c in "yY":
                self._which()
            self.push(("raw", "T." + self._member(c in "XYZ")), True)
            return
        if c == "a":
            name = self.need("id")[1]
            self.push(("raw", show(self.type()) + "." + name), True)
            return
        if c == "R":
            self.index()
        elif c == "O":
            self.ctx()
        elif c == "o":
            self.index()
            while self.pop(*self.TYPES, "empty", "first"):
                pass
            self.pop("raw", "ent")
            self.push(("raw", "some"), True)
            return
        elif c != "r":
            raise Bad
        self.push(("raw", "some"))

    def _R(self):
        """조건(where T: Hashable)의 하나"""
        c = self.next()
        if c in "cCtTmMpP":
            self._which()
            self.subs.append(("raw", "T." + self._member(c in "CTMP")))
        elif c in "bslhv":
            self._which()
        elif c not in "BSLQ":
            self.i -= 1
            self._which()
        else:
            self.type()
        if c in "lLmM":
            k = self.next()
            if k in "EM":
                self.index()
                self.index()
            elif k in "em":
                self.index()
        elif c in "bBcCsStTh":
            self.type()
        elif c != "v" and not self.pop("nom"):
            self._proto()
        self.push(("req",))

    def _r(self):
        """매개 종류의 수: r0_l · r_l"""
        while self.peek() != "l":
            self.next()
        self.next()
        self._l()

    def _l(self):
        while self.pop("req"):
            pass
        self.push(("gen",))

    def _u(self):
        self.pop("gen")

    def _E(self):
        """다른 곳에서 덧붙인 것(extension)"""
        self.pop("gen")
        while self.pop("req"):
            pass
        mod = self.need("id", "mod")
        t = self.type()
        self.push(("ext", t[1] if t[0] == "nom" else t[1][1] if t[0] == "bound" else (show(t),), t, mod[1]))

    def _L(self):
        c = self.next()
        if c == "L":
            self.need("id")
            self.push(("priv", self.need("id")[1]))
        elif c == "l":
            self.need("id")
        elif c in "abcdefghijABCDEFGHIJ":                      # 딸린 것 (RLMError 의 Code)
            self.push(("priv", self.need("id", "priv")[1]))
        else:
            self.i -= 1
            self.index()
            self.push(("priv", self.need("id")[1]))

    def _F(self):
        self.pop("gen")
        ps, ret = self.signature()
        labels = self.labels(len(ps))
        name = self.need("id", "priv", "oper")[1]
        self._ent("func", self.ctx(), name, labels, ps, ret)

    def _o(self):
        """연산자 함수: ==oi"""
        c = self.next()
        t = self.need("id")[1]
        if c not in "ipP":
            raise Bad
        self.push(("oper", "".join(dict(zip("acdeglmnopqrstxz", "&@/=><*!|+?%-~^.")).get(x, x) for x in t)))

    def _ent(self, kind, ctx, base, labels=(), ps=None, ret=("tuple", ())):
        e = Name(kind, ctx, base, labels, None if ps is None else [show(t) for _, t in ps], show(ret) if ret != ("tuple", ()) else "")
        e.sizes, e.size, home = [width(t) for _, t in ps or ()], width(ret) if ret != ("tuple", ()) else 1, self.home
        home = home[2] if home[0] == "ext" else home
        e.own = 1 if home[0] not in ("nom", "bound") else -2 if home[0] == "nom" and (home[1][-1] in PROTOS if len(home) < 3 else home[2] == "P") else width(home)
        self.push(("ent", e))

    def _v(self):
        c = self.next()
        if c not in ACCESS:
            raise Bad
        self.pop("gen")
        t = self.type()
        name = self.named()
        kind = ACCESS[c]
        self._ent(kind, self.ctx(), name, (), [("", t)] if kind == "set" else (), t if kind != "set" else ("tuple", ()))

    def _i(self):
        c = self.next()
        if c not in ACCESS:
            raise Bad
        self.pop("gen")
        t = self.type()
        ps, ret = (t[1], t[2]) if t[0] == "fun" else ((), t)
        labels = self.labels(len(ps))
        self._ent(ACCESS[c], self.ctx(), "subscript", labels, ps, ret)

    def _f(self):
        c = self.next()
        if c in "Cc":
            self.pop("gen")
            t = self.type()
            ps, ret = (t[1], t[2]) if t[0] == "fun" else ((), t)
            labels = self.labels(len(ps))
            self._ent("init", self.ctx(), "init", labels, ps, ret)
        elif c in "DdZE":
            self._ent("deinit", self.ctx(), "deinit")
        elif c in "Uu":
            n = self.index()
            t = self.type()
            ps, ret = (t[1], t[2]) if t[0] == "fun" else ((), t)
            self._ent("closure", self.ctx(), f"closure{n + 1}", [""] * len(ps), ps, ret)
        elif c == "A":
            n = self.index()
            self._ent("other", self.ctx(), f"default{n + 1}")
        elif c in "ieFPW":                                     # 변수의 처음 값을 만드는 함수
            self._tail("f" + c)
        elif c == "p":
            self.type()
            self.push(("raw", self.named()))
        else:
            raise Bad

    def _tail(self, kind: str):
        """뒤에 붙는 표시: 그 이름을 두고 갈래만 바꾼다"""
        e = next((x[1] for x in self.st[::-1] if x[0] == "ent"), None)
        if e is None:
            t = next((x for x in self.st[::-1] if x[0] in self.TYPES), None)
            e = Name("type", t[1][:-1], t[1][-1]) if t is not None and t[0] == "nom" else Name("type", (), show(t) if t is not None else "")
        e.extra = kind
        self.st = [("ent", e)]
        self.i = len(self.s)

    def _T(self):
        c = self.next()
        if c in "oO":                                          # ObjC 에서 부르는 문 · 반대쪽 문
            self._tail("T" + c)
        elif c == "m":                                         # 같은 몸통을 합친 것
            self._tail("Tm")
        elif c in "AaqjWRrLlkKBSuUQYVZcCDdeEFfgGhHxXpPnNstTwyz":
            self._tail("T" + c)
        else:
            raise Bad

    def _M(self): self._tail("M" + self.next())

    def _W(self):
        c = self.next()
        self._tail("W" + c + (self.next() if c == "O" else ""))

    def _N(self): self._tail("N")
    def _H(self): self._tail("H")
    def _w(self): self._tail("w" + self.next())
    def _I(self): self._tail("I")
    def _D(self): pass


@lru_cache(maxsize=200_000)
def read(sym: str) -> Name | None:
    s = sym[1:] if sym.startswith("_$") else sym
    if not s.startswith(("$s", "$S")):
        return None
    r = Reader(s[2:])
    try:
        r.run()
        if r.st and r.st[-1][0] == "ent":
            return r.st[-1][1]
    except (Bad, IndexError, RecursionError, ValueError):
        pass
    for x in r.st[::-1]:                                       # 끝까지 읽지 못했다: 이 함수는 여기 든 것의 안쪽이다
        if x[0] == "ent":
            return Name("other", (*x[1].ctx, x[1].base), "", (), None, "", False, "?")
    return _rough(r)


def _rough(r: Reader) -> Name | None:
    """끝까지 읽지 못했을 때: 든 곳과 이름만"""
    ctx = next((x[1] for x in r.st if x[0] in ("nom", "ext")), ())
    ids = [x[1] for x in r.st if x[0] in ("id", "priv")]
    if not ctx and not ids:
        return None
    if not ctx:
        ctx, ids = (ids[0],), ids[1:]
    return Name("func" if ids else "type", ctx if ids else ctx[:-1], ids[0] if ids else ctx[-1], ids[1:], None, "", False, "?")
