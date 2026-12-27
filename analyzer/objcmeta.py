"""iOS 실행 파일에 적힌 Objective-C · Swift 클래스 정보를 읽는다. 실행할 때 필요한 것이라 배포판에도 남아 있다.

  read(Image) → Meta
    .classes    {주소: Cls}    앱이 정의한 클래스 (이름 · 부모 · 메서드 · 변수 · 속성 · 프로토콜)
    .cats       [Cls]         다른 클래스에 덧붙인 메서드 (카테고리)
    .protos     {이름: Cls}    프로토콜
    .impl       {함수 주소: (클래스, Meth)}
    .types      {셀렉터: 꼴}    받는 값의 종류를 알 때 쓴다
    .cls(자리)   클래스를 가리키는 포인터 → 이름
    .swift      {이름: Type}   Swift 의 구조체 · 열거형 · 클래스와 그 칸
    .modules    {이름: 모듈}    Swift 로 쓴 것이 든 모듈 (앱의 것인지 라이브러리의 것인지)

  signature("v24@0:8@16") → ("v", ["@"])
  swift_class("_TtC5Money6Wallet") → ("Money", "Wallet")"""
from __future__ import annotations

from collections import namedtuple

from . import swiftname

Meth = namedtuple("Meth", "sel types imp static")              # imp: 함수의 주소
Ivar = namedtuple("Ivar", "name type at")                      # at: 자리(객체 안의 거리)를 적어 둔 곳의 주소
Type = namedtuple("Type", "name kind parent fields")           # kind: class struct enum · fields: [(이름, 종류)]
MAX = 100_000


class Cls:
    __slots__ = ("name", "sup", "meths", "ivars", "props", "protos", "swift", "addr", "of", "size")

    def __init__(self, name, addr=0, sup="", of=""):
        self.name, self.addr, self.sup, self.of = name, addr, sup, of      # of: 카테고리의 이름
        self.meths, self.ivars, self.props, self.protos, self.swift, self.size = [], [], [], [], False, 0


def swift_class(s: str) -> tuple[str, str]:
    """_TtCC5Money6Wallet3Row → (Money, Wallet.Row). 이름을 감춘 것(P33_…)도 본디 이름만. Swift 의 이름이 아니면 ("", s)"""
    if not s.startswith(("_Tt", "Tt")):
        return "", s
    i = s.index("Tt") + 2
    while i < len(s) and s[i].isalpha() and s[i] != "P":
        i += 1
    parts = []
    while i < len(s):
        if s[i] == "P":
            i += 1
            hidden = True
        else:
            hidden = False
        j = i
        while j < len(s) and s[j].isdigit():
            j += 1
        if j == i:
            break
        n = int(s[i:j])
        if not hidden:
            parts.append(s[j:j + n])
        i = j + n
    return (parts[0], ".".join(parts[1:])) if len(parts) > 1 else ("", s)


def one(t: str, i: int) -> int:
    """종류 하나가 끝나는 자리"""
    n = len(t)
    while i < n and t[i] in "rnNoORV^Aj":                       # const · in · out · 포인터 …
        i += 1
    if i >= n:
        return n
    c = t[i]
    if c in "{([":
        close, depth = {"{": "}", "(": ")", "[": "]"}[c], 0
        while i < n:
            if t[i] == '"':
                i = t.find('"', i + 1)
                if i < 0:
                    return n
            elif t[i] == c:
                depth += 1
            elif t[i] == close:
                depth -= 1
                if not depth:
                    return i + 1
            i += 1
        return n
    i += 1
    if c == "@":
        if t[i:i + 1] == "?":
            i += 1
            if t[i:i + 1] == "<":                              # 블록의 꼴
                depth = 0
                while i < n:
                    depth += {"<": 1, ">": -1}.get(t[i], 0)
                    i += 1
                    if not depth:
                        break
        elif t[i:i + 1] == '"':
            i = t.find('"', i + 1) + 1 or n
    elif c == "b":
        while i < n and t[i].isdigit():
            i += 1
    return i


def signature(t: str) -> tuple[str, list]:
    """메서드의 꼴 → (돌려주는 종류, 받는 종류들). 자기 자신과 셀렉터는 뺀다"""
    out, i = [], 0
    while i < len(t):
        j = one(t, i)
        if j <= i:
            break
        out.append(t[i:j])
        i = j
        while i < len(t) and (t[i].isdigit() or t[i] in "+-"):
            i += 1
    return (out[0], out[3:]) if len(out) >= 3 else (out[0] if out else "", [])


def held(t: str) -> str:
    """@"NSString" → NSString · 모르면 "" """
    t = t.lstrip("rnNoORV^Aj")
    if t.startswith('@"'):
        return swift_class(t[2:].split('"')[0].split("<")[0])[1]
    return ""


class Meta:
    def __init__(self, img):
        self.img = img
        self.classes, self.cats, self.protos, self.impl, self.types, self.swift, self.named, self.modules = {}, [], {}, {}, {}, {}, {}, {}
        if img.locked or not img.d:
            return
        for s in img.sect("__objc_protolist"):
            for i in range(min(s.size // 8, MAX)):
                self._proto(img.ptr(s.addr + 8 * i))
        for s in img.sect("__objc_classlist"):
            for i in range(min(s.size // 8, MAX)):
                self._class(img.ptr(s.addr + 8 * i))
        for s in img.sect("__objc_catlist"):
            for i in range(min(s.size // 8, MAX)):
                self._cat(img.ptr(s.addr + 8 * i))
        for c in (*self.classes.values(), *self.cats):
            for m in c.meths:
                if m.imp:
                    self.impl.setdefault(m.imp, (c, m))
        self._swift()

    # ------------------------------------------------------------------ 이름
    def cls(self, slot: int) -> str:
        """클래스를 가리키는 포인터가 든 자리 → 클래스 이름"""
        return self.name_of(self.img.ptr(slot))

    def name_of(self, to) -> str:
        """클래스의 주소 또는 가져온 이름 → 클래스 이름"""
        if isinstance(to, str):
            for p in ("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_"):
                if to.startswith(p):
                    return swift_class(to[len(p):])[1]
            return ""
        if to in self.classes:
            return self.classes[to].name
        return self.named.get(to, "")

    def _ro(self, at: int) -> int:
        """class_t → class_ro_t 의 주소"""
        to = self.img.ptr(at + 32)
        return to & ~7 if isinstance(to, int) else 0

    # ------------------------------------------------------------------ 목록
    def _list(self, at) -> tuple[int, int, int, int]:
        """(첫 자리, 한 칸의 크기, 수, 표시)"""
        if not isinstance(at, int) or not at:
            return 0, 0, 0, 0
        w, n = self.img.u32(at), self.img.u32(at + 4)
        size = w & 0xFFFC
        return (at + 8, size, n, w >> 16) if size and n <= 10_000 else (0, 0, 0, 0)

    def _meths(self, at, static: bool, more: int = 0) -> list:
        img, (p, size, n, flag), out = self.img, self._list(at), []
        for i in range(n):
            q = p + size * i
            if flag & 0x8000:                                  # 거리로 적은 것 (iOS 14 부터). 셀렉터는 포인터를 한 번 거친다
                a, b, c = img.rel(q), img.rel(q + 4), img.rel(q + 8)
                sel = img.cstr(a if flag & 0x4000 else img.ptr(a)) if a else ""
                types, imp = img.cstr(b), c
            else:
                sel, types, imp = img.cstr(img.ptr(q)), img.cstr(img.ptr(q + 8)), img.ptr(q + 16)
            if sel:
                out.append(Meth(sel, types, imp if isinstance(imp, int) else 0, static))
                if types:
                    self.types.setdefault(sel, types)
        return out

    def _props(self, at) -> list:
        img, (p, size, n, _) = self.img, self._list(at)
        return [(img.cstr(img.ptr(p + size * i)), img.cstr(img.ptr(p + size * i + 8))) for i in range(n)]

    def _names(self, at) -> list:
        """프로토콜 목록"""
        img = self.img
        if not isinstance(at, int) or not at or (n := img.u64(at)) > 4096:
            return []
        out = []
        for i in range(n):
            to = img.ptr(at + 8 + 8 * i)
            if isinstance(to, int) and to and (name := swift_class(img.cstr(img.ptr(to + 8)))[1]):
                out.append(name)
        return out

    def _proto(self, at) -> None:
        img = self.img
        if not isinstance(at, int) or not at:
            return
        name = swift_class(img.cstr(img.ptr(at + 8)))[1]
        if not name or name in self.protos:
            return
        c = self.protos[name] = Cls(name, at)
        c.protos = self._names(img.ptr(at + 16))
        c.meths = [m for k in range(4) for m in self._meths(img.ptr(at + 24 + 8 * k), k % 2 == 1)]
        c.props = self._props(img.ptr(at + 56))

    def _class(self, at) -> None:
        img = self.img
        if not isinstance(at, int) or not at or at in self.classes:
            return
        ro = self._ro(at)
        raw = img.cstr(img.ptr(ro + 24)) if ro else ""
        if not raw:
            return
        c = self.classes[at] = Cls(swift_class(raw)[1], at)
        if mod := swift_class(raw)[0]:
            self.modules[c.name] = mod
        c.swift = bool(img.u64(at + 32) & 3) or raw.startswith("_Tt")
        c.size = img.u32(ro + 8)
        up = img.ptr(at + 8)
        c.sup = self.name_of(up) if isinstance(up, str) or up in self.classes else self._raw_name(up)
        c.meths = self._meths(img.ptr(ro + 32), False)
        c.protos = self._names(img.ptr(ro + 40))
        p, size, n, _ = self._list(img.ptr(ro + 48))
        for i in range(n):
            q = p + size * i
            slot = img.ptr(q)
            if name := img.cstr(img.ptr(q + 8)):
                c.ivars.append(Ivar(name, img.cstr(img.ptr(q + 16)), slot if isinstance(slot, int) else 0))
        c.props = self._props(img.ptr(ro + 64))
        meta = img.ptr(at)
        if isinstance(meta, int) and meta and (mr := self._ro(meta)):
            c.meths += self._meths(img.ptr(mr + 32), True)
            self.named[meta] = c.name

    def _raw_name(self, at) -> str:
        ro = self._ro(at) if isinstance(at, int) and at else 0
        return swift_class(self.img.cstr(self.img.ptr(ro + 24)))[1] if ro else ""

    def _cat(self, at) -> None:
        img = self.img
        if not isinstance(at, int) or not at:
            return
        c = Cls(self.name_of(img.ptr(at + 8)) or self._raw_name(img.ptr(at + 8)) or "NSObject", at, of=img.cstr(img.ptr(at)))
        c.meths = self._meths(img.ptr(at + 16), False) + self._meths(img.ptr(at + 24), True)
        c.protos, c.props = self._names(img.ptr(at + 32)), self._props(img.ptr(at + 40))
        self.cats.append(c)

    # ------------------------------------------------------------------ Swift 의 종류와 칸
    def _swift(self) -> None:
        img, seen = self.img, {}

        def label(at: int, depth: int = 0) -> tuple:
            """종류를 적은 곳 → (이름, 갈래, 바깥 이름)"""
            if at in seen or depth > 12 or not at:
                return seen.get(at, ("", 0, ""))
            kind = img.u32(at) & 31
            seen[at] = "", kind, ""
            up = self._to(at + 4)
            name = img.cstr(img.rel(at + 8)) if kind in (0, 3) or kind >= 16 else ""
            outer = ""
            if isinstance(up, int) and up:
                n, k, o = label(up, depth + 1)
                outer = f"{o}.{n}".strip(".") if k >= 16 or k in (1, 2) else ""
            seen[at] = name, kind, outer
            return seen[at]
        self._label = label
        for s in img.sect("__swift5_types"):
            for i in range(min(s.size // 4, MAX)):
                at = self._to(s.addr + 4 * i)
                if not isinstance(at, int) or not at:
                    continue
                name, kind, outer = label(at)
                if not name or kind < 16:
                    continue
                full, fields = f"{outer}.{name}".strip("."), []
                f = img.rel(at + 16)
                if f:
                    size, n = img.u32(f + 8) >> 16, img.u32(f + 12)
                    for k in range(n if n < 4096 and size >= 12 else 0):
                        q = f + 16 + size * k
                        if fn := img.cstr(img.rel(q + 8)):
                            fields.append((fn, self.kind_at(img.rel(q + 4))))
                self.swift[full] = Type(full, {16: "class", 17: "struct", 18: "enum"}.get(kind, "?"), outer, fields)
                up = at
                for _ in range(12):                            # 맨 바깥이 모듈이다
                    up = self._to(up + 4)
                    if not isinstance(up, int) or not up:
                        break
                    if img.u32(up) & 31 == 0:
                        self.modules.setdefault(full, img.cstr(img.rel(up + 8)))
                        break

    def _to(self, at: int):
        """거리로 적은 포인터. 끝 자리가 1 이면 포인터를 한 번 더 거친다"""
        o = self.img.off(at)
        n = int.from_bytes(self.img.d[o:o + 4], "little", signed=True) if o >= 0 else 0
        if not n:
            return 0
        return self.img.ptr(at + (n & ~1)) if n & 1 else at + n

    def kind_at(self, at: int) -> str:
        """칸에 적힌 종류의 이름. 앱의 종류는 거리로, 표준의 종류는 짧은 글자로 적혀 있다"""
        img, o = self.img, self.img.off(at) if at else -1
        if o < 0:
            return ""
        d, out, i = img.d, "", o
        while i < len(d) and d[i]:
            b = d[i]
            if b in (1, 2):                                    # 다른 종류를 가리킨다
                here = at + i + 1 - o
                to = self._to(here) if b == 1 else img.ptr(here + int.from_bytes(d[i + 1:i + 5], "little", signed=True))
                if isinstance(to, int) and to:
                    n, _, outer = self._label(to)
                    out += f"\0{f'{outer}.{n}'.strip('.')}\0"
                elif isinstance(to, str):                      # 밖의 종류: _$s10Foundation3URLVMn → URL
                    out += f"\0{s.base if (s := swiftname.read(to)) is not None and s.base else to}\0"
                i += 5
            elif b < 0x20:
                i += 9 if b >= 0x18 else 5
            else:
                out += chr(b)
                i += 1
            if len(out) > 400:
                break
        return plain(out)


SHORT = {"SS": "String", "Si": "Int", "Su": "UInt", "Sb": "Bool", "Sd": "Double", "Sf": "Float", "Sa": "Array", "SD": "Dictionary", "Sh": "Set", "Sq": "Optional", "SJ": "Character",
         "10Foundation4DataV": "Data", "10Foundation3URLV": "URL", "10Foundation4DateV": "Date", "10Foundation4UUIDV": "UUID", "yXl": "AnyObject", "yp": "Any", "12CoreGraphics7CGFloatV": "CGFloat", "14CoreGraphics7CGFloatV": "CGFloat"}


def plain(t: str) -> str:
    """Swift 가 종류를 적는 짧은 글 → 사람이 읽는 이름. 흔한 것만: SSSg → String? · So8UIButtonC → UIButton · SaySSG → [String]"""
    t = t.strip()
    opt = ""
    while t.endswith("Sg"):
        t, opt = t[:-2], "?"
    if t.startswith("So") and t[2:3].isdigit():
        i = 2
        while t[i:i + 1].isdigit():
            i += 1
        return t[i:i + int(t[2:i])] + opt
    if t.startswith("\0"):
        return t.split("\0")[1] + opt
    if t.startswith("Say") and t.endswith("G"):
        return f"[{plain(t[3:-1])}]" + opt
    if t.startswith("SDy") and t.endswith("G"):
        for k, n in SHORT.items():
            if t[3:].startswith(k):
                return f"[{n}: {plain(t[3 + len(k):-1])}]" + opt
    if t in SHORT:
        return SHORT[t] + opt
    if t.endswith("Xw"):                                       # weak
        return plain(t[:-2])
    return ""


def read(img) -> Meta:
    return Meta(img)
