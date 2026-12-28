"""앱이 스스로 가려 둔 글자를 되돌린다: D("\\u0010=…") → "https://…". 디컴파일하기 전에 dex 를 고쳐 쓴다.

난독화 도구는 글자를 뒤섞어 두고, 쓰는 자리마다 작은 정적 메서드를 불러 되돌린다. 넣는 값이 상수이고 그 메서드가 바깥(화면 · 파일 · 시계)에
기대지 않으면 결과는 언제나 같다. 그런 메서드의 명령을 여기서 하나씩 따라 셈해, 부르는 자리를 결과 글자로 바꿔 적는다. 앱을 실행하지 않는다.
도구마다 방식을 적어 두지 않는다: 앱에 든 메서드를 그대로 셈하므로 처음 보는 방식도 풀린다.

  reveal(앱 파일, 쓸 자리) → {"texts": 바꾼 곳, "left": 그대로 둔 곳, "helpers": 되돌리는 메서드 수} | None(그런 메서드가 없음)"""
from __future__ import annotations

import base64
import binascii
import re
import shutil
import struct
import zipfile
import zlib
from pathlib import Path

from . import dexread
from .dexread import LENGTH, STATIC, Dex

WORD = 0xFFFFFFFF
STEPS, TOTAL = 400_000, 200_000_000            # 글을 하나 되돌리는 데 쓸 명령 수(글자 하나에 열 개쯤 든다) · 앱 하나에 쓸 명령 수
S, B, SEQ = "Ljava/lang/String;", ("Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;"), "Ljava/lang/CharSequence;"
TAKES = {S, "Ljava/lang/Object;", SEQ, "I", "S", "B", "C", "J", "Z"}         # 부르는 자리에 상수로 적을 수 있는 것


class No(Exception):
    """여기서는 셈할 수 없다 (바깥에 기대거나 모르는 명령)"""


OOPS = (No, TypeError, ValueError, IndexError, KeyError, AttributeError, ZeroDivisionError, OverflowError, struct.error)
HOLE = type("Hole", (), {})()                   # 값을 모르는 칸


class Arr(list):
    """자바 배열. kind = 담는 것의 종류 (C · B · S · I · J · Z · L)"""
    __slots__ = ("kind",)

    def __init__(self, kind: str, items=()):
        super().__init__(items)
        self.kind = kind


class Buf(list):
    """StringBuilder: 글자를 한 칸씩"""


class Box:
    """new 만 하고 아직 만들지 않은 물건"""
    def __init__(self, cls: str):
        self.cls = cls


def i32(v: int) -> int:
    return ((v & WORD) ^ 0x80000000) - 0x80000000


def i64(v: int) -> int:
    return ((v & (1 << 64) - 1) ^ 1 << 63) - (1 << 63)


def _div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


FIT = {"C": lambda v: v & 0xFFFF, "B": lambda v: ((v & 0xFF) ^ 0x80) - 0x80, "S": lambda v: ((v & 0xFFFF) ^ 0x8000) - 0x8000, "Z": lambda v: v & 1, "I": i32, "J": i64}
MATH = (lambda a, b: a + b, lambda a, b: a - b, lambda a, b: a * b, _div, lambda a, b: a - _div(a, b) * b, lambda a, b: a & b, lambda a, b: a | b, lambda a, b: a ^ b)
TEST = (lambda a, b: a == b, lambda a, b: a != b, lambda a, b: a < b, lambda a, b: a >= b, lambda a, b: a > b, lambda a, b: a <= b)


def _math(k: int, a: int, b: int, bits: int) -> int:
    """더하기 · 빼기 · 곱하기 · 나누기 · 나머지 · and · or · xor · << · >> · >>>"""
    fit = i32 if bits == 32 else i64
    if k < 8:
        return fit(MATH[k](a, b))
    b &= bits - 1
    return fit(a << b) if k == 8 else a >> b if k == 9 else fit((a & (1 << bits) - 1) >> b)


# ------------------------------------------------------------------ 자바의 글자 (UTF-16 한 칸씩)
def units(t: str) -> str:
    """파이썬 글자 → 한 칸이 16비트인 글자 (이모지는 두 칸)"""
    if not any(c > "\uffff" for c in t):
        return t
    b = t.encode("utf-16-le", "surrogatepass")
    return "".join(map(chr, struct.unpack(f"<{len(b) // 2}H", b)))


def whole(t: str) -> str:
    return t.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def _charset(name: str) -> str:
    got = {"utf-8": "utf-8", "utf8": "utf-8", "iso-8859-1": "latin-1", "iso8859_1": "latin-1", "us-ascii": "ascii", "ascii": "ascii", "utf-16le": "utf-16-le", "utf-16be": "utf-16-be",
           "euc-kr": "euc_kr", "ms949": "cp949"}.get(name.lower())
    if not got:
        raise No
    return got


def _bytes(t: str, cs: str = "utf-8") -> Arr:
    return Arr("B", (FIT["B"](b) for b in whole(t).encode(_charset(cs))))


def _text(a: Arr, cs: str = "utf-8", at: int = 0, n: int | None = None) -> str:
    n = len(a) - at if n is None else n
    if min(at, n) < 0 or at + n > len(a):
        raise No
    return units(bytes(b & 0xFF for b in a[at:at + n]).decode(_charset(cs)))


def _chars(a: Arr, at: int = 0, n: int | None = None) -> str:
    n = len(a) - at if n is None else n
    if min(at, n) < 0 or at + n > len(a):
        raise No
    return "".join(map(chr, a[at:at + n]))


def _cut(t, a: int, b: int | None = None) -> str:
    b = len(t) if b is None else b
    if not 0 <= a <= b <= len(t):
        raise No
    return "".join(t[a:b])


def _at(t, i: int) -> int:
    if not 0 <= i < len(t):
        raise No
    return ord(t[i])


def _show(v) -> str:
    """append(Object) · valueOf(Object) 가 적는 글자"""
    if isinstance(v, str):
        return v
    if isinstance(v, Buf):
        return "".join(v)
    raise No


def _put(b: Buf, t: str) -> Buf:
    b.extend(t)
    return b


def _set(b: Buf, i: int, c: int) -> None:
    b[_index(b, i)] = chr(c)


def _index(a: list, i: int) -> int:
    if not 0 <= i < len(a):
        raise No
    return i


def _copy(a: Arr, i: int, b: Arr, j: int, n: int) -> None:
    if min(i, j, n) < 0 or i + n > len(a) or j + n > len(b):
        raise No
    b[j:j + n] = a[i:i + n]


def _part(a: Arr, i: int, j: int) -> Arr:
    if not 0 <= i <= len(a) or j < i or j - i > 1 << 20:
        raise No
    got = a[i:j]
    return Arr(a.kind, got + [0] * (j - i - len(got)))


def _hash(t: str) -> int:
    h = 0
    for c in t:
        h = h * 31 + ord(c) & WORD
    return i32(h)


def _decode64(t, *_) -> Arr:
    raw = re.sub(r"\s", "", t if isinstance(t, str) else _text(t, "iso-8859-1")).replace("-", "+").replace("_", "/")
    try:
        return Arr("B", (FIT["B"](b) for b in base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)))
    except binascii.Error:
        raise No


def _library() -> dict:
    """안드로이드에 든 메서드 가운데 넣은 값만으로 결과가 정해지는 것"""
    out = {
        "Ljava/lang/String;getBytes()[B": _bytes, "Ljava/lang/String;getBytes(Ljava/lang/String;)[B": _bytes, "Ljava/lang/String;getBytes(Ljava/nio/charset/Charset;)[B": _bytes,
        "Ljava/lang/String;toCharArray()[C": lambda t: Arr("C", map(ord, t)), "Ljava/lang/String;intern()" + S: lambda t: t + "", "Ljava/lang/String;concat(Ljava/lang/String;)" + S: lambda t, u: t + u,
        "Ljava/lang/String;substring(I)" + S: _cut, "Ljava/lang/String;substring(II)" + S: _cut, "Ljava/lang/String;hashCode()I": _hash, "Ljava/lang/String;isEmpty()Z": lambda t: int(not t),
        "Ljava/lang/String;indexOf(I)I": lambda t, c: t.find(chr(c)), "Ljava/lang/String;indexOf(Ljava/lang/String;)I": lambda t, u: t.find(u), "Ljava/lang/String;lastIndexOf(I)I": lambda t, c: t.rfind(chr(c)),
        "Ljava/lang/String;replace(CC)" + S: lambda t, a, b: t.replace(chr(a), chr(b)), "Ljava/lang/String;equals(Ljava/lang/Object;)Z": lambda t, u: int(t == u),
        "Ljava/lang/String;valueOf([C)" + S: _chars, "Ljava/lang/String;copyValueOf([C)" + S: _chars, "Ljava/lang/String;valueOf([CII)" + S: _chars, "Ljava/lang/String;valueOf(C)" + S: chr,
        "Ljava/lang/String;valueOf(I)" + S: str, "Ljava/lang/String;valueOf(Ljava/lang/Object;)" + S: _show, "Ljava/lang/String;trim()" + S: lambda t: t.strip("".join(map(chr, range(33)))),
        "Ljava/lang/Integer;parseInt(Ljava/lang/String;)I": lambda t: _parse(t, 10), "Ljava/lang/Integer;parseInt(Ljava/lang/String;I)I": lambda t, r: _parse(t, r),
        "Ljava/lang/Character;digit(CI)I": lambda c, r: _digit(chr(c), r), "Ljava/lang/System;arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V": _copy, "Ljava/lang/Math;abs(I)I": lambda v: i32(abs(v)),
        "Landroid/util/Base64;decode(Ljava/lang/String;I)[B": _decode64, "Landroid/util/Base64;decode([BI)[B": _decode64, "Ljava/util/Base64;getDecoder()Ljava/util/Base64$Decoder;": lambda: "",
        "Ljava/util/Base64$Decoder;decode(Ljava/lang/String;)[B": lambda _, t: _decode64(t), "Ljava/util/Base64$Decoder;decode([B)[B": lambda _, t: _decode64(t),
        "Ljava/nio/charset/Charset;forName(Ljava/lang/String;)Ljava/nio/charset/Charset;": lambda n: n,
    }
    for k in "CBSIJZ":
        out[f"Ljava/util/Arrays;copyOfRange([{k}II)[{k}"], out[f"Ljava/util/Arrays;copyOf([{k}I)[{k}"] = _part, lambda a, n: _part(a, 0, n)
        out[f"[{k}clone()Ljava/lang/Object;"] = lambda a: Arr(a.kind, a)
    for c, k in (("Integer", "I"), ("Character", "C"), ("Byte", "B"), ("Short", "S")):
        out[f"Ljava/lang/{c};valueOf({k})Ljava/lang/{c};"] = out[f"Ljava/lang/{c};{ {'I': 'int', 'C': 'char', 'B': 'byte', 'S': 'short'}[k]}Value(){k}"] = lambda v: v
    for c in (S, SEQ, *B):
        out[c + "length()I"], out[c + "charAt(I)C"], out[c + "toString()" + S], out[c + "subSequence(II)" + SEQ] = len, _at, _show, _cut
    out["Ljava/lang/Object;toString()" + S] = _show
    for c in B:
        for take in (S, SEQ, "Ljava/lang/Object;"):
            out[f"{c}append({take}){c}"] = lambda b, t: _put(b, _show(t))
        out[f"{c}append(C){c}"], out[f"{c}append([C){c}"] = lambda b, v: _put(b, chr(v)), lambda b, v: _put(b, _chars(v))
        out[f"{c}append(I){c}"] = out[f"{c}append(J){c}"] = lambda b, v: _put(b, str(v))
        out[f"{c}reverse(){c}"], out[f"{c}setCharAt(IC)V"] = lambda b: b.reverse() or b, _set
        out[f"{c}deleteCharAt(I){c}"] = lambda b, i: b.pop(_index(b, i)) and b
        out[f"{c}insert(IC){c}"] = lambda b, i, v: b.insert(_index(b + [""], i), chr(v)) or b
    return out


def _digit(c: str, base: int) -> int:
    v = int(c, 36) if c.isascii() and c.isalnum() else 99
    return v if v < base else -1


def _parse(t: str, base: int) -> int:
    if not re.fullmatch(r"[+-]?[0-9A-Za-z]+", t) or i32(int(t, base)) != int(t, base):
        raise No
    return int(t, base)


def _make(cls: str, desc: str, args: list):
    """new String(…) · new StringBuilder(…)"""
    if cls in B:
        return Buf() if desc in ("()V", "(I)V") else Buf(_show(args[0]))
    if cls != S:
        raise No
    if desc == "()V":
        return ""
    if desc in ("([C)V", "([CII)V"):
        return _chars(*args)
    if desc in ("([B)V", "([BII)V"):
        return _text(args[0], "utf-8", *args[1:])
    if desc in ("([BLjava/lang/String;)V", "([BLjava/nio/charset/Charset;)V"):
        return _text(*args)
    if desc in ("([BIILjava/lang/String;)V", "([BIILjava/nio/charset/Charset;)V"):
        return _text(args[0], args[3], args[1], args[2])
    if desc == "([BI)V":                                      # 윗바이트를 따로 주는 옛 방식
        return "".join(chr(b & 0xFF | (args[1] & 0xFF) << 8) for b in args[0])
    return _show(args[0])


JAVA = _library()
CHARSETS = {"UTF_8": "utf-8", "ISO_8859_1": "iso-8859-1", "US_ASCII": "us-ascii", "UTF_16LE": "utf-16le", "UTF_16BE": "utf-16be"}


# ------------------------------------------------------------------ 명령 따라 하기
def _zero(v) -> bool:
    return v is None or v.__class__ is int and v == 0


class Calc:
    def __init__(self, dexes: dict):
        self.dexes = list(dexes.values())
        self.own, self.home, self._calls, self._strs = {}, {}, {}, {}
        for d in self.dexes:
            for k in d.classes():
                desc = "L" + k.name.replace(".", "/") + ";"
                if desc not in self.home:                     # 같은 이름이 둘이면 앞 dex 의 것이 쓰인다
                    self.home[desc] = d, k
        self.vals, self.ready, self._memo, self._put, self.total = {}, {}, {}, None, TOTAL

    # -------------------------------------------------------------- 찾아보기
    def method(self, key: tuple):
        """(클래스, 이름, 꼴) → (dex, 메서드)"""
        if key not in self.own:
            d, k = self.home.get(key[0], (None, None))
            for m in d.members(k)[1] if d else ():
                c, name, proto = d.method(m.idx)
                self.own[c, name, d.desc(proto)] = d, m
            self.own.setdefault(key, None)
        return self.own[key]

    def string(self, d: Dex, i: int) -> str:
        """글자를 한 칸도 잃지 않고 읽는다"""
        got = self._strs.get((id(d), i))
        if got is None:
            _, at = d.leb(d._at[i])
            got = d.d[at:d.d.index(b"\0", at)].replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
            self._strs[id(d), i] = got = units(got)
        return got

    def _target(self, d: Dex, i: int) -> tuple:
        """부르는 메서드 → (클래스, 이름, 꼴, 받는 것들, 자바 메서드의 셈)"""
        got = self._calls.get((id(d), i))
        if got is None:
            c, name, proto = d.method(i)
            desc = d.desc(proto)
            got = self._calls[id(d), i] = c, name, desc, d.proto(proto)[1], JAVA.get(c + name + desc)
        return got

    # -------------------------------------------------------------- 정적 칸
    def _writers(self) -> dict:
        """클래스가 시작할 때(<clinit>)가 아닌 데서도 적는 정적 칸: 값이 하나로 정해지지 않는다"""
        put, calls = {}, {}
        for d in self.dexes:
            quiet = {i for i in range(d.n_meth) if d.desc(d.method(i)[2]) == "()V"}
            for k in d.classes():
                for m in d.members(k)[1]:
                    me = None
                    ins = d.code(m.code)[2] if m.code else ()
                    for at, op in d.walk(ins):
                        if 0x67 <= op <= 0x6D or op in (0x71, 0x77) and ins[at + 1] in quiet:
                            me = me or d.method(m.idx)[:2]
                            (put.setdefault(d.field(ins[at + 1])[:2], set()) if op < 0x70 else calls.setdefault(d.method(ins[at + 1])[:2], set())).add(me)
        start = lambda who, cls, deep=0: who[0] == cls and (who[1] == "<clinit>" or deep < 3 and bool(calls.get(who)) and all(start(w, cls, deep + 1) for w in calls[who]))
        return {f for f, who in put.items() if not all(start(w, f[0]) for w in who)}

    def static(self, d: Dex, i: int):
        cls, name, typ = d.field(i)
        if cls == "Ljava/nio/charset/StandardCharsets;" and name in CHARSETS:
            return CHARSETS[name]
        if self._put is None:
            self._put = self._writers()
        if (cls, name) in self._put or cls not in self.home:
            raise No
        if cls not in self.ready:
            self.ready[cls] = True                            # 시작하는 동안 자기 칸을 읽는 것은 괜찮다
            self.ready[cls] = self._start(cls)
        if (cls, name) not in self.vals:
            if not self.ready[cls]:
                raise No
            return 0 if len(typ) == 1 else None
        return self.vals[cls, name]

    def _start(self, cls: str) -> bool:
        """클래스의 정적 칸을 채운다: 표에 적힌 값, 그다음 <clinit>. 끝까지 셈했는가"""
        d, k = self.home[cls]
        at = next((struct.unpack_from("<I", d.d, d.o_cls + 32 * i + 28)[0] for i in range(d.n_cls) if d.type(struct.unpack_from("<I", d.d, d.o_cls + 32 * i)[0]) == cls), 0)
        if at:
            n, at = d.leb(at)
            for f in [f for f in d.members(k)[0] if f.flags & STATIC][:n]:
                v, at = d._value(at)
                self.vals[cls, d.field(f.idx)[1]] = units(v) if isinstance(v, str) else int(v) if isinstance(v, bool) else v
        if self.method((cls, "<clinit>", "()V")):
            keep, self.left = getattr(self, "left", STEPS), STEPS
            try:
                self.run((cls, "<clinit>", "()V"), [])
            except OOPS:
                return False
            finally:
                self.left = keep
        return True

    # -------------------------------------------------------------- 명령 하나
    def one(self, d: Dex, ins: tuple, pc: int, r: list, last, deep: int) -> tuple:
        """명령 하나를 셈한다 → (다음 자리, 메서드가 돌려준 값). 자리가 -1 이면 메서드가 끝났다"""
        u = ins[pc]
        op, a = u & 0xFF, u >> 8
        if op >= 0x90:
            if op >= 0xD8:                                    # 작은 수와 셈
                w = ins[pc + 1]
                x, lit, k = r[w & 0xFF], ((w >> 8) ^ 0x80) - 0x80, op - 0xD8
                r[a] = _math(1, lit, x, 32) if k == 1 else _math(k, x, lit, 32)
                return pc + 2, last
            if op >= 0xD0:
                x, lit, k = r[a >> 4], (ins[pc + 1] ^ 0x8000) - 0x8000, op - 0xD0
                r[a & 15] = _math(1, lit, x, 32) if k == 1 else _math(k, x, lit, 32)
                return pc + 2, last
            if op >= 0xB0:
                k = op - 0xB0
                if k > 21:
                    raise No                                  # 소수
                r[a & 15] = _math(k % 11, r[a & 15], r[a >> 4], 64 if k > 10 else 32)
                return pc + 1, last
            k, w = op - 0x90, ins[pc + 1]
            if k > 21:
                raise No
            r[a] = _math(k % 11, r[w & 0xFF], r[w >> 8], 64 if k > 10 else 32)
            return pc + 2, last
        if op >= 0x7B:
            v = r[a >> 4]
            r[a & 15] = {0x7B: lambda: i32(-v), 0x7C: lambda: ~v, 0x7D: lambda: i64(-v), 0x7E: lambda: ~v, 0x81: lambda: v + 0, 0x84: lambda: i32(v), 0x8D: lambda: FIT["B"](v), 0x8E: lambda: v & 0xFFFF,
                         0x8F: lambda: FIT["S"](v)}[op]()
            return pc + 1, last
        if op >= 0x6E:
            return pc + 3, self._invoke(d, ins, pc, r, op, deep)
        if op >= 0x60:
            if op < 0x67:
                r[a] = self.static(d, ins[pc + 1])
            else:
                cls, name, _ = d.field(ins[pc + 1])
                if self.ready.get(cls) is not True or self._put is None or (cls, name) in self._put:
                    raise No                                  # 클래스가 시작할 때만 적을 수 있다
                self.vals[cls, name] = r[a]
            return pc + 2, last
        if 0x44 <= op <= 0x51:
            w = ins[pc + 1]
            arr, i = r[w & 0xFF], r[w >> 8]
            if op < 0x4B:
                r[a] = arr[_index(arr, i)]
            else:
                arr[_index(arr, i)] = r[a] if arr.kind == "L" else FIT[arr.kind](r[a])
            return pc + 2, last
        if 0x32 <= op <= 0x3D:
            if op < 0x38:
                x, y = r[a & 15], r[a >> 4]
                if op < 0x34 and (_zero(x) or _zero(y)):
                    go = (_zero(x) and _zero(y)) == (op == 0x32)
                elif x.__class__ is int and y.__class__ is int:
                    go = TEST[op - 0x32](x, y)
                else:
                    raise No
            else:
                x = r[a]
                if op > 0x39 and x.__class__ is not int or x is HOLE:
                    raise No
                go = _zero(x) == (op == 0x38) if op < 0x3A else TEST[op - 0x38](x, 0)
            return pc + ((ins[pc + 1] ^ 0x8000) - 0x8000 if go else 2), last
        return self._rest(d, ins, pc, r, last, op, a)

    def _rest(self, d, ins, pc, r, last, op, a):
        if op in (0x01, 0x04, 0x07):
            r[a & 15] = r[a >> 4]
        elif op in (0x02, 0x05, 0x08):
            r[a] = r[ins[pc + 1]]
        elif op in (0x03, 0x06, 0x09):
            r[ins[pc + 1]] = r[ins[pc + 2]]
        elif op in (0x0A, 0x0B, 0x0C):
            r[a] = last
        elif op == 0x0E:
            return -1, None
        elif op in (0x0F, 0x10, 0x11):
            return -1, r[a]
        elif op == 0x12:
            r[a & 15] = ((a >> 4) ^ 8) - 8
        elif op in (0x13, 0x16):
            r[a] = (ins[pc + 1] ^ 0x8000) - 0x8000
        elif op in (0x14, 0x17):
            r[a] = i32(ins[pc + 1] | ins[pc + 2] << 16)
        elif op == 0x15:
            r[a] = i32(ins[pc + 1] << 16)
        elif op == 0x18:
            r[a] = i64(ins[pc + 1] | ins[pc + 2] << 16 | ins[pc + 3] << 32 | ins[pc + 4] << 48)
        elif op == 0x19:
            r[a] = i64(ins[pc + 1] << 48)
        elif op == 0x1A:
            r[a] = self.string(d, ins[pc + 1])
        elif op == 0x1B:
            r[a] = self.string(d, ins[pc + 1] | ins[pc + 2] << 16)
        elif op == 0x21:
            r[a & 15] = len(r[a >> 4])
        elif op == 0x22:
            r[a] = Box(d.type(ins[pc + 1]))
        elif op == 0x23:
            n, kind = r[a >> 4], d.type(ins[pc + 1])[1:2]
            if not 0 <= n <= 1 << 20:
                raise No
            r[a & 15] = Arr(kind if kind in FIT else "L", [0 if kind in FIT else None] * n)
        elif op == 0x26:
            self._fill(ins, pc + i32(ins[pc + 1] | ins[pc + 2] << 16), r[a])
        elif op == 0x28:
            return pc + (a ^ 0x80) - 0x80, last
        elif op == 0x29:
            return pc + (ins[pc + 1] ^ 0x8000) - 0x8000, last
        elif op in (0x2A, 0x2B, 0x2C):
            to = i32(ins[pc + 1] | ins[pc + 2] << 16)
            return pc + (to if op == 0x2A else self._switch(ins, pc + to, r[a], op)), last
        elif op == 0x31:
            x, y = r[ins[pc + 1] & 0xFF], r[ins[pc + 1] >> 8]
            r[a] = (x > y) - (x < y)
        elif op not in (0x00, 0x1D, 0x1E, 0x1F):              # 아무 일 없음 · 잠그기 · 종류 확인
            raise No
        return pc + LENGTH[op], last

    @staticmethod
    def _fill(ins: tuple, at: int, arr: Arr) -> None:
        width, n = ins[at + 1], ins[at + 2] | ins[at + 3] << 16
        raw = struct.pack(f"<{(n * width + 1) // 2}H", *ins[at + 4:at + 4 + (n * width + 1) // 2])
        if ins[at] != 0x0300 or n > len(arr):
            raise No
        arr[:n] = [FIT[arr.kind](v) for v in struct.unpack_from(f"<{n}" + {1: "b", 2: "h", 4: "i", 8: "q"}[width], raw)]

    @staticmethod
    def _switch(ins: tuple, at: int, v: int, op: int) -> int:
        n, ints = ins[at + 1], lambda p, n: struct.unpack(f"<{n}i", struct.pack(f"<{2 * n}H", *ins[p:p + 2 * n]))
        if op == 0x2B:
            i = v - ints(at + 2, 1)[0]
            return ints(at + 4, n)[i] if 0 <= i < n else 3
        keys = ints(at + 2, n)
        return ints(at + 2 + 2 * n, n)[keys.index(v)] if v in keys else 3

    @staticmethod
    def regs(ins: tuple, pc: int, op: int) -> list:
        """넘기는 칸들"""
        u = ins[pc]
        if op >= 0x74:
            return list(range(ins[pc + 2], ins[pc + 2] + (u >> 8)))
        w = ins[pc + 2]
        return [w & 15, w >> 4 & 15, w >> 8 & 15, w >> 12, u >> 8 & 15][:u >> 12]

    def _args(self, take: tuple, regs: list, r: list, this: bool) -> list:
        out, i = [r[regs[0]]] if this else [], int(this)
        for t in take:
            out.append(r[regs[i]])
            i += 2 if t in ("J", "D") else 1
        return out

    def _invoke(self, d, ins, pc, r, op, deep):
        cls, name, desc, take, java = self._target(d, ins[pc + 1])
        fixed = op in (0x71, 0x77)
        args = self._args(take, self.regs(ins, pc, op), r, not fixed)
        if any(v is HOLE for v in args):
            raise No
        if name == "<init>":
            box = args[0]
            if not isinstance(box, Box):
                raise No
            got = _make(box.cls, desc, args[1:])
            for i, v in enumerate(r):
                if v is box:
                    r[i] = got
            return None
        if java:
            return java(*args)
        if not fixed:
            raise No
        return self.run((cls, name, desc), args, deep + 1)

    def run(self, key: tuple, args: list, deep: int = 0):
        """앱에 든 정적 메서드를 끝까지 셈한다"""
        got = self.method(key)
        if not got or deep > 16:
            raise No
        d, m = got
        regs, n_in, ins = d.code(m.code) if m.code else (0, 0, ())
        r, at = [HOLE] * regs, regs - n_in
        if not ins or not m.flags & STATIC:
            raise No
        for v, t in zip(args, self._target(d, m.idx)[3]):
            r[at] = v
            at += 2 if t in ("J", "D") else 1
        pc, last = 0, None
        while pc >= 0:
            self.left -= 1
            if self.left < 0:
                raise No
            pc, last = self.one(d, ins, pc, r, last, deep)
        return last

    def value(self, key: tuple, args: tuple):
        """되돌린 글자 | None"""
        if (key, args) not in self._memo:
            self.left = have = min(STEPS, self.total)
            try:
                got = self.run(key, list(args))
            except OOPS:
                got = None
            self.total -= have - max(0, self.left)
            self._memo[key, args] = got if isinstance(got, str) else None
        return self._memo[key, args]


# ------------------------------------------------------------------ 부르는 자리
def helpers(d: Dex) -> dict:
    """되돌리는 메서드로 보이는 것: 글자를 돌려주는 정적 메서드인데, 되돌며 글자를 하나씩 셈해 새 글자를 만든다 → {(클래스, 이름, 꼴): xor 를 쓰는가}"""
    out, shape = {}, {}
    for k in d.classes():
        for m in d.members(k)[1]:
            if not m.flags & STATIC or not m.code:
                continue
            cls, name, proto = d.method(m.idx)
            if proto not in shape:
                ret, take = d.proto(proto)
                shape[proto] = ret in (S, SEQ, "Ljava/lang/Object;") and bool(take) and all(t in TAKES for t in take)
            if not shape[proto]:
                continue
            ins = d.code(m.code)[2]
            loop = xor = put = make = False
            for at, op in d.walk(ins) if len(ins) < 4000 else ():
                if 0x32 <= op <= 0x3D:
                    loop |= ins[at + 1] > 0x7FFF
                elif 0x28 <= op <= 0x2A:
                    loop |= (ins[at] >> 8 if op == 0x28 else ins[at + LENGTH[op] - 1] >> 8) > 0x7F
                elif op in (0x97, 0xB7, 0xD7, 0xDF):
                    xor = True
                elif op in (0x4F, 0x50, 0x8D, 0x8E):
                    put = True
                elif op in (0x6E, 0x70, 0x71, 0x74, 0x76, 0x77):
                    c, n, _ = d.method(ins[at + 1])
                    make |= c == S and n in ("<init>", "valueOf", "copyValueOf") or c in B and n == "toString"
            if loop and put and make:
                out[cls, name, d.desc(proto)] = xor
    return out


def _jumps(ins: tuple, at: int, op: int) -> list:
    """이 명령에서 건너뛰어 갈 수 있는 자리들"""
    if 0x32 <= op <= 0x3D or op == 0x29:
        return [at + (ins[at + 1] ^ 0x8000) - 0x8000]
    if op == 0x28:
        return [at + (ins[at] >> 8 ^ 0x80) - 0x80]
    if op not in (0x2A, 0x2B, 0x2C):
        return []
    to = at + i32(ins[at + 1] | ins[at + 2] << 16)
    if op == 0x2A or not 0 <= to < len(ins) - 1:
        return [to]
    p = to + (4 if op == 0x2B else 2 + 2 * ins[to + 1])
    return [at + i32(ins[q] | ins[q + 1] << 16) for q in range(p, min(p + 2 * ins[to + 1], len(ins) - 1), 2)]


def _catches(d: Dex, off: int, ins: tuple) -> list:
    """try 마다 (첫 자리, 끝 자리, 받는 자리들)"""
    out, p = [], off + 16 + 2 * len(ins)
    p += -p % 4
    n = struct.unpack_from("<H", d.d, off + 6)[0]
    for i in range(n):
        start, size, at = struct.unpack_from("<I2H", d.d, p + 8 * i)
        k, at = d.leb(p + 8 * n + at)
        if k > 127:                                           # 받는 자리의 수는 언제나 작다
            raise ValueError("어긋난 수")
        k = k - 128 if k > 63 else k                          # 음수: 모두 받는 자리가 하나 더 있다
        to = []
        for _ in range(abs(k)):
            _, at = d.leb(at)
            q, at = d.leb(at)
            to.append(q)
        if k <= 0:
            to.append(d.leb(at)[0])
        out.append((start, start + size, to))
    return out


WIDE = {0x04, 0x05, 0x06, 0x0B, 0x16, 0x17, 0x18, 0x19, 0x45, 0x53, 0x61, *range(0x7D, 0x90), *range(0x9B, 0xA6), *range(0xAB, 0xB0), *range(0xBB, 0xC6), *range(0xCB, 0xD0)}
NIBBLE = {0x01, 0x04, 0x07, 0x12, 0x20, 0x21, 0x23, *range(0x52, 0x59), *range(0x7B, 0x90), *range(0xB0, 0xD8)}
WRITES = {*range(0x01, 0x0E), *range(0x12, 0x1D), 0x20, 0x21, 0x22, 0x23, *range(0x2D, 0x32), *range(0x44, 0x4B), *range(0x52, 0x59), *range(0x60, 0x67), *range(0x7B, 0xE3), 0xFE, 0xFF}
PLAIN = {*range(0x01, 0x0A), *range(0x12, 0x1C), 0x21, *range(0x44, 0x4B), *range(0x60, 0x67), *range(0x7B, 0xE3)}      # 부르는 자리까지 값을 따라갈 명령


def _same(x, y) -> bool:
    return x is y or x.__class__ is y.__class__ and x.__class__ in (int, str) and x == y


def _sites(calc: Calc, d: Dex, m, want: dict):
    """해독 메서드를 부르는 자리마다 (자리, 메서드, 넣은 값들 | None, 결과를 받는 칸, 되돌린 글자 | None).

    갈라졌다 만나는 자리에서는 어느 길로 와도 같은 값만 안다고 본다."""
    regs, _, ins = d.code(m.code)
    steps, tries = list(d.walk(ins)), _catches(d, m.code, ins)
    goes = {at: _jumps(ins, at, op) for at, op in steps if 0x28 <= op <= 0x2C or 0x32 <= op <= 0x3D}
    heads = {0, *(t for to in goes.values() for t in to), *(at + LENGTH[ins[at] & 0xFF] for at in goes), *(x for a, b, to in tries for x in (a, b, *to))}
    blocks, now = {}, None
    for at, op in steps:
        if at in heads or now is None:
            now = blocks[at] = []
        now.append((at, op))
    known, todo, calls = {0: [HOLE] * (regs + 1)}, [0], {}

    def meet(to: int, r: list) -> None:
        old = known.get(to)
        new = list(r) if old is None else [x if _same(x, y) else HOLE for x, y in zip(old, r)]
        if to in blocks and (old is None or any(x is not y for x, y in zip(old, new))):
            known[to] = new
            todo.append(to)

    while todo:
        b = todo.pop()
        r, wrote, skip = list(known[b]), set(), -1
        for at, op in blocks[b]:
            if at == skip or op not in WRITES and op not in (0x71, 0x77):
                continue                                      # 바로 앞에서 결과를 받아 두었다 · 칸을 바꾸지 않는다
            if op in (0x71, 0x77):
                if ins[at + 1] in want and at + 3 < len(ins) and ins[at + 3] & 0xFF == 0x0C:
                    args = tuple(calc._args(calc._target(d, ins[at + 1])[3], calc.regs(ins, at, op), r, False))
                    args = args if all(isinstance(v, (int, str)) for v in args) else None
                    to, key = ins[at + 3] >> 8, want[ins[at + 1]]
                    got = calc.value(key, args) if args is not None else None
                    calls[at] = key, args, to, got
                    r[to], skip = HOLE if got is None else got, at + 3
                    wrote.add(to)
                continue
            to = ins[at + 1] if op in (0x03, 0x06, 0x09) else ins[at] >> 8 & 15 if op in NIBBLE else ins[at] >> 8
            v = HOLE
            if op in PLAIN:
                try:
                    calc.left = 50_000
                    calc.one(d, ins, at, r, None, 0)
                    v = r[to]
                except OOPS:
                    v = HOLE
            r[to] = v
            wrote.add(to)
            if op in WIDE:
                r[to + 1] = HOLE
                wrote.add(to + 1)
        for start, end, to in tries:
            if start <= b < end:
                part = [HOLE if i in wrote else v for i, v in enumerate(known[b])]      # 중간 어디서든 넘어올 수 있다
                for t in to:
                    meet(t, part)
        if at in goes:
            for t in goes[at]:
                meet(t, r)
        if op not in (0x0E, 0x0F, 0x10, 0x11, 0x27, 0x28, 0x29, 0x2A):
            meet(at + LENGTH[op], r)
    for at, (key, args, to, got) in sorted(calls.items()):
        yield at, key, args, to, got


def _legible(t: str) -> float:
    """읽을 수 있는 글자의 비율"""
    return sum(" " <= c <= "~" or "가" <= c <= "힣" or c in "\n\t\r" for c in t) / len(t) if t else 1.0


def _hides(rows: list, xor: bool) -> bool:
    """[(넣은 글자, 나온 글자) …] 를 보고 글자를 가리는 메서드인지. 앱의 평범한 도구(대문자로 · 주소 적는 법으로 · 해시)는 부르는 모양 그대로 둔다"""
    if not rows or sum(len(b) > len(a) and bool(re.fullmatch(r"[0-9a-fA-F]{32,}", b)) for a, b in rows) * 2 > len(rows):
        return False
    return xor or sum(_legible(b) - _legible(a) for a, b in rows) > 0.1 * len(rows)


def reveal(apk: Path, to: Path) -> dict | None:
    dexes = dict(dexread.open_all(apk))
    kinds = {}
    for d in dexes.values():
        kinds.update(helpers(d))
    if not kinds:
        return None
    calc, found, seen, left = Calc(dexes), {}, {}, {}
    for name, d in dexes.items():
        want = {}
        for i in range(d.n_meth):
            cls, n, proto = d.method(i)
            if (cls, n, d.desc(proto)) in kinds:
                want[i] = cls, n, d.desc(proto)
        for k in d.classes() if want else ():
            for m in d.members(k)[1]:
                ins = d.code(m.code)[2] if m.code else ()
                if not any(op in (0x71, 0x77) and ins[at + 1] in want for at, op in d.walk(ins)):
                    continue
                try:
                    rows = list(_sites(calc, d, m, want))
                except OOPS:                                  # 어긋나게 적힌 메서드
                    continue
                for at, key, args, reg, got in rows:
                    if got is None:
                        left[key] = left.get(key, 0) + 1
                    else:
                        seen.setdefault(key, []).append(("".join(a for a in args if isinstance(a, str)), got))
                        found.setdefault(name, []).append((m.code + 16 + 2 * at, reg, got, key))
    real = {k for k, rows in seen.items() if _hides(rows, kinds[k])}
    info, new = {"texts": 0, "left": sum(left.get(k, 0) for k in real), "helpers": len(real)}, {}
    for name, rows in found.items():
        d, words = dexes[name], {}
        out = bytearray(d.d)
        for off, reg, text, key in rows:
            if key in real:
                i = d.n_str + words.setdefault(whole(text), len(words))
                struct.pack_into("<4H", out, off, 0x1B | reg << 8, i & 0xFFFF, i >> 16, 0)
                info["texts"] += 1
        if words:
            new[name] = more_text(out, d, list(words))
    if not new:
        return None
    swap(apk, to, new)
    return info


# ------------------------------------------------------------------ dex 와 앱 파일 고쳐 쓰기
def more_text(out: bytearray, d: Dex, new: list) -> bytes:
    """글자표를 파일 끝으로 옮기고 새 글자를 뒤에 붙인다. 번호로 가리키는 다른 표는 그대로 맞는다"""
    out += b"\0" * (-len(out) % 4)
    head, out = len(out), out + b"\0" * (4 * (d.n_str + len(new)))
    struct.pack_into(f"<{d.n_str}I", out, head, *d._at)
    for i, s in enumerate(new):
        struct.pack_into("<I", out, head + 4 * (d.n_str + i), len(out))
        half = memoryview(s.encode("utf-16-le", "surrogatepass")).cast("H")       # 이모지는 반쪽 둘로 나눠 적는 것이 dex 의 방식이다
        n = len(half)
        while n > 127:
            out.append(n & 127 | 128)
            n >>= 7
        out.append(n)
        out += b"".join(chr(u).encode("utf-8", "surrogatepass") for u in half).replace(b"\0", b"\xc0\x80") + b"\0"
    struct.pack_into("<2I", out, 0x38, d.n_str + len(new), head)
    struct.pack_into("<I", out, 0x20, len(out))
    struct.pack_into("<I", out, 8, zlib.adler32(memoryview(out)[12:]))
    return bytes(out)


def swap(apk: Path, to: Path, new: dict, drop=()) -> None:
    """dex 를 바꿔 넣은 작업용 앱 파일. 디컴파일러에 넣고 지울 것이라 서명이 없다"""
    if apk != to:
        shutil.copyfile(apk, to)
    with zipfile.ZipFile(to, "a") as z:
        for i in [i for i in z.infolist() if i.filename in new or i.filename in drop or i.filename.startswith("META-INF/")]:
            z.infolist().remove(i)                              # 목록에서만 뺀다: 큰 파일을 통째로 다시 쓰지 않아도 된다
            z.NameToInfo.pop(i.filename, None)
        for name, raw in new.items():
            z.writestr(zipfile.ZipInfo(name), raw)
