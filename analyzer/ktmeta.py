"""Kotlin 컴파일러가 클래스마다 붙여 두는 메타데이터(@kotlin.Metadata 의 d1 · d2)를 읽는다.

R8 은 이름을 지울 때 여기 적힌 "앱 안의 이름"은 함께 고치지만, 속성(property)의 이름과 받는 값의 이름은 그대로 둔다.
속성마다 어느 필드 · 어느 꺼내는 메서드인지 함께 적혀 있어서, 지워진 필드 b 가 원래 licenseKey 였다는 것을 알 수 있다.

  read(d1, d2, k) → Meta(name, companion, data, ctors, funs, props, enums)

d1 은 프로토콜 버퍼, d2 는 글자 표다. 없는 것 · 어긋난 것은 ValueError 로 알린다."""
from __future__ import annotations

from typing import NamedTuple

_PRE = ("Any Nothing Unit Throwable Number Byte Double Float Int Long Short Boolean Char CharSequence String Comparable Enum Array ByteArray DoubleArray FloatArray "
        "IntArray LongArray ShortArray BooleanArray CharArray Cloneable Annotation").split()
_COL = ("Iterable MutableIterable Collection MutableCollection List MutableList Set MutableSet Map MutableMap Map.Entry MutableMap.MutableEntry Iterator MutableIterator "
        "ListIterator MutableListIterator").split()
KNOWN = ["kotlin/" + x for x in _PRE] + ["kotlin/collections/" + x for x in _COL]


class Fun(NamedTuple):
    name: str                       # 지금 이름 (지워졌으면 지워진 이름)
    desc: str | None                # 앱 안에서의 꼴
    params: tuple                   # 받는 값의 원래 이름
    made: bool                      # 컴파일러가 만든 것 (data class 의 componentN · copy)


class Prop(NamedTuple):
    name: str                       # 원래 이름
    field: tuple | None             # (앱 안의 필드 이름, 꼴)
    get: tuple | None               # (앱 안의 메서드 이름, 꼴)
    set: tuple | None


class Meta(NamedTuple):
    name: str
    companion: str
    data: bool                      # data class
    ctors: list                     # [(꼴, 받는 값의 이름들)]
    funs: list
    props: list
    enums: list


def _bytes(d1) -> bytes:
    """d1 의 글 → 바이트. 첫 글자가 0 이면 글자 하나가 바이트 하나, 아니면 바이트를 7비트씩 나눠 1을 더해 적은 옛 방식"""
    s = "".join(d1)
    if s[:1] == "\0":
        return bytes(ord(c) & 0xFF for c in s[1:])
    if s[:1] == "\uffff":
        s = s[1:]
    d = [(ord(c) + 0x7F) & 0x7F for c in s]
    out, bits, have = bytearray(), 0, 0
    for v in d:
        bits |= v << have
        have += 7
        if have >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            have -= 8
    return bytes(out)


def _varint(d: bytes, at: int) -> tuple[int, int]:
    v = sh = 0
    while True:
        if at >= len(d) or sh > 63:
            raise ValueError("어긋난 수")
        b = d[at]
        at += 1
        v |= (b & 0x7F) << sh
        if b < 0x80:
            return v, at
        sh += 7


def _fields(d: bytes, at: int = 0):
    """(번호, 값) 들. 값은 수 또는 바이트"""
    end = len(d)
    while at < end:
        key, at = _varint(d, at)
        wire = key & 7
        if wire == 0:
            v, at = _varint(d, at)
        elif wire == 2:
            n, at = _varint(d, at)
            v = d[at:at + n]
            at += n
        elif wire in (1, 5):
            n = 8 if wire == 1 else 4
            v = d[at:at + n]
            at += n
        else:
            raise ValueError("모르는 꼴")
        yield key >> 3, v


def _packed(v) -> list:
    if isinstance(v, int):
        return [v]
    out, at = [], 0
    while at < len(v):
        x, at = _varint(v, at)
        out.append(x)
    return out


def _names(types: bytes, strings: list):
    """글자 번호 → 글자. 자주 쓰는 것은 정해진 표(KNOWN)에서, 나머지는 d2 에서 가져온다"""
    recs = []
    for no, v in _fields(types):
        if no != 1 or not isinstance(v, bytes):
            continue
        n, pre, op, own, cut, swap = 1, None, 0, None, [], []
        for a, b in _fields(v):
            if a == 1:
                n = b
            elif a == 2:
                pre = b
            elif a == 3:
                op = b
            elif a == 4:
                cut += _packed(b)
            elif a == 5:
                swap += _packed(b)
            elif a == 6 and isinstance(b, bytes):
                own = b.decode("utf-8", "replace")
        recs += [(pre, op, own, cut, swap)] * min(n, 100_000)

    def get(i) -> str:
        if not isinstance(i, int) or i < 0:
            return ""
        pre, op, own, cut, swap = recs[i] if i < len(recs) else (None, 0, None, [], [])
        s = own if own is not None else KNOWN[pre] if pre is not None and pre < len(KNOWN) else strings[i] if i < len(strings) and isinstance(strings[i], str) else ""
        if len(cut) >= 2 and 0 <= cut[0] <= cut[1] <= len(s):
            s = s[cut[0]:cut[1]]
        if len(swap) >= 2:
            s = s.replace(chr(swap[0] & 0xFFFF), chr(swap[1] & 0xFFFF))
        if op == 2 and len(s) >= 2:
            s = s[1:-1]
        return s
    return get


def _pick(b: bytes, no: int, default=None):
    return next((v for n, v in _fields(b) if n == no), default)


def read(d1, d2, k: int) -> Meta:
    """k: 1 클래스 · 2 파일(…Kt) · 5 나눠 적은 파일의 한 조각"""
    if k not in (1, 2, 5) or not d1:
        raise ValueError("읽을 것이 없는 메타데이터")
    b, cls = _bytes(d1), k == 1
    n, at = _varint(b, 0)
    get = _names(b[at:at + n], list(d2 or []))

    def sign(v) -> tuple | None:
        if not isinstance(v, bytes):
            return None
        a, c = _pick(v, 1), _pick(v, 2)
        return (get(a) if a is not None else None, get(c) if c is not None else None)

    def params(v: bytes, no: int) -> tuple:
        return tuple(get(_pick(p, 2, -1)) for a, p in _fields(v) if a == no and isinstance(p, bytes))

    out = Meta("", "", False, [], [], [], [])
    name = companion = ""
    flags = 6
    for no, v in _fields(b, at + n):
        if cls and no == 1 and isinstance(v, int):
            flags = v
        elif cls and no == 3:
            name = get(v)
        elif cls and no == 4:
            companion = get(v)
        elif not isinstance(v, bytes):
            continue
        elif cls and no == 8:
            s = sign(_pick(v, 100))
            out.ctors.append((s[1] if s else None, params(v, 2)))
        elif no == (9 if cls else 3):
            s, nm = sign(_pick(v, 100)), get(_pick(v, 2, -1))
            fl = _pick(v, 9, 6)
            out.funs.append(Fun((s and s[0]) or nm, s and s[1], params(v, 6), isinstance(fl, int) and fl >> 6 & 3 == 3))
        elif no == (10 if cls else 4):
            nm, s = get(_pick(v, 2, -1)), _pick(v, 100)
            got = {a: sign(x) for a, x in _fields(s)} if isinstance(s, bytes) else {}
            fd = got.get(1)
            # 이름이나 꼴을 적지 않은 것은 "속성 이름 그대로"라는 뜻이다
            out.props.append(Prop(nm, (fd[0] or nm, fd[1]) if fd else None, got.get(3), got.get(4)))
        elif cls and no == 13:
            out.enums.append(get(_pick(v, 1, -1)))
    # 클래스의 표식: 1비트 주석 · 3비트 보이는 곳 · 2비트 고칠 수 있는지 · 3비트 갈래 · 1비트 inner · 1비트 data
    return out._replace(name=name, companion=companion, data=cls and bool(flags >> 10 & 1))
