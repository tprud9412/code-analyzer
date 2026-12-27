"""안드로이드 실행 코드(dex)의 표를 읽는다: 클래스 · 메서드 · 필드 · 글자 · 주석(annotation) · 명령.

jadx 가 낸 자바 글에서는 알 수 없는 것을 잰다: 앱에 메서드가 모두 몇 개인지, 이름이 얼마나 지워졌는지, 주석에 원래 이름이 남아 있는지.
명령을 실행하거나 풀지 않는다. 적힌 표를 읽기만 한다.

  open_all(앱 파일)          dex 하나씩 (이름, Dex)
  Dex(data)                  .types .classes() .members(c) .method(i) .field(i) .notes(c) .code(off) .walk(insns)

보호 솔루션은 표를 일부러 어긋나게 적기도 한다. 어긋난 것은 건너뛰고 나머지를 읽는다."""
from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import NamedTuple

NONE = 0xFFFFFFFF
STATIC, NATIVE, ABSTRACT, INTERFACE, ENUM, SYNTHETIC = 0x8, 0x100, 0x400, 0x200, 0x4000, 0x1000
MAX_DEX = 600 * 1024 * 1024


class Klass(NamedTuple):
    name: str                       # com.x.Y$Z
    flags: int
    parent: str
    source: str                     # SourceFile 에 적힌 파일 이름
    notes: int
    data: int
    ifaces: tuple = ()


class Member(NamedTuple):
    idx: int
    flags: int
    code: int                       # 명령이 있는 자리 (없으면 0). 필드는 언제나 0


def _lengths() -> bytes:
    """명령마다 차지하는 칸 수 (한 칸은 2바이트)"""
    n = bytearray([1] * 256)
    two = [0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29, *range(0x2D, 0x3E), *range(0x44, 0x6E), *range(0x90, 0xB0), *range(0xD0, 0xE3), 0xFE, 0xFF]
    three = [0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C, *range(0x6E, 0x73), *range(0x74, 0x79), 0xFC, 0xFD]
    for k in two:
        n[k] = 2
    for k in three:
        n[k] = 3
    n[0x18], n[0xFA], n[0xFB] = 5, 4, 4
    return bytes(n)


LENGTH = _lengths()


def dotted(t: str) -> str:
    """Lcom/x/Y; → com.x.Y"""
    return t[1:-1].replace("/", ".") if t[:1] == "L" and t[-1:] == ";" else t


class Dex:
    def __init__(self, data: bytes):
        if data[:4] != b"dex\n" or len(data) < 0x70:
            raise ValueError("dex 가 아닙니다")
        self.d = data
        (self.n_str, o_str, self.n_type, o_type, self.n_proto, self.o_proto, self.n_field, self.o_field, self.n_meth, self.o_meth,
         self.n_cls, self.o_cls) = struct.unpack_from("<12I", data, 0x38)
        self._at = self._ints(o_str, self.n_str)
        self._str: dict = {}
        self.types = [self.text(i) for i in self._ints(o_type, self.n_type)]

    def _ints(self, off: int, n: int) -> tuple:
        n = max(0, min(n, (len(self.d) - off) // 4)) if off < len(self.d) else 0
        return struct.unpack_from(f"<{n}I", self.d, off)

    def leb(self, at: int) -> tuple[int, int]:
        d, v, sh = self.d, 0, 0
        while True:
            b = d[at]
            at += 1
            v |= (b & 0x7F) << sh
            if b < 0x80:
                return v, at
            sh += 7
            if sh > 35:
                raise ValueError("어긋난 수")

    def text(self, i: int) -> str:
        if i in self._str:
            return self._str[i]
        s = ""
        if 0 <= i < len(self._at):
            at = self._at[i]
            try:
                _, at = self.leb(at)
                end = self.d.find(b"\0", at)
                raw = self.d[at:end if end >= 0 else at]
                # 자바식 UTF-8: 글자 0 을 C0 80 으로 적는다 (Kotlin 메타데이터가 이 글자로 시작한다)
                s = (raw.replace(b"\xc0\x80", b"\0") if b"\xc0\x80" in raw else raw).decode("utf-8", "replace")
            except (IndexError, ValueError):
                s = ""
        self._str[i] = s
        return s

    def find_text(self, s: str) -> int:
        """글자의 번호. 글자표는 차례대로 놓여 있다 → 반씩 나눠 찾는다. 없으면 -1"""
        lo, hi = 0, len(self._at)
        key = [ord(c) for c in s]
        while lo < hi:
            mid = (lo + hi) // 2
            if [ord(c) for c in self.text(mid)] < key:
                lo = mid + 1
            else:
                hi = mid
        return lo if lo < len(self._at) and self.text(lo) == s else -1

    def _types(self, off: int) -> tuple:
        """적힌 자리의 종류 목록"""
        if not off:
            return ()
        try:
            n = struct.unpack_from("<I", self.d, off)[0]
            return tuple(self.type(t) for t in struct.unpack_from(f"<{min(n, 255)}H", self.d, off + 4))
        except struct.error:
            return ()

    def type(self, i: int) -> str:
        return self.types[i] if 0 <= i < len(self.types) else ""

    def proto(self, i: int) -> tuple[str, tuple]:
        """(돌려주는 것, (받는 것들))"""
        if not 0 <= i < self.n_proto:
            return "", ()
        _, ret, params = struct.unpack_from("<3I", self.d, self.o_proto + 12 * i)
        return self.type(ret), self._types(params)

    def method(self, i: int) -> tuple[str, str, int]:
        """(클래스, 이름, 꼴 번호)"""
        if not 0 <= i < self.n_meth:
            return "", "", -1
        c, p, n = struct.unpack_from("<HHI", self.d, self.o_meth + 8 * i)
        return self.type(c), self.text(n), p

    def field(self, i: int) -> tuple[str, str, str]:
        """(클래스, 이름, 종류)"""
        if not 0 <= i < self.n_field:
            return "", "", ""
        c, t, n = struct.unpack_from("<HHI", self.d, self.o_field + 8 * i)
        return self.type(c), self.text(n), self.type(t)

    def desc(self, proto: int) -> str:
        ret, params = self.proto(proto)
        return "(" + "".join(params) + ")" + ret

    def methods_named(self, cls: str, name: str) -> list[int]:
        """부르는 쪽 표에서 클래스 · 이름이 맞는 메서드 번호들. 표는 클래스 번호 차례로 놓여 있다"""
        want, out = self.find_text(name), []
        if want < 0 or cls not in self.types:
            return out
        ci = self.types.index(cls)
        for i in range(self.n_meth):
            c, _, n = struct.unpack_from("<HHI", self.d, self.o_meth + 8 * i)
            if c == ci and n == want:
                out.append(i)
            elif c > ci:
                break
        return out

    def classes(self):
        for i in range(self.n_cls):
            try:
                c, flags, sup, ifs, src, notes, data, _ = struct.unpack_from("<8I", self.d, self.o_cls + 32 * i)
            except struct.error:
                return
            if (t := self.type(c)):
                yield Klass(dotted(t), flags, dotted(self.type(sup)) if sup != NONE else "", self.text(src) if src != NONE else "", notes, data,
                            tuple(dotted(x) for x in self._types(ifs)))

    def members(self, k: Klass) -> tuple[list, list]:
        """(필드들, 메서드들)"""
        if not k.data:
            return [], []
        fields, meths = [], []
        try:
            at = k.data
            sizes = []
            for _ in range(4):
                v, at = self.leb(at)
                sizes.append(v)
            if sum(sizes) > 200_000:
                return [], []
            for j, n in enumerate(sizes):
                idx = 0
                for _ in range(n):
                    diff, at = self.leb(at)
                    flags, at = self.leb(at)
                    idx += diff
                    if j < 2:
                        fields.append(Member(idx, flags, 0))
                    else:
                        code, at = self.leb(at)
                        meths.append(Member(idx, flags, code))
        except (IndexError, ValueError):
            pass
        return fields, meths

    # ------------------------------------------------------------------ 주석
    def _value(self, at: int, depth: int = 0):
        """주석에 적힌 값 하나 → (값, 다음 자리)"""
        d = self.d
        head = d[at]
        at += 1
        kind, arg = head & 0x1F, head >> 5
        if kind == 0x1C:                                      # 여러 개
            n, at = self.leb(at)
            out = []
            for _ in range(min(n, 100_000)):
                v, at = self._value(at, depth + 1)
                out.append(v)
            return out, at
        if kind == 0x1D:
            return self._note(at, depth + 1)
        if kind == 0x1E:
            return None, at
        if kind == 0x1F:
            return bool(arg), at
        raw = d[at:at + arg + 1]
        at += arg + 1
        n = int.from_bytes(raw, "little")
        if kind == 0x17:
            return self.text(n), at
        if kind == 0x18:
            return self.type(n), at
        if kind == 0x19 or kind == 0x1B:
            return self.field(n)[1], at
        if kind in (0x00, 0x02, 0x04, 0x06):
            return int.from_bytes(raw, "little", signed=True), at
        return n, at

    def _note(self, at: int, depth: int = 0) -> tuple[dict, int]:
        if depth > 8:
            raise ValueError("너무 깊은 주석")
        t, at = self.leb(at)
        n, at = self.leb(at)
        out = {"": self.type(t)}
        for _ in range(min(n, 10_000)):
            name, at = self.leb(at)
            v, at = self._value(at, depth)
            out[self.text(name)] = v
        return out, at

    def _set(self, off: int) -> list:
        out = []
        if not off:
            return out
        n = struct.unpack_from("<I", self.d, off)[0]
        for o in struct.unpack_from(f"<{min(n, 4096)}I", self.d, off + 4):
            try:
                out.append(self._note(o + 1)[0])              # 첫 바이트는 언제까지 남는 주석인지
            except (IndexError, ValueError, RecursionError):
                continue
        return out

    def notes(self, k: Klass, deep: bool = False) -> dict:
        """{"class": [주석 …]} · deep 이면 "field" · "method" 도: {번호: [주석 …]}. 주석은 {"": 종류, 이름: 값 …}"""
        out = {"class": [], "field": {}, "method": {}}
        if not k.notes:
            return out
        try:
            c, nf, nm, _ = struct.unpack_from("<4I", self.d, k.notes)
            out["class"] = self._set(c)
            if deep:
                at = k.notes + 16
                for key, n in (("field", nf), ("method", nm)):
                    for _ in range(min(n, 65536)):
                        idx, off = struct.unpack_from("<2I", self.d, at)
                        at += 8
                        out[key][idx] = self._set(off)
        except struct.error:
            pass
        return out

    # ------------------------------------------------------------------ 명령
    def code(self, off: int) -> tuple[int, int, tuple]:
        """(칸 수, 받는 값의 칸 수, 명령들). 어긋났으면 (0, 0, ())"""
        try:
            regs, ins, _, _, _, n = struct.unpack_from("<4H2I", self.d, off)
            if n > 1_000_000 or off + 16 + 2 * n > len(self.d):
                return 0, 0, ()
            return regs, ins, struct.unpack_from(f"<{n}H", self.d, off + 16)
        except struct.error:
            return 0, 0, ()

    @staticmethod
    def walk(ins: tuple):
        """(자리, 명령 번호) 를 차례로. 표(switch · 배열 값)는 건너뛴다"""
        at, n = 0, len(ins)
        while at < n:
            u = ins[at]
            op = u & 0xFF
            if op == 0 and u:
                if at + 1 >= n:
                    return
                if u == 0x0100:
                    at += ins[at + 1] * 2 + 4
                elif u == 0x0200:
                    at += ins[at + 1] * 4 + 2
                elif u == 0x0300 and at + 3 < n:
                    at += ((ins[at + 2] | ins[at + 3] << 16) * ins[at + 1] + 1) // 2 + 4
                else:
                    at += 1
                continue
            if at + LENGTH[op] > n:                            # 끝이 잘린 명령
                return
            yield at, op
            at += LENGTH[op]


def is_dex(name: str) -> bool:
    """앱의 코드가 든 dex: apk 의 classes*.dex · aab 의 <모듈>/dex/classes*.dex"""
    low = name.lower()
    return low.endswith(".dex") and (low.startswith("classes") and "/" not in low or "/dex/classes" in low and low.count("/") == 2)


def _order(name: str) -> tuple:
    digits = "".join(c for c in name.rsplit("/", 1)[-1] if c.isdigit())
    return name.rpartition("/")[0], int(digits) if digits else 1


def open_all(app: Path):
    """앱 파일 안의 dex 를 하나씩: (이름, Dex). 어긋난 것은 건너뛴다"""
    try:
        with zipfile.ZipFile(app) as z:
            for i in sorted((i for i in z.infolist() if is_dex(i.filename) and i.file_size <= MAX_DEX), key=lambda i: _order(i.filename)):
                try:
                    yield i.filename, Dex(z.read(i))
                except (ValueError, struct.error, zipfile.BadZipFile, NotImplementedError, RuntimeError):
                    continue
    except (zipfile.BadZipFile, OSError):
        return
