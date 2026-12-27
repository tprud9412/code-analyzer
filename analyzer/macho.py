"""iOS 실행 파일(Mach-O)을 읽는다: 구역 · 심볼 · 가져온 이름 · 포인터 · 함수의 시작 · 암호화 여부.

  Image(바이트)            여러 기기용이 묶인 파일이면 arm64 조각을 고른다
    .sects                [Sect(seg, name, addr, size, off, kind)]
    .syms                 {주소: 심볼 이름}. 배포판에서는 대개 지워져 있다
    .binds                {주소: 가져온 이름}: 그 자리의 포인터는 실행할 때 시스템이 채운다
    .ptr(주소)             그 자리의 포인터가 가리키는 곳. 앱 안이면 주소(수), 밖이면 가져온 이름(글)
    .stubs                {주소: 이름}: 밖의 함수를 부르는 발판
    .msgs                 {주소: 셀렉터}: objc_msgSend 를 부르는 발판 (Xcode 14 부터)
    .starts               함수의 시작 주소들 (차례대로)
    .locked               App Store 의 암호가 걸려 있는가. 걸려 있으면 코드와 글자를 읽을 수 없다. 풀지 않는다

파일에 적힌 것만 읽는다. 어긋난 파일이면 읽은 데까지 돌려준다."""
from __future__ import annotations

import struct
from bisect import bisect_right
from collections import namedtuple

Sect = namedtuple("Sect", "seg name addr size off kind")
Seg = namedtuple("Seg", "name addr size off fsize")
ARM64 = 0x0100000C
STUBS, ZEROFILL = 8, (1, 12, 18)
MAX_CHAIN = 5_000_000


def arm64(data: bytes) -> bytes:
    """arm64 조각의 바이트. 없으면 b"" """
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return data if struct.unpack_from("<I", data, 4)[0] == ARM64 else b""
    if data[:4] not in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return b""
    wide, got = data[3] == 0xBF, []
    for i in range(min(struct.unpack_from(">I", data, 4)[0], 16)):
        at = 8 + i * (32 if wide else 20)
        if at + 32 > len(data):
            break
        cpu, sub = struct.unpack_from(">2I", data, at)
        off, size = struct.unpack_from(">2Q" if wide else ">2I", data, at + 8)
        if cpu == ARM64 and 0 < off < len(data):
            got.append((sub & 0xFF, off, size))
    for _, off, size in sorted(got):                           # 보통 arm64 를 arm64e 보다 먼저
        return arm64(data[off:off + size])
    return b""


class Image:
    def __init__(self, data: bytes):
        self.d = arm64(data)
        self.sects, self.segs, self.dylibs = [], [], []
        self.syms, self.binds, self.moved = {}, {}, {}
        self.stubs, self.msgs, self.starts = {}, {}, []
        self.locked, self.uuid, self.base, self.entry = False, "", 0, 0
        self._strs: dict = {}
        if self.d:
            self._commands()
            self._stubs()

    # ------------------------------------------------------------------ 바이트
    def off(self, addr: int) -> int:
        """주소 → 파일 안의 자리. 파일에 없는 곳(실행할 때 0 으로 채우는 구역 등)이면 -1"""
        i = bisect_right(self._at, addr) - 1
        if i < 0:
            return -1
        s = self.segs[i]
        return s.off + addr - s.addr if addr - s.addr < s.fsize else -1

    def u32(self, addr: int) -> int:
        o = self.off(addr)
        return struct.unpack_from("<I", self.d, o)[0] if 0 <= o <= len(self.d) - 4 else 0

    def u64(self, addr: int) -> int:
        o = self.off(addr)
        return struct.unpack_from("<Q", self.d, o)[0] if 0 <= o <= len(self.d) - 8 else 0

    def rel(self, addr: int) -> int:
        """그 자리에 적힌 거리(부호 있는 32비트)만큼 떨어진 주소. 0 이면 없는 것"""
        o = self.off(addr)
        n = struct.unpack_from("<i", self.d, o)[0] if 0 <= o <= len(self.d) - 4 else 0
        return addr + n if n else 0

    def ptr(self, addr: int):
        """포인터가 가리키는 곳: 앱 안의 주소 또는 가져온 이름. 없으면 0"""
        if addr in self.binds:
            return self.binds[addr]
        if addr in self.moved:
            return self.moved[addr]
        return self.u64(addr) if not self.moved else 0

    def raw(self, addr: int, n: int) -> bytes:
        o = self.off(addr)
        return self.d[o:o + n] if o >= 0 else b""

    def cstr(self, addr: int, limit: int = 65536) -> str:
        """0 으로 끝나는 글"""
        if not isinstance(addr, int) or addr <= 0:
            return ""
        if addr in self._strs:
            return self._strs[addr]
        o = self.off(addr)
        s = self._text(o, limit) if o >= 0 else ""
        self._strs[addr] = s
        return s

    def _text(self, o: int, limit: int = 65536) -> str:
        e = self.d.find(b"\0", o, o + limit)
        return self.d[o:e if e >= 0 else o + limit].decode("utf-8", "replace")

    def sect(self, name: str) -> list:
        return [s for s in self.sects if s.name == name]

    def where(self, addr: int) -> Sect | None:
        """주소가 든 구역"""
        i = bisect_right(self._sat, addr) - 1
        return self._ssorted[i] if i >= 0 and addr < self._ssorted[i].addr + self._ssorted[i].size else None

    # ------------------------------------------------------------------ 차림표
    def _commands(self) -> None:
        d, at, later = self.d, 32, []
        for _ in range(min(struct.unpack_from("<I", d, 16)[0], 4096)):
            if at + 8 > len(d):
                break
            cmd, size = struct.unpack_from("<2I", d, at)
            if size < 8 or at + size > len(d):
                break
            kind = cmd & 0x7FFFFFFF
            try:
                if kind == 0x19:
                    self._segment(at)
                elif kind in (0xC, 0x18, 0x1F, 0x20, 0x23):
                    self.dylibs.append(self._text(at + struct.unpack_from("<I", d, at + 8)[0], 1024))
                elif kind == 0x1B:
                    self.uuid = d[at + 8:at + 24].hex().upper()
                elif kind == 0x2C:
                    self.locked = struct.unpack_from("<I", d, at + 16)[0] != 0
                elif kind == 0x28:
                    self.entry = struct.unpack_from("<Q", d, at + 8)[0]
                elif kind in (0x2, 0x22, 0x26, 0x34):
                    later.append((kind, at))
            except struct.error:
                pass
            at += size
        self.segs.sort(key=lambda s: s.addr)
        self._at = [s.addr for s in self.segs]
        self._ssorted = sorted(self.sects, key=lambda s: s.addr)
        self._sat = [s.addr for s in self._ssorted]
        self.base = next((s.addr for s in self.segs if s.name == "__TEXT"), 0)
        self.entry = self.entry and self.base + self.entry
        order = [s.addr for s in self._order]
        for kind, at in later:
            try:
                if kind == 0x2:
                    self._symbols(*struct.unpack_from("<4I", d, at + 8))
                elif kind == 0x22:
                    f = struct.unpack_from("<10I", d, at + 8)
                    for off, size, lazy in ((f[2], f[3], False), (f[4], f[5], False), (f[6], f[7], True)):
                        self._binds(off, size, lazy, order)
                elif kind == 0x34:
                    self._chained(*struct.unpack_from("<2I", d, at + 8))
                elif kind == 0x26:
                    self._starts(*struct.unpack_from("<2I", d, at + 8))
            except (struct.error, IndexError, ValueError):
                continue

    @property
    def _order(self) -> list:
        """적힌 차례대로의 구역 묶음 (묶기 정보가 차례로 가리킨다)"""
        return getattr(self, "_written", [])

    def _segment(self, at: int) -> None:
        d = self.d
        name = d[at + 8:at + 24].rstrip(b"\0").decode("ascii", "replace")
        addr, size, off, fsize, _, _, n, _ = struct.unpack_from("<4Q4I", d, at + 24)
        s = Seg(name, addr, size, off, fsize if off + fsize <= len(d) else max(0, len(d) - off))
        self.segs.append(s)
        self._written = [*self._order, s]
        for i in range(min(n, 512)):
            q = at + 72 + 80 * i
            a, sz, o, _, _, _, fl = struct.unpack_from("<2Q5I", d, q + 32)
            self.sects.append(Sect(name, d[q:q + 16].rstrip(b"\0").decode("ascii", "replace"), a, sz, 0 if fl & 0xFF in ZEROFILL or o >= len(d) else o, fl & 0xFF))

    def _symbols(self, off: int, n: int, stroff: int, strsize: int) -> None:
        d = self.d
        n = min(n, max(0, len(d) - off) // 16)
        ends = d.find
        for x, t, _, _, v in struct.iter_unpack("<IBBHQ", d[off:off + 16 * n]):
            if t & 0xE0 or t & 0xE != 0xE or not v or x >= strsize:      # 디버그용 · 밖의 것
                continue
            p = stroff + x
            name = d[p:ends(b"\0", p)].decode("utf-8", "replace")
            old = self.syms.get(v)
            if name and (old is None or old.startswith(("ltmp", "l_", "L")) and not name.startswith(("ltmp", "l_", "L"))):
                self.syms[v] = name

    def _leb(self, p: int) -> tuple[int, int]:
        n = shift = 0
        while True:
            b = self.d[p]
            p += 1
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return n, p

    def _starts(self, off: int, size: int) -> None:
        p, end, at, out = off, min(off + size, len(self.d)), self.base, []
        while p < end:
            n, p = self._leb(p)
            if not n:
                break
            at += n
            out.append(at)
        self.starts = out

    # ------------------------------------------------------------------ 포인터를 채우는 방법
    def _binds(self, off: int, size: int, lazy: bool, segs: list) -> None:
        """예전 방식: 차례로 읽는 작은 명령들"""
        d, p, end, seg, at, name = self.d, off, min(off + size, len(self.d)), 0, 0, ""

        left = MAX_CHAIN

        def put():
            nonlocal left
            left -= 1
            if left < 0:                                       # 어긋난 파일이 끝없이 되풀이하게 적어 둔 것
                raise IndexError
            if seg < len(segs) and name:
                self.binds.setdefault(segs[seg] + at, name)
        while p < end:
            b = d[p]
            p += 1
            op, imm = b & 0xF0, b & 0xF
            if op == 0x00:
                if not lazy:
                    break
            elif op == 0x20:
                _, p = self._leb(p)
            elif op == 0x40:
                e = d.index(b"\0", p)
                name, p = d[p:e].decode("utf-8", "replace"), e + 1
            elif op == 0x60:
                _, p = self._leb(p)
            elif op == 0x70:
                seg = imm
                at, p = self._leb(p)
            elif op == 0x80:
                n, p = self._leb(p)
                at = at + n & 0xFFFFFFFFFFFFFFFF
            elif op == 0x90:
                put()
                at += 8
            elif op == 0xA0:
                put()
                n, p = self._leb(p)
                at = at + 8 + n & 0xFFFFFFFFFFFFFFFF
            elif op == 0xB0:
                put()
                at += 8 + imm * 8
            elif op == 0xC0:
                n, p = self._leb(p)
                skip, p = self._leb(p)
                for _ in range(min(n, 1_000_000)):
                    put()
                    at = at + 8 + skip & 0xFFFFFFFFFFFFFFFF
            elif op not in (0x10, 0x30, 0x50):
                break

    def _chained(self, off: int, size: int) -> None:
        """새 방식(iOS 14 부터): 포인터가 있던 자리에 다음 자리까지의 거리와 가리키는 곳이 함께 적혀 있다"""
        d = self.d
        _, starts, imports, symbols, n, form, _ = struct.unpack_from("<7I", d, off)
        names, step = [], {1: 4, 2: 8, 3: 16}.get(form, 0)
        if not step:
            return
        for i in range(min(n, 2_000_000)):
            v = struct.unpack_from("<Q" if form == 3 else "<I", d, off + imports + step * i)[0]
            names.append(self._text(off + symbols + (v >> 32 if form == 3 else v >> 9), 8192))
        s = off + starts
        for i in range(min(struct.unpack_from("<I", d, s)[0], 64)):
            o = struct.unpack_from("<I", d, s + 4 + 4 * i)[0]
            if not o:
                continue
            _, page, kind, segoff, _, pages = struct.unpack_from("<IHHQIH", d, s + o)
            for k in range(pages):
                st = struct.unpack_from("<H", d, s + o + 22 + 2 * k)[0]
                if st != 0xFFFF and not st & 0x8000:
                    self._walk(self.base + segoff + k * page + st, kind, names)

    def _walk(self, at: int, kind: int, names: list) -> None:
        d, wide = self.d, kind in (1, 9, 12)                   # arm64e
        if not wide and kind not in (2, 6):
            return
        for _ in range(MAX_CHAIN):
            o = self.off(at)
            if o < 0 or o + 8 > len(d):
                return
            v = struct.unpack_from("<Q", d, o)[0]
            if wide:
                auth, bind, nxt = v >> 63, v >> 62 & 1, (v >> 51 & 0x7FF) * 8
                n = v & (0xFFFFFF if kind == 12 else 0xFFFF)
                to = self.base + (v & 0xFFFFFFFF) if auth else (v & (1 << 43) - 1) + (0 if kind == 1 else self.base)
            else:
                bind, nxt, n = v >> 63, (v >> 51 & 0xFFF) * 4, v & 0xFFFFFF
                to = (v & 0xFFFFFFFFF) + (self.base if kind == 6 else 0)
            if bind:
                if n < len(names):
                    self.binds[at] = names[n]
            else:
                self.moved[at] = to
            if not nxt:
                return
            at += nxt

    # ------------------------------------------------------------------ 밖을 부르는 발판
    def _stubs(self) -> None:
        d = self.d
        for s in self.sects:
            if s.kind != STUBS and s.name not in ("__objc_stubs", "__auth_stubs") or not s.off or self.locked:
                continue
            size = min(s.size, len(d) - s.off) // 4
            ins, i = struct.unpack_from(f"<{size}I", d, s.off), 0
            while i < size - 1:
                a, b, pc = ins[i], ins[i + 1], s.addr + 4 * i
                if a & 0x9F000000 == 0x90000000 and b & 0xFFC00000 == 0xF9400000 and a & 31 == b >> 5 & 31:     # adrp · ldr
                    slot = page(a, pc) + (b >> 10 & 0xFFF) * 8
                elif a == 0xD503201F and b & 0xFF000000 == 0x58000000:                                          # nop · ldr (가까운 것)
                    slot = pc + 4 + sign(b >> 5 & 0x7FFFF, 19) * 4
                elif a & 0x9F000000 == 0x90000000 and b & 0xFFC00000 == 0x91000000:                             # adrp · add · ldr (arm64e)
                    slot = page(a, pc) + (b >> 10 & 0xFFF)
                else:
                    i += 1
                    continue
                to = self.ptr(slot)
                if s.name == "__objc_stubs":
                    if a & 31 == 1 and isinstance(to, int) and to:
                        self.msgs[pc] = self.cstr(to)
                elif isinstance(to, str):
                    self.stubs[pc] = to
                elif to and to in self.syms:
                    self.stubs[pc] = self.syms[to]
                i += 2

    def name(self, addr: int) -> str:
        """심볼이나 발판의 이름. 없으면 "" """
        return self.stubs.get(addr) or self.syms.get(addr, "")


def sign(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> bits - 1 else v


def page(word: int, pc: int) -> int:
    """adrp 가 가리키는 쪽(4KB)의 주소"""
    return (pc & ~0xFFF) + (sign((word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3, 21) << 12)
