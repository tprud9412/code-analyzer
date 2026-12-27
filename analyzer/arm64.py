"""arm64 명령 한 줄(32비트 수)을 읽는다. 코드를 사람이 읽는 꼴로 되짚는 데(iosread) 필요한 만큼만 안다.

  decode(수) → (이름, …)      모르는 명령은 ("?", 값이 바뀌는 칸 또는 None)

칸의 번호: 0 ~ 30 = x0 ~ x30 · SP = 31 · ZERO = 63 (언제나 0) · 32 ~ 62, 64 = v0 ~ v31 (소수)
오른쪽 값: ("i", 수) · ("r", 칸, 밀기 종류, 밀기) · ("x", 칸, 늘리기 종류, 밀기)

  adrp adr      (칸, 거리)                    거리는 지금 자리에서 잰 것
  mov           (칸, 칸)
  imm movk      (칸, 수) · (칸, 수, 밀기)
  op ops        (칸, 왼쪽, 부호, 오른쪽, 64비트인가)      ops 는 견주기도 겸한다
  un            (칸, 부호, 칸)
  cmp cmn tst   (왼쪽, 오른쪽, 64비트인가)
  ext put ins   (칸, 칸, 시작 비트, 너비, 부호가 있는가)   꺼내기 · 0 에 끼우기 · 있던 값에 끼우기
  ld st         (칸, 바탕, 거리, 크기, 방식, 부호가 있는가)  방식: "o" 그대로 · "pre" "post" 바탕도 옮김 · ("x", 칸, 늘리기, 밀기)
  ldp stp       (칸, 칸, 바탕, 거리, 크기, 방식)
  ldl           (칸, 거리, 크기, 부호가 있는가)
  b bl bc cbz cbnz tbz tbnz br blr ret brk
  sel           (칸, 참, 거짓, 조건, 거짓일 때 할 일)
  ccmp          (왼쪽, 오른쪽, 아닐 때의 표시, 조건, 더해서 견주는가)
  mad           (칸, 곱, 곱, 더할 것, 빼는가)
  cvt fcmp fimm"""
from __future__ import annotations

SP, ZERO = 31, 63
_memo: dict = {}


def sign(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> bits - 1 else v


def fp(n: int) -> int:
    return 32 + n if n < 31 else 64


def decode(w: int) -> tuple:
    got = _memo.get(w)
    if got is None:
        if len(_memo) > 600_000:
            _memo.clear()
        g = w >> 25 & 15
        got = _imm(w) if g in (8, 9) else _branch(w) if g in (10, 11) else _mem(w) if g & 5 == 4 else _reg(w) if g & 7 == 5 else _fp(w) if g & 7 == 7 else ("brk", 0)
        _memo[w] = got
    return got


def _z(n: int) -> int:
    return ZERO if n == 31 else n


def _mask(n: int, immr: int, imms: int, wide: int) -> int:
    """비트 명령의 수: 1 이 이어진 무늬를 돌려 되풀이한 것"""
    size = 64 if n else 1 << max(0, (~imms & 0x3F).bit_length() - 1)
    if size < 2:
        return 0
    s, r = imms & size - 1, immr & size - 1
    one = (1 << s + 1) - 1
    one = (one >> r | one << size - r) & (1 << size) - 1
    v = 0
    for i in range(0, 64, size):
        v |= one << i
    return v if wide else v & 0xFFFFFFFF


def _imm(w: int) -> tuple:
    k, sf, d, n = w >> 23 & 7, w >> 31, w & 31, w >> 5 & 31
    if k < 2:
        off = sign((w >> 5 & 0x7FFFF) << 2 | w >> 29 & 3, 21)
        return ("adrp", _z(d), off << 12) if sf else ("adr", _z(d), off)
    if k == 2:
        v, sym = (w >> 10 & 0xFFF) << (12 if w >> 22 & 1 else 0), "-" if w >> 30 & 1 else "+"
        if w >> 29 & 1:
            return ("cmp" if sym == "-" else "cmn", n, ("i", v), sf) if d == 31 else ("ops", d, n, sym, ("i", v), sf)
        return ("mov", d, n) if not v else ("op", d, n, sym, ("i", v), sf)
    if k == 4:
        v, o = _mask(w >> 22 & 1, w >> 16 & 63, w >> 10 & 63, sf), w >> 29 & 3
        if o == 3:
            return ("tst", _z(n), ("i", v), sf) if d == 31 else ("ops", d, _z(n), "&", ("i", v), sf)
        return ("imm", d, v) if o == 1 and n == 31 else ("op", d, _z(n), "&|^"[o], ("i", v), sf)
    if k == 5:
        o, hw, v = w >> 29 & 3, (w >> 21 & 3) * 16, w >> 5 & 0xFFFF
        if o == 3:
            return "movk", _z(d), v, hw
        v <<= hw
        return "imm", _z(d), v if o == 2 else ~v & (0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF)
    if k == 6:
        o, r, s, size = w >> 29 & 3, w >> 16 & 63, w >> 10 & 63, 64 if sf else 32
        d, n = _z(d), _z(n)
        if o == 1:
            return ("ins", d, n, size - r, s + 1, False) if s < r else ("low", d, n, r, s - r + 1, False)
        if s < r:
            return ("op", d, n, "<<", ("i", size - r), sf) if o == 2 and s + 1 == r else ("put", d, n, size - r, s + 1, o == 0)
        return ("op", d, n, ">>", ("i", r), sf) if s == size - 1 else ("ext", d, n, r, s - r + 1, o == 0)
    return "?", _z(d)


def _branch(w: int) -> tuple:
    t = w >> 26
    if t in (5, 0x25):
        return "b" if t == 5 else "bl", sign(w & 0x3FFFFFF, 26) * 4
    if w >> 24 == 0x54:
        return "bc", w & 15, sign(w >> 5 & 0x7FFFF, 19) * 4
    x = w >> 24 & 0x7F
    if x in (0x34, 0x35):
        return "cbz" if x == 0x34 else "cbnz", _z(w & 31), sign(w >> 5 & 0x7FFFF, 19) * 4
    if x in (0x36, 0x37):
        return "tbz" if x == 0x36 else "tbnz", _z(w & 31), (w >> 31) << 5 | w >> 19 & 31, sign(w >> 5 & 0x3FFF, 14) * 4
    if w >> 25 == 0x6B:
        k = w >> 21 & 7
        return ("br", w >> 5 & 31) if k == 0 else ("blr", w >> 5 & 31) if k == 1 else ("ret",)
    if w >> 24 == 0xD4:
        return ("brk", w >> 5 & 0xFFFF) if w >> 21 & 7 in (1, 2) else ("svc", w >> 5 & 0xFFFF)
    if w >> 22 == 0x354 and w >> 20 & 3 == 3:                   # mrs
        return "?", _z(w & 31)
    return ("nop",)


def _mem(w: int) -> tuple:
    b, v, t, n = w >> 27 & 7, w >> 26 & 1, w & 31, w >> 5 & 31
    r = fp if v else _z
    if b == 5:                                                 # 둘씩
        o, m = w >> 30, w >> 23 & 3
        size = 4 << o if v else 8 if o == 2 else 4
        off = sign(w >> 15 & 127, 7) * size
        return "ldp" if w >> 22 & 1 else "stp", r(t), r(w >> 10 & 31), n, off, size, ("o", "post", "o", "pre")[m]
    if b == 3:
        if w >> 24 & 1:                                        # ldapur · stlur
            size, o = 1 << (w >> 30), w >> 22 & 3
            return ("ld" if o else "st", _z(t), n, sign(w >> 12 & 0x1FF, 9), size, "o", o >= 2)
        o = w >> 30
        return "ldl", r(t), sign(w >> 5 & 0x7FFFF, 19) * 4, 4 << o if v else 8 if o == 1 else 4, o == 2 and not v
    if b == 7:
        z, o = w >> 30, w >> 22 & 3
        if v:
            size, load, signed = 16 if o & 2 else 1 << z, o & 1, False
        else:
            size, load, signed = 1 << z, o != 0, o >= 2
            if z == 3 and o == 2:                              # 미리 읽어 두기
                return ("nop",)
        name = "ld" if load else "st"
        if w >> 24 & 1:
            return name, r(t), n, (w >> 10 & 0xFFF) * size, size, "o", signed
        if w >> 21 & 1:
            if w >> 10 & 3 == 2:
                return name, r(t), n, 0, size, ("x", _z(w >> 16 & 31), w >> 13 & 7, size.bit_length() - 1 if w >> 12 & 1 else 0), signed
            return ("ld", r(t), n, 0, size, "o", False) if w >> 10 & 3 == 1 else ("?", _z(t))     # 한 번에 바꾸는 명령들
        return name, r(t), n, sign(w >> 12 & 0x1FF, 9), size, ("o", "post", "o", "pre")[w >> 10 & 3], signed
    if b == 1 and not v:                                       # 차례를 지키는 읽기 · 쓰기
        size, load = 1 << (w >> 30), w >> 22 & 1
        if w >> 23 & 1 and w >> 21 & 1:
            return "?", _z(w >> 16 & 31)
        return "ld" if load else "st", _z(t), n, 0, size, "o", False
    return ("nop",)


def _reg(w: int) -> tuple:
    x, sf, d, n, m = w >> 24 & 31, w >> 31, _z(w & 31), w >> 5 & 31, _z(w >> 16 & 31)
    if x == 10:
        o, inv, sh, amt = w >> 29 & 3, w >> 21 & 1, w >> 22 & 3, w >> 10 & 63
        if o == 1 and n == 31:
            if inv:
                return "un", d, "~", m
            return ("mov" if sf else "movw", d, m) if not amt else ("op", d, m, "<<" if not sh else ">>", ("i", amt), sf)
        right = ("r", m, sh, amt)
        if o == 3 and d == ZERO:
            return "tst", _z(n), right, sf
        return "ops" if o == 3 else "op", d, _z(n), "&|^&"[o] + ("~" if inv else ""), right, sf
    if x == 11:
        wide_n, sym = w >> 21 & 1, "-" if w >> 30 & 1 else "+"
        right = ("x", m, w >> 13 & 7, w >> 10 & 7) if wide_n else ("r", m, w >> 22 & 3, w >> 10 & 63)
        left = n if wide_n else _z(n)
        if w >> 29 & 1 and d == ZERO:
            return "cmp" if sym == "-" else "cmn", left, right, sf
        if sym == "-" and left == ZERO and right[2:] == (0, 0):
            return "un", d, "-", m
        if wide_n and not w >> 29 & 1 and w & 31 == 31:
            d = SP
        return "ops" if w >> 29 & 1 else "op", d, left, sym, right, sf
    if x == 26:
        k = w >> 21 & 7
        n = _z(n)
        if k == 4:
            return "sel", d, n, m, w >> 12 & 15, (w >> 30 & 1) << 1 | w >> 10 & 1
        if k == 2:
            return "ccmp", n, ("i", w >> 16 & 31) if w >> 11 & 1 else ("r", m, 0, 0), w & 15, w >> 12 & 15, not w >> 30 & 1
        if k == 6 and not w >> 30 & 1:
            sym = {2: "/", 3: "/", 8: "<<", 9: ">>", 10: ">>"}.get(w >> 10 & 63)
            return ("op", d, n, sym, ("r", m, 0, 0), sf) if sym else ("?", d)
        if k == 6 and w >> 16 & 31 == 1:                       # 포인터에 붙인 서명 떼기
            return ("nop",)
        return "?", d
    if x == 27:
        o, a, sub = w >> 21 & 7, _z(w >> 10 & 31), w >> 15 & 1
        if o in (0, 1, 5):
            return ("op", d, _z(n), "*", ("r", m, 0, 0), sf) if a == ZERO and not sub else ("mad", d, _z(n), m, a, bool(sub))
    return "?", d


def _fp(w: int) -> tuple:
    d, n, m = w & 31, w >> 5 & 31, w >> 16 & 31
    if w >> 24 & 0x5F == 0x1E and w >> 21 & 1:
        k = w >> 10 & 63
        if not k:
            o = w >> 16 & 7
            if o == 7:
                return "mov", fp(d), _z(n)
            if o == 6:
                return "mov", _z(d), fp(n)
            return ("cvt", fp(d), _z(n)) if o in (2, 3) else ("cvt", _z(d), fp(n))
        if k & 31 == 16:
            o = w >> 15 & 63
            return ("mov", fp(d), fp(n)) if not o else ("un", fp(d), "-", fp(n)) if o == 2 else ("cvt", fp(d), fp(n)) if o in (4, 5, 7) else ("?", fp(d))
        if k & 15 == 8:
            return "fcmp", fp(n), None if w & 8 else fp(m)
        if k & 7 == 4:
            v = w >> 13 & 255
            return "fimm", fp(d), (-1.0 if v >> 7 else 1.0) * (16 + (v & 15)) / 16 * 2.0 ** (((v >> 4 & 7) ^ 4) - 3)
        if k & 3 == 2:
            sym = {0: "*", 1: "/", 2: "+", 3: "-"}.get(w >> 12 & 15)
            return ("op", fp(d), fp(n), sym, ("r", fp(m), 0, 0), 1) if sym else ("?", fp(d))
        if k & 3 == 3:
            return "sel", fp(d), fp(n), fp(m), w >> 12 & 15, 0
        return ("nop",)
    if w & 0xBFE0FC00 == 0x0EA01C00 and n == m:
        return "mov", fp(d), fp(n)
    if w & 0x9FF8FC00 == 0x0F00E400 and not w >> 16 & 7 and not w >> 5 & 31:
        return "imm", fp(d), 0
    if w & 0xBFE0FC00 == 0x0E003C00:                           # 벡터의 한 칸을 꺼내 옮긴다
        return "?", _z(d)
    return "?", fp(d)
