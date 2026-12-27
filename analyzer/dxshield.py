"""DxShield(NSHC)로 보호한 안드로이드 앱에서 보호를 벗긴다. 파일만 읽는다: 앱을 실행하지 않고, 설치할 수 있는 앱으로 다시 묶지도 않는다.

보호 방식 (엔진 6.9.10 의 libdxbase.so 를 읽어 알아냈다)
  - 앱의 글자와 숫자 상수를 com.xshield.dc.<이름>(번호) 부름으로 바꾼다. 번호가 가리키는 글자는 숨긴 파일의 표에 있다.
  - 매니페스트에 적힌 클래스와 거기 딸린 클래스 몇백 개를 dex 에서 빼서 숨긴 파일의 jar 에 넣는다.
  - 숨긴 파일은 assets/.<패키지 이름의 MD5>.dex. 빈 dex 뒤에 [설정 글자 · jar · 표 셋] 이 암호로 붙어 있다.
  - 열쇠는 앱 파일의 목록에서 나온다: CRC 와 크기를 모두 XOR 한 값이 a(classes*.dex), b(lib/*), c(assets/*) 셋.

  restore(앱 파일, 쓸 자리) → 요약 | None(이 보호 솔루션이 아님)
      보호를 벗긴 dex 로 바꿔 넣은 작업용 파일을 만든다. 디컴파일러에 넣고 지울 것이라 서명이 없다."""
from __future__ import annotations

import io
import re
import shutil
import struct
import zipfile
import zlib
from pathlib import Path

from . import appnames
from .dexread import Dex

GATE = "Lcom/xshield/dc;"                       # 앱이 글자·숫자를 받으러 부르는 클래스
SALT = (0, 0, 0, 0x11308681, 0xD6162568, 0xC5292045, 0xB3167321, 0xA6038691)     # 번호의 아래 세 비트가 열쇠를 고른다
WORD, LOW = 0xFFFFFFFF, 0xFFFFFF


class Unknown(ValueError):
    """숨긴 파일은 있는데 아는 방식으로 풀리지 않는다 (보호 솔루션의 판이 다름)"""


# ------------------------------------------------------------------ 암호 둘
def _noise(s: int, n: int) -> bytes:
    """선형 합동 난수열. 결과는 씨앗의 아래 24비트로만 정해진다"""
    out = bytearray(n)
    for i in range(n):
        s = (s * 0x343FD + 0x269EC3) & LOW
        out[i] = s >> 16
    return bytes(out)


def _xor(seed: int, data: bytes) -> bytes:
    return (int.from_bytes(data, "big") ^ int.from_bytes(_noise(seed, len(data)), "big")).to_bytes(len(data), "big")


def _schedule(a: int, b: int, c: int) -> tuple:
    """글자 암호의 열쇠 만들기: 뢰슬러 방정식을 17번, 로렌츠 방정식을 75번 돌린다 → (바이트 표, x, y, z)"""
    x, y, z = (a + 3706) & WORD, (b + 3694) & WORD, (c + 3236) & WORD
    for _ in range(17):
        x, y, z = (x - ((y + z) & WORD) // 37) & WORD, (y + ((x + y * 3706) & WORD) // 37) & WORD, (z + (((x - 3236) * z + 3218) & WORD) // 37 + 3694) & WORD
    out, first = [], ()
    for i in range(75):
        x, y, z = ((x + (((y - x) * 3706) & WORD) // 37) & WORD, (y + (((3694 - z) * x - y) & WORD) // 37) & WORD,
                   (z + ((x * y - z * 3236 + 3218) & WORD) // 37) & WORD)
        if i == 9:
            first = (x, y, z)
        elif i > 10:
            out.append(x)
    return (struct.pack("<64I", *out), *first)


def _read(key: tuple, data: bytes, p: int) -> bytes:
    """자리 p 부터 놓인 글자를 푼다"""
    table, x, y, z = key
    out = bytearray()
    for p, ch in enumerate(data, p):
        u = (y + (z + p) * p) & WORD
        w = u ^ x
        out.append((table[p & 255] + (w >> 22 ^ u >> 14 ^ w + u)) & 255 ^ ch)
    return bytes(out)


# ------------------------------------------------------------------ 숨긴 파일
class Shield:
    def __init__(self, z: zipfile.ZipFile, item: zipfile.ZipInfo):
        def mixed(items) -> int:
            n = 0
            for i in items:
                n ^= i.CRC ^ i.file_size
            return n
        data, rows = z.read(item), z.infolist()
        got = re.search(rb"engine_version=([\d.]{1,20})", data)
        self.version = got[1].decode() if got else ""
        size, at = struct.unpack_from("<2I", data, 0x2C)            # 빈 dex 머리의 link 칸이 암호문의 크기와 자리다
        if at + size > len(data) or size < 0x100:
            raise Unknown(self.version)
        self.a = mixed(i for i in rows if appnames.is_dex(i.filename)) ^ zlib.crc32(data[at:at + size]) ^ size
        self.c = SALT[6] ^ SALT[7] ^ mixed(i for i in rows if i.filename.startswith("assets/") and not i.filename.startswith("assets/dexopt/") and i is not item)
        self.data, self.at = data, at + 0x74
        conf = self._part(self.a)
        self.b = self._third(conf)
        self.dexes = self._dexes(_xor(self.c, self._part(self.a)))
        self._part(self.b)
        self._part(self.b)
        self.table = self._part(self.b)
        self.keys = [k ^ s for k, s in zip((self.a, self.b, self.c, self.b, self.a, self.c, self.b, self.a), SALT)]
        self.size, self.body = _schedule(self.a, self.b, self.c), _schedule(self.c, self.b, self.a)

    def _part(self, key: int) -> bytes:
        """길이(암호) 다음에 내용"""
        n = struct.unpack("<I", _xor(key, self.data[self.at:self.at + 4]))[0]
        out = self.data[self.at + 4:self.at + 4 + n]
        if len(out) != n:
            raise Unknown(self.version)
        self.at += 4 + n
        return out

    def _third(self, conf: bytes) -> int:
        """설정 글자의 네 번째 수가 a ^ b ^ c 다. 그 글자를 잠근 b 는 아래 24비트만 쓰이므로 하나씩 넣어 맞는 것을 찾는다.
        lib/* 로 셈하지 않는 까닭: 그 조각은 기기별 파일(split_config.arm64_v8a.apk)에 따로 있을 때가 많다"""
        mul, add = 1, 0
        for _ in range(13):
            mul, add = mul * 0x343FD & LOW, (add * 0x343FD + 0x269EC3) & LOW
        if len(conf) > 16:
            ac = self.a ^ self.c
            want = (conf[12] ^ ac) & 255
            for s in range(1 << 24):
                if not ((s * mul + add & LOW) >> 16 ^ s ^ want) & 255:
                    b = struct.unpack("<I", _xor(s, conf[:16])[12:])[0] ^ ac
                    if b & LOW == s and _xor(s, conf)[16:].isascii():
                        return b
        raise Unknown(self.version)

    def _dexes(self, jar: bytes) -> list[bytes]:
        try:
            with zipfile.ZipFile(io.BytesIO(jar)) as z:
                return [z.read(i) for i in z.infolist() if appnames.is_dex(i.filename)]
        except (zipfile.BadZipFile, zlib.error):
            raise Unknown(self.version)

    def text(self, num: int) -> bytes | None:
        """번호가 가리키는 글자"""
        at = self.keys[num & 7] & 0x1FFFFFFF ^ num >> 3
        n = int.from_bytes(_read(self.size, self.table[at:at + 2], at), "little")
        raw = self.table[at + 2:at + 2 + n]
        return _read(self.body, raw, at) if at + 2 + n <= len(self.table) else None

    # -------------------------------------------------------------- dex 고쳐 쓰기
    def plain(self, d: Dex, picks: dict) -> tuple[bytes, int, int]:
        """`번호 넣기 → dc 부르기 → 결과 받기` 세 명령을 `글자(숫자) 넣기` 하나로 바꾼 dex → (dex, 바꾼 수, 남은 수)
        picks: 숫자를 돌려주는 메서드의 이름 → 셋 가운데 쓰는 열쇠"""
        gate = {}
        for i in range(d.n_meth):
            cls, name, proto = d.method(i)
            if cls == GATE and d.desc(proto) in ("(I)Ljava/lang/String;", "(I)I"):
                gate[i] = picks.get(name, -1) if d.desc(proto) == "(I)I" else None
        out, new, done, left = bytearray(d.d), {}, 0, 0
        for k in d.classes() if gate else ():
            for m in d.members(k)[1]:
                ins, before = d.code(m.code)[2] if m.code else (), None
                for at, op in d.walk(ins):
                    if op in (0x71, 0x77) and ins[at + 1] in gate:
                        reg = ins[at + 2] & 15 if op == 0x71 else ins[at + 2]
                        num, take = before if before and before[1] == reg else (None, 0), ins[at + 3] if at + 3 < len(ins) else 0
                        word = self._word(num[0], gate[ins[at + 1]], new, d.n_str) if num[0] is not None and take & 255 in (0x0A, 0x0C) else None
                        if word is None:
                            left += 1
                        else:
                            struct.pack_into("<4H", out, m.code + 16 + 2 * at, word[0] | take & 0xFF00, word[1] & 0xFFFF, word[1] >> 16, 0)
                            done += 1
                    before = _constant(ins, at, op)
        return (_more_text(out, d, list(new)) if done else d.d), done, left

    def _word(self, num: int, pick: int | None, new: dict, base: int) -> tuple[int, int] | None:
        """(명령 번호, 넣을 값): 숫자면 const, 글자면 const-string/jumbo"""
        if pick is not None:
            return (0x14, num ^ (self.a, self.b, self.c)[pick]) if 0 <= pick <= 2 else None
        s = self.text(num)
        try:
            return None if s is None else (0x1B, base + new.setdefault(s.decode("utf-8", "surrogatepass"), len(new)))
        except UnicodeDecodeError:
            return None


def _constant(ins: tuple, at: int, op: int) -> tuple[int, int] | None:
    """숫자를 넣는 명령이면 (숫자, 넣은 칸)"""
    u = ins[at]
    if op == 0x12:
        return ((u >> 12 ^ 8) - 8) & WORD, u >> 8 & 15
    if op == 0x13:
        return ((ins[at + 1] ^ 0x8000) - 0x8000) & WORD, u >> 8
    if op == 0x14:
        return ins[at + 1] | ins[at + 2] << 16, u >> 8
    return (ins[at + 1] << 16, u >> 8) if op == 0x15 else None


def _more_text(out: bytearray, d: Dex, new: list) -> bytes:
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


def _picks(d: Dex) -> dict:
    """숫자를 돌려주는 메서드마다 쓰는 열쇠: 본문의 첫 숫자다"""
    out = {}
    for k in d.classes():
        if "L" + k.name.replace(".", "/") + ";" == GATE:
            for m in d.members(k)[1]:
                _, name, proto = d.method(m.idx)
                ins = d.code(m.code)[2] if m.code and d.desc(proto) == "(I)I" else ()
                got = next((c for c in (_constant(ins, at, op) for at, op in d.walk(ins)) if c), None)
                if got:
                    out[name] = got[0]
    return out


# ------------------------------------------------------------------ 앱 파일
def restore(apk: Path, to: Path) -> dict | None:
    with zipfile.ZipFile(apk) as z:
        rows = z.infolist()
        item = next((i for i in rows if re.fullmatch(r"assets/\.[0-9a-f]{32}\.dex", i.filename)), None)
        if item is None:
            return None
        dexes = {i.filename: Dex(z.read(i)) for i in rows if appnames.is_dex(i.filename)}
        if not any(GATE in d.types for d in dexes.values()):
            return None
        s = Shield(z, item)
    more = [Dex(raw) for raw in s.dexes]
    dexes.update((f"classes{n}.dex", d) for n, d in enumerate(more, len(dexes) + 1))
    picks = {}
    for d in dexes.values():
        picks.update(_picks(d))
    info = {"version": s.version, "texts": 0, "left": 0, "classes": sum(d.n_cls for d in more)}
    shutil.copyfile(apk, to)
    with zipfile.ZipFile(to, "a") as z:
        for i in [i for i in z.infolist() if i.filename in dexes or i.filename == item.filename or i.filename.startswith("META-INF/")]:
            z.infolist().remove(i)                              # 목록에서만 뺀다: 큰 파일을 통째로 다시 쓰지 않아도 된다
            z.NameToInfo.pop(i.filename, None)
        for name, d in dexes.items():
            raw, done, left = s.plain(d, picks)
            info["texts"] += done
            info["left"] += left
            z.writestr(zipfile.ZipInfo(name), raw)
    return info
