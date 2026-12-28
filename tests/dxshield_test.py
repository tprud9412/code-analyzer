"""FxShield · DxShield 벗기기 (analyzer/dxshield.py). 실제 앱의 것은 넣지 않는다: 같은 방식으로 잠근 작은 앱을 여기서 만들어 푼다."""
import io, struct, sys, tempfile, zipfile, zlib
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import dexmake as M
from analyzer import appunpack, dxshield as X
from analyzer.dexread import Dex

WORDS = ["https://api.example.test/v1/order", "비밀번호 확인", "a" * 300, "😀 끝", ""]
NUMBER = 0x7F0A0012


def forge(body: bytes, want: int) -> bytes:
    """뒤에 붙이면 전체의 CRC 가 want 가 되는 4바이트"""
    table = []
    for i in range(256):
        for _ in range(8):
            i = i >> 1 ^ (0xEDB88320 if i & 1 else 0)
        table.append(i)
    back, x = {t >> 24: i for i, t in enumerate(table)}, want ^ 0xFFFFFFFF
    for _ in range(4):
        i = back[x >> 24]
        x = (x ^ table[i]) << 8 & 0xFFFFFFFF | i
    return body + struct.pack("<I", x ^ zlib.crc32(body) ^ 0xFFFFFFFF)


def protected(path: Path, a: int, b: int, server: bytes = b"", options: bytes = b"") -> None:
    """앱 하나를 잠근다: 글자와 숫자를 번호로 바꾼 dex, 클래스 하나를 뺀 jar, 글자표"""
    assets = {"assets/www/index.html": b"<html></html>", "assets/dexopt/baseline.prof": b"x"}
    c = X.SALT[6] ^ X.SALT[7] ^ zlib.crc32(b"<html></html>") ^ 13
    keys = [k ^ s for k, s in zip((a, b, c, b, a, c, b, a), X.SALT)]
    size, body = X._schedule(a, b, c), X._schedule(c, b, a)
    table, nums = bytearray(), []
    for i, w in enumerate(WORDS):
        raw, at = w.encode(), len(table)
        table += X._read(size, struct.pack("<H", len(raw)), at) + X._read(body, raw, at)
        nums.append((at ^ keys[i % 8] & 0x1FFFFFFF) << 3 & 0xFFFFFFFF | i % 8)
    gate, load = "com.xshield.dc", lambda n: [0x14, n & 0xFFFF, n >> 16]
    ask = lambda n, name, ret, take, back: [*load(n), 0x1071, ("m", gate, name, "(I)" + ret), 0, take, back]
    main = M.cls("com.shop.Main", up="android.app.Activity", meths=[
        *((f"t{i}", "()Ljava/lang/String;", 9, ask(n, "ǌ", "Ljava/lang/String;", 0x000C, 0x0011)) for i, n in enumerate(nums)),
        ("n", "()I", 9, ask(NUMBER ^ c, "ƌ", "I", 0x000A, 0x000F)),
        ("far", "(I)Ljava/lang/String;", 9, [0x1071, ("m", gate, "ǌ", "(I)Ljava/lang/String;"), 0, 0x000C, 0x0011])])
    door = M.cls(gate, meths=[("ǌ", "(I)Ljava/lang/String;", 9, [0x5012, 0x0011]), ("ƌ", "(I)I", 9, [0x2012, 0x000F])])
    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as z:
        z.writestr("classes.dex", M.build([M.cls("com.shop.Hidden", up="android.app.Activity")]))
    dex, jar, conf = M.build([main, door]), jar.getvalue(), struct.pack("<4I", a, b, c, a ^ b ^ c) + b"com.shop,com.shop.App,com.shop.Main,Empty,0," + server
    part = lambda key, own, raw: X._xor(key, struct.pack("<I", len(raw))) + (X._xor(own, raw) if own is not None else raw)
    link = b"\0" * 0x74 + part(a, b, conf) + part(a, c, jar) + part(b, a, b"") + part(b, a, b"sums") + part(b, None, bytes(table)) + b"\0" * 128 + b"[System]\nengine_version=6.9.10.18\n" + options
    n = len(link) + 4
    link = forge(link, a ^ zlib.crc32(dex) ^ len(dex) ^ n)
    head = b"dex\n035\0" + bytes(0x24) + struct.pack("<2I", n, 428)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", "x")
        z.writestr("META-INF/A.RSA", "x")
        z.writestr("classes.dex", dex)
        z.writestr("assets/.0123456789abcdef0123456789abcdef.dex", head.ljust(428, b"\0") + link)
        for k, v in assets.items():
            z.writestr(k, v)


def values(dex: bytes) -> dict:
    """메서드 → [(명령, 넣는 값)]"""
    d, out = Dex(dex), {}
    assert struct.unpack_from("<I", dex, 8)[0] == zlib.adler32(dex[12:]) and struct.unpack_from("<I", dex, 0x20)[0] == len(dex)

    def text(i):
        n, at = d.leb(d._at[i])
        s = dex[at:dex.index(b"\0", at)].decode("utf-8", "surrogatepass").encode("utf-16-le", "surrogatepass")
        assert len(s) == 2 * n
        return s.decode("utf-16-le")
    for k in d.classes():
        for m in d.members(k)[1]:
            ins = d.code(m.code)[2]
            out[k.name, d.method(m.idx)[1]] = [(op, None if op not in (0x14, 0x1B) else text(ins[at + 1] | ins[at + 2] << 16) if op == 0x1B else ins[at + 1] | ins[at + 2] << 16)
                                               for at, op in d.walk(ins)]
    return out


def main():
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        app, to = t / "shop.apk", t / "plain.apk"
        for a, b, *more, product, other in ((0x9A3C5511, 0x2B000123, b"xo.fxshield.co.kr", b"options=VTZCYF -a7n\n", "FxShield", ""), (0x01020304, 0xF0004567, b"", b"options=VTZQ -a1n\n", X.FAMILY, "Q")):
            protected(app, a, b, *more)
            got = X.restore(app, to)
            assert got == {"product": product, "version": "6.9.10.18", "other": other, "texts": 6, "left": 1, "classes": 1}, got
            assert ("처음 보는 보호 기능(Q)" in "\n".join(appunpack.describe({"kind": "apk", "shield": got}))) == bool(other)
            with zipfile.ZipFile(to) as z:
                names = z.namelist()
                got = values(z.read("classes.dex"))
                hidden = [k.name for k in Dex(z.read("classes2.dex")).classes()]
                assert z.read("assets/www/index.html") == b"<html></html>"
            assert hidden == ["com.shop.Hidden"] and not any(n.startswith(("META-INF/", "assets/.")) for n in names) and len(names) == len(set(names))
            for i, w in enumerate(WORDS):
                assert got["com.shop.Main", f"t{i}"][1:] == [(0x1B, w), (0, None), (0x11, None)], (i, got["com.shop.Main", f"t{i}"])
            assert got["com.shop.Main", "n"][1:] == [(0x14, NUMBER), (0, None), (0x0F, None)]
            assert got["com.shop.Main", "far"][0][0] == 0x71, "번호가 그 자리에 없으면 그대로 둔다"
        # 보호하지 않은 앱 · 숨긴 파일은 있는데 부르는 곳이 없는 앱: 손대지 않는다
        plain = M.build([M.cls("com.shop.Main")])
        assert X.restore(M.apk(t / "a.apk", plain), t / "x.apk") is None and not (t / "x.apk").exists()
        with zipfile.ZipFile(t / "a.apk", "a") as z:
            z.writestr("assets/.0123456789abcdef0123456789abcdef.dex", b"dex\n035\0")
        assert X.restore(t / "a.apk", t / "x.apk") is None
        # 판이 달라 풀리지 않는 앱: 까닭을 적고 원래 파일로 이어 간다
        with zipfile.ZipFile(app, "a") as z:
            z.writestr("assets/more.txt", "x")
        same, why = appunpack.unshield(app, t, lambda s: None)
        assert same == app and "6.9.10.18" in why["why"] and not (t / "_plain.apk").exists(), why
        assert any("벗기지 못했습니다" in x for x in appunpack.describe({"kind": "apk", "shield": why, "packers": [X.FAMILY + " (NSHC)"]}))
        text = "\n".join(appunpack.describe({"kind": "apk", "shield": {"product": "FxShield", "version": "6.9.10.18", "texts": 6, "left": 1, "classes": 1}, "packers": [X.FAMILY + " (NSHC)", "Arxan"]}))
        assert "FxShield 6.9.10.18 을 벗겼습니다" in text and "되돌리지 못한 곳 1" in text and "흔적: Arxan" in text and "흔적: FxShield" not in text, text
    print("FxShield · DxShield 벗기기 OK")


if __name__ == "__main__":
    main()
