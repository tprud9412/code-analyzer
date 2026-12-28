"""앱이 가려 둔 글자 되돌리기 (analyzer/dexcalc.py). 글자를 뒤섞는 작은 앱을 여기서 만들어 푼다."""
import base64, struct, sys, tempfile, zipfile
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import dexmake as M
from analyzer import appunpack, dexcalc as C
from analyzer.dexread import Dex

S, HIDE = "Ljava/lang/String;", "com.shop.h"
KEY = [0x13, 0x57, 0x2A, 0x61]


def mix(t: str) -> str:
    """앱을 만들 때 난독화 도구가 하는 일: 글자마다 자리에 따라 다른 수와 xor"""
    return "".join(chr(ord(c) ^ 0x49 + (i & 1) * 0x20) for i, c in enumerate(C.units(t)))


def lock(t: str) -> str:
    return base64.b64encode(bytes(b ^ KEY[i % 4] for i, b in enumerate(t.encode()))).decode()


def m(cls: str, name: str, desc: str) -> tuple:
    return "m", cls, name, desc


# static String D(String s) { char[] c = new char[n]; for (i = n-1; i >= 0; i--) c[i] = s.charAt(i) ^ (0x49 + (i & 1) * 0x20); return new String(c); }
UNMIX = M.Body([0x106E, m("java.lang.String", "length", "()I"), 4, 0x000A, 0x0123, ("t", "[C"), 0x00D8, 0xFF00,
                0x003A, 22, 0x206E, m("java.lang.String", "charAt", "(I)C"), 0x04, 0x020A, 0x03DD, 0x0100, 0x03DA, 0x2003, 0x03D8, 0x4903, 0x32B7, 0x228E,
                0x0250, 0x0001, 0x00D8, 0xFF00, 0x0028 | (256 - 18) << 8, 0x0000, 0x0000, 0x0000,
                0x0022, ("t", S), 0x2070, m("java.lang.String", "<init>", "([C)V"), 0x10, 0x0011], 5, 1)
# static String B(String s) { byte[] b = Base64.decode(s, 2); for (i = 0; i < b.length; i++) b[i] ^= K[i % 4]; return new String(b, UTF_8); }
UNLOCK = M.Body([0x2012, 0x2071, m("android.util.Base64", "decode", "(Ljava/lang/String;I)[B"), 0x05, 0x010C, 0x0012, 0x1221,
                 0x2035, 17, 0x0348, 0x0001, 0x04DC, 0x0400, 0x0262, ("f", HIDE, "K", "[B"), 0x0448, 0x0402, 0x43B7, 0x338D, 0x034F, 0x0001, 0x00D8, 0x0100, 0x0028 | (256 - 17) << 8,
                 0x0022, ("t", S), 0x0262, ("f", "java.nio.charset.StandardCharsets", "UTF_8", "Ljava/nio/charset/Charset;"),
                 0x3070, m("java.lang.String", "<init>", "([BLjava/nio/charset/Charset;)V"), 0x0210, 0x0011], 6, 1)
# static { K = new byte[]{…}; }
START = M.Body([0x4012, 0x0023, ("t", "[B"), 0x0026, 6, 0, 0x0069, ("f", HIDE, "K", "[B"), 0x000E, 0x0300, 1, 4, 0, KEY[0] | KEY[1] << 8, KEY[2] | KEY[3] << 8], 1, 0)
# 평범한 도구: 글자마다 하나씩 더한 글자. 읽히는 글자를 읽히는 글자로 바꾼다
NEXT = M.Body([x if x != 0x32B7 else 0x0000 for x in UNMIX[:14]] + [0x02D8, 0x0102, 0, 0, 0, 0, 0] + UNMIX[21:], 5, 1)
# 끝나지 않는 메서드: 되도는 자리에서 자리 번호를 줄이지 않는다
SPIN = M.Body([x if i != 25 else 0x0000 for i, x in enumerate(UNMIX)], 5, 1)


def ask(name: str, reg: int = 0) -> list:
    """D(v<reg>) 를 불러 결과를 v<reg> 에"""
    return [0x1071, m(HIDE, name, f"({S}){S}"), reg, 0x0C | reg << 8]


def main():
    texts = ["https://api.example.test/v1/order", "비밀번호 확인 😀", "", "a" * 300]
    good, other = mix("SELECT * FROM t WHERE id="), mix("other")
    calls = [(f"t{i}", f"(){S}", 9, M.Body([0x001A, ("s", mix(t)), *ask("D"), 0x0011], 1, 0)) for i, t in enumerate(texts)]
    calls += [
        ("lock", f"(){S}", 9, M.Body([0x001A, ("s", lock("AES/ECB/PKCS5Padding")), *ask("B"), 0x0011], 1, 0)),
        # 넣는 글자를 갈라지기 전에 정했다: 어느 길로 와도 같다
        ("both", f"(Z){S}", 9, M.Body([0x001A, ("s", good), 0x0138, 3, 0x0000, *ask("D"), 0x0011], 2, 1)),
        # 길마다 다른 글자: 그 자리에서는 어느 것인지 모른다
        ("either", f"(Z){S}", 9, M.Body([0x001A, ("s", good), 0x0138, 4, 0x001A, ("s", other), *ask("D"), 0x0011], 2, 1)),
        # try 안에서 바뀐 칸은 받는 자리에서 모르고, 바뀌지 않은 칸은 안다
        ("caught", f"(){S}", 9, M.Body([0x001A, ("s", good), 0x011A, ("s", good), 0x011A, ("s", other), 0x010E, 0x020D, *ask("D"), *ask("D", 1), 0x0011], 3, 0, [(4, 2, 7)])),
        ("given", f"({S}){S}", 9, M.Body([*ask("D"), 0x0011], 1, 1)),
        ("plain", f"(){S}", 9, M.Body([0x001A, ("s", "HAL"), *ask("N"), 0x0011], 1, 0)),
        ("spin", f"(){S}", 9, M.Body([0x001A, ("s", good), *ask("L"), 0x0011], 1, 0)),
    ]
    tools = M.cls(HIDE, fields=[("K", "[B", 0x18)], meths=[("D", f"({S}){S}", 9, UNMIX), ("B", f"({S}){S}", 9, UNLOCK), ("N", f"({S}){S}", 9, NEXT), ("L", f"({S}){S}", 9, SPIN),
                                                           ("<clinit>", "()V", 0x10008, START)])
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        app = M.apk(t / "shop.apk", M.build([M.cls("com.shop.Main", up="android.app.Activity", meths=calls)]), M.build([tools]))     # 부르는 곳과 푸는 곳이 다른 dex 에 있다
        with zipfile.ZipFile(app, "a") as z:
            z.writestr("META-INF/A.RSA", "x")
        got = C.reveal(app, t / "open.apk")
        with zipfile.ZipFile(t / "open.apk") as z:
            assert sorted(z.namelist()) == ["AndroidManifest.xml", "classes.dex", "classes2.dex"], z.namelist()
            d = Dex(z.read("classes.dex"))
        calc, shown = C.Calc({"": d}), {}
        for k in d.classes():
            for x in d.members(k)[1]:
                ins = d.code(x.code)[2]
                shown[d.method(x.idx)[1]] = [C.whole(calc.string(d, ins[at + 1] | ins[at + 2] << 16)) if op == 0x1B else "부름" for at, op in d.walk(ins) if op in (0x1B, 0x71)]
        for i, w in enumerate(texts):
            assert shown[f"t{i}"] == [w], (w[:20], shown[f"t{i}"])
        assert shown["lock"] == ["AES/ECB/PKCS5Padding"] and shown["both"] == ["SELECT * FROM t WHERE id="], shown
        assert shown["either"] == ["부름"] and shown["given"] == ["부름"], "넣는 글자를 모르면 그대로 둔다"
        assert shown["caught"] == ["SELECT * FROM t WHERE id=", "부름"], shown["caught"]
        assert shown["plain"] == ["부름"], "글자를 가리는 메서드가 아니면 그대로 둔다"
        assert shown["spin"] == ["부름"]
        assert got == {"texts": 7, "left": 3, "helpers": 2}, got
        # 앱 풀기에서: 같은 파일을 작업용으로 바꿔 준다 · 가린 글자가 없는 앱은 손대지 않는다
        to, info = appunpack.show_texts(app, t, lambda s: None)
        assert to == t / "_plain.apk" and info == got and "가려 둔 글자 7곳" in "\n".join(appunpack.describe({"kind": "apk", "hidden_texts": info}))
        again = C.reveal(to, to)
        assert again is None, "이미 푼 것은 다시 바꿀 것이 없다"
        bare = M.apk(t / "bare.apk", M.build([M.cls("com.shop.Main")]))
        assert C.reveal(bare, t / "x.apk") is None and not (t / "x.apk").exists() and appunpack.show_texts(bare, t, lambda s: None) == (bare, {})
    # 해시는 되돌리는 것이 아니다: 부르는 모양을 남긴다
    assert not C._hides([("secret", "5e" * 16), ("a", "0c" * 16)], True) and C._hides([(mix("5e" * 16), "5e" * 16)], True)
    print("가려 둔 글자 되돌리기 OK")


if __name__ == "__main__":
    main()
