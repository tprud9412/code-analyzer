"""iOS 실행 파일의 기계어를 Swift 꼴의 코드로 되짚는다 (analyzer/iosapp.py) — 손으로 만든 작은 앱으로 확인한다."""
import plistlib, random, sys, tempfile, time, zipfile
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tree_sitter_swift
from tree_sitter import Language, Parser
from analyzer import appunpack, iosapp, iosread, macho, objcmeta, swiftname
from machomake import IN, OUT, RET, at, build, send

SAVE = [*IN, ("mov", 19, 0), *at("ldr", 0, "cls:NSUserDefaults"), *send("standardUserDefaults"), ("mov", 20, 0),                          # [[NSUserDefaults standardUserDefaults] setObject:self.password forKey:@"password"]
        ("mov", 0, 19), *send("password"), ("mov", 2, 0), ("mov", 0, 20), *send("setObject:forKey:", *at("add", 3, "@password")),
        *at("add", 0, "@저장했습니다"), ("bl", "_NSLog"), *OUT]
ROOT = [*IN, *at("add", 0, "s:/bin/bash"), *at("add", 1, "s:r"), ("bl", "_fopen"), 0xF100001F, 0x1A9F07E0, *OUT]                           # return fopen("/bin/bash", "r") != 0
KEY = [*IN, ("bl", "_secret_key"), *OUT]

def chain(n):
    """컴파일러가 반복문을 펼친 최솟값 · 최댓값 함수: v > 0 && v < min ? v : min · v > max ? v : max 가 n 번 이어진다"""
    out = [0xB9400048, 0xB9400069]                                                                                                          # ldr w8, [x2] · ldr w9, [x3]
    for i in range(n):
        out += [0xB940000A | i << 10, 0x7100015F, 0x7A48C140, 0x1A88B148, 0x6B09015F, 0x1A89C149]                                           # ldr w10, [x0, #4i] · cmp w10, #0 · ccmp w10, w8, #0, gt · csel w8, w10, w8, lt · cmp w10, w9 · csel w9, w10, w9, gt
    return [*out, 0xB9000048, 0xB9000069, RET]


def loops(n):
    """작은 반복문이 n 개 이어진 함수"""
    return [x for i in range(n) for x in (0xF8408408, 0xEB01011F, 0x54000001 | (-2 & 0x7FFFF) << 5)] + [RET]                                 # ldr x8, [x0], #8 · cmp x8, x1 · b.ne


FUNCS = {"save": SAVE, "root": ROOT, "key": KEY, "_secret_key": [*at("add", 0, "s:s3cret"), RET],
         "wallet": [*IN, *at("add", 0, "@paid"), ("bl", "_NSLog"), *OUT], "lib": [*IN, *at("add", 0, "@lib"), ("bl", "_NSLog"), *OUT]}
CLASSES = [dict(name="LoginViewController", sup="UIViewController", meths=[("save:", "v24@0:8@16", "save"), ("isRooted", "B16@0:8", "root"), ("key", "r*16@0:8", "key")],
                ivars=[("_password", '@"NSString"')], props=[("password", 'T@"NSString",C,N,V_password')]),
           dict(name="SDWebImageManager", meths=[("start", "v16@0:8", "lib")])]
NAMES = {"save": "-[LoginViewController save:]", "root": "-[LoginViewController isRooted]", "key": "-[LoginViewController key]", "wallet": "_$s5Money6WalletC3pay4withySS_tF", "lib": "-[SDWebImageManager start]"}


def main():
    parser = Parser(Language(tree_sitter_swift.language()))
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)

        def app(name, exe, *near):
            """ipa 로 묶어 풀어 본다 → (푼 폴더, 요약, 사람이 읽는 줄)"""
            box = d / name
            box.mkdir()
            with zipfile.ZipFile(box / "Money.ipa", "w") as z:
                z.writestr("Payload/Money.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "Money", "CFBundleIdentifier": "kr.co.money"}))
                z.writestr("Payload/Money.app/Money", exe)
            for data in near:
                with zipfile.ZipFile(box / "Money.app.dSYM.zip", "w") as z:
                    z.writestr("Money.app.dSYM/Contents/Resources/DWARF/Money", data)
            dest, info = appunpack.unpack(box / "Money.ipa", box / "out", 1, log=lambda *_: None)
            return dest, info, "\n".join(appunpack.describe(info))
        texts = []
        for how in ("old", 2, 6):                              # 밖의 이름을 채우는 방법 셋
            dest, info, told = app(f"a{how}", build(CLASSES, FUNCS, how, symbols=False))
            t = (dest / "sources/objc/LoginViewController.swift").read_text(encoding="utf-8")
            assert "class LoginViewController: UIViewController {" in t and "var password: NSString?" in t, t
            assert 'NSUserDefaults.standardUserDefaults().setObject(self.password, forKey: "password")' in t, t
            assert 'NSLog("저장했습니다")' in t and "func isRooted() -> Bool {" in t and 'fopen("/bin/bash", "r") != ' in t and "[LoginViewController save:]" in t, t
            assert "return sub_1000" in t and "s3cret" in t and "secret_key" not in t, t                                                     # 이름이 지워진 C 함수
            assert (dest / "vendor/ios/objc/SDWebImageManager.swift").is_file() and not (dest / "sources/objc/SDWebImageManager.swift").exists()       # 공개 라이브러리
            c = info["code"]
            assert (c["functions"], c["failed"], c["dsym"], c["classes"], c["library_files"], c["locked"]) == (6, 0, 0, 2, 1, []), c
            assert "함수 6개" in told and "dSYM 을 앱 파일 옆에" in told and "되짚지 못" not in told, told
            texts.append(t)
            for f in dest.rglob("*.swift"):
                assert not parser.parse(f.read_bytes()).root_node.has_error, f.read_text(encoding="utf-8")
        assert texts[0] == texts[1] == texts[2]
        # 앱 옆의 dSYM: 같은 빌드면 이름을 되찾고, 다른 빌드면 쓰지 않는다
        bare = build(CLASSES, FUNCS, 6, symbols=False)
        dest, info, told = app("named", bare, build(CLASSES, FUNCS, 6, names=NAMES))
        t = (dest / "sources/objc/LoginViewController.swift").read_text(encoding="utf-8")
        assert "return secret_key()" in t and info["code"]["dsym"] == 1 and "dSYM 으로" in told, t + told
        assert any("func pay(with: String) {" in f.read_text(encoding="utf-8") for f in dest.rglob("sources/**/*.swift"))
        _, info, _ = app("other", bare, build(CLASSES, FUNCS, 6, names=NAMES, uuid=b"fedcba9876543210"))
        assert info["code"]["dsym"] == 0
        # App Store 의 암호가 걸린 파일은 읽지 않고 알린다
        dest, info, told = app("locked", build(CLASSES, FUNCS, 6, symbols=False, locked=True))
        assert info["code"]["locked"] == ["Money"] and "암호화돼" in told and not (dest / "sources").exists(), told
        # 어긋난 파일이어도 넘어지거나 멈추지 않는다
        rnd, t0 = random.Random(7), time.time()
        for i in range(120):
            bad = bytearray(build(CLASSES, FUNCS, ("old", 2, 6)[i % 3]) if i < 3 else src[i % 3])
            if i < 3:
                src = [*(src if i else []), bytes(bad)]
                continue
            for _ in range(rnd.randint(1, 12)):
                bad[rnd.randrange(len(bad)) if rnd.random() < .5 else rnd.randrange(0x1200)] = rnd.randrange(256)
            a = iosread.App(bytes(bad[:rnd.randrange(64, len(bad))] if i % 5 == 0 else bad))
            iosapp.write(a, a.starts[:50])
        assert time.time() - t0 < 60
    # 같은 값이 거듭 쓰이는 함수가 두 배씩 불어나지 않는가 · 반복문이 아주 많은 함수도 되짚는가
    many = [("chain", chain(300)), ("loops", loops(900)), ("root", ROOT)]
    a = iosread.App(build([dict(name="Lib", meths=[(n, "v16@0:8", n) for n, _ in many])], {**dict(many), "stuck": [*IN, *OUT]}))
    t0 = time.time()
    rows, _, bad, slow = iosapp.write(a, a.starts)
    size = {top.split("(")[0].split()[-1]: len("\n".join(ls)) for _, top, ls in rows}
    assert time.time() - t0 < 30 and not bad and not slow and 5_000 < size["chain"] < 100_000 and size["loops"] > 10_000, (time.time() - t0, bad, size)
    # 끝나지 않는 함수가 하나 있어도 그것만 그만두고 나머지를 적는다
    run, iosapp.SLOW = iosapp.Lift.run, 1

    def stuck(self):
        while self.start == a.starts[0]:
            try:
                sum(range(1000))
            except Exception:
                pass
        return run(self)
    iosapp.Lift.run = stuck
    try:
        rows, _, bad, slow = iosapp.write(a, a.starts)
    finally:
        iosapp.Lift.run, iosapp.SLOW = run, 30
    assert bad == 1 and slow == ["chain"] and len(rows) >= 3 and "그만두었다" in rows[0][2][0] and "되짚지 못했다" not in str(rows[1:]), (bad, slow, rows[0])
    told = "\n".join(appunpack.describe({"kind": "ipa", "code": {"functions": 9, "files": 1, "library_files": 0, "named": 2, "failed": 1, "slow": ["Charts chain"]}}))
    assert "너무 오래 걸려 그만둔 것 1개: Charts chain" in told, told
    assert macho.Image(b"").syms == {} and iosread.App(b"\xcf\xfa\xed\xfe" + bytes(8)).starts == []
    # 이름 읽기
    assert objcmeta.signature("v24@0:8@16") == ("v", ["@"]) and objcmeta.swift_class("_TtC5Money6Wallet") == ("Money", "Wallet")
    s = swiftname.read("_$s5Money6WalletC3pay4withySS_tF")
    assert (s.ctx, s.base, list(s.labels), list(s.params)) == (("Money", "Wallet"), "pay", ["with"], ["String"]), s
    print("iosapp_test OK")


if __name__ == "__main__":
    main()
