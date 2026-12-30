"""이름이 지워진 앱에서 원래 이름을 되찾는 것 (analyzer/appnames · nameclues · ktmeta · ktnote · dexread, appunpack 에서 쓰는 곳). jadx 없이 확인한다."""
import sys, tempfile, time, zipfile
from pathlib import Path
sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import tmpdir  # noqa: F401
from analyzer import appnames as N, appunpack as A, dexread as D, ktmeta as K, ktnote as T, nameclues as C
from dexmake import apk, build, cls, debug, getter, meta

STR, CONT = "Ljava/lang/String;", "Lkotlin/coroutines/d;"
MAP = """# compiler: R8
# compiler_version: 9.5.33
# pg_map_id: 7307523aa11
com.shop.wallet.Transfer -> a.a:
# {"id":"sourceFile","fileName":"Transfer.java"}
    java.lang.String to -> a
    com.shop.wallet.Money[] parts -> b
    1:3:void <init>(java.lang.String):10:12 -> <init>
    4:9:boolean send(com.shop.wallet.Money,int):20:25 -> a
    10:12:void com.shop.wallet.Log.write(java.lang.String):5:5 -> a
    10:12:void close():31 -> a
    13:15:void trim(int,int):40:42 -> b
# {"id":"com.android.tools.r8.residualsignature","signature":"(I)V"}
com.shop.wallet.Money -> a.b:
    long amount -> a
com.shop.Gone -> z.z:
    int x -> a
com.shop.Main -> com.shop.Main:
    int kept -> kept
    void open() -> a
"""


def mapping(d):
    m = d / "mapping.txt"; m.write_text(MAP, encoding="utf-8")
    known = {"a.a": "classes.dex", "a.b": "classes.dex", "com.shop.Main": "classes.dex"}
    r = N.tiny(m, d / "o.tiny", known, {"7307523"})
    assert (r["classes"], r["id"], r["now"]) == (2, "same", {"a.a": "com.shop.wallet.Transfer", "a.b": "com.shop.wallet.Money"}), r
    t = (d / "o.tiny").read_text(encoding="utf-8").splitlines()
    want = ["c\ta/a\tcom/shop/wallet/Transfer", f"\tf\t{STR}\ta\tto", "\tf\t[La/b;\tb\tparts", "\tm\t(La/b;I)Z\ta\tsend", "\tm\t()V\ta\tclose", "\tm\t(I)V\tb\ttrim",
            "c\ta/b\tcom/shop/wallet/Money", "\tf\tJ\ta\tamount", "\tm\t()V\ta\topen"]
    assert not [w for w in want if w not in t], [w for w in want if w not in t]
    assert not any("write" in x or "z/z" in x or "<init>" in x or "\tkept" in x for x in t), t      # 안에 펼쳐 넣은 메서드 · 앱에 없는 클래스 · 바뀌지 않은 이름
    assert N.tiny(m, d / "o2.tiny", known)["id"] == "unknown"
    assert "다른 빌드" in N.tiny(m, d / "x.tiny", known, {"9999999"})["why"] and not (d / "x.tiny").exists()
    assert "이 앱의 대응표가 아닙니다" in N.tiny(m, d / "x.tiny", {"q.a": "", "q.b": "", "a.a": ""})["why"]
    (d / "bad.txt").write_text("hello -> world\n", encoding="utf-8")
    assert "형식이 아닙니다" in N.tiny(d / "bad.txt", d / "x.tiny", known)["why"]
    # 찾는 곳: 앱 옆 · AAB 안 · dex 에 적힌 번호
    app = apk(d / "shop.apk", build([cls("a.a", meths=[("c", "()V", 9, [0x001A, ("s", '~~R8{"backend":"dex","pg-map-id":"7307523"}'), 0x0E])])]))
    assert N.build_ids(app) == {"7307523"} and N.find(app) == m
    (d / "shop.mapping.txt").write_text(MAP, encoding="utf-8"); assert N.find(app).name == "shop.mapping.txt"
    with zipfile.ZipFile(d / "s.aab", "w") as z: z.writestr(N.IN_AAB, MAP); z.writestr("base/dex/classes.dex", "x")
    assert N.inside(d / "s.aab", d / "in.txt").read_text(encoding="utf-8") == MAP and N.inside(app, d / "no.txt") is None
    assert [D.is_dex(x) for x in ("classes.dex", "classes12.dex", "base/dex/classes2.dex", "assets/classes.dex", "assets/x.dex")] == [True, True, True, False, False]


def metadata():
    p = dict(props=[("licenseKey", ("b", STR), ("c", f"(){STR}")), ("ready", ("d", "Z"), None, ("e", "(Z)V"))], ctors=[(f"({STR}Z)V", ["licenseKey", "ready"])],
             funs=[("f", f"({STR}){STR}", ["userName"], False)], companion="a", data=True)
    for old in (False, True):                                  # 지금 방식 · 7비트씩 나눠 적던 옛 방식
        _, a = meta("com.shop.a", old=old, **p)
        m = K.read(a["d1"], a["d2"], 1)
        assert (m.name, m.companion, m.data) == ("com/shop/a", "a", True), m
        assert m.props[0] == K.Prop("licenseKey", ("b", STR), ("c", f"(){STR}"), None) and m.props[1].set == ("e", "(Z)V"), m.props
        assert m.ctors == [(f"({STR}Z)V", ("licenseKey", "ready"))] and m.funs[0].params == ("userName",), m
    for bad in ((["\0\x7f\x01"], [], 1), ([], [], 1), (["\0\x00"], [], 3)):
        try: K.read(*bad); assert not any(K.read(*bad)[3:]), bad
        except (ValueError, IndexError): pass


def app():
    """R8 이 지운 꼴의 앱: 되찾아야 할 이름과, 되찾았다고 하면 안 되는 이름"""
    P = "com.shop."
    kt = lambda n, f, **k: cls(P + n, src=f, **k)
    return [
        # 속성 · 그 필드와 꺼내는 메서드. 이름 있는 suspend 메서드는 그것이 만든 안쪽 클래스에 이름이 적혀 있다
        kt("a", "LoginViewModel.kt", fields=[("b", STR), ("d", "Z"), ("x", "I")], meths=[("c", f"(){STR}"), ("e", "()Z"), ("f", f"({STR}{CONT})Ljava/lang/Object;"), ("g", "()V")],
           notes=[meta("com.shop.a", props=[("title", ("b", STR), ("c", f"(){STR}")), ("isReady", ("d", "Z"), ("e", "()Z"))])]),
        kt("a$a", "LoginViewModel.kt", notes=[debug("com.shop.LoginViewModel", "doLogin"), ("Ldalvik/annotation/EnclosingMethod;", {"value": ("method", P + "a", "f", f"({STR}{CONT})Ljava/lang/Object;")}),
                                             ("Ldalvik/annotation/InnerClass;", {"name": None, "accessFlags": 0})]),
        # 한 파일에 둘: 어느 것이 Wallet 인지 알 수 없다
        kt("b", "Wallet.kt", notes=[meta("com.shop.b")]), kt("c", "Wallet.kt", notes=[meta("com.shop.c")]),
        # data class: 컴파일러가 만든 componentN · copy
        kt("d", "User.kt", fields=[("a", "I"), ("b", STR)], meths=[("a", "()I", 0x11, getter(P + "d", "a", "I")), ("b", f"(){STR}", 0x11, getter(P + "d", "b", STR)),
                                                                  ("c", "()I", 0x11, getter(P + "d", "a", "I")), ("d", f"(){STR}", 0x11, getter(P + "d", "b", STR)), ("e", f"(I{STR})Lcom/shop/d;")],
           notes=[meta("com.shop.d", props=[("id", ("a", "I"), ("c", "()I")), ("name", ("b", STR), ("d", f"(){STR}"))], ctors=[(f"(I{STR})V", ["id", "name"])],
                       funs=[("b", f"(){STR}", [], True), ("a", "()I", [], True), ("e", f"(I{STR})Lcom/shop/d;", ["id", "name"], True)], data=True)]),
        # 인터페이스 · 구현: 구현에서 찾은 이름을 인터페이스에도
        kt("e", "UserRepository.kt", flags=0x601, meths=[("a", f"(I{CONT})Ljava/lang/Object;", 0x401)], notes=[meta("com.shop.e")]),
        kt("f", "UserRepositoryImpl.kt", ifaces=[P + "e"], meths=[("a", f"(I{CONT})Ljava/lang/Object;"), ("b", "()V")], notes=[meta("com.shop.f")]),
        kt("f$a", "UserRepositoryImpl.kt", notes=[debug("com.shop.UserRepositoryImpl", "loadUser"), ("Ldalvik/annotation/EnclosingMethod;", {"value": ("method", P + "f", "a", f"(I{CONT})Ljava/lang/Object;")}),
                                                 ("Ldalvik/annotation/InnerClass;", {"name": None, "accessFlags": 0})]),
        # 우연히 이름 · 꼴이 같을 뿐 남남인 메서드
        kt("g", "Zebra.kt", meths=[("a", f"(I{CONT})Ljava/lang/Object;")], notes=[meta("com.shop.g")]),
        cls(P + "h", src=C.SYN, meths=[("a", "()V")]),                                     # R8 이 만든 것
        # 지워지지 않은 이름: 숫자뿐인 안쪽 클래스는 본디 그런 이름이다
        cls(P + "Main", src="Main.kt", meths=[("onCreate", "(Landroid/os/Bundle;)V"), ("a", "()V")]),
        cls(P + "Main$save$1", src="Main.kt", notes=[debug("com.shop.Main$save$1", "invokeSuspend")]),
        # 본디 짧은 이름: 파일 이름과 같다. 같은 파일의 다른 클래스는 무엇인지 모른다
        cls("com.prot.dc", src="dc.java"), cls("com.prot.e", src="dc.java"),
        # 한 이름을 둘이 주장한다: 둘 다 믿지 않는다
        cls("com.dup.a", notes=[debug("com.dup.Same", "invokeSuspend")]), cls("com.dup.b", notes=[debug("com.dup.Same", "invokeSuspend")]),
        # 꾸러미 이름까지 바뀐 것
        cls("q1.a", src="Token.kt", notes=[debug("com.shop.auth.Token$refresh$1", "invokeSuspend")]),
        # 차례: R8 은 원래 이름의 글자 차례대로 새 이름을 매긴다. 차례를 어기는 것(c = Aaa)은 파일 이름이 그 클래스의 이름이 아니다
        *(cls("com.ord." + n, src=f) for n, f in (("a", "Account.kt"), ("b", "Balance.kt"), ("c", "Aaa.kt"), ("d", "Coin.kt"), ("e", "Deposit.kt"), ("f", "Exchange.kt"), ("g", "Fee.kt"))),
    ]


def clues(d):
    p = apk(d / "c.apk", build(app()))
    r = C.solve(p); c, m, f = r.classes, r.methods, r.fields
    P = "com.shop."
    got = {k: v for k, (v, how) in c.items() if how not in ("near", "package")}
    want = {P + "a": P + "LoginViewModel", P + "a$a": P + "LoginViewModel$doLogin_1", P + "d": P + "User", P + "e": P + "UserRepository", P + "f": P + "UserRepositoryImpl",
            P + "f$a": P + "UserRepositoryImpl$loadUser_1", P + "g": P + "Zebra", "q1.a": "com.shop.auth.Token_refresh_1",
            **{"com.ord." + a: "com.ord." + b for a, b in (("a", "Account"), ("b", "Balance"), ("d", "Coin"), ("e", "Deposit"), ("f", "Exchange"), ("g", "Fee"))}}
    assert got == want, {k: (got.get(k), want.get(k)) for k in set(got) | set(want) if got.get(k) != want.get(k)}
    near = {k: v for k, (v, how) in c.items() if how == "near"}
    assert near == {P + "b": P + "Wallet_b", P + "c": P + "Wallet_c", "com.ord.c": "com.ord.Aaa_c", "com.prot.e": "com.prot.dc_e"}, near
    assert {k[:2]: v for k, (v, _) in f.items()} == {(P + "a", "b"): "title", (P + "a", "d"): "isReady", (P + "d", "a"): "id", (P + "d", "b"): "name"}, f
    ms = {(k[0][9:], k[1], k[2].endswith("I") or k[2][-1]): v for k, (v, _) in m.items()}
    assert ms == {("a", "c", ";"): "getTitle", ("a", "e", "Z"): "isReady", ("a", "f", ";"): "doLogin", ("d", "a", True): "component1", ("d", "b", ";"): "component2",
                  ("d", "c", True): "getId", ("d", "d", ";"): "getName", ("d", "e", ";"): "copy", ("f", "a", ";"): "loadUser", ("e", "a", ";"): "loadUser"}, ms
    assert m[(P + "e", "a", f"(I{CONT})Ljava/lang/Object;")][1] == "kin"
    n = r.write(d / "c.tiny"); t = (d / "c.tiny").read_text(encoding="utf-8").splitlines()
    assert t[0] == "tiny\t2\t0\tofficial\tnamed" and "c\tcom/shop/a$a\tcom/shop/LoginViewModel$doLogin_1" in t and f"\tm\t(){STR}\tc\tgetTitle" in t
    assert C.split_count(n)[0] == {"classes": 14, "methods": 10, "fields": 4} and C.split_count(n)[1] == 4, C.split_count(n)
    # 망가진 파일에서도 멈추지 않는다
    whole = build(app())
    for cut in (200, len(whole) // 2, len(whole) - 40): C.solve(apk(d / "cut.apk", whole[:cut])).write(d / "cut.tiny")


def packages(d):
    """꾸러미(폴더) 이름: 앞뒤 차례로 어디 아래에 있었는지, Hilt 의 목록, 본디 짧은 이름, 끝내 모르는 것"""
    saw = lambda n, o: cls(n, notes=[debug(o, "invokeSuspend")])
    hilt = ["_com_shop_LoginViewModel_HiltModules_BindsModule.java", "_com_shop_LoginViewModel_HiltModules_KeyModule.java", "_com_shop_App_GeneratedInjector.java"]
    r = C.solve(apk(d / "p.apk", build([
        # R8 은 꾸러미에도 원래 이름의 글자 차례대로 이름을 매긴다: b < c < d < e < f < h < i
        saw("b.a", "com.shop.cart.Box"), saw("c.a", "com.shop.item.Row"), cls("d.a"), cls("d.b", src=C.SYN), saw("e.a", "com.shop.pay.Card"), saw("f.a", "com.shop.user.Me"),
        cls("g.a"), saw("h.a", "org.lib.Tool"), saw("i.a", "org.lib.zip.Pack"), cls("j.a"),
        *(cls(f"ng.{c}", src=s) for c, s in zip("abc", hilt)),
        cls("com.shop.ui.Main", src="Main.kt"), cls("com.shop.ui.a"), cls("io.net.Kept", src="Kept.kt"), cls("com.shop.o.a"), cls("com.shop.o.b.a")])))
    now = {c: r.now(c) for c in ("d.a", "d.b", "g.a", "j.a", "ng.a", "ng.c", "com.shop.ui.a")}
    assert now == {"d.a": "com.shop.d.a", "d.b": "com.shop.d.b", "g.a": "g.a", "j.a": "j.a", "ng.a": "hilt_aggregated_deps." + hilt[0][:-5], "ng.c": "hilt_aggregated_deps." + hilt[2][:-5], "com.shop.ui.a": "com.shop.ui.a"}, now
    assert r.placed == {"d": "com.shop.d"} and r.packs["ng"] == "hilt_aggregated_deps" and r.packs["e"] == "com.shop.pay", (r.placed, r.packs)
    assert r.unnamed == ["com.shop.d", "com.shop.o", "g", "j"] and {"com.shop.ui", "io"} <= r.short and not {"com.shop.o", "g"} & r.short, (r.unnamed, r.short)
    # 짧은 이름이 여럿 나란하면 지은 이름이다
    many = [f"com.x.{a}{b}.K" for b in "0123" for a in "abcdefghijklmnopqrstuvwxyz"]
    assert [C._erased(p, {"com.shop.ui"}) for p in ("a.b.c", "com.shop.b.c", "com.shop.ui.ca", "com.shop.ui", "me.maker.bar", "me")] == ["a", "com.shop.b", "com.shop.ui.ca", "", "", "me"]
    assert C.true_short(["com.x.ui.Main", "android.support.v4.app.F"]) == {"com.x.ui", "android.support.v4"} and C.true_short([*many, "com.x.di.M"]) == {"com.x.di"} and not C.true_short([*many, "com.x.b4.M"])


def notes():
    """코틀린 기록을 읽을 수 있는 글로. 줄 수는 그대로, 읽지 못한 것과 글 속의 것은 건드리지 않는다"""
    a = meta("com.shop.a", props=[("licenseKey", ("b", STR), None), ("ready", ("d", "Z"), None)], ctors=[(f"({STR}Z)V", ["licenseKey", "ready"])],
             funs=[("f", f"({STR}){STR}", ["userName"], False), ("copy", "()V", [], True)], data=True)[1]
    java = lambda x: '"' + "".join({'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(c) or (c if " " <= c < "\x7f" else f"\\u{ord(c):04x}") for c in x) + '"'
    rows = lambda xs: "{" + ", ".join(map(java, xs)) + "}"
    d1, d2 = rows(a["d1"]), rows(a["d2"])
    want = "/* 코틀린 기록: data class · 받는 값 licenseKey, ready · 속성 licenseKey, ready · 함수 f(userName) */"
    for line in (f"@kotlin.Metadata(d1 = {d1}, d2 = {d2}, k = 1, mv = {{2, 1, 0}}, xi = 48)", f"@p536kotlin.Metadata(getData1 = {d1}, getData2 = {d2}, getKind = 1, getMetadataVersion = {{2, 1, 0}}, getExtraInt = 48)"):
        for nl in ("\n", "\r\n"):
            got, n = T.readable(nl.join(["package com.shop;", "", line, "public final class a {", "    " + line, "}", ""]))
            assert n == 2 and got.split(nl) == ["package com.shop;", "", want, "public final class a {", "    " + want, "}", ""], got
    empty = "@kotlin.Metadata(k = 3, mv = {2, 1, 0}, xi = 48)"                   # 람다: 이름이 들어 있지 않다
    assert T.readable(f"a\n{empty}\nclass b {{}}") == ("a\n\nclass b {}", 1)
    for same in ('String s = "@kotlin.Metadata(d1 = {";', "@kotlin.Metadata(d1 = {\"\\u0000", "@kotlin.Metadata(d1 = x, k = 1)", "@kotlin.Metadata(d1 = {1 2}, k = 1)", '@kotlin.coroutines.jvm.internal.DebugMetadata(c = "x")', "// @kotlin.Metadata()"):
        assert T.readable(same) == (same, 0), same
    assert T._plain("a*/b\n") == "a* /b\\u000a" and T.note({"k": 4, "d1": ["com/x/A", "com/x/B"]}) == "/* 코틀린 기록: 나눠 적은 파일 com.x.A, com.x.B */"
    big = '@kotlin.Metadata(d1 = {"' + "\\" * 200_001 + '", ' * 3
    t = time.perf_counter(); T.readable(big * 5); assert time.perf_counter() - t < 2, "긴 줄에서 느려지면 안 된다"


def wired(d):
    """앱을 풀 때: 대응표가 없으면 단서로 만든 표를, 있으면 대응표를 쓴다. 되돌린 이름의 매니페스트 클래스를 없다고 하지 않는다"""
    seen = {}

    def fake(app, dest, jadx, workers=4, **k):
        seen.update(k, tiny=Path(k["table"]).read_text(encoding="utf-8") if k.get("table") else "")
        (dest / "sources/com/shop").mkdir(parents=True); (dest / "resources").mkdir(); (dest / "sources/a1/b").mkdir(parents=True)
        if k.get("keep"):
            seen["short"] = Path(k["keep"]).read_text(encoding="utf-8").split()
        now = "UserRepositoryImpl" if "UserRepositoryImpl" in seen["tiny"] else "Named" if "Named" in seen["tiny"] else "f"
        (dest / f"sources/com/shop/{now}.java").write_text(f"package com.shop;\n/* renamed from: com.shop.f */\npublic class {now} {{ }}\n", encoding="utf-8")
        (dest / "resources/AndroidManifest.xml").write_text('<?xml version="1.0"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.shop"><application>'
            f'<service android:name="com.shop.{now}" android:exported="true"/></application></manifest>', encoding="utf-8")
    old, A.run_jadx = A.run_jadx, fake
    try:
        fill = [cls(f"com.fill.a{i}") for i in range(10)] + [cls(f"com.fill.b{i}") for i in range(10)]
        p = apk(d / "w.apk", build(app() + fill))
        i = A.unpack_apk(p, d / "w1", "jadx", 1, log=lambda *_: None)
        assert seen["deobf"] and seen["clues"] and "doLogin" in seen["tiny"] and i["names_clues"]["methods"] == 10, (seen, i.get("names_clues"))
        assert not i["absent_classes"] and not i["lost_classes"] and not list((d / "w1").glob("_[ns]*")), i
        assert i["names_clues"]["packages"] == 1 and "com.fill.a0" not in seen["short"] and not (d / "w1/sources/a1").exists(), i["names_clues"]
        text = "\n".join(A.describe({**i, "surface": []}))
        assert "남은 단서" in text and "Wallet_r 꼴" in text and "나머지 이름은 앱 안에 없습니다" in text and "정의 자체가 없습니다" not in text, text
        (d / "w.mapping.txt").write_text("".join(f"com.shop.Named{'' if k['name'] == 'com.shop.f' else j} -> {k['name']}:\n" for j, k in enumerate(app() + fill)), encoding="utf-8")
        i = A.unpack_apk(p, d / "w2", "jadx", 1, log=lambda *_: None)
        assert not seen["deobf"] and not seen["clues"] and "Named" in seen["tiny"] and not i["absent_classes"] and i["names_map"]["classes"] > 20 and "names_clues" not in i, i
        assert "되돌렸습니다" in "\n".join(A.describe({**i, "surface": []}))
        # 다른 앱의 대응표: 쓰지 않고, 남은 단서로 돌아간다
        (d / "w.mapping.txt").write_text("x.Y -> n.n:\n", encoding="utf-8")
        i = A.unpack_apk(p, d / "w3", "jadx", 1, log=lambda *_: None)
        t = "\n".join(A.describe({**i, "surface": []}))
        assert seen["clues"] and "쓰지 않았습니다" in t and "남은 단서" in t and "나머지 이름은" in t, t
    finally:
        A.run_jadx = old


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as t:
        for i, f in enumerate((mapping, clues, packages, wired)):
            (Path(t) / str(i)).mkdir(); f(Path(t) / str(i))
    metadata()
    notes()
    print("OK appnames (대응표 읽기 · 다른 빌드 거절, 코틀린 메타데이터와 그것을 글로 바꾼 것, 남은 단서로 되찾은 이름과 되찾지 말아야 할 이름, 꾸러미의 자리, 앱 풀기에 연결)")
