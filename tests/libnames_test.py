"""이름이 지워진 앱에 묶인 공개 라이브러리의 이름을 사전으로 되찾는 것 (analyzer/libnames, bench/make_libnames), 다리 메서드 · 틀에 박힌 코드의 이름 (nameclues).
맞는 이름만큼 "붙이지 말아야 할 때 붙이지 않는 것"을 본다. 라이브러리와 앱은 모두 지어낸 것이다."""
import sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests"), str(ROOT), str(ROOT / "bench")]
import tmpdir  # noqa: F401
import make_libnames as B
from analyzer import libnames as L, nameclues as N
from dexmake import apk, build, cls, meta, slash

STR, OBJ, CTX = "Ljava/lang/String;", "Ljava/lang/Object;", "Landroid/content/Context;"
PUB, ST, SYN, ABS, ITF, ANN = 0x11, 0x19, 0x1009, 0x401, 0x601, 0x2601
says = lambda *ts: [x for t in ts for x in (0x001A, ("s", t))] + [0x0E]                    # 글자들을 쓰는 몸통
calls = lambda c, n, d, op=0x206E: [op, ("m", c, n, d), 0x0021, 0x0E]                        # 메서드 하나를 부르는 몸통

O = "okhttp3."
JOB = "Lkotlinx/coroutines/Job;"
LIB = [
    cls(O + "Request", src="Request.java", meths=[("body", f"(){slash(O + 'Body')}"), ("cacheControl", f"(){slash(O + 'Cache')}"), ("header", f"({STR}){STR}"), ("headers", f"({STR})Ljava/util/List;"),
                                                  ("isHttps", "()Z"), ("method", f"(){STR}"), ("path", f"(){STR}"), ("tag", f"(){OBJ}"), ("tag", f"(Ljava/lang/Class;){OBJ}"), ("url", f"(){STR}"),
                                                  ("toString", f"(){STR}")], fields=[("cache", slash(O + "Cache")), ("name", STR), ("path", STR)]),
    cls(O + "Body", src="Body.kt", flags=0x401, meths=[("close", "()V"), ("open", "()V"), ("write", "()V")]),
    cls(O + "Cache", src="Cache.kt", meths=[("clear", "()V", PUB, says("cache is closed", "wipe")), ("flush", "()V", PUB, says("journal")), ("open", "()V", PUB, says("DiskLruCache", "rebuild"))]),
    # 한 파일에 둘: 짜임새로 가린다
    cls(O + "Cookie", src="Cookie.kt", meths=[("domain", f"(){STR}"), ("matches", f"({STR})Z"), ("name", f"(){STR}")], fields=[("expires", "J")]),
    cls(O + "CookieParser", src="Cookie.kt", meths=[("parse", f"({STR}I)J", ST), ("parseAll", f"({STR})Ljava/util/List;", ST)]),
    # 인터페이스: R8 은 이런 메서드의 이름을 글자 차례로 매기지 않는다
    cls(O + "Call", src="Call.kt", flags=ITF, meths=[("cancel", "()V", ABS), ("execute", f"(){slash(O + 'Body')}", ABS), ("isCanceled", "()Z", ABS), ("isExecuted", "()Z", ABS)]),
    # 이름이 같으면 돌려주는 것의 차례(V < Z) · 기본값 메서드 · 바깥 클래스와 떨어진 안쪽 클래스
    cls("kotlinx.coroutines.Job", src="Job.kt", flags=ITF, meths=[("cancel", "(Ljava/util/concurrent/CancellationException;)V", ABS), ("getCancellationException", "()Ljava/util/concurrent/CancellationException;", ABS), ("start", "()Z", ABS)]),
    cls("kotlinx.coroutines.Job$DefaultImpls", src="Job.kt", flags=0x1011, meths=[("cancel$default", f"({JOB}Ljava/lang/Throwable;I{OBJ})Z", SYN), ("cancel$default", f"({JOB}Ljava/util/concurrent/CancellationException;I{OBJ})V", SYN),
                                                                                  ("plus", f"({JOB}{JOB}){JOB}", ST)]),
    cls("kotlin.LazyKt", up="kotlin.LazyKt__LazyKt"), cls("kotlin.LazyKt__LazyKt", src="Lazy.kt", flags=0x1000, meths=[("lazyOf", f"({OBJ})I", ST)]),
    *(cls("retrofit2.http." + n, src=n + ".java", flags=ANN, ifaces=["java.lang.annotation.Annotation"], meths=[("value", f"(){STR}", ABS)]) for n in ("Body", "GET", "Header", "POST")),
]


def erase(lib, drop=(), rename=(), order=None):
    """R8 처럼 지운다 → (앱의 클래스들, {(클래스, 이름, 꼴): 원래 이름}). rename: {원래 클래스: 새 이름} · order: 차례를 매기는 법"""
    cm = dict(rename)
    ty = lambda t: next((t.replace(slash(a), slash(b)) for a, b in cm.items() if slash(a) in t), t)
    de = lambda d: "".join(ty(x) + ";" if x.startswith("L") or "L" in x else x for x in d.replace(")", ");").split(";") if x) if "L" not in d else _desc(d, cm)
    out, truth = [], {}
    for c in lib:
        n = cm.get(c["name"], c["name"]); ms = []
        rows = sorted((m for m in c["meths"] if (c["name"], m[0]) not in drop), key=order or (lambda m: (m[0], m[1].rpartition(")")[2], m[1])))
        i = 0
        for name, d, fl, code in rows:
            new = name
            if name not in ("toString", "value"): new = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[i]; i += 1
            ms.append((new, _desc(d, cm), fl, code)); truth[(n, new, _desc(d, cm))] = name
        out.append(cls(n, src=c["src"], up=cm.get(c["up"], c["up"]), ifaces=[cm.get(x, x) for x in c["ifaces"]], flags=c["flags"], meths=ms,
                       fields=[("abcdef"[j], _desc(t, cm), fl) for j, (_, t, fl) in enumerate(c["fields"])]))
    return out, truth


def _desc(d, cm):
    for a, b in cm.items(): d = d.replace(slash(a), slash(b))
    return d


NEW = {O + "Body": O + "a", O + "Cache": O + "b", O + "Call": O + "c", O + "Cookie": O + "d", O + "CookieParser": O + "e", O + "Request": O + "f", "kotlinx.coroutines.Job": "kotlinx.coroutines.a",      # 글자 차례대로
       "kotlinx.coroutines.Job$DefaultImpls": "kotlinx.coroutines.b", "kotlin.LazyKt": "kotlin.a", "kotlin.LazyKt__LazyKt": "kotlin.b",
       **{"retrofit2.http." + a: "qk." + b for a, b in (("Body", "a"), ("GET", "f"), ("Header", "i"), ("POST", "o"))}}


def solved(d, app, name="x.apk"):
    r = N.solve(apk(d / name, build(app)))
    return r, {k: v for k, (v, _) in r.methods.items()}


def library(d):
    libs = B.collect([apk(d / "full.apk", build(LIB))])
    L.dump(libs, d / "lib.xz"); lib = L.load(d / "lib.xz")
    assert set(lib) == {c["name"] for c in LIB}, set(lib) ^ {c["name"] for c in LIB}
    assert [m[0] for m in lib[O + "Request"].meths][:3] == ["body", "cacheControl", "header"] and lib[O + "Cache"].meths[0][4], lib[O + "Request"].meths
    old, L.load = L.load, lambda: lib
    try:
        # 쓰지 않는 메서드가 지워진 앱: isHttps 가 없다 · Body 는 셋 가운데 하나가 없고 글자도 없어 알 수 없다
        app, truth = erase(LIB, drop={(O + "Request", "isHttps"), (O + "Body", "open"), (O + "Cache", "flush")}, rename=NEW)
        mine = [cls("com.shop.MyCall", src="MyCall.kt", ifaces=[O + "c"], meths=[(n, d2) for n, d2, _, _ in app[5]["meths"]]),
                cls("com.shop.a", src="Request.java", meths=[("a", f"(){STR}"), ("b", f"({STR}){STR}")])]      # 이름이 같을 뿐인 앱의 클래스
        r, got = solved(d, app + mine)
        cs = {k: v for k, (v, how) in r.classes.items() if how != "near"}
        want = {v: k.replace("Job$", "Job_") for k, v in NEW.items()}
        assert {k: cs.get(k) for k in want} == want, {k: (cs.get(k), v) for k, v in want.items() if cs.get(k) != v}
        assert cs["com.shop.a"] == "com.shop.Request" and ("com.shop.a", "a", f"(){STR}") not in got, got
        wrong = {k: (v, truth[k]) for k, v in got.items() if k in truth and v != truth[k]}
        assert not wrong, wrong
        left = {(NEW_OLD(k[0]), v) for k, v in truth.items() if k not in got and k[1] != v}
        assert left == {(O + "Body", "close"), (O + "Body", "write"), (O + "Call", "isCanceled"), (O + "Call", "isExecuted")}, left
        # 라이브러리의 인터페이스를 구현한 앱의 메서드도 같은 이름을 얻는다
        ex = next(k for k, v in truth.items() if v == "execute")
        assert got[("com.shop.MyCall", *ex[1:])] == "execute" and r.methods[("com.shop.MyCall", *ex[1:])][1] == "kin", got
        # 필드: 종류가 하나뿐인 것만 (이름 둘이 String 이면 모른다)
        assert {k[:2]: v[0] for k, v in r.fields.items()} == {(O + "f", "a"): "cache", (O + "d", "a"): "expires"}, r.fields
        assert "c\tqk/f\tretrofit2/http/GET" in (r.write(d / "t.tiny"), (d / "t.tiny").read_text(encoding="utf-8"))[1]
        # 이름을 차례대로 매기지 않은 앱: 꼴이 하나뿐인 것만 믿는다
        many = cls("okio.Many", src="Many.kt", meths=[(f"m{chr(97 + i)}", "(" + "I" * (i + 1) + ")V") for i in range(26)] + [("ya", "()J"), ("yb", "()J")])
        lib2 = B.collect([apk(d / "many.apk", build([many]))]); L.load = lambda: lib2
        for how, n in ((None, 28), (lambda m: (-ord(m[0][-1]), m[1]), 26)):
            app, truth = erase([many], rename={"okio.Many": "okio.a"}, order=how)
            _, got = solved(d, app, "m.apk")
            assert len(got) == n and all(truth[k] == v for k, v in got.items()), (n, len(got), {k: (v, truth[k]) for k, v in got.items() if truth[k] != v})
        # 사전이 없어도 멈추지 않는다
        L.load = dict
        r, got = solved(d, erase(LIB, rename=NEW)[0]); assert not got and all(how != "lib" for _, how in r.classes.values())
    finally:
        L.load = old


def NEW_OLD(c):
    return next((a for a, b in NEW.items() if b == c), c)


def order():
    f = lambda pairs, m, need=0.2: L.chain([dict(p) for p in pairs], m, need)
    assert f([{0: 1, 1: 1}, {0: 1, 1: 1}], 2) == {0: 0, 1: 1}                      # 수가 같으면 차례로 정해진다
    assert f([{0: 1, 1: 1, 2: 1}, {0: 1, 1: 1, 2: 1}], 3) == {}                    # 하나가 남으면 어느 것이 빠졌는지 모른다
    assert f([{0: 1, 1: 1, 2: 1}, {1: 2}, {0: 1, 1: 1, 2: 1}], 3) == {0: 0, 1: 1, 2: 2}      # 가운데를 알면 앞뒤도 정해진다
    assert f([{1: 1}, {0: 1}], 2) == {} and f([{1: 3}, {0: 1}], 2) == {0: 1}       # 차례가 엇갈리면 뚜렷이 나은 쪽만
    assert f([], 3) == {} and f([{}], 0) == {} and f([{}, {0: 1}], 1) == {1: 0}
    names = sorted(["b0", "a", "Z", "a0", "z", "aa", "A", "b"], key=L.order); assert names == ["a", "b", "z", "A", "Z", "a0", "b0", "aa"], names
    assert (L.plain("flatten$lambda$3$SequencesKt"), L.plain("setCode$okhttp"), L.plain("launch$default"), L.plain("get-impl")) == ("flatten$lambda", "setCode", "launch$default", "get-impl")
    assert L.gone_package("a.b0") and L.gone_package("com.x.y1") and not L.gone_package("kotlin.jvm.internal.impl") and not L.gone_package("")


def made(d):
    """다리 메서드 · 틀에 박힌 코드"""
    P = "com.shop."; U, PV, INF = slash(P + "User"), "Ljavax/inject/Provider;", "Landroid/view/LayoutInflater;"
    app = [
        cls(P + "User", src="User.kt"),
        # invoke(Object) → 진짜 invoke(User). getSize 는 size 의 다리지만 꼴이 같아 이름이 다를 수 있다 · nextInt 는 값을 풀어 돌려준다
        cls(P + "Show", src="Show.kt", ifaces=["kotlin.jvm.functions.Function1"], meths=[("invoke", f"({OBJ}){OBJ}", 0x1051, calls(P + "Show", "a", f"({U}){STR}")), ("a", f"({U}){STR}"),
                                                                                      ("size", "()I", 0x1051, calls(P + "Show", "b", "()I", 0x106E)), ("b", "()I"),
                                                                                      ("next", f"(){OBJ}", 0x1051, calls(P + "Show", "c", "()I", 0x106E)), ("c", "()I")]),
        cls(P + "Kind", src="Kind.kt", flags=0x4011, up="java.lang.Enum", meths=[("a", f"()[{slash(P + 'Kind')}", 0x1019), ("b", "()Lkotlin/enums/EnumEntries;", ST), ("c", "()Lkotlin/enums/EnumEntries;", SYN),
                                                                               ("d", f"()[{slash(P + 'Kind')}", 0x100A), ("values", f"()[{slash(P + 'Kind')}", ST)]),
        cls(P + "databinding.a", src="ActivityMainBinding.java", meths=[("a", f"(Landroid/view/View;){slash(P + 'databinding.a')}", ST), ("b", f"({INF}){slash(P + 'databinding.a')}", ST), ("c", f"({INF})V", ST)]),
        cls(P + "b", src="Login_Factory.java", meths=[("a", f"({PV}){slash(P + 'b')}", ST), ("b", f"({U}){slash(P + 'c')}", ST), ("c", f"(){U}", ST)]), cls(P + "c", src="Login.kt"),
        cls(P + "d", src="Net_ProvideUserFactory.java", meths=[("a", f"({PV}){slash(P + 'd')}", ST), ("b", f"(){U}", ST)]),
        cls(P + "e", src="MainActivity.kt", fields=[("f", U)], notes=[meta("com.shop.e", props=[("account", ("f", U))])]),
        cls(P + "f", src="MainActivity_MembersInjector.java", meths=[("a", f"({slash(P + 'e')}{U})V", ST, [0x105B, ("f", P + "e", "f", U), 0x0E]), ("b", f"({slash(P + 'e')})V", ST)]),
        # 기본값 메서드는 짝의 이름을 따른다
        cls(P + "g", src="Repo.kt", meths=[("a", f"({U}I)V"), ("b", f"({slash(P + 'g')}{U}II{OBJ})V", SYN), ("load", "(I)V"), ("c", f"({slash(P + 'g')}II{OBJ})V", SYN), ("d", f"({slash(P + 'g')}ZI{OBJ})V", SYN)]),
    ]
    old, L.load = L.load, dict
    try: r, got = solved(d, app)
    finally: L.load = old
    have = {(k[0][9:], k[1]): v for k, v in got.items()}
    assert have == {("Show", "a"): "invoke", ("Kind", "d"): "$values", ("Kind", "b"): "getEntries", ("databinding.a", "a"): "bind", ("databinding.a", "b"): "inflate", ("b", "a"): "create", ("b", "b"): "newInstance",
                    ("d", "a"): "create", ("d", "b"): "provideUser", ("f", "a"): "injectAccount", ("g", "c"): "load$default"}, have
    assert {r.methods[k][1] for k in got if k[0].endswith((".Kind", ".b", ".d", ".f", "databinding.a"))} == {"made"}


def shipped():
    """함께 싣는 사전: 읽히고, 흔히 쓰는 것이 들어 있다"""
    t = time.time(); lib = L.load(); took = time.time() - t
    assert len(lib) > 9000 and sum(len(c.meths) for c in lib.values()) > 50_000 and took < 5, (len(lib), took)
    names = {m[0] for m in lib["okhttp3.Request$Builder"].meths}
    assert {"addHeader", "header", "url", "post"} <= names and "launch$default" in {m[0] for m in lib["kotlinx.coroutines.BuildersKt"].meths}, names
    bad = [n for n in lib if not n.startswith(B.LIBS)]; assert not bad, bad[:5]                # 연습용 앱 자신의 코드는 싣지 않는다


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as t:
        for i, f in enumerate((library, made)):
            (Path(t) / str(i)).mkdir(); f(Path(t) / str(i))
    order(); shipped()
    print("OK libnames (사전 만들기 · 클래스와 메서드 짝짓기, 알 수 없을 때 붙이지 않는 것, 꾸러미 이름, 다리 메서드 · 틀에 박힌 코드)")
