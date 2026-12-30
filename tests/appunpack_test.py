"""모바일 앱 풀기 (analyzer/appunpack.py) — 외부 도구(jadx) 없이 확인할 수 있는 부분. jadx 내려받기는 이 PC 안의 가짜 서버로 확인한다."""
import hashlib, io, os, plistlib, shutil, struct, sys, tempfile, threading, time, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import appunpack as A


def macho(cryptid: int, ent: bytes = b"") -> bytes:
    cmd = struct.pack("<IIIII", 0x2C, 24, 0, 0, cryptid) + b"\x00" * 4            # LC_ENCRYPTION_INFO_64
    head = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIII", 0x0100000C, 0, 2, 1, len(cmd), 0) + b"\x00" * 4
    blob = (b"\xfa\xde\x71\x71" + struct.pack(">I", 8 + len(ent)) + ent) if ent else b""
    return head + cmd + b"\x00" * 16 + blob


def fetching(d: Path) -> None:
    """jadx 받기: 배포 주소에서 바로 받고(최신 판을 묻는 api.github.com 은 사내망에서 막힌다), 막히면 손으로 넣는 길을 알리고, 넣어 둔 파일이 있으면 인터넷에 나가지 않는다"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in ("bin/jadx", "bin/jadx.bat", "lib/jadx-all.jar"):
            z.writestr(n, n)
    good, mode, asked = buf.getvalue(), ["ok"], []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.headers["Host"].split(":")[0] + self.path)
            if self.path.startswith("/releases/"):                          # github.com 은 파일 서버로 넘긴다
                self.send_response(302); self.send_header("Location", f"http://{'localhost' if mode[0] == '403' else '127.0.0.1'}:{port}/file"); self.end_headers(); return
            code, body = {"ok": (200, good), "403": (403, b"blocked"), "page": (200, b"<html>blocked</html>"), "cut": (200, good)}[mode[0]]
            self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body[:-50] if mode[0] == "cut" else body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    keep = {k: getattr(A, k) for k in ("TOOLS", "VENDOR", "JADX_URL", "JADX_SHA256", "find_jadx", "java_env")}
    no_proxy = os.environ.get("NO_PROXY")
    assert A.JADX_URL.startswith("https://github.com/skylot/jadx/releases/download/v") and len(A.JADX_SHA256) == 64
    try:
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        A.TOOLS, A.VENDOR, A.JADX_URL, A.JADX_SHA256 = d / "tools", d / "vendor", f"http://127.0.0.1:{port}/releases/jadx-9.9.zip", hashlib.sha256(good).hexdigest()
        said = []
        exe = Path(A.fetch_jadx(said.append))
        assert exe.read_bytes() == f"bin/{exe.name}".encode() and (d / "tools/jadx/lib/jadx-all.jar").is_file() and [x.name for x in (d / "tools").iterdir()] == ["jadx"], said
        assert asked == ["127.0.0.1/releases/jadx-9.9.zip", "127.0.0.1/file"], asked
        # 막히거나 다른 것이 오면: 어디서 막혔는지, 무엇을 받아 어디에 두면 되는지. 있던 jadx 는 건드리지 않고 받다 만 것은 남기지 않는다
        for m, need in (("403", "localhost 가 파일을 주지 않습니다(403)"), ("page", "공식 배포본과 다릅니다"), ("cut", "")):
            mode[0] = m
            try:
                A.fetch_jadx(said.append); raise AssertionError(m + ": 받지 말아야 한다")
            except A.UnpackError as e:
                assert need in str(e) and A.JADX_URL in str(e) and str(d / "vendor") in str(e) and "NO_PROXY" not in str(e) and "\n" not in str(e), e         # 대시보드는 한 줄만 보여 준다
            assert exe.is_file() and [x.name for x in (d / "tools").iterdir()] == ["jadx"], m
        # 넣어 둔 파일: 이 도구의 vendor/ · ~/.code-analyzer/tools. 내용이 다르면 쓰지 않고 그렇다고 알린다. --get-tools 없이도 쓰고 그 파일은 지우지 않는다
        A.find_jadx, A.java_env, asked[:] = (lambda: ""), (lambda: {}), []
        apk = d / "x.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("AndroidManifest.xml", "x"); z.writestr("classes.dex", "x")
        for place, name in (("vendor", "jadx-9.9.zip"), ("tools", "jadx-9.9 (1).zip")):
            f = d / place / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(good[:-1])
            assert A.jadx_zip() is None and str(f) in A._by_hand(), place
            f.write_bytes(good)
            assert A.jadx_zip() == f and Path(A.fetch_jadx(said.append)) == exe and f.is_file(), place
            used, run = [], A.unpack_apk
            A.unpack_apk = lambda p, dest, jadx, *a: used.append(jadx) or {"kind": "apk"}
            try:
                A.unpack(apk, d / "o", log=said.append)
            finally:
                A.unpack_apk = run
            assert used == [str(exe)], place
            f.unlink()
        assert not asked, "넣어 둔 파일이 있는데 내려받으려 했다"
        for no, need in ((lambda: {}, "vendor"), (lambda: None, "Java")):              # 자바가 없으면 받기 전에 알린다
            A.java_env = no
            try:
                A.unpack(apk, d / "o", get_tools=need == "Java", log=said.append); raise AssertionError("오류가 나야 함")
            except A.UnpackError as e:
                assert need in str(e), e
        assert not asked
        # 푼 폴더째 넣어도 쓴다 (사파리는 받은 zip 을 저절로 푼다)
        A.TOOLS, A.find_jadx = d / "none", keep["find_jadx"]
        (d / "vendor/jadx-9.9/bin").mkdir(parents=True)
        for n in ("jadx", "jadx.bat"):
            (d / "vendor/jadx-9.9/bin" / n).write_text(n)
        if not (os.environ.get("JADX") or shutil.which("jadx")):
            assert A.find_jadx() == str(d / "vendor/jadx-9.9/bin" / exe.name)
    finally:
        srv.shutdown(); srv.server_close()
        for k, v in keep.items():
            setattr(A, k, v)
        os.environ.pop("NO_PROXY") if no_proxy is None else os.environ.__setitem__("NO_PROXY", no_proxy)


def telling(at: Path) -> None:
    """푸는 동안 어디까지 했는지 알린다: 적어 둔 수가 있으면 그 수를, 아직 없으면 흐른 시간을. 끝나면 더 말하지 않고 파일도 남기지 않는다"""
    said = []
    with A.telling(at, said.append, every=.05):
        time.sleep(.3)
        at.write_text("12345 67890")
        time.sleep(.3)
    n = len(said)
    assert "푸는 중" in said[0] and "12,345/67,890 클래스" in said[-1] and not at.exists(), said
    time.sleep(.2)
    assert len(said) == n, said


def lean(d: Path) -> str:
    """메모리가 모자라도 앱을 끝까지 푼다: jadx 를 JadxLean 으로 부른다. 안쪽이 다른 판이면 명령줄 그대로 돌리고, 앱을 읽을 메모리도 없으면 그렇게 알린다"""
    for lib in ("rel/lib", "brew/libexec/lib", "rel/bin", "brew/bin"):                    # 배포본 · Homebrew
        (d / lib).mkdir(parents=True)
    for f in ("rel/lib/jadx-9.9-all.jar", "brew/libexec/lib/jadx-9.9-all.jar", "rel/bin/jadx", "brew/bin/jadx"):
        (d / f).write_text("x")
    for kind, lib in (("rel", "rel/lib"), ("brew", "brew/libexec/lib")):
        cmd = A.lean_java(str(d / kind / "bin/jadx"), 3000, {})
        assert cmd[-1] == "JadxLean" and cmd[-2] == os.pathsep.join((str((d / lib).resolve() / "*"), str(A.LEAN))) and "-Xmx3000m" in cmd, cmd
    own = A.lean_java(str(d / "rel/bin/jadx"), 3000, {"JAVA_OPTS": "-Xmx9g '-Da=b c'"})
    assert "-Xmx9g" in own and "-Da=b c" in own and not any(x in own for x in ("-Xmx3000m", "-XX:+UseParallelGC")), own
    assert A.lean_java(str(d / "none/bin/jadx"), 3000, {}) == []
    assert (A.LEAN / "JadxLean.class").read_bytes()[:8] == bytes.fromhex("cafebabe00000037"), "자바 11 에서 돌아야 한다: JadxLean.java 위의 안내대로 다시 컴파일"
    calls, run = [], A.subprocess.run

    def fake(cmd, stdout=None, **k):
        calls.append("JadxLean" in cmd)
        stdout.write(text if "JadxLean" in cmd else b"INFO - done")
        (d / "o/sources").mkdir(parents=True, exist_ok=True)

    A.subprocess.run = fake
    try:
        for text, want, ran in ((b"ERROR - x\r\nJadxLean 7 9\r\nJadxLean left com.x.Big memory\r\nJadxLean left com.x.Odd jadx.Err: a b\r\n", (7, 9, {"com.x.Big": "memory", "com.x.Odd": "jadx.Err: a b"}), [True]),
                                (b"java.lang.OutOfMemoryError: in one class\nJadxLean 9 9\n", (9, 9, {}), [True]),
                                (b"ERROR - Process error:\njava.lang.NoSuchMethodError: x\n", (0, 0, {}), [True, False])):
            calls.clear()
            assert A.run_jadx(d / "a.apk", d / "o", str(d / "rel/bin/jadx")) == want and calls == ran, (text, calls)
        text = b"ERROR - Process error:\njava.lang.OutOfMemoryError: Java heap space\n"
        try:
            A.run_jadx(d / "a.apk", d / "o", str(d / "rel/bin/jadx")); raise AssertionError("오류가 나야 함")
        except A.NoMemory as e:
            assert "메모리가 모자라" in str(e), e
    finally:
        A.subprocess.run = run
    # 알리는 말: 무엇이 몇 개 빠졌고 왜인지. 같은 것을 표면 목록에서 다른 까닭으로 또 말하지 않는다
    def said(**k):
        return next(x for x in A.describe({"kind": "apk", "incomplete": True, "decompiled": [7, 9], **k}) if "끝까지" in x)
    t = said(left_classes={"com.x.Big": "memory", "com.x.Odd": "e"}, lost_classes=["com.x.Big"])
    assert "9개 중 2개" in t and "매니페스트의 클래스 1개" in t and "메모리가 모자란 탓" in t and "JAVA_OPTS" not in t, t
    assert "메모리" not in said(left_classes={"com.x.Odd": "e"}) and A.JADX_URL in said(lost_classes=["com.x.Big"], decompiled=[0, 0])
    from analyzer import appsurface
    s = {"platform": "android", "components": [], "missing_classes": ["com.x.Big"]}
    assert len(appsurface.summary_lines(s)) == 2 and len(appsurface.summary_lines(s, told=True)) == 1
    # 진짜 jadx 가 있으면: 함께 둔 .class 가 그 판에서 도는지
    jadx = A.find_jadx()
    if not (jadx and A.java_env() is not None and A.lean_java(jadx, 400, os.environ)):
        return "jadx 가 없어 실제로 돌려 보지는 않음"
    parts = [d / f"C{i}.smali" for i in range(12)]
    for i, p in enumerate(parts):
        p.write_text(f".class public Lcom/x/C{i};\n.super Ljava/lang/Object;\n.method public static f()I\n  .registers 1\n  invoke-static {{}}, Lcom/x/C{(i + 1) % 12};->f()I\n"
                     f"  move-result v0\n  return v0\n.end method\n", encoding="utf-8")
    parts.append(d / "same.smali")                         # 이름이 대소문자만 다르다: Windows · macOS 에서는 같은 파일이라 하나가 지워졌다
    parts[-1].write_text(parts[3].read_text(encoding="utf-8").replace("Lcom/x/C3;", "Lcom/x/c3;", 1), encoding="utf-8")
    done, total, left = A.run_jadx(parts[0], d / "r", jadx, extra=[*parts[1:], "--fs-case-sensitive"], heap_mb=400)
    made = {p.stem: p.read_text(encoding="utf-8") for p in (d / "r/sources").rglob("*.java")}
    assert done == total == 13 and not left and len(made) == 13 and {f"C{i}" for i in range(12)} - {"C3"} < set(made), (done, total, left, sorted(made))
    assert [sum(f"class {n} " in t for t in made.values()) for n in ("C3", "c3")] == [1, 1], sorted(made)
    assert not (d / "r/jadx.at").exists()
    # 꾸러미 이름: 되찾은 이름이 본디 있던 꾸러미로 들어가도(q.A → kotlin.B), 본디 짧은 이름(com.shop.ui)도 jadx 가 번호를 붙이지 않는다(p536kotlin · p054ui)
    names = ("kotlin.Kept", "q.a", "com.shop.ui.Main", "com.shop.ab.K", "aj.K", "j$.time.Clock")
    for i, c in enumerate(names):
        (d / f"k{i}.smali").write_text(f".class public L{c.replace('.', '/')};\n.super Ljava/lang/Object;\n", encoding="utf-8")
    (d / "k.tiny").write_text("tiny\t2\t0\tofficial\tnamed\nc\tq/a\tkotlin/Back\n", encoding="utf-8")
    (d / "k.txt").write_text("j$\ncom.shop.ui\n", encoding="utf-8")
    A.run_jadx(d / "k0.smali", d / "k", jadx, extra=[d / f"k{i}.smali" for i in range(1, 6)], heap_mb=400, deobf=True, clues=True, table=d / "k.tiny", keep=d / "k.txt")
    made = {p.relative_to(d / "k/sources").as_posix() for p in (d / "k/sources").rglob("*.java")}
    assert {"kotlin/Kept.java", "kotlin/Back.java", "com/shop/ui/Main.java", "j$/time/Clock.java"} <= made and len(made) == 6 and not any("kotlin" in x and x[0] == "p" for x in made), made
    return f"실제 jadx 로 클래스 {done}개"


def resources(d: Path) -> None:
    """숫자로 남은 리소스 번호 → 이름. 목록에 없는 번호와, 번호를 적어 둔 표(R)는 그대로 둔다. 라이브러리를 옮기고 남은 빈 폴더는 지운다"""
    src = d / "sources"
    for x in ("com/shop", "empty/in"):
        (src / x).mkdir(parents=True)
    (d / "resources/res/values").mkdir(parents=True)
    (d / "resources/res/values/public.xml").write_text('<resources><public type="layout" name="activity_login" id="0x7f0b0001"/><public type="style" name="App.Theme" id="0x7f0b0002"/></resources>', encoding="utf-8")
    (src / "com/shop/A.java").write_text("a(2131427329, 2131427330, 2131427331, 12131427329);", encoding="utf-8")
    (src / "com/shop/R.java").write_text("static final int x = 2131427329;\n" * 40, encoding="utf-8")
    assert A.name_resources(d) == 2 and (src / "com/shop/A.java").read_text(encoding="utf-8") == "a(R.layout.activity_login, R.style.App_Theme, 2131427331, 12131427329);"
    assert "R.layout" not in (src / "com/shop/R.java").read_text(encoding="utf-8")
    A.drop_empty(src)
    assert sorted(p.name for p in src.iterdir()) == ["com"] and A.name_resources(d / "none") == 0


def main():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        fetching(d / "net")
        resources(d / "res")
        telling(d / "jadx.at")
        ran = lean(d / "lean")
        # 종류 판정
        apk = d / "a.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("AndroidManifest.xml", "x"); z.writestr("classes.dex", "x")
        ent = plistlib.dumps({"get-task-allow": True, "application-identifier": "T.com.x"})
        ipa = d / "My App (1).ipa"
        with zipfile.ZipFile(ipa, "w") as z:
            z.writestr("Payload/X.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "X", "CFBundleIdentifier": "com.x",
                       "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}, fmt=plistlib.FMT_BINARY))
            z.writestr("Payload/X.app/X", macho(0, ent))
            z.writestr("../evil.txt", "x"); z.writestr("/abs.txt", "x"); z.writestr("Payload/X.app/../../up.txt", "x")
        xapk = d / "b.xapk"
        with zipfile.ZipFile(xapk, "w") as z:
            z.write(apk, "base.apk"); z.writestr("manifest.json", "{}")
        txt = d / "n.apk"; txt.write_text("not a zip")
        assert (A.kind_of(apk), A.kind_of(ipa), A.kind_of(xapk), A.kind_of(txt)) == ("apk", "ipa", "bundle", "")
        # ipa: 대상 폴더 밖으로 못 나감, plist 변환, entitlements, 암호화 여부
        root = d / "out"
        dest, info = A.unpack(ipa, root)
        assert dest.name == "My_App__1" or dest.name == "My_App__1_", dest.name
        assert not (d / "evil.txt").exists() and not (root / "evil.txt").exists() and not (dest.parent / "up.txt").exists()
        ip = (dest / "Payload/X.app/Info.plist").read_text(encoding="utf-8")
        assert ip.startswith("<?xml") and "NSAllowsArbitraryLoads" in ip
        assert info["package"] == "com.x" and info["encrypted"] is False and info["entitlements"]
        assert b"get-task-allow" in (dest / "Payload/X.app/entitlements.plist").read_bytes()
        assert A.macho_encrypted(macho(1)) is True and A.macho_encrypted(b"hello") is None
        assert any("되짚지 못했습니다" in l for l in A.describe(info))          # 기계어가 들어 있지 않은 껍데기 파일
        assert any("암호화" in l for l in A.describe({"kind": "ipa", "encrypted": True}))
        # 난독화 정도: 한 패키지에 몰아넣어 이름이 세 글자까지 간 앱도 난독화다. 이름이 원래 짧은 것 몇 개는 아니다
        abc = "abcdefghijklmnopqrstuvwxyz"
        named = [f"com.x.shop.CartItem{i}Activity" for i in range(400)]
        assert A.dex_obfuscation([*named, *(a + b + c for a in "op" for b in abc for c in abc)]) == (1352 / 1752, 1752)
        assert A.dex_obfuscation([*named, *("com.x.op." + n for n in ("Add", "Sub", "Mul", "Div", "Neg"))]) == (0, 405)
        assert A.dex_obfuscation(["com.x.a", "com.x.b", "com.x.Main", "com.x.R", "com.x.a$b", "kotlin.a"]) == (2 / 3, 3)
        # 매니페스트의 클래스가 dex 에 있는가: jadx 가 짧은 패키지 이름 앞에 붙인 pNNN 과 안에 든 클래스를 같은 것으로 본다
        (d / "m/resources").mkdir(parents=True); (d / "m/sources/com/x/p054ui").mkdir(parents=True)
        (d / "m/sources/com/x/p054ui/Main.java").write_text("class Main {}")
        (d / "m/resources/AndroidManifest.xml").write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.x"><application>' + "".join(
            f'<activity android:name="com.x.{n}"/>' for n in ("p054ui.Main", "p054ui.Main.Inner", "p054ui.Lost", "Gone")) + "</application></manifest>")
        where = dict.fromkeys(("com.x.ui.Main", "com.x.ui.Main$Inner", "com.x.ui.Lost"), "classes.dex")
        assert A.absent_classes(d / "m", where) == ["com.x.Gone"] and A.lost_classes(d / "m", where) == ["com.x.p054ui.Lost"]
        # 정의가 없는 클래스: 쓰는 코드가 있으면 본문이 숨어 있는 것이고, 없으면 이름만 남은 것이다. 벗기지 못한 보호 솔루션이 있으면 모두 숨은 것으로 본다
        with zipfile.ZipFile(d / "u.apk", "w") as z:
            z.writestr("classes.dex", b"..Lcom/x/ui/Held;..Lcom/x/Ab$In;.."); z.writestr("assets/a.txt", "Lcom/x/Left;")
        gone = ["com.x.Ab$In", "com.x.Left", "com.x.p054ui.Held"]
        assert A.used_names(d / "u.apk", gone) == ["com.x.Ab$In", "com.x.p054ui.Held"] and A.used_names(d / "no.apk", gone) == []

        def said(**k):
            return [x for x in A.describe({"kind": "apk", "absent_classes": gone, "absent_used": gone[:1], **k}) if "매니페스트의 클래스" in x]
        one, two = said()
        assert "1개는 dex 에 정의 자체가 없습니다" in one and "Ab$In" in one and "2개는 이름만" in two and "Left" in two, (one, two)
        assert ["3개는 dex 에 정의" in x for x in said(packers=["Arxan"])] == [True], said(packers=["Arxan"])
        # 라이브러리 패키지 분리: 앱 패키지가 그 아래면 옮기지 않는다
        for pkg, f in (("com/android/bank", "Login.java"), ("com/google/gson", "Gson.java"), ("android/support/v4", "A.java"), ("kr/co/shop", "Main.java"), ("_COROUTINE", "A.java"), ("j$/time", "Clock.java")):
            p = d / "j" / "sources" / pkg; p.mkdir(parents=True); (p / f).write_text("class X {}")
        (d / "j/resources/res/values").mkdir(parents=True); (d / "j/resources/res/values-ko").mkdir(parents=True)
        assert A.split_libraries(d / "j", "com.android.bank") == 4
        assert (d / "j/sources/com/android/bank/Login.java").exists() and (d / "j/sources/kr/co/shop/Main.java").exists()
        assert (d / "j/vendor/java/com/google/gson/Gson.java").exists() and not (d / "j/sources/android").exists()
        assert A.split_locale_resources(d / "j") == 1 and (d / "j/resources/res/values").exists() and (d / "j/vendor/res/values-ko").exists()
        # 제3자 패키지 분리: 앱을 참조하면 앱의 것, jadx 출처 주석·합성 클래스 참조는 근거가 아니다
        t = d / "t/sources"
        for rel, body in (("com/acme/bank/Main.java", "class Main {}"),
                          ("com/helper/ui/A.java", "import com.acme.bank.Main; class A { Main m; }"),
                          ("com/helper/ui/B.java", "class B { com.acme.bank.Main m; }"),
                          ("signlib/core/X.java", "/* loaded from: com.acme.bank.apk:assets/s.jar:signlib/core/X.class */ class X {}"),
                          ("signlib/core/Y.java", "/* JADX INFO: loaded from: C:/out/app/com.acme.bank/_dex/classes8.dex */" + chr(10) + "class Y {}"),
                          ("com/cloudsdk/api/P.java", "class P { void f() { com.acme.bank.Main$$ExternalSyntheticApiModelOutline0.m(1); } }"),
                          ("com/cloudsdk/api/Q.java", "class Q { void f() { com.acme.bank.Main$$ExternalSyntheticApiModelOutline0.m(2); } }")):
            (t / rel).parent.mkdir(parents=True, exist_ok=True); (t / rel).write_text(body, encoding="utf-8")
        moved = A.split_third_party(d / "t", "com.acme.bank")
        assert set(moved) == {"signlib.core", "com.cloudsdk"}, moved
        assert (t / "com/helper/ui/A.java").exists() and (d / "t/vendor/java/signlib/core/X.java").exists()
        # 본문이 뒤섞인 메서드 (jadx 가 명령을 읽지 못함)
        (t / "com/acme/bank/Broken.java").write_text("class Broken { /* JADX ERROR: Method load error" + chr(10) +
            "jadx.core.utils.exceptions.DecodeException: Load method exception: JadxRuntimeException: Failed to decode insn: 0x0002: UNKNOWN(0x9900) */ }", encoding="utf-8")
        sc = A.scrambled_methods(d / "t")
        assert sc["files"] == 1 and sc["methods"] == 1 and sc["of"] >= 3, sc
        # 앱 파일이 아니면 오류로 알린다
        try:
            A.unpack(txt, root); raise AssertionError("오류가 나야 함")
        except A.UnpackError:
            pass
    print(f"OK appunpack (종류 판정, 경로 탈출 차단, plist·entitlements, 라이브러리 분리, jadx 받기, 적은 메모리로 끝까지: {ran})")


if __name__ == "__main__":
    main()
