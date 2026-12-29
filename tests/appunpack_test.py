"""모바일 앱 풀기 (analyzer/appunpack.py) — 외부 도구(jadx) 없이 확인할 수 있는 부분. jadx 내려받기는 이 PC 안의 가짜 서버로 확인한다."""
import hashlib, io, os, plistlib, shutil, struct, sys, tempfile, threading, zipfile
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


def main():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        fetching(d / "net")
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
        # 매니페스트의 클래스가 dex 에 있는가: jadx 가 짧은 패키지 이름 앞에 붙인 pNNN 과 안에 든 클래스를 같은 것으로 본다
        (d / "m/resources").mkdir(parents=True); (d / "m/sources/com/x/p054ui").mkdir(parents=True)
        (d / "m/sources/com/x/p054ui/Main.java").write_text("class Main {}")
        (d / "m/resources/AndroidManifest.xml").write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.x"><application>' + "".join(
            f'<activity android:name="com.x.{n}"/>' for n in ("p054ui.Main", "p054ui.Main.Inner", "p054ui.Lost", "Gone")) + "</application></manifest>")
        where = dict.fromkeys(("com.x.ui.Main", "com.x.ui.Main$Inner", "com.x.ui.Lost"), "classes.dex")
        assert A.absent_classes(d / "m", where) == ["com.x.Gone"] and A.lost_classes(d / "m", where) == ["com.x.p054ui.Lost"]
        # 라이브러리 패키지 분리: 앱 패키지가 그 아래면 옮기지 않는다
        for pkg, f in (("com/android/bank", "Login.java"), ("com/google/gson", "Gson.java"), ("android/support/v4", "A.java"), ("kr/co/shop", "Main.java")):
            p = d / "j" / "sources" / pkg; p.mkdir(parents=True); (p / f).write_text("class X {}")
        (d / "j/resources/res/values").mkdir(parents=True); (d / "j/resources/res/values-ko").mkdir(parents=True)
        assert A.split_libraries(d / "j", "com.android.bank") == 2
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
    print("OK appunpack (종류 판정, 경로 탈출 차단, plist·entitlements, 라이브러리 분리, jadx 받기)")


if __name__ == "__main__":
    main()
