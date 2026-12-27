"""모바일 앱 풀기 (analyzer/appunpack.py) — 외부 도구(jadx) 없이 확인할 수 있는 부분."""
import plistlib, struct, sys, tempfile, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import appunpack as A


def macho(cryptid: int, ent: bytes = b"") -> bytes:
    cmd = struct.pack("<IIIII", 0x2C, 24, 0, 0, cryptid) + b"\x00" * 4            # LC_ENCRYPTION_INFO_64
    head = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIII", 0x0100000C, 0, 2, 1, len(cmd), 0) + b"\x00" * 4
    blob = (b"\xfa\xde\x71\x71" + struct.pack(">I", 8 + len(ent)) + ent) if ent else b""
    return head + cmd + b"\x00" * 16 + blob


def main():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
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
    print("OK appunpack (종류 판정, 경로 탈출 차단, plist·entitlements, 라이브러리 분리)")


if __name__ == "__main__":
    main()
