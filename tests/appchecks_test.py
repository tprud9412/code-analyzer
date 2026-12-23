"""앱 정적 점검 (analyzer/appchecks.py) 과 디컴파일 소스의 전체 경로 호출 해석 (analyzer/code/resolve.py)."""
import json, subprocess, sys, tempfile, zipfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer import appchecks as C
from analyzer import appsurface as S
from tests.appsurface_test import MANIFEST

BAD = """package com.x.app;
public final class Bad extends android.app.Activity {
    private final java.lang.String promo = "NEW2019";
    void copy(java.lang.String otpValue) {
        android.content.ClipData c = android.content.ClipData.newPlainText("n", otpValue);
    }
    void log(android.widget.EditText password) {
        java.lang.String msg = "in " + ((java.lang.Object) password.getText());
        android.util.Log.i("t", msg);
    }
    void buy(android.widget.EditText in) {
        if (kotlin.text.StringsKt.equals(in.getText().toString(), this.promo, true)) {
            free();
        }
    }
    java.lang.String encrypt(java.lang.String s) {
        out = (char) (s.charAt(i) ^ 7);
    }
    public boolean verify(java.lang.String h, javax.net.ssl.SSLSession s) {
        return true;
    }
    void bio(android.hardware.biometrics.BiometricPrompt p) {
        p.authenticate(info);
    }
}
"""
GOOD = """package com.x.app;
public final class Good extends android.app.Activity {
    private final java.lang.String MODE = "FAST";
    void copy(java.lang.String url) {
        android.content.ClipData c = android.content.ClipData.newPlainText("link", url);
    }
    void log(java.security.Key secretKey, boolean ok) {
        java.lang.String msg = "password screen opened " + ok + secretKey.getFormat();
        android.util.Log.i("t", msg);
        java.lang.System.out.println("password length ok");
    }
    void mode(java.lang.String m) {
        if (m.equals(this.MODE)) {
            run();
        }
    }
    int hash(java.lang.String s) {
        return h ^ s.charAt(0);
    }
    public boolean verify(java.lang.String h, javax.net.ssl.SSLSession s) {
        return delegate.verify(h, s);
    }
    void bio(android.hardware.biometrics.BiometricPrompt p) {
        p.authenticate(new BiometricPrompt.CryptoObject(c), x);
    }
}
"""
LAYOUT = """<L xmlns:android="http://schemas.android.com/apk/res/android">
<EditText android:id="@id/password"/><EditText android:id="@id/pin" android:inputType="numberPassword"/>
<EditText android:id="@id/memo"/><EditText android:id="@id/x" android:hint="@string/h"/></L>"""
A1 = """package com.x.app;
public class Main extends android.app.Activity {
    protected void onCreate(android.os.Bundle b) {
        final java.lang.String q = getIntent().getStringExtra("q");
        btn.setOnClickListener(new android.view.View.OnClickListener() {
            public final void onClick(android.view.View v) {
                com.x.app.Main.onCreate$lambda$0(q, v);
            }
        });
    }
    public static final void onCreate$lambda$0(java.lang.String q, android.view.View v) {
        com.x.app.data.Store.save(q);
    }
}
"""
A2 = """package com.x.app.data;
public class Store {
    public static void save(java.lang.String q) {
        java.lang.Runtime.getRuntime().exec("sh -c " + q);
    }
}
"""


def apk(path: Path, ids=(), cert=b""):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("classes.dex", b"x")
        if cert:
            z.writestr("META-INF/CERT.RSA", cert)
    if ids:                                             # 중앙 목록 바로 앞에 서명 블록을 끼운다
        raw = path.read_bytes()
        cd = raw.find(b"PK\x01\x02")
        body = b"".join((8).to_bytes(8, "little") + i.to_bytes(4, "little") + b"vvvv" for i in ids)
        size = (len(body) + 24).to_bytes(8, "little")
        block = size + body + size + b"APK Sig Block 42"
        end = raw.rfind(b"PK\x05\x06")
        tail = bytearray(raw[cd:])
        tail[end - cd + 16:end - cd + 20] = (cd + len(block)).to_bytes(4, "little")
        path.write_bytes(raw[:cd] + block + bytes(tail))
    return path


def main():
    got = {f["rule"] for f in C.scan_java("a.java", BAD)}
    assert got == {"android-clipboard-secret", "android-log-secret-var", "android-client-const-compare", "android-custom-xor", "android-hostname-verify-true",
                   "android-biometric-no-crypto"}, got
    assert C.scan_java("a.java", GOOD) == [], C.scan_java("a.java", GOOD)
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        assert C.signing(apk(d / "1.apk", cert=b"..CN=Android Debug..")) == {"v1": True, "v2": False, "v3": False, "debug_cert": True}
        assert C.signing(apk(d / "2.apk", ids=(0x7109871A, 0xF05368C0))) == {"v1": False, "v2": True, "v3": True, "debug_cert": False}
        (d / "3.apk").write_bytes(b"no")
        assert C.signing(d / "3.apk") == {}
        a = d / "app"
        (a / "resources/res/layout").mkdir(parents=True)
        (a / "resources/res/values").mkdir(parents=True)
        (a / "sources/com/x/app").mkdir(parents=True)
        (a / "resources/AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")
        (a / "resources/res/layout/l.xml").write_text(LAYOUT, encoding="utf-8")
        (a / "resources/res/values/strings.xml").write_text('<resources><string name="h">카드번호 입력</string></resources>', encoding="utf-8")
        (a / "sources/com/x/app/Bad.java").write_text(BAD, encoding="utf-8")
        info = {"signing": {"v1": True, "v2": False, "v3": False, "debug_cert": False}, "obfuscated_ratio": 0.1}
        s = S.build(a, info)
        rules = [f["rule"] for f in S.findings(s)]
        for r in ("android-keyboard-cache", "android-no-flag-secure", "android-v1-signature-only", "android-custom-xor"):
            assert rules.count(r) == 1, (r, rules)
        kc = next(f for f in S.findings(s) if f["rule"] == "android-keyboard-cache")
        assert "password" in kc["code"] and "x (" in kc["code"] and "memo" not in kc["code"] and "pin" not in kc["code"], kc
        rows = {r[0]: r[1] for r in C.checklist(s, info)}
        assert rows["루팅 탐지"] == "없음" and rows["디버그 가능 빌드"] == "문제" and rows["서명 방식"] == "문제"
        assert "보안성 검토 점검표" in (a / "APP_SURFACE.md").read_text(encoding="utf-8")
        s["protections_hidden"] = True                  # 문자열이 암호화된 앱은 '없음' 이라고 단정하지 않는다
        assert {r[0]: r[1] for r in C.checklist(s, info)}["루팅 탐지"] == "판단 불가"

        # 전체 경로로 부르는 호출(jadx 출력)이 콜백 → 합성 메서드 → 다른 패키지까지 이어진다
        r = d / "src" / "grp" / "app"
        (r / "com/x/app/data").mkdir(parents=True)
        (r / "pom.xml").write_text("<project/>", encoding="utf-8")
        (r / "com/x/app/Main.java").write_text(A1, encoding="utf-8")
        (r / "com/x/app/data/Store.java").write_text(A2, encoding="utf-8")
        subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(d / "src"), "--out", str(d / "o"), "--workers", "1"], check=True, capture_output=True)
        c = [x for x in json.loads((d / "o/candidates.json").read_text(encoding="utf-8")) if x.get("cat") == "CMDI"]
        assert c and "호출자 없음" not in c[0]["title"], c
    print("OK appchecks (클립보드·로그·상수 비교·XOR·생체 인증·호스트 이름·키보드·화면 캡처·서명·점검표, 전체 경로 호출 해석)")


if __name__ == "__main__":
    main()
