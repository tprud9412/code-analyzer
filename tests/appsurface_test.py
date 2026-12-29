"""모바일 앱 표면 목록 (analyzer/appsurface.py) 과 난독화된 라이브러리 분리 (analyzer/appunpack.py)."""
import plistlib, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import appsurface as S
from analyzer import appunpack as U

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.x.app">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="29"/>
  <permission android:name="com.x.app.SIG" android:protectionLevel="signature"/>
  <permission android:name="com.x.app.WEAK" android:protectionLevel="normal"/>
  <application android:name=".App" android:debuggable="true" android:networkSecurityConfig="@xml/nsc">
    <activity android:name=".Main"><intent-filter><action android:name="android.intent.action.MAIN"/>
      <category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>
    <activity android:name=".Link" android:exported="true"><intent-filter android:autoVerify="true">
      <action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/>
      <data android:scheme="myapp" android:host="open"/><data android:scheme="https" android:host="x.com" android:pathPrefix="/go"/>
      </intent-filter></activity>
    <activity android:name=".Hidden" android:exported="false"/>
    <activity android:name=".Implicit"><intent-filter><action android:name="com.x.app.DO"/></intent-filter></activity>
    <service android:name=".Guarded" android:exported="true" android:permission="com.x.app.SIG"/>
    <service android:name=".Weak" android:exported="true" android:permission="com.x.app.WEAK"/>
    <receiver android:name=".Boot" android:exported="true"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver>
    <provider android:name=".Prov" android:authorities="com.x.app.p" android:exported="true"/>
    <provider android:name=".Priv" android:authorities="com.x.app.q" android:exported="false" android:grantUriPermissions="true"/>
  </application>
</manifest>"""

LINK = """package com.x.app;
public class Link extends b.b.k.h {
    protected void onCreate(android.os.Bundle bundle) {
        android.net.Uri data = getIntent().getData();
        if ("/pay".equals(data.getPath())) {
            java.lang.String to = data.getQueryParameter("to");
            java.lang.String amt = getIntent().getStringExtra("amount");
        } else if (data.getPath().startsWith("/web")) {
            this.w.loadUrl(data.getQueryParameter("url"));
        }
        registerReceiver(this.r, new android.content.IntentFilter("com.x.app.PING"));
        registerReceiver(this.r2, new android.content.IntentFilter("com.x.app.SAFE"), 4);
        android.content.Intent intent = new android.content.Intent("com.x.app.SYNC");
        intent.putExtra("token", this.t);
        sendBroadcast(intent);
        android.content.Intent intent2 = new android.content.Intent(this, (java.lang.Class<?>) com.x.app.Main.class);
        intent2.putExtra("k", 1);
        startActivity(intent2);
        android.content.Intent intent3 = new android.content.Intent("com.x.app.SYNC2");
        intent3.setPackage("com.x.app");
        intent3.putExtra("token", this.t);
        sendBroadcast(intent3);
    }

    @android.webkit.JavascriptInterface
    public java.lang.String readFile(java.lang.String str) {
        return "";
    }
}
"""


def main():
    # 글자 단위 도구
    lits = S.string_literals('a("x\\"y", \'"\', "z")')
    assert [v for _, _, v in lits] == ['x"y', "z"], lits
    man = S.parse_manifest(MANIFEST)
    by = {c["raw"]: c for c in man["components"]}
    assert by[".Main"]["exported"] and by[".Main"]["exported_how"].startswith("intent-filter")       # 필터가 있으면 암묵 공개
    assert by[".Implicit"]["exported"] and not by[".Hidden"]["exported"]
    assert not by[".Priv"]["exported"] and by[".Priv"]["grant_uri_permissions"]
    assert S.permission_strength("com.x.app.SIG", man) == "strong" and S.permission_strength("com.x.app.WEAK", man) == "weak"
    assert S.permission_strength("com.other.P", man) == "unknown" and S.permission_strength("", man) == "none"
    uris = sorted(d["uri"] for d in by[".Link"]["deeplinks"])
    # 한 필터 안의 data 는 서로 합쳐진다: 스킴 2 × 호스트 2 × 경로 1
    assert uris == ["https://open/go*", "https://x.com/go*", "myapp://open/go*", "myapp://x.com/go*"], uris
    assert S.launcher_only(by[".Main"]) and S.system_only(by[".Boot"]) and not S.system_only(by[".Implicit"])
    assert S.parse_manifest("<!DOCTYPE x [<!ENTITY a 'b'>]><manifest/>") == {}
    # 별칭의 딥링크는 가리키는 화면의 코드로 이어진다. jadx 가 패키지 이름을 고치면 별칭만 옛 이름으로 남는다
    alias = '''<activity-alias android:name="com.x.app.Share" android:exported="true" android:targetActivity="com.x.app.ui.Send"/>'''
    for now in ("com.x.app.ui.Send", "com.x.app.p054ui.Send"):
        got = S.parse_manifest(MANIFEST.replace("  </application>", f'<activity android:name="{now}"/>{alias}</application>'))["components"][-1]
        assert got["target"] == now, got
    assert S.parse_manifest(MANIFEST.replace("  </application>", alias + "</application>"))["components"][-1]["target"] == "com.x.app.ui.Send"

    ins = S.code_inputs(LINK)
    assert ins["query"] == ["to", "url"] and ins["extras"] == ["amount"] and "/pay" in ins["routes"] and "/web" in ins["routes"], ins
    dyn = S.dynamic_receivers(LINK)
    assert [(r["protected"], r["actions"]) for r in dyn] == [(False, ["com.x.app.PING"]), (True, ["com.x.app.SAFE"])], dyn
    imp = S.implicit_intents(LINK)
    # 받는 쪽을 정한 것(클래스 지정, setPackage)은 빠진다
    assert [(r["call"], r["action"], r["extras"]) for r in imp] == [("sendBroadcast", "com.x.app.SYNC", ["token"])], imp
    js = S.js_interfaces(LINK)
    assert [m["name"] for m in js["methods"]] == ["readFile"], js

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "resources/res/xml").mkdir(parents=True)
        (d / "resources/AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")
        (d / "resources/res/xml/nsc.xml").write_text('<network-security-config><base-config cleartextTrafficPermitted="true">'
                                                     '<trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>', encoding="utf-8")
        (d / "sources/com/x/app").mkdir(parents=True)
        (d / "sources/com/x/app/Link.java").write_text(LINK, encoding="utf-8")
        s = S.build(d)
        assert (d / "APP_SURFACE.json").exists() and "adb shell am start" in (d / "APP_SURFACE.md").read_text(encoding="utf-8")
        link = next(c for c in s["components"] if c["raw"] == ".Link")
        assert link["file"] == "sources/com/x/app/Link.java" and link["handlers"] == ["onCreate"]
        rules = sorted({f["rule"] for f in S.findings(s)})
        assert rules == ["android-app-debuggable", "android-deeplink", "android-dynamic-receiver", "android-exported-activity",
                         "android-exported-provider", "android-exported-service", "android-implicit-broadcast", "android-nsc-user-ca",
                         "android-provider-grant-uri"], rules
        fs = S.findings(s)
        names = " ".join(f["desc"] for f in fs)
        assert "Guarded" not in names and "Boot" not in names and "— Main" not in names        # 서명 권한·시스템 방송·시작 화면은 항목으로 내지 않는다
        assert "Weak" in names and "Implicit" in names
        assert S.load(d)["package"] == "com.x.app"

        # 난독화된 라이브러리 분리: 앱 클래스를 참조하는 패키지(와 깊이 2 이상의 형제)는 남기고 나머지를 옮긴다
        o = d / "o"
        def w(rel, body):
            p = o / "sources" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        w("com/x/app/Main.java", "package com.x.app; class Main { void f() { new c.b.a.x(this); } }")
        w("com/x/app/R.java", "package com.x.app; class R { }")
        w("c/b/a/x.java", "package c.b.a; class x { x(com.x.app.Main m) { c.b.d.y.go(); } }")            # 화면에 딸린 클래스
        w("c/b/d/y.java", "package c.b.d; class y { static void go() { } }")                              # 같은 부모(c.b) 아래의 앱 모듈
        for i in range(25):                                                                               # 라이브러리: 서로와 R 만 참조
            w(f"b/k/l{i}.java", f"package b.k; class l{i} {{ int r = com.x.app.R.id; b.k.l{(i + 1) % 25} n; }}")
        assert U.obf_placed(("c", "b", "a", "x.java")) and U.obf_placed(("p006b", "x.java")) and not U.obf_placed(("com", "x", "A.java"))
        kept, moved = U.split_obfuscated_libraries(o, {"com.x.app.Main"})
        assert (kept, moved) == (2, 25), (kept, moved)
        assert (o / "sources/c/b/a/x.java").exists() and (o / "sources/c/b/d/y.java").exists() and (o / "vendor/java/_obf/b/k/l0.java").exists()

        # iOS
        app = d / "i/Payload/X.app"
        app.mkdir(parents=True)
        (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "X", "CFBundleIdentifier": "com.x.ios", "UIFileSharingEnabled": True,
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["xapp"]}],
            "NSAppTransportSecurity": {"NSExceptionDomains": {"old.x.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}}}))
        (app / "entitlements.plist").write_bytes(plistlib.dumps({"get-task-allow": True, "com.apple.developer.associated-domains": ["applinks:x.com"]}))
        (app / "X").write_bytes(b"\x00".join([b"\xcf\xfa\xed\xfe", b"application:openURL:options:", b"xapp://pay/send", b"http://api.x.com/v1",
                                              b"userContentController:didReceiveScriptMessage:", b"_CC_MD5", b"AKIAABCDEFGHIJKLMNOP",
                                              b"SELECT * FROM users WHERE name = '%@'", b"https://ok.x.com/a"]) + b"\x00")
        si = S.build(d / "i")
        b = si["binary"]
        assert si["url_schemes"][0]["scheme"] == "xapp" and si["associated_domains"] == ["applinks:x.com"]
        assert b["scheme_uris"] == ["xapp://pay/send"] and "application:openURL:options:" in b["selectors"] and b["imports"] == ["_CC_MD5"]
        assert b["secrets"] == ["AKIAABCDEFGHIJKLMNOP"] and len(b["sql_formats"]) == 1
        ir = sorted({f["rule"] for f in S.findings(si)})
        assert ir == ["ios-ats-exception", "ios-cleartext-url", "ios-embedded-secret", "ios-file-sharing", "ios-get-task-allow", "ios-input-handler",
                      "ios-risky-import", "ios-sql-format", "ios-universal-link", "ios-url-scheme-entry"], ir
    print("OK appsurface (매니페스트 공개 판정·딥링크 조합·처리 코드의 입력·동적 리시버·암묵 Intent·JS 인터페이스·난독화 라이브러리 분리·iOS 표면)")


if __name__ == "__main__":
    main()
