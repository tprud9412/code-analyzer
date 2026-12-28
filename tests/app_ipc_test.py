"""공개된 서비스가 연결한 앱에 내주는 메서드(AIDL · Messenger)를 밖에서 들어오는 길로 보는가.

푼 앱의 자바는 이 메서드를 부르는 곳이 앱 안에 없다. 그래서 예전에는 명령 실행이 있어도 "호출자 없음" 으로 뒤로 밀렸고, 이름 없는 클래스의 메서드는 함수로 읽히지도 않았다.
막혀 있는 서비스(비공개 · 서명 권한)와, 앱 안에서만 쓰는 LocalBinder 는 그대로 두어야 한다. 표본은 모두 지어낸 앱이다.

  python tests/app_ipc_test.py
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import tmpdir  # noqa: E402

RUN = "java.lang.Runtime.getRuntime().exec(str);"
BIND = "    @Override\n    public android.os.IBinder onBind(android.content.Intent intent) {\n        return this.binder;\n    }\n}\n"
ANON = "package com.shop.app;\n\npublic class %s extends android.app.Service {\n    private final com.shop.app.IRun.Stub binder = new com.shop.app.IRun.Stub() {\n        @Override // com.shop.app.IRun\n" \
       "        public void run(java.lang.String str) throws java.io.IOException {\n            " + RUN + "\n        }\n    };\n\n" + BIND
INNER = "package com.shop.app;\n\npublic class %s extends android.app.Service {\n    private final com.shop.app.%s.Own binder = new com.shop.app.%s.Own();\n\n    public class Own extends %s {\n" \
        "        public void run(java.lang.String str) throws java.io.IOException {\n            " + RUN + "\n        }\n    }\n\n" + BIND
FILES = {
    "resources/AndroidManifest.xml": """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.shop.app">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
    <permission android:name="com.shop.app.ONLY_OURS" android:protectionLevel="signature"/>
    <application android:name="com.shop.app.App">
        <service android:name="com.shop.app.OpenService" android:exported="true"/>
        <service android:name="com.shop.app.NamedService" android:exported="true"/>
        <service android:name="com.shop.app.FarService" android:exported="true"/>
        <service android:name="com.shop.app.MessageService" android:exported="true"/>
        <service android:name="com.shop.app.ClosedService" android:exported="false"/>
        <service android:name="com.shop.app.OursService" android:exported="true" android:permission="com.shop.app.ONLY_OURS"/>
        <service android:name="com.shop.app.LocalService" android:exported="true"/>
    </application>
</manifest>
""",
    "sources/com/shop/app/OpenService.java": ANON % "OpenService",
    "sources/com/shop/app/ClosedService.java": ANON % "ClosedService",
    "sources/com/shop/app/OursService.java": ANON % "OursService",
    "sources/com/shop/app/NamedService.java": INNER % ("NamedService", "NamedService", "NamedService", "com.shop.app.IRun.Stub"),
    "sources/com/shop/app/LocalService.java": INNER % ("LocalService", "LocalService", "LocalService", "android.os.Binder"),
    # 코틀린의 object 는 다른 파일의 클래스가 되고, 난독화된 앱에서는 Stub 의 이름도 바뀐다
    "sources/com/shop/app/FarService.java": "package com.shop.app;\n\npublic final class FarService extends android.app.Service {\n    private final com.shop.app.FarService$binder$1 binder = new com.shop.app.FarService$binder$1(this);\n\n" + BIND,
    "sources/com/shop/app/FarService$binder$1.java": "package com.shop.app;\n\npublic final class FarService$binder$1 extends p000a.p001b.AbstractBinderC0123a {\n    FarService$binder$1(com.shop.app.FarService farService) {\n    }\n\n    @Override\n"
                                                     "    public void mo10a(java.lang.String str) throws java.io.IOException {\n        " + RUN + "\n    }\n}\n",
    "sources/p000a/p001b/AbstractBinderC0123a.java": "package p000a.p001b;\n\npublic abstract class AbstractBinderC0123a extends android.os.Binder implements p000a.p001b.InterfaceC0124b {\n    @Override\n"
                                                     "    public boolean onTransact(int i, android.os.Parcel parcel, android.os.Parcel parcel2, int i2) throws android.os.RemoteException {\n        mo10a(parcel.readString());\n        return true;\n    }\n}\n",
    "sources/com/shop/app/MessageService.java": "package com.shop.app;\n\npublic class MessageService extends android.app.Service {\n    private final android.os.Messenger messenger = new android.os.Messenger(new com.shop.app.MessageService.Incoming());\n\n"
                                                "    private static class Incoming extends android.os.Handler {\n        @Override\n        public void handleMessage(android.os.Message message) {\n            java.lang.String str = message.getData().getString(\"cmd\");\n            "
                                                + RUN + "\n        }\n    }\n\n" + BIND.replace("this.binder", "this.messenger.getBinder()"),
}


def main() -> int:
    td = tmpdir.make("ca_appipc_")
    for rel, text in FILES.items():
        p = td / "src" / "shop" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "1"], capture_output=True, text=True, encoding="utf-8",
                       env={**os.environ, "PYTHONIOENCODING": "utf-8", "CA_NO_HISTORY": "1"})
    assert r.returncode == 0 and "실패해" not in r.stdout, r.stdout[-1500:] + r.stderr[-800:]
    rows = [c for f in ("candidates.json", "candidates_low.json") for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c.get("cat") == "CMDI"]
    got = {c["file"].rsplit("/", 1)[-1].split(".")[0].split("$")[0]: (c["priority"], (c.get("facts") or {}).get("verdict")) for c in rows}
    want = {n: ("P1", "EXTERNAL") for n in ("OpenService", "NamedService", "FarService", "MessageService")}
    assert {k: got.get(k) for k in want} == want, got
    shut = {n: got.get(n) for n in ("ClosedService", "OursService", "LocalService")}
    assert all(v is None or v[0] == "P3" and v[1] != "EXTERNAL" for v in shut.values()), shut
    print("OK 서비스가 다른 앱에 내주는 메서드 (이름 없는 클래스 · 안쪽 클래스 · 난독화된 Stub · Messenger, 막힌 것 셋은 그대로)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
