"""앱 동적 점검 (analyzer/appdyn.py). 기기 대신 흉내 낸 adb 를 쓰고, 심어 둔 주소·프록시에는 실제로 접속한다.

  확인됨: 웹뷰 접속(JS 인터페이스 포함) / 프로바이더 행·SQL·경로 / 앱 죽음 / 평문 저장·로그 / 가짜 인증서를 받아들임 / 평문 HTTP
  아닌 것: 외부 브라우저로 열린 주소 / 권한 거부 / 가짜 인증서 거부 / --active 없는 방송 / 그냥 열린 화면
"""
import shlex, socket, ssl, sys, tempfile, threading, urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import appdyn as D
from analyzer import appsurface as S
from tests.appsurface_test import MANIFEST

PKG = "com.x.app"
LINK = """package com.x.app;
class Link { void onCreate() { String u = getIntent().getData().getQueryParameter("url"); web.addJavascriptInterface(new B(), "Bridge"); web.loadUrl(u); }
  @android.webkit.JavascriptInterface public void pay() {} }"""
PROV = """package com.x.app;
class Prov { static { m.addURI("com.x.app.p", "users/#", 1); } public Cursor query() {} public ParcelFileDescriptor openFile() {} }"""
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefghijk"


class Fake:
    """안드로이드가 할 일을 흉내 낸다. mode: wv(취약) / browser(외부 브라우저) / denied(전부 거부)"""

    def __init__(self, mode="wv", verify=False):
        self.mode, self.verify, self.proxy, self.cmds, self.log = mode, verify, "10.0.0.1:8", [], ""

    def adb(self, *a, **k):
        self.cmds.append(" ".join(a))
        return ""

    def get(self, url, ua, frm=""):
        req = urllib.request.Request(url, headers={"User-Agent": ua, **({"X-Requested-With": frm} if frm else {}), "Authorization": "Bearer x"} if frm else {"User-Agent": ua})
        return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5).read().decode()

    def launch(self):
        if not self.proxy.startswith("127.0.0.1"):
            return
        port = int(self.proxy.split(":")[1])
        with socket.create_connection(("127.0.0.1", port)) as c:
            c.sendall(b"GET http://api.x.com/v1/me?token=abc HTTP/1.1\r\nHost: api.x.com\r\nCookie: a=b\r\n\r\n")
            c.recv(100)
        with socket.create_connection(("127.0.0.1", port)) as c:
            c.sendall(b"CONNECT pay.x.com:443 HTTP/1.1\r\n\r\n")
            c.recv(100)
            ctx = ssl.create_default_context()
            if not self.verify:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                with ctx.wrap_socket(c, server_hostname="pay.x.com") as t:
                    t.sendall(b"POST /pay HTTP/1.1\r\nHost: pay.x.com\r\n\r\n")
                    t.recv(100)
            except ssl.SSLError:
                pass

    def shell(self, cmd, timeout=60, binary=False):
        self.cmds.append(cmd)
        r = self.run(cmd)
        return r.encode() if binary and isinstance(r, str) else r

    def run(self, cmd):
        w = shlex.split(cmd)
        if cmd.startswith("pm path"):
            return "package:/data/app/x.apk"
        if cmd.startswith("date"):
            return "12-23 10:00:00.000"
        if cmd.startswith("screencap"):
            return "\x89PNG".encode("latin-1") + b"x"
        if cmd.startswith("settings get"):
            return self.proxy
        if cmd.startswith("settings put"):
            self.proxy = w[-1]
            return ""
        if cmd.startswith("monkey"):
            self.launch()
            return ""
        if cmd.startswith("logcat"):
            return self.log + f"\n12-23 10:00:01.000  900  900 I ActivityManager: Start proc 777:{PKG}/u0a1\n12-23 10:00:02.000  777  777 D Login: password=hunter22x"
        if cmd.startswith("dumpsys package"):
            return "  pkgFlags=[ DEBUGGABLE HAS_CODE ALLOW_BACKUP ]"
        if cmd.startswith("dumpsys window"):
            return f"  Window #3 Window{{1 u0 {PKG}/{PKG}.Main}}:\n    mAttrs={{(0,0) fl=LAYOUT_IN_SCREEN HARDWARE_ACCELERATED}}"
        if cmd.startswith("run-as"):
            if w[-1] == "id":
                return "uid=1(x)"
            if w[-1].startswith("find") and "-perm" in w[-1]:
                return "./files/open.txt"
            return "./shared_prefs/a.xml\n./databases/b.db" if w[-1].startswith("find") else f'<string name="auth_token">{JWT}</string>' if "a.xml" in w[-1] else "none"
        if cmd.startswith("sh -c"):
            return ""
        if self.mode == "denied":
            return "java.lang.SecurityException: Permission Denial: not exported from uid 1"
        if cmd.startswith("content"):
            if "sqlite_master" in cmd:
                return "Row: 0 type=table, sql=CREATE TABLE users (id)"
            if cmd.startswith("content read"):
                return PKG + "\x00" if "%2F" in cmd else "java.io.FileNotFoundException: x"
            return "Row: 0 id=1, name=a, password=zz\nRow: 1 id=2, name=b, password=yy" if "users/1" in cmd else "No result found."
        if cmd.startswith("am start"):
            self.log = ""
            if ".Implicit" in cmd:
                self.log = f"12-23 1 2 E AndroidRuntime: FATAL EXCEPTION: main\n12-23 1 2 E AndroidRuntime: Process: {PKG}, PID: 1\n12-23 1 2 E AndroidRuntime: java.lang.NullPointerException: x"
            uri = next((x for x in w if "url=" in x), "")
            if uri:
                url = parse_qs(urlsplit(uri).query)["url"][0]
                if self.mode == "wv":
                    page = self.get(url, "Mozilla (Linux; wv) Chrome", PKG)
                    assert '"Bridge"' in page
                    self.get(url + "/js/Bridge", "Mozilla (Linux; wv) Chrome", PKG)
                else:
                    self.get(url, "Mozilla Chrome")
            return f"Status: ok\nActivity: {PKG}/.X"
        return ""


def app(d: Path) -> Path:
    (d / "resources").mkdir(parents=True)
    (d / "sources/com/x/app").mkdir(parents=True)
    # 악의적인 이름: 기기 셸 명령이 되면 안 된다
    (d / "resources/AndroidManifest.xml").write_text(MANIFEST.replace('<activity android:name=".Hidden"', '<activity android:name=".E;reboot" android:exported="true"/><activity android:name=".Hidden"'), encoding="utf-8")
    (d / "sources/com/x/app/Link.java").write_text(LINK, encoding="utf-8")
    (d / "sources/com/x/app/Prov.java").write_text(PROV, encoding="utf-8")
    S.build(d)
    return d


def go(dest, dev, **kw):
    r = D.execute(dest, dev, log=lambda *_: None, wait=0.3, **kw)
    return r, {(x["kind"], x["status"]) for x in r["results"]}


def main():
    with tempfile.TemporaryDirectory() as td:
        dest = app(Path(td) / "a")
        _, plan = D.write_plan(dest)
        kinds = {p["kind"] for p in plan}
        assert {"deeplink", "activity", "provider", "provider-sql", "provider-path", "service", "storage", "net"} <= kinds, kinds
        assert not any("Hidden" in p["target"] or "Guarded" in p["target"] and p["perm"] != "strong" for p in plan)
        assert any(p["target"] == "content://com.x.app.p/users/1" for p in plan)
        evil = next(p for p in plan if "reboot" in p["cmd"])
        assert shlex.split(evil["cmd"])[4] == "com.x.app/com.x.app.E;reboot"      # 한 낱말로 묶여 있다

        dev = Fake()
        r, got = go(dest, dev, net=True)
        by = lambda k: [x for x in r["results"] if x["kind"] == k]
        dl = [x for x in by("deeplink") if x["status"] == D.OK]
        assert dl and "Bridge" in dl[0]["evidence"] and "authorization" in dl[0]["evidence"] and dl[0]["severity"] == "높음", by("deeplink")
        for k in ("provider", "provider-sql", "provider-path", "crash", "flags", "storage", "logcat"):
            assert (k, D.OK) in got, (k, by(k))
        assert (("service", D.SKIP) in got) and not any(c.startswith(("am broadcast", "am start-service")) for c in dev.cmds)
        assert any("인증서로" in x["evidence"] and "pay.x.com" in x["evidence"] for x in by("net")), by("net")
        assert any("평문 HTTP" in x["evidence"] and "cookie" in x["evidence"] for x in by("net"))
        assert dev.proxy == "10.0.0.1:8", dev.proxy                               # 프록시를 원래 값으로 되돌렸다
        dump = (dest / "APP_DYNAMIC.json").read_text(encoding="utf-8")
        assert JWT not in dump and "hunter22x" not in dump                        # 비밀값은 가려서 적는다
        assert (dest / "dynamic/screens").exists()

        r, got = go(dest, Fake("browser", verify=True), net=True)
        assert ("deeplink", D.OK) not in got and ("deeplink", D.HUMAN) in got
        assert not any("인증서로" in x["evidence"] and x["status"] == D.OK for x in r["results"]) and ("net", D.BLOCKED) in got

        r, got = go(dest, Fake("denied"), active=True)
        assert not {k for k, s in got if s == D.OK} & {"deeplink", "activity", "provider", "provider-sql", "provider-path", "service"}, got

        class Broken(Fake):                                                       # 통신 점검이 도중에 깨져도 프록시는 되돌린다
            def launch(self):
                raise OSError("끊김")
        dev = Broken()
        go(dest, dev, net=True)
        assert dev.proxy == "10.0.0.1:8"
    assert D.find_secrets("password hint: enter\n<string name=\"password_hint\">Enter your password</string>\npassword=null") == []
    assert D.find_secrets("x qa-user-01 y", ["qa-user-01"])[0][0] == "시험 계정 값"
    print("OK appdyn (계획·웹뷰 접속 확인·프로바이더·앱 죽음·저장소·로그·인증서 검증·프록시 복구·거부 처리·따옴표)")


if __name__ == "__main__":
    main()
