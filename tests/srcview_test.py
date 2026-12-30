"""'소스' 메뉴(analyzer/srcview.py): 폴더 전체 보기 · 전체 검색 · 정의로 이동 · 사용처 · 원래 이름 · 폴더 밖 차단, 그리고 서버 주소."""
import json, os, sys, threading, urllib.error, urllib.parse, urllib.request
from pathlib import Path

import tmpdir
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FILES = {
    "app/src/com/a/Login.java": '''package com.a;
public class Login {
    public void onClick(String pw) {
        C0042b.m7check(pw);
    }
}
''',
    "app/src/com/a/C0042b.java": '''package com.a;
/* JADX INFO: renamed from: com.a.b, reason: from Kotlin metadata */
@Deprecated
public class C0042b {
    /* JADX INFO: renamed from: c */
    public static boolean m7check(String v) {
        return v.equals("x");
    }
}
''',
    "app/vendor/java/lib/Util.java": "package lib;\npublic class Util { void helper() {} }\n",
    "app/res/strings.xml": "<resources><string name=\"key\">API_KEY_HERE</string></resources>\n",
}
# 푼 앱: 이름이 지워진 패키지는 폴더 대신 클래스만 모아 보여 준다. new 는 모르는 이름을 적어 둔 것, old 는 적지 않던 때 푼 것
APPS = {
    "new": ('{"deobfuscated": true, "names_clues": {"unnamed": ["a1", "ca", "com.shop.d", "x", "me"]}}', ["a1/C0001a", "p001ca/b/AuthHelper", "com/shop/d/Pay", "com/shop/ui/Main", "kr/co/K", "zz/Known", "me/maker/bar/Bar"]),
    "old": ('{"deobfuscated": true}', ["a1/C0001a", "p001ca/AuthHelper", "x/y/z/Deep", "com/shop/d/Pay", "kr/co/bank/K", "kr/C0002b"]),
    "plain": ('{}', ["a1/One", "com/shop/Two"]),
}


def main():
    with tmpdir.folder() as td:
        td = Path(td).resolve()
        os.environ["CA_NO_HISTORY"] = "1"
        src = td / "src"
        for n, t in FILES.items():
            (src / n).parent.mkdir(parents=True, exist_ok=True)
            (src / n).write_text(t, encoding="utf-8")
        (src / "app/kr.txt").write_bytes("한글 설명".encode("cp949"))
        (src / "app/lib.so").write_bytes(b"\x7fELF\0\0API_KEY_HERE")
        (td / "secret.txt").write_text("밖의 파일", encoding="utf-8")
        for n, (info, files) in APPS.items():
            for f in files:
                (src / n / "sources" / f).parent.mkdir(parents=True, exist_ok=True)
                (src / n / "sources" / (f + ".java")).write_text(f"class {f.rsplit('/', 1)[-1]} {{}}\n", encoding="utf-8")
            (src / n / "APP_UNPACK.json").write_text(info, encoding="utf-8")
            (src / n / "sources/empty/inner").mkdir(parents=True)
        (src / "new/vendor/java/_obf/x").mkdir(parents=True)
        (src / "new/vendor/java/_obf/x/C0002b.java").write_text("class C0002b {}\n", encoding="utf-8")
        from analyzer import server
        out = td / "out"
        out.mkdir()
        server.RV.set_dir(out / "review")
        st = server.Handler.state = server.State(out, 1)
        st.analyze(src, "t", None)
        server.Handler.token = "t0"
        httpd = server.LocalServer(("127.0.0.1", 0), server.Handler)
        port = httpd.server_address[1]
        server.Handler.allowed_hosts = {f"127.0.0.1:{port}"}
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        base = f"http://127.0.0.1:{port}"
        try:
            urllib.request.urlopen(base + "/api/src/tree?path=")
            raise AssertionError("인증 없이 열림")
        except urllib.error.HTTPError as e:
            assert e.code in (401, 403), e.code
        page = op.open(base + "/?t=t0").read().decode("utf-8")
        assert 'id="v-code"' in page

        def get(what, **q):
            return json.loads(op.open(base + "/api/src/" + what + "?" + urllib.parse.urlencode(q)).read())

        t = get("tree", path="app")
        assert {x["name"] for x in t["dirs"]} == {"src", "vendor", "res"} and {x["name"] for x in t["files"]} == {"kr.txt", "lib.so"}, t
        for n, dirs, loose in (("new/sources", ["com", "kr", "me", "zz"], ["p001ca/b/AuthHelper.java", "a1/C0001a.java"]), ("new/sources/com/shop", ["ui"], ["d/Pay.java"]),
                               ("new/vendor/java/_obf", [], ["x/C0002b.java"]), ("old/sources", ["com", "kr"], ["p001ca/AuthHelper.java", "x/y/z/Deep.java", "a1/C0001a.java"]),
                               ("old/sources/com/shop", ["d"], None), ("plain/sources", ["a1", "com"], None)):
            t = get("tree", path=n)
            assert [x["name"] for x in t["dirs"]] == dirs and ("loose" in t) == (loose is not None), (n, t)      # 빈 폴더(empty/inner)는 어디에서도 보이지 않는다
            assert loose is None or [x["path"] for x in t["loose"]["files"]] == loose and t["loose"]["more"] == 0, (n, t["loose"])
        assert get("tree", path="new/sources")["loose"]["packs"] == 2 and get("file", path="new/sources/p001ca/b/AuthHelper.java")["lines"][0] == "class AuthHelper {}"
        login, b = "app/src/com/a/Login.java", "app/src/com/a/C0042b.java"
        f = get("file", path=b)
        assert f["renamed"] == {"4": "com.a.b", "6": "c"} and f["repo"] and f["repo"] + "/" + f["file"] == b, f
        assert [x["line"] for x in f["functions"]] == [6] and f["functions"][0]["callers"] == 1, f["functions"]
        assert get("file", path="app/kr.txt")["lines"] == ["한글 설명"] and get("file", path="app/lib.so")["binary"]
        d = get("def", name="m7check", path=login, line=4)
        assert d["how"] == "graph" and (d["rows"][0]["path"], d["rows"][0]["line"]) == (b, 6), d
        assert get("def", name="C0042b", path=login, line=99)["rows"][0] == {"id": None, "label": "C0042b", "path": b, "line": 4}
        assert get("def", name="Util", path=login, line=4)["rows"][0]["path"].endswith("lib/Util.java"), "분석에서 뺀 라이브러리도 열린다"
        r = get("refs", name="m7check", path=b, line=6)
        assert [(x["path"], x["line"]) for x in r["calls"]] == [(login, 4)] and len(r["text"]["rows"]) == 2, r
        assert [x["path"] for x in get("grep", q="api_key")["rows"]] == ["app/res/strings.xml"]
        assert get("grep", q="api_key", case="1")["rows"] == [] and get("grep", q="m7che", word="1")["rows"] == []
        assert get("grep", q="renamed from: com.a.b", under=".xml")["rows"] == []
        assert get("find", q="login jav") == [login]
        for bad in ("../secret.txt", "app/../../secret.txt", "..\\secret.txt", str(td / "secret.txt"), "app/none.java"):
            try:
                get("file", path=bad)
                raise AssertionError("열리면 안 됨: " + bad)
            except urllib.error.HTTPError as e:
                assert e.code == 404
        httpd.shutdown()
    print("OK srcview (트리 · 이름이 지워진 패키지와 빈 폴더 · 검색 · 정의 · 사용처 · 원래 이름 · 폴더 밖 차단)")


if __name__ == "__main__":
    main()
