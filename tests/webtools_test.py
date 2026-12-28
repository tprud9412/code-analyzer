"""대시보드에서 돌리는 명령줄 기능 (analyzer/webtools.py): 실행 · 중지 · 결과 보기 · 입력 확인"""
import json
import os
import plistlib
import sys
import tmpdir
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

HOME = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(HOME), str(HOME / "tests")]
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

JS = """const express = require('express'); const app = express(); const db = require('./db');
app.get('/item', (req, res) => { db.query("SELECT * FROM t WHERE id = '" + req.query.id + "'", (e, r) => res.json(r)); });
app.post('/login', (req, res) => { if (users[req.body.id].password === req.body.password) { req.session.user = req.body.id; res.json({ok: 1}); } });
"""
JS2 = JS + "app.get('/run', (req, res) => { require('child_process').exec('ping ' + req.query.h); });\n"


from mock_gitlab import GitLab  # noqa: E402


def main():
    td = tmpdir.make("ca_webtools_")
    os.environ["CA_HISTORY_DIR"] = str(td / "hist")
    os.environ.pop("CA_NO_HISTORY", None)
    os.environ.pop("GITLAB_TOKEN", None)
    from analyzer import history, server, webtools as WT
    from analyzer.review import store as RV
    src = td / "소스 폴더" / "shop"
    src.mkdir(parents=True)
    (src / "package.json").write_text('{"dependencies":{"express":"4"}}', encoding="utf-8")
    (src / "app.js").write_text(JS, encoding="utf-8")
    (src / ".git").mkdir()
    out = td / "out"
    RV.set_dir(out / "review")
    st = server.Handler.state = server.State(out, 1)
    server.Handler.token = "t0"
    httpd = server.LocalServer(("127.0.0.1", 0), server.Handler)
    server.Handler.allowed_hosts = {f"127.0.0.1:{httpd.server_address[1]}"}
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    op.open(base + "/?t=t0").read()

    def raw(path, data=None, headers=None):
        try:
            with op.open(urllib.request.Request(base + path, data, {"X-CPA": "1", **(headers or {})})) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def get(path, /, **q):
        c, b = raw(path + ("?" + urllib.parse.urlencode(q) if q else ""))
        return c, json.loads(b)

    def post(path, /, **body):
        c, b = raw(path, json.dumps(body).encode())
        return c, json.loads(b)

    def wait(sec=120):
        t = time.time()
        while st.job["status"] == "running":
            assert time.time() - t < sec, "작업이 끝나지 않음: " + "".join(st.job["log"])[-800:]
            time.sleep(0.05)
        return st.job

    # ---- 레포 하나를 골라도 분석된다 + 옵션(별칭 파일)이 회차에 남는다
    al = td / "aliases.yml"
    al.write_text("shop-svc: shop\n", encoding="utf-8")
    c, r = post("/api/analyze", root=str(src), name="1차", aliases=str(al), workers=1)
    assert c == 200, r
    j = wait()
    assert j["status"] == "done", "".join(j["log"])[-800:]
    first = st.run_id
    assert st.aliases == str(al) and st.candidates and st.only == "^shop$"
    from analyzer.code import run as run_mod
    assert run_mod.ALIAS_EXTRA == [] and st.workers == 1, "한 번 쓴 옵션이 다음 분석에 남지 않는다"

    # ---- 이전 회차와 비교
    (src / "app.js").write_text(JS2, encoding="utf-8")
    c, r = post("/api/analyze", root=str(src), name="2차", baseline=first)
    assert c == 200, r
    j = wait()
    assert j["status"] == "done" and j["baseline"] == first, "".join(j["log"])[-800:]
    second = st.run_id
    c, b = raw(f"/runs/{urllib.parse.quote(second)}/delta/new_candidates.json")
    assert c == 200 and any(x["cat"] == "CMDI" for x in json.loads(b)), b[:300]
    runs = {x["id"]: x for x in get("/api/runs")[1]}
    assert len(runs) == 2 and runs[first]["name"] == "1차" and runs[first]["kind"] == "dashboard"

    def tool(**b):
        c, r = post("/api/tools/run", **b)
        assert c == 200, (b, r)
        j = wait()
        return r["id"], j

    def files(tid):
        return [f["name"] for f in get("/api/tools/job", id=tid)[1]["files"]]

    tid, j = tool(tool="diff", base=first, current=second)
    assert j["status"] == "done" and j["tool_id"] == tid and {"new.csv", "new.sarif", "delta.json"} <= set(files(tid)), "".join(j["log"])[-800:]
    c, p = get("/api/tools/preview", id=tid, name="new_candidates.json")
    assert p["kind"] == "table" and any(x["cat"] == "CMDI" for x in p["rows"])
    c, b = raw(f"/tools/{tid}/all.zip")
    assert c == 200 and b[:2] == b"PK"

    # ---- 결과를 둘 폴더를 따로 정해도 목록 · 미리보기 · 내려받기가 된다. 그 폴더에 원래 있던 파일은 결과로 보지 않는다
    own = td / "내 결과"
    own.mkdir()
    (own / "예전.csv").write_text("a\n", encoding="utf-8")
    os.utime(own / "예전.csv", (1, 1))
    did, j = tool(tool="diff", base=first, current=second, out=str(own))
    assert (own / "new.csv").exists() and "new.csv" in files(did) and "예전.csv" not in files(did) and get("/api/tools/job", id=did)[1]["path"] == str(own.resolve())
    assert raw(f"/tools/{did}/new.csv")[0] == 200 and raw(f"/tools/{did}/" + urllib.parse.quote("예전.csv"))[0] == 404
    tid, j = tool(tool="trace", root=str(src.parent), loc="shop/app.js:2", workers=1)
    assert j["status"] == "done" and get("/api/tools/preview", id=tid, name="result.txt")[1]["text"].startswith("[trace] shop/app.js:2"), "".join(j["log"])[-800:]
    c, r = post("/api/analyze", root=str(src), name="다른 폴더에", out=str(td / "own_run"), workers=1)
    assert c == 200 and wait()["status"] == "done" and (td / "own_run" / "candidates.json").exists(), "".join(st.job["log"])[-800:]
    row = next(x for x in get("/api/runs")[1] if x["name"] == "다른 폴더에")
    assert row["loadable"] and row["out"] == str((td / "own_run").resolve()) and st.run_id == row["id"]
    assert post("/api/load", id=second)[0] == 200 and wait()["status"] == "done" and st.run_id == second
    assert post("/api/analyze", root=str(src), out=str(al))[0] == 400, "파일을 폴더로 고름"
    tid = did

    # ---- 결과 폴더 밖은 읽지 못한다
    for bad in (f"/tools/{tid}/..%2f..%2freview", f"/tools/..%2f{tid}/new.csv", f"/tools/{tid}/job.json", "/tools/%2e%2e/new.csv"):
        assert raw(bad)[0] in (404, 409), bad
    assert get("/api/tools/preview", id=tid, name="../diff/new.csv")[0] == 404 and get("/api/tools/job", id="../runs")[0] == 404

    # ---- 점검 스크립트 · AI 자료: 명령줄과 같은 결과
    assert get("/api/tools/repos", run=second)[1] == ["shop"]
    for kind, want in (("find_sinks", "result.json"), ("find_validators", "result.json"), ("find_memory", "result.json"),
                       ("feature_pack", "index.json"), ("review_pack", "00_GUIDE.md"), ("inventory", "inventory.csv"), ("gateway", "routes.csv")):
        tid, j = tool(tool=kind, run=second, repo="shop", root=str(src.parent))
        assert j["status"] == "done" and want in files(tid), (kind, "".join(j["log"])[-800:])
        if want == "result.json":
            assert get("/api/tools/preview", id=tid, name=want)[1]["kind"] == "table", kind
    assert "ssrf" in post("/api/tools/search", by="", q="IPv6 사설 대역")[1]["text"]
    assert len(post("/api/tools/search", by="", q="ssrf", top=3)[1]["text"].strip().splitlines()) == 3 and "##" in post("/api/tools/search", by="", q="ssrf", top=1, show=True)[1]["text"]
    # AI 답 맞춰 보기: 답이 아직 없으면 할 일을 알려 준다 · 팩 없이 분석한 결과 넣기
    pack = td / "팩"
    tid, j = tool(tool="review_pack", run=second, repo="shop", out=str(pack), without=["B0"], max_lines=60)
    assert (pack / "index.json").exists() and "00_GUIDE.md" in files(tid), "".join(j["log"])[-800:]
    tid, j = tool(tool="cross_check", pack=str(pack))
    assert "batch_01.md" in get("/api/tools/preview", id=tid, name="result.txt")[1]["text"], (j["status"], "".join(j["log"])[-500:])
    found = td / "결과.json"
    found.write_text(json.dumps([{"verdict": "OK", "file": "app.js", "line": 1, "title": "문제없음", "why": "고정된 값"}], ensure_ascii=False), encoding="utf-8")
    tid, j = tool(tool="save_review", file=str(found), folder=str(src), name="직접 본 것")
    assert j["status"] == "done" and any("직접 본 것" in json.dumps(x, ensure_ascii=False) for x in get("/api/ai/sessions")[1]), "".join(j["log"])[-500:]
    assert post("/api/trace", loc="shop/app.js:2")[1]["result"] and post("/api/trace", loc="없는/곳.js:2")[0] == 400

    # ---- 앱 파일: 올리기 → 풀고 분석 → 바로 열림
    ipa = td / "x.ipa"
    with zipfile.ZipFile(ipa, "w") as z:
        z.writestr("Payload/My.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.x.my", "CFBundleExecutable": "My"}))
        z.writestr("Payload/My.app/main.js", JS)
    c, b = raw("/api/upload?name=" + urllib.parse.quote("..\\..\\내 앱.ipa"), ipa.read_bytes())
    up = Path(json.loads(b)["path"])
    assert c == 200 and up.parent == out / "uploads" and up.read_bytes() == ipa.read_bytes(), b
    assert raw("/api/upload?name=a.exe", b"x")[0] == 400 and not list((out / "uploads").glob("*.part"))
    rid, j = tool(tool="app", files=[str(up)], name="내 앱", src=str(td / "푼 소스"))
    assert (td / "푼 소스").is_dir() and any((td / "푼 소스").iterdir()) and not (out / "runs" / rid / "app_src").exists(), "".join(j["log"])[-800:]
    assert j["status"] == "done" and st.run_id == rid, "".join(j["log"])[-1200:]
    # 앱 점검표 화면과 앱 자료: 앱을 분석한 회차에만 있다
    c, apps = get("/api/apps")
    assert c == 200 and len(apps) == 1 and apps[0]["platform"] == "ios" and len(apps[0]["rows"]) > 50, apps
    c, b = raw(f"/runs/{urllib.parse.quote(rid)}/APP_CHECKLIST.md")
    assert c == 200 and "MASWE" in b.decode("utf-8")
    assert post("/api/tools/run", tool="app_pack", run=second)[0] == 400, "앱이 아닌 분석에서는 만들 수 없다"
    tid, k = tool(tool="app_pack", run=rid, kinds=["check"])
    assert k["status"] == "done" and "features_check_01.md" in files(tid), "".join(k["log"])[-800:]
    row = [x for x in get("/api/runs")[1] if x["out"] == str(out / "runs" / rid)]
    assert len(row) == 1 and row[0]["kind"] == "app" and row[0]["id"] == rid, "앱 분석은 목록에 한 번만"
    ls = get("/api/ls", path=str(td), files="app")[1]
    assert [f["name"] for f in ls["files"]] == ["x.ipa"] and get("/api/ls", path=str(td))[1]["files"] == []

    # ---- GitLab: 연결 확인 → 받기 → 받아서 분석. 토큰은 요청에만 쓰이고 어디에도 남지 않는다
    os.environ["NO_PROXY"] = "127.0.0.1"
    secret = "glpat-fake-XYZ123"
    gl = GitLab(td / "gl", secret)
    gl.project("team/shop", {"app.js": JS, "package.json": '{"dependencies":{"express":"4"}}'})
    gl.project("team/sub/pay", {"pay.js": JS2, "package.json": '{"dependencies":{"express":"4"}}'})
    gl.project("team/secret", {"a.js": JS})
    gl.project("team/old", {"old.js": JS}, archived=True)
    gl.no_repo["team/secret"] = 403
    home = gl.start()
    form = {"gitlab": home + "/groups/team", "group": "", "token": secret, "dest": str(td / "받은것")}      # 그룹 화면 주소를 그대로 붙여 넣었다
    c, r = post("/api/gitlab/test", **form)
    assert c == 200 and r["ok"] and r["projects"] == 3, r
    c, r = post("/api/gitlab/test", **{**form, "token": "틀림"})
    assert c == 400 and "글자" in r["error"], r
    c, r = post("/api/gitlab/test", **{**form, "token": "wrong"})
    assert c == 200 and not r["ok"] and "토큰" in r["steps"][-1]["detail"], r
    c, r = post("/api/gitlab/test", **{**form, "gitlab": home + "/groups/none"})
    assert c == 200 and not r["ok"] and "none" in json.dumps(r["steps"]), r

    def projects(url):
        c, b = raw(url)
        assert c == 200, b
        rows = b.decode("utf-8-sig").splitlines()[1:]
        return {x.split(",")[0]: x.split(",")[1] for x in rows}
    tid, j = tool(tool="fetch", **form, report=str(td), workers=2)
    assert "team/shop" in (td / "projects.csv").read_text(encoding="utf-8-sig"), "받은 결과를 고른 곳에도"
    assert j["status"] == "done" and projects(f"/tools/{tid}/projects.csv") == {"team/shop": "새로 받음", "team/sub/pay": "새로 받음", "team/secret": "실패"}, "".join(j["log"])[-800:]
    warn = get("/api/status")[1]["job"]["warn"]
    assert any("team/secret" in w or "1개" in w for w in warn), warn
    # 받아서 분석: 같은 폴더에 원래 있던 다른 레포는 섞지 않고, 뺐다고 알린다
    other = td / "받은것" / "내것"
    (other / ".git").mkdir(parents=True)
    (other / "x.js").write_text(JS, encoding="utf-8")
    gl.commit("team/shop", {"new.js": JS2})
    rid, j = tool(tool="all", **form)
    assert j["status"] == "done" and st.run_id == rid and {r for r, _ in st.files} == {"team/shop", "team/sub/pay"}, "".join(j["log"])[-1500:]
    assert ("team/shop", "new.js") in st.files, "새 커밋까지 받아서 분석한다"
    assert projects(f"/runs/{urllib.parse.quote(rid)}/projects.csv")["team/shop"] == "최신으로 맞춤" and any("내것" in w for w in j["warn"]), j.get("warn")
    assert next(x for x in get("/api/runs")[1] if x["id"] == rid)["has_projects"]
    left = [str(p) for d in (out, td / "hist", td / "받은것") for p in d.rglob("*") if p.is_file() and secret.encode() in p.read_bytes()]
    assert not left and secret not in "".join(j["log"]) and secret not in json.dumps(get("/api/status")[1]), left
    # 하나도 못 받으면 실패로 끝나고 이유가 보인다
    tid, j = tool(tool="all", **{**form, "token": "wrong"})
    assert j["status"] == "failed" and "토큰" in "".join(j["log"]) + j["error"] and st.run_id == rid, (j["status"], j["error"], "".join(j["log"])[-500:])
    gl.stop()

    # ---- 잘못된 입력은 실행하지 않는다
    for b in ({"tool": "rm"}, {"tool": "app", "files": []}, {"tool": "app", "files": [str(src / "app.js")]}, {"tool": "diff", "base": second, "current": second},
              {"tool": "fetch", "gitlab": "--config=x", "group": "g", "token": "t", "dest": "d"}, {"tool": "fetch", "gitlab": "http://x", "group": "g", "dest": "d"},
              {"tool": "find_sinks", "run": second, "repo": "../.."}, {"tool": "inventory", "root": str(td / "없음")}, {"tool": "review_pack", "run": "../x"}):
        assert post("/api/tools/run", **b)[0] == 400, b
    assert post("/api/analyze", root=str(src), only="(")[0] == 400 and post("/api/analyze", root=str(src), aliases=str(td / "no.yml"))[0] == 400
    plan = WT.build(st, "fetch", {"gitlab": "http://h", "group": "--dest=/", "token": "t", "dest": str(td)})
    assert "--group=--dest=" in plan["argv"], "값이 옵션으로 읽히지 않는다"

    # ---- 중지: 자식 프로세스 작업과 이 프로세스 안의 분석
    slow = td / "slow.py"
    slow.write_text("import time\nprint('go', flush=True)\ntime.sleep(60)\n", encoding="utf-8")
    plan = WT.build(st, "inventory", {"root": str(src.parent)})
    plan["argv"] = [sys.executable, str(slow)]
    st.start_job("inventory", WT.run, st, plan, plan_id=plan["id"])
    while "go" not in "".join(st.job["log"]):
        time.sleep(0.05)
    assert post("/api/tools/run", tool="inventory", root=str(src.parent))[0] == 409, "한 번에 하나"
    t = time.time()
    assert post("/api/job/stop")[1]["ok"] and wait(20)["status"] == "stopped" and time.time() - t < 20
    assert get("/api/tools/job", id=plan["id"])[1]["status"] == "stopped"
    orig = st._build_graph

    def stuck(*a):
        while True:
            print(".", end="")
            time.sleep(0.02)
    st._build_graph = stuck
    post("/api/analyze", root=str(src), name="멈출것")
    time.sleep(0.2)
    post("/api/job/stop")
    assert wait(20)["status"] == "stopped"
    st._build_graph = orig
    stopped = next(x for x in get("/api/runs")[1] if x["name"] == "멈출것")
    assert stopped["state"] == "stopped" and stopped["resumable"] and history.find(stopped["id"])["state"] == "stopped"
    c, r = post("/api/analyze", root=str(src), resume_id=stopped["id"])
    assert c == 200 and wait()["status"] == "done" and st.run_id == stopped["id"], "멈춘 분석을 이어서"
    assert post("/api/job/stop")[1]["ok"] is False

    # ---- 화면: 쓰는 요소가 다 있다
    import re
    html = (HOME / "analyzer" / "viewer" / "dashboard.html").read_text(encoding="utf-8")
    ids, js = re.findall(r'\bid="([\w-]+)"', html), html[html.rindex("<script>"):]
    miss = {x for x in re.findall(r'\$\("#([\w-]+)"\)', js) if x not in ids and not x.startswith("t_")}
    assert not miss, miss
    views = {x[2:] for x in ids if x.startswith("v-")}
    assert set(re.findall(r'data-v="(\w+)"', html)) <= views
    httpd.shutdown()
    print("webtools_test OK")


if __name__ == "__main__":
    main()
