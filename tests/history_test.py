"""명령줄로 돌린 작업이 (결과 폴더가 어디든) 대시보드 '지난 분석' 에 보이고 불러와지는가 (analyzer/history.py)."""
import json, os, re, shutil, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

import tmpdir
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def cli(*a, env=None):
    return subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), *map(str, a)], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8", **(env or {})})


def main():
    with tmpdir.folder() as td:
        td = Path(td).resolve()
        os.environ["CA_HISTORY_DIR"] = str(td / "hist")
        from analyzer import db as DBM, history, server
        src = td / "앱묶음" / "grp" / "svc"
        src.mkdir(parents=True)
        (src / "app.py").write_text("from flask import Flask, request\nimport os\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n"
                                    "    os.system(request.args['c'])\n    return 'ok'\n", encoding="utf-8")
        root, a, b = td / "앱묶음", td / "out_a", td / "out_b"
        r = cli("analyze", root, "--out", a, "--workers", "1")
        assert r.returncode == 0, r.stdout[-800:] + r.stderr[-800:]
        assert cli("analyze", root, "--out", a, "--workers", "1").returncode == 0                # 같은 폴더로 한 번 더 → 앞 회차는 덮어써짐
        assert cli("analyze", td / "없는폴더", "--out", td / "out_c", "--workers", "1").returncode != 0
        (td / "bad.apk").write_bytes(b"not an apk")
        assert cli("app", td / "bad.apk", "--out", td / "out_d").returncode != 0
        assert cli("analyze", root, "--out", td / "out_e", "--workers", "1", env={"CA_NO_HISTORY": "1"}).returncode == 0
        # 강제 종료된 작업: 프로세스가 없으면 '실행 중' 이 아니라 '중단됨'
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        rec = {"id": "cli-dead", "kind": "app", "out": str(td / "out_f"), "root": str(root), "created": time.time(), "pid": p.pid, "status": "running", "analyzed": True}
        (td / "hist" / "cli-dead.json").write_text(json.dumps(rec), encoding="utf-8")
        (td / "hist" / "깨진기록.json").write_text("{", encoding="utf-8")
        live = {**rec, "id": "cli-live", "pid": os.getpid()}
        (td / "hist" / "cli-live.json").write_text(json.dumps(live), encoding="utf-8")
        (td / "hist" / "cli-reused.json").write_text(json.dumps({**live, "id": "cli-reused", "created": 1000.0}), encoding="utf-8")
        if os.name == "nt":
            assert history.find("cli-reused")["state"] == "stopped", "번호가 다시 쓰인 프로세스"

        # 다른 결과 폴더(out_b)로 연 대시보드
        b.mkdir()
        server.RV.set_dir(b / "review")
        st = server.Handler.state = server.State(b, 1)
        server.Handler.token = "t0"
        httpd = server.LocalServer(("127.0.0.1", 0), server.Handler)
        port = httpd.server_address[1]
        server.Handler.allowed_hosts = {f"127.0.0.1:{port}"}
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{port}"
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        op.open(base + "/?t=t0").read()

        def get(path):
            return op.open(base + path).read().decode("utf-8")

        def post(path, body):
            return op.open(urllib.request.Request(base + path, json.dumps(body).encode(), {"X-CPA": "1", "Content-Type": "application/json"})).read()

        runs = {x["id"]: x for x in json.loads(get("/api/runs"))}
        done = [x for x in runs.values() if x["out"] == str(a)]
        assert sorted(x["state"] for x in done) == ["done", "overwritten"], done
        assert all(x["summary"]["candidates"] for x in done), "덮어써진 회차도 건수는 남는다"
        assert [x["state"] for x in runs.values() if x["out"] == str(td / "out_c")] == ["failed"]
        bad = [x for x in runs.values() if x["out"] == str(td / "out_d")]
        assert bad and bad[0]["state"] == "failed" and bad[0]["kind"] == "app" and "bad" in bad[0]["id"], bad
        assert not [x for x in runs.values() if x["out"] == str(td / "out_e")], "CA_NO_HISTORY"
        assert runs["cli-dead"]["state"] == "stopped" and runs["cli-live"]["state"] == "running"
        ok = next(x for x in done if x["state"] == "done")
        old = next(x for x in done if x["state"] == "overwritten")
        q = urllib.parse.quote(ok["id"])
        assert ok["has_report"] and "<html" in get(f"/runs/{q}/report.html")[:500].lower()
        assert "[analyze]" in get(f"/runs/{q}/run.log")
        for bad_id in (old["id"], "../out_a", "cli-dead"):
            try:
                post("/api/load", {"id": bad_id})
                raise AssertionError("불러오면 안 됨: " + bad_id)
            except urllib.error.HTTPError as e:
                assert e.code == 404
        for up in ("/runs/%2e%2e%2fout_a/run.log", "/runs/..%5cout_a/report.html"):
            try:
                get(up)
                raise AssertionError("회차 폴더 밖을 읽음: " + up)
            except urllib.error.HTTPError as e:
                assert e.code in (404, 409)
        post("/api/load", {"id": ok["id"]})
        for _ in range(200):
            if st.job["status"] != "running":
                break
            time.sleep(0.1)
        assert st.job["status"] == "done" and st.run_id == ok["id"] and st.candidates, st.job
        assert len(st.candidates) == ok["summary"]["candidates"], (len(st.candidates), ok["summary"]["candidates"])

        # 대시보드에서 돌린 것도 같은 기록에 남고, 목록에 두 번 나오지 않는다
        st.analyze(root, "화면", None)
        ids = [x["id"] for x in st.list_runs()]
        assert len(ids) == len(set(ids)) and st.run_id in ids and history.find(st.run_id)["state"] == "done"

        # 이 기능이 생기기 전 결과 폴더(run_id 없음): 그 폴더로 대시보드를 열면 보인다
        meta = json.loads((a / "run.json").read_text(encoding="utf-8"))
        meta.pop("run_id"), meta.pop("created")
        (a / "run.json").write_text(json.dumps(meta), encoding="utf-8")
        flat = history.flat_run(a)
        assert flat and re.fullmatch(r"cli-\d{8}-\d{6}", flat["id"]) and server.State(a, 1).run_path(flat["id"]) == a

        # 임시 폴더 결과는 기본값에서는 남기지 않는다 (테스트가 사용자 기록을 어지럽히지 않게)
        del os.environ["CA_HISTORY_DIR"]
        assert history.start("app", td / "x", root) is None
        httpd.shutdown()
        httpd.server_close()

        # 다른 분석을 열면 앞 분석의 파일은 놓아준다 (윈도우에서는 열려 있으면 그 결과 폴더를 지울 수 없다)
        DBM.open_db(a / "analyzer.db"), DBM.open_db(b / "analyzer.db")
        shutil.rmtree(a)
        DBM.close_db()
    print("OK history (명령줄 작업이 대시보드에 보임 · 불러오기 · 로그 · 실패/중단/덮어씀 표시)")


if __name__ == "__main__":
    main()
