"""대시보드 밖에서 스킬로 한 AI 분석이 대시보드에 저절로 나타나는가 (analyzer/review/sessions.py)

  python tests/ai_sessions_test.py
"""
import json
import os
import subprocess
import sys
import tmpdir
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HOME = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HOME))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

JS = """const express = require('express'); const app = express(); const db = require('./db');
app.get('/item', (req, res) => { db.query("SELECT * FROM t WHERE id = '" + req.query.id + "'", (e, r) => res.json(r)); });
app.get('/run', (req, res) => { require('child_process').exec('ping ' + req.query.h); });
app.get('/ok', (req, res) => { res.json({ok: 1}); });
"""


def main() -> int:
    bad = 0

    def ok(name, cond, info=""):
        nonlocal bad
        bad += not cond
        print(("ok   " if cond else "FAIL ") + name + ("" if cond else f" — {info}"))
    td = tmpdir.make("ca_ai_")
    os.environ["CA_HISTORY_DIR"] = str(td / "hist")
    os.environ.pop("CA_NO_HISTORY", None)
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    from analyzer import server
    from analyzer.review import plain, sessions as S, store as RV
    src = td / "소스" / "shop"
    src.mkdir(parents=True)
    (src / "package.json").write_text('{"dependencies":{"express":"4"}}', encoding="utf-8")
    (src / "app.js").write_text(JS, encoding="utf-8")
    (src / ".git").mkdir()
    (td / "밖.txt").write_text("비밀", encoding="utf-8")
    out = td / "cliout"

    def run(*a, inp=None):
        return subprocess.run([sys.executable, *a], cwd=HOME, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", input=inp)
    p = run("cli.py", "analyze", str(src.parent), "--out", str(out), "--workers", "1")
    ok("명령줄 분석", p.returncode == 0, p.stderr[-500:])
    cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    k1 = next(c["key"] for c in cands if c["cat"] == "SQLI")
    k2 = next(c["key"] for c in cands if c["cat"] == "CMDI")
    pack = td / "pack"
    p = run("skills/review_pack.py", str(src.parent), "--analysis", str(out), "--out", str(pack))
    ok("팩을 만들면 등록된다", "AI 분석 기록" in p.stdout, p.stdout + p.stderr[-500:])
    ix = json.loads((pack / "index.json").read_text(encoding="utf-8"))

    dash = td / "dash"
    RV.set_dir(dash / "review")
    st = server.Handler.state = server.State(dash, 1)
    server.Handler.token = "t0"
    httpd = server.LocalServer(("127.0.0.1", 0), server.Handler)
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    server.Handler.allowed_hosts = {base[7:]}
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    op.open(base + "/?t=t0").read()

    def get(path, /, **q):
        return json.loads(op.open(base + path + ("?" + urllib.parse.urlencode(q) if q else "")).read())
    ls = get("/api/ai/sessions")
    ok("답이 없어도 목록에 있다", len(ls) == 1 and ls[0]["answered"] == 0 and ls[0]["expected"] == len(ix["packets"]), ls)

    pk = {k: next(x["id"] for x in ix["packets"] if k in x["keys"]) for k in (k1, k2)}
    (pack / "answers_01.json").write_text('{"model": "test-haiku", "packets": [', encoding="utf-8")
    ls = get("/api/ai/sessions")
    ok("쓰다 만 답은 오류로 알리고 넘어간다", ls[0]["errors"] and ls[0]["answered"] == 0, ls)
    (pack / "answers_01.json").write_text("```json\n" + json.dumps({"model": "test-haiku", "packets": [
        {"packet": pk[k1], "verdict": "TP", "keys": [k1, k2], "finding": {"file": "shop/app.js", "line": 2, "category": "SQLI", "input": "' OR 1=1", "why": "그대로 붙는다"}},
        {"packet": "P999", "verdict": "FINDING", "finding": {"file": "shop/app.js", "line": 4, "category": "AUTHZ", "why": "아무나 부른다"}},
        {"packet": "P998", "verdict": "FINDING", "finding": {"file": "../밖.txt", "line": 1, "category": "PATH", "why": "x"}}]}, ensure_ascii=False) + "\n```", encoding="utf-8")
    ls = get("/api/ai/sessions")
    ok("분석을 불러오기 전에도 보인다", ls[0]["answered"] == 3 and ls[0]["model"] == "test-haiku" and ls[0]["counts"] == {"CONFIRMED": 1, "LIKELY": 2}, ls)
    d = get("/api/ai/session", id=ls[0]["id"])
    codes = {x["file"]: x.get("code") for x in d["items"]}
    ok("소스 폴더 밖 파일은 열지 않는다", codes["../밖.txt"] is None and codes["shop/app.js"], codes)

    rid = json.loads((out / "run.json").read_text(encoding="utf-8"))["run_id"]
    st.load(rid)
    v0 = get("/api/version")
    cur = RV.verdicts()
    ok("불러오면 후보에 판정이 붙는다", cur[k1]["current"]["verdict"] == "CONFIRMED" and cur[k1]["current"]["source"] == "skill", cur.get(k1))
    ai = [c for c in st.candidates if c.get("origin") == "ai"]
    ok("다른 유형의 후보에는 붙이지 않는다", k2 not in cur, cur.get(k2))
    ok("새로 찾은 것이 검토 대상에 더해진다", len(ai) == 1 and ai[0]["line"] == 4, ai)
    y = next(i for i in get("/api/ai/session", id=ls[0]["id"])["items"] if i["key"] == k1)
    ok("AI 가 요청을 안 적으면 분석기가 만든 것을 보여 준다", y.get("request", "").startswith("GET /item?id=") and y["access"]["found"] is False, y)
    n = len(RV._read("verdicts.jsonl"))
    st._ai_synced = None
    get("/api/version")
    ok("다시 읽어도 겹쳐 쌓이지 않는다", len(RV._read("verdicts.jsonl")) == n)

    RV.add_verdict(k2, "CONFIRMED", "사람이 확인", "manual", "사람")
    (pack / "answers_02.json").write_text(json.dumps({"packets": [{"packet": pk[k2], "verdict": "FP", "keys": [k2], "steps": {"1": "막힘"}}]}), encoding="utf-8")
    v1 = get("/api/version")
    ok("새 답이 생기면 화면이 알아챈다", v1["ai"] != v0["ai"], (v0, v1))
    ok("사람의 판정은 AI 답으로 바뀌지 않는다", RV.verdicts()[k2]["current"]["source"] == "manual")

    res = json.dumps([{"verdict": "FINDING", "file": "shop/app.js", "line": 3, "category": "CMDI", "title": "ping 명령", "reason": "주소가 셸로 간다", "input": "; id",
                       "summary": "주소 칸에 명령을 이어 적으면 서버에서 그 명령이 실행됩니다.", "locations": ["shop/app.js:3 셸로 넘기는 곳"], "access": {"menu": "도구 > 연결 확인"},
                       "request": "GET /run?h=1 HTTP/1.1\nHost: {{HOST}}"},
                      {"verdict": "OK", "file": "shop/app.js", "line": 4, "reason": "고정된 응답"}], ensure_ascii=False)
    p = run("skills/save_review.py", "-", "--src", str(src.parent), "--model", "m1", "--name", "직접 본 것", inp=res)
    ls = get("/api/ai/sessions")
    dr = next((x for x in ls if x["kind"] == "direct"), None)
    ok("팩 없이 분석한 결과도 남는다", p.returncode == 0 and dr and dr["name"] == "직접 본 것" and dr["counts"] == {"LIKELY": 1, "FALSE_POSITIVE": 1}, p.stdout + p.stderr)
    x = next(i for i in get("/api/ai/session", id=dr["id"])["items"] if i["verdict"] == "LIKELY")
    ok("요약 · 위치 · 길 · 요청이 따로 남는다", x["summary"].startswith("주소 칸") and x["locations"][0]["line"] == 3 and x["locations"][0]["repo"] == "shop"
       and x["access"]["menu"] == "도구 > 연결 확인" and x["request"].startswith("GET /run"), x)
    for why, q in (("요약 없음", {}), ("요약에 코드 위치", {"summary": "app.js:3 에서 실행됩니다"}), ("요청이 아님", {"summary": "실행됩니다", "request": "주소에 넣는다"})):
        p = run("skills/save_review.py", "-", "--src", str(src.parent), inp=json.dumps([{"verdict": "FINDING", "file": "shop/app.js", "line": 3, "reason": "x", **q}]))
        ok("고칠 점을 알려 주고 저장하지 않는다: " + why, p.returncode == 2 and "저장하지 않았다" in p.stdout, p.stdout + p.stderr)
    ok("요약에 섞인 위치를 걷어 낸다", plain.tidy("값을 바꾸면 (src/a.java:12) 다른 주문이 보입니다. 42행 참고") == "값을 바꾸면 다른 주문이 보입니다. 해당 코드 참고",
       plain.tidy("값을 바꾸면 (src/a.java:12) 다른 주문이 보입니다. 42행 참고"))
    get("/api/version")
    h = RV.verdicts()[k2]
    ok("이미 있는 후보와 같은 자리면 새 후보를 만들지 않는다", len([c for c in st.candidates if c.get("origin") == "ai"]) == 1 and h["current"]["source"] == "manual")
    run("skills/save_review.py", "-", "--session", dr["id"], inp=res[:-1] + ', {"verdict": "UNSURE", "file": "a"}]')
    ok("같은 기록에 이어서 더한다", next(x for x in get("/api/ai/sessions") if x["id"] == dr["id"])["answered"] == 5)
    ok("모르는 판정은 거절한다", run("skills/save_review.py", "-", "--src", str(src.parent), inp='[{"verdict":"몰라"}]').returncode == 2)
    ok("이상한 id 는 거절한다", S.detail(st, "../x") is None)
    RV.import_jsonl(json.dumps({"key": k1, "verdict": "FALSE_POSITIVE", "by": "다른 AI"}))
    ok("파일로 받은 판정도 같은 목록에 있다", any(x["kind"] == "import" for x in get("/api/ai/sessions")))
    env["CA_NO_HISTORY"] = "1"
    ok("기록 끄기", "기록하지 않았다" in run("skills/save_review.py", "-", "--src", str(src.parent), inp=res).stdout)
    httpd.shutdown()
    print("실패", bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
