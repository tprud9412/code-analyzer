"""대시보드의 AI 작업: 형식을 어기는 모델 · 도중에 다른 분석 불러오기 · 키 오류 · 중지 · 깨진 요청. 가짜 AI 서버만 쓴다"""
import json
import os
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir  # noqa: E402
from llm_test import KEY, TD, Srv, err, ok  # noqa: E402  (설정 파일·이력을 임시 폴더로 돌려 둔다)

from analyzer import server  # noqa: E402
from analyzer.review import store as RV  # noqa: E402

OUT = TD / "out"
JS = """const express = require('express'); const app = express(); const db = require('./db'); const cp = require('child_process');
app.get('/item', (req, res) => { db.query("SELECT * FROM t WHERE id = '" + req.query.id + "'", (e, r) => res.json(r)); });
app.get('/run', (req, res) => { cp.exec('ping ' + req.query.h); });
app.get('/list', (req, res) => { db.query("SELECT * FROM u ORDER BY " + req.query.sort, (e, r) => res.json(r)); });
app.delete('/admin/item/:id', (req, res) => { db.query('DELETE FROM t WHERE id = ?', [req.params.id], () => res.sendStatus(204)); });
"""
LLMS = Srv()


def project(name, js):
    d = TD / name / "app"
    d.mkdir(parents=True)
    (d / "package.json").write_text('{"dependencies":{"express":"4"}}', encoding="utf-8")
    (d / "app.js").write_text(js, encoding="utf-8")
    (d / ".git").mkdir()
    return d


def setup():
    RV.set_dir(OUT / "review")
    st = server.Handler.state = server.State(OUT, 1)
    server.Handler.token = "t0"
    httpd = server.LocalServer(("127.0.0.1", 0), server.Handler)
    server.Handler.allowed_hosts = {f"127.0.0.1:{httpd.server_address[1]}"}
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    op.open(base + "/?t=t0").read()

    def raw(path, data=None):
        try:
            with op.open(urllib.request.Request(base + path, data, {"X-CPA": "1"}), timeout=60) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def call(path, /, **b):
        c, d = raw(path, json.dumps(b).encode() if b or path in POST else None)
        return c, json.loads(d)
    return st, raw, call


POST = ("/api/review/stop", "/api/settings/test", "/api/reanalyze")


def wait(get, sec=40):
    t = time.time()
    while get()["status"] == "running":
        assert time.time() - t < sec, "끝나지 않는 작업: " + "".join(get()["log"])[-600:]
        time.sleep(0.03)
    return get()


def settings(**kw):
    c, r = call("/api/settings", **{"LLM_ENABLED": "true", "LLM_BASE_URL": LLMS.url, "LLM_API_KEY": KEY, "LLM_MODEL": "m1", "LLM_CACHE": "false",
                                    "LLM_CONSENSUS": "false", "LLM_CA_BUNDLE": "", **kw})
    assert c == 200, r


def verdict(**kw):
    return lambda b: ok(calls=[("submit_verdict", json.dumps({"verdict": "FALSE_POSITIVE", "summary": "문제가 없습니다.", "reason": "상수만 들어갑니다", **kw}))])


def keys():
    return [c["key"] for c in st.candidates if c.get("origin") != "ai"]


def job(path="/api/review/run", **b):
    c, r = call(path, **b)
    assert c == 200, r
    return wait(lambda: st.review)


def current(k):
    return RV.verdicts()[k]["current"]


ODD = {"verdict": "confirmed", "confidence": 0.95, "reason": ["첫째", "둘째"], "priority": 1, "duplicate_of": None,
       "evidence": ["app/app.js:2 값을 이어 붙임", {"file": "app/app.js", "line": "2-4", "note": 5}, {"file": "app.js:3"}, 7],
       "corrections": ["엣지 추가", {"op": "add_edge", "src": "a", "dst": "b", "line": "L12"}], "custom_sanitizers": ["clean", {"name": "esc", "cats": "SQLI"}]}


def t_odd_values():
    """작은 모델은 글 대신 숫자·목록을 넣고 줄을 '2-4' 로 적는다: 뜻이 통하면 받아들이고, 그 뒤에도 화면이 열린다"""
    for cons in ("false", "true"):
        settings(LLM_CONSENSUS=cons)
        LLMS.default = verdict(**ODD)
        k = keys()[0]
        rv = job(keys=[k])
        cur = current(k)
        assert rv["done"] == 1 and not rv["failed"], "".join(rv["log"])
        assert cur["verdict"] == "CONFIRMED" and "첫째" in cur["reason"], (cons, cur)
        assert [(e["file"], e["line"]) for e in cur["evidence"]][:3] == [("app.js", 2), ("app.js", 2), ("app.js", 3)], cur["evidence"]
        assert call(f"/api/candidates/{k}")[0] == 200
    assert current(k)["consensus"]["agree"] and any(c["op"] == "add_edge" and c["line"] == 12 for c in RV.corrections())


def t_unknown_verdict():
    """정해진 값이 아닌 판정은 한 번 고쳐 달라고 하고, 그래도 아니면 '판단 보류'"""
    settings()
    LLMS.answers = [verdict(verdict="아마 취약"), verdict(verdict="LIKELY")]
    k = keys()[0]
    assert job(keys=[k])["done"] == 1 and current(k)["verdict"] == "LIKELY"
    LLMS.default = verdict(verdict="아마 취약")
    assert job(keys=[k])["done"] == 1 and current(k)["verdict"] == "UNSURE"


def t_discover_odd():
    settings()
    LLMS.answers = [lambda b: ok(calls=[("report_candidate", json.dumps({
        "type": "injection", "cat": "SQLI", "title": "정렬 값 이어 붙임", "repo": "", "file": "app/app.js", "line": "4-6", "summary": "정렬 값을 바꿔 보낼 수 있습니다.", "reason": "r",
        "evidence": [{"file": "app.js", "line": "12-20", "note": "x"}], "questions": "확인?"}))])]
    LLMS.default = lambda b: ok(calls=[("finish", '{"summary": "끝"}')])
    rv = job("/api/review/discover", repos=["app"])
    got = [c for c in st.candidates if c.get("origin") == "ai"]
    assert rv["found"] == 1 and len(got) == 1 and (got[0]["repo"], got[0]["file"], got[0]["line"]) == ("app", "app.js", 4), got
    c, r = call(f"/api/candidates/{got[0]['key']}")
    assert c == 200 and r["evidence"][0]["line"] == 12 and call("/api/version")[0] == 200, r


def t_pipeline_odd():
    settings(LLM_PARALLEL="2")

    def model(b):
        sysm = b["messages"][0]["content"]
        if "오케스트레이터" in sysm:
            return ok(json.dumps({"summary": 3, "hypotheses": [{"title": "정렬", "priority": "high", "specialist": "없는것", "candidate_keys": "x", "targets": "app.js"}, "글", {"title": ["목록"], "priority": "8/10"}]}))
        if "전문 분석가다" in sysm:
            if any(m["role"] == "tool" for m in b["messages"]):
                return ok(calls=[("finish", '{"summary": "끝"}')])
            return ok(calls=[("report_finding", json.dumps({"cat": "SQLI", "title": "정렬 결합", "repo": "모름", "file": "app/app.js", "line": "4~5", "reason": "r", "evidence": "app.js:4"}))])
        return verdict(**ODD)(b)
    LLMS.default = model
    rv = job("/api/review/pipeline", repos=["app"])
    log = "".join(rv["log"])
    assert rv["done"] == 1 and rv["found"] >= 1 and "실패" not in log, log
    assert any(c["title"] == "정렬 결합" and c["repo"] == "app" and c["line"] == 4 for c in st.candidates), log


def t_other_run_loaded():
    """검증하는 동안 다른 분석을 불러와도, 하던 일은 처음 분석 기준으로 끝까지 한다"""
    settings()
    ks, first = keys()[:3], st.run_id
    gate = threading.Event()

    def slow(b):
        gate.wait(20)
        return verdict(reason="검증함 " + b["messages"][1]["content"][:400])(b)
    LLMS.default = slow
    assert call("/api/review/run", keys=ks)[0] == 200
    while not LLMS.bodies:
        time.sleep(0.01)
    assert call("/api/analyze", root=str(OTHER), name="다른것")[0] == 200
    assert wait(lambda: st.job)["status"] == "done" and st.run_id != first
    gate.set()
    rv = wait(lambda: st.review)
    assert rv["done"] == 3 and rv["failed"] == 0, "".join(rv["log"])
    assert all("app.js" in current(k)["reason"] for k in ks), "처음 분석의 후보를 보고 판정했다"
    # AI 가 다른 프로젝트에서 찾은 후보는 이 분석에 보이지 않는다
    assert not [c for c in st.candidates if c.get("origin") == "ai"], "다른 프로젝트의 AI 후보가 섞임"
    assert call("/api/load", id=first)[0] == 200 and wait(lambda: st.job)["status"] == "done" and [c for c in st.candidates if c.get("origin") == "ai"]


def split(a, b, a2=None, b2=None, judge=None):
    """따로 본 두 의견 a·b, 서로의 근거를 본 뒤 a2·b2, 세 번째 판정. 어느 단계를 몇 번 물었는지 센다"""
    asked = []

    def model(body):
        sysm, user = body["messages"][0]["content"], body["messages"][1]["content"]
        step = "판정" if "'판정 담당'" in sysm else "확인" if "[서로의 근거 확인]" in sysm else "증명" if "'증명 담당'" in sysm else "반증" if "'반증 담당'" in sysm else "한 번"
        mine = {"증명": a, "반증": b, "한 번": b, "판정": judge, "확인": a2 if user.split("너의 의견: ")[-1].startswith(RV.VERDICTS[a[0]]) else b2}[step]
        asked.append(step)
        BODY[step] = user
        return verdict(verdict=mine[0], reason="근거", evidence=[{"repo": "app", "file": "app.js", "line": n, "note": "x"} for n in mine[1]])(body)
    LLMS.default = model
    return asked


BODY = {}


def t_split_then_agree():
    """두 의견이 갈리면 서로의 근거를 확인하고, 그래도 갈리면 세 번째가 정한다. 어떻게 정했는지 남는다"""
    settings(LLM_CONSENSUS="true", LLM_ROUNDS="1")
    k = keys()[0]
    asked = split(("CONFIRMED", (2, 3)), ("FALSE_POSITIVE", (2,)), ("CONFIRMED", (2, 3)), ("CONFIRMED", (2, 3)))
    rv = job(keys=[k])
    cur, log = current(k), "".join(rv["log"])
    assert cur["verdict"] == "CONFIRMED" and cur["consensus"]["how"] == "talk" and sorted(asked) == ["반증", "증명", "확인", "확인"], (cur, asked)
    assert "결론이 갈림" in log and [t["step"] for t in cur["consensus"]["talk"]] == ["따로 검증", "서로의 근거 확인"], log
    assert "`app/app.js:2` → `app.get('/item'" in BODY["확인"], "근거로 든 줄을 도구가 열어 보여 준다: " + BODY["확인"][-900:]
    asked = split(("CONFIRMED", (2, 3)), ("FALSE_POSITIVE", (2,)), ("CONFIRMED", (2, 3)), ("FALSE_POSITIVE", (2,)), ("FALSE_POSITIVE", (3,)))
    job(keys=[k])
    cur = current(k)
    assert cur["verdict"] == "FALSE_POSITIVE" and cur["consensus"]["how"] == "judge" and asked[-1] == "판정" and cur["consensus"]["how_label"], cur
    c, r = call(f"/api/candidates/{k}")
    assert c == 200 and len(r["review"]["consensus"]["talk"]) == 3, "화면에 보일 과정"
    asked = split(("CONFIRMED", (2, 3)), ("FALSE_POSITIVE", (2,)), ("CONFIRMED", (2, 3)), ("FALSE_POSITIVE", (2,)), ("FALSE_POSITIVE", (900,)))
    job(keys=[k])
    assert current(k)["verdict"] == "NEEDS_DYNAMIC" and current(k)["consensus"]["how"] == "open", "없는 줄을 근거로는 기각하지 못한다"


def t_appeal():
    """한 번만 검증하는 설정에서도 1순위 후보의 기각은 다른 담당이 한 번 더 본다"""
    p1, p2 = [next(c["key"] for c in st.candidates if c["priority"] == p and c.get("origin") != "ai") for p in ("P1", "P2")]
    settings(LLM_CONSENSUS="false", LLM_APPEAL="p1")
    asked = split(("CONFIRMED", (2, 3)), ("FALSE_POSITIVE", (2,)), ("CONFIRMED", (2, 3)), ("CONFIRMED", (2, 3)))
    rv = job(keys=[p1])
    assert asked[:2] == ["한 번", "증명"] and current(p1)["verdict"] == "CONFIRMED" and "1순위 후보를 기각함" in "".join(rv["log"]), (asked, current(p1))
    asked.clear()
    job(keys=[p2])
    assert asked == ["한 번"] and current(p2)["verdict"] == "FALSE_POSITIVE", asked
    settings(LLM_CONSENSUS="false", LLM_APPEAL="off")
    asked.clear()
    job(keys=[p1])
    assert asked == ["한 번"] and current(p1)["verdict"] == "FALSE_POSITIVE", asked


def t_doors():
    """인가 후보를 물을 때만 그 요청이 지나는 문과 스택 안내를 함께 보낸다"""
    settings()
    by = {c["cat"]: c["key"] for c in st.candidates if c.get("origin") != "ai"}
    assert "AUTHZ" in by and "SQLI" in by, by
    for cat, want in (("AUTHZ", True), ("SQLI", False)):
        LLMS.bodies.clear()
        job(keys=[by[cat]])
        text = json.dumps(LLMS.bodies[0]["messages"], ensure_ascii=False)
        assert ("이 요청이 지나는 문" in text) == want and ("도구가 찾은 문이 없다" in text) == want, (cat, text[-600:])


def t_never_stuck():
    """작업 코드에서 예상 못 한 오류가 나도 '실행 중'으로 남아 다음 작업을 막지 않는다"""
    settings()
    LLMS.default = verdict()
    from analyzer.code import logic
    orig, logic.SourceCache = logic.SourceCache, None
    try:
        rv = job(keys=keys()[:2])
    finally:
        logic.SourceCache = orig
    assert rv["failed"] == 2 and "실패" in "".join(rv["log"]) and job(keys=keys()[:1])["done"] == 1


def t_bad_key_stops():
    """키가 틀리면 남은 후보마다 같은 오류를 되풀이하지 않고 멈춘다"""
    settings()
    LLMS.key = "sk-changed"
    rv = job(keys=keys())
    LLMS.key = KEY
    log = "".join(rv["log"])
    assert len(keys()) > 2 and log.count("API 키가 틀렸") == 1 and rv["failed"] == len(keys()), log


def t_stop():
    settings()
    LLMS.answers = [lambda b: err(503, "overloaded", [("Retry-After", "30")])]
    assert call("/api/review/run", keys=keys())[0] == 200
    time.sleep(0.3)
    t = time.time()
    call("/api/review/stop")
    rv = wait(lambda: st.review)
    assert rv["status"] == "stopped" and time.time() - t < 5 and rv["failed"] == 0 and "[중지됨]" in "".join(rv["log"]), rv
    c, r = call("/api/review/status")
    assert c == 200 and r["review"]["status"] == "stopped"


def t_chat():
    settings()
    ev = lambda i, since=0: call(f"/api/chat?conv={i}&since={since}")[1]  # noqa: E731
    LLMS.answers = [lambda b: ok(calls=[("search_candidates", '{"text": "item"}')]), lambda b: ok("<think>음</think>\n\n확인했습니다.")]
    c, r = call("/api/chat", text="이거 뭐야?", context={"items": [{"candidate": keys()[0], "label": "후보"}, {"file": ["app", "app.js", "2"], "label": "코드"}]})
    assert c == 200, r
    while (d := ev(r["conv"]))["running"]:
        time.sleep(0.02)
    assert [e["kind"] for e in d["events"]] == ["user", "tool", "answer"] and d["events"][-1]["text"] == "확인했습니다.", d
    # 이어서 질문: 실패하면 이유를 보이고, 다시 물으면 이어진다
    LLMS.answers = [lambda b: err(400, "boom")]
    call("/api/chat", conv=r["conv"], text="더")
    while (d := ev(r["conv"]))["running"]:
        time.sleep(0.02)
    assert d["events"][-1]["kind"] == "error" and "boom" in d["events"][-1]["text"]
    LLMS.default = lambda b: ok("n=%d" % len(b["messages"]))
    call("/api/chat", conv=r["conv"], text="다시")
    while (d := ev(r["conv"]))["running"]:
        time.sleep(0.02)
    assert d["events"][-1]["text"] == "n=4", "실패한 질문은 빼고 이어 간다: " + str(d["events"][-1])
    # 중지, 답하는 중에 삭제
    gate = threading.Event()
    LLMS.default = lambda b: (gate.wait(10), ok("늦은 답"))[1]
    call("/api/chat", conv=r["conv"], text="오래")
    call("/api/chat/stop", conv=r["conv"])
    c2, r2 = call("/api/chat", text="지울 것")
    call("/api/chat/delete", conv=r2["conv"])
    gate.set()
    while (d := ev(r["conv"]))["running"]:
        time.sleep(0.02)
    time.sleep(0.3)
    assert d["events"][-1]["kind"] == "error" and "중지" in d["events"][-1]["text"], d["events"][-1]
    assert r2["conv"] not in {x["conv"] for x in call("/api/chat?list=1")[1]["convs"]}, "지운 대화가 답이 온 뒤 되살아나지 않는다"
    from analyzer import db as DBM
    assert r2["conv"] not in {x["id"] for x in DBM.get().load_chats(100)}, "지운 대화가 저장소에 다시 적히지 않는다 (껐다 켜면 되살아난다)"
    # 답이 보이는 순간 끝난 것으로 보인다. 아니면 화면에 답이 다 나왔는데도 다음 질문이 안 보내진다
    from analyzer.review import store as ST
    real, ST._append = ST._append, lambda *x: (time.sleep(0.4), real(*x))[1]
    try:
        LLMS.default = lambda b: ok("빠른 답")
        r3 = call("/api/chat", text="하나")[1]
        while True:
            d = ev(r3["conv"])
            if d["events"][-1]["kind"] == "answer":
                assert not d["running"], "답이 나왔는데 아직 답하는 중이라고 한다"
                break
            time.sleep(0.01)
        assert call("/api/chat", conv=r3["conv"], text="바로 이어서")[0] == 200, "답을 보자마자 다음 질문"
        while ev(r3["conv"])["running"]:
            time.sleep(0.02)
        assert [e["kind"] for e in ev(r3["conv"])["events"]] == ["user", "answer"] * 2
        # 창 두 개에서 동시에 보내면 하나만 받는다
        got: list = []
        ts = [threading.Thread(target=lambda: got.append(call("/api/chat", conv=r3["conv"], text="동시에")[0])) for _ in range(6)]
        [t.start() for t in ts], [t.join() for t in ts]
        assert got.count(200) == 1, got
        while ev(r3["conv"])["running"]:
            time.sleep(0.02)
    finally:
        ST._append = real
    assert call("/api/chat", text="  ")[0] == 400


def t_settings_api():
    """연결 확인은 화면에 적힌 값 그대로 본다: 비운 칸에 예전 값이 끼어들지 않는다"""
    ca = TD / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    settings()
    LLMS.default = lambda b: ok(calls=[("ping", "{}")]) if b.get("tools") else ok("pong")
    s = {"LLM_BASE_URL": LLMS.url, "LLM_MODEL": "m1", "LLM_API_KEY": "", "LLM_CA_BUNDLE": ""}
    assert call("/api/settings/test", **s)[1]["ok"], "저장된 키를 쓴다"
    c, r = call("/api/settings/test", **{**s, "LLM_BASE_URL": ""})
    assert not r.get("ok") and "주소" in json.dumps(r, ensure_ascii=False), r
    c, r = call("/api/settings/test", **{**s, "LLM_TIMEOUT": "abc"})
    assert "숫자" in json.dumps(r, ensure_ascii=False), r
    c, r = call("/api/settings", LLM_TIMEOUT="abc")
    assert c == 400 and "숫자" in r["error"]
    settings(LLM_ENABLED="false")
    c, r = call("/api/review/run", keys=keys())
    assert c == 400 and "꺼져" in r["error"], r


def t_bad_requests():
    for data in (b"{not json", b"[1, 2]", b"\xff\xfe"):
        c, d = raw("/api/review/verdict", data)
        assert c == 400 and "요청" in json.loads(d)["error"], (data, c, d)
    settings()
    c, r = call("/api/review/discover", repo_re="(", limit="")
    assert c == 400 and "정규식" in r["error"], r
    LLMS.default = lambda b: ok(calls=[("finish", '{"summary": "끝"}')])
    c, r = call("/api/review/discover", limit="")
    assert c == 200 and wait(lambda: st.review)["done"] == 1, r
    orig, RV.add_verdict = RV.add_verdict, None      # 예상 못 한 오류도 이유가 담긴 답으로
    c, d = raw("/api/review/verdict", b"{}")
    RV.add_verdict = orig
    assert c == 500 and json.loads(d)["error"], (c, d)
    c, d = raw("/api/review/import", json.dumps({"text": json.dumps({"key": keys()[0], "verdict": "TP", "confidence": 1, "evidence": "app.js:2", "corrections": "x"})}).encode())
    assert c == 200 and json.loads(d)["imported"] == 1, d


def main():
    global st, raw, call, OTHER
    t0 = time.time()
    say, sys.stdout = sys.stdout, open(os.devnull, "w", encoding="utf-8")      # 분석 과정 출력은 빼고 결과만
    a, OTHER = project("one", JS), project("two", JS.replace("app.get('/list'", "app.get('/other'").replace("FROM u", "FROM z"))
    (OTHER.parent / "app").rename(OTHER.parent / "shop")
    OTHER = OTHER.parent / "shop"
    st, raw, call = setup()
    c, r = call("/api/analyze", root=str(a), name="처음")
    assert c == 200 and wait(lambda: st.job)["status"] == "done", "".join(st.job["log"])[-800:]
    assert len(keys()) >= 3, [c["title"] for c in st.candidates]
    bad, tests = 0, [(k, v) for k, v in globals().items() if k.startswith("t_")]
    for n, t in tests:
        LLMS.answers, LLMS.bodies, LLMS.default, LLMS.key = [], [], verdict(), KEY
        try:
            t()
        except Exception:  # noqa: BLE001
            bad += 1
            print(f"[실패] {n}: {traceback.format_exc()[-900:]}", file=say)
            if st.review and st.review["status"] == "running":       # 다음 시험이 막히지 않게
                st.review["status"] = "stuck"
    print(f"ai_job_test {'OK' if not bad else f'실패 {bad}'} ({len(tests)}가지, {time.time() - t0:.0f}초)", file=say, flush=True)
    tmpdir.remove(TD)               # os._exit 는 끝날 때의 정리를 건너뛰므로 폴더를 여기서 지운다
    os._exit(1 if bad else 0)


if __name__ == "__main__":
    main()
