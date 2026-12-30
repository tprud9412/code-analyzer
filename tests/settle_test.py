"""합의 규칙(analyzer/review/settle.py)과 그것을 쓰는 두 곳: 대시보드 이중 검증(pipeline.py) · 스킬(skills/cross_check.py).
하나가 기각했다고 버리지 않는지, 없는 줄을 근거로 치지 않는지, 갈리지 않은 것에 비용을 쓰지 않는지."""
import json
import os
import sys
import tmpdir
from pathlib import Path
from types import SimpleNamespace

TD = tmpdir.make("ca_settle_")
os.environ["CPA_SETTINGS"], os.environ["CA_HISTORY_DIR"] = str(TD / "s.env"), str(TD / "hist")
(TD / "s.env").write_text('LLM_ENABLED="true"\nLLM_BASE_URL="http://127.0.0.1:9"\nLLM_API_KEY="k"\nLLM_MODEL="m"\n', encoding="utf-8")
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "skills")]
import cross_check as CC  # noqa: E402
from analyzer.review import pipeline as P, sessions, settle as S  # noqa: E402
from analyzer.review.llm import LLMError  # noqa: E402

JS = "app.use(auth);\n\napp.delete('/x/:id', (q, r) => {\n  if (!q.user) return r.sendStatus(401);\n  db.del(q.params.id);\n});\n"
bad = 0


def check(ok, msg):
    global bad
    bad += not ok
    print(("OK   " if ok else "FAIL ") + msg)


def v(verdict, *lines, **kw):
    return {"verdict": verdict, "reason": verdict + " 이유", "summary": "쉬운 요약", "evidence": [{"repo": "app", "file": "a.js", "line": n, "note": "x"} for n in lines], "model": "m", **kw}


def rules():
    f = "src/main/Order.java"
    check(S.cited("SecurityConfig.java:21 이 막는다. Order.java 15행, 16행. 224행에서 확인", f) == [("SecurityConfig.java", 21), ("Order.java", 15), ("Order.java", 16), (f, 224)], "글에서 코드 위치를 뽑는다")
    check(S.cited("1) 401 을 준다. 3번 카드. http://x:8080/a 로 보낸다", f) == [], "번호·상태 코드·주소는 줄이 아니다")
    ls = JS.split("\n")
    c = S.checked([("a.js", 4), ("a.js", 6), ("a.js", 99), ("없음.js", 1)], lambda x: ls if x == "a.js" else [])
    check([(x["ok"], bool(x["code"])) for x in c] == [(True, True), (True, False), (False, False), (False, False)] and "7줄까지" in c[2]["note"], "근거로 든 줄을 열어 본다")
    ok, none = S.checked([("a.js", 4)], lambda x: ls), S.checked([("a.js", 99)], lambda x: ls)
    q = S.needs_second
    check(q({"kind": "A", "cats": ["SQLI"]}, "FALSE_POSITIVE", "4행에서 바인딩", ok) == "", "근거가 있는 보통 후보의 기각은 한 번으로 끝낸다")
    check(all(q(*x) for x in [({"kind": "A", "cats": ["SQLI"]}, "CONFIRMED", "", ok), ({"kind": "A", "cats": ["SQLI"]}, "UNSURE", "", ok), ({"kind": "A", "cats": ["AUTHZ"]}, "FALSE_POSITIVE", "", ok),
                                ({"kind": "B0", "cats": []}, "FALSE_POSITIVE", "", ok), ({"kind": "A", "cats": ["SQLI"], "top": True}, "FALSE_POSITIVE", "", ok),
                                ({"kind": "A", "cats": ["SQLI"]}, "FALSE_POSITIVE", "", none), ({"kind": "B1", "cats": ["SQLI"]}, "FALSE_POSITIVE", "3) 막는 줄 없음", ok), ({"kind": "A"}, "", "", [])]),
          "취약 · 모름 · 인가 기각 · 1순위 기각 · 없는 줄 · 앞뒤가 다른 기각 · 답 없음은 다시 본다")
    k = S.clash
    check(not k("CONFIRMED", {"stop": "없음", "need": "없음"}) and not k("FALSE_POSITIVE", {"stop": "a.js:4", "need": "없음"}) and not k("FALSE_POSITIVE", {"stop": "없음", "need": "폴더 안에 이미 있는 링크"})
          and not k("UNSURE", {"stop": "없음"}) and not k("CONFIRMED", {}), "세 칸과 결론이 표와 맞으면 그대로 받는다")
    check(not k("FALSE_POSITIVE", {"attack": "없음 — 링크를 가진 누구나 열라고 만든 것", "stop": "없음", "need": "없음"}) and k("CONFIRMED", {"attack": "없음 — 값이 상수", "stop": "없음", "need": "없음"})
          and k("FALSE_POSITIVE", {"attack": "없는 번호를 보내 남의 것을 읽는다", "stop": "없음", "need": "없음"}), "공격할 것이 없다고 적었으면 기각이 맞다")
    check(k("CONFIRMED", {"stop": "`a.js:4`"}) and k("CONFIRMED", {"stop": "없음", "need": "샌드박스를 빠져나가는 값"}) and k("FALSE_POSITIVE", {"stop": "없음", "need": "없음"})
          and q({"kind": "A", "cats": ["SQLI"]}, "FALSE_POSITIVE", "", ok, "멈추는 줄이 없다고 적고 기각함") == "멈추는 줄이 없다고 적고 기각함", "세 칸과 결론이 어긋나면 다시 묻는다")
    a = lambda w, solid=True: {"verdict": w, "solid": solid}  # noqa: E731
    fin = S.final
    check(fin(a("CONFIRMED"), a("LIKELY"), None) == ("LIKELY", "independent") and fin(a("FALSE_POSITIVE"), a("FALSE_POSITIVE"), None) == ("FALSE_POSITIVE", "independent"), "둘이 같으면 그 결론")
    check(fin(a("FALSE_POSITIVE"), a("CONFIRMED"), a("FALSE_POSITIVE")) == ("FALSE_POSITIVE", "judge") and fin(a("FALSE_POSITIVE"), a("CONFIRMED"), a("CONFIRMED")) == ("CONFIRMED", "judge"), "갈리면 세 번째가 정한다 (기각이 맞을 수도 있다)")
    check(fin(a("FALSE_POSITIVE"), a("CONFIRMED"), a("FALSE_POSITIVE", False)) == ("UNSURE", "open") and fin(a("FALSE_POSITIVE"), a("UNSURE"), None) == ("UNSURE", "open"), "근거 줄이 없는 결정·한쪽만의 기각은 기각이 아니다")
    check(fin(a("FALSE_POSITIVE"), None, None) == ("FALSE_POSITIVE", "once"), "한 번만 본 것은 그렇게 표시한다")


def talks():
    """대시보드: 갈리면 서로의 근거를 확인하고, 그래도 갈리면 세 번째가 정한다"""
    (TD / "src" / "app").mkdir(parents=True)
    (TD / "src" / "app" / "a.js").write_text(JS, encoding="utf-8")
    g = SimpleNamespace(aliases={"app": {}}, funcs={}, entries={}, exposure={}, auth={})
    st = SimpleNamespace(g=g, root=str(TD / "src"), files=[("app", "a.js")], cand_by_key={}, candidates=[])

    def play(script, **setting):
        """script: 단계 이름 → 답 목록. 순서대로 쓰고, 물어본 단계와 받은 글을 남긴다"""
        logs, asked = [], []
        pl = P.Pipeline(st, log=logs.append)
        pl.s.update({"LLM_ROUNDS": "1", **setting})

        def one(packet, system, model):
            k = "판정" if "'판정 담당'" in system else "확인" if "[서로의 근거 확인]" in system else "증명" if "'증명 담당'" in system else "반증"
            if k == "확인":
                k += "A" if "너의 의견: " + P._ko(script["증명"]) in packet else "B"
            asked.append((k, packet))
            r = script[k]
            if isinstance(r, Exception):
                raise r
            return dict(r) if r else None
        pl._verify_one = one
        return pl.dual_verify("자료", "app", script.get("받은 기각")), [k for k, _p in asked], dict(asked), logs

    r, ks, _t, _l = play({"증명": v("CONFIRMED", 3, 5), "반증": v("LIKELY", 5)})
    check(r["verdict"] == "LIKELY" and r["how"] == "independent" and sorted(ks) == ["반증", "증명"], "같은 결론이면 더 묻지 않는다")
    r, ks, _t, _l = play({"증명": v("LIKELY", 5), "반증": v("NEEDS_DYNAMIC", 5)})
    check(r["verdict"] == "NEEDS_DYNAMIC" and len(ks) == 2, "취약과 동적 확인 필요 사이는 더 묻지 않는다 (어느 쪽이든 사람이 본다)")
    r, ks, t, logs = play({"증명": v("CONFIRMED", 3, 5), "반증": v("FALSE_POSITIVE", 4), "확인A": v("FALSE_POSITIVE", 4), "확인B": v("FALSE_POSITIVE", 4)})
    check(r["verdict"] == "FALSE_POSITIVE" and r["how"] == "talk" and len(ks) == 4 and [x["step"] for x in r["talk"]] == ["따로 검증", "서로의 근거 확인"], "상대의 근거를 확인하고 합의: 기각")
    check("`app/a.js:4` → `if (!q.user) return r.sendStatus(401);`" in t["확인A"] and "상대의 의견: 취약 아님" in t["확인A"], "상대가 든 줄의 코드를 도구가 열어 함께 보여 준다")
    check(any("갈림" in x for x in logs), "진행 기록에 갈린 것을 적는다")
    r, ks, t, _l = play({"증명": v("CONFIRMED", 3, 5), "반증": v("FALSE_POSITIVE", 4), "확인A": v("CONFIRMED", 3, 5), "확인B": v("FALSE_POSITIVE", 4), "판정": v("CONFIRMED", 3, 5)})
    check(r["verdict"] == "CONFIRMED" and r["how"] == "judge" and r["agree"] and ks[-1] == "판정" and "의견 1" in t["판정"] and "의견 2" in t["판정"], "끝까지 갈리면 세 번째가 정한다")
    r, *_ = play({"증명": v("CONFIRMED", 3, 5), "반증": v("FALSE_POSITIVE", 4), "확인A": v("CONFIRMED", 3, 5), "확인B": v("FALSE_POSITIVE", 4), "판정": v("FALSE_POSITIVE", 99)})
    check(r["verdict"] == "NEEDS_DYNAMIC" and r["how"] == "open" and not r["agree"], "세 번째가 없는 줄을 근거로 기각하면 기각하지 않는다")
    r, *_ = play({"증명": v("CONFIRMED", 3, 5), "반증": v("FALSE_POSITIVE", 4), "확인A": v("FALSE_POSITIVE"), "확인B": v("FALSE_POSITIVE", 4), "판정": v("CONFIRMED", 3, 5)})
    check(r["a"] == "CONFIRMED" and r["verdict"] == "CONFIRMED", "근거 줄 없이 상대 말만 듣고 바꾼 판정은 받지 않는다")
    r, ks, *_ = play({"증명": v("UNSURE"), "반증": v("FALSE_POSITIVE", 4)}, LLM_ROUNDS="0")
    check(r["verdict"] == "UNSURE" and len(ks) == 2, "합의를 꺼 두면 한쪽만의 기각은 판단 보류로 남는다")
    r, _k, _t, logs = play({"증명": v("CONFIRMED", 3, 5), "반증": v("FALSE_POSITIVE", 4), "확인A": LLMError("끊김"), "확인B": v("FALSE_POSITIVE", 4)})
    check(r["verdict"] == "NEEDS_DYNAMIC" and any("끊김" in x for x in logs), "도중에 AI 가 실패해도 따로 본 두 의견은 남는다")
    r, ks, *_ = play({"증명": v("CONFIRMED", 3, 5), "받은 기각": v("FALSE_POSITIVE", 4), "확인A": v("CONFIRMED", 3, 5), "확인B": v("CONFIRMED", 3, 5)})
    check(ks[0] == "증명" and "반증" not in ks and r["verdict"] == "CONFIRMED" and r["b"] == "CONFIRMED", "한 번 검증의 기각을 다른 담당이 다시 본다")
    r, *_ = play({"증명": v("CONFIRMED", 3, 77), "반증": v("CONFIRMED", 3, 5), "확인A": v("CONFIRMED", 3, 5), "확인B": v("CONFIRMED", 3, 5)}, LLM_ROUNDS="0")
    check(r["agent_a"]["verdict"] == "LIKELY" and "없는 줄 1개" in r["agent_a"]["reason"] and r["verdict"] == "LIKELY", "근거 줄이 하나만 맞으면 확정이 아니라 '가능성 높음' 이다")
    r, *_ = play({"증명": v("CONFIRMED", 76, 77), "반증": v("CONFIRMED", 3, 5)}, LLM_ROUNDS="0")
    check(r["agent_a"]["verdict"] == "UNSURE" and "없는 줄 2개" in r["agent_a"]["gated"] and r["verdict"] == "NEEDS_DYNAMIC", "있는 줄이 하나도 없으면 확정으로 치지 않는다")


def skill():
    """스킬: 첫 답 → 숨기고 다시 → 갈린 것만 합의 → final.json"""
    src, pack = TD / "s2", TD.parent / (TD.name + "_pack")
    (src / "app").mkdir(parents=True)
    (src / "app" / "a.js").write_text(JS, encoding="utf-8")
    pack.mkdir()
    ids = ["P001", "P002", "P003", "P004", "P005"]
    refs = [{"id": i, "batch": 1 + (n > 3), "kind": "A" if n < 4 else "B0", "file": "app/a.js", "name": "f", "start": 3, "end": 6, "cats": ["AUTHZ" if n != 1 else "SQLI"], "keys": [f"{n:012x}"], "top": False} for n, i in enumerate(ids)]
    (pack / "index.json").write_text(json.dumps({"source": str(src), "packets": refs}), encoding="utf-8")
    (pack / "packets.jsonl").write_text("".join(json.dumps({"id": i, "group": "A" if n < 4 else "B", "text": f"# {i} · 묶음\n\n코드 {i}\n\n## 할 일 (번호 순서대로)\n1. 예전 절차\n"}) + "\n" for n, i in enumerate(ids)), encoding="utf-8")
    out = []

    def run(**kw):
        out.clear()
        return CC.run(pack, say=lambda x: out.append(str(x)), **kw), "\n".join(out)

    def answer(sub, name, rows):
        d = pack / sub if sub else pack
        (d / name).write_text(json.dumps({"model": "m-" + (sub or "first"), "packets": [
            {"packet": i, "verdict": w, "steps": {"1": "비밀표시-" + (sub or "first"), "2": at}, **({"finding": {"summary": "남의 것을 지울 수 있습니다.", "file": "app/a.js", "line": 5, "why": "a.js:5", "category": "AUTHZ"}} if w in ("TP", "FINDING") else {})}
            for i, w, at in rows]}), encoding="utf-8")
    c, t = run()
    check(c == 3 and "batch_01.md, batch_02.md" in t, "답이 없으면 줄 파일을 알려 준다")
    answer("", "answers_01.json", [("P001", "FP", "a.js:4"), ("P002", "FP", "a.js:4"), ("P003", "TP", "a.js:5"), ("P004", "FP", "a.js:4")])
    c, t = run()
    check(c == 3 and "첫 검토" in t and "batch_02.md" in t and "batch_01.md" not in t, "답이 온 파일은 빼고 알려 준다")
    (pack / "answers_02.json").write_text('{"packets": [{"packet": "P005", ', encoding="utf-8")
    c, t = run()
    check(c == 3 and "answers_02.json" in t and "읽지 못함" in t, "깨진 답은 고칠 파일을 알려 준다")
    answer("", "answers_02.json", [("P005", "OK", "a.js:4")])
    c, t = run()
    b = "".join(p.read_text(encoding="utf-8") for p in sorted((pack / "second").glob("batch_*.md")))
    check(c == 3 and "5개 중 4개" in t and "# P002" not in b and all(f"# {i} " in b for i in ("P001", "P003", "P004", "P005")), "다시 볼 것만 고른다 (근거 있는 SQLI 기각은 한 번)")
    check("비밀표시" not in b and "m-first" not in b and "예전 절차" not in b and "공격 하나" in b and "취약하다고 함" not in b, "첫 답도, 왜 다시 묻는지도 보여 주지 않는다")
    check("`FINDING`" in b.split("# P005")[1] and "`TP`" in b.split("# P001")[1].split("# P003")[0], "묶음 종류에 맞는 답 낱말")
    answer("second", "answers_01.json", [("P001", "TP", "a.js:5"), ("P003", "TP", "a.js:5"), ("P004", "FP", "a.js:4"), ("P005", "FINDING", "a.js:1")])
    c, t = run()
    b = "".join(p.read_text(encoding="utf-8") for p in sorted((pack / "settle").glob("batch_*.md")))
    check(c == 3 and "4개 중 2개가 갈렸다" in t and "# P001" in b and "# P005" in b and "# P003" not in b, "갈린 것만 합의로 넘긴다")
    check("의견 1: " in b and "의견 2: " in b and "`a.js:4` → `if (!q.user) return r.sendStatus(401);`" in b and "m-first" not in b, "두 의견과 도구가 열어 본 줄을 함께 준다")
    answer("settle", "answers_01.json", [("P001", "FP", "a.js:4"), ("P005", "OK", "a.js:88")])
    c, t = run()
    f = {r["packet"]: r for r in json.loads((pack / "final.json").read_text(encoding="utf-8"))["packets"]}
    check(c == 0 and {i: (r["verdict"], r["how"]) for i, r in f.items()} == {"P001": ("FP", "judge"), "P002": ("FP", "once"), "P003": ("TP", "independent"), "P004": ("FP", "independent"), "P005": ("UNSURE", "open")},
          "결론: 합의한 기각 · 한 번 · 둘 다 취약 · 둘 다 기각 · 없는 줄로 기각한 것은 판단 보류")
    d = sessions.read({"id": "t", "pack": str(pack)})
    x = {i["id"]: i for i in d["items"]}
    check(d["stage"] == "합의까지 마침" and x["P003"]["verdict"] == "CONFIRMED" and x["P005"]["verdict"] == "UNSURE" and len(x["P001"]["consensus"]["talk"]) == 3, "대시보드가 맞춘 결론과 그 과정을 읽는다")
    check("m-first · m-second · m-settle" == d["model"], "누가 봤는지 남는다")
    w = lambda raw: {"raw": raw}  # noqa: E731
    j = CC.joined([w({"verdict": "TP", "steps": {"4": "x"}}), w({"verdict": "TP", "finding": {"summary": "s2", "line": 3}}), w({"verdict": "TP", "summary": "s1", "access": {"menu": "주문"}, "request": "GET / HTTP/1.1"})])
    check(j["finding"] == {"summary": "s2", "line": 3, "access": {"menu": "주문"}, "request": "GET / HTTP/1.1"} and j["steps"] == {"4": "x"}, "마지막 답이 적지 않은 요약·메뉴·요청은 같은 결론의 다른 답에서 채운다")
    j = CC.joined([w({"id": "S01", "verdict": "MISSING", "reason": "r"}), w({"id": "S01", "verdict": "MISSING", "summary": "s", "reason": "r0"})])
    check(j["summary"] == "s" and j["reason"] == "r" and "finding" not in j, "기능 점검 답은 원래 모양 그대로 채운다")
    import shutil
    shutil.rmtree(pack, ignore_errors=True)


def aside():
    """묻는 것이 아닌 다른 위험은 결론을 바꾸지 않고 따로 하나씩 묻는다. 후보가 여럿이면 후보마다 결론이 다를 수 있다"""
    src, pack = TD / "s4", TD.parent / (TD.name + "_aside")
    (src / "app").mkdir(parents=True)
    (src / "app" / "a.js").write_text(JS + "\nfunction ping(q, r) {\n  exec('ping ' + q.query.h);\n  fetch(q.query.url);\n}\n", encoding="utf-8")
    pack.mkdir()
    keys = ["aaaaaa000001", "aaaaaa000002"]
    refs = [{"id": "P001", "batch": 1, "kind": "A", "file": "app/a.js", "name": "f", "start": 3, "end": 6, "cats": ["AUTHZ"], "keys": keys, "top": False, "cards": ["authz.idor"], "types": ["authz"]},
            {"id": "P002", "batch": 1, "kind": "A", "file": "app/a.js", "name": "ping", "start": 8, "end": 11, "cats": ["CMDI"], "keys": [], "top": False, "cards": [], "types": ["cmdi"]}]
    (pack / "index.json").write_text(json.dumps({"source": str(src), "packets": refs}), encoding="utf-8")
    (pack / "packets.jsonl").write_text("".join(json.dumps({"id": r["id"], "group": "A", "text": f"# {r['id']} · 묶음\n\n## 할 일 — 절차\n1. 예전\n"}) + "\n" for r in refs), encoding="utf-8")
    out = []

    def run():
        out.clear()
        return CC.run(pack, say=lambda x: out.append(str(x)))

    def answer(sub, rows):
        (pack / sub / "answers_01.json").write_text(json.dumps({"model": "m", "packets": rows}), encoding="utf-8")
    x = lambda n, c, **kw: {"file": "app/a.js", "line": n, "category": c, "what": "막는 줄 없이 나간다", **kw}  # noqa: E731
    answer("", [{"packet": "P001", "verdict": "FP", "stop": "a.js:4", "need": "없음", "steps": {"1": "a.js:4"}, "extra": [x(9, "CMDI"), x(10, "ssrf"), x(99, "PATH"), x(1, "XSS")]},
                {"packet": "P002", "verdict": "FP", "stop": "없음", "need": "없음", "steps": {"1": "a.js:9"}, "extra": [x(11, "SSRF"), "글로 적은 것"]}])
    run()
    b = (pack / "second" / "batch_01.md").read_text(encoding="utf-8")
    check("# X001 " in b and "# X002 " in b and "# X003 " not in b and "[SSRF]" in b and "[XSS]" in b and "[CMDI]" not in b, "이미 묻는 자리 · 없는 줄 · 같은 자리는 빼고 하나씩 묻는다")
    check("# P002 " in b and any("멈추는 줄이 없다고" in t for t in out), "결론과 어긋난 세 칸은 다시 묻는다")
    check("## 결론을 내는 법" in b and "인가 (권한·소유자 확인)" in b and "## 절차" not in b, "두 번째 검토도 같은 표와 점검 항목을 받는다")
    answer("second", [{"packet": "P001", "verdict": "TP", "stop": "없음", "need": "없음", "keys": {keys[0]: "TP", keys[1]: "FP"}, "steps": {"1": "a.js:5"}, "finding": {"file": "app/a.js", "line": 5, "category": "AUTHZ"}},
                      {"packet": "P002", "verdict": "TP", "stop": "없음", "steps": {"1": "a.js:9"}}, {"packet": "X001", "verdict": "FP", "stop": "a.js:1", "steps": {"1": "a.js:1"}},
                      {"packet": "X002", "verdict": "TP", "stop": "없음", "need": "없음", "steps": {"1": "a.js:10"}, "finding": {"file": "app/a.js", "line": 10, "category": "SSRF", "why": "w"}}])
    run()
    s = (pack / "settle" / "batch_01.md").read_text(encoding="utf-8")
    check("# P001 " in s and "# X0" not in s, "따로 적은 위험은 합의까지 가지 않는다")
    answer("settle", [{"packet": "P001", "verdict": "TP", "stop": "없음", "need": "없음", "keys": {keys[0]: "TP", keys[1]: "FP"}, "steps": {"1": "a.js:5"}, "extra": [x(9, "CMDI")]},
                      {"packet": "P002", "verdict": "TP", "stop": "없음", "steps": {"1": "a.js:9"}}])
    c = run()
    res = json.loads((pack / "final.json").read_text(encoding="utf-8"))
    f = {r["packet"]: r for r in res["packets"]}
    check(c == 0 and set(f) == {"P001", "P002", "X002"} and res["asides"] == {"asked": 2, "kept": 1} and f["X002"]["how"] == "independent" and "extra" not in f["P001"], "두 번 다 맞다고 한 것만 남는다")
    n = {r["packet"]: sessions.norm(r, next((q for q in refs if q["id"] == r["packet"]), {})) for r in res["packets"]}
    check(n["P001"]["keys"] == keys[:1] and n["P001"]["others"] == {keys[1]: "FALSE_POSITIVE"} and n["X002"]["file"] == "app/a.js" and n["X002"]["line"] == 10 and n["X002"]["verdict"] == "CONFIRMED", "후보마다 적은 결론이 후보마다 붙는다")
    check(sessions.norm({"packet": "P001", "verdict": "TP", "keys": keys}, refs[0])["others"] == {} and sessions.norm({"packet": "P001", "verdict": "FP"}, refs[0])["keys"] == keys, "목록으로 적거나 안 적은 답도 그대로 읽는다")
    import shutil
    shutil.rmtree(pack, ignore_errors=True)


def by_door():
    """문 점검: 둘 다 뚫린다고 해도 지나가는 주소가 다르면 다른 주소만 하나씩 정한다"""
    es = [["GET", "/orders/{id}", "a/Order.java", 10, ["/api/orders/{id}"]], ["DELETE", "/orders/{id}", "a/Order.java", 20, []], ["POST", "/login", "a/Login.java", 5, []]]
    loc = lambda *w: {"finding": {"locations": [{"file": f, "line": n, "what": t} for f, n, t in w]}}  # noqa: E731
    o = lambda a: list(S.opened(a, es))  # noqa: E731
    check(o(loc(("a/Order.java", 10, "GET /orders/17 — 아무나"), ("", 0, "`DELETE /orders/:id` — 로그인한 아무나"))) == ["GET /orders/{id}", "DELETE /orders/{id}"], "주소를 다르게 적어도 같은 주소로 안다")
    check(o(loc(("Order.java", 23, "주문을 지운다"))) == ["DELETE /orders/{id}"] and o(loc(("", 0, "GET /api/orders/{id}"))) == ["GET /orders/{id}"], "처리 코드의 줄이나 바깥 주소로도 찾는다")
    check(o(loc(("a/Security.java", 3, "순서가 뒤바뀐 규칙"))) == [] and o({"finding": {"request": "POST /login HTTP/1.1"}}) == ["POST /login"], "설정 줄은 주소가 아니다. 위치가 없으면 요청에서 찾는다")
    src, pack = TD / "s3", TD.parent / (TD.name + "_door")
    for d in ("a", "b"):                                      # 이름이 같은 파일이 두 폴더에 있다
        (src / d).mkdir(parents=True)
        (src / d / "Order.java").write_text("\n".join(f"{d} 줄 {n};" for n in range(1, 31)), encoding="utf-8")
    pack.mkdir()
    refs = [{"id": f"P00{n}", "batch": 1, "kind": "B0", "file": "a/Order.java", "name": "문", "start": 1, "end": 9, "cats": ["AUTHZ"], "keys": [], "top": False, "entries": es} for n in (1, 2, 3)]
    (pack / "index.json").write_text(json.dumps({"source": str(src), "packets": refs}), encoding="utf-8")
    (pack / "packets.jsonl").write_text("".join(json.dumps({"id": r["id"], "group": "B", "text": f"# {r['id']} · 문\n\n`a/Order.java:3-5`\n\n## 할 일\n1. 예전\n"}) + "\n" for r in refs), encoding="utf-8")
    g, d, w = ("Order.java", 10, "GET /orders/{id} — 아무나"), ("Order.java", 20, "DELETE /orders/{id} — 회원 아무나"), ("Login.java", 5, "POST /login — 아무나")

    def answer(sub, *rows):
        (pack / sub / "answers_01.json").write_text(json.dumps({"packets": [{"packet": i, "verdict": v_, "steps": {"1": "Order.java:12"}, **(loc(*at) if at else {})} for i, v_, at in rows]}), encoding="utf-8")
    run = lambda: CC.run(pack, say=lambda x: None)  # noqa: E731
    run()
    answer("", ("P001", "FINDING", [g, d]), ("P002", "FINDING", [g]), ("P003", "FINDING", [w]))
    run()
    answer("second", ("P001", "FINDING", [d, g]), ("P002", "FINDING", [g, d]), ("P003", "FINDING", [g]))
    c = run()
    b = "".join(p.read_text(encoding="utf-8") for p in sorted((pack / "settle").glob("batch_*.md")))
    check(c == 3 and "# P001" not in b and "# P002" in b and "**둘 다 적은 주소**: `GET /orders/{id}`" in b and "- `DELETE /orders/{id}`" in b and "지나가는 주소가 다르다" in b, "주소가 같으면 넘어가고, 다르면 다른 주소만 묻는다")
    check("`Order.java:12` → `a 줄 12;`" in b, "이름만 적은 파일은 묶음에 나온 것에서 찾는다")
    answer("settle", ("P002", "FINDING", [g]), ("P003", "FINDING", [g]))
    c = run()
    f = {r["packet"]: r for r in json.loads((pack / "final.json").read_text(encoding="utf-8"))["packets"]}
    at = lambda i: [x["what"].split(" —")[0] for x in f[i]["finding"]["locations"]]  # noqa: E731
    check(c == 0 and sorted(at("P001")) == ["DELETE /orders/{id}", "GET /orders/{id}"] and at("P002") == ["GET /orders/{id}"] and at("P003") == ["GET /orders/{id}"], "한쪽만 적은 주소는 세 번째 검토도 지나간다고 한 것만 남는다")
    check((f["P001"]["how"], f["P002"]["how"], f["P002"]["talk"][-1]["step"]) == ("independent", "judge", "주소마다 맞춤"), "주소를 어떻게 정했는지 남는다")
    import shutil
    shutil.rmtree(pack, ignore_errors=True)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    rules()
    talks()
    skill()
    aside()
    by_door()
    import shutil
    shutil.rmtree(TD, ignore_errors=True)
    print(f"\n실패 {bad}건")
    sys.exit(1 if bad else 0)
