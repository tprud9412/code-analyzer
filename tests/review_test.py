"""AI 검증 흐름 테스트 (실제 LLM 없이 가짜 OpenAI 호환 서버 사용).

  python tests/review_test.py

확인하는 것:
  1. 연결 확인(health): 서버 응답 / 키 / 모델 목록 / 대화 / 도구 호출
  2. 에이전트가 도구로 코드를 읽고 submit_verdict 로 판정 + 보정 제안 저장 (function calling 모드)
  3. 모델이 도구 호출을 지원하지 않을 때 JSON 텍스트 모드로 동작
  4. 보정(진입점 추가) 승인 → 재분석하면 끊긴 체인(NO_CALLER)이 진입점 도달로 바뀜
  5. 외부 결과 가져오기(verdicts.jsonl)
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from analyzer.review import llm as LLM  # noqa: E402
from analyzer.review import store as RV  # noqa: E402

KEY = "sk-test-1234567890"
CALLS = {"n": 0, "auth_fail": 0}


class Mock(BaseHTTPRequestHandler):
    native = True

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _authed(self):
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            CALLS["auth_fail"] += 1
            self._json({"error": "invalid key"}, 401)
            return False
        return True

    def do_GET(self):
        if self.path == "/health/liveliness":
            return self._json("I'm alive!")
        if self.path == "/v1/models":
            if self._authed():
                self._json({"data": [{"id": "test-model"}, {"id": "other"}]})
            return
        self._json({"error": "nf"}, 404)

    def do_POST(self):
        if not self._authed():
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        CALLS["n"] += 1
        msgs = body["messages"]
        last = msgs[-1]
        tools = body.get("tools")
        if not Mock.native and tools:
            return self._json({"error": {"message": "this model does not support tools / function calling"}}, 400)

        def reply(msg):
            self._json({"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}})
        if "pong" in last.get("content", ""):
            return reply({"role": "assistant", "content": "pong"})
        if "ping tool" in last.get("content", ""):
            return reply({"role": "assistant", "content": None,
                          "tool_calls": [{"id": "t0", "type": "function", "function": {"name": "ping", "arguments": "{\"x\":\"1\"}"}}]})
        packet = msgs[1]["content"]
        used = sum(1 for m in msgs if m["role"] == "tool" or (m["role"] == "user" and m["content"].startswith("[")))

        def act(name, args):
            if tools:
                return reply({"role": "assistant", "content": None, "tool_calls": [
                    {"id": f"c{used}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]})
            return reply({"role": "assistant", "content": json.dumps({"tool": name, "args": args})})
        if packet.startswith("# 레포"):          # 추가 후보 찾기
            repo = packet.split("\n", 1)[0][len("# 레포 "):]
            if used == 0:
                return act("list_files", {"repo": repo, "pattern": ".jsp"})
            if used == 1:
                return act("report_candidate", {"type": "TEMPLATE", "cat": "XSS", "priority": "P2", "title": "AI: 스크립틀릿 출력",
                                                "repo": repo, "file": "src/main/webapp/hello.jsp", "line": 3,
                                                "reason": "요청 값을 그대로 출력", "evidence": [{"file": "src/main/webapp/hello.jsp", "line": 3, "note": "출력"}]})
            return act("finish", {"summary": "1건 보고"})
        sinkmode = "[재검증 모드" in msgs[0]["content"]
        if sinkmode and used >= 1:
            return act("submit_verdict", {"verdict": "FALSE_POSITIVE", "confidence": "high", "reason": "상수만 전달",
                                          "priority": "P3", "sink_check": {"sink": "실제 SQL 실행", "tainted_arg": "상수"}})
        key = json.loads(packet.split("```json\n", 1)[1].split("\n```", 1)[0])["key"]
        fid = json.loads(packet.split("```json\n", 1)[1].split("\n```", 1)[0])["fid"]
        if used == 0:
            call = {"tool": "get_function", "args": {"fid": fid}}
        else:
            call = {"tool": "submit_verdict", "args": {
                "verdict": "NEEDS_DYNAMIC", "confidence": "medium", "reason": "테스트 판정: 호출자가 배치 스케줄러로 보임",
                "evidence": [{"repo": "grp/legacy-batch", "file": "x", "line": 5, "note": "sink"}],
                "corrections": [{"op": "add_entry", "fid": fid, "method": "BATCH", "path": "/batch/oldjob", "reason": "스케줄러가 호출"}],
                "test_request": "N/A"}}
        if tools:
            return reply({"role": "assistant", "content": None, "tool_calls": [
                {"id": f"c{used}", "type": "function", "function": {"name": call["tool"], "arguments": json.dumps(call["args"])}}]})
        return reply({"role": "assistant", "content": "```json\n" + json.dumps(call) + "\n```"})


def Handler_list(st, q):
    from analyzer.server import Handler
    h = Handler.__new__(Handler)
    h.state = st
    return h._candidates(q)


def main() -> int:
    fails = 0

    def check(ok, msg):
        nonlocal fails
        fails += not ok
        print(("OK   " if ok else "FAIL ") + msg)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        LLM.ENV_FILE = tmp / ".env"      # 사용자 .env 를 건드리지 않음
        # ---- 설정 저장/마스킹
        LLM.save_settings({"LLM_ENABLED": "false", "LLM_BASE_URL": base + "/v1", "LLM_API_KEY": KEY, "LLM_MODEL": "test-model", "LLM_MAX_STEPS": "5"})
        m = LLM.masked()
        check(m["configured"] and KEY not in json.dumps(m) and m["LLM_API_KEY"].startswith("sk-"), f"설정 저장 + 키 마스킹 ({m['LLM_API_KEY']})")
        LLM.save_settings({"LLM_API_KEY": m["LLM_API_KEY"]})   # 마스킹 값으로 저장해도 키 유지
        check(LLM.load_settings()["LLM_API_KEY"] == KEY, "마스킹 값 저장 시 기존 키 유지")
        # ---- 연결 확인
        try:
            LLM.Client()
            check(False, "AI 꺼짐이면 실행 거부")
        except LLM.LLMError:
            check(True, "AI 사용이 꺼져 있으면 AI 작업 거부 (코드 분석만)")
        h = LLM.Client(require_enabled=False).health()
        check(h["ok"], "AI 가 꺼져 있어도 연결 확인은 가능")
        LLM.save_settings({"LLM_ENABLED": "true"})
        check(h["ok"] and h.get("tool_calling") and "test-model" in h.get("models", []),
              "연결 확인: " + " / ".join(f"{s['name']}={'O' if s['ok'] else 'X'}" for s in h["steps"]))
        bad = LLM.Client({**LLM.load_settings(), "LLM_API_KEY": "wrong"}).health()
        check(not bad["ok"], "잘못된 키는 실패로 표시")

        # ---- 분석
        repos = tmp / "repos"
        shutil.copytree(HERE / "fixture", repos)
        for d in (repos / "grp").iterdir():
            subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        from analyzer.server import State
        st = State(tmp / "out", 2)
        RV.set_dir(tmp / "out" / "review")
        st.analyze(repos.resolve(), "t", None)
        cand = next(c for c in st.candidates if c["type"] == "INJECTION" and "OldJob" in c["file"])
        check(cand["facts"]["verdict"] == "NO_CALLER", f"대상 후보 확인 (OldJob SQLI, {cand['facts']['verdict']})")
        ai_dir = st.run_dir / "ai"
        check(all((ai_dir / f).exists() for f in ("candidates.jsonl", "entries.jsonl", "edges.jsonl", "functions.jsonl",
                                                   "blindspots.json", "AI_GUIDE.md")), "AI 내보내기 파일 생성")

        # ---- 에이전트 (function calling)
        from analyzer.code.candidates import _snippets
        from analyzer.code.logic import SourceCache
        from analyzer.review.agent import review_candidate
        sn = _snippets(SourceCache(st.root), cand)
        rec = review_candidate(st, cand, sn, log=lambda m: None)
        check(rec["verdict"] == "NEEDS_DYNAMIC" and rec["steps"] == 1 and rec["source"] == "llm", f"AI 판정 저장 (도구 {rec['steps']}회)")
        cs = [c for c in RV.corrections() if c["from_key"] == cand["key"]]
        check(len(cs) == 1 and cs[0]["status"] == "proposed", "AI 보정 제안은 proposed 로 저장 (자동 반영 안 함)")

        # ---- JSON 모드 (도구 미지원 모델)
        Mock.native = False
        rec2 = review_candidate(st, cand, sn, log=lambda m: None)
        Mock.native = True
        check(rec2["verdict"] == "NEEDS_DYNAMIC", "도구 미지원 모델 → JSON 모드 자동 전환")
        check(RV.verdicts()[cand["key"]]["current"]["at"] >= rec["at"] and len(RV.verdicts()[cand["key"]]["history"]) == 2, "판정 이력 유지")

        # ---- sink 재검증 모드
        rec3 = review_candidate(st, cand, sn, log=lambda m: None, mode="sink")
        check(rec3["verdict"] == "FALSE_POSITIVE" and rec3["mode"] == "sink" and rec3["priority"] == "P3" and rec3["sink_check"],
              "sink 재검증: 점검 항목(sink_check) + 우선순위 조정 저장")
        lst = Handler_list(st, {"type": "INJECTION", "q": "OldJob"})
        check(lst["items"][0]["priority"] == "P3" and lst["items"][0]["code_priority"] == "P3", "목록에 AI 조정 우선순위 반영")

        # ---- 추가 후보 찾기
        from analyzer.review.agent import discover_repo
        res = discover_repo(st, "grp/legacy-web", log=lambda m: None)
        check(len(res["found"]) == 1 and res["steps"] >= 2, f"추가 후보 찾기: 새 후보 {len(res['found'])}개 (도구 {res['steps']}회)")
        st._merge_ai_candidates()
        ai = [c for c in st.candidates if c.get("origin") == "ai"]
        check(len(ai) == 1 and ai[0]["key"] in st.cand_by_key, "AI 후보가 검토 대상 목록에 합쳐짐 (출처 ai)")
        again = discover_repo(st, "grp/legacy-web", log=lambda m: None)
        st._merge_ai_candidates()
        check(len([c for c in st.candidates if c.get("origin") == "ai"]) == 1, "같은 후보 재보고 시 중복 생성 안 함")

        # ---- 보정 승인 → 재분석
        RV.set_correction_status(cs[0]["id"], "accepted")
        st.analyze(repos.resolve(), "t2", None)
        c2 = st.cand_by_key.get(cand["key"])
        check(c2 is not None and c2["facts"]["verdict"] == "INTERNAL_ENTRY",
              f"승인된 보정 반영 후 재분석: NO_CALLER → {c2['facts']['verdict'] if c2 else None} (후보 key 유지)")
        check(RV.verdicts().get(cand["key"]) is not None, "재분석 후에도 판정 유지")
        check(any(c.get("origin") == "ai" for c in st.candidates), "재분석 후에도 AI 후보 유지")

        # ---- 가져오기
        other = next(c for c in st.candidates if c["type"] == "AUTHZ")
        r = RV.import_jsonl(json.dumps({"key": other["key"], "verdict": "false positive", "reason": "내 AI"}) + "\nnot json\n")
        check(r["imported"] == 1 and len(r["errors"]) == 1 and RV.verdicts()[other["key"]]["current"]["verdict"] == "FALSE_POSITIVE",
              "verdicts.jsonl 가져오기 (판정 별칭 정규화, 잘못된 줄 보고)")
    srv.shutdown()
    print("\n통과" if not fails else f"\n실패 {fails}건")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
