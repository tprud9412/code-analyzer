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
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import tmpdir  # noqa: E402

from analyzer.review import llm as LLM  # noqa: E402
from analyzer.review import store as RV  # noqa: E402

KEY = "fake-test-key-000000"   # 실제 키 아님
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
        if "보안 분석을 돕는 조수" in msgs[0]["content"]:   # 채팅
            tools_used = sum(1 for m in msgs if m["role"] == "tool" or (m["role"] == "user" and m["content"].startswith("[")))
            if tools_used == 0:
                if tools:
                    return reply({"role": "assistant", "content": None, "tool_calls": [{"id": "q0", "type": "function", "function": {
                        "name": "search_candidates", "arguments": json.dumps({"text": "OrderRepository"})}}]})
                return reply({"role": "assistant", "content": json.dumps({"tool": "search_candidates", "args": {"text": "OrderRepository"}})})
            found = [m["content"] for m in msgs if m["role"] == "tool" or m["content"].startswith("[search_candidates")][0]
            key = json.loads(found.split("\n", 1)[-1] if found.startswith("[") else found)["candidates"][0]["key"]
            question = [m["content"] for m in msgs if m["role"] == "user"][-1]

            def tool(name, args):
                if tools:
                    return reply({"role": "assistant", "content": None, "tool_calls": [{"id": f"q{tools_used}", "type": "function",
                                                                                        "function": {"name": name, "arguments": json.dumps(args)}}]})
                return reply({"role": "assistant", "content": json.dumps({"tool": name, "args": args})})
            if tools_used == 1 and "검증해봐" in question:
                return tool("record_verdict", {"key": key, "verdict": "CONFIRMED", "confidence": "high", "reason": "채팅에서 확인",
                                               "sink_check": {"sink": "문자열 연결 SQL"}})
            if tools_used == 1 and "찾아봐" in question:
                return tool("add_candidate", {"type": "INJECTION", "cat": "SQLI", "priority": "P2", "title": "채팅: 리포트 쿼리 문자열 연결",
                                              "repo": "grp/order-service", "file": "src/main/java/com/ex/order/ReportController.java",
                                              "line": 1, "reason": "채팅에서 발견"})
            return reply({"role": "assistant", "content": f"GET /orders/public/search 입니다. 위치 grp/order-service/src/main/java/com/ex/order/OrderRepository.java:9 [key:{key}]"})
        packet = msgs[1]["content"]
        used = sum(1 for m in msgs if m["role"] == "tool" or (m["role"] == "user" and m["content"].startswith("[")))

        def act(name, args):
            if tools:
                return reply({"role": "assistant", "content": None, "tool_calls": [
                    {"id": f"c{used}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]})
            return reply({"role": "assistant", "content": json.dumps({"tool": name, "args": args})})
        sysm = msgs[0]["content"]
        if "보안 분석 오케스트레이터" in sysm:            # 파이프라인: 가설 생성
            keys = re.findall(r"^- ([0-9a-f]{12}) \| ", packet, re.M)
            return reply({"role": "assistant", "content": json.dumps({"summary": "테스트 모듈", "hypotheses": [
                {"specialist": "injection", "title": "배치 SQL 문자열 결합", "priority": 9, "candidate_keys": keys[:1],
                 "targets": [], "rationale": "후보"}]}, ensure_ascii=False)})
        if "전문 분석가다" in sysm:                       # 스페셜리스트
            if used == 0:
                k = re.search(r'"key": "([0-9a-f]{12})"', packet)
                return act("report_finding", {"candidate_key": k.group(1) if k else "", "cat": "SQLI", "title": "배치 SQL 결합",
                                              "repo": "grp/legacy-batch", "file": "x", "line": 5, "reason": "문자열 결합",
                                              "evidence": [{"file": "x", "line": 5, "note": "sink"}]})
            return act("finish", {"summary": "끝"})
        if "'증명 담당'" in sysm:
            return act("submit_verdict", {"verdict": "CONFIRMED", "confidence": "high", "reason": "체크리스트: 결합 확인",
                                          "evidence": [{"repo": "grp/legacy-batch", "file": OLDJOB, "line": 3, "note": "source"},
                                                       {"repo": "grp/legacy-batch", "file": OLDJOB, "line": 5, "note": "sink"}]})
        if "[서로의 근거 확인]" in sysm or "'판정 담당'" in sysm:       # 갈린 뒤: 아무도 근거를 대지 못한다
            return act("submit_verdict", {"verdict": "UNSURE", "reason": "모르겠음"})
        if "'반증 담당'" in sysm:                         # 근거 없이 오탐 주장 → 게이트에서 UNSURE
            return act("submit_verdict", {"verdict": "FALSE_POSITIVE", "confidence": "high", "reason": "아마 안전",
                                          "custom_sanitizers": [{"name": "cleanBatchSql", "cats": ["SQLI"], "file": "x", "line": 2,
                                                                 "reason": "허용 컬럼만 통과"}]})
        if "구조를 정리하는 담당" in msgs[0]["content"]:   # 구조 분석
            repo = packet.split("\n", 1)[0][len("# 레포 "):]
            if used == 0:
                return act("propose_alias", {"name": "ghost-service", "repo": "grp/report-service", "reason": "배포 설정의 서비스 이름",
                                             "file": "src/main/java/com/ex/gw/RouteConfig.java", "line": 12})
            if used == 1:
                return act("propose_link", {"src_repo": repo, "dst_repo": "grp/legacy-batch", "kind": "config", "reason": "배치 트리거 호출"})
            if used == 2:
                return act("propose_link", {"src_repo": repo, "dst_repo": "no/such-repo", "kind": "http", "reason": "x"})
            return act("finish", {"summary": "게이트웨이 역할", "role": "gateway", "call_structure": "RouteConfig -> 라우트",
                                  "relations": [{"repo": "grp/py-api", "direction": "calls", "kind": "gateway", "certainty": "확인"}]})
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
    with tmpdir.folder("ca_rev_") as tmp:
        tmp = Path(tmp)
        LLM.ENV_FILE = tmp / "settings.env"      # 사용자 설정을 건드리지 않음
        LLM.LEGACY_ENV = tmp / "legacy.env"
        # ---- 설정 저장/마스킹
        LLM.save_settings({"LLM_ENABLED": "false", "LLM_BASE_URL": base + "/v1", "LLM_API_KEY": KEY, "LLM_MODEL": "test-model", "LLM_MAX_STEPS": "5"})
        m = LLM.masked()
        check(m["configured"] and KEY not in json.dumps(m) and m["LLM_API_KEY"].startswith(KEY[:3]), f"설정 저장 + 키 마스킹 ({m['LLM_API_KEY']})")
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

        # ---- 멀티 에이전트 파이프라인 (오케스트레이터 → 스페셜리스트 → 이중 검증 → 합산)
        from analyzer.review.pipeline import Pipeline, consensus, normalize_severity, dual_verify_candidate
        check(consensus({"verdict": "CONFIRMED"}, {"verdict": "LIKELY"})["verdict"] in ("LIKELY", "CONFIRMED") and
              consensus({"verdict": "FALSE_POSITIVE"}, {"verdict": "FALSE_POSITIVE"})["verdict"] == "FALSE_POSITIVE" and
              consensus({"verdict": "CONFIRMED"}, {"verdict": "FALSE_POSITIVE"})["verdict"] == "NEEDS_DYNAMIC", "합의 규칙")
        check(normalize_severity("SQLI", "EXTERNAL", "PUBLIC", "CONFIRMED") == ("critical", "P1") and
              normalize_severity("CONFIG", "INTERNAL", "REQUIRED", "LIKELY")[1] == "P3", "심각도 정규화")
        global OLDJOB
        OLDJOB = cand["file"]
        pl = Pipeline(st, log=lambda m: None)
        res = pl.run_repo(cand["repo"])
        sv = [x for x in res["saved"] if x["key"] == cand["key"]]
        check(bool(sv) and sv[0]["source"] == "llm-consensus" and sv[0]["consensus"]["a"] == "CONFIRMED" and
              sv[0]["consensus"]["b"] == "UNSURE" and sv[0]["verdict"] == "NEEDS_DYNAMIC" and "근거 게이트" in sv[0]["reason"],
              f"파이프라인: 근거 없는 오탐 주장은 게이트로 UNSURE → 불일치 → 동적 확인 ({sv[0]['verdict'] if sv else '-'})")
        check(bool(res["coverage"]) and res["coverage"][0]["hypotheses"] >= 1, "모듈별 커버리지 기록")
        rec4 = dual_verify_candidate(st, cand, sn, log=lambda m: None)
        check(rec4["source"] == "llm-consensus" and rec4.get("severity"), "검토 대상 검증도 이중 검증 합의로 저장")
        sz = [c for c in RV.corrections() if c["op"] == "add_sanitizer" and c["name"] == "cleanBatchSql"]
        check(bool(sz) and sz[-1]["status"] == "proposed", "AI 가 찾은 프로젝트 검증 함수는 제안(proposed)으로만 저장")
        from analyzer.code import sinks as S0
        check(S0.is_sanitizer({"name": "cleanBatchSql", "recv": "", "text": "cleanBatchSql(x)"}, "java", "SQLI") is None, "승인 전에는 반영 안 됨")
        RV.set_correction_status(sz[-1]["id"], "accepted")
        RV.apply_sanitizers()
        check(S0.is_sanitizer({"name": "cleanBatchSql", "recv": "", "text": "cleanBatchSql(x)"}, "java", "SQLI") is not None,
              "승인 후 다음 분석부터 sanitizer 로 인식")

        # ---- 자유 질문 (채팅)
        import time as _t
        from analyzer.review.chat import CHATS
        conv = CHATS.send(st, None, "이 취약점 API 뭐야?", {"candidate": cand["key"], "label": "test"})
        for _ in range(100):
            if not conv.running:
                break
            _t.sleep(0.05)
        kinds = [e["kind"] for e in conv.events]
        ans = next((e["text"] for e in conv.events if e["kind"] == "answer"), "")
        check(kinds == ["user", "tool", "answer"] and "OrderRepository.java:9" in ans and "[key:" in ans,
              f"채팅: 맥락(후보) 포함 질문 → 도구로 후보 검색 → 위치·후보 key 포함 답 ({kinds})")
        check("사용자가 보고 있는 검토 후보" in conv.msgs[0]["content"], "채팅: 보고 있는 후보가 맥락으로 전달됨")
        conv2 = CHATS.send(st, conv.id, "다른 건?", {})
        for _ in range(100):
            if not conv2.running:
                break
            _t.sleep(0.05)
        check(conv2.id == conv.id and len([m for m in conv.msgs if m["role"] == "user"]) == 2, "채팅: 같은 대화에서 이어서 질문")
        from analyzer.review import store as _st
        v0 = _st.VERSION
        conv4 = CHATS.send(st, None, "이거 검증해봐", {"candidate": cand["key"], "label": "x"})
        for _ in range(100):
            if not conv4.running:
                break
            _t.sleep(0.05)
        saved = next((e.get("key") for e in conv4.events if e["kind"] == "data"), None)
        cur = (RV.verdicts().get(saved) or {}).get("current") or {}
        check(cur["verdict"] == "CONFIRMED" and cur["source"] == "chat" and any(e["kind"] == "data" for e in conv4.events)
              and _st.VERSION > v0, "채팅 '검증해봐' → 판정이 데이터로 저장되고 변경 번호 증가 (화면 동기화)")
        conv5 = CHATS.send(st, None, "비슷한 거 더 찾아봐", {})
        for _ in range(100):
            if not conv5.running:
                break
            _t.sleep(0.05)
        added = [c for c in st.candidates if c.get("origin") == "ai" and c["title"] == "채팅: 리포트 쿼리 문자열 연결"]
        check(len(added) == 1 and any(e["kind"] == "data" and e.get("key") == added[0]["key"] for e in conv5.events),
              "채팅 '찾아봐' → 새 후보가 검토 대상에 바로 추가")
        conv3 = CHATS.send(st, None, "둘 관계?", {"items": [
            {"candidate": cand["key"], "label": "후보"},
            {"file": ["grp/order-service", "src/main/java/com/ex/order/OrderRepository.java", 9], "label": "코드"}]})
        for _ in range(100):
            if not conv3.running:
                break
            _t.sleep(0.05)
        first = conv3.msgs[0]["content"]
        check("# 첨부 1" in first and "# 첨부 2" in first and "jdbcTemplate" in first and conv3.events[0]["context"] == "후보 · 코드",
              "채팅: 끌어다 놓은 여러 항목(후보 + 코드 위치)을 함께 맥락으로 전달")
        from analyzer.review.chat import ChatManager
        lst = CHATS.list()
        check(len(lst) >= 4 and any(x["title"].startswith("이 취약점 API") for x in lst) and conv.id in {x["conv"] for x in lst},
              f"대화 탭: 대화 {len(lst)}개가 각각 제목과 함께 목록에 유지")
        fresh = ChatManager()
        again = fresh.find(conv.id)
        check(again is not None and len(again.events) == len(conv.events), "대화 탭: 서버를 다시 켜도 대화 내용이 남음 (파일 저장)")
        CHATS.delete(conv3.id)
        check(conv3.id not in {x["conv"] for x in CHATS.list()} and ChatManager().find(conv3.id) is None, "대화 탭: 지운 대화는 목록·파일에서 제거")

        # ---- 추가 후보 찾기
        from analyzer.review.agent import discover_repo
        res = discover_repo(st, "grp/legacy-web", log=lambda m: None)
        check(len(res["found"]) == 1 and res["steps"] >= 2, f"추가 후보 찾기: 새 후보 {len(res['found'])}개 (도구 {res['steps']}회)")
        st._merge_ai_candidates()
        ai = [c for c in st.candidates if c.get("origin") == "ai" and c["title"] == "AI: 스크립틀릿 출력"]
        check(len(ai) == 1 and ai[0]["key"] in st.cand_by_key, "AI 후보가 검토 대상 목록에 합쳐짐 (출처 ai)")
        again = discover_repo(st, "grp/legacy-web", log=lambda m: None)
        st._merge_ai_candidates()
        check(len([c for c in st.candidates if c.get("origin") == "ai" and c["title"] == "AI: 스크립틀릿 출력"]) == 1, "같은 후보 재보고 시 중복 생성 안 함")

        # ---- 구조 분석 (레포 관계 / 연결 보정)
        from analyzer.review.structure import structure_repo
        sres = structure_repo(st, "grp/java-gateway", log=lambda m: None)
        ops = sorted(c["op"] for c in sres["proposals"])
        check(ops == ["add_link", "alias"] and sres["note"]["role"] == "gateway",
              f"구조 분석: 별칭/레포 연결 제안 저장, 없는 레포는 거부, 메모 저장 ({ops})")
        check(RV.repo_notes()["grp/java-gateway"]["relations"][0]["repo"] == "grp/py-api", "레포 관계 메모 조회")
        check("ghost-service" in {u["host"] for u in st.g.unmatched_routes}, "보정 승인 전: ghost-service 라우트 대상 미확인")
        for c in sres["proposals"]:
            RV.set_correction_status(c["id"], "accepted")

        # ---- 내보내기 (동적 검증 도구용)
        from analyzer.server import Handler
        h = Handler.__new__(Handler)
        h.state = st
        sent = {}
        h._send = lambda code, body, ctype, extra=None: sent.update(code=code, body=body, ctype=ctype, extra=extra)
        h._export({"format": "json", "filter": {"type": "MASS_ASSIGN"}})
        ex = json.loads(sent["body"])
        ma = next((c for c in ex["candidates"] if c["path"] == "/members/me"), None)
        check(ex["count"] >= 1 and ma and set(ma["extra_fields"]) == {"role", "point"} and "PUT /api/members/me" in ma["request_template"]
              and "attachment" in sent["extra"]["Content-Disposition"], "JSON 내보내기: 필터 결과 + 추가 필드 + 요청 템플릿")
        h._export({"format": "csv", "keys": [cand["key"]]})
        txt = sent["body"].decode("utf-8-sig")
        check(txt.splitlines()[0].startswith("key,type,category") and cand["key"] in txt and len(txt.strip().splitlines()) >= 2,
              "CSV 내보내기: 선택한 후보만")

        # ---- 보정 승인 → 재분석
        RV.set_correction_status(cs[0]["id"], "accepted")
        st.analyze(repos.resolve(), "t2", None)
        c2 = st.cand_by_key.get(cand["key"])
        check(c2 is not None and c2["facts"]["verdict"] == "INTERNAL_ENTRY",
              f"승인된 보정 반영 후 재분석: NO_CALLER → {c2['facts']['verdict'] if c2 else None} (후보 key 유지)")
        check(RV.verdicts().get(cand["key"]) is not None, "재분석 후에도 판정 유지")
        check(any(c.get("origin") == "ai" for c in st.candidates), "재분석 후에도 AI 후보 유지")
        check("ghost-service" not in {u["host"] for u in st.g.unmatched_routes}, "승인된 별칭 반영: ghost-service 라우트가 레포에 연결됨")
        sysmap = st.g.systems.get("by_repo", {})
        check(sysmap.get("grp/legacy-batch") == sysmap.get("grp/java-gateway") and sysmap.get("grp/legacy-batch") != "독립",
              "승인된 레포 연결 반영: 독립이던 legacy-batch 가 같은 시스템으로 묶임")

        # ---- 가져오기
        other = next(c for c in st.candidates if c["type"] == "AUTHZ")
        r = RV.import_jsonl(json.dumps({"key": other["key"], "verdict": "false positive", "reason": "내 AI"}) + "\nnot json\n")
        check(r["imported"] == 1 and len(r["errors"]) == 1 and RV.verdicts()[other["key"]]["current"]["verdict"] == "FALSE_POSITIVE",
              "verdicts.jsonl 가져오기 (판정 별칭 정규화, 잘못된 줄 보고)")
        # ---- SQLite 저장소
        from analyzer import db as DBM
        d = DBM.get()
        cnt = d.counts()
        check(d.path.name == "analyzer.db" and cnt["runs"] >= 2 and cnt["candidates"] > 0 and cnt["verdicts"] > 0
              and cnt["corrections"] > 0 and cnt["chats"] > 0, f"SQLite: 분석 회차·후보·판정·보정·대화가 analyzer.db 에 저장 ({cnt})")
        import sqlite3
        con = sqlite3.connect(str(d.path))
        row = con.execute("SELECT key, review_verdict FROM v_latest_candidates WHERE review_verdict IS NOT NULL LIMIT 1").fetchone()
        nviews = con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='view'").fetchone()[0]
        con.close()
        check(row is not None and nviews >= 5, "SQLite: 다른 도구가 뷰(v_latest_candidates 등)로 후보+판정을 바로 읽을 수 있음")
        DBM.close_db()
    srv.shutdown()
    print("\n통과" if not fails else f"\n실패 {fails}건")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
