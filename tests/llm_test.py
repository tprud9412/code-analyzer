"""AI 연결(analyzer/review/llm.py)과 도구 호출 루프: 실제 게이트웨이·모델에서 생기는 실패를 가짜 서버로 재현한다. 외부 접속 없음"""
import json
import os
import sys
import tmpdir
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
TD = tmpdir.make("ca_llm_")
os.environ.update({"CPA_SETTINGS": str(TD / "settings.env"), "NO_PROXY": "127.0.0.1", "CA_NO_HISTORY": "1"})
for k in list(os.environ):
    if k.startswith("LLM_"):
        del os.environ[k]

from analyzer.review import agent, llm as LLM  # noqa: E402

KEY = "sk-made-up-0000"


class Srv:
    """answers 의 함수를 차례로 쓰고, 다 쓰면 default. 함수: body → (코드, 응답[, 헤더])"""

    def __init__(self):
        self.answers, self.bodies, self.key, self.models_code, self.health_code = [], [], KEY, 200, 200
        self.default = lambda b: ok("pong")
        srv = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def out(self, code, obj, headers=()):
                data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path.startswith("/health"):
                    return self.out(srv.health_code, {})
                return self.out(srv.models_code, {"data": [{"id": "m1"}]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("Authorization") != "Bearer " + srv.key:
                    return self.out(401, {"error": {"message": "invalid tool key"}})      # 문구에 tool 이 있어도 도구 문제가 아니다
                srv.bodies.append(body)
                f = srv.answers.pop(0) if srv.answers else srv.default
                if f == "cut":          # 응답 없이 끊는다
                    self.connection.close()
                    return None
                return self.out(*f(body))
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.handle_error = lambda *a: None
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def client(self, **kw):
        return LLM.Client({**LLM.DEFAULTS, "LLM_ENABLED": "true", "LLM_BASE_URL": self.url, "LLM_API_KEY": KEY, "LLM_MODEL": "m1", **kw})


def ok(content=None, calls=None, finish="stop"):
    m = {"role": "assistant", "content": content}
    if calls:
        m["tool_calls"] = [{"id": f"c{i}", "type": "function", "function": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls)]
    return 200, {"choices": [{"message": m, "finish_reason": finish}], "usage": {"prompt_tokens": 5, "completion_tokens": 5}}


def err(code, msg, headers=()):
    return code, {"error": {"message": msg}}, headers


class WS:
    """코드 읽기 도구 대신"""
    def call(self, name, args):
        return {"code": "x" * 9000} if name == "read_file" else {"error": f"없는 도구: {name}"}


TOOLS = [{"name": n, "description": n, "parameters": {"type": "object", "properties": {"verdict": {"type": "string"}}}} for n in ("read_file", "submit_verdict")]


def loop(cl, steps=6, stop=lambda: False):
    return agent._loop(cl, "시스템", "후보", TOOLS, WS(), {"submit_verdict": lambda a: {"ok": True}}, {"submit_verdict"}, steps, lambda m: None, stop, "제출해라")


def fails(f, *want):
    try:
        f()
    except (LLM.LLMError, ValueError) as e:
        assert all(w in str(e) for w in want), str(e)
        return str(e)
    raise AssertionError("실패해야 하는데 됐다")


V = '{"verdict": "FALSE_POSITIVE"}'


def t_health_is_real():
    """연결 확인은 저장해 둔 답이 아니라 지금 서버에 물어본다"""
    s = Srv()
    assert s.client().health()["ok"]
    s.key = "sk-changed"
    r = s.client().health()
    assert not r["ok"] and "키" in json.dumps(r["steps"], ensure_ascii=False), r
    s.key = KEY
    s.httpd.shutdown()
    s.httpd.server_close()
    r = s.client().health()
    assert not r["ok"] and "연결을 받지 않습니다" in r["steps"][-1]["detail"], r


def t_health_other_servers():
    """LiteLLM 이 아니어서 /health 가 없거나, 모델 목록을 막아 둔 키라도 대화가 되면 정상"""
    s = Srv()
    s.health_code, s.models_code = 404, 403
    r = s.client().health()
    assert r["ok"] and all(x["ok"] for x in r["steps"][:1]), r
    s.default = lambda b: err(400, "Invalid 'max_output_tokens': integer below minimum value. Expected a value >= 16") if b["max_tokens"] < 16 else ok("pong")
    assert s.client().health()["ok"], "최소 토큰이 있는 모델"


def t_cache():
    s = Srv()
    cl = s.client()
    s.answers = [lambda b: (200, {"error": {"message": "upstream overloaded"}}), lambda b: ok("정상")]
    q = [{"role": "user", "content": "캐시 시험"}]
    fails(lambda: cl.chat(q))
    assert cl.chat(q)["message"]["content"] == "정상", "오류 응답을 저장해 두고 계속 돌려주지 않는다"
    n = len(s.bodies)
    assert cl.chat(q)["cached"] and len(s.bodies) == n


def t_retry():
    s = Srv()
    cl = s.client()
    s.answers = [lambda b: err(429, "rate limit", [("Retry-After", "0")]), lambda b: err(503, "overloaded", [("Retry-After", "0")]), lambda b: ok("됨")]
    assert cl.chat([{"role": "user", "content": "붐빔"}])["message"]["content"] == "됨"
    s.answers = ["cut", lambda b: ok("이어짐")]
    assert cl.chat([{"role": "user", "content": "끊김"}])["message"]["content"] == "이어짐"
    n = len(s.bodies)
    s.key = "x"
    fails(lambda: cl.chat([{"role": "user", "content": "키 틀림"}]), "API 키")
    s.key = KEY
    s.answers = [lambda b: err(400, "bad request")] * 3
    fails(lambda: cl.chat([{"role": "user", "content": "잘못된 요청"}]), "400")
    assert len(s.bodies) == n + 1, "다시 해도 소용없는 오류는 한 번만"
    # 기다리는 중에 중지를 누르면 바로 멈춘다
    s.answers = [lambda b: err(429, "rate limit", [("Retry-After", "30")])]
    cl.stop = lambda t0=time.time(): time.time() - t0 > 0.6
    t = time.time()
    fails(lambda: cl.chat([{"role": "user", "content": "중지"}]), "중지")
    assert time.time() - t < 5


def t_params():
    """temperature·max_tokens 를 받지 않는 모델: 빼고(바꿔) 다시 보내고, 다음부터는 처음부터 그렇게 보낸다"""
    s = Srv()

    def picky(b):
        if "max_tokens" in b:
            return err(400, "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.")
        if "temperature" in b:
            return err(400, "Unsupported value: 'temperature' does not support 0 with this model. Only the default (1) value is supported.")
        return ok("답")
    s.default = picky
    assert s.client().chat([{"role": "user", "content": "가"}])["message"]["content"] == "답"
    n = len(s.bodies)
    assert n == 3 and s.client().chat([{"role": "user", "content": "나"}])["message"]["content"] == "답" and len(s.bodies) == n + 1
    assert s.bodies[-1]["max_completion_tokens"] == 2000 and "temperature" not in s.bodies[-1]


def t_shapes():
    """서버마다 다른 응답 모양"""
    s = Srv()
    s.answers = [lambda b: (200, {"choices": [{"message": {"role": "assistant", "content": [{"type": "text", "text": "나눠 "}, {"type": "text", "text": "온 글"}]}}]})]
    assert s.client().chat([{"role": "user", "content": "모양"}])["message"]["content"] == "나눠 온 글"
    for args in ({"verdict": "CONFIRMED"}, '{"verdict": "CONFIRMED"}', '```json\n{"verdict": "CONFIRMED"}\n```'):       # 인자가 글이 아니라 객체로 온다 / 코드 블록으로 감쌌다
        s.answers = [lambda b, a=args: ok(calls=[("submit_verdict", a)])]
        assert loop(s.client(LLM_CACHE="false"))[0] == {"verdict": "CONFIRMED"}, args
    s.answers = [lambda b: ok(calls=[("read_file", None)]), lambda b: ok(calls=[("submit_verdict", V)])]
    assert loop(s.client(LLM_CACHE="false"))[0]["verdict"] == "FALSE_POSITIVE"


def t_truncated():
    """답이 토큰 한도에서 잘리면 빈 판정으로 저장하지 않고 한도를 늘려 다시 묻는다"""
    s = Srv()
    s.default = lambda b: ok(calls=[("submit_verdict", V)]) if b["max_tokens"] > 3000 else ok(calls=[("submit_verdict", '{"verdict": "FALSE_POS')], finish="length")
    assert loop(s.client(LLM_CACHE="false"))[0] == {"verdict": "FALSE_POSITIVE"}
    s.default = lambda b: ok(calls=[("submit_verdict", V)]) if b["max_tokens"] > 3000 else ok("", finish="length")     # 생각만 하다 끝난 추론 모델
    assert loop(s.client(LLM_CACHE="false"))[0] == {"verdict": "FALSE_POSITIVE"}
    s.default = lambda b: ok(calls=[("submit_verdict", "{깨짐")])
    assert loop(s.client(LLM_CACHE="false"), steps=2)[0] is None, "읽을 수 없는 판정은 판정이 아니다"


def t_json_mode():
    s = Srv()
    s.default = lambda b: err(400, "this model does not support tools") if b.get("tools") else ok(
        '<think>{"tool": "read_file", "args": {}} 를 먼저? 아니다</think>\n확인했습니다.\n{"tool": "submit_verdict", "args": {"verdict": "LIKELY", "reason": "a } b"}}\n설명: {끝}')
    assert loop(s.client(LLM_CACHE="false"))[0]["verdict"] == "LIKELY"
    s.key = "바뀜".encode().hex()
    n = len(s.bodies)
    fails(lambda: loop(s.client(LLM_CACHE="false")), "API 키")
    assert len(s.bodies) == n, "키 오류를 도구 미지원으로 착각하지 않는다"


def t_too_long():
    """문맥 한도를 넘으면 앞에서 읽은 코드를 줄이고 이어 간다"""
    s = Srv()

    def small(b):
        if sum(len(m.get("content") or "") for m in b["messages"]) > 20000:
            return err(400, "This model's maximum context length is 8192 tokens. However, your messages resulted in 9000 tokens")
        used = sum(m["role"] == "tool" for m in b["messages"])
        return ok(calls=[("submit_verdict", V)]) if used >= 4 else ok(calls=[("read_file", "{}")])
    s.default = small
    assert loop(s.client(LLM_CACHE="false"), steps=8)[0] == {"verdict": "FALSE_POSITIVE"}


def t_settings():
    base = {"LLM_BASE_URL": "http://h:4000", "LLM_MODEL": "m"}
    for bad, want in (({"LLM_TIMEOUT": "abc"}, "숫자"), ({"LLM_BASE_URL": "h:4000"}, "http://"), ({"LLM_CA_BUNDLE": str(TD / "no.pem")}, "없습니다"), ({"LLM_PARALLEL": "-3"}, "1"),
                      ({"LLM_API_KEY": "한글키"}, "글자")):
        fails(lambda b=bad: LLM.save_settings({**base, **b}), want)
    LLM.save_settings({**base, "LLM_API_KEY": KEY, "LLM_ENABLED": "true"})
    assert LLM.masked()["enabled"] and KEY not in json.dumps(LLM.masked())
    LLM.save_settings({"LLM_BASE_URL": "http://h:4000/v1/chat/completions"})
    assert LLM.Client().base == "http://h:4000/v1" and LLM.load_settings()["LLM_API_KEY"] == KEY
    LLM.ENV_FILE.write_text(LLM.ENV_FILE.read_text(encoding="utf-8").replace('LLM_TIMEOUT="120"', 'LLM_TIMEOUT="abc"'), encoding="utf-8")
    assert LLM.Client().timeout == 120, "손으로 고쳐 잘못 적힌 값은 기본값으로"


def main():
    bad = 0
    tests = [(k, v) for k, v in globals().items() if k.startswith("t_")]
    for n, t in tests:
        try:
            t()
        except Exception:  # noqa: BLE001
            bad += 1
            print(f"[실패] {n}: {traceback.format_exc()[-700:]}")
    print(f"llm_test {'OK' if not bad else f'실패 {bad}'} ({len(tests)}가지)")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
