"""AI 검증 에이전트.

후보 패킷(코드가 모은 근거)을 주고, AI 가 도구로 코드/그래프를 직접 따라가며 확인한 뒤
submit_verdict 로 판정 + 근거 + (필요하면) 호출 관계 보정을 제출한다.
  - 보정은 'proposed' 로 저장되고, 사람이 대시보드에서 승인하면 다음 분석부터 그래프에 반영된다.
  - 모델이 function calling 을 지원하지 않으면 JSON 텍스트 프로토콜로 동작한다.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from . import store
from .llm import Client, LLMError

MAX_READ_LINES = 220
MAX_TOOL_OUT = 12000

SYSTEM = """너는 소스코드 보안 검증 담당이다. 정적 분석 도구가 '놓치지 않기 위해' 넓게 모은 후보 하나를 받는다.
후보의 근거는 정규식/정적 추적으로 모은 것이라 틀릴 수 있다. 반드시 도구로 실제 코드를 읽고 따라가서 확인해라.

원칙:
- 추측하지 말고 코드로 확인한 사실만 근거로 쓴다. 근거마다 repo/file/line 을 단다.
- 호출 관계(누가 누구를 부르는지)가 패킷과 다르면 corrections 로 고쳐서 제출한다.
  (예: 리플렉션/DI/이벤트로 호출되는데 엣지가 없음 → add_edge, 엉뚱한 클래스로 연결됨 → remove_edge)
- 인증/인가 후보는 특히 집중해라: 실제로 인증이 강제되는지(필터/인터셉터/게이트웨이/어노테이션),
  역할 검사가 있는지, 식별자를 바꾸면 남의 데이터에 접근되는지(쿼리 조건에 로그인 사용자가 들어가는지),
  같은 기능의 다른 진입점과 보호 수준이 같은지 확인해라.
- 필드 추가(mass assignment) 후보는 요청 객체 → 엔티티 복사/저장 경로에서 그 필드가 실제로 반영되는지 확인해라.
- 상태/단계 후보는 앞 단계 검증 없이 뒷 단계를 호출할 수 있는지, 서버가 상태를 다시 확인하는지 확인해라.
- 정적으로 결론을 못 내면 NEEDS_DYNAMIC 으로 하고, test_request 에 실제로 보내볼 요청을 적어라.
- 경로 중간의 사용자 정의 함수/라이브러리(검증기, validator, 필터, 래퍼, 커스텀 escape, allowlist 검사, 정규식 검사)는
  반드시 구현을 열어서 실제로 그 유형을 막는지 확인해라 (예: escape 가 & < > " ' 를 모두 처리하는지, 경로 검사가 정규화 후 수행되는지,
  정규식이 ^...$ 로 고정됐는지). 충분하면 custom_sanitizers 에 등록 제안, 우회 가능하면 이유를 reason 에 적어라.

판정: CONFIRMED(취약 확인) / LIKELY(가능성 높음) / NEEDS_DYNAMIC(동적 확인 필요) / FALSE_POSITIVE(오탐) / UNSURE(판단 보류)
도구 호출 횟수에 제한이 있으니 필요한 것부터 확인하고, 마지막에는 반드시 submit_verdict 를 호출해라.
답변(reason)은 한국어로 쓴다."""

TOOLS = [
    {"name": "read_file", "description": "파일의 일부를 줄 번호와 함께 읽는다 (최대 220줄).",
     "parameters": {"type": "object", "properties": {"repo": {"type": "string"}, "file": {"type": "string"},
                                                     "start_line": {"type": "integer"}, "end_line": {"type": "integer"}},
                    "required": ["repo", "file", "start_line"]}},
    {"name": "get_function", "description": "함수 정보(진입점/인증/노출)와 본문을 가져온다. fid 는 'repo::file::Cls.method@line' 형식.",
     "parameters": {"type": "object", "properties": {"fid": {"type": "string"}}, "required": ["fid"]}},
    {"name": "find_function", "description": "이름(예: 'UserService.find' 또는 'find')으로 함수를 찾는다.",
     "parameters": {"type": "object", "properties": {"name": {"type": "string"}, "repo": {"type": "string"}},
                    "required": ["name"]}},
    {"name": "callers", "description": "이 함수를 부르는 곳(엣지 근거 포함).",
     "parameters": {"type": "object", "properties": {"fid": {"type": "string"}}, "required": ["fid"]}},
    {"name": "callees", "description": "이 함수가 부르는 곳(엣지 근거 포함) + 연결 못 한 호출.",
     "parameters": {"type": "object", "properties": {"fid": {"type": "string"}}, "required": ["fid"]}},
    {"name": "search_code", "description": "모든 레포 소스에서 문자열을 찾는다 (대소문자 무시, 최대 40건).",
     "parameters": {"type": "object", "properties": {"text": {"type": "string"}, "repo": {"type": "string"}},
                    "required": ["text"]}},
    {"name": "entry_profile", "description": "진입점의 인증 판정 근거, 외부 입력, 로그인 사용자 사용, 데이터 접근, 세션 값 요약.",
     "parameters": {"type": "object", "properties": {"fid": {"type": "string"}}, "required": ["fid"]}},
    {"name": "find_routes", "description": "URL 경로(일부)로 진입점과 게이트웨이 라우트를 찾는다.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "submit_verdict", "description": "최종 판정 제출. 반드시 마지막에 한 번 호출.",
     "parameters": {"type": "object", "properties": {
         "verdict": {"type": "string", "enum": list(store.VERDICTS)},
         "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
         "reason": {"type": "string", "description": "판단 근거 요약 (한국어)"},
         "evidence": {"type": "array", "items": {"type": "object", "properties": {
             "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}, "note": {"type": "string"}}}},
         "custom_sanitizers": {"type": "array", "description": "경로 중간에서 발견한 프로젝트 고유 입력 검증/변환 함수 (규칙에 없는 것). 실제 구현을 읽고 확인한 것만",
                               "items": {"type": "object", "properties": {
                                   "name": {"type": "string", "description": "함수/메서드 이름"},
                                   "recv": {"type": "string", "description": "수신자/클래스 이름 정규식 (선택)"},
                                   "cats": {"type": "array", "items": {"type": "string"}, "description": "실제로 막는 유형: XSS, SQLI, PATH, CMDI, SSRF, ..."},
                                   "file": {"type": "string"}, "line": {"type": "integer"},
                                   "reason": {"type": "string", "description": "왜 안전한지 (구현 근거, 우회 가능성)"}}}},
         "corrections": {"type": "array", "items": {"type": "object", "properties": {
             "op": {"type": "string", "enum": ["add_edge", "remove_edge", "add_entry"]},
             "src": {"type": "string"}, "dst": {"type": "string"}, "fid": {"type": "string"},
             "method": {"type": "string"}, "path": {"type": "string"}, "reason": {"type": "string"},
             "file": {"type": "string"}, "line": {"type": "integer"}}}},
         "test_request": {"type": "string", "description": "동적 확인용 HTTP 요청 (선택)"},
         "priority": {"type": "string", "enum": ["P1", "P2", "P3"], "description": "우선순위 조정이 필요할 때만"},
         "duplicate_of": {"type": "string", "description": "같은 문제를 가리키는 다른 후보 key (선택)"},
         "sink_check": {"type": "object", "description": "재검증 모드: sink/인자/경로/검증/도달 각각의 점검 결과",
                        "properties": {"sink": {"type": "string"}, "tainted_arg": {"type": "string"}, "path": {"type": "string"},
                                       "sanitizer": {"type": "string"}, "reachability": {"type": "string"}}}},
         "required": ["verdict", "reason"]}},
]


class Workspace:
    """에이전트 도구 구현 (대시보드 State 위에서 동작)."""

    def __init__(self, state):
        self.st = state
        self.g = state.g
        self.root = Path(state.root)

    def _label(self, fid):
        return self.st.fn_label(fid)

    def _safe(self, repo, file) -> Path:
        p = (self.root / repo / file).resolve()
        if self.root.resolve() not in p.parents:
            raise ValueError("허용되지 않은 경로")
        return p

    def read_file(self, repo, file, start_line=1, end_line=None):
        p = self._safe(repo, file)
        if not p.is_file():
            return {"error": f"파일 없음: {repo}/{file}"}
        ls = p.read_text(encoding="utf-8", errors="replace").splitlines()
        s = max(1, int(start_line or 1))
        e = min(len(ls), int(end_line or s + 80), s + MAX_READ_LINES - 1)
        return {"repo": repo, "file": file, "total_lines": len(ls),
                "code": "\n".join(f"{i:>5}: {ls[i - 1]}" for i in range(s, e + 1))}

    def get_function(self, fid):
        fid = self._fid(fid)
        if not fid:
            return {"error": "함수 없음 (find_function 으로 먼저 찾으세요)"}
        info = self.st.node_info(fid)
        fn = self.g.funcs[fid]
        body = self.read_file(fn["repo"], fn["file"], fn["line"], min(fn.get("end_line") or fn["line"], fn["line"] + MAX_READ_LINES - 1))
        return {**{k: info[k] for k in ("id", "label", "repo", "file", "line", "end_line", "kind", "params", "entry", "exposure")},
                "auth": (info.get("auth") or {}).get("status"), "auth_evidence": [(e.get("detail"), e.get("file"), e.get("line"))
                                                                                 for e in ((info.get("auth") or {}).get("evidence") or [])[:4]],
                "sinks": info["sinks"], "body": body.get("code", "")}

    def _fid(self, fid):
        if fid in self.g.funcs:
            return fid
        hits = store._resolve_fn(self.g, fid)
        return hits[0] if hits else None

    def find_function(self, name, repo=""):
        name = (name or "").strip()
        out = []
        for fid, fn in self.g.funcs.items():
            lab = (fn["cls"] + "." if fn["cls"] else "") + fn["name"]
            if (lab == name or fn["name"] == name or lab.endswith("." + name)) and (not repo or fn["repo"] == repo):
                out.append({"fid": fid, "label": lab, "repo": fn["repo"], "file": fn["file"], "line": fn["line"],
                            "entry": bool(self.g.entries.get(fid))})
        return {"matches": out[:30], "total": len(out)}

    def _edges(self, lst, key):
        return [{"fid": e[key], "label": self._label(e[key]), "type": e["type"], "confidence": e.get("confidence"),
                 "reason": e.get("reason"), "at": f"{e.get('repo')}/{e.get('file')}:{e.get('line')}", "code": e.get("code")}
                for e in lst[:60]]

    def callers(self, fid):
        fid = self._fid(fid)
        return {"callers": self._edges(self.g.rev.get(fid, []), "src")} if fid else {"error": "함수 없음"}

    def callees(self, fid):
        fid = self._fid(fid)
        if not fid:
            return {"error": "함수 없음"}
        unres = [{"name": u["name"], "recv": u["recv"], "line": u["line"], "code": u["code"], "reason": u["reason"]}
                 for u in self.g.unresolved if u.get("caller") == fid][:30]
        return {"callees": self._edges(self.g.fwd.get(fid, []), "dst"), "unresolved_calls": unres}

    def search_code(self, text, repo=""):
        text = (text or "").lower()
        if len(text) < 3:
            return {"error": "3자 이상"}
        out, t0 = [], time.time()
        for r, f in self.st.files:
            if repo and r != repo:
                continue
            if time.time() - t0 > 6 or len(out) >= 40:
                break
            try:
                with open(self.root / r / f, encoding="utf-8", errors="replace") as fh:
                    for n, line in enumerate(fh, 1):
                        if text in line.lower():
                            out.append(f"{r}/{f}:{n}: {line.strip()[:200]}")
                            if len(out) >= 40:
                                break
            except OSError:
                continue
        return {"hits": out}

    def entry_profile(self, fid):
        fid = self._fid(fid)
        p = (getattr(self.g, "entry_profiles", None) or {}).get(fid)
        if not p:
            return {"error": "진입점이 아님"}
        def evs(lst):
            return [f"{x.get('detail')} @ {x.get('repo')}/{x.get('file')}:{x.get('line')}: {x.get('code', '')[:120]}" for x in lst[:8]]
        return {"route": f"{p['entry'].get('method')} {p['entry'].get('path')}", "exposure": p["exposure"],
                "external_paths": p["ext_paths"], "auth": p["auth"]["status"],
                "auth_evidence": [f"{e.get('kind')}: {e.get('detail')}" for e in (p["auth"].get("evidence") or [])[:5]],
                "inputs": [f"{i['name']} ({i['where']}{', id' if i['id_like'] else ''}{', 객체' if i['whole'] else ''})" for i in p["inputs"]],
                "role_checks": evs(p["role"]), "principal_uses": evs(p["principal"]), "owner_compares": evs(p["owner_cmp"]),
                "data_access": [f"{d['op']}: {d['detail']} via {' > '.join(d.get('via') or [])}" for d in p["data"][:15]],
                "session": evs(p["sess_r"] + p["sess_w"]), "state_actions": evs(p["state_actions"]),
                "siblings": [s["detail"] + f" ({s['other_route']})" for s in p.get("siblings", [])]}

    def find_routes(self, path):
        q = (path or "").lower()
        out = []
        for fid, e in self.g.entries.items():
            if q in e["path"].lower():
                out.append({"fid": fid, "route": f"{e['method']} {e['path']}", "repo": e["repo"],
                            "exposure": (self.g.exposure.get(fid) or {}).get("status"), "auth": (self.g.auth.get(fid) or {}).get("status")})
        gw = [f"{r['kind']} {r['path']} → {r.get('target')} ({r['repo']}/{r['file']})" for r in self.g.edge_routes
              if q in (r.get("path") or "").lower()][:20]
        return {"entries": out[:40], "gateway_routes": gw}

    def list_files(self, repo, pattern=""):
        base = self._safe(repo, ".")
        if not base.is_dir():
            return {"error": "레포 없음"}
        from ..common import walk_files
        out = []
        for f in walk_files(base):
            rel = f.relative_to(base).as_posix()
            if not pattern or pattern.lower() in rel.lower():
                out.append(rel)
                if len(out) >= 300:
                    break
        return {"files": out, "truncated": len(out) >= 300}

    def call(self, name, args: dict):
        fn = getattr(self, name, None)
        if fn is None or name.startswith("_") or name == "call":
            return {"error": f"없는 도구: {name}"}
        try:
            import inspect
            params = inspect.signature(fn).parameters
            if any(p.kind == p.VAR_KEYWORD for p in params.values()):
                return fn(**(args or {}))
            return fn(**{k: v for k, v in (args or {}).items() if k in params})
        except Exception as e:  # noqa: BLE001
            return {"error": f"{type(e).__name__}: {e}"}


def packet_text(c: dict, snippets: list[dict]) -> str:
    keep = {k: c.get(k) for k in ("key", "type", "cat", "priority", "title", "repo", "file", "line", "fid", "fn",
                                  "entry", "flags", "facts", "questions", "request_template")}
    ev = [f"- [{e.get('kind')}] {e.get('detail')} @ {e.get('repo')}/{e.get('file')}:{e.get('line')}  {e.get('code', '')[:160]}"
          for e in c.get("evidence", [])[:40]]
    sn = [f"### {s['repo']}/{s['file']} (기준 {s['focus']}행)\n{s['code']}" for s in snippets[:8]]
    return ("## 후보\n```json\n" + json.dumps(keep, ensure_ascii=False, indent=1, default=str)[:14000] + "\n```\n"
            "## 코드가 모은 근거\n" + "\n".join(ev) + "\n\n## 관련 코드\n" + "\n\n".join(sn))



SINK_ADDENDUM = """

[재검증 모드: 취약 sink 점검]
이 후보는 코드가 '위험 함수(sink)'라고 판단한 지점이다. 코드가 제대로 찾았는지 하나씩 검증해라.
1) sink 자체: 정말 위험한 API 사용인가? (예: 파라미터 바인딩/PreparedStatement 인데 SQLI 로 잡힌 것은 오탐)
2) 오염 인자: 표시된 인자가 실제로 외부 값이 섞일 수 있는가? 상수/설정값/내부 생성 값뿐이면 오탐
3) 경로: 역추적 경로의 각 엣지가 실제 호출인가? 틀린 엣지는 remove_edge, 빠진 호출은 add_edge 로 보정
4) 검증/필터: 중간 검증이 충분한가? 우회 가능하면 이유를 적어라
5) 도달: 진입점·라우팅·인증까지 고려해 외부에서 닿는가?
submit_verdict 의 sink_check 에 1)~5) 각각의 결과를 짧게 적고, 우선순위가 바뀌어야 하면 priority 를 지정해라."""

REFINE_ADDENDUM = """

[정제] 같은 문제를 가리키는 다른 후보가 있다고 판단되면 duplicate_of 에 그 후보 key 를 적어라.
코드가 매긴 우선순위가 맞지 않으면 priority(P1/P2/P3)로 조정해라."""

DISCOVER_SYSTEM = """너는 소스코드 보안 점검 담당이다. 정적 분석 도구가 이미 뽑은 후보 목록과, 도구가 못 본 곳(사각지대)을 받는다.
목표: 도구가 **놓친** 취약 후보를 찾아 report_candidate 로 하나씩 보고하는 것. 이미 목록에 있는 것은 다시 보고하지 마라.

특히 볼 곳:
- 사각지대: 지원 안 되는 언어 파일(Kotlin/Go/JSP 스크립틀릿 등), 연결 못 한 호출, 대상 모르는 HTTP 호출
- 사내 공통 함수/래퍼로 감싼 SQL·명령 실행·파일 접근·HTTP 요청 (규칙에 없는 이름이라 놓쳤을 수 있음)
- 인증/인가: 검사 누락, 역할 확인 없는 관리 기능, 식별자만으로 남의 데이터 접근, 필터/인터셉터 예외 경로
- 필드 추가(mass assignment), 클라이언트 값으로 단계/상태 판단, 결제·승인 등 단계 우회
- 리플렉션·동적 호출·역직렬화·템플릿 엔진·XML 파서 설정·암호/키 하드코딩 등 규칙 밖의 위험 패턴

원칙: 실제 파일을 read_file/search_code 로 확인한 것만 보고한다. 근거에 repo/file/line 을 단다.
확신이 낮아도 '놓치지 않는 것'이 목적이므로 priority 를 낮춰서 보고한다 (P1 확실/심각, P2 가능성, P3 확인 필요).
도구 호출 한도가 있으니 사각지대와 진입점 위주로 확인하고, 다 봤으면 finish 를 호출해라. 한국어로 쓴다."""

DISCOVER_TOOLS = [t for t in TOOLS if t["name"] != "submit_verdict"] + [
    {"name": "list_files", "description": "레포의 파일 목록 (pattern 은 경로에 포함될 문자열, 예: '.kt' 또는 'controller').",
     "parameters": {"type": "object", "properties": {"repo": {"type": "string"}, "pattern": {"type": "string"}},
                    "required": ["repo"]}},
    {"name": "report_candidate", "description": "도구가 놓친 취약 후보 하나를 보고한다 (여러 번 호출 가능).",
     "parameters": {"type": "object", "properties": {
         "type": {"type": "string", "enum": sorted(store.AI_TYPES)},
         "cat": {"type": "string", "description": "예: SQLI, CMDI, PATH, SSRF, XSS, SSTI, XXE, DESER, AUTHZ, IDOR, MASS_ASSIGN, STATE, CRYPTO"},
         "priority": {"type": "string", "enum": ["P1", "P2", "P3"]},
         "title": {"type": "string"}, "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"},
         "fid": {"type": "string"}, "reason": {"type": "string"},
         "evidence": {"type": "array", "items": {"type": "object", "properties": {
             "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}, "note": {"type": "string"}}}},
         "questions": {"type": "array", "items": {"type": "string"}},
         "request_template": {"type": "string"}},
         "required": ["type", "title", "repo", "file", "line", "reason"]}},
    {"name": "finish", "description": "이 레포 점검을 마친다.",
     "parameters": {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}},
]


def _json_protocol_prompt(tools) -> str:
    lines = "\n".join(f"- {t['name']}: {t['description']} 인자: {json.dumps(t['parameters']['properties'], ensure_ascii=False)}" for t in tools)
    return ("\n\n[도구 사용 방법] 한 번에 하나의 도구만, 아래 형식의 JSON 하나만 출력해라. 다른 글은 쓰지 마라.\n"
            '{"tool": "도구이름", "args": {...}}\n사용 가능한 도구:\n' + lines)


def _parse_json_action(text: str):
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
        return d if isinstance(d, dict) and "tool" in d else None
    except ValueError:
        return None


def _loop(cl: Client, system: str, user: str, tools: list[dict], ws: Workspace, handlers: dict, finish_names: set,
          max_steps: int, log, stop, force_msg: str) -> tuple[dict | None, list, dict]:
    """도구 호출 루프. handlers: 종료/기록용 도구 이름 -> fn(args) (반환값은 도구 결과로 모델에 전달)."""
    mode = cl.tool_mode
    native = mode in ("auto", "native")
    spec = [{"type": "function", "function": t} for t in tools]
    msgs = [{"role": "system", "content": system + ("" if native else _json_protocol_prompt(tools))},
            {"role": "user", "content": user}]
    trace, usage, final = [], {"prompt_tokens": 0, "completion_tokens": 0}, None
    for step in range(max_steps + 2):
        if stop():
            raise LLMError("중지됨")
        if step >= max_steps:
            msgs.append({"role": "user", "content": force_msg + ("" if native else " (JSON 형식으로)")})
        try:
            res = cl.chat(msgs, tools=spec if native else None)
        except LLMError as e:
            if native and mode == "auto" and re.search(r"(?i)tool|function", str(e)):
                log("  [ai] 모델이 도구 호출을 지원하지 않아 JSON 모드로 전환")
                native = False
                msgs[0]["content"] = system + _json_protocol_prompt(tools)
                continue
            raise
        for k in usage:
            usage[k] += int(res["usage"].get(k) or 0)
        m = res["message"]
        calls = []
        if native and m.get("tool_calls"):
            msgs.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": m["tool_calls"]})
            for tc in m["tool_calls"]:
                try:
                    args = json.loads(tc["function"].get("arguments") or "{}")
                except ValueError:
                    args = {}
                calls.append((tc.get("id"), tc["function"]["name"], args))
        else:
            act = _parse_json_action(m.get("content") or "")
            msgs.append({"role": "assistant", "content": m.get("content") or ""})
            if not act:
                msgs.append({"role": "user", "content": "도구를 호출해서 진행하거나, 끝났으면 " + "/".join(sorted(finish_names)) + " 를 호출해라."})
                if step >= max_steps + 1:
                    break
                continue
            calls.append((None, act["tool"], act.get("args") or {}))
        for tid, name, args in calls:
            if name in handlers:
                out = handlers[name](args)
                if name in finish_names:
                    final = args
                    break
            else:
                out = ws.call(name, args)
                log(f"  [ai] {name}({json.dumps(args, ensure_ascii=False)[:120]})")
            txt = json.dumps(out, ensure_ascii=False, default=str)
            if len(txt) > MAX_TOOL_OUT:
                txt = txt[:MAX_TOOL_OUT] + "...(잘림)"
            trace.append({"tool": name, "args": {k: (v if len(str(v)) < 200 else str(v)[:200]) for k, v in (args or {}).items()},
                          "result_chars": len(txt)})
            if native and tid is not None:
                msgs.append({"role": "tool", "tool_call_id": tid, "content": txt})
            else:
                msgs.append({"role": "user", "content": f"[{name} 결과]\n{txt}"})
        if final is not None:
            break
    return final, trace, usage


def review_candidate(state, cand: dict, snippets: list[dict], log=print, stop=lambda: False, mode: str = "verify") -> dict:
    """mode: verify(검증+정제) / sink(취약 sink 재검증)"""
    cl = Client()
    ws = Workspace(state)
    system = SYSTEM + (SINK_ADDENDUM if mode == "sink" else REFINE_ADDENDUM)
    final, trace, usage = _loop(cl, system, packet_text(cand, snippets), TOOLS, ws, {"submit_verdict": lambda a: {"ok": True}},
                                {"submit_verdict"}, int(cl.s.get("LLM_MAX_STEPS") or 15), log, stop,
                                "도구 호출 한도에 도달했다. 지금까지 확인한 내용으로 submit_verdict 를 호출해라.")
    if final is None:
        raise LLMError("AI 가 판정을 제출하지 않았습니다")
    prio = (final.get("priority") or "").upper()
    rec = store.add_verdict(cand["key"], final.get("verdict", "UNSURE"), final.get("reason", ""), "llm",
                            cl.model, final.get("confidence", ""), final.get("evidence"),
                            {"mode": mode, "test_request": (final.get("test_request") or "")[:4000], "steps": len(trace),
                             "tools": trace[:40], "usage": usage, "type": cand["type"], "title": cand["title"],
                             "priority": prio if prio in ("P1", "P2", "P3") else "",
                             "duplicate_of": (final.get("duplicate_of") or "")[:40],
                             "sink_check": final.get("sink_check") if isinstance(final.get("sink_check"), (dict, list, str)) else None})
    for cz in final.get("custom_sanitizers") or []:
        try:
            store.add_correction({"op": "add_sanitizer", "name": cz.get("name"), "recv": cz.get("recv", ""), "cats": cz.get("cats") or [],
                                  "file": cz.get("file", ""), "line": cz.get("line", 0), "reason": cz.get("reason", "")},
                                 by=f"ai:{cl.model}", from_key=cand["key"], status="proposed")
        except (ValueError, TypeError) as e:
            log(f"  [ai] 검증 함수 제안 무시: {e}")
    for c in final.get("corrections") or []:
        try:
            store.add_correction(c, by=f"ai:{cl.model}", from_key=cand["key"], status="proposed")
        except ValueError as e:
            log(f"  [ai] 보정 무시: {e}")
    return rec


def repo_packet(state, repo: str) -> str:
    g = state.g
    inv = g.inventory.get(repo, {})
    ents = [(fid, e) for fid, e in g.entries.items() if e["repo"] == repo]
    lines = [f"# 레포 {repo}", f"역할: {inv.get('role', '?')} / 언어: {inv.get('primary_language', '?')} / 프레임워크: {', '.join(inv.get('frameworks', []))}",
             f"\n## 진입점 {len(ents)}개 (fid | 메서드 경로 | 노출 | 인증)"]
    for fid, e in ents[:200]:
        lines.append(f"- {fid} | {e['method']} {e['path']} | {(g.exposure.get(fid) or {}).get('status')} | {(g.auth.get(fid) or {}).get('status')}")
    have = [c for c in state.candidates if c["repo"] == repo]
    lines.append(f"\n## 이미 뽑힌 후보 {len(have)}개 (다시 보고하지 말 것)")
    for c in have[:250]:
        lines.append(f"- [{c['type']}/{c['cat']}] {c['title']} @ {c['file']}:{c['line']}")
    b = (state.blind or {}).get("repos", {}).get(repo, {})
    lines.append("\n## 사각지대")
    lines.append(f"- 파싱한 파일 {b.get('parsed_files', 0)}개, 지원 안 되는 파일 {b.get('unsupported', {})}, 건너뛴 파일 {b.get('skipped', {})}")
    sk = (g.blind.get(repo) or {}).get("skipped", {})
    for reason, files in sk.items():
        lines.append(f"  - {reason}: {', '.join(files[:15])}")
    un = [u for u in g.unresolved if g.funcs.get(u.get("caller"), {}).get("repo") == repo][:40]
    if un:
        lines.append("- 연결 못 한 호출: " + "; ".join(f"{u['name']}@{g.funcs[u['caller']]['file']}:{u['line']}" for u in un))
    hu = [h for h in g.http_unlinked if h["repo"] == repo][:30]
    if hu:
        lines.append("- 대상 모르는 HTTP 호출: " + "; ".join(f"{h['file']}:{h['line']} {h['url'][:60]}" for h in hu))
    files = sorted({f for r, f in state.files if r == repo})
    lines.append(f"\n## 분석된 파일 {len(files)}개 (일부)\n" + "\n".join(files[:300]))
    return "\n".join(lines)


def discover_repo(state, repo: str, log=print, stop=lambda: False) -> dict:
    cl = Client()
    ws = Workspace(state)
    found = []
    existing = {(c["file"], c["title"]) for c in state.candidates if c["repo"] == repo}

    def report(a):
        if (a.get("file"), a.get("title")) in existing:
            return {"ok": False, "error": "이미 있는 후보"}
        try:
            rec = store.add_ai_candidate({**a, "repo": a.get("repo") or repo}, by=f"ai:{cl.model}")
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        found.append(rec)
        log(f"  [ai] + 후보 [{rec['priority']}] {rec['type']}/{rec['cat']} {rec['title']} @ {rec['file']}:{rec['line']}")
        return {"ok": True, "key": rec["key"]}
    final, trace, usage = _loop(cl, DISCOVER_SYSTEM, repo_packet(state, repo), DISCOVER_TOOLS, ws,
                                {"report_candidate": report, "finish": lambda a: {"ok": True}}, {"finish"},
                                int(cl.s.get("LLM_DISCOVER_STEPS") or 30), log, stop,
                                "도구 호출 한도에 도달했다. 남은 후보가 있으면 report_candidate 로 보고하고 finish 를 호출해라.")
    return {"repo": repo, "found": found, "summary": (final or {}).get("summary", ""), "steps": len(trace), "usage": usage}
