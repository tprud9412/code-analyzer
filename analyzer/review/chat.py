"""AI 에게 자유 질문 (대시보드 채팅).

예) "이 취약점 API 가 뭔지 알려줘", "이 레포에서 파일 업로드 처리하는 곳 찾아봐", "이 함수 누가 불러?"
- 지금 화면에서 보고 있는 것(후보/취약점/함수/레포)을 맥락으로 붙인다.
- AI 는 코드 읽기/검색/호출 관계/진입점/후보 조회 도구를 써서 직접 확인하고 답한다.
- 대화는 메모리에 두고 output/review/chats.jsonl 에도 남긴다.
"""
from __future__ import annotations

import json
import re
import secrets
import threading
import time

from . import store
from .agent import DISCOVER_TOOLS, MAX_TOOL_OUT, Workspace, packet_text, _parse_json_action
from .llm import Client, LLMError

CHAT_SYSTEM = """너는 소스코드 보안 분석을 돕는 조수다. 사용자는 여러 레포로 된 서비스를 점검하는 보안 담당자다.
정적 분석 도구가 만든 호출 그래프, 진입점(API), 검토 후보, 사각지대 정보가 있고, 너는 도구로 실제 코드를 읽을 수 있다.

원칙:
- 질문에 답하기 전에 필요한 만큼 도구로 직접 확인해라. 추측은 추측이라고 밝혀라.
- 코드 위치는 반드시 `레포/파일:라인` 형식으로 적어라 (예: grp/order-service/src/main/java/A.java:42). 화면에서 눌러 열 수 있다.
- API(진입점)를 설명할 때는 메서드·경로, 외부 노출 여부와 게이트웨이 경로, 인증, 받는 입력, 내부에서 어디까지 가는지(서비스 → DB 등)를 정리해라.
- 취약점을 설명할 때는 어떤 입력이 어떤 경로로 위험 지점에 가는지, 막는 장치가 있는지, 확인하려면 어떤 요청을 보내면 되는지 알려줘라.
- 검토 후보를 가리킬 때는 후보 key 를 함께 적어라 (예: [key:ab12cd34ef56]).
- 한국어로 간결하게. 표나 목록을 써도 된다.

결과는 대화로만 끝내지 말고 데이터로 남겨라 (화면 목록에 바로 반영된다):
- 사용자가 '검증해봐/확인해봐/맞는지 봐' 처럼 판단을 요청하면, 확인한 뒤 해당 후보마다 record_verdict 로 판정을 저장해라.
  (후보 key 를 모르면 search_candidates 로 먼저 찾는다. 위험 함수 지점을 점검했다면 sink_check 도 채운다)
- 사용자가 '찾아봐/더 있는지 봐' 처럼 탐색을 요청해서 새 위험 지점을 찾으면, 이미 있는 후보인지 search_candidates 로 확인하고
  없는 것만 add_candidate 로 추가해라.
- 호출 관계가 빠지거나 틀렸거나, 서비스 이름이 어느 레포인지 알아냈으면 propose_correction 으로 보정 제안을 남겨라.
- 단순 설명 질문에는 저장하지 않는다. 저장했으면 답에 무엇을 저장했는지 짧게 적어라."""

CHAT_TOOLS = [t for t in DISCOVER_TOOLS if t["name"] not in ("report_candidate", "finish")] + [
    {"name": "search_candidates", "description": "검토 후보(취약 후보) 검색. text 는 경로/함수/파일/레포/근거 일부, type 은 INJECTION/AUTHZ/MASS_ASSIGN/TEMPLATE/STATE_SKIP 등.",
     "parameters": {"type": "object", "properties": {"text": {"type": "string"}, "type": {"type": "string"}, "repo": {"type": "string"}}}},
    {"name": "get_candidate", "description": "후보 하나의 전체 근거 (key 로).",
     "parameters": {"type": "object", "properties": {"key": {"type": "string"}}, "required": ["key"]}},
    {"name": "repo_overview", "description": "레포 요약: 역할, 진입점 수, 다른 레포와의 연결, AI 구조 분석 메모.",
     "parameters": {"type": "object", "properties": {"repo": {"type": "string"}}, "required": ["repo"]}},
    {"name": "record_verdict", "description": "후보 하나에 대한 판정을 저장 (검증 결과로 목록에 반영).",
     "parameters": {"type": "object", "properties": {
         "key": {"type": "string"}, "verdict": {"type": "string", "enum": list(store.VERDICTS)},
         "confidence": {"type": "string", "enum": ["high", "medium", "low"]}, "reason": {"type": "string"},
         "evidence": {"type": "array", "items": {"type": "object", "properties": {
             "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}, "note": {"type": "string"}}}},
         "test_request": {"type": "string"}, "priority": {"type": "string", "enum": ["P1", "P2", "P3"]},
         "sink_check": {"type": "object", "properties": {"sink": {"type": "string"}, "tainted_arg": {"type": "string"},
                                                         "path": {"type": "string"}, "sanitizer": {"type": "string"},
                                                         "reachability": {"type": "string"}}}},
         "required": ["key", "verdict", "reason"]}},
    {"name": "add_candidate", "description": "새로 찾은 취약 후보를 검토 대상에 추가 (이미 있는지 search_candidates 로 먼저 확인).",
     "parameters": {"type": "object", "properties": {
         "type": {"type": "string", "enum": sorted(store.AI_TYPES)}, "cat": {"type": "string"},
         "priority": {"type": "string", "enum": ["P1", "P2", "P3"]}, "title": {"type": "string"},
         "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}, "fid": {"type": "string"},
         "reason": {"type": "string"}, "request_template": {"type": "string"},
         "evidence": {"type": "array", "items": {"type": "object", "properties": {
             "repo": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}, "note": {"type": "string"}}}}},
         "required": ["type", "title", "repo", "file", "line", "reason"]}},
    {"name": "propose_correction", "description": "호출 관계/레포 연결/서비스 이름 보정 제안 (사람이 승인하면 재분석 때 반영).",
     "parameters": {"type": "object", "properties": {
         "op": {"type": "string", "enum": ["add_edge", "remove_edge", "add_entry", "add_link", "alias"]},
         "src": {"type": "string"}, "dst": {"type": "string"}, "fid": {"type": "string"}, "method": {"type": "string"},
         "path": {"type": "string"}, "src_repo": {"type": "string"}, "dst_repo": {"type": "string"}, "kind": {"type": "string"},
         "etype": {"type": "string", "enum": ["call", "http", "event"]}, "name": {"type": "string"}, "repo": {"type": "string"},
         "reason": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}},
         "required": ["op", "reason"]}},
]
VERDICT_LABEL = store.VERDICTS


class ChatWorkspace(Workspace):
    def __init__(self, state, on_data=None, model=""):
        super().__init__(state)
        self.on_data = on_data or (lambda ev: None)
        self.by = f"chat:{model}" if model else "chat"

    # ---------------------------------------------------------- 데이터로 남기기
    def record_verdict(self, key, verdict, reason="", confidence="", evidence=None, test_request="", priority="", sink_check=None):
        c = self.st.cand_by_key.get(key)
        if not c:
            return {"error": "없는 후보 key (search_candidates 로 확인)"}
        rec = store.add_verdict(key, verdict, reason, "chat", self.by, confidence, evidence,
                                {"test_request": (test_request or "")[:4000], "priority": (priority or "").upper()[:2],
                                 "sink_check": sink_check if isinstance(sink_check, dict) else None,
                                 "mode": "sink" if sink_check else "verify", "type": c["type"], "title": c["title"]})
        self.on_data({"kind": "data", "op": "verdict", "key": key, "text": f"판정 저장: {c['title']} → {VERDICT_LABEL.get(rec['verdict'], rec['verdict'])}"})
        return {"ok": True, "saved": rec["verdict"]}

    def add_candidate(self, **a):
        existing = {(x["repo"], x["file"], x["title"]) for x in self.st.candidates}
        if (a.get("repo"), a.get("file"), a.get("title")) in existing:
            return {"ok": False, "error": "이미 있는 후보"}
        if a.get("repo") not in self.g.aliases:
            return {"ok": False, "error": f"없는 레포: {a.get('repo')}"}
        try:
            rec = store.add_ai_candidate(a, by=self.by)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        with self.st.lock:
            self.st._merge_ai_candidates()
        self.on_data({"kind": "data", "op": "candidate", "key": rec["key"], "text": f"후보 추가: [{rec['priority']}] {rec['title']} ({rec['repo']}/{rec['file']}:{rec['line']})"})
        return {"ok": True, "key": rec["key"]}

    def propose_correction(self, **a):
        try:
            rec = store.add_correction(a, by=self.by, from_key="chat", status="proposed")
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        what = (f"{rec['name']} → {rec['repo']}" if rec["op"] == "alias" else f"{rec['src_repo']} → {rec['dst_repo']}" if rec["op"] == "add_link"
                else f"{rec.get('src') or rec.get('fid')} → {rec.get('dst') or rec.get('path')}")
        self.on_data({"kind": "data", "op": "correction", "text": f"보정 제안 저장 ({rec['op']}): {what} — 설정 탭/서비스 맵에서 승인"})
        return {"ok": True, "id": rec["id"]}

    def search_candidates(self, text="", type="", repo=""):  # noqa: A002
        q = (text or "").lower()
        out = []
        for c in self.st.candidates:
            if type and c["type"] != type.upper() or repo and c["repo"] != repo:
                continue
            hay = (c["title"] + " " + c["repo"] + " " + c["file"] + " " + c.get("fn", "") + " " + " ".join(c.get("flags", []))).lower()
            if q and q not in hay:
                continue
            en = c.get("entry") or {}
            out.append({"key": c["key"], "type": c["type"], "cat": c["cat"], "priority": c["priority"], "title": c["title"],
                        "at": f"{c['repo']}/{c['file']}:{c['line']}", "route": f"{en.get('method', '')} {en.get('path', '')}".strip(),
                        "flags": c.get("flags", [])[:3]})
            if len(out) >= 40:
                break
        return {"candidates": out}

    def get_candidate(self, key):
        c = self.st.cand_by_key.get(key)
        if not c:
            return {"error": "후보 없음"}
        vd = (store.verdicts().get(key) or {}).get("current")
        return {"candidate": {k: c.get(k) for k in ("key", "type", "cat", "priority", "title", "repo", "file", "line", "fid", "fn",
                                                     "entry", "flags", "facts", "questions", "request_template")},
                "evidence": c.get("evidence", [])[:30], "review": vd}

    def repo_overview(self, repo):
        g = self.g
        if repo not in g.aliases:
            return {"error": "레포 없음"}
        inv = g.inventory.get(repo, {})
        links = {}
        for e in g.edges:
            if e["type"] in ("http", "event"):
                a, b = g.funcs[e["src"]]["repo"], g.funcs[e["dst"]]["repo"]
                if repo in (a, b) and a != b:
                    k = f"{a} -> {b} ({e['type']})"
                    links[k] = links.get(k, 0) + 1
        note = (store.repo_notes() if store.REVIEW_DIR else {}).get(repo)
        return {"repo": repo, "role": inv.get("role"), "frameworks": inv.get("frameworks"), "aliases": sorted(g.aliases.get(repo, [])),
                "system": (g.systems.get("by_repo") or {}).get(repo), "entries": sum(1 for e in g.entries.values() if e["repo"] == repo),
                "candidates": sum(1 for c in self.st.candidates if c["repo"] == repo), "links": links,
                "ai_note": {k: note.get(k) for k in ("summary", "role", "call_structure", "relations")} if note else None}


def context_text(state, ctx: dict) -> str:
    """화면에서 보고 있거나 끌어다 놓은 것 → AI 에 줄 맥락. ctx = {items:[...]} 또는 항목 하나."""
    if not ctx:
        return ""
    if ctx.get("items"):
        texts = [context_text(state, it) for it in ctx["items"][:10]]
        total, out = 0, []
        for i, t in enumerate(texts, 1):
            if not t:
                continue
            t = t[:max(4000, 40000 // max(1, len(texts)))]
            total += len(t)
            out.append(f"# 첨부 {i}\n{t}")
            if total > 60000:
                break
        return "\n\n".join(out)
    parts = []
    loc = ctx.get("file")
    if loc and isinstance(loc, list) and len(loc) >= 2:
        repo, file, line = loc[0], loc[1], int(loc[2] if len(loc) > 2 else 1)
        r = Workspace(state).read_file(repo, file, max(1, line - 25), line + 25)
        parts.append(f"## 사용자가 첨부한 코드 위치: {repo}/{file}:{line}\n" + (r.get("code") or r.get("error", "")))
    k = ctx.get("candidate")
    if k and k in state.cand_by_key:
        from ..code.candidates import _snippets
        from ..code.logic import SourceCache
        c = state.cand_by_key[k]
        parts.append("## 사용자가 보고 있는 검토 후보\n" + packet_text(c, _snippets(SourceCache(state.root), c, ctx=6, max_blocks=5))[:16000])
    fid = ctx.get("fid")
    if fid and fid in state.g.funcs:
        info = state.node_info(fid)
        parts.append("## 사용자가 보고 있는 함수\n" + json.dumps({x: info.get(x) for x in ("id", "label", "repo", "file", "line", "params", "entry",
                                                                                     "exposure")}, ensure_ascii=False, default=str))
    repo = ctx.get("repo")
    if repo:
        parts.append(f"## 사용자가 보고 있는 레포: {repo}")
    if ctx.get("view"):
        parts.append(f"(현재 화면: {ctx['view']})")
    return "\n\n".join(parts)


def _json_prompt(tools) -> str:
    lines = "\n".join(f"- {t['name']}: {t['description']} 인자: {json.dumps(t['parameters']['properties'], ensure_ascii=False)}" for t in tools)
    return ('\n\n[도구 사용 방법] 도구가 필요하면 다른 글 없이 JSON 하나만 출력: {"tool": "이름", "args": {...}}\n'
            '답할 준비가 되면 JSON 없이 답만 써라.\n사용 가능한 도구:\n' + lines)


class Conversation:
    def __init__(self, cid: str):
        self.id = cid
        self.msgs: list[dict] = []        # 모델에 보내는 대화 (system 제외)
        self.events: list[dict] = []      # 화면 표시용: user / tool / answer / error
        self.running = False
        self.stop = False
        self.created = time.time()
        self.updated = self.created

    @property
    def title(self) -> str:
        q = next((e["text"] for e in self.events if e["kind"] == "user"), "")
        return (q[:40] + ("…" if len(q) > 40 else "")) or "새 대화"

    def summary(self) -> dict:
        return {"conv": self.id, "title": self.title, "running": self.running, "created": self.created,
                "updated": self.updated, "questions": sum(1 for e in self.events if e["kind"] == "user")}


class ChatManager:
    """대화 여러 개를 탭처럼 유지. output/review/chats/<id>.json 에 저장해서 서버를 다시 켜도 남는다."""
    MAX = 100

    def __init__(self):
        self.convs: dict[str, Conversation] = {}
        self.lock = threading.Lock()
        self._loaded_from = None

    def _dir(self):
        return (store.REVIEW_DIR / "chats") if store.REVIEW_DIR else None

    def _load(self):
        d = self._dir()
        if d is None or self._loaded_from == d:
            return
        self._loaded_from = d
        if not d.exists():
            return
        for f in sorted(d.glob("*.json"), key=lambda x: x.stat().st_mtime)[-self.MAX:]:
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                c = Conversation(data["id"])
                c.msgs, c.events = data.get("msgs", []), data.get("events", [])
                c.created, c.updated = data.get("created", time.time()), data.get("updated", time.time())
                self.convs[c.id] = c
            except (ValueError, KeyError, OSError):
                continue

    def save(self, c: Conversation):
        d = self._dir()
        if d is None or not c.events:
            return
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{c.id}.json").write_text(json.dumps({"id": c.id, "created": c.created, "updated": c.updated,
                                                    "msgs": c.msgs, "events": c.events}, ensure_ascii=False), encoding="utf-8")

    def list(self) -> list[dict]:
        with self.lock:
            self._load()
            return [c.summary() for c in sorted(self.convs.values(), key=lambda c: c.created) if c.events]

    def find(self, cid: str | None):
        with self.lock:
            self._load()
            return self.convs.get(cid or "")

    def delete(self, cid: str):
        with self.lock:
            self._load()
            c = self.convs.pop(cid, None)
            if c:
                c.stop = True
            d = self._dir()
            if d is not None and (d / f"{cid}.json").exists():
                (d / f"{cid}.json").unlink()

    def get(self, cid: str | None) -> Conversation:
        with self.lock:
            self._load()
            if cid and cid in self.convs:
                return self.convs[cid]
            c = Conversation(secrets.token_hex(6))
            self.convs[c.id] = c
            if len(self.convs) > self.MAX:
                self.convs.pop(next(iter(self.convs)))
            return c

    def send(self, state, cid: str | None, text: str, ctx: dict) -> Conversation:
        Client()   # 설정/사용 여부 확인
        conv = self.get(cid)
        if conv.running:
            raise RuntimeError("이전 질문에 답하는 중입니다")
        text = (text or "").strip()
        if not text:
            raise ValueError("질문을 입력하세요")
        ctxt = context_text(state, ctx or {})
        ctx = ctx or {}
        label = " · ".join(it.get("label", "") for it in ctx["items"][:10]) if ctx.get("items") else ctx.get("label", "")
        conv.events.append({"kind": "user", "text": text, "context": label, "at": time.time()})
        conv.msgs.append({"role": "user", "content": (ctxt + "\n\n## 질문\n" + text) if ctxt else text})
        conv.running, conv.stop = True, False
        conv.updated = time.time()
        self.save(conv)
        threading.Thread(target=self._run, args=(state, conv), daemon=True).start()
        return conv

    def _run(self, state, conv: Conversation):
        try:
            cl = Client()
            ws = ChatWorkspace(state, on_data=lambda ev: conv.events.append({**ev, "at": time.time()}), model=cl.model)
            native = cl.tool_mode in ("auto", "native")
            spec = [{"type": "function", "function": t} for t in CHAT_TOOLS]
            max_steps = max(int(cl.s.get("LLM_MAX_STEPS") or 15), 8)
            work = list(conv.msgs)
            answer = None
            for step in range(max_steps + 1):
                if conv.stop:
                    raise LLMError("중지됨")
                sysmsg = CHAT_SYSTEM + ("" if native else _json_prompt(CHAT_TOOLS))
                if step == max_steps:
                    work.append({"role": "user", "content": "도구 호출은 여기까지. 지금까지 확인한 내용으로 답해라."})
                try:
                    res = cl.chat([{"role": "system", "content": sysmsg}] + work,
                                  tools=spec if native and step < max_steps else None,
                                  max_tokens=max(int(cl.s.get("LLM_MAX_TOKENS") or 2000), 3000))
                except LLMError as e:
                    if native and cl.tool_mode == "auto" and re.search(r"(?i)tool|function", str(e)):
                        native = False
                        continue
                    raise
                m = res["message"]
                calls = []
                if native and m.get("tool_calls"):
                    work.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": m["tool_calls"]})
                    for tc in m["tool_calls"]:
                        try:
                            args = json.loads(tc["function"].get("arguments") or "{}")
                        except ValueError:
                            args = {}
                        calls.append((tc.get("id"), tc["function"]["name"], args))
                else:
                    act = None if native else _parse_json_action(m.get("content") or "")
                    if not act:
                        answer = (m.get("content") or "").strip()
                        break
                    work.append({"role": "assistant", "content": m.get("content") or ""})
                    calls.append((None, act["tool"], act.get("args") or {}))
                for tid, name, args in calls:
                    conv.events.append({"kind": "tool", "text": f"{name}({json.dumps(args, ensure_ascii=False)[:160]})", "at": time.time()})
                    out = ws.call(name, args)
                    txt = json.dumps(out, ensure_ascii=False, default=str)
                    if len(txt) > MAX_TOOL_OUT:
                        txt = txt[:MAX_TOOL_OUT] + "...(잘림)"
                    if native and tid is not None:
                        work.append({"role": "tool", "tool_call_id": tid, "content": txt})
                    else:
                        work.append({"role": "user", "content": f"[{name} 결과]\n{txt}"})
            answer = answer or "(답을 만들지 못했습니다)"
            conv.msgs.append({"role": "assistant", "content": answer})
            conv.events.append({"kind": "answer", "text": answer, "at": time.time(), "model": cl.model})
            if store.REVIEW_DIR:
                q = next((e["text"] for e in reversed(conv.events) if e["kind"] == "user"), "")
                store._append("chats.jsonl", {"conv": conv.id, "q": q, "a": answer, "model": cl.model, "at": time.time()})
        except Exception as e:  # noqa: BLE001
            conv.events.append({"kind": "error", "text": str(e), "at": time.time()})
            if conv.msgs and conv.msgs[-1]["role"] == "user":
                conv.msgs.pop()     # 실패한 질문은 대화 이력에서 뺀다 (다시 물어볼 수 있게)
        finally:
            conv.running = False
            conv.updated = time.time()
            try:
                self.save(conv)
            except OSError:
                pass


CHATS = ChatManager()
