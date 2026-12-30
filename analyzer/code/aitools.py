"""AI 가 부르는 도구 함수를 진입점으로 올린다. 인자는 모델이 채운다 — 모델은 대화 상대의 말이나 읽은 글(웹 쪽 · 메일 · 파일 · 저장소)이 시키는 대로 채우므로 바깥에서 온 값이다.

두 갈래로 나눠 적는다.
- MCP : 다른 프로그램(에이전트)이 규약으로 부르는 도구. 파이썬 · JS 의 등록은 frameworks.py 가 하고, 여기서는 Go · 자바 · 코틀린 · C# 을 본다.
- TOOL: 같은 프로그램 안의 에이전트가 부르는 도구 (LangChain · LlamaIndex · CrewAI · OpenAI Agents · Pydantic-AI · smolagents · Semantic Kernel · AI SDK · Mastra …)
프레임워크 이름보다 등록하는 모양(형 · 데코레이터 · 물려받은 클래스 · 넘긴 함수)으로 본다."""
from __future__ import annotations

from . import bangs
from .tooltables import Tables

_GO_ASK = frozenset(("CallToolRequest", "ReadResourceRequest", "GetPromptRequest", "CallToolParamsRaw", "ServerRequest"))
_GO_RUN = frozenset(("Call", "Execute", "Invoke", "Run", "InvokableRun", "StreamableRun"))
_GO_TELL = frozenset(("Description", "Info", "Schema", "InputSchema", "Definition", "Manifest", "McpManifest"))
_PY_FROM = ("langchain", "langgraph", "crewai", "llama_index", "llama-index", "smolagents", "pydantic_ai", "semantic_kernel", "claude_agent_sdk", "claude_code_sdk", "autogen", "ag2",
            "haystack", "google.adk", "strands", "agno", "phi.", "agentscope", "camel.", "transformers", "agents", "tool", "mcp")
_PY_DECO = frozenset(("tool", "function_tool", "kernel_function", "ai_function", "ai_callable", "register_tool", "register_as_tool", "tool_plain"))
_PY_OWN = frozenset(("tool", "tool_plain", "register_for_execution", "function_tool"))
_PY_BASE = frozenset(("BaseTool", "StructuredTool", "AsyncBaseTool", "BuiltinTool", "BuiltInTool", "ToolBase", "BaseFunctionTool"))
_PY_RUN = frozenset(("_run", "_arun", "forward", "run_impl", "run_async", "_execute", "execute"))
_PY_MAKE = frozenset(("from_function", "from_defaults", "Tool", "FunctionTool", "StructuredTool", "register_function"))
_JS_FROM = ("\"ai\"", "'ai'", "langchain", "@ai-sdk/", "claude-agent-sdk", "claude-code", "@openai/agents", "@mastra/", "llamaindex", "@voltagent", "genkit", "@copilotkit", "beeai", "@strands")
_JS_MAKE = frozenset(("tool", "createTool", "dynamicTool", "defineTool", "betaZodTool", "DynamicTool", "DynamicStructuredTool", "FunctionTool"))
_JS_RUN = frozenset(("execute", "func", "handler", "run", "call", "invoke", "action"))
_JS_BASE = frozenset(("StructuredTool", "Tool", "DynamicTool", "BaseTool", "ToolParams"))
_JVM_FROM = ("springframework.ai", "springaicommunity", "langchain4j", "io.quarkiverse.mcp", "modelcontextprotocol", "semantickernel", "agentscope", "google.adk", "solon.ai")
_JVM_DECO = frozenset(("Tool", "McpTool", "ToolMapping", "DefineKernelFunction", "McpResource", "McpPrompt"))
_CS_DECO = frozenset(("McpServerTool", "McpServerResource", "McpServerPrompt", "KernelFunction"))


def _leaf(s: str) -> str:
    """`*mcp.CallToolRequest` → CallToolRequest · `mcp.ServerRequest[*mcp.X]` → ServerRequest"""
    s = (s or "").split("[")[0].split("<")[0].strip().lstrip("*&")
    return s.rsplit(".", 1)[-1].strip()


def _imports(lines: list, word: str, froms: tuple) -> bool:
    """파이썬 파일이 `word` 를 AI 도구 묶음에서 가져오는가"""
    held = ""
    for l in lines:
        s = l.strip()
        if s.startswith("from ") and " import " in s:
            mod, names = s[5:].split(" import ", 1)
            held = mod.strip() if "(" in names and ")" not in names else ""
            got = names
        elif s.startswith("import "):
            mod, got, held = s[7:], s[7:], ""
        elif held:
            mod, got = held, s
            held = "" if ")" in s else held
        else:
            continue
        if word in got.replace("(", " ").replace(")", " ").replace(",", " ").split() and any(f in mod.lower() for f in froms):
            return True
    return False


class _Finder:
    def __init__(self, fw):
        self.fw, self.g, self.raw, self._served = fw, fw.g, {}, None

    def end_line(self, repo: str, file: str, c: dict) -> int:
        """호출이 끝나는 줄 (`cid` 는 파일 안의 바이트 자리다)"""
        k = (repo, file)
        if k not in self.raw:
            try:
                self.raw[k] = bangs.fixed((self.g.root / repo / file).read_bytes(), "kotlin" if file.endswith((".kt", ".kts")) else "swift" if file.endswith(".swift") else "")
            except OSError:
                self.raw[k] = b""
        z = str(c.get("cid") or "0:0").split(":")[1]
        return self.raw[k].count(b"\n", 0, int(z)) + 1 if z.isdigit() else c["line"]

    def named(self, repo: str, file: str, name: str, cls: str = "") -> dict | None:
        """이름으로 가리킨 함수: 같은 파일이 먼저다"""
        name = name.strip()
        for pre in ("self.", "this.", "cls."):
            name = name.removeprefix(pre)
        name = name.rsplit(".", 1)[-1]
        if not name.replace("$", "_").isidentifier():
            return None
        fs = [self.g.funcs[x] for x in self.g.by_name.get((repo, name), [])[:40]]
        fs = [f for f in fs if f.get("kind") != "file" and f.get("has_body", True)]
        return next((f for f in fs if f["file"] == file and (not cls or f.get("cls") == cls)), None) or next((f for f in fs if f["file"] == file), None) or (fs[0] if len(fs) == 1 else None)

    def served(self) -> set:
        """MCP 묶음을 쓰는 저장소: 표에 적은 도구를 다른 프로그램이 부른다"""
        if self._served is None:
            self._served = {r for r, k in Tables(self)._uses().items() if "mcp" in k}
        return self._served

    def tool(self, f: dict, name: str, how: str, file: str, line: int, code: str, note: str = "") -> None:
        self.fw.add(f["id"], "TOOL", f"tool:{name or f['name']}", "llm-tool", file, line, code, note or how)

    # ------------------------------------------------------------------ Go
    def go(self) -> None:
        mcp = set()
        for (repo, file), fns in list(self.fw.by_file.items()):
            if not file.endswith(".go") or file.endswith("_test.go"):
                continue
            for f in fns:
                if any(_leaf(t) in _GO_ASK for t in (f.get("param_types") or {}).values()) and f.get("has_body", True) and len(f.get("params") or []) <= 5:
                    self.fw.add(f["id"], "MCP", f"mcp:{self._go_name(repo, f)}", "mcp", file, f["line"], (self.fw.lines(repo, file) or [""])[f["line"] - 1].strip())
                    mcp.add(repo)
            for c in self.fw.calls_by_file.get((repo, file), []):
                if c["name"] not in ("AddTool", "AddTools", "RegisterTool", "NewServerTool") or not c["args"]:
                    continue
                mcp.add(repo)
                z = self.end_line(repo, file, c)
                for f in fns:
                    if f.get("kind") == "anon" and c["line"] <= f["line"] <= z and f.get("params") and f["id"] not in self.g.entries:
                        self.fw.add(f["id"], "MCP", f"mcp:{self._said(c) or 'tool'}", "mcp", file, c["line"], c["code"])
                last = c["args"][-1]["text"].strip()
                h = self.named(repo, file, last) if last.replace(".", "_").isidentifier() else None
                if h and h["id"] not in self.g.entries and h.get("params"):
                    self.fw.add(h["id"], "MCP", f"mcp:{self._said(c) or h['name']}", "mcp", file, c["line"], c["code"])
        # 도구 하나를 형 하나로 적은 것: 이름 · 설명을 돌려주는 메서드와 부르는 메서드를 함께 가진 형
        for (repo, name), cs in list(self.g.classes.items()):
            for c in cs:
                ms = [m for m in self.fw.methods_of(c) if m.get("lang") == "go"]
                have = {m["name"] for m in ms}
                if not have & _GO_TELL or not ("Name" in have or "Info" in have or repo in mcp or name.endswith("Tool")):
                    continue
                for m in ms:
                    if m["name"] in _GO_RUN and len(m.get("params") or []) >= 2 and m["id"] not in self.g.entries:
                        self.tool(m, name, "도구로 등록하는 형", m["file"], m["line"], f"func ({name}) {m['name']}")

    def _go_name(self, repo: str, f: dict) -> str:
        if not f["name"].startswith("<"):
            return f["name"]
        out = [x for x in self.fw.by_file.get((repo, f["file"]), []) if x["line"] <= f["line"] <= (x.get("end_line") or 0) and not x["name"].startswith("<")]
        return max(out, key=lambda x: x["line"])["name"] if out else "tool"

    @staticmethod
    def _said(c: dict) -> str:
        """등록하면서 적은 도구 이름: mcp.NewTool("read_note", …) · &mcp.Tool{Name: "save"}"""
        for a in c["args"]:
            t = a["text"]
            for key in ("NewTool(", "Name:"):
                p = t.find(key)
                if p >= 0 and (q := t[p + len(key):].strip())[:1] == '"':
                    return q[1:].split('"')[0]
        return ""

    # ------------------------------------------------------------------ 자바 · 코틀린 · C#
    def jvm(self) -> None:
        for (repo, file), fns in list(self.fw.by_file.items()):
            if file.endswith((".java", ".kt")):
                deco, fw, meth = _JVM_DECO, "mcp", "MCP"
            elif file.endswith(".cs"):
                deco, fw, meth = _CS_DECO, "mcp", "MCP"
            else:
                continue
            for f in fns:
                a = next((a for a in f.get("annotations") or () if a["name"].removesuffix("Attribute") in deco), None)
                if a is None:
                    continue
                if deco is _JVM_DECO:
                    low = self.fw.text(repo, file).lower()
                    if not any(x in low for x in _JVM_FROM):
                        continue
                    if "langchain4j" in low or "semantickernel" in low:
                        self.tool(f, f["name"], "@" + a["name"], file, a["line"], "@" + a["name"])
                        continue
                if a["name"].startswith("KernelFunction"):
                    self.tool(f, f["name"], "[KernelFunction]", file, a["line"], "[KernelFunction]")
                    continue
                self.fw.add(f["id"], meth, f"mcp:{f['name']}", fw, file, a["line"], "@" + a["name"])

    # ------------------------------------------------------------------ 파이썬
    def python(self) -> None:
        for (repo, file), fns in list(self.fw.by_file.items()):
            if not file.endswith(".py"):
                continue
            lines = self.fw.lines(repo, file)
            for f in fns:
                for a in f.get("annotations") or ():
                    nm, recv = a["name"], a.get("recv") or ""
                    if f["id"] in self.g.entries:
                        break
                    if not recv and nm in _PY_DECO and _imports(lines, nm, _PY_FROM) or recv and nm in _PY_OWN and ("agent" in recv.lower() or nm == "register_for_execution" or "tool" in recv.lower()):
                        self.tool(f, f["name"], f"@{recv + '.' if recv else ''}{nm}", file, a["line"], f"@{recv + '.' if recv else ''}{nm}")
            self._tables(repo, file, fns, lines)
            for c in self.fw.calls_by_file.get((repo, file), []):
                if not c["args"]:
                    continue
                if c["name"] not in _PY_MAKE and "tool" in c["name"].lower():          # ToolMetadata(name=…, input_schema=…, handler=self.read_file)
                    kw = {a.get("name"): a["text"] for a in c["args"] if a.get("name")}
                    told = next((kw[k] for k in ("handler", "func", "fn", "function", "callback", "coroutine", "execute") if k in kw), "")
                    h = self.named(repo, file, told) if told and any(k in kw for k in ("description", "input_schema", "inputSchema", "parameters", "schema", "args_schema")) else None
                    if h and h["id"] not in self.g.entries and h.get("params"):
                        if repo in self.served():
                            self.fw.add(h["id"], "MCP", f"mcp:tool:{h['name']}", "mcp", file, c["line"], c["code"], c["name"])
                        else:
                            self.tool(h, h["name"], c["name"], file, c["line"], c["code"])
                    continue
                if c["name"] not in _PY_MAKE:
                    continue
                recv = _leaf(c.get("recv") or "")
                if c["name"] in ("from_function", "from_defaults"):
                    if recv not in ("StructuredTool", "Tool", "FunctionTool", "BaseTool"):
                        continue
                elif not _imports(lines, c["name"], _PY_FROM):
                    continue
                told = next((a for a in c["args"] if a.get("name") in ("func", "fn", "function", "coroutine", "async_fn", "callable")), None)
                if told is None:
                    told = next((a for a in c["args"] if not a.get("name") and not a["literal"]), None)
                if told is None:
                    continue
                if told["text"].startswith("lambda"):
                    self._lambda(c, told["text"])
                    continue
                h = self.named(repo, file, told["text"])
                if h and h["id"] not in self.g.entries and h.get("params"):
                    self.tool(h, h["name"], c["name"], file, c["line"], c["code"])
        for (repo, name), cs in list(self.g.classes.items()):
            for c in cs:
                if not (c.get("file") or "").endswith(".py"):
                    continue
                bases = {_leaf(b) for b in c.get("bases") or ()}
                if not (bases & _PY_BASE or bases & {"Tool", "FunctionTool"} and any(_imports(self.fw.lines(repo, c["file"]), b, _PY_FROM) for b in bases)):
                    continue
                for m in self.fw.methods_of(c):
                    if m["name"] in _PY_RUN and m["id"] not in self.g.entries and m.get("params"):
                        self.tool(m, name, "도구 클래스", m["file"], m["line"], f"class {name} · {m['name']}")

    def _lambda(self, c: dict, text: str) -> None:
        """Tool(func=lambda q: os.system(q)): 이름 없는 식은 함수로 적히지 않는다. 그 인자를 모델이 채운 값으로 적어 둔다"""
        assigns = self.g.funcs[c["caller"]].setdefault("assigns", {})
        for nm in text[6:].split(":", 1)[0].split(","):
            nm = nm.split("=")[0].strip().lstrip("*")
            if nm.isidentifier() and not assigns.get(nm):    # 같은 이름을 다른 데서도 쓰면 섞이므로 두지 않는다
                assigns[nm] = [{"idents": [], "sources": ["model.tool_calls (도구 인자)"], "line": c["line"], "text": text[:150], "calls": [], "free": []}]

    def _tables(self, repo: str, file: str, fns: list, lines: list) -> None:
        """소켓 · 표준입력 · 웹소켓으로 받은 명령을 이름으로 골라 부르는 표: handlers = {"get": self.get, …} · handlers.get(kind)(**params)"""
        text = "\n".join(lines)
        if "(**" not in text or "json.loads" not in text or not any(k in text for k in (".recv(", "websocket", "sys.stdin", "StreamReader", ".readline(")):
            return
        for f in fns:
            body = lines[f["line"] - 1:f.get("end_line") or f["line"]]
            if not any("(**" in l for l in body) or not any(".get(" in l or "[" in l for l in body):
                continue
            got = []
            for i, l in enumerate(body):
                key, sep, to = l.strip().rstrip(",").partition(":")
                if sep and key[:1] in "\"'" and key[-1:] == key[:1] and to.strip().replace(".", "_").isidentifier() and (h := self.named(repo, file, to.strip(), f.get("cls") or "")):
                    got.append((h, key.strip("\"'"), f["line"] + i, l.strip()))
            for h, key, no, code in got if len(got) >= 2 else ():
                if h["id"] not in self.g.entries and h.get("params"):
                    self.fw.add(h["id"], "RPC", f"rpc:{key}", "socket-rpc", file, no, code, "소켓으로 받은 명령 이름으로 고르는 처리기 표의 함수")

    # ------------------------------------------------------------------ JS / TS
    def js(self) -> None:
        for (repo, file), fns in list(self.fw.by_file.items()):
            if not file.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".mts")):
                continue
            made = [c for c in self.fw.calls_by_file.get((repo, file), []) if c["name"] in _JS_MAKE and c["args"] and c.get("kind") != "inline"]
            text = self.fw.text(repo, file) if made or any(f["name"] in ("_call", "call") and f.get("cls") for f in fns) else ""
            if not text or not any(x in text for x in _JS_FROM):
                continue
            for c in made:
                if c.get("recv") not in ("", None, "new") and not c["name"].startswith(("create", "dynamic", "define")):
                    continue
                z = self.end_line(repo, file, c)
                own = [f for f in fns if c["line"] <= f["line"] <= z and f.get("params") and (f["name"] in _JS_RUN or f["name"] == f"<callback:{c['name']}>")]
                h = min(own, key=lambda f: f["line"]) if own else None
                if h is None:
                    for a in c["args"]:
                        t = a["text"].strip()
                        if t.isidentifier():
                            h = self.named(repo, file, t)
                        for key in sorted(_JS_RUN) if h is None else ():
                            p = t.find(key + ":")
                            if p >= 0 and (q := t[p + len(key) + 1:].split(",")[0].split("}")[0].strip()).replace(".", "_").isidentifier():
                                h = self.named(repo, file, q)
                                break
                        if h:
                            break
                if h and h["id"] not in self.g.entries and h.get("params"):
                    self.tool(h, self._js_name(c) or self._js_key(repo, file, c) or h["name"], c["name"], file, c["line"], c["code"])
            for f in fns:
                if f["name"] in ("_call", "call") and f.get("cls") and f["id"] not in self.g.entries and f.get("params"):
                    cs = [c for c in self.g.classes.get((repo, f["cls"]), []) if c.get("file") == file]
                    if any(_leaf(b) in _JS_BASE for c in cs for b in c.get("bases") or ()):
                        self.tool(f, f["cls"], "도구 클래스", file, f["line"], f"class {f['cls']} · {f['name']}")

    def _js_key(self, repo: str, file: str, c: dict) -> str:
        """도구를 담은 자리의 이름: getOrder: tool({…}) · const getOrder = tool({…})"""
        ls = self.fw.lines(repo, file) or [""]
        left = ls[min(c["line"], len(ls)) - 1].split(c["name"] + "(")[0].split(c["name"] + "<")[0].rstrip()
        if left[-1:] not in (":", "="):
            return ""
        name = left[:-1].split(":")[0].split("//")[0].strip().rsplit(" ", 1)[-1].strip("\"'`{,( ")
        return name if name.replace("$", "_").replace("-", "_").isidentifier() else ""

    @staticmethod
    def _js_name(c: dict) -> str:
        for a in c["args"]:
            t = a["text"]
            for key in ("name:", "id:"):
                p = t.find(key)
                if p >= 0 and (q := t[p + len(key):].strip())[:1] in "\"'`":
                    return q[1:].split(q[0])[0]
        return ""


def add(fw) -> None:
    f = _Finder(fw)
    f.go()
    f.jvm()
    f.python()
    f.js()
    Tables(f).run()
