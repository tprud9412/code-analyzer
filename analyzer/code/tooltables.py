"""AI 가 부르는 도구를 적어 둔 표를 읽는다. 등록 함수에 처리 함수를 바로 넘기지 않는 서버가 많다.

  도구 한 줄      { name: 'export_space', description: '…', inputParams: S, tool: exportSpace }      ToolMetadata(description=…, input_schema=…, handler=self.read)
  도구 클래스     class ReadDataTool implements Tool { name = 'read_data'; description = '…'; async run(params) { … } }
  이름 → 함수     const HANDLERS = { get_logs: getLogs, … }  …  HANDLERS[tool.name](args)              FUNCS = {"weather": weather}  …  FUNCS[call.function.name](**args)

처리 자리에 적힌 것이 함수가 아니면 따라간다: 이름 → 가져온 함수 → 만들어 돌려준 함수(createExportTool(config)) → 감싼 함수(withErrors(run)).
파일을 구문 나무로 읽으며, MCP 나 AI 묶음을 쓰는 저장소만 본다. 정규식을 쓰지 않는다."""
from __future__ import annotations

from ..common import is_test_file
from .extract import _parser

_JS = (".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", ".cts")
_MCP = ("@modelcontextprotocol", "fastmcp", "mcp-framework", "mcp-handler", "mcp-adapter", "mcp-lite", "xmcp", "mcp-nest", "mcp.server", "mcp.types", "mcp")
_AI = ("ai", "openai", "anthropic", "@anthropic-ai", "@ai-sdk", "langchain", "@langchain", "groq", "ollama", "litellm", "@google/genai", "@google/generative-ai", "google.generativeai", "google.genai", "mistralai",
       "@mistralai", "cohere", "bedrock", "@openai", "zhipuai", "dashscope", "together", "llamaindex", "llama_index")
_NEEDS = frozenset(("inputschema", "inputparams", "parameters", "schema", "paramsschema", "params", "argsschema", "inputshape", "zodschema", "paramschema", "parametersschema", "inputs", "arguments", "args",
                    "getinputschema", "getschema", "gettooldescription", "tooldefinition", "definition", "inputmodel", "argsmodel"))
_DOES = ("execute", "handler", "run", "call", "callback", "cb", "func", "fn", "function", "action", "implementation", "invoke", "handle", "tool", "toolhandler", "handlerfn", "perform", "runtool", "arun", "aexecute")
_CLASS_DOES = ("execute", "run", "runtool", "call", "invoke", "handle", "handler", "_run", "_arun", "arun", "aexecute", "__call__", "forward")
_NAMES = ("name", "toolname", "title", "id")
_WRAP = frozenset(("parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "await_expression", "await"))
_FUNC = frozenset(("arrow_function", "function_expression", "function", "method_definition", "lambda", "generator_function", "function_definition", "function_declaration"))
_CLASSES = frozenset(("class_declaration", "class", "class_definition", "abstract_class_declaration"))
_PICK = frozenset(("name", "tool", "toolname", "tool_name", "function_name", "functionname", "fn_name", "func_name", "tool_id", "toolid"))        # 표에서 고르는 이름
_ASKED_MCP = ("CallToolRequestSchema", "registerTool(", ".tool(", ".addTool(", "call_tool", "tools/call")
_ASKED_AI = ("tool_calls", "function_call", "tool_use", "toolCalls", "tool_call", "functionCall", "toolUse")


def _flat(s: str) -> str:
    return s.strip("\"'`").replace("_", "").replace("-", "").lower()


class Tables:
    def __init__(self, finder):
        self.f, self.fw, self.g = finder, finder.fw, finder.g
        self.trees, self.vars, self.spots, self.maps = {}, {}, {}, []

    # ------------------------------------------------------------------ 어느 저장소를 볼 것인가
    def _uses(self) -> dict:
        """저장소 → {'mcp', 'ai'} (가져온 묶음 이름으로)"""
        out: dict = {}
        for (repo, file), fid in self.g.file_scope.items():
            if not file.endswith((*_JS, ".py")):
                continue
            for x in ((self.g.funcs.get(fid) or {}).get("imports") or {}).values():
                mod = str(x.get("mod") or "") if isinstance(x, dict) else ""
                if mod.startswith(("@modelcontextprotocol", "mcp.")) or mod == "mcp" or not mod.startswith((".", "/")) and any(k in mod for k in _MCP[1:-1]):
                    out.setdefault(repo, set()).add("mcp")
                elif mod.split(".")[0] in _AI or mod.split("/")[0] in _AI or mod in _AI:
                    out.setdefault(repo, set()).add("ai")
        return out

    def _tree(self, repo: str, file: str, lang: str):
        k = (repo, file)
        if k not in self.trees:
            try:
                src = (self.g.root / repo / file).read_bytes()
                self.trees[k] = (_parser(lang).parse(src).root_node, src) if len(src) < 1_500_000 else None
            except (OSError, KeyError, ValueError):
                self.trees[k] = None
        return self.trees[k]

    # ------------------------------------------------------------------ 처리 자리에 적힌 것 → 함수
    def _at(self, repo: str, file: str, n) -> dict | None:
        a, z = n.start_point[0] + 1, n.end_point[0] + 1
        fs = [f for f in self.fw.by_file.get((repo, file), ()) if f["line"] == a and f.get("kind") != "file"]
        return next((f for f in fs if f.get("end_line") == z), None) or (fs[0] if len(fs) == 1 else None)

    def _named(self, repo: str, file: str, name: str) -> dict | None:
        """이 파일에서 이 이름이 가리키는 함수"""
        here = [f for f in self.fw.by_file.get((repo, file), ()) if f["name"] == name and f.get("kind") != "file"]
        if here:
            return here[0]
        imp = ((self.g.funcs.get(self.g.file_scope.get((repo, file), "")) or {}).get("imports") or {}).get(name)
        if not isinstance(imp, dict):
            return None
        stem = str(imp.get("mod") or "").replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[-1 if file.endswith(".py") else 0]
        fs = [self.g.funcs[x] for x in self.g.by_name.get((repo, imp.get("name") or name), ())[:20]]
        fs = [f for f in fs if f.get("has_body", True) and not is_test_file(f["file"])]
        near = [f for f in fs if f["file"].rsplit("/", 1)[-1].rsplit(".", 1)[0] == stem]
        return near[0] if len(near) == 1 else fs[0] if len(fs) == 1 else None

    def aim(self, n, repo: str, file: str, depth: int = 0) -> dict | None:
        """이 식이 가리키는 함수: 함수 그대로 · 이름 · this.run.bind(this) · withErrors(run) · createTool(config)"""
        while n is not None and n.type in _WRAP and n.named_children:
            n = n.named_children[0]
        if n is None or depth > 4:
            return None
        if n.type in _FUNC:
            return self._at(repo, file, n)
        tree = self.trees.get((repo, file))
        text = lambda x: tree[1][x.start_byte:x.end_byte].decode("utf-8", "replace")
        if n.type in ("identifier", "shorthand_property_identifier"):
            v = self.vars.get((repo, file), {}).get(text(n))
            return self._named(repo, file, text(n)) or (self.aim(v, repo, file, depth + 1) if v is not None else None)
        if n.type in ("member_expression", "attribute"):
            t = text(n)
            return self.f.named(repo, file, t) if t.replace(".", "_").replace("$", "_").isidentifier() else None
        if n.type in ("call_expression", "call"):
            fn = n.child_by_field_name("function")
            if fn is None:
                return None
            if fn.type in ("member_expression", "attribute") and text(fn).endswith((".bind", ".partial")):
                return self.aim(fn.named_children[0], repo, file, depth + 1) if text(fn).endswith(".bind") else None
            args = n.child_by_field_name("arguments")
            for a in args.named_children if args is not None else ():
                got = self.aim(a, repo, file, depth + 1) if a.type in _FUNC or a.type in ("identifier", "member_expression", "attribute", "call_expression") else None
                if got is not None and got.get("params"):
                    return got
            maker = self.aim(fn, repo, file, depth + 1)
            return self._made_by(maker, depth + 1) if maker is not None else None
        return None

    def _made_by(self, f: dict, depth: int) -> dict | None:
        """함수를 만들어 돌려주는 함수가 돌려주는 함수"""
        got = self._read(f["repo"], f["file"], f["lang"])
        if got is None:
            return None
        k = (f["repo"], f["file"])
        if k not in self.spots:
            self.spots[k] = {}
            for n in self._walk(got[0]):
                if n.type in _FUNC:
                    self.spots[k].setdefault((n.start_point[0] + 1, n.end_point[0] + 1), n)
        node = self.spots[k].get((f["line"], f.get("end_line")))
        body = node.child_by_field_name("body") if node is not None else None
        if body is None:
            return None
        if body.type not in ("statement_block", "block"):
            return self.aim(body, f["repo"], f["file"], depth)
        stack = list(body.named_children)
        while stack:
            n = stack.pop()
            if n.type == "return_statement" and n.named_children:
                x = self.aim(n.named_children[0], f["repo"], f["file"], depth)
                if x is not None:
                    return x
            elif n.type not in _FUNC:
                stack += n.named_children
        return None

    # ------------------------------------------------------------------ 파일 읽기
    @staticmethod
    def _walk(root):
        stack = [root]
        while stack:
            n = stack.pop()
            yield n
            stack += reversed(n.named_children)

    def _read(self, repo: str, file: str, lang: str):
        got = self._tree(repo, file, lang)
        if got is not None and (repo, file) not in self.vars:
            vs = self.vars[(repo, file)] = {}
            for n in self._walk(got[0]):
                name, val = (n.child_by_field_name("name"), n.child_by_field_name("value")) if n.type == "variable_declarator" else (n.child_by_field_name("left"), n.child_by_field_name("right")) if n.type == "assignment" else (None, None)
                if name is not None and val is not None and name.type == "identifier":
                    vs.setdefault(got[1][name.start_byte:name.end_byte].decode("utf-8", "replace"), val)
        return got

    def _pairs(self, n, src: bytes) -> list:
        """{ 이름: 값 } 의 [(이름, 값 마디)]. 메서드는 그 마디가 값이다"""
        t = lambda x: src[x.start_byte:x.end_byte].decode("utf-8", "replace")
        out = []
        if n.type in ("object", "dictionary"):
            for c in n.named_children:
                if c.type == "pair" and (k := c.child_by_field_name("key")) is not None and (v := c.child_by_field_name("value")) is not None:
                    out.append((t(k).strip("\"'`"), v))
                elif c.type == "method_definition" and (k := c.child_by_field_name("name")) is not None:
                    out.append((t(k), c))
                elif c.type == "shorthand_property_identifier":
                    out.append((t(c), c))
        elif n.type == "call":
            args = n.child_by_field_name("arguments")
            out = [(t(c.child_by_field_name("name")), c.child_by_field_name("value")) for c in (args.named_children if args is not None else ()) if c.type == "keyword_argument"]
        else:
            body = n.child_by_field_name("body")
            for c in body.named_children if body is not None else ():
                c = c.child_by_field_name("definition") or c if c.type == "decorated_definition" else c.named_children[0] if c.type == "expression_statement" and c.named_children else c
                if c.type in ("public_field_definition", "field_definition", "method_definition", "function_definition"):
                    k = c.child_by_field_name("name") or c.child_by_field_name("property")
                    v = c if c.type in _FUNC else c.child_by_field_name("value")
                elif c.type == "assignment":
                    k, v = c.child_by_field_name("left"), c.child_by_field_name("right")
                else:
                    continue
                if k is not None:
                    out.append((t(k), v))
        return out

    def _title(self, pairs: list, n, src: bytes, f: dict) -> str:
        t = lambda x: src[x.start_byte:x.end_byte].decode("utf-8", "replace")
        for want in _NAMES:
            v = next((v for k, v in pairs if _flat(k) == want and v is not None), None)
            while v is not None and v.type in _WRAP and v.named_children:
                v = v.named_children[0]
            if v is not None and v.type in ("string", "template_string") and "{" not in t(v):
                return t(v).strip("\"'`")[:60]
        p = n.parent
        while p is not None and p.type in _WRAP:
            p = p.parent
        k = p.child_by_field_name("key" if p.type == "pair" else "name") if p is not None and p.type in ("pair", "variable_declarator") else None
        key = t(k).strip("[]\"'`") if k is not None else ""
        return key[:60] if key and "." not in key else f["name"]                    # cs.ToolName.READ 같은 상수 이름은 함수 이름으로 적는다

    def _found(self, f: dict | None, name: str, kind: str, file: str, line: int, how: str) -> None:
        if f is None or f["id"] in self.g.entries or not [p for p in f.get("params") or () if p not in ("self", "cls")] or is_test_file(f["file"]):
            return
        code = (self.g._file_lines(f["repo"], file) or [""])[line - 1:line]
        if kind == "mcp":
            self.fw.add(f["id"], "MCP", f"mcp:tool:{name}", "mcp", file, line, code[0].strip() if code else "", how)
        else:
            self.f.tool(f, name, how, file, line, code[0].strip() if code else "", how)

    def _row(self, n, repo: str, file: str, src: bytes, kind: str) -> None:
        pairs = self._pairs(n, src)
        keys = {_flat(k): v for k, v in pairs}
        cls = n.type in _CLASSES
        if cls:
            name = n.child_by_field_name("name")
            head = src[n.start_byte:(n.child_by_field_name("body") or n).start_byte].decode("utf-8", "replace")
            named = src[name.start_byte:name.end_byte].decode("utf-8", "replace") if name is not None else ""
            told = "description" in keys and any(k in keys for k in _NAMES) and ("tool" in (named + head + file).lower())
            if not (told and any(k in keys for k in _NEEDS) or "Tool" in named and "Tool" in head[head.find(named) + len(named):]):
                return
            raw = {k: v for k, v in pairs}
            m = next((raw[k] for want in _CLASS_DOES for k in raw if (k if want.startswith("_") else _flat(k)) == want and raw[k] is not None and raw[k].type in _FUNC), None)
            if m is not None:
                self._found(self._at(repo, file, m), self._title(pairs, n, src, {"name": named}), kind, file, n.start_point[0] + 1, "도구 클래스")
            return
        if "description" not in keys or not any(k in keys for k in _NEEDS):
            return
        for want in _DOES:
            v = keys.get(want)
            f = self.aim(v, repo, file) if v is not None else None
            if f is not None:
                return self._found(f, self._title(pairs, n, src, f), kind, file, n.start_point[0] + 1, "도구 표")

    def _map(self, n, repo: str, file: str, src: bytes, want: dict) -> None:
        """도구 이름으로 꺼내 쓰는 '이름 → 함수' 표를 모아 둔다"""
        p = n.parent
        while p is not None and p.type in _WRAP:
            p = p.parent
        name = p.child_by_field_name({"variable_declarator": "name", "assignment": "left", "public_field_definition": "name", "field_definition": "property"}.get(p.type, "")) if p is not None and p.type in (
            "variable_declarator", "assignment", "public_field_definition", "field_definition") else None
        kids = [c for c in n.named_children if c.type != "comment"]
        if name is None or len(kids) < 2 or any(c.type not in ("pair", "shorthand_property_identifier", "method_definition") for c in kids):
            return
        var = src[name.start_byte:name.end_byte].decode("utf-8", "replace").split(".")[-1]
        pairs = self._pairs(n, src) if var in want else []
        if pairs and len(pairs) == len(kids) and all(v.type in _FUNC or v.type in ("identifier", "shorthand_property_identifier", "member_expression", "attribute", "call_expression") for _, v in pairs):
            self.maps.append((repo, file, want[var], pairs))

    @staticmethod
    def _chosen(text: str) -> set:
        """도구 이름으로 꺼내는 표의 이름: HANDLERS[tool.name] · FUNCS.get(function_name)"""
        out = set()
        for open_, close in (("[", "]"), (".get(", ")")):
            i = text.find(open_)
            while i >= 0:
                word = text[i + len(open_):i + 80].split(close)[0].split(" as ")[0].split(",")[0].strip().strip("()!")
                if word[:1] not in "\"'`" and word.replace("?", "").rsplit(".", 1)[-1].lower() in _PICK:
                    a = i
                    while a > 0 and (text[a - 1].isalnum() or text[a - 1] in "_$"):
                        a -= 1
                    if text[a:i].replace("$", "_").isidentifier():
                        out.add(text[a:i])
                i = text.find(open_, i + 1)
        return out

    def run(self) -> None:
        uses = self._uses()
        if not uses:
            return
        files = [(k, fns) for k, fns in list(self.fw.by_file.items()) if k[0] in uses and k[1].endswith((*_JS, ".py")) and not is_test_file(k[1])]
        picks: dict = {}                                     # 저장소 → {표 이름: 종류}. 표를 찾는 것은 도구를 불러 주는 파일이 이름으로 꺼내는 것뿐이다
        for (repo, file), _fns in files:
            text = self.fw.text(repo, file)
            for kind, words in (("mcp", _ASKED_MCP), ("ai", _ASKED_AI)):
                if any(w in text for w in words):
                    for var in self._chosen(text):
                        picks.setdefault(repo, {}).setdefault(var, kind)
        for (repo, file), fns in files:
            text, want = self.fw.text(repo, file), picks.get(repo, {})
            row = "escription" in text and any(w in text for w in ("chema", "arams", "arameters", "handler", "Tool"))
            if not row and not any(w in text for w in want):
                continue
            got = self._read(repo, file, (self.g.funcs.get(self.g.file_scope.get((repo, file), "")) or (fns or [{}])[0]).get("lang") or "")
            if got is None:
                continue
            kind = "mcp" if "mcp" in uses[repo] else "ai"
            for n in self._walk(got[0]):
                if want and n.type in ("object", "dictionary"):
                    self._map(n, repo, file, got[1], want)
                if row and (n.type in ("object", "dictionary") or n.type in _CLASSES or n.type == "call" and file.endswith(".py")):
                    self._row(n, repo, file, got[1], kind)
            if len(self.trees) > 200:                              # 나무를 다 들고 있지 않는다
                keep = {(m[0], m[1]) for m in self.maps}
                self.trees = {k: v for k, v in self.trees.items() if k in keep}
                self.vars, self.spots = {k: v for k, v in self.vars.items() if k in keep}, {}
        for repo, file, kind, pairs in self.maps:
            for name, v in pairs:
                self._found(self.aim(v, repo, file), name[:60], kind, file, v.start_point[0] + 1, "도구 이름으로 고르는 처리 함수 표")
