"""프레임워크별 진입점 보강 (graph.build_entries 뒤에 호출).

라우트 테이블/데코레이터/클래스 규약/파일 위치 규약으로 정해지는 진입점을 언어별로 추가하고,
경로 prefix 미들웨어(Hono app.use('/priv/*', jwt) / Javalin before("/priv/*") / Vert.x router.route("/x/*").handler(auth))를
같은 파일의 라우트에 적용한다. 각 진입점의 인증 단서는 note("미들웨어: …")로 남겨 auth.py 가 판정한다.
"""
from __future__ import annotations

import re
from collections import defaultdict

from ..common import read_source
from .modules import services

_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "head": "HEAD", "options": "OPTIONS",
          "all": "ANY", "any": "ANY", "route": "ANY", "websocket": "WS", "ws": "WS"}


def _q(s: str) -> str:
    s = (s or "").strip()
    m = re.match(r"""^[rRbBuUfF]{0,2}(['"`])(.*)\1$""", s, re.S)
    return m.group(2) if m else s


def apply(g) -> None:
    F = _Fw(g)
    for step in (F.js, F.python, F.java, F.php, F.csharp, F._cs_files, F.go, F.stdio_rpc, F.handler_table, F.ruby, F.native, F.prefix_guards, F.prefix_middlewares):
        try:
            step()
        except Exception as ex:  # noqa: BLE001  (한 프레임워크 규칙 실패가 전체 분석을 막지 않게)
            print(f"[frameworks] {step.__name__} 건너뜀: {ex}")



def next_root(sv, repo: str, file: str) -> str:
    """Next.js 가 middleware.ts(16 부터 proxy.ts)를 찾는 폴더 = app·pages 폴더가 놓인 자리. src/app 을 쓰면 src 이고, 맨 위에 둔 것은 실행되지 않는다"""
    mod = sv.near(repo, file)
    return f"{mod}/src".lstrip("/") if file[len(mod):].lstrip("/").startswith("src/") else mod


def _last_ident(text: str) -> str:
    """인자 글에서 주석·괄호·형변환을 걷어낸 마지막 식별자: `/** @type {any} */ (handler)` → handler, `handler as any` → handler."""
    s = text
    while "/*" in s and "*/" in s[s.index("/*"):]:
        a = s.index("/*")
        s = s[:a] + s[s.index("*/", a) + 2:]
    s = s.split(" as ")[0].strip().strip("()").strip()
    return s if s.isidentifier() else ""


def _mcp_call_registration(line: str) -> str:
    """`mcp.tool()(fn)` / `mcp.resource("uri")(fn)` / `mcp.add_tool(fn, name=...)` 의 fn 이름. 아니면 ''. (문자열 스캔)"""
    t = line.strip()
    if not t or t.startswith(("#", "@", "def ", "async def ")):
        return ""
    k = t.find(".add_tool(")
    if k > 0:
        arg = t[k + len(".add_tool("):].split(",")[0].split(")")[0].strip()
    else:
        arg = ""
        for key in (".tool(", ".resource(", ".prompt("):
            k = t.find(key)
            if k <= 0:
                continue
            depth, j = 0, k + len(key) - 1
            while j < len(t):
                if t[j] == "(":
                    depth += 1
                elif t[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j < len(t) - 1 and t[j + 1] == "(":
                arg = t[j + 2:].split(",")[0].split(")")[0].strip()
            break
    leaf = arg.split(".")[-1]
    return leaf if arg and leaf.isidentifier() and arg.replace(".", "").replace("_", "").isalnum() else ""

class _Fw:
    def __init__(self, g):
        self.g = g
        self.by_file = defaultdict(list)
        for f in g.funcs.values():
            if f.get("kind") != "file":
                self.by_file[(f["repo"], f["file"])].append(f)
            else:
                self.by_file.setdefault((f["repo"], f["file"]), [])     # 함수·호출 없는 파일 (Next middleware.js re-export)
        self.calls_by_file = defaultdict(list)
        for c in g.calls:
            fn = g.funcs.get(c["caller"])
            if fn:
                self.calls_by_file[(fn["repo"], fn["file"])].append(c)
        self.n = 0
        for k in self.calls_by_file:        # 함수 없이 최상위 호출만 있는 라우트 파일 (CI4 Routes.php, Program.cs …)
            self.by_file.setdefault(k, [])

    # ------------------------------------------------------------------ 공통
    def add(self, fid, meth, path, fw, file, line, code, note=""):
        if fid not in self.g.funcs:
            return
        if fid in self.g.entries and not self.g.entries[fid]["path"].startswith("("):
            cur = self.g.entries[fid].get("note") or ""
            if note and "미들웨어:" not in cur:
                self.g.entries[fid]["note"] = note
            elif note and "public(" in note and "public(" not in cur:
                # 같은 콜백이 공개 경로로도 등록됨 (wp_ajax_x + wp_ajax_nopriv_x) → 공개가 이긴다
                self.g.entries[fid]["note"] = note
            return
        self.g._add_entry(fid, meth, re.sub(r"/{2,}", "/", path) or "/", fw, file, line, (code or "")[:200], "high", note)
        self.n += 1

    def lines(self, repo, file):
        return self.g._file_lines(repo, file) or []

    def text(self, repo, file):
        return "\n".join(self.lines(repo, file))

    def classes(self):
        for lst in self.g.classes.values():
            for c in lst:
                yield c

    # Tornado 라우트 표 파싱용 (전부 redos.analyze() 가 SAFE 인 패턴만)
    _TOR_QSTR = re.compile(r"""'([^']*)'|"([^"]*)\"""")
    _TOR_IDENT = re.compile(r"^\s*([A-Za-z_]\w*)\s*$")
    _TOR_FMT = re.compile(r"%\(\w+\)s|%[sdr]")

    def methods_of(self, c):
        return [self.g.funcs[m] for m in c.get("methods", []) if m in self.g.funcs]

    @staticmethod
    def mw(names):
        names = [n for n in names if n]
        return ("미들웨어: " + ", ".join(names)) if names else ""

    def _trpc_chain(self, repo, name, depth=0):
        """protectedProcedure = t.procedure.use(isAuthed) / adminProcedure = protectedProcedure.use(isAdmin) → 이름 사슬"""
        if depth > 4 or not name:
            return [name] if name else []
        if not hasattr(self, "_trpc_defs"):
            self._trpc_defs = {}
            for (r, f), _fns in self.by_file.items():
                if not f.endswith((".js", ".ts", ".mjs", ".cjs")):
                    continue
                for m in re.finditer(r"(?:export\s+)?const\s+(\w+)\s*=\s*([\w.]+)((?:\s*\.\s*use\(\s*\w+[^)]*\))*)", self.text(r, f)):
                    if "rocedure" in m.group(2) or "rocedure" in m.group(1):
                        self._trpc_defs[(r, m.group(1))] = (m.group(2).split(".")[0] if m.group(2).split(".")[0] != "t" else "t",
                                                            re.findall(r"use\(\s*(\w+)", m.group(3)))
        d = self._trpc_defs.get((repo, name))
        if not d or d[0] == name:
            return [name]
        return [name] + d[1] + self._trpc_chain(repo, d[0], depth + 1)

    # ------------------------------------------------------------------ JS / TS
    def js(self):
        g = self.g
        for (repo, file), fns in self.by_file.items():
            if not file.endswith((".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")):
                continue
            calls = self.calls_by_file[(repo, file)]
            ls = self.lines(repo, file)
            # Hapi: server.route({ method, path, options: { auth }, handler })
            rcalls = sorted([c for c in calls if c["name"] == "route" and re.search(r"(?i)server|hapi|app", c["recv"] or "")
                             and c["args"] and re.search(r"\bpath\s*:", c["args"][0]["text"])], key=lambda c: c["line"])
            for i, c in enumerate(rcalls):
                t = c["args"][0]["text"]
                pm = re.search(r"""path\s*:\s*['"`]([^'"`]+)""", t)
                mm = re.search(r"""method\s*:\s*\[?\s*['"`](\w+|\*)""", t)
                hi = rcalls[i + 1]["line"] if i + 1 < len(rcalls) else c["line"] + 80
                hs = [f for f in fns if f["name"] == "handler" and c["line"] <= f["line"] < hi]
                full = "\n".join(ls[c["line"] - 1:hi - 1])
                note = ""
                dflt = re.search(r"""\.auth\.default\(\s*['"`]?([\w-]+)""", "\n".join(ls))
                if re.search(r"\bauth\s*:\s*false", full):
                    note = self.mw(["public(auth:false)"])
                elif re.search(r"""\bmode\s*:\s*['"`](try|optional)['"`]""", full):
                    note = self.mw(["optional_auth(mode:try)"])
                else:
                    am = re.search(r"""\bauth\s*:\s*(?:\{\s*strateg(?:y|ies)\s*:\s*\[?\s*)?['"`]([\w-]+)""", full)
                    if am:
                        note = self.mw([f"auth({am.group(1)})"])
                    elif dflt:
                        note = self.mw([f"auth(default:{dflt.group(1)})"])
                if pm and hs:
                    self.add(hs[0]["id"], (mm.group(1).upper() if mm and mm.group(1) != "*" else "ANY"), re.sub(r"\{(\w+)\??\}", r"{\1}", pm.group(1)),
                             "hapi", file, c["line"], c["code"], note)
            # tRPC: name: t.procedure.input(..).query(fn) / protectedProcedure.mutation(fn)
            for c in calls:
                if c["name"] not in ("query", "mutation", "subscription") or not re.search(r"(?i)procedure", c["recv"] or ""):
                    continue
                recv = c["recv"] or ""
                head = re.match(r"\s*([\w.]+)", recv).group(1).split(".")[0] if re.match(r"\s*[\w.]+", recv) else ""
                cands = [f for f in fns if f.get("kind") == "anon" and c["line"] <= f["line"] <= c["line"] + 12 and
                         f["name"].startswith("<callback:")]
                h = min(cands, key=lambda f: f["line"]) if cands else None
                if h is None:
                    continue
                key = None
                for ln in range(c["line"], max(0, c["line"] - 4), -1):
                    km = re.match(r"""^\s*['"]?(\w+)['"]?\s*:\s*(\w+)""", ls[ln - 1] if ln <= len(ls) else "")
                    if km:
                        key = km.group(1)
                        break
                chain = self._trpc_chain(repo, head)
                mws = [x for x in chain if x not in ("t", "publicProcedure", "procedure", "baseProcedure")]
                mws += re.findall(r"\.use\(\s*(\w+)", recv)
                self.add(h["id"], "POST" if c["name"] == "mutation" else "GET", f"/trpc/{key or c['line']}", "trpc",
                         file, c["line"], ls[c["line"] - 1].strip() if c["line"] <= len(ls) else "", self.mw(mws))
            # Next.js Server Actions: 'use server' 파일의 export async function 은 POST 로 직접 호출 가능
            if ls and re.match(r"""^\s*['"]use server['"]""", next((x for x in ls if x.strip()), "")):
                for f in fns:
                    if f.get("kind") in ("function",) and re.match(rf"^\s*export\s+(default\s+)?async\s+function\s+{re.escape(f['name'])}\b",
                                                                   ls[f["line"] - 1] if f["line"] <= len(ls) else ""):
                        self.add(f["id"], "POST", f"/_action/{f['name']}", "nextjs", file, f["line"], ls[f["line"] - 1].strip())
            # Electron: ipcMain.handle('ch', fn) / ipcMain.on('ch', fn)  (렌더러/웹 콘텐츠가 보내는 값)
            for c in calls:
                if c["name"] in ("handle", "on", "handleOnce") and re.search(r"(?i)^ipcMain$", c["recv"] or "") and c["args"]:
                    ch = _q(c["args"][0]["text"])
                    h = next((f for f in fns if f["line"] == c["line"] and f.get("kind") == "anon"), None)
                    wrap = re.match(r"^\s*(\w+)\s*\(", c["args"][1]["text"]) if len(c["args"]) > 1 else None
                    if h:
                        self.add(h["id"], "IPC", f"ipc:{ch}", "electron", file, c["line"], c["code"],
                                 self.mw([wrap.group(1)] if wrap and wrap.group(1) not in ("async", "function") else []))
            # MCP 서버 (@modelcontextprotocol/sdk, FastMCP): 도구·리소스·프롬프트 핸들러의 인자는 클라이언트(모델/원격 호출자)가 정한다
            #   server.setRequestHandler(CallToolRequestSchema, async (request) => …)
            #   server.tool("name", schema, async (args) => …) / server.registerTool("name", cfg, handler) / server.addTool({ name, execute })
            # 등록 래퍼: function register(name, schema, handler) { server.registerTool(name, schema, handler) } — 래퍼 호출이 곧 등록이다
            mcp_wrap = set()
            for c in calls:
                if c["name"] in ("registerTool", "registerResource", "registerPrompt", "tool", "resource", "prompt") and \
                        len(c["args"]) >= 2 and not c["args"][0]["literal"] and c["args"][0]["text"].strip().isidentifier() and \
                        (c["name"].startswith("register") or re.search(r"(?i)(^|[.])(mcp[a-z]*|[a-z]*server|srv)$", c["recv"] or "")):
                    own = [f for f in fns if f.get("end_line") and f["line"] <= c["line"] <= f["end_line"] and f.get("params")
                           and not f["name"].startswith("<")]
                    if not own:
                        continue
                    w = min(own, key=lambda f: f["end_line"] - f["line"])
                    ps = [re.sub(r"[^\w].*", "", x) for x in w["params"]]
                    hn = _last_ident(c["args"][-1]["text"])
                    if c["args"][0]["text"].strip() in ps and hn and hn in ps:
                        mcp_wrap.add(w["name"])
            for c in calls:
                nm, recv = c["name"], c["recv"] or ""
                kind = None
                if nm in mcp_wrap and not recv and c["args"] and c["args"][0]["literal"]:
                    kind = "tool:" + _q(c["args"][0]["text"])
                elif nm == "setRequestHandler" and c["args"] and re.match(r"^(CallTool|ReadResource|GetPrompt|Complete)RequestSchema$",
                                                                        c["args"][0]["text"].strip()):
                    kind = c["args"][0]["text"].strip()[:-len("RequestSchema")]
                elif c["args"] and c["args"][0]["literal"] and (
                        nm in ("registerTool", "registerResource", "registerPrompt") or
                        (nm in ("tool", "resource", "prompt") and re.search(r"(?i)(^|[.])(mcp[a-z]*|[a-z]*server|srv)$", recv))):
                    kind = "tool:" + _q(c["args"][0]["text"])
                elif nm == "addTool" and re.search(r"(?i)(^|[.])(mcp[a-z]*|[a-z]*server|srv)$", recv) and c["args"] and \
                        re.search(r"[^a-zA-Z_](execute|handler)[^a-zA-Z_]", c["args"][0]["text"]):
                    tm = re.search(r"""\bname\s*:\s*['"`]([\w.-]+)""", c["args"][0]["text"])
                    kind = "tool:" + (tm.group(1) if tm else str(c["line"]))
                if not kind:
                    continue
                end = c["line"] + c["code"].count("\n") + 60
                cands = [f for f in fns if f.get("kind") in ("anon", "method") and c["line"] <= f["line"] <= end]
                if nm == "addTool":
                    cands = [f for f in cands if f["name"] in ("execute", "handler") or f["name"].startswith("<")]
                h = min(cands, key=lambda f: f["line"]) if cands else None
                if h is None and len(c["args"]) > 1:
                    ref = c["args"][-1]["text"].strip()
                    if ref.isidentifier():
                        h = next((f for f in fns if f["name"] == ref), None) or \
                        next((g.funcs[x] for x in g.by_name.get((repo, ref), [])[:1]), None)
                if h is not None:
                    self.add(h["id"], "MCP", f"mcp:{kind}", "mcp", file, c["line"], c["code"])
            # Apollo/graphql-tools resolver 맵: { Query: { f: (parent, args, ctx) => … }, Mutation: { … } }
            if re.search(r"\b(Query|Mutation|Subscription)\s*:\s*\{", "\n".join(ls)):
                for (op, s, e) in _blocks(ls, r"\b(Query|Mutation|Subscription)\s*:\s*\{"):
                    for f in fns:
                        if s < f["line"] <= e and f.get("kind") in ("function", "anon", "method") and not f["name"].startswith("<"):
                            self.add(f["id"], "POST", f"/graphql#{op}.{f['name']}", "graphql", file, f["line"],
                                     ls[f["line"] - 1].strip())
            # type-graphql / NestJS GraphQL: @Resolver 클래스의 @Query/@Mutation/@Subscription/@FieldResolver/@ResolveField
            for f in fns:
                ops = [a["name"] for a in f.get("annotations", []) if a["name"] in ("Query", "Mutation", "Subscription",
                                                                                   "FieldResolver", "ResolveField")]
                if ops and f.get("cls"):
                    c = g._class(repo, f["cls"])
                    if c and any(a["name"] == "Resolver" for a in c.get("annotations", [])):
                        self.add(f["id"], "POST", f"/graphql#{ops[0]}.{f['name']}", "graphql", file, f["line"],
                                 ls[f["line"] - 1].strip() if f["line"] <= len(ls) else "")
            # 파일 위치 규약: Nuxt server/api, SvelteKit +server/+page.server, Remix loader/action
            low = "/" + file
            m = re.search(r"/server/(api|routes)/(.+?)(?:\.(get|post|put|patch|delete))?\.(?:js|ts|mjs)$", low)
            if m:
                route = re.sub(r"\[(\.\.\.)?(\w+)\]", r"{\2}", re.sub(r"(^|/)index$", "", m.group(2)))
                path = ("/api/" if m.group(1) == "api" else "/") + route
                for f in fns:
                    if re.match(r"^<callback:(define)?[eE]ventHandler>$|^<callback:defineEventHandler", f["name"]) or \
                            f["name"] in ("default",):
                        self.add(f["id"], (m.group(3) or "ANY").upper(), path, "nuxt", file, f["line"], f"{file} handler")
            m = re.search(r"/src/routes/(.*?)/?\+(server|page\.server|layout\.server)\.(?:js|ts)$", low)
            if m:
                path = "/" + re.sub(r"\(([^)]*)\)/?", "", re.sub(r"\[(\.\.\.)?(\w+)\]", r"{\2}", m.group(1)))
                acts = _blocks(ls, r"\bexport\s+const\s+actions\b[^=\n]*=\s*\{")
                for f in fns:
                    if m.group(2) == "server" and f["name"] in ("GET", "POST", "PUT", "PATCH", "DELETE", "fallback"):
                        self.add(f["id"], f["name"] if f["name"] != "fallback" else "ANY", path, "sveltekit", file, f["line"],
                                 f"export {f['name']}")
                    elif f["name"] == "load":
                        self.add(f["id"], "GET", path, "sveltekit", file, f["line"], "export load")
                    elif any(s < f["line"] <= e for _op, s, e in acts) and not f["name"].startswith("<"):
                        self.add(f["id"], "POST", path + ("" if f["name"] == "default" else f"?/{f['name']}"), "sveltekit",
                                 file, f["line"], f"actions.{f['name']}")
            m = re.search(r"/app/routes/(.+?)\.(?:tsx|ts|jsx|js)$", low)
            if m and any(f["name"] in ("loader", "action") for f in fns):
                seg = re.sub(r"(^|\.)_index$", "", m.group(1)).replace("/route", "")
                path = "/" + "/".join(("{" + p[1:] + "}") if p.startswith("$") else p for p in re.split(r"[./]", seg)
                                      if p and not p.startswith("_"))
                for f in fns:
                    if f["name"] in ("loader", "action"):
                        self.add(f["id"], "GET" if f["name"] == "loader" else "POST", path, "remix", file, f["line"],
                                 f"export {f['name']}")
            self._js_ordered_mw(repo, file, fns, calls, ls)
            # 경로 prefix 미들웨어: app.use('/priv/*', jwt(…)) / router.use('/admin', requireAdmin) / ops.use('*', basicAuth())
            for c in calls:
                if c["name"] == "use" and len(c["args"]) >= 2 and c["args"][0]["literal"] and \
                        (_q(c["args"][0]["text"]).startswith("/") or _q(c["args"][0]["text"]) == "*"):
                    mtxt = " ".join(a["text"] for a in c["args"][1:])
                    if re.search(r"(?i)auth|jwt|login|session|guard|protect|passport|bearer|basicAuth|clerk|requireUser", mtxt):
                        g.mounts.append({"repo": repo, "file": file, "kind": "prefix_mw", "prefix": _q(c["args"][0]["text"]),
                                         "middlewares": [re.sub(r"\(.*", "", c["args"][1]["text"]).strip()[:60]], "line": c["line"],
                                         "recv": c["recv"]})

    _AUTH_TXT = re.compile(r"(?i)auth|jwt|login|session|guard|protect|passport|bearer|clerk|requireUser|verify|token")

    def note(self, e, mw):
        n = e.get("note") or ""
        if mw in n:
            return
        e["note"] = (n + ", " + mw) if n.startswith("미들웨어:") else ("미들웨어: " + mw)

    def _js_ordered_mw(self, repo, file, fns, calls, ls):
        g = self.g
        ents = g.entries_in_file(repo, file)
        # (1) Koa/Express: app.use(jwt(...).unless({ path: [/^\/api\/status/] })) 뒤에 마운트된 라우터의 라우트
        for c in calls:
            if c["name"] != "use" or len(c["args"]) != 1 or c["args"][0]["literal"]:
                continue
            t = c["args"][0]["text"]
            if not self._AUTH_TXT.search(re.sub(r"\.unless\(.*", "", t, flags=re.S)) or re.match(r"^\s*\w+\.(routes|middleware)\(\)", t):
                continue
            um = re.search(r"unless\(\s*\{\s*path\s*:\s*\[(.*?)\]", t, re.S)
            unless = []
            if um:
                for rx, lit in re.findall(r"/((?:\\/|[^/\n])+)/[gimsuy]*|['\"`]([^'\"`]+)['\"`]", um.group(1)):
                    unless.append(("rx", rx) if rx else ("lit", lit))
            name = re.sub(r"\(.*", "", t, flags=re.S).strip()[:40] or "auth"
            for c2 in calls:
                if c2["name"] != "use" or c2["line"] <= c["line"] or c2["recv"] != c["recv"] or not c2["args"]:
                    continue
                rm = re.match(r"^\s*(\w+)\.(routes|middleware)\(\)", c2["args"][-1]["text"])
                if not rm:
                    continue
                for e in ents:
                    if not re.match(rf"^\s*{rm.group(1)}\.(get|post|put|patch|delete|del|all)\(", e.get("code", "")):
                        continue
                    hit = False
                    for kind, u in unless:
                        try:
                            hit = hit or (re.search(u, e["path"]) is not None if kind == "rx" else e["path"] == u)
                        except re.error:
                            pass
                    self.note(e, f"public(unless {e['path']})" if hit else f"auth_middleware({name}, 라우터 {rm.group(1)} 앞)")
        # (2) Fastify 캡슐화 plugin: fastify.register(async function (instance) { instance.addHook('onRequest', auth); instance.get(...) }, { prefix })
        for c in calls:
            verb = c["name"].lower()
            if verb not in ("get", "post", "put", "patch", "delete", "all", "route") or not c["args"]:
                continue
            F = g.funcs.get(c["caller"])
            R = c["recv"] or ""
            if not F or not F.get("params") or F["params"][0] != R or R in ("app", "router", "server", "fastify"):
                continue
            reg = next((r for r in calls if r["name"] == "register" and (r["line"] == F["line"] or
                        any(re.search(rf"\b{re.escape(F['name'])}\b", a["text"]) for a in r["args"]))), None)
            if reg is None:
                continue
            pm = re.search(r"prefix\s*:\s*['\"`]([^'\"`]+)", " ".join(a["text"] for a in reg["args"]))
            hooks = [r["args"][1]["text"].strip() for r in calls if r["name"] == "addHook" and r["recv"] == R and
                     r["caller"] == F["id"] and len(r["args"]) >= 2 and
                     _q(r["args"][0]["text"]) in ("onRequest", "preHandler", "preValidation", "preParsing")]
            h = max((f for f in fns if f.get("kind") == "anon" and f["line"] == c["line"] and f["id"] != F["id"]),
                    key=lambda f: f.get("col", 0), default=None) or \
                next((f for f in fns if f.get("kind") == "anon" and c["line"] <= f["line"] <= c["line"] + 2 and f["id"] != F["id"]), None)
            if h is None or not c["args"][0]["literal"]:
                continue
            self.add(h["id"], "ANY" if verb in ("all", "route") else verb.upper(), (pm.group(1) if pm else "") + _q(c["args"][0]["text"]),
                     "fastify", file, c["line"], c["code"], self.mw([x[:50] for x in hooks if self._AUTH_TXT.search(x)]))
        # (3) socket.io namespace: const admin = io.of('/admin'); admin.use(jwt 검사); admin.on('connection', s => s.on(...))
        text = "\n".join(ls)
        if re.search(r"socket\.io", text):
            # io.on('connection', socket => { socket.on('evt', handler) }) — 브라우저가 보내는 이벤트 = 외부 진입점
            nsmap = dict((v, p) for v, p in re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*\w+\.of\(\s*['\"`]([^'\"`]+)", text))
            for c in calls:
                if c["name"] != "on" or not c["args"] or _q(c["args"][0]["text"]) not in ("connection", "connect"):
                    continue
                cf = next((f for f in fns if f.get("kind") == "anon" and f["line"] == c["line"]), None)
                if cf is None or not cf.get("params"):
                    continue
                sv = re.sub(r"[^\w].*", "", cf["params"][0])
                for c2 in calls:
                    if c2["caller"] == cf["id"] and c2["name"] == "on" and c2["recv"] == sv and c2["args"] and c2["args"][0]["literal"]:
                        h = next((f for f in fns if f.get("kind") == "anon" and f["line"] == c2["line"] and f["id"] != cf["id"]), None)
                        if h:
                            self.add(h["id"], "WS", f"{nsmap.get(c['recv'], '/')}#{_q(c2['args'][0]['text'])}", "socketio",
                                     file, c2["line"], c2["code"])
            ents = g.entries_in_file(repo, file)
        for nv, nsp in re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*\w+\.of\(\s*['\"`]([^'\"`]+)", text):
            mw = [c for c in calls if c["name"] == "use" and c["recv"] == nv and c["args"] and
                  self._AUTH_TXT.search(c["args"][0]["text"]) and re.search(r"(?i)next\(\s*new\s+Error|unauthori|reject|disconnect", c["args"][0]["text"])]
            if not mw:
                continue
            for c in calls:
                if c["name"] == "on" and c["recv"] == nv and c["args"] and _q(c["args"][0]["text"]) == "connection":
                    cf = next((f for f in fns if f.get("kind") == "anon" and f["line"] == c["line"]), None)
                    if cf is None:
                        continue
                    for e in ents:
                        ef = g.funcs.get(e["fid"])
                        if ef and cf["line"] <= ef["line"] <= (cf.get("end_line") or cf["line"]) and e["fid"] != cf["id"]:
                            self.note(e, f"socket_auth_middleware({nsp})")

    def prefix_guards(self):
        """경로 prefix 로 인증을 거는 전역 훅/미들웨어 (Next.js middleware matcher, SvelteKit hooks.server handle,
        Nuxt server/middleware, aiohttp @web.middleware, Go/Express 미들웨어의 path.startsWith('/admin') 검사)"""
        from .auth import path_match
        g = self.g
        by_repo = defaultdict(list)
        for e in g.entries.values():
            by_repo[e["repo"]].append(e)
        exit_rx = re.compile(r"(?i)\b40[13]\b|unauthori[sz]ed|unauthenticated|HTTPUnauthorized|HTTPForbidden|forbidden|"
                             r"StatusUnauthorized|StatusForbidden|redirect\([^)]*['\"`]/(login|signin|auth)|halt\s*\(?\s*40[13]|"
                             r"NotAuthorized|AccessDenied|PermissionDenied")
        sv = services(g)
        for (repo, file), fns in list(self.by_file.items()):
            ents = by_repo.get(repo) or []
            if not ents:
                continue
            text = self.text(repo, file)
            here, _, name = file.rpartition("/")
            under = [e for e in ents if e["framework"] in ("nextjs", "next") and next_root(sv, repo, e["file"]) == here] if re.match(r"(middleware|proxy)\.(js|ts|mjs|cjs|mts)$", name) else []
            if under or name.startswith(("middleware.", "proxy.")) and "next/server" in text:
                ents = under
                if re.search(r"(?i)auth|token|session|clerk|redirect", text):
                    mm = re.search(r"matcher\s*:\s*(\[[^\]]*\]|['\"][^'\"]+['\"])", text)
                    pats = [re.sub(r"/:\w+[*+]|\(\.\*\)", "/**", p) for p in re.findall(r"['\"]([^'\"]+)['\"]", mm.group(1))] if mm else ["/**"]
                    for e in ents:
                        if any(path_match(p, e["path"]) for p in pats):
                            self.note(e, f"next_auth_middleware({','.join(pats)[:40]})")
            else:
                ents = [e for e in ents if sv.same(repo, file, e["file"])]
            hookish_file = re.search(r"(^|/)(hooks\.server\.(js|ts)|server/middleware/|middleware\.(js|ts|py|go)$|middlewares?/)", file)
            for f in fns:
                if f["id"] in g.entries:
                    continue
                annos = " ".join(a["name"] for a in f.get("annotations", []))
                if not (hookish_file or re.search(r"(?i)middleware|hook|handle|guard|auth|before|filter|check", f["name"] + " " + annos)):
                    continue
                src = (g._fn_src(f) or "")[:4000]
                if not exit_rx.search(src):
                    continue
                sl = src.split("\n")
                for i, ln in enumerate(sl):
                    for pm in re.finditer(r"(?:startswith|startsWith|HasPrefix|start_with\?)\(\s*(?:[\w.]+\s*,\s*)?['\"`](/[^'\"`]*)['\"`]", ln):
                        pre = pm.group(1)
                        win = " ".join(sl[i:i + 3])
                        neg = re.search(r"(!\s*[\w.()\[\]]*\.?(startsWith|startswith|HasPrefix)|\bnot\s+[\w.()]+\.startswith|!strings\.HasPrefix)", ln)
                        if neg or exit_rx.search(win):
                            for e in ents:
                                if (e.get("path") or "").startswith(pre):
                                    self.note(e, f"path_auth_guard({f['name']} {pre})")
                        elif re.search(r"\b(return|next\(\)|continue|resolve\(event\))", win):
                            for e in ents:
                                if (e.get("path") or "").startswith(pre):
                                    self.note(e, f"public(prefix-exempt {pre})")

    # ------------------------------------------------------------------ Python
    def python(self):
        g = self.g
        for (repo, file), fns in self.by_file.items():
            if not file.endswith(".py"):
                continue
            calls = self.calls_by_file[(repo, file)]
            text = self.text(repo, file)
            ls = text.split("\n")

            def fn_named(name):
                return [f for f in fns if f["name"] == name] or \
                       [g.funcs[x] for x in g.by_name.get((repo, name), [])][:2]
            # Starlette/Litestar Route("/p", handler, methods=[…]) / Mount
            for c in calls:
                if c["name"] in ("Route", "WebSocketRoute") and len(c["args"]) >= 2 and c["args"][0]["literal"]:
                    meths = re.findall(r"""['"](GET|POST|PUT|DELETE|PATCH)['"]""", " ".join(a["text"] for a in c["args"][2:]))
                    for f in fn_named(c["args"][1]["text"].strip())[:1]:
                        self.add(f["id"], meths[0] if meths else ("WS" if c["name"].startswith("WebSocket") else "GET"),
                                 _q(c["args"][0]["text"]), "starlette", file, c["line"], c["code"])
            # Tornado: Application([(r"/x", Handler), …]) → RequestHandler 의 get/post/…
            for c in calls:
                if c["name"] in ("Application", "add_handlers") and c["args"]:
                    for pat, cls in re.findall(r"""\(\s*r?['"]([^'"]+)['"]\s*,\s*(\w+)""", " ".join(a["text"] for a in c["args"])):
                        for cc in g.classes.get((repo, cls), []) or g.classes_by_name.get(cls, [])[:1]:
                            for m in self.methods_of(cc):
                                if m["name"] in ("get", "post", "put", "delete", "patch", "head", "options", "open", "on_message"):
                                    self.add(m["id"], m["name"].upper() if m["name"] not in ("open", "on_message") else "WS",
                                             re.sub(r"\(\?P<(\w+)>[^)]*\)|\([^)]*\)", lambda mm: "{" + (mm.group(1) or "p") + "}", pat).rstrip("$").lstrip("^"),
                                             "tornado", file, c["line"], c["code"])
            # Tornado/Jupyter 관례: 모듈 수준 라우트 표 (default_handlers = [(r"/x", XHandler), …]) 와
            # url()/URLSpec()/Rule(PathMatches("/x"), Handler) 등록. 앱이 표를 모아 넘기므로 호출 인자에는 안 보인다.
            def _tor_path(pat):
                """정규식 경로 → {이름} 자리표시자. (여는 괄호 스캔 = POLY 정규식 회피)"""
                out, i = [], 0
                while i < len(pat):
                    ch = pat[i]
                    if ch == "(":
                        j = pat.find(")", i)
                        if j < 0:
                            break
                        inner = pat[i + 1:j]
                        nm = inner[3:inner.find(">")] if inner.startswith("?P<") and ">" in inner else "p"
                        out.append("{" + (nm or "p") + "}")
                        i = j + 1
                    else:
                        out.append(ch)
                        i += 1
                return (self._TOR_FMT.sub("{p}", "".join(out)).rstrip("$").lstrip("^")) or "/"

            def _tor_cls(line):
                """튜플 한 줄에서 핸들러 클래스 이름만 꺼낸다 (마지막 쉼표 뒤의 식별자)."""
                s = line.strip().rstrip(",").rstrip(")")
                if "," not in s:
                    return None
                m2 = self._TOR_IDENT.match(s.rsplit(",", 1)[1])
                return m2.group(1) if m2 else None

            def _tor_add(cls, pat, line, code):
                if not cls or not (cls.endswith("Handler") or "tornado" in text):
                    return
                for cc in (g.classes.get((repo, cls), []) or g.classes_by_name.get(cls, [])[:1]):
                    for m in self.methods_of(cc):
                        if m["name"] in ("get", "post", "put", "delete", "patch", "head", "options", "open", "on_message"):
                            self.add(m["id"], m["name"].upper() if m["name"] not in ("open", "on_message") else "WS",
                                     _tor_path(pat), "tornado", file, line, code)

            if "RequestHandler" in text or "tornado" in text or "default_handlers" in text:
                for i0, ln0 in enumerate(ls):
                    s0 = ln0.strip()
                    if not s0.endswith("[") or "=" not in s0:
                        continue
                    nm0 = s0.split("=", 1)[0].split(":", 1)[0].strip()
                    if not any(k in nm0 for k in ("handlers", "url_patterns", "urls", "routes")):
                        continue
                    depth = 1
                    for j0 in range(i0 + 1, min(i0 + 300, len(ls))):
                        lj = ls[j0]
                        depth += lj.count("[") - lj.count("]")
                        if depth <= 0:
                            break
                        qm = self._TOR_QSTR.search(lj)
                        if qm:
                            _tor_add(_tor_cls(lj), qm.group(1) or qm.group(2) or "", j0 + 1, lj.strip()[:160])
                for c in calls:
                    if c["name"] in ("url", "URLSpec", "Rule") and len(c["args"]) >= 2:
                        qm = self._TOR_QSTR.search(c["args"][0]["text"] or "")
                        cm2 = self._TOR_IDENT.match((c["args"][1]["text"] or "").strip())
                        if qm and cm2:
                            _tor_add(cm2.group(1), qm.group(1) or qm.group(2) or "", c["line"], c["code"])
            # Falcon: app.add_route("/x", Res()) → on_get/on_post/…  (+ falcon.App(middleware=[AuthMiddleware()]) 전역 인증,
            #   리소스 클래스 속성 auth_exempt/auth_disabled = True 면 제외 — falcon-auth 관례)
            gmw = []
            for c in calls:
                if c["name"] in ("App", "API") and re.search(r"falcon", c["recv"] or "") or c["name"] in ("App", "API") and "falcon" in text:
                    mt = " ".join(a["text"] for a in c["args"])
                    gmw += [x for x in re.findall(r"(\w+)\s*\(", mt) if re.search(r"(?i)auth|jwt|login|session|token", x)]
            for c in calls:
                if c["name"] == "add_route" and len(c["args"]) >= 2 and c["args"][0]["literal"]:
                    cm = re.match(r"^\s*(\w+)\s*\(", c["args"][1]["text"])
                    if not cm:
                        continue
                    for cc in g.classes.get((repo, cm.group(1)), []) or g.classes_by_name.get(cm.group(1), [])[:1]:
                        exempt = any(re.search(r"(?i)exempt|disabled|skip_auth|public|anonymous", k) and str(v).strip() == "True"
                                     for k, v in (cc.get("attrs") or {}).items())
                        for m in self.methods_of(cc):
                            mm = re.match(r"^on_(get|post|put|delete|patch|head|options)(?:_\w+)?$", m["name"])
                            if mm:
                                hooks = [str(x) for a in m.get("annotations", []) if a["name"] in ("before",) for x in a.get("args", [])]
                                hooks = [h if re.search(r"(?i)auth|jwt|login|session|token|key|perm|user", h) is None else "auth_hook(" + h + ")"
                                         for h in hooks]
                                glob = [] if exempt else [f"auth_middleware({x})" for x in gmw]
                                self.add(m["id"], mm.group(1).upper(), _q(c["args"][0]["text"]), "falcon", file, c["line"],
                                         c["code"], self.mw(hooks + glob))
            # aiohttp: app.router.add_get("/x", handler) / add_post("/x", login_required(handler))
            for c in calls:
                am = re.match(r"^add_(get|post|put|delete|patch|head|route|view)$", c["name"])
                if am and re.search(r"router", c["recv"] or "") and len(c["args"]) >= 2 and c["args"][0]["literal"]:
                    h = c["args"][-1]["text"].strip()
                    wraps = []
                    while re.match(r"^(\w+)\((.+)\)$", h):
                        wm = re.match(r"^(\w+)\((.+)\)$", h)
                        wraps.append(wm.group(1))
                        h = wm.group(2).split(",")[0].strip()
                    for f in fn_named(h.split(".")[-1])[:1]:
                        self.add(f["id"], am.group(1).upper() if am.group(1) not in ("route", "view") else "ANY",
                                 _q(c["args"][0]["text"]), "aiohttp", file, c["line"], c["code"], self.mw(wraps))
            # Pyramid: config.add_route("name", "/path") + @view_config(route_name="name", permission="edit")
            rmap = {}
            for c in g.calls_in_repo(repo):          # 파일마다 전체 호출을 훑지 않도록 (레포 호출 색인, 원래 순서)
                if c["name"] == "add_route" and len(c["args"]) >= 2 and c["args"][0]["literal"] and c["args"][1]["literal"]:
                    rmap[_q(c["args"][0]["text"])] = _q(c["args"][1]["text"])
            # Sanic/Quart/Flask 블루프린트 단위 요청 훅: @bp.on_request / @bp.middleware("request") / @bp.before_request
            bp_guard = {}
            for f in fns:
                for a in f.get("annotations", []):
                    if a.get("recv") and (a["name"] in ("on_request", "before_request") or
                                          (a["name"] == "middleware" and "request" in str(a.get("args")))):
                        src = g._fn_src(f) or ""
                        if re.search(r"(?i)\b40[13]\b|unauthori|forbidden|abort\(|raise\s+\w*(Unauthori|Forbidden|Auth)", src) and \
                                re.search(r"(?i)token|user|session|auth|login|key", src):
                            bp_guard[a.get("recv")] = f["name"]
            if bp_guard:
                for f in fns:
                    for a in f.get("annotations", []):
                        if a["name"] in _VERBS and a.get("recv") in bp_guard and f["id"] in g.entries:
                            self.note(g.entries[f["id"]], f"auth_hook({a['recv']}.{bp_guard[a['recv']]})")
            # MCP 도구를 데코레이터가 아니라 호출로 등록: mcp.tool()(fn) · mcp.add_tool(fn) · server.resource("uri")(fn)
            if "mcp" in text.lower():
                for ln, raw in enumerate(text.splitlines(), 1):
                    h = _mcp_call_registration(raw)
                    if h:
                        for f in fn_named(h)[:1]:
                            self.add(f["id"], "MCP", f"mcp:tool:{f['name']}", "mcp", file, ln, raw.strip()[:120])
            # 데코레이터 기반
            for f in fns:
                for a in f.get("annotations", []):
                    nm, recv, kv, args = a["name"], a.get("recv") or "", a.get("kv") or {}, [str(x) for x in a.get("args", [])]
                    if nm == "view_config":
                        rn = _q(str(kv.get("route_name", "")))
                        perm = _q(str(kv.get("permission", "")))
                        dperm = None
                        for c in g.calls_in_repo(repo):  # @view_config 마다 전체 호출을 훑지 않도록
                            if c["name"] == "set_default_permission" and c["args"]:
                                dperm = _q(c["args"][0]["text"])
                        if perm == "NO_PERMISSION_REQUIRED" or (not perm and not dperm):
                            note = self.mw(["public(NO_PERMISSION_REQUIRED)"]) if perm else ""
                        else:
                            note = self.mw([f"permission={perm or dperm}" + ("" if perm else "(set_default_permission)")])
                        self.add(f["id"], _q(str(kv.get("request_method", "ANY"))).upper() or "ANY", rmap.get(rn, "/" + rn),
                                 "pyramid", file, a["line"], f"@view_config(route_name={rn})", note)
                    elif nm in _VERBS and not recv and args and _q(args[0]).startswith("/"):
                        # Bottle @route("/x") / @get("/x"), Litestar @get("/x", guards=[...])
                        meth = _q(str(kv.get("method", ""))).upper() or _VERBS[nm]
                        guards = re.findall(r"\w+", str(kv.get("guards", "")) + " " + str(kv.get("dependencies", "")))
                        self.add(f["id"], meth, _q(args[0]), "bottle" if "bottle" in text else "litestar", file, a["line"],
                                 f"@{nm}({args[0]})", self.mw(guards))
                    elif nm in ("tool", "resource", "prompt", "call_tool", "read_resource", "get_prompt") and recv and \
                        re.search(r"(?i)mcp|server|^app$", recv) and re.search(r"(?i)\bmcp\b|fastmcp", text):
                        # MCP 서버 (FastMCP @mcp.tool() / 저수준 @server.call_tool()): 인자는 클라이언트가 정한다
                        self.add(f["id"], "MCP", f"mcp:{nm}:{f['name']}", "mcp", file, a["line"], f"@{recv}.{nm}")
                    elif nm == "custom_route" and recv and args and _q(args[0]).startswith("/"):
                        # FastMCP: @mcp.custom_route("/api/connect", ["PUT"]) / methods=["PUT"] — MCP 인증과 별개로 붙는 Starlette 경로
                        ms = re.findall(r"GET|POST|PUT|DELETE|PATCH", (str(kv.get("methods", "")) + " " + " ".join(args[1:2])).upper())
                        self.add(f["id"], ms[0] if ms else "ANY", _q(args[0]), "starlette", file, a["line"],
                                 f"@{recv}.custom_route({args[0]})")
                    elif nm in ("field", "mutation", "subscription") and recv in ("strawberry",) and f.get("cls"):
                        perms = re.findall(r"\w+", str(kv.get("permission_classes", "")))
                        op = "Mutation" if nm == "mutation" else ("Subscription" if nm == "subscription" else f["cls"])
                        self.add(f["id"], "POST", f"/graphql#{op}.{f['name']}", "graphql", file, a["line"],
                                 f"@strawberry.{nm}", self.mw(perms))
                    elif nm == "field" and recv and re.search(rf"(?m)^\s*{re.escape(recv)}\s*=\s*(QueryType|MutationType|"
                                                               rf"SubscriptionType|ObjectType|MutationType)\(", text) and args:
                        op = re.search(rf"(?m)^\s*{re.escape(recv)}\s*=\s*(\w+)\(", text).group(1).replace("Type", "")
                        self.add(f["id"], "POST", f"/graphql#{op}.{_q(args[0])}", "graphql", file, a["line"], f"@{recv}.field")

    # ------------------------------------------------------------------ Java / Kotlin
    def java(self):
        for c in self.classes():
            if not c["file"].endswith((".java", ".kt")):
                continue
            # Spring for GraphQL @QueryMapping/@MutationMapping/@SchemaMapping, Netflix DGS @DgsQuery/@DgsMutation/@DgsData
            for m in self.methods_of(c):
                ga = next((a for a in m.get("annotations", []) if a["name"] in (
                    "QueryMapping", "MutationMapping", "SubscriptionMapping", "SchemaMapping", "BatchMapping",
                    "DgsQuery", "DgsMutation", "DgsSubscription", "DgsData")), None)
                if ga:
                    op = {"QueryMapping": "Query", "DgsQuery": "Query", "MutationMapping": "Mutation", "DgsMutation": "Mutation",
                          "SubscriptionMapping": "Subscription", "DgsSubscription": "Subscription"}.get(ga["name"]) or \
                        _q(str((ga.get("kv") or {}).get("typeName") or (ga.get("kv") or {}).get("parentType") or "Type"))
                    fld = _q(str((ga.get("kv") or {}).get("field") or (ga.get("kv") or {}).get("name") or
                                 (ga.get("args") or [""])[0] or m["name"])) or m["name"]
                    self.add(m["id"], "POST", f"/graphql#{op}.{fld}", "graphql", c["file"], m["line"], f"@{ga['name']} {m['name']}")
            ctl = next((a for a in c.get("annotations", []) if a["name"] == "Controller" and
                        (a.get("args") or a.get("kv"))), None)
            # Micronaut @Controller("/x") + @Get/@Post/…  (Spring @Controller 는 인자 없이 쓰는 경우가 많고 @GetMapping 사용)
            if ctl is None:
                continue
            base = _q(str((ctl.get("args") or [""])[0] or ctl.get("kv", {}).get("value", "")))
            for m in self.methods_of(c):
                va = next((a for a in m.get("annotations", []) if a["name"] in ("Get", "Post", "Put", "Delete", "Patch", "Head",
                                                                              "Options")), None)
                if va:
                    sub = _q(str((va.get("args") or [""])[0] or va.get("kv", {}).get("uri", "") or va.get("kv", {}).get("value", "")))
                    self.add(m["id"], va["name"].upper(), "/" + "/".join(x.strip("/") for x in (base, sub) if x), "micronaut",
                             c["file"], m["line"], f"@{va['name']}({sub})")

    # ------------------------------------------------------------------ PHP
    def php(self):
        g = self.g
        for (repo, file), fns in self.by_file.items():
            if not file.endswith(".php"):
                continue
            calls = self.calls_by_file[(repo, file)]
            # CodeIgniter 4: $routes->get('pub', 'Tool::pub', ['filter' => 'auth'])  /  $routes->group('admin', ['filter'=>'session'], fn)
            from .configs import _CI4_NONAUTH
            ci_groups = []
            for c in calls:
                if c["recv"] == "$routes" and c["name"] == "group" and c["args"] and c["args"][0]["literal"]:
                    gf = next((f for f in fns if f.get("kind") == "anon" and f["line"] >= c["line"] and f["line"] <= c["line"] + 1), None)
                    flt = re.findall(r"""['"]filter['"]\s*=>\s*['"]([\w:,-]+)""", " ".join(a["text"] for a in c["args"][1:-1]))
                    ci_groups.append((c["line"], (gf.get("end_line") if gf else c["line"]) or c["line"], _q(c["args"][0]["text"]), flt))
            for c in calls:
                if c["recv"] == "$routes" and c["name"] in ("get", "post", "put", "delete", "patch", "match", "add", "cli") and \
                        len(c["args"]) >= 2 and c["args"][0]["literal"]:
                    hm = re.match(r"^\\?([\w\\]+)::(\w+)", _q(c["args"][1]["text"]))
                    if not hm:
                        continue
                    cls, meth = hm.group(1).split("\\")[-1], hm.group(2)
                    flt = re.findall(r"""['"]filter['"]\s*=>\s*['"]([\w:,-]+)""", " ".join(a["text"] for a in c["args"][2:]))
                    pre = ""
                    for s0, e0, gp, gfl in ci_groups:
                        if s0 < c["line"] <= e0:
                            pre, flt = pre + "/" + gp.strip("/"), flt + gfl
                    flt = [("auth_filter(" + x + ")") if x.split(":")[0].lower() not in _CI4_NONAUTH else x for x in flt]
                    for fid in g.methods.get((repo, cls, meth), []) or g.methods_any_repo.get((cls, meth), [])[:2]:
                        self.add(fid, "ANY" if c["name"] in ("match", "add") else c["name"].upper(),
                                 pre + "/" + re.sub(r"\(:\w+\)", "{id}", _q(c["args"][0]["text"])).lstrip("/"), "codeigniter4",
                                 file, c["line"], c["code"], self.mw(flt))
            # Laravel: Route::get(...)->withoutMiddleware('auth') — 그룹 인증 예외
            for c in calls:
                if c["name"] == "withoutMiddleware" and c["args"] and any(re.search(r"(?i)auth|verified|login", a["text"]) for a in c["args"]):
                    for e in g.entries_in_file(repo, file):     # 호출마다 전체 진입점을 훑지 않도록
                        if c["line"] - (c["recv"] or "").count("\n") <= e["line"] <= c["line"]:
                            self.note(e, f"withoutMiddleware({_q(c['args'][0]['text'])})")
            # WordPress: add_action('wp_ajax_nopriv_x', 'cb') / register_rest_route(ns, '/x', ['callback'=>…, 'permission_callback'=>…])
            for c in calls:
                if c["name"] in ("add_action", "add_filter") and len(c["args"]) >= 2 and c["args"][0]["literal"]:
                    hook = _q(c["args"][0]["text"])
                    cb = _q(c["args"][1]["text"]).split("::")[-1].strip("'\" []")
                    if hook.startswith(("wp_ajax_nopriv_", "admin_post_nopriv_")):
                        note = self.mw(["public(nopriv)"])
                    elif hook.startswith(("wp_ajax_", "admin_post_")):
                        note = self.mw(["is_user_logged_in(wp_ajax)"])
                    elif hook in ("init", "admin_init", "wp_loaded", "template_redirect", "parse_request", "wp", "plugins_loaded"):
                        note = self.mw(["public(" + hook + ")"])     # admin_init 은 admin-ajax/admin-post 비로그인 요청에도 실행
                    else:
                        continue
                    for f in [x for x in fns if x["name"] == cb] or [g.funcs[x] for x in g.by_name.get((repo, cb), [])][:1]:
                        self.add(f["id"], "POST", f"/wp-admin/admin-ajax.php?action={re.sub(r'^(wp_ajax_(nopriv_)?|admin_post_(nopriv_)?)', '', hook)}"
                                 if "ajax" in hook or "admin_post" in hook else f"(wp hook) {hook}", "wordpress", file, c["line"], c["code"], note)
                if c["name"] == "register_rest_route" and len(c["args"]) >= 3:
                    t = c["args"][2]["text"]
                    cbm = re.search(r"""['"]callback['"]\s*=>\s*['"]?([\w:]+)""", t)
                    pc = re.search(r"""['"]permission_callback['"]\s*=>\s*['"]?([\w:]+)""", t)
                    if not cbm:
                        continue
                    note = self.mw(["public(__return_true)"]) if (pc and pc.group(1) in ("__return_true",)) or not pc else \
                        self.mw([f"permission_callback({pc.group(1)})"])
                    meth = (re.search(r"""['"]methods['"]\s*=>\s*['"]?(\w+)""", t) or re.match("(.)", "ANY")).group(1)
                    for f in [x for x in fns if x["name"] == cbm.group(1).split("::")[-1]] or \
                            [g.funcs[x] for x in g.by_name.get((repo, cbm.group(1).split("::")[-1]), [])][:1]:
                        self.add(f["id"], meth.upper() if meth.isalpha() else "ANY",
                                 f"/wp-json/{_q(c['args'][0]['text'])}{_q(c['args'][1]['text'])}", "wordpress", file, c["line"], c["code"], note)
            # Slim 그룹 안 라우트: $app->group('/admin', function (RouteCollectorProxy $group) { $group->post('/exec', fn); })
            for gc in calls:
                if gc["name"] != "group" or not gc["args"] or not gc["args"][0]["literal"] or not re.match(r"^\$\w+$", gc["recv"] or ""):
                    continue
                gf = next((f for f in fns if f.get("kind") == "anon" and gc["line"] <= f["line"] <= gc["line"] + 1), None)
                if gf is None or not gf.get("params"):
                    continue
                gv = gf["params"][0].split()[-1]
                gv = gv if gv.startswith("$") else "$" + gv
                for c in calls:
                    if c["caller"] == gf["id"] and c["recv"] == gv and c["name"] in ("get", "post", "put", "delete", "patch", "any", "map") \
                            and c["args"] and c["args"][0]["literal"]:
                        h = next((f for f in fns if f.get("kind") == "anon" and f["line"] == c["line"] and f["id"] != gf["id"]), None)
                        if h:
                            self.add(h["id"], "ANY" if c["name"] in ("any", "map") else c["name"].upper(),
                                     _q(gc["args"][0]["text"]).rstrip("/") + "/" + _q(c["args"][0]["text"]).lstrip("/"),
                                     "slim", file, c["line"], c["code"])
            # Slim: $app->post('/x', fn)->add($authMiddleware) / $app->group('/x', fn)->add(new HttpBasicAuthentication(...))
            fents = g.entries_in_file(repo, file)
            for c in calls:
                if c["name"] == "add" and re.match(r"^\$\w+->(get|post|put|delete|patch|any|map|group)\(", c["recv"] or "", re.S) and c["args"]:
                    h = c["args"][0]["text"]
                    if not re.search(r"(?i)auth|jwt|login|session|guard|token", h):
                        continue
                    nm = re.sub(r"^new\s+", "", h.strip()).split("(")[0][:50]
                    if "->group(" in (c["recv"] or "")[:40]:
                        # 호출 줄은 ->add 가 있는 줄(체인 끝), 그룹은 수신자 텍스트가 시작하는 줄부터
                        nl = (c["recv"] or "").count("\n")
                        gstart, gend = c["line"] - nl, c["line"]
                        for e in fents:
                            if gstart <= e["line"] <= gend:
                                self.note(e, f"auth_middleware({nm})")
                    else:
                        nl = (c["recv"] or "").count("\n")
                        for e in fents:
                            if c["line"] - nl <= e["line"] <= c["line"]:
                                self.note(e, f"auth_middleware({nm})")
            # Slim/PSR-15 앱 전역: $app->add(new JwtAuthentication(['path' => '/api', 'ignore' => ['/api/token']]))
            for c in calls:
                if c["name"] == "add" and re.match(r"^\$\w+$", c["recv"] or "") and c["args"] and \
                        re.search(r"(?i)new\s+\w*(Jwt|Auth|Basic)\w*", c["args"][0]["text"]):
                    t = c["args"][0]["text"]
                    nm = re.search(r"new\s+([\w\\]+)", t).group(1).split("\\")[-1]
                    pm = re.search(r"""['"]path['"]\s*=>\s*(\[[^\]]*\]|['"][^'"]*['"])""", t)
                    im = re.search(r"""['"]ignore['"]\s*=>\s*(\[[^\]]*\]|['"][^'"]*['"])""", t)
                    paths = re.findall(r"""['"]([^'"]+)['"]""", pm.group(1)) if pm else ["/"]
                    ign = re.findall(r"""['"]([^'"]+)['"]""", im.group(1)) if im else []
                    for e in fents:
                        p = e.get("path") or ""
                        if any(p == x or p.startswith(x.rstrip("/") + "/") for x in ign):
                            self.note(e, f"public(ignore {p})")
                        elif any(x == "/" or p == x or p.startswith(x.rstrip("/") + "/") for x in paths):
                            self.note(e, f"auth_middleware({nm})")

    # ------------------------------------------------------------------ C#
    def csharp(self):

        for c in self.classes():
            if not c["file"].endswith(".cs"):
                continue
            bases = [b.split("<")[0] for b in c.get("bases", [])]
            cauth = [a for a in c.get("annotations", []) if a["name"] in ("Authorize", "AllowAnonymous")]
            ms = [m for m in self.methods_of(c) if m["name"] not in ("<init>",)]

            def inherit(m):
                own = {a["name"] for a in m.get("annotations", [])}
                m["annotations"] = list(m.get("annotations", [])) + [dict(a, inherited=True) for a in cauth if a["name"] not in own]
            if ("Controller" in bases or (c["name"].endswith("Controller") and "ControllerBase" in bases)) and \
                    not any(a["name"] in ("Route", "ApiController") for a in c.get("annotations", [])):
                # 관례 라우팅 {controller}/{action}: MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}")
                ls = self.lines(c["repo"], c["file"])
                for m in ms:
                    head = " ".join(ls[max(0, m["line"] - 3):m["line"]])
                    if m["id"] in self.g.entries or not re.search(r"\bpublic\b(?!\s+static)", ls[m["line"] - 1] if m["line"] <= len(ls) else "") \
                            or "NonAction" in head or m["name"].startswith(("On", "Dispose")):
                        continue
                    verb = next((a["name"][4:].upper() for a in m.get("annotations", []) if a["name"].startswith("Http")), "ANY")
                    self.add(m["id"], verb or "ANY", f"/{c['name'][:-10] or c['name']}/{m['name']}", "aspnet", c["file"], m["line"],
                             f"{c['name']}.{m['name']} (관례 라우팅)")
            if "PageModel" in bases:
                page = re.sub(r"\.cshtml\.cs$|Model\.cs$|\.cs$", "", c["file"])
                page = "/" + re.sub(r"^.*?Pages/", "", page)
                page = re.sub(r"/Index$", "/", page)
                for m in ms:
                    mm = re.match(r"^On(Get|Post|Put|Delete|Patch)(\w*?)(Async)?$", m["name"])
                    if mm:
                        inherit(m)
                        self.add(m["id"], mm.group(1).upper(), page + (f"?handler={mm.group(2)}" if mm.group(2) else ""),
                                 "razor-pages", c["file"], m["line"], f"{c['name']}.{m['name']}")
            elif "Hub" in bases:
                for m in ms:
                    if not m["name"].startswith(("On", "<")):
                        inherit(m)
                        self.add(m["id"], "WS", f"/hubs/{c['name']}#{m['name']}", "signalr", c["file"], m["line"],
                                 f"{c['name']}.{m['name']}")
            elif c["name"] in ("Query", "Mutation", "Subscription") or any(
                    a["name"] in ("QueryType", "MutationType", "SubscriptionType", "ExtendObjectType") for a in c.get("annotations", [])):
                op = next((a["name"].replace("Type", "") for a in c.get("annotations", []) if a["name"].endswith("Type")), c["name"])
                for m in ms:
                    inherit(m)
                    self.add(m["id"], "POST", f"/graphql#{op}.{m['name']}", "graphql", c["file"], m["line"], f"{c['name']}.{m['name']}")
            for m in ms:
                if any(a["name"] in ("Function", "FunctionName") for a in m.get("annotations", [])) and \
                        any("HttpTrigger" in pa for pa in sum(m.get("param_annos", []) or [[]], [])):
                    src = self.g._fn_src(m)
                    lvl = re.search(r"AuthorizationLevel\.(\w+)", src)
                    note = self.mw(["public(Anonymous)"]) if lvl and lvl.group(1) == "Anonymous" else \
                        self.mw([f"functionkey-auth({lvl.group(1) if lvl else 'Function'})"])
                    rt = re.search(r"""Route\s*=\s*"([^"]+)""", src)
                    fname = next((str((a.get("args") or [m["name"]])[0]) for a in m["annotations"] if a["name"] in ("Function", "FunctionName")), m["name"])
                    self.add(m["id"], "ANY", "/api/" + (rt.group(1) if rt else _q(fname)), "azure-functions", c["file"], m["line"],
                             f"[Function({fname})]", note)

    def _cs_files(self):
        """Minimal API 그룹 인증(var admin = app.MapGroup("/admin").RequireAuthorization()), 람다 [Authorize],
        Razor Pages 규약(options.Conventions.AuthorizeFolder("/Admin") / AllowAnonymousToPage(...))"""
        g = self.g
        by_repo = defaultdict(list)
        for e in g.entries.values():
            by_repo[e["repo"]].append(e)
        conv = defaultdict(list)
        for (repo, file), _fns in list(self.by_file.items()):
            if not file.endswith(".cs"):
                continue
            text = self.text(repo, file)
            ents = [e for e in by_repo.get(repo, []) if e["file"] == file]
            for gm in re.finditer(r"(?:var|RouteGroupBuilder)\s+(\w+)\s*=\s*\w+\.MapGroup\(\s*\"([^\"]*)\"\s*\)([^;]*);", text):
                rest = gm.group(3)
                if re.search(r"RequireAuthorization|RequireRole", rest):
                    for e in ents:
                        if re.match(rf"^\s*{gm.group(1)}\.Map\w*\(", e.get("code") or ""):
                            self.note(e, f"RequireAuthorization(MapGroup {gm.group(2)})")
            for e in ents:
                if re.search(r"\.Map\w+\([^,]+,\s*\[(Authorize)\b", e.get("code") or ""):
                    self.note(e, "Authorize(lambda)")
            for cm in re.finditer(r"Conventions\.(AuthorizeFolder|AuthorizePage|AllowAnonymousToPage|AllowAnonymousToFolder|"
                                  r"AuthorizeAreaFolder)\(\s*\"([^\"]+)\"", text):
                conv[repo].append((cm.group(1), cm.group(2)))
        for repo, rules in conv.items():
            for e in by_repo.get(repo, []):
                if e["framework"] != "razor-pages":
                    continue
                page = (e.get("path") or "").split("?")[0].rstrip("/") or "/"
                pub = [r for k, r in rules if (k == "AllowAnonymousToPage" and page.lower() == r.rstrip("/").lower()) or
                       (k == "AllowAnonymousToFolder" and (page.lower() + "/").startswith(r.rstrip("/").lower() + "/"))]
                req = [r for k, r in rules if (k == "AuthorizePage" and page.lower() == r.rstrip("/").lower()) or
                       (k in ("AuthorizeFolder", "AuthorizeAreaFolder") and (page.lower() + "/").startswith(r.rstrip("/").lower() + "/"))]
                if pub:
                    self.note(e, f"AllowAnonymous(Conventions {pub[0]})")
                elif req:
                    self.note(e, f"Authorize(Conventions {req[0]})")

    # ------------------------------------------------------------------ Go
    def go(self):
        for f in self.g.funcs.values():
            if f.get("lang") != "go" or not f.get("cls"):
                continue
            m = re.match(r"^(query|mutation|subscription)Resolver$|^(\w+)Resolver$", f["cls"])
            if m and f["name"][:1].isupper() and (m.group(1) or "graph/" in f["file"] or "resolver" in f["file"]):
                op = (m.group(1) or m.group(2)).capitalize()
                self.add(f["id"], "POST", f"/graphql#{op}.{f['name']}", "graphql", f["file"], f["line"], f"{f['cls']}.{f['name']}")
        g = self.g
        # gqlgen 스키마 디렉티브: runJob(name: String!): String! @isAuthenticated → 해당 resolver 메서드
        repos = {e["repo"] for e in g.entries.values() if e["framework"] == "graphql" and e["file"].endswith(".go")}
        for repo in repos:
            prot = {}
            try:
                files = [p for ext in ("*.graphqls", "*.graphql", "*.gql") for p in (g.root / repo).rglob(ext)][:50]
            except OSError:
                files = []
            for p in files:
                try:
                    st = read_source(p)
                except OSError:
                    continue
                for op, body in re.findall(r"(?:extend\s+)?type\s+(Query|Mutation|Subscription)\s*\{(.*?)\}", st, re.S):
                    for fld, dirs in re.findall(r"(?m)^\s*(\w+)\s*(?:\([^)]*\))?\s*:\s*[^@\n]*((?:@\w+(?:\([^)]*\))?\s*)+)", body):
                        ds = re.findall(r"@(\w+)", dirs)
                        if any(re.search(r"(?i)auth|login|role|perm|guard|scope|admin", d) for d in ds):
                            prot[(op, fld.lower())] = ds[0]
            for e in g.entries.values():
                mm = re.match(r"^/graphql#(\w+)\.(\w+)$", e.get("path") or "")
                if e["repo"] == repo and mm and (mm.group(1), mm.group(2).lower()) in prot:
                    self.note(e, f"auth_directive(@{prot[(mm.group(1), mm.group(2).lower())]})")
        # net/http 서브 mux 를 인증 래퍼로 감싸 마운트: mux.Handle("/ops/", requireAuth(opsMux.ServeHTTP))
        for (repo, file), _fns in list(self.by_file.items()):
            if not file.endswith(".go"):
                continue
            text = self.text(repo, file)
            for hm in re.finditer(r"\w+\.Handle\(\s*\"([^\"]+)\"\s*,\s*([\w.]+)\(\s*(\w+)(?:\.ServeHTTP)?\s*\)", text):
                wrap, inner = hm.group(2), hm.group(3)
                if not re.search(r"(?i)auth|jwt|login|session|guard|protect|token|basic", wrap):
                    continue
                for e in g.entries_in_file(repo, file):
                    if re.match(rf"^\s*{inner}\.Handle(Func)?\(", e.get("code") or ""):
                        self.note(e, f"auth_wrapper({wrap} → {inner})")

    # ------------------------------------------------------------------ 표준입력 JSON-RPC (MCP stdio 서버 등)
    @staticmethod
    def _rpc_vars(body: str) -> set:
        """json.Unmarshal(x, &req) / dec.Decode(&req) 의 req (문자열 스캔)"""
        out = set()
        for key in ("json.Unmarshal(", ".Decode("):
            p = body.find(key)
            while p != -1:
                e = body.find(chr(10), p)
                seg = body[p + len(key):e if e != -1 else len(body)][:200]
                q = seg.rfind("&")
                if q != -1 and (key == "json.Unmarshal(" or q == 0):
                    k = q + 1
                    while k < len(seg) and (seg[k].isalnum() or seg[k] == "_"):
                        k += 1
                    if k > q + 1 and seg[k:k + 1] == ")":
                        out.add(seg[q + 1:k])
                p = body.find(key, p + 1)
        return out

    def stdio_rpc(self):
        """표준입력에서 한 줄씩 읽어 JSON 으로 풀고 그 요청을 넘겨 부르는 루프 (Go). 요청을 받는 함수가 진입점이다 —
        요청 내용은 상대 프로세스(MCP 클라이언트 = 모델)가 정한다. 프레임워크 이름이 아니라 읽기 → 풀기 → 넘기기 모양으로 찾는다."""
        g = self.g
        for (repo, file), fns in list(self.by_file.items()):
            if not file.endswith(".go") or file.endswith("_test.go"):
                continue
            lines = self.lines(repo, file)
            for f in fns:
                if not f.get("end_line") or f.get("kind") == "file":
                    continue
                body = chr(10).join(lines[f["line"] - 1:f["end_line"]])
                if "tdin" not in body or not ("NewScanner(" in body or "NewDecoder(" in body or "NewReader(" in body):
                    continue
                vs = self._rpc_vars(body)
                if not vs:
                    continue
                for c in self.calls_by_file.get((repo, file), []):
                    if c.get("caller") != f["id"] or not c.get("args"):
                        continue
                    if not any((a.get("text") or "").strip().lstrip("&*").split(".")[0] in vs for a in c["args"]):
                        continue
                    if c["name"] in ("Unmarshal", "Decode", "Println", "Printf", "Errorf", "Sprintf", "Marshal"):
                        continue
                    for hid in g.by_name.get((repo, c["name"]), [])[:2]:
                        h = g.funcs.get(hid)
                        if h and h.get("lang") == "go" and h["id"] != f["id"]:
                            self.add(hid, "MCP", f"stdio:{c['name']}", "stdio-rpc", h["file"], h["line"], c.get("code") or "",
                                     "표준입력 JSON-RPC 요청 처리 (요청 내용은 상대 프로세스가 정함)")

    # ------------------------------------------------------------------ 처리기 표 (JS/TS)
    @staticmethod
    def _table_lookup(line: str):
        """'v = T[x]' 또는 'T[x](' 에서 (받는 변수 또는 '', 표 이름). 표 이름은 단순 식별자여야 한다."""
        i = line.find("[")
        while i > 0:
            j = i
            while j > 0 and (line[j - 1].isalnum() or line[j - 1] in "_$"):
                j -= 1
            t = line[j:i]
            k = line.find("]", i)
            if t and not t[0].isdigit() and k > i + 1 and (j == 0 or line[j - 1] not in ".'" + chr(34)):
                inner = line[i + 1:k].strip()
                if inner and inner[0] not in "0123456789'`" + chr(34):
                    if line[k + 1:k + 2] == "(":
                        return "", t
                    head = line[:j].rstrip()
                    if head.endswith("=") and not head.endswith(("==", "!=", "<=", ">=")):
                        v = head[:-1].rstrip().split()[-1] if head[:-1].strip() else ""
                        if v.replace("_", "a").replace("$", "a").isalnum():
                            return v, t
            i = line.find("[", i + 1)
        return None

    def handler_table(self):
        """요청 처리 함수가 같은 파일의 객체 리터럴에서 요청 값으로 함수를 골라 부른다 (RPC 메서드 표·명령 표):
        handler = methods[name]; handler(params).  표에 든 함수는 그 경로의 진입점이다 — 인자는 요청에서 온다."""
        g = self.g
        for (repo, file), fns in list(self.by_file.items()):
            if not file.endswith((".js", ".mjs", ".cjs", ".ts")):
                continue
            ents = [f for f in fns if f["id"] in g.entries and f.get("end_line")]
            if not ents:
                continue
            lines = self.lines(repo, file)
            calls = self.calls_by_file.get((repo, file), [])
            for e in ents:
                found = {}
                for n in range(e["line"], min(e["end_line"], len(lines)) + 1):
                    r = self._table_lookup(lines[n - 1])
                    if r:
                        found.setdefault(r[1], set()).add(r[0] or r[1])
                for table, vs in found.items():
                    if not any(c["name"] in vs and not c.get("recv") and e["line"] <= c["line"] <= e["end_line"] for c in calls):
                        continue
                    start = next((n for n, ln in enumerate(lines, 1) if n < e["line"] and
                                  ln.replace(" ", "").replace(chr(9), "").endswith(table + "={") and
                                  ln.lstrip().startswith(("var ", "let ", "const ", table))), None)
                    if start is None:
                        continue
                    depth, end = 0, None
                    for n in range(start, len(lines) + 1):
                        depth += lines[n - 1].count("{") - lines[n - 1].count("}")
                        if depth <= 0:
                            end = n
                            break
                    if end is None or end >= e["line"]:
                        continue
                    members = [f for f in fns if f.get("kind") == "function" and start < f["line"] <= end and f.get("end_line")]
                    members = [f for f in members if not any(o is not f and o["line"] <= f["line"] and f["end_line"] <= o["end_line"]
                                                             and (o["line"], o["end_line"]) != (f["line"], f["end_line"]) for o in members)]
                    ent = g.entries[e["id"]]
                    for f in members[:60]:
                        if f["id"] in g.entries or not f.get("params"):
                            continue
                        self.add(f["id"], ent.get("method") or "ANY", f"{ent.get('path') or '/'}#{f['name']}", ent.get("framework") or "table",
                                 file, f["line"], lines[f["line"] - 1].strip(), f"요청 값으로 고르는 처리기 표 {table}[…] 의 함수")

    # ------------------------------------------------------------------ C / C++
    _C_MAIN = ("main", "wmain", "_tmain", "WinMain", "wWinMain")

    def native(self):
        """main(argc, argv) = 명령행 진입점. 임베디드 웹 서버 콜백(mongoose / libevent / microhttpd / Apache·nginx 모듈)은
        그 프레임워크의 핸들러 모양이고 코드에서 직접 호출되지 않을 때만 (콜백으로 등록되는 함수)."""
        g = self.g
        for f in list(g.funcs.values()):
            if f.get("lang") not in ("c", "cpp") or f.get("kind") != "function":
                continue
            nm, ps = f["name"], f.get("params") or []
            pt = [str((f.get("param_types") or {}).get(p, "")) for p in ps]
            if nm in self._C_MAIN and not f.get("cls"):
                self.add(f["id"], "CLI", f"(main) {f['file']}", "cli", f["file"], f["line"], f"{nm}({', '.join(ps)})",
                         "명령행 프로그램 진입점 (argv·환경변수·표준입력이 외부 입력)")
                continue
            fw = ""
            if len(ps) >= 3 and pt[0] == "mg_connection*" and pt[1] == "int":
                fw = "mongoose"
            elif len(ps) == 2 and pt[0] == "evhttp_request*":
                fw = "libevent"
            elif len(ps) >= 6 and "MHD_Connection*" in pt[:2]:
                fw = "microhttpd"
            elif len(ps) == 1 and pt[0] == "request_rec*":
                fw = "apache-module"
            elif len(ps) == 1 and pt[0] == "ngx_http_request_t*":
                fw = "nginx-module"
            if fw and not any(e.get("type") == "call" for e in g.rev.get(f["id"], [])):
                self.add(f["id"], "ANY", f"(handler) {nm}", fw, f["file"], f["line"], f"{nm}({', '.join(ps)})",
                         "서버 콜백 (등록 경로·인증은 서버 설정 확인 필요)")

    # ------------------------------------------------------------------ Ruby
    def ruby(self):
        g = self.g
        _AUTH_RB = re.compile(r"(?i)authenticate\w*!?|protected!|require_\w*login|current_user|halt\s*\(?\s*40[13]|error!\([^)]*40[13]|"
                              r"warden|logged_in|session\[:user")
        for (repo, file), _fns in list(self.by_file.items()):
            if not file.endswith(".rb"):
                continue
            ls = self.lines(repo, file)
            ents = g.entries_in_file(repo, file)
            if not ents:
                continue
            # Sinatra: before "/admin/*" do protected! end
            for i, ln in enumerate(ls):
                bm = re.match(r"""^\s*before\s+['"]([^'"]+)['"]\s*(do|\{)""", ln)
                if bm:
                    body = " ".join(ls[i:i + 6])
                    if _AUTH_RB.search(body):
                        pre = re.sub(r"/?\*+$", "", bm.group(1)) or "/"
                        for e in ents:
                            if e["line"] > i and (e["path"] == pre or e["path"].startswith(pre.rstrip("/") + "/")):
                                self.note(e, f"auth_filter(before {bm.group(1)})")
            # Grape: namespace/resource 블록 → 경로 prefix, 블록 안 before { authenticate! } / http_basic → 인증
            if any(e["framework"] == "grape" for e in ents):
                blocks = []          # (indent, start, end, name, auth)
                for i, ln in enumerate(ls):
                    nm = re.match(r"""^(\s*)(namespace|resource|resources|group|segment|route_param)\s+:?['"]?([\w/]+)['"]?.*\bdo\b""", ln)
                    if not nm:
                        continue
                    ind = len(nm.group(1))
                    end = next((j for j in range(i + 1, len(ls)) if re.match(rf"^\s{{{ind}}}end\b", ls[j]) and
                                len(ls[j]) - len(ls[j].lstrip()) == ind), len(ls) - 1)
                    inner = "\n".join(x for x in ls[i + 1:end] if len(x) - len(x.lstrip()) == ind + 2)
                    auth = bool(re.search(r"(?m)^\s*(before\s*(\{|do)[^\n]*(" + _AUTH_RB.pattern[4:] + r")|http_basic|http_digest|oauth2|"
                                          r"before\s*(\{|do)\s*\n?\s*(authenticate|protected))", inner))
                    seg = nm.group(3) if nm.group(2) != "route_param" else "{" + nm.group(3) + "}"
                    blocks.append((ind, i + 1, end + 1, seg, auth))
                for e in ents:
                    if e["framework"] != "grape":
                        continue
                    encl = sorted([b for b in blocks if b[1] < e["line"] < b[2]], key=lambda b: b[0])
                    if encl:
                        e["path"] = re.sub(r"/{2,}", "/", "/" + "/".join(b[3].strip("/") for b in encl) + "/" + e["path"].lstrip("/")).rstrip("/") or "/"
                    if any(b[4] for b in encl):
                        self.note(e, "auth_filter(grape before/http_basic)")
        for c in self.classes():
            if not c["file"].endswith(".rb"):
                continue
            bases = {b.split("::")[-1] for b in c.get("bases", [])}
            ms = self.methods_of(c)
            if bases & {"BaseMutation", "Mutation", "RelayClassicMutation", "BaseResolver", "Resolver", "BaseSubscription"}:
                ctext = "\n".join(self.lines(c["repo"], c["file"])[c["line"] - 1:(c.get("end_line") or c["line"] + 200)])
                am = re.search(r"def\s+(self\.)?(authorized|ready)\?\s*\([^)]*\)(.*?)\bend\b", ctext, re.S)
                anote = self.mw(["authorized?(current_user)"]) if am and re.search(
                    r"current_user|context\[:user\]|context\[:viewer\]|logged_in|authenticated", am.group(3)) else ""
                for m in ms:
                    if m["name"] == "resolve":
                        self.add(m["id"], "POST", f"/graphql#Mutation.{c['name']}", "graphql", c["file"], m["line"], f"{c['name']}#resolve",
                                 anote)
            elif re.match(r"^(Query|Mutation|Subscription)Type$", c["name"]) or (bases & {"BaseObject", "Object"} and
                                                                                  c["name"] in ("Query", "Mutation")):
                op = re.sub(r"Type$", "", c["name"])
                fields = set(re.findall(r"(?m)^\s*field\s+:(\w+)", self.text(c["repo"], c["file"])))
                for m in ms:
                    if m["name"] in fields:
                        self.add(m["id"], "POST", f"/graphql#{op}.{m['name']}", "graphql", c["file"], m["line"], f"field :{m['name']}")

    # ------------------------------------------------------------------ prefix 미들웨어 적용
    def prefix_middlewares(self):
        g = self.g
        pm = defaultdict(list)
        for m in g.mounts:
            if m.get("kind") == "prefix_mw":
                pm[(m["repo"], m["file"])].append(m)
        if not pm:
            return
        for fid, e in g.entries.items():
            for m in pm.get((e["repo"], e["file"]), []):
                pre = re.sub(r"/?\*+$", "", m.get("prefix") or "") or "/"
                path = e.get("path") or ""
                if pre == "/" and m.get("recv") and not re.match(rf"^\s*{re.escape(m['recv'])}\s*\.", e.get("code") or ""):
                    continue        # ops.use('*', basicAuth()) 는 ops 라우터의 라우트에만
                if (path == pre or path.startswith(pre.rstrip("/") + "/") or pre == "/") and e.get("line", 0) >= m.get("line", 0):
                    names = ", ".join(m.get("middlewares") or [])
                    note = e.get("note") or ""
                    e["note"] = (note + ", " + names) if note.startswith("미들웨어:") else ("미들웨어: " + names)


def _blocks(ls, start_rx):
    """start_rx 로 시작해 짝 맞는 } 까지의 (이름, 시작 줄, 끝 줄) 목록 (1-based)"""
    out = []
    text = "\n".join(ls)
    for m in re.finditer(start_rx, text):
        depth, i = 0, m.end() - 1
        while i < len(text):
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            elif ch in "'\"`":
                q = ch
                i += 1
                while i < len(text) and text[i] != q:
                    i += 2 if text[i] == "\\" else 1
            i += 1
        s = text.count("\n", 0, m.start()) + 1
        e = text.count("\n", 0, i) + 1
        out.append((m.group(1) if m.groups() else "", s, e))
    return out
