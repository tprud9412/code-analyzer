"""Go 웹 라우터의 문법: gin · echo · chi · gorilla/mux · fiber · iris · httprouter · net/http, 미들웨어를 묶는 alice.

  묶음   r.Group("/api", auth) · r.Route("/api", func(r chi.Router) {…}) · r.PathPrefix("/api").Subrouter() · r.With(auth)
  걸기   r.Use(auth) — gin·chi 는 뒤에 등록한 것에만, gorilla/mux 는 순서와 상관없이, echo 는 맨 위 라우터(e.Use)만 순서와 상관없이 걸린다
  달기   r.Mount("/admin", web.Admin()) · mux.Handle("/api/", http.StripPrefix("/api", auth(api))) · http.ListenAndServe(":80", auth(mux))"""
from __future__ import annotations

import re

from .extract import _t
from .routers import Router, Routers, Used, lit, named
from .unroll import each

_WEB = ("gin-gonic/gin", "labstack/echo", "go-chi/chi", "gorilla/mux", "gofiber/fiber", "kataras/iris", "httprouter", "net/http", "bunrouter", "httptreemux", "go-macaron")
_NEW = frozenset(("New", "Default", "NewRouter", "NewServeMux", "NewMux", "Classic"))
VERBS = frozenset(("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"))
_ROUTES = frozenset(("Any", "All", "Handle", "HandleFunc", "Match", "Add", "Method", "MethodFunc", "Handler", "HandlerFunc"))
_GROUPS = frozenset(("Group", "Party", "PartyFunc", "Route", "PathPrefix", "Path"))
_SAME = frozenset(("NewRoute", "StrictSlash", "UseEncodedPath", "SkipClean", "Host", "Schemes", "Headers", "Queries", "Name", "MatcherFunc"))
_PLAIN = frozenset(("HandlerFunc", "WrapF", "WrapH", "WrapHandler", "HTTPHandler", "HTTPHandlerFunc", "FromHTTPHandler", "FromHTTPHandlerFunc"))        # 모양만 바꾼다
_SERVES = frozenset(("ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS", "UseHandler"))


class GoRouters(Routers):
    def __init__(self, ex):
        super().__init__(ex)
        src, self.packages = ex.src, ex._fn_stack[0].get("imports") or {}
        self.mode = "all" if b"gorilla/mux" in src else "engine" if b"labstack/echo" in src else "live" if b"gofiber/fiber" in src else "copy"
        self.chi = b"go-chi/chi" in src
        self.serving = any(w in imp["pkg"] for imp in self.packages.values() for w in _WEB if w != "net/http")
        self.chains: dict[tuple, list] = {}                  # alice.New(log, auth) 을 담은 변수
        self.born: dict[tuple, str] = {}                     # (함수, 변수) → 그것을 만든 호출
        self.alias: dict[tuple, str] = {}                    # (함수, 변수) → 거기에 담아 둔 메서드의 이름: pm := a.auth.Perm

    # ------------------------------------------------------------ 글
    def text(self, n) -> str:
        return _t(n, self.ex.src) if n is not None else ""

    def parts(self, n) -> tuple:
        """호출 → (이름, 수신자, 인자들)"""
        f, args = n.child_by_field_name("function"), [a for a in named(n.child_by_field_name("arguments")) if a.type != "comment"]
        if f is None:
            return "", None, args
        if f.type == "selector_expression":
            return self.text(f.child_by_field_name("field")), f.child_by_field_name("operand"), args
        return (self.text(f).split("[")[0] if f.type in ("identifier", "index_expression", "generic_type") else ""), None, args

    def callee(self, n) -> str:
        """부르거나 적은 것의 이름. 인자는 뺀다: auth.New(cfg).Handle → auth.New().Handle, RequireRole("admin")(h) → RequireRole"""
        if n is None:
            return ""
        if n.type == "call_expression":
            return self.callee(n.child_by_field_name("function"))
        if n.type == "selector_expression":
            op = n.child_by_field_name("operand")
            return self.callee(op) + ("()" if op.type == "call_expression" else "") + "." + self.text(n.child_by_field_name("field"))
        if n.type == "composite_literal":
            return self.text(n.child_by_field_name("type")) + "{}"
        if n.type in ("parenthesized_expression", "unary_expression", "index_expression"):
            return self.callee(next(iter(named(n)), None))
        name = self.text(n).split("[")[0] if n.type in ("identifier", "generic_type", "type_identifier") else ""
        return next((self.alias[k] for f in reversed(self.ex._fn_stack) if (k := (f["id"], name)) in self.alias), "") or name

    def names(self, args) -> list:
        """미들웨어로 적은 것들의 이름"""
        out = []
        for a in args:
            out += self.chained(a) or [f"func@{a.start_point[0] + 1}" if a.type == "func_literal" else self.callee(a)[:80]]
        return [n for n in out if n]

    def package(self, n) -> str:
        """이 수신자가 가져온 패키지면 그 경로 (같은 이름의 변수로 가려졌으면 빈 것)"""
        name = self.text(n) if n is not None and n.type == "identifier" else ""
        imp = self.packages.get(name)
        return "" if not imp or any(name in f["params"] or name in f["assigns"] for f in self.ex._fn_stack) else imp["pkg"]

    # ------------------------------------------------------------ 식 → 라우터
    def value(self, n, asked: int = 0) -> Router | None:
        while n is not None and n.type in ("parenthesized_expression", "unary_expression"):
            n = next(iter(named(n)), None)
        if n is None or n.type not in ("identifier", "selector_expression", "call_expression"):
            return None
        if n.type != "call_expression":
            name = self.text(n).removesuffix(".ServeHTTP")
            if not all(s.isidentifier() for s in name.split(".")) or name.split(".")[0] in self.packages and self.package(n if n.type == "identifier" else n.child_by_field_name("operand")):
                return None
            return self.find(name, asked)
        key = self.ex.cid(n)
        if self.seen.get(key) is None:
            self.seen[key] = self._made(n, key, asked)
        return self.seen[key]

    def _made(self, n, key: str, asked: int) -> Router | None:
        """부른 것이 돌려주는 라우터"""
        name, recv, args = self.parts(n)
        pkg, live = self.package(recv), self.mode == "live"
        if pkg and name in _NEW and any(w in pkg for w in _WEB):
            return Router(root=self.own())
        first = lit(self.ex, args[0]) if args else None
        on = self.value(recv, 2 if name in _GROUPS and (first or "").startswith("/") else 1) if recv is not None and not pkg and (name in _GROUPS or name in _SAME or name in ("With", "Subrouter", "Methods", "Use")) else None
        if on is not None:
            if name in _GROUPS:
                return self._group(on, name, args, first)
            if name == "Use":
                self.use(on, args, n.start_point[0] + 1)
            got = on if name in _SAME or name == "Use" else self.marked(Router(on, "", self.names(args) if name == "With" else (), live=live), self.chi)
            if name == "Methods":
                got.verb = self.verbs(args)
            return got
        inner = next((x for a in reversed(args) if (x := self.value(a, asked if a.type == "call_expression" else 0)) is not None), None)
        if inner is not None:                                # auth(mux) · http.StripPrefix("/api", mux) · chain.Then(mux)
            strip = pkg == "net/http" and name == "StripPrefix"
            wraps = [] if strip or name in _PLAIN else name in ("Then", "ThenFunc") and self.chained(recv) or [self.callee(n)[:80]]
            return Router(root=["call", key, self.fn["id"]], sure=False, inner=(inner, wraps, first or "" if strip else ""))
        return Router(root=["call", key, self.fn["id"]], sure=False) if asked == 2 else None

    def _group(self, on: Router, name: str, args: list, first: str | None) -> Router:
        prefix = first or ""
        inside = next((a for a in args if a.type == "func_literal" and self._takes_router(a)), None)
        rest = [a for a in args if a is not inside and lit(self.ex, a) is None and name not in ("Path", "PathPrefix")]          # 주소만 받는다
        if first is None and args and inside is not args[0]:             # r.Group(apiPrefix, auth): 주소를 이름으로 적었다
            said = (self.ex.__dict__.get("_go_consts") or {}).get(self.text(args[0]))
            prefix = said if isinstance(said, str) and said.startswith("/") else ""
            if prefix or name in ("Group", "Party") and len(args) > 1:
                rest = [a for a in rest if a is not args[0]]
        prefix = re.sub(r"/:(\w+)", r"/{\1}", prefix)          # 뒤에 이어 적는 주소와 같은 꼴로
        given = rest if name in ("Route", "PartyFunc") or name == "Group" and first is None and len(args) == 1 and inside is None else []         # r.Route("/boats", h.Routes) · r.Group(h.Routes)
        got = self.marked(Router(on, prefix, self.names([a for a in rest if a not in given]), live=self.mode == "live"), self.chi and name == "Group")
        if inside is not None:
            self.handed[self.ex.cid(inside)] = got
        for a in given:
            self.hand(0, got, ref=self.callee(a), line=a.start_point[0] + 1)
        return got

    def marked(self, r: Router, inline: bool) -> Router:
        """어디에 건 것인지 적어 둔다. chi 의 With · Group 에 건 것은 주소를 고른 뒤에 돈다"""
        if self.chi or self.mode == "live":
            r.inline, r.mws = inline, [Used(n, r) for n in r.mws]
        return r

    def outside(self, names: list, p: str) -> list:
        return [Used(n, None, p) for n in names]

    def _takes_router(self, f) -> bool:
        ps = named(f.child_by_field_name("parameters"))
        t = self.text(ps[0].child_by_field_name("type")).split(".")[-1].lstrip("*") if len(ps) == 1 else ""
        return t in ("Router", "RouterGroup", "IRouter", "Party", "Group", "Mux")

    def find(self, name: str, asked: int = 0) -> Router | None:
        got = super().find(name, asked)
        if got is None and asked and name.isidentifier():
            for fn in reversed(self.ex._fn_stack):
                if (fn["id"], name) in self.born:
                    got = Router(root=["call", self.born[(fn["id"], name)], fn["id"]], sure=False)
                    break
            else:
                got = Router(root=self.own(), sure=False) if asked == 2 else None
            if got is not None:
                self.scope[self.fn["id"]][name] = got
        return got

    def assign(self, name: str, v) -> None:
        if v is None or name == "_":
            return
        chain, fid = self.chained(v), self.fn["id"]
        if chain is not None:
            self.chains[(fid, name)] = chain
            return
        had = self.scope[fid].get(name)
        if had is not None and (had.root or [""])[0] in ("field", "param") and v.type == "call_expression" and self.parts(v)[0] in _NEW:
            return                                           # r := options.BaseRouter; if r == nil { r = chi.NewRouter() }: 받은 것이 없을 때만 새로 만든다
        self.scope[fid].pop(name, None)
        self.born.pop((fid, name), None)
        if v.type == "selector_expression" or (fid, name) in self.alias:
            self.alias[(fid, name)] = self.callee(v) if (fid, name) not in self.alias else ""           # 두 번 담으면 어느 것인지 모른다
        if name.endswith(".Handler") and (got := self.value(v, 2)) is not None:                 # srv.Handler = auth(mux)
            self.mount(got)
            return
        super().assign(name, v)
        if name not in self.scope[fid] and v.type == "call_expression" and name.isidentifier():
            self.born[(fid, name)] = self.ex.cid(v)

    def literal(self, n) -> None:
        """Server{router: r} · http.Server{Handler: auth(mux)}"""
        t, body = self.text(n.child_by_field_name("type")).split("[")[0], n.child_by_field_name("body")
        for kv in named(body) if t and not t.startswith("map") else ():
            two = named(kv) if kv.type == "keyed_element" else []
            if len(two) != 2:
                continue
            key, v = self.text(two[0]), next(iter(named(two[1])), None) if two[1].type == "literal_element" else two[1]
            if t == "http.Server" and key == "Handler":
                if (got := self.value(v, 2)) is not None:
                    self.mount(got)
            elif (got := self.value(v)) is not None:
                self.scope[self.fn["id"]][f".{t.split('.')[-1]}.{key}"] = got

    def chained(self, n) -> list | None:
        """alice.New(log, auth).Append(admin) 에 묶인 미들웨어들"""
        if n is None or n.type == "identifier":
            return next((self.chains[(f["id"], self.text(n))] for f in reversed(self.ex._fn_stack) if (f["id"], self.text(n)) in self.chains), None) if n is not None else None
        if n.type != "call_expression":
            return None
        name, recv, args = self.parts(n)
        if name == "New" and "alice" in self.package(recv):
            return self.names(args)
        up = self.chained(recv) if name in ("Append", "Extend") else None
        return up + self.names(args) if up is not None else None

    # ------------------------------------------------------------ 부르는 자리
    def late(self, r: Router) -> list:
        line = r.chain()
        return [m for x in reversed(line) for m in x.mws] if self.mode == "all" else line[-1].mws if self.mode == "engine" else []

    def now(self, r: Router) -> list:
        return [m for x in reversed(r.chain()) for m in x.mws] if self.mode == "live" else r.now()

    def use(self, on: Router, args: list, line: int) -> None:
        names = self.names(args)
        on.mws += [Used(n, on) for n in names] if self.chi or self.mode == "live" else names
        if on.over is None or self.mode == "all":            # 맨 위 라우터는 로그인 화면처럼 열어 둘 것을 먼저 적는 일이 흔하다
            return
        for rec, r, _now, _own in self.made:                 # 묶음에 먼저 등록한 라우트에는 뒤에 적은 Use 가 걸리지 않는다
            if r is on:
                rec["missed"] = (rec.get("missed") or []) + [[m, line] for m in names]

    def call(self, node, name: str, recv, args: list) -> None:
        if name in _SERVES and args:
            if (got := self.value(args[-1], 2)) is not None:
                self.mount(got)
            return
        pkg, first = self.package(recv), lit(self.ex, args[0]) if args else None
        on = None
        if pkg == "net/http":
            on = self.scope[self.ex._fn_stack[0]["id"]].setdefault("http", Router(root=self.own())) if name in ("Handle", "HandleFunc") else None
        elif recv is not None and not pkg and (name in _GROUPS or name in _SAME or name in _ROUTES or name.upper() in VERBS or name in ("Use", "With", "Subrouter", "Methods", "Mount")):
            on = self.value(recv, 2 if (first or "").startswith("/") and (name in _GROUPS or len(args) > 1 and self.serving) else 1)
        if on is not None:
            if name == "Use" and first is not None and len(args) > 1:                           # fiber: app.Use("/api", auth)
                self.ex._mount(kind="prefix_mw", prefix=on.prefix + first, middlewares=self.names(args[1:]), line=node.start_point[0] + 1, recv=self.text(recv))
                return
            if name == "Mount" and len(args) > 1:
                if (got := self.value(args[1], 2)) is not None:
                    self.mount(got, first or "", on)
                return
            if name in _GROUPS or name in _SAME or name in ("Use", "With", "Subrouter", "Methods"):
                self.value(node)
                return
            if self.route(node, name, on, args):
                return
        self.pass_on(node, args)
        if recv is not None and recv.type == "identifier" and (cls := self._holder(self.text(recv))):                # s.routes(): s 가 쥔 라우터도 함께 넘어간다
            for key, r in list(self.scope[self.fn["id"]].items()):
                if key.startswith(f".{cls}."):
                    self.hand(key.split(".")[2], r, cid=self.ex.cid(node), line=node.start_point[0] + 1)

    def pass_on(self, node, args: list) -> None:
        for a in args:                                       # HandlerWithOptions(si, ChiServerOptions{BaseRouter: r}): 묶어서 넘긴다
            a = next(iter(named(a)), a) if a.type == "unary_expression" else a
            for kv in named(a.child_by_field_name("body")) if a.type == "composite_literal" else ():
                two = [next(iter(named(x)), x) if x.type == "literal_element" else x for x in named(kv)] if kv.type == "keyed_element" else []
                if len(two) == 2 and (got := self.value(two[1])) is not None:
                    self.hand(self.text(two[0]), got, cid=self.ex.cid(node), line=node.start_point[0] + 1)
        for i, a in enumerate(args):
            if (got := self.value(a)) is not None:
                self.hand(i, got, cid=self.ex.cid(node), line=node.start_point[0] + 1)

    def verbs(self, args: list) -> str:
        """"GET" · http.MethodGet · []string{"GET", "POST"} → GET,POST"""
        out = []
        for a in args:
            for x in named(a.child_by_field_name("body")) if a.type == "composite_literal" else [a]:
                x = next(iter(named(x)), x) if x.type == "literal_element" else x
                t = (lit(self.ex, x) or self.text(x).rpartition(".Method")[2]).upper()
                out += [t] if t in VERBS else []
        return ",".join(dict.fromkeys(out))

    def path(self, n) -> str | None:
        """주소로 적은 식. 다른 파일의 상수처럼 읽지 못하는 조각은 {이름} 으로 남긴다"""
        if n.type == "binary_expression":
            two = [self.path(x) for x in (n.child_by_field_name("left"), n.child_by_field_name("right"))]
            return "".join(two) if None not in two else None
        if n.type in ("identifier", "selector_expression"):
            known = (self.ex.__dict__.get("_go_consts") or {}).get(self.text(n))
            return known if isinstance(known, str) else "{" + self.text(n).split(".")[-1] + "}"
        return lit(self.ex, n)

    def route(self, node, name: str, on: Router, args: list) -> bool:
        ex, line, how, at = self.ex, node.start_point[0] + 1, None, None
        verb = name.upper() if name.upper() in VERBS else ""
        if not verb and name not in _ROUTES:
            return False
        if name in ("Handler", "HandlerFunc") and len(args) == 1 and on.over is not None:       # r.Path("/x").Methods("GET").HandlerFunc(h)
            path = ""
        elif len(args) < 2:                                  # 주소와 처리 함수가 다 있어야 한다: v.Any() · x.Get(key) 는 라우트가 아니다
            return False
        else:
            said = self.verbs(args[:1]) if len(args) > 2 else ""                                # r.Handle("GET", "/x", h)
            if not said and not verb and len(args) > 2 and name not in ("Any", "All") and lit(ex, args[0]) is None and \
                    ("method" in self.text(args[0]).lower() or (lit(ex, args[1]) or "").startswith("/")):                      # r.Handle(route.Method, route.Path, h)
                how = args[0]
            verb, args = said or verb, args[1:] if said or how is not None else args
            at = args[0]
            path, args = self.path(args[0]), args[1:]
            if path is None or lit(ex, args[0]) is not None and len(args) == 1:
                return False
        if path and not verb and name in ("Handle", "HandleFunc"):                              # Go 1.22 의 net/http: "GET /orders/{id}" · "api.example.com/orders/{$}"
            said, _sp, rest = path.partition(" ")
            if said in VERBS and rest.strip():
                verb, path = said, rest.strip()
            if not path.startswith("/") and "." in path.split("/")[0] and "/" in path:
                path = path[path.index("/"):]
            path = path.replace("{$}", "").replace("...}", "}")
        if path[:1] == "{" and on.sure:
            path = "/" + path
        if path and not path.startswith("/"):
            return False
        up = node.parent                                     # mux.HandleFunc("/x", h).Methods("POST")
        while up is not None and up.type in ("selector_expression", "call_expression"):
            if up.type == "call_expression" and self.parts(up)[0] == "Methods":
                verb = self.verbs(self.parts(up)[2]) or verb
            up = up.parent
        body, own = (args[0], args[1:]) if self.mode == "engine" else (args[-1], args[:-1])     # Echo: e.GET(path, handler, middleware...)
        if (got := self.value(body)) is not None or name in ("Handle", "Handler") and (path.endswith("/") or on.prefix and not path) and body.type == "call_expression" and (got := self.value(body, 2)) is not None:
            self.mount(got, "", on)                          # 다른 라우터를 이 주소 아래에 단다. 안쪽 라우터는 주소를 처음부터 다시 본다
            if got.root[0] != "call" or got.inner:
                return True
        wraps, whole = [], body
        while body is not None and body.type == "call_expression":
            n2, r2, a2 = self.parts(body)
            if n2 not in _PLAIN:
                wraps += n2 in ("Then", "ThenFunc") and self.chained(r2) or [self.callee(body)[:80]]
            body = self._held(a2)
        path = re.sub(r"(?<!\w)[:*](\w+)", r"{\1}", path)                 # iris 의 {id:int} 와 /v1/orders:cancel 은 그대로 둔다
        rec = {"framework": "go", "method": verb or on.verb or "ANY", "path": path, "file": ex.rel, "line": line, "code": ex.code_line(line), "repo": ex.repo,
               "wraps": wraps, "handler": self.callee(body), "at": self.fn["id"]}
        if body is not None and body.type == "func_literal":
            rec["handler_id"] = ex.go_closure(body, f"route_{rec['method']}_{on.prefix + path}")["id"]
        else:
            said = (rec["handler"] or (wraps or [""])[-1]).removesuffix("{}")
            rec.update(handler_ref=said.split(".")[-1], handler_qual=said.rpartition(".")[0], factory=not rec["handler"])
        self._spelled(node, rec, path, at, how, whole)
        self.made.append((rec, on, self.now(on), self.names(own) + (wraps if "handler_id" in rec else [])))
        ex.routes.append(rec)
        return True

    def _spelled(self, node, rec: dict, path: str, at, how, body) -> None:
        """주소가 글자가 아니면(route.Pattern · 이름 붙인 상수) 그것이 어디서 오는지 적어 둔다. 풀지 못하면 위에서 읽은 대로 둔다"""
        chain, n = {}, node.parent                           # router.Methods(m).Path(p).Name(n).Handler(h) · mux.HandleFunc(p, h).Methods(m)
        while n is not None and n.type in ("selector_expression", "call_expression"):
            if n.type == "call_expression":
                k, _r, a = self.parts(n)
                chain.setdefault(k, a)
            n = n.parent
        n = self.parts(node)[1]
        while n is not None and n.type == "call_expression":
            k, n, a = self.parts(n)
            chain.setdefault(k, a)
        at = at if at is not None else (chain.get("Path") or [None])[0]
        how = how if how is not None else (chain.get("Methods") or [None])[0]
        if at is None or lit(self.ex, at) is not None or body is None:
            return
        x = each(self.ex, node, at, ["s", rec["method"]] if how is None else how, body)
        if x is not None:
            rec["each"], rec["slot"] = x, path

    def _held(self, args: list):
        """감싸는 함수의 인자 가운데 처리 함수: 익명 함수 > 부른 것 > 이름"""
        for kinds in (("func_literal",), ("call_expression",), ("selector_expression", "identifier", "unary_expression", "composite_literal")):
            got = [a for a in args if a.type in kinds and self.text(a) not in ("nil", "true", "false")]
            if got:
                return got[-1]
        return None
