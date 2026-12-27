"""앱 전체에 거는 검사를 모은다. 라우트에는 아무것도 적혀 있지 않지만 요청이 먼저 지나는 것들이다.

  @app.middleware("http") · app.add_middleware(Lock)                      FastAPI · Starlette
  MIDDLEWARE = ["shop.middleware.LoginGate"]                              Django
  @app.before_request · app.before_request(lock) · @app.on_request        Flask · Quart · Sanic
  web.Application(middlewares=[lock])                                     aiohttp · Falcon
  app.UseMiddleware<Lock>() · app.Use(async (ctx, next) => …)             ASP.NET Core
  consumer.apply(Lock).exclude('login').forRoutes('*')                    NestJS
  middleware.ts · proxy.ts · hooks.server.ts · server/middleware/*.ts     Next.js · SvelteKit · Nuxt
  protected $middleware = [Lock::class]                                   Laravel
  getSubscribedEvents() · #[AsEventListener] · addListener('kernel.request', …)   Symfony · Phalcon · Laminas · 자체 PHP 프레임워크

이름을 믿지 않고 함수를 찾아 돌려 본다: 언어를 고르거나 기록만 남기는 것이 훨씬 많다. 주소를 보고 빼 주는 것도 돌려 보면 안다."""
from __future__ import annotations

from collections import defaultdict

from . import pathrules as PR
from . import sinks as S
from .address import Rx, fits, next_rx, route
from .anon import STOP, THROW
from .imported import JS
from .microjava import FWS, Micro
from .mounts import before, join
from .pathrules import path_match

_PY = {"fastapi/flask", "starlette", "aiohttp", "falcon", "django", "drf", "quart", "sanic", "bottle", "litestar", "tornado"}
_PHP = {"symfony", "php-mvc", "php-method", "php-router", "laravel", "codeigniter"}
_NET_LAST = ("UseEndpoints", "UseMvc", "UseMvcWithDefaultRoute")          # 여기서 처리 함수가 돈다: 뒤에 적은 것은 그 기능에 걸리지 않는다


def _ev(*a):
    from .auth import _ev as ev
    return ev(*a)


def early(event: str) -> bool:
    """처리 함수보다 먼저 도는 때인가: KernelEvents::REQUEST · 'kernel.controller' · RequestEvent · 'dispatch:beforeExecuteRoute' · MvcEvent::EVENT_DISPATCH"""
    w = set(S.words_in(event))
    return bool(w & {"kernel", "request", "controller", "action", "route", "dispatch", "mvc"} and (w & {"pre", "before", "request", "controller"} or "mvc" in w and w & {"route", "dispatch"})) and \
        not w & {"exception", "error", "response", "terminate", "finish", "post", "after", "view", "render", "entity", "model"}


class Everywhere:
    def __init__(self, det):
        self.det, self.g, self.off = det, det.g, det.off
        self.of = defaultdict(list)                          # 레포 → 모은 것들
        self.any = defaultdict(list)                         # 레포 → 로그인 확인이 아닌 것까지 모두 (before.py)
        self.micro = Micro(self.g)

    # ------------------------------------------------------------ 담기
    def add(self, fns: list, repo: str, file: str, line: int, said: str, fws, code: str = "", name: str = "", mode: str = "", **more) -> None:
        """fns: 도는 함수들 · fws: 걸리는 프레임워크 · trail: 그 라우터에 이르는 자리들 · inc·exc: 주소 · rx: 주소의 정규식 · when: 도는 조건을 적은 자리"""
        ps, off = self.off.passes, self.off
        fns = [f for f in fns if f and f.get("has_body", True) and f["kind"] != "file"]
        if not fns:
            return
        for f in fns if mode else ():
            ps.modes[f["id"]] = mode
        one = {"ev": {**_ev("app-gate", f"{said}", file, line, repo, code[:160]), "by": [f["id"] for f in fns[:4]]}, "fns": fns, "fws": fws, "idle": None, "sure": False, "trail": None, "inc": None, "exc": (), "rx": None, "when": None, "root": None, "group": "", **more}
        self.any[repo].append(one)
        n = name or fns[0].get("cls") or fns[0]["name"]
        one["sure"] = any(off.guarding(f) for f in fns)
        if not one["sure"]:
            asks = S.auth_like(n) or any(ps.run(f).asked for f in fns)          # 시간을 재거나 기록만 하는 것은 검사가 아니다
            one["idle"] = None if not asks else next((x for f in fns if ps.passes(f) and (x := off.idle_of(f, n, True))), None)
            picks = any((r := ps.run(f)).asked and r.out & (STOP | THROW) and ps.sees(f) for f in fns)          # 주소에 따라 묻고 막는다: 이름이 무엇이든 주소마다 돌려 본다
            if one["idle"] == {} or one["idle"] is None and (not S.auth_like(n) and not picks or all(ps.passes(f) for f in fns) or off.harmless(repo, file, n)):
                return                                       # 로그인과 상관없는 미들웨어
        self.det.hooks[id(one["ev"])] = fns
        self.of[repo].append(one)

    def on(self, w: dict, fn: dict, e: dict, path: str) -> bool | None:
        """이 기능에 걸리는가. 알 수 없으면 None"""
        if e["framework"] not in w["fws"] or w["root"] is not None and w["root"] != self._root(e):
            return False
        if w.get("space") and not self.det._space(fn).startswith(w["space"]):
            return False                                     # 다른 모듈이 스스로 알리는 때에 건 것
        if w["group"]:                                       # Laravel 의 web · api 묶음
            grp = self._group(e)
            if grp != w["group"]:
                return None if grp is None else False
        if w["trail"] and e.get("on") and before(w["trail"], e["on"], True)[0] is None:
            return False                                     # 다른 앱이나 다른 묶음에 건 것
        if any(self._hits(p, path) for p in w["exc"]) or w["inc"] is not None and not any(self._hits(p, path) for p in w["inc"]):
            return False
        if w.get("free"):
            got = [fits(route(path), Rx("^" + p + "/?$")) for p in w["free"]]
            if True in got or None in got:
                return False if True in got else None
        if w["rx"] is not None:
            got = [fits(route(path), Rx("^" + p + "/?$")) for p in w["rx"]]
            if True not in got:
                return None if None in got else False
        return self.off.passes.asks(*w["when"]) if w["when"] else True

    def _hits(self, p, path: str) -> bool:
        """(요청 방식들, 주소) 또는 주소에 맞는가"""
        if isinstance(p, tuple):
            verbs, p = p
            if verbs and not verbs.intersection(self.det._cur_method.split(",")):
                return False
        return path_match(p, path)

    def _root(self, e: dict) -> str:
        from .frameworks import next_root
        return next_root(self.off.sv, e["repo"], e["file"])

    def _group(self, e: dict) -> str | None:
        """이 라우트 파일을 어느 미들웨어 묶음으로 읽어 들이는가. routes/web.php · routes/api.php 가 아니면 RouteServiceProvider · bootstrap/app.php 에서 찾는다"""
        base = e["file"].rsplit("/", 1)[-1]
        if base in ("web.php", "api.php"):
            return base[:3]
        for f in self.g.repo_files.get(e["repo"], ()):
            if f.endswith(("RouteServiceProvider.php", "bootstrap/app.php")) and self.off.sv.same(e["repo"], f, e["file"]):
                for s in "\n".join(self.g._file_lines(e["repo"], f) or []).split(";"):
                    got = [x for x in ("web", "api") if f"'{x}'" in s or f'"{x}"' in s]
                    if base in s and len(got) == 1:
                        return got[0]
        return None

    # ------------------------------------------------------------ 모으기
    def collect(self) -> None:
        g = self.g
        for c in g.calls:
            fn = g.funcs.get(c["caller"])
            if fn is None:
                continue
            if fn["lang"] == "python":
                self._py_call(fn, c)
            elif fn["lang"] == "csharp" and c["name"].startswith(("Use", "Map")):
                self._net(fn, c)
            elif fn["lang"] in JS and c["name"] == "forRoutes":
                self._nest(fn, c)
            elif fn["lang"] in ("java", "kotlin") and c["name"] in ("before", "beforeMatched") and c["args"] and self.micro.kind(fn["repo"], fn["file"]):
                self._micro(fn, c)
            elif fn["lang"] == "php" and c["name"] in ("add", "addMiddleware", "pipe") and c["recv"] == "$app" and c["args"]:
                self._slim(fn, c)
            elif fn["lang"] == "php" and c["name"] in ("addListener", "attach") and len(c["args"]) > 1 and early(c["args"][0]["text"]):
                self._listener(fn, c["args"][0]["text"], c["args"][1]["text"], c["line"], c["code"])
        for fn in list(g.funcs.values()):
            if fn["lang"] == "python" and fn.get("annotations"):
                self._py_mark(fn)
            elif fn["kind"] == "file" and fn["lang"] == "python" and "settings" in fn["file"]:
                self._django(fn)
            elif fn["kind"] == "file" and fn["lang"] in JS:
                self._js_file(fn)
            elif fn["kind"] == "file" and fn["lang"] == "php" and fn["file"].endswith(("Http/Kernel.php", "bootstrap/app.php")):
                self._laravel(fn)
            elif fn["kind"] == "file" and fn["file"].endswith("config/hooks.php"):
                self._hooks(fn)
            elif fn["lang"] == "php" and fn["name"] == "getSubscribedEvents":
                self._subscriber(fn)
            elif fn["lang"] == "php" and fn.get("cls") and any(a["name"] == "AsEventListener" for a in fn.get("annotations") or []):
                for a in fn["annotations"]:
                    if a["name"] == "AsEventListener" and early(" ".join(map(str, a["args"])) or " ".join((fn.get("param_types") or {}).values())):
                        self._listener(fn, "#[AsEventListener]", f"[$this, '{fn['name']}']", a["line"], "")

    def _defs(self, fn: dict, name: str) -> list:
        return self.off.passes.defs(fn["repo"], fn["file"], name)

    def _names(self, text: str) -> list:
        """[Middleware(Lock, key="x"), audit] → Lock, audit"""
        t, out = text.strip(), []
        for x in PR.split(t[1:-1] if t[:1] in ("[", "(") else t):
            name, _, rest = x.strip().partition("(")
            if name.split(".")[-1] in ("Middleware", "DefineMiddleware"):
                name = rest.split(",")[0].rstrip(")")
            if name.strip().replace(".", "_").isidentifier():
                out.append(name.strip())
        return out

    # ------------------------------------------------------------ 파이썬
    def _py_mark(self, fn: dict) -> None:
        for a in fn["annotations"]:
            n, recv, args = a["name"], a.get("recv") or "", " ".join(map(str, a.get("args") or []))
            if n in ("before_request", "before_app_request", "on_request") or n == "middleware" and (args in ("http", "request") or not args and recv and recv != "web"):
                trail = None if n == "before_app_request" or not recv else self.g.routed.trail(fn["repo"], fn["file"], recv.split(".")[-1], a.get("line") or fn["line"])
                self.add([fn], fn["repo"], fn["file"], fn["line"], f"{recv or 'app'}.{n} → {fn['name']}() — 요청마다 먼저 돈다", _PY, f"@{recv}.{n}", fn["name"], "" if "call_next" in fn["params"] else "resp", trail=trail)

    def _py_call(self, fn: dict, c: dict) -> None:
        n, recv, args, repo, file = c["name"], c["recv"] or "", c["args"], fn["repo"], fn["file"]
        said, names, mode = f"{recv}.{n}(…)", [], ""
        if n in ("before_request", "before_app_request") and args:
            names, mode = [args[0]["text"]], "resp"
        elif n == "register_middleware" and args:
            names, mode = [args[0]["text"]], "resp" if "response" not in " ".join(a["text"] for a in args[1:]) else ""
            if not mode:
                return
        elif n == "add_middleware" and args:
            names = [args[0]["text"]]
        elif n == "append" and recv.endswith(".middlewares") and args:
            names, recv = [args[0]["text"]], recv[:-12]
        elif n in ("FastAPI", "Starlette", "Application", "Litestar", "App", "API", "Router"):
            got = next((a["text"] for a in args if a.get("name") in ("middleware", "middlewares")), "")
            if not got:
                return
            names, said, recv = self._names(got), f"{n}({'middlewares' if n == 'Application' else 'middleware'}=…)", ""
        if not names:
            return
        trail = self.g.routed.trail(repo, file, recv.split(".")[-1], c["line"]) if recv and n != "before_app_request" else None
        for x in names:
            for f in [self._defs(fn, x)]:
                self.add(f, repo, file, c["line"], f"{said[:60]} 로 건 {x[:40]} — 요청마다 먼저 돈다", _PY, c["code"], x.split(".")[-1], mode, trail=trail)

    def _django(self, fn: dict) -> None:
        """MIDDLEWARE 에 글자로 적은 클래스나 함수"""
        g, repo, file = self.g, fn["repo"], fn["file"]
        cs = self.off.passes.consts
        for v in ("MIDDLEWARE", "MIDDLEWARE_CLASSES"):
            if ("", v) not in cs.scan(repo, file, "python"):
                continue
            node, _f, _l, src = cs.scan(repo, file, "python")[("", v)]
            stack = [node]
            while stack:
                n = stack.pop()
                stack.extend(reversed(n.named_children))
                if n.type != "string":
                    continue
                said = src[n.start_byte:n.end_byte].decode("utf-8", "replace").strip("'\"")
                mod, _, name = said.rpartition(".")
                if not mod or said.startswith(("django.", "rest_framework", "allauth.", "corsheaders", "whitenoise", "debug_toolbar")):
                    continue
                for r, f in g.resolver.resolve_module(fn, mod):
                    got = [g.funcs[x] for x in g.file_funcs.get((r, f, name), [])] or [m for c in g.resolver.classes_in_file.get((r, f), []) if c["name"] == name for m in self.off.passes._of_class(c)]
                    self.add(got, repo, file, n.start_point[0] + 1, f"{v} 의 {name} — 모든 뷰보다 먼저 돈다", {"django", "drf"}, said, name)

    # ------------------------------------------------------------ ASP.NET Core
    def _net(self, fn: dict, c: dict) -> None:
        g, repo, file, n = self.g, fn["repo"], fn["file"], c["name"]
        if n == "UseMiddleware":
            i = c["code"].find("UseMiddleware<")
            name = c["code"][i + 14:].split(">")[0].strip() if i >= 0 else (c["args"][0]["text"].removeprefix("typeof(").rstrip(")") if c["args"] else "")
            fns = self._defs(fn, name) if name else []
        elif n == "Use" and c["args"] and "=>" in c["args"][0]["text"]:
            name = "Use"
            fns = [f for f in g.funcs_in_file(repo, file) if f["kind"] == "anon" and f["line"] == c["line"]][:1]
        else:
            return
        if not fns:
            return
        up, seen, line, more = fn, set(), c["line"], {}
        while up["kind"] != "file" and up["id"] not in seen:  # builder.UseStaff() 안에 적은 것 · UseWhen(조건, b => b.UseMiddleware<X>())
            seen.add(up["id"])
            if up["kind"] == "anon":
                box = next((x for x in g.calls_in_file(repo, file) if x["name"] in ("UseWhen", "MapWhen", "Map") and x["line"] <= up["line"] and up["line"] <= x["line"] + sum(a["text"].count("\n") for a in x["args"]) + 1 and x["args"]), None)
                if box is None:
                    break
                if box["name"] == "Map" and box["args"][0]["literal"]:
                    more["inc"] = [box["args"][0]["text"].strip('"') + "/**"]
                else:
                    more["when"] = (g.funcs[box["caller"]], box, 0)
                up, line = g.funcs[box["caller"]], box["line"]
                continue
            if up["name"] in ("Configure", "Main") or not (up.get("params") and any("Builder" in str(t) or "WebApplication" in str(t) for t in (up.get("param_types") or {}).values())):
                break
            e = next((e for e in g.rev.get(up["id"], ()) if e.get("type") == "call"), None)
            if e is None:
                return                                       # 만들어 두고 아무도 부르지 않는다
            up, line = g.funcs[e["src"]] if e.get("src") in g.funcs else fn, e["line"]
        end = next((x["line"] for x in g._calls_by_caller.get(up["id"], []) if x["name"] in _NET_LAST and x["line"] < line), 0)
        if end:
            more["late"] = end
        self.add(fns, repo, file, c["line"], f"app.{n}{f'<{name}>' if n == 'UseMiddleware' else '(…)'} — 요청마다 먼저 돈다", {"aspnet", "aspnet-minimal", "razor", "razor-pages"}, c["code"], "" if n == "Use" else name, "chain", **more)

    # ------------------------------------------------------------ Javalin · Spark
    def _micro(self, fn: dict, c: dict) -> None:
        """before("/staff/*", Filters.staffOnly) · path("api", () -> { before(ctx -> { … }); … }). 돌려보내려면 예외를 던지거나 halt() 해야 한다"""
        repo, file, args = fn["repo"], fn["file"], c["args"]
        pre, lit = self.micro.prefix(repo, file, c.get("cid") or ""), args[0]["literal"]
        pat = join(pre, args[0]["text"].strip().strip('"')) if lit else pre + "/**"
        h = args[1]["text"] if lit and len(args) > 1 else args[0]["text"]
        fns = [f for f in self.g.funcs_in_file(repo, file) if f["name"] == "<before>" and f["line"] <= c["line"] + 1 and c["line"] <= f["line"]][:1] if self.micro.is_lambda(h) else self.micro.handler(fn, h)
        self.add(fns, repo, file, c["line"], f"before({pat}) — 처리 함수보다 먼저 돈다", FWS, c["code"], fns[0]["name"].strip("<>") if fns else "", "fall", inc=[pat[:-2] + "/**" if pat.endswith("/*") else pat])

    # ------------------------------------------------------------ PHP (CodeIgniter 3 의 훅 · Slim · Mezzio)
    def _hooks(self, top: dict) -> None:
        """$hook['post_controller_constructor'] = array('class' => 'MemberHook', 'function' => 'check', …). config.php 의 enable_hooks 가 켜져 있어야 돈다"""
        g, repo, file = self.g, top["repo"], top["file"]
        conf = file[:-len("hooks.php")] + "config.php"
        on = any("".join(ln.split()).lower().startswith(("$config['enable_hooks']=true", '$config["enable_hooks"]=true')) for ln in g._file_lines(repo, conf) or [])
        lines = [ln for ln in g._file_lines(repo, file) or []]
        for part in "\n".join(ln for ln in lines if not ln.lstrip().startswith(("//", "#", "*", "/*"))).split("$hook[")[1:]:
            at, cls, fun = part[1:].split(part[0])[0], PR.texts_of(part, "class"), PR.texts_of(part, "function")
            fns = [g.funcs[m] for m in g.methods.get((repo, cls[0], fun[0]), [])] if cls and fun and at in ("pre_controller", "post_controller_constructor") else []
            line = next((i for i, ln in enumerate(lines, 1) if fun and fun[0] in ln), 1)
            n = len(self.of[repo])
            self.add(fns, repo, file, line, f"hooks.php 의 {cls[0] if cls else ''}::{fun[0] if fun else ''} — 컨트롤러의 함수보다 먼저 돈다", {"codeigniter"}, f"$hook['{at}']", fun[0] if fun else "", "fall")
            for one in self.of[repo][n:] if not on else ():
                one.update(sure=False, idle=_ev("not-registered", f"{conf} 의 enable_hooks 가 켜져 있지 않아 hooks.php 에 적은 {cls[0]}::{fun[0]} 은 돌지 않는다", conf, 1, repo))

    def _listener(self, fn: dict, event: str, to: str, line: int, code: str) -> None:
        """이벤트에 걸어 둔 함수. to: 'Lock::check' · [$this, 'check'] · [Lock::class, 'check'] · new Lock (함수 이름은 'dispatch:beforeExecuteRoute' 에) · function ($e) { … }"""
        g, repo, file, t = self.g, fn["repo"], fn["file"], to.strip()
        if t.startswith(("function", "fn", "static f")):
            fns, name = [f for f in g.funcs_in_file(repo, file) if f["kind"] == "anon" and line <= f["line"] <= line + 1][:1], ""
        else:
            parts = [x.strip().strip("'\"") for x in PR.split(t[t.find("[") + 1:-1] if t[:1] == "[" else t[t.find("(") + 1:-1])] if t[:1] == "[" or t.startswith("array(") else \
                t.strip("'\"").split("::") if "::" in t else [t, event.strip("'\"").rpartition(":")[2]]
            if len(parts) < 2:
                return
            cls = fn.get("cls") if parts[0] == "$this" else parts[0].removeprefix("new ").split("(")[0].removesuffix("::class").split("\\")[-1].strip()
            name, fns = parts[1], [f for f in (g.funcs[m] for m in g.methods.get((repo, cls, parts[1]), [])) if self.off.sv.same(repo, f["file"], file)]
        for f in fns[:1]:
            self.add([f], repo, file, line, f"{event.strip()[:50]} 에 걸어 둔 {f.get('cls') or ''}::{f['name']} — 처리 함수보다 먼저 돈다", _PHP, code, name, "event",
                     space="" if self._common(repo, file, event) else self.det._space(fn))

    def _common(self, repo: str, file: str, event: str) -> bool:
        """앱의 모든 요청에서 일어나는 때인가. 'rest.pre_process_action' 처럼 모듈이 스스로 알리는 것은 그 모듈의 요청에서만 일어난다"""
        t = event.strip().strip("'\"")
        if t.startswith("#["):                               # Symfony 의 #[AsEventListener]
            return True
        cls, _, key = t.rpartition("::")
        if cls and key != "class":                           # 저장소에 적힌 상수면 그 값을 본다. KernelEvents::REQUEST 처럼 없는 것은 틀이 주는 것이다
            at = next(((c, n) for c in self.g.classes.get((repo, cls.split("\\")[-1])) or [] if self.off.sv.same(repo, c["file"], file) and
                       (n := self.off.passes.consts.scan(repo, c["file"], "php").get((c["name"], key)))), None)
            if at is None:
                return True
            n, src = at[1][0], at[1][-1]
            t = src[n.start_byte:n.end_byte].decode("utf-8", "replace").strip("'\"")
        return cls != "" and key == "class" or bool(set(S.words_in(t.split(".")[0].split(":")[0])) & {"kernel", "dispatch", "dispatcher", "application", "app", "micro", "mvc", "http", "request", "router", "route", "controller"})

    def _subscriber(self, fn: dict) -> None:
        """return [KernelEvents::REQUEST => ['onRequest', 10], KernelEvents::CONTROLLER => [['first', 10], ['second']]]"""
        lines = self.g._file_lines(fn["repo"], fn["file"]) or []
        text = "\n".join(lines[fn["line"] - 1:fn["end_line"]])
        i = text.find("return")
        i = min((k for k in (text.find("[", i), text.find("array(", i) + 5) if i >= 0 and k > i), default=-1)
        for one in PR.split(text[i + 1:PR.close(text, i) - 1]) if i >= 0 else ():
            event, _, to = one.partition("=>")
            for name in (x for x in to.replace('"', "'").split("'")[1::2] if early(event) and (fn["repo"], fn["cls"], x) in self.g.methods):
                self._listener(fn, event, f"[$this, '{name}']", next((n for n in range(fn["line"], fn["end_line"] + 1) if name in lines[n - 1]), fn["line"]), one.strip())

    def _slim(self, fn: dict, c: dict) -> None:
        """$app->add(Lock::class) · $app->pipe('/staff', Lock::class): 적은 자리와 상관없이 모든 라우트보다 먼저 돈다"""
        repo, file, args = fn["repo"], fn["file"], [a["text"].strip() for a in c["args"]]
        at = [args[0].strip("'\"")] if len(args) > 1 and args[0][:1] in ("'", '"') else []
        t = args[-1] if at else args[0]
        name = next((f"func@{f['line']}" for f in self.g.funcs_in_file(repo, file) if f["kind"] == "anon" and c["line"] <= f["line"] <= c["line"] + 1), "") if t.startswith(("function", "fn", "static f")) else \
            t.removeprefix("new ").split("(")[0].removesuffix("::class").strip()
        short, said = name.split("\\")[-1], f"$app->{c['name']}({name[:60]}) — 모든 라우트보다 먼저 돈다"
        under = lambda ps: [x.rstrip("/") + "/**" for x in ps]
        fns = self._defs(fn, name)
        if fns or not S.auth_like(short):
            return self.add(fns, repo, file, c["line"], said, {"php-router"}, c["code"], short, "chain", inc=under(at) or None)
        opts = {k: PR.texts_of(t, k) for k in ("path", "ignore", "passthrough")}             # JwtAuthentication(['path' => '/api', 'ignore' => ['/api/token']])
        self.of[repo].append({"ev": _ev("app-gate", said, file, c["line"], repo, c["code"][:160]), "fns": [], "fws": {"php-router"}, "idle": None, "sure": short.endswith("Authentication"), "trail": None,
                              "inc": under(at or opts["path"]) or None, "exc": under(opts["ignore"] + opts["passthrough"]), "rx": None, "when": None, "root": None, "group": ""})

    # ------------------------------------------------------------ NestJS
    def _nest(self, fn: dict, c: dict) -> None:
        """consumer.apply(Lock).exclude('login').forRoutes('*')"""
        recv = c["recv"] or ""
        i = recv.find(".apply(")
        if i < 0:
            return
        names = PR.split(recv[i + 7:PR.close(recv, i + 6)])
        j = recv.find(".exclude(")
        exc = [p for a in PR.split(recv[j + 9:PR.close(recv, j + 8)]) for p in self._nest_path(fn, a.strip())] if j >= 0 else []
        inc = [p for a in c["args"] for p in self._nest_path(fn, a["text"].strip())]
        for x in names:
            self.add(self._defs(fn, x.strip()), fn["repo"], fn["file"], c["line"], f"consumer.apply({x.strip()[:40]}) — 처리 함수보다 먼저 돈다", {"nestjs"}, c["code"], x.strip().split(".")[-1], "chain", inc=inc, exc=exc)

    def _nest_path(self, fn: dict, text: str) -> list:
        """'cats/*' · { path: 'login', method: RequestMethod.POST } · CatsController → [(요청 방식들, 주소)]"""
        g, repo = self.g, fn["repo"]
        gp = [m["prefix"] for m in g._mount_index()["global"].get(repo, [])] + [""]
        if text[:1] == "{":
            at = {k.strip().strip("'\""): v.strip() for k, _, v in (x.partition(":") for x in PR.split(text.strip("{} \n")))}
            p, verb = at.get("path", "").strip("'\"`"), at.get("method", "ALL").rsplit(".", 1)[-1].upper()
        elif text[:1] in "'\"`":
            p, verb = text.strip("'\"`"), "ALL"
        else:                                                # 컨트롤러: 거기 적힌 주소들
            got = [a for c in g.classes.get((repo, text.split(".")[-1]), []) for a in c.get("annotations") or [] if a["name"] == "Controller"]
            return [(frozenset(), join(q, (a["args"] or [a["kv"].get("path", "")])[0].strip("'\"") + "/**")) for a in got for q in gp]
        p = "/" + p.strip("/").replace("{*", "*").replace("}", "").replace("(.*)", "**")
        p = "/**" if p.strip("/") in ("*", "", "**") or p.strip("/").startswith("*") else p[:-2] + "/**" if p.endswith("/*") else p
        return [(frozenset() if verb == "ALL" else frozenset((verb,)), join(q, p)) for q in gp]

    # ------------------------------------------------------------ 파일 이름으로 정해지는 것
    def _js_file(self, top: dict) -> None:
        repo, file = top["repo"], top["file"]
        here, _, base = file.rpartition("/")
        stem = base.split(".")[0]
        if stem in ("middleware", "proxy") and base.count(".") == 1:
            self._next(top, here, stem)
        elif base.startswith("hooks.server.") and here.endswith("src"):
            fns = self._called(top, "handle")
            self.add(fns, repo, file, fns[0]["line"] if fns else 1, "hooks.server 의 handle — 모든 요청이 먼저 지난다", {"sveltekit"}, "export handle", "handle", "resolve")
        elif "/server/middleware/" in "/" + file:
            fns = [f for f in self.g.funcs_in_file(repo, file) if f["kind"] == "anon" and "ventHandler" in f["name"]][:1]
            self.add(fns, repo, file, fns[0]["line"] if fns else 1, f"server/middleware/{base} — 모든 요청이 먼저 지난다", {"nuxt", "nitro"}, base, stem, "resp")

    def _called(self, top: dict, name: str) -> list:
        """이름이 가리키는 함수. 감싸거나 이어 붙인 것(sequence(a, b) · auth((req) => …))이면 그 안의 것"""
        g, repo, file = self.g, top["repo"], top["file"]
        got = [g.funcs[f] for f in g.file_funcs.get((repo, file, name), [])]
        if got:
            return got
        a = (top.get("assigns") or {}).get(name) or ([top["default"]] if name == "default" and top.get("default") else [])
        text = a[-1]["text"].strip() if a else ""
        if text.startswith("sequence("):
            return [f for x in PR.split(text[9:].rstrip("; \n").removesuffix(")")) for f in self._called(top, x.strip()) or self._defs(top, x.strip())]
        if text.isidentifier() and text != name:
            return self._called(top, text) or self._defs(top, text)
        return [f for f in g.funcs_in_file(repo, file) if a and f["kind"] == "anon" and f["line"] == a[-1]["line"]][:1]

    def _next(self, top: dict, here: str, stem: str) -> None:
        """Next.js 의 middleware.ts · proxy.ts"""
        g, repo, file = self.g, top["repo"], top["file"]
        text = "\n".join(g._file_lines(repo, file) or [])
        if "next" not in text and "auth as " not in text:
            return
        rx = self._matcher(top)
        fns = self._called(top, stem) or self._called(top, "default")
        more = {"root": here, "rx": rx}
        ev = f"{file} — 화면과 API 보다 먼저 돈다" + ("" if rx is None else " (matcher 에 맞는 주소만)")
        said = next((ln.strip() for ln in text.split("\n") if "export" in ln and ("next-auth/middleware" in ln or "withAuth" in ln)), "") or \
            next((a[-1]["text"] for k, a in (top.get("assigns") or {}).items() if k in (stem, "default") and "withAuth(" in a[-1]["text"][:20]), "") or \
            (top.get("default") or {}).get("text", "") * ("withAuth(" in (top.get("default") or {}).get("text", "")[:20])
        if said:                                             # next-auth: 로그인하지 않으면 로그인 화면으로 보낸다. callbacks.authorized 를 적었으면 그것이 정한다
            if "authorized" not in text:
                self.of[repo].append({"ev": _ev("app-gate", ev + " · next-auth 의 withAuth", file, 1, repo, said[:160]), "fns": [], "fws": {"nextjs", "next"}, "idle": None, "sure": True, "trail": None, "inc": None, "exc": (), "when": None, "group": "", **more})
            return
        made = (((top.get("assigns") or {}).get(stem) or [top.get("default") or {}])[-1]).get("text") or ""
        idle = "clerkMiddleware() 는 누가 로그인했는지 알아 둘 뿐이다 — auth.protect() 를 부르지 않으면 모든 주소가 열려 있다" if made.startswith("clerkMiddleware(") and not any("protect" in t or "redirectToSignIn" in t for t in (text,)) else \
            "Auth.js 의 auth 를 미들웨어로 내보내기만 하면 세션을 갱신할 뿐이다 — 설정에 callbacks.authorized 가 없으면 아무도 막지 않는다" if "auth as " + stem in text and not any(
                "authorized" in ln for f in g.repo_files.get(repo, ()) if f.endswith(("auth.ts", "auth.js", "auth.config.ts", "auth.config.js")) and self.off.sv.same(repo, f, file) for ln in g._file_lines(repo, f) or []) else ""
        lib = {"ev": _ev("app-gate", ev, file, (top.get("default") or {}).get("line") or 1, repo, made[:160]), "fns": [], "fws": {"nextjs", "next"}, "idle": None, "sure": False, "trail": None, "inc": None, "exc": (), "when": None, "group": "", **more}
        if idle:
            self.of[repo].append({**lib, "idle": _ev("never-stops", idle, file, lib["ev"]["line"], repo, made[:160])})
        elif made.startswith("authMiddleware("):             # Clerk 4: 적어 둔 주소만 열린다
            self.of[repo].append({**lib, "sure": True, "free": [next_rx(x) for k in ("publicRoutes", "ignoredRoutes") for x in self._listed(made, k)]})
        else:
            self.add(fns, repo, file, fns[0]["line"] if fns else 1, ev, {"nextjs", "next"}, f"export {stem}", stem, "resp", **more)

    @staticmethod
    def _listed(text: str, key: str) -> list:
        """publicRoutes: ['/', '/api/webhook(.*)'] 의 글자들"""
        i = text.find(key)
        j = text.find("[", i) if i >= 0 else -1
        return text[j:PR.close(text, j)].replace('"', "'").replace("`", "'").split("'")[1::2] if 0 <= j < i + len(key) + 6 else []

    def _matcher(self, top: dict) -> list | None:
        """export const config = { matcher: [ … ] } → 정규식들. 없으면 None (모든 주소)"""
        got = self.off.passes._tree(top["repo"], top["file"], top["lang"])
        if got is None:
            return None
        root, src = got[0].root_node, got[1]
        txt = lambda n: src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None else ""          # noqa: E731
        stack, out = [root], None
        while stack:
            n = stack.pop()
            if n.type == "pair" and txt(n.child_by_field_name("key")).strip("'\"") == "matcher":
                v = n.child_by_field_name("value")
                items = v.named_children if v.type == "array" else [v]
                items = [next((p.child_by_field_name("value") for p in x.named_children if p.type == "pair" and txt(p.child_by_field_name("key")).strip("'\"") == "source"), None) if x.type == "object" else x for x in items if x.type != "comment"]
                out = [next_rx(txt(x).strip("'\"`").replace("\\\\", "\\")) for x in items if x is not None]
                break
            stack.extend(n.named_children)
        return out

    # ------------------------------------------------------------ Laravel
    def _laravel(self, top: dict) -> None:
        """Kernel.php 의 $middleware · $middlewareGroups['web'|'api'], bootstrap/app.php 의 $middleware->append(Lock::class)"""
        g, repo, file = self.g, top["repo"], top["file"]
        text = "\n".join(ln for ln in g._file_lines(repo, file) or [] if not ln.lstrip().startswith(("//", "#", "*", "/*")))
        for name, group in self._lara_names(text):
            short = name.split("\\")[-1]
            fns = [f for f in (g.funcs[m] for m in g.methods.get((repo, short, "handle"), [])) if self.off.sv.same(repo, f["file"], file)]
            line = next((i for i, ln in enumerate(g._file_lines(repo, file) or [], 1) if short + "::class" in ln), 1)
            self.add(fns, repo, file, line, f"{file.rsplit('/', 1)[-1]} 에 적은 {short} — {'routes/' + group + '.php 의 ' if group else '모든 '}라우트보다 먼저 돈다", {"laravel"}, name, short, "chain", group=group)

    @staticmethod
    def _lara_names(text: str) -> list:
        """(클래스, 묶음 이름)"""
        out = []

        def names(t):
            return [x for s in t.split("::class")[:-1] if (x := s[max((i for i, c in enumerate(s) if not (c.isalnum() or c in "_\\")), default=-1) + 1:])]
        i = text.find("$middleware =")
        if i >= 0:
            j = text.find("[", i)
            out += [(n, "") for n in names(text[j:PR.close(text, j)])]
        i = text.find("$middlewareGroups")
        if i >= 0:
            j = text.find("[", i)
            body = text[j:PR.close(text, j)]
            for grp in ("web", "api"):
                k = max(body.find(f"'{grp}'"), body.find(f'"{grp}"'))
                k = body.find("[", k) if k >= 0 else -1
                if k >= 0:
                    out += [(n, grp) for n in names(body[k:PR.close(body, k)])]
        for verb, grp in (("->append(", ""), ("->prepend(", ""), ("->use(", ""), ("->web(", "web"), ("->api(", "api")):
            i = text.find("$middleware" + verb)
            if i >= 0:
                j = i + len("$middleware" + verb) - 1
                out += [(n, grp) for n in names(text[j:PR.close(text, j)])]
        return out
