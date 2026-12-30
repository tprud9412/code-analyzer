"""자바스크립트 틀의 주소: 부르기 한 줄이 아니라 설정 객체 · 파일이 놓인 자리 · 클래스와 함수의 이름이 주소를 정하는 틀. places.py 가 부른다.

  객체     Payload {path, method, handler} · Strapi routes · Moleculer rest · Bun routes · Convex httpAction · 그 밖에 {method, path, handler} 로 적은 표
  부르기   better-auth createAuthEndpoint · Encore api · oRPC handler · ts-rest router · Convex query/mutation/action(#파일.이름) · Meteor methods/publish · Feathers use
  파일     Astro pages · actions · Medusa api · Sails config/routes.js · n8n 노드
  클래스   routing-controllers
  이름     tRPC · oRPC 의 절차와 서버 액션 (rpcs.py)

로그인이 필요한지를 틀이 정하면 door 로 적는다 (Strapi 의 auth: false, Medusa 의 /admin, Encore 의 auth: true). 요청 값이 어느 인자로 오는지는 takes() 가 말한다.
구문 나무로 읽고, 다른 파일에 적은 값과 처리 함수는 unroll.Unrolled 로 따라간다."""
from __future__ import annotations

from ..common import fault, is_test_file, read_text
from .libs import Libs
from .pathrules import close, split
from .rpcs import Rpcs
from .unroll import Spots, Unrolled, _braces

EXT = (".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", ".cts")
FRAMEWORKS = frozenset(("payload", "strapi", "moleculer", "bun", "convex", "better-auth", "encore", "orpc", "ts-rest", "meteor", "feathers", "astro", "medusa", "sails", "n8n", "routing-controllers", "route-table"))
# 처리 함수의 인자가 곧 보낸 값인 틀. 나머지는 req · ctx 에서 읽는다
_VERBS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
_FUNCS = frozenset(("arrow_function", "function_expression", "function", "generator_function", "method_definition"))
_CORE = {"find": ("GET", ""), "findOne": ("GET", "/{id}"), "create": ("POST", ""), "update": ("PUT", "/{id}"), "delete": ("DELETE", "/{id}")}
_SERVES = {"find": ("GET", ""), "get": ("GET", "/{id}"), "create": ("POST", ""), "update": ("PUT", "/{id}"), "patch": ("PATCH", "/{id}"), "remove": ("DELETE", "/{id}")}
_DECOS = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "Head": "HEAD", "All": "ANY"}
REQ, PUB, MAYBE = "REQUIRED", "PUBLIC", "LIKELY"


def _segs(path: str) -> str:
    """[id] · [...slug] · :id → {id}"""
    out = []
    for s in path.split("/"):
        while "[" in s and "]" in s[s.find("["):]:
            i = s.find("[")
            j = s.find("]", i)
            s = s[:i] + "{" + s[i + 1:j].strip("[.") + "}" + s[j + 1:].lstrip("]")
        out.append(s)
    return _braces("/".join(out))


class Tree:
    """파일 하나의 구문 나무: 객체 · 부르기 · 내보낸 이름"""

    def __init__(self, repo: str, file: str, src: bytes, root, fns: list):
        self.repo, self.file, self.x, self.root, self.fns = repo, file, Spots(src), root, fns
        self.at = (repo, file, "")
        self.objs, self.calls, stack = [], [], [root]
        while stack:
            n = stack.pop()
            if n.type == "object":
                self.objs.append(n)
            elif n.type in ("call_expression", "new_expression"):
                self.calls.append(n)
            stack.extend(reversed(n.named_children))

    def t(self, n) -> str:
        return self.x.t(n)

    def cells(self, o) -> dict:
        """{ path: '/x', async pay(ctx) {…}, find } → {이름: 마디}"""
        out = {}
        for c in o.named_children if o is not None and o.type == "object" else ():
            if c.type == "pair":
                out[self.t(c.child_by_field_name("key")).strip("\"'`[] ")] = c.child_by_field_name("value")
            elif c.type == "method_definition":
                out[self.t(c.child_by_field_name("name")).strip("\"'`[] ")] = c
            elif c.type == "shorthand_property_identifier":
                out[self.t(c)] = c
        return out

    def callee(self, c) -> tuple:
        """부르기 → (부르는 것의 글, 맨 끝 이름, 인자 마디들)"""
        f = c.child_by_field_name("function") or c.child_by_field_name("constructor")
        args = c.child_by_field_name("arguments")
        name = f.child_by_field_name("property") if f is not None and f.type == "member_expression" else f
        return f, self.t(name) if name is not None else "", [a for a in args.named_children if a.type != "comment"] if args is not None else []

    def exported(self, n) -> bool:
        """내보낸 것인가: export const save = …"""
        while n is not None and n.type not in ("export_statement", "program", "statement_block"):
            n = n.parent
        return n is not None and n.type == "export_statement"

    def name_of(self, n) -> str:
        """이 식에 붙은 이름: export const pay = … · pay: … · exports.pay = …"""
        up = n.parent
        for _ in range(6):
            if up is None or up.type in ("statement_block", "program", "arguments"):
                return ""
            if up.type == "pair":
                return self.t(up.child_by_field_name("key")).strip("\"'`[] ")
            if up.type == "variable_declarator":
                return self.t(up.child_by_field_name("name"))
            if up.type == "assignment_expression":
                return self.t(up.child_by_field_name("left")).rsplit(".", 1)[-1]
            if up.type == "public_field_definition":
                return self.t(up.child_by_field_name("name"))
            up = up.parent
        return ""


class JsPlaces:
    def __init__(self, P):
        self.P, self.F, self.g = P, P.F, P.g
        self.U, self.libs, self.rpcs = Unrolled(P.g, P.g.handlers), Libs(P.g.root), Rpcs(self)

    # ------------------------------------------------------------------ 공통
    def dep(self, repo: str, *names) -> bool:
        have = self.libs.js(repo)
        return any(n in have or n.endswith("/") and any(k.startswith(n) for k in have) for n in names)

    def tree(self, repo: str, file: str, fns: list) -> Tree | None:
        lang = (self.g.funcs.get(self.g.file_scope.get((repo, file), "")) or {}).get("lang") or ""
        from .extract import _parser
        try:
            src = (self.g.root / repo / file).read_bytes()
            return Tree(repo, file, src, _parser(lang).parse(src).root_node, fns) if len(src) < 1_500_000 else None
        except (OSError, KeyError, ValueError):
            return None

    def say(self, T: Tree, n) -> str:
        """글자로 읽히는 값. 모르는 조각은 {이름} 으로 남는다. 글자가 아니면 "" """
        if n is None:
            return ""
        x = self.U.norm(T.x.of(n), {}, T.at)[0]
        return x[1] if x[0] == "s" else ""

    def hows(self, T: Tree, n) -> list:
        return self.U.how(self.U.norm(T.x.of(n), {}, T.at)) if n is not None else ["ANY"]

    def obj(self, T: Tree, n) -> tuple | None:
        """이 식이 가리키는 객체 → (객체, 변수들, 적힌 곳). 다른 파일에 있어도 따라간다"""
        if n is None:
            return None
        v = self.U.norm(T.x.of(n), {}, T.at)
        while v[0][0] == "c" and v[0][2]:                    # createRoute({…}) · defineAction({…}) · defineConfig({…})
            v = self.U.norm(v[0][2][0], v[1], v[2])
        return v if v[0][0] == "o" else None

    def target(self, T: Tree, n, key: str = "") -> tuple:
        """처리 함수 자리 → (함수 기록, 감싼 것들의 이름)"""
        if n is None:
            return None, []
        if n.type in _FUNCS:
            up = n.parent
            lines = {n.start_point[0] + 1, up.start_point[0] + 1 if up is not None else 0}
            got = [f for f in T.fns if f["kind"] != "file" and f["end_line"] == n.end_point[0] + 1 and f["line"] in lines]
            mine = [f for f in got if f["name"].strip("\"'`") == key] or [f for f in got if f["kind"] == "anon"] or got
            return (mine[0] if mine else None), []
        if n.type == "shorthand_property_identifier":
            ids = self.U._ref(T.t(n), T.at)
            return (self.g.funcs[ids[0]] if ids else None), []
        ids, wraps = self.U.hand((T.x.of(n), {}, T.at))
        return (self.g.funcs[ids[0]] if ids else None), [w[0] for w in wraps]

    def put(self, T: Tree, f: dict | None, verbs, path: str, fw: str, n, wraps=(), door=None, note: str = "") -> None:
        if f is None:
            return
        line = n.start_point[0] + 1
        for verb in verbs if isinstance(verbs, (list, tuple)) else [verbs]:
            self.P.put(f, verb, path, fw, line, door=door, file=T.file, note=self.F.mw([w for w in wraps if w]) or note)

    # ------------------------------------------------------------------ 차례
    def run(self) -> None:
        steps = (("routes", self.strapi), ("createCoreRouter", self.strapi_core), ("handler", self.tables), ("actions", self.moleculer), ("Bun.serve", self.bun), ("createAuthEndpoint", self.better_auth), ("createEndpoint", self.better_auth),
                 ("encore.dev/api", self.encore), (".handler(", self.orpc), ("@ts-rest/", self.ts_rest), ("_generated/server", self.convex), ("Meteor", self.meteor), ("ValidatedMethod", self.meteor),
                 (".use(", self.feathers), ("defineAction", self.astro_actions), ("routes", self.sails),
                 ("outer", self.trpc), ("rocedure", self.trpc), ("use server", self.safe_actions))
        for (repo, file), fns in sorted(self.F.by_file.items()):
            if not file.endswith(EXT) or is_test_file(file):
                continue
            t = self.F.text(repo, file)
            T, did = None, set()
            for word, step in steps:
                if word not in t or step.__name__ in did or not self.wanted(step.__name__, repo, file, t):
                    continue
                did.add(step.__name__)
                T = T or self.tree(repo, file, fns)
                if T is None:
                    break
                try:
                    step(T)
                except (KeyError, IndexError, TypeError, ValueError, AttributeError, RecursionError) as ex:          # 파일 하나를 못 읽어도 나머지는 읽는다
                    fault(f"jsplaces.{step.__name__}", ex)
            self.files(repo, file, fns, t)
        self.rpcs.done()

    def trpc(self, T: Tree) -> None:
        self.rpcs.trpc(T)

    def safe_actions(self, T: Tree) -> None:
        self.rpcs.actions(T)

    def wanted(self, step: str, repo: str, file: str, t: str) -> bool:
        """이 틀을 쓰는 파일일 때만 나무를 만든다"""
        dep, low = self.dep, "/" + file
        if step == "tables":
            return "path" in t and "method" in t.lower()
        if step in ("strapi", "strapi_core"):
            return "/routes" in low and (dep(repo, "@strapi/") or "api::" in t or "plugin::" in t or "createCoreRouter" in t or "/server/" in low and "handler:" in t)
        if step == "moleculer":
            return dep(repo, "moleculer") and ("rest" in t or "@Action" in t)
        if step == "better_auth":
            return "better-auth" in t or "better-call" in t or dep(repo, "better-auth", "better-call")
        if step == "orpc":
            return "@orpc/" in t or dep(repo, "@orpc/server")
        if step == "trpc":                                   # 이름만 내보낸 라우터 파일도 읽어야 앞자리를 안다
            return "rocedure" in t or ("outer(" in t or "outers(" in t) and dep(repo, "@trpc/server")
        if step == "safe_actions":
            return any(w in t for w in (".action(", ".stateAction(", ".createServerAction("))
        if step == "meteor":
            return "meteor/" in t or "Meteor.methods" in t or "Meteor.publish" in t
        if step == "feathers":
            return dep(repo, "@feathersjs/") or "@feathersjs/" in t
        if step == "astro_actions":
            return "astro:actions" in t
        if step == "sails":
            return file.endswith("config/routes.js") and dep(repo, "sails")
        return True

    def files(self, repo: str, file: str, fns: list, t: str) -> None:
        """파일이 놓인 자리나 클래스가 주소인 것"""
        low = "/" + file
        if "/src/pages/" in low and not file.endswith((".tsx", ".jsx")) and any(v in t for v in ("GET", "POST", "PUT", "DELETE", "PATCH", "ALL")):
            self.astro(repo, file, fns, t)
        if "/src/api/" in low and low.rsplit("/", 1)[-1].startswith("route.") and self.dep(repo, "@medusajs/"):
            self.medusa(repo, file, fns, t)
        if "n8n-workflow" in t and "webhook" in t:
            for f in fns:
                if f["kind"] == "method" and f["name"] == "webhook" and f["cls"]:
                    self.P.put(f, "ANY", f"/webhook/{f['cls']}", "n8n", door=(PUB, "n8n 의 웹훅 주소는 노드가 스스로 확인하지 않으면 누구나 부른다"))
        if "routing-controllers" in t:
            self.decorated(repo, fns)

    # ------------------------------------------------------------------ { method, path, handler }
    def tables(self, T: Tree) -> None:
        for o in T.objs:
            c = T.cells(o)
            h, m, p = c.get("handler"), c.get("method") or c.get("methods") or c.get("httpMethod"), c.get("path") or c.get("url")
            if h is None or m is None or p is None:
                continue
            path, verbs = self.say(T, p), self.hows(T, m)
            if not path.startswith("/") or verbs == ["ANY"] and self.say(T, m).upper() not in ("ALL", "ANY", "*"):
                continue
            f, wraps = self.target(T, h, "handler")
            if f is None or f["id"] in self.g.entries:
                continue
            fw, pre = "route-table", ""
            if self.dep(T.repo, "payload"):
                fw, pre = "payload", "/api" + self._collection(T, o)
            self.put(T, f, verbs, pre + _segs(path), fw, o, wraps)

    def _collection(self, T: Tree, o) -> str:
        """Payload: 이 주소를 적은 컬렉션 · 전역 설정의 이름이 앞에 붙는다"""
        n = o.parent
        while n is not None and n.type != "program":
            if n.type == "pair" and T.t(n.child_by_field_name("key")) == "endpoints" and n.parent is not None:
                slug = self.say(T, T.cells(n.parent).get("slug"))
                up = n.parent.parent
                said = T.t(up.child_by_field_name("type")) if up is not None and up.type == "variable_declarator" and up.child_by_field_name("type") is not None else ""
                return f"/globals/{slug}" if slug and "Global" in said else f"/{slug}" if slug else ""
            n = n.parent
        return ""

    # ------------------------------------------------------------------ Strapi
    def _strapi_root(self, file: str) -> tuple:
        """routes 폴더(파일)의 위 폴더와 플러그인 이름: src/api/order · src/plugins/pay/server"""
        root = file.rsplit("/routes", 1)[0] if "/routes" in file else ""
        plug = ("/" + root).partition("/plugins/")[2].split("/")[0] or ("{plugin}" if root.endswith(("server", "server/src")) else "")
        return root, plug

    def _strapi_fn(self, T: Tree, said: str) -> dict | None:
        """'order.pay' · 'api::order.order.pay' · 'plugin::users-permissions.user.me' → 컨트롤러 파일의 함수"""
        root, _plug = self._strapi_root(T.file)
        segs = said.partition("::")[2].split(".") if "::" in said else said.split(".")
        if len(segs) < 2:
            return None
        ctl, act, home = segs[-2], segs[-1], segs[0] if "::" in said and len(segs) > 2 else ""
        flat = lambda s: s.replace("-", "").replace("_", "").lower()
        found = []
        for (repo, file), fns in self.F.by_file.items():
            if repo != T.repo or "/controllers" not in "/" + file:
                continue
            f = next((x for x in fns if x["name"] == act and x["kind"] != "file"), None)
            if f is None:
                continue
            stem = file.rsplit("/", 1)[-1].split(".")[0]
            near = file.startswith(root + "/") if root else True
            found.append((flat(stem) != flat(ctl), not near and not (home and f"/{home}/" in file), file, f))
        found.sort(key=lambda x: x[:3])
        return found[0][3] if found and not (found[0][0] and found[0][1]) else None

    def _strapi_door(self, T: Tree, cfg: dict, admin: bool):
        if T.t(cfg["auth"]) == "false" if cfg.get("auth") is not None else False:
            return PUB, "auth: false 라 누구나 부른다"
        if admin:
            return REQ, "관리자 화면의 주소라 관리자로 로그인해야 한다"
        return MAYBE, "Strapi 는 관리 화면에서 Public 역할에 열어 두지 않은 주소를 막는다 (어느 역할에 열었는지는 DB 에 있어 코드에서 보이지 않는다)"

    def strapi(self, T: Tree) -> None:
        root, plug = self._strapi_root(T.file)
        for o in T.objs:
            c = T.cells(o)
            if not all(k in c for k in ("method", "path", "handler")) or c["handler"].type in _FUNCS:
                continue
            said, path = self.say(T, c["handler"]), self.say(T, c["path"])
            f = self._strapi_fn(T, said) if "." in said else None
            if f is None:
                f, _w = self.target(T, c["handler"]) if not said else (None, [])
            cfg = T.cells(c["config"]) if c.get("config") is not None else {}
            up = o.parent.parent if o.parent is not None else None
            whole = T.cells(up.parent) if up is not None and up.type == "pair" and up.parent is not None else {}
            admin = "/admin" in "/" + T.file.rsplit("/", 1)[-1] or self.say(T, whole.get("type")) == "admin"
            wraps = [w[0] for k in ("policies", "middlewares") if cfg.get(k) is not None for w in self.U.guards((T.x.of(cfg[k]), {}, T.at))]
            pre = ("" if admin else "/api") + (f"/{plug}" if plug else "")
            door = self._strapi_door(T, cfg, admin)
            self.put(T, f, self.hows(T, c["method"]), pre + _segs("/" + path.lstrip("/")), "strapi", o, wraps if door[0] != PUB else (), door)

    def strapi_core(self, T: Tree) -> None:
        """createCoreRouter('api::order.order', { config: { find: { auth: false } } }): 컨트롤러에서 바꿔 적은 기본 동작"""
        for n in T.calls:
            _f, name, args = T.callee(n)
            uid = self.say(T, args[0]) if name == "createCoreRouter" and args else ""
            if not uid.startswith("api::"):
                continue
            kind = uid.rsplit(".", 1)[-1]
            opts = T.cells(args[1]) if len(args) > 1 else {}
            cfg = T.cells(opts["config"]) if opts.get("config") is not None else {}
            left = lambda k: {x[1] for x in T.x.of(opts[k])[1] if x[0] == "s"} if opts.get(k) is not None and opts[k].type == "array" else set()
            for act, (verb, tail) in _CORE.items():
                if left("only") and act not in left("only") or act in left("except"):
                    continue
                f = self._strapi_fn(T, f"{uid}.{act}")
                if f is not None:
                    one = T.cells(cfg[act]) if cfg.get(act) is not None else {}
                    self.put(T, f, verb, f"/api/{self._plural(T.repo, uid)}{tail}", "strapi", n, (), self._strapi_door(T, one, False))

    def _plural(self, repo: str, uid: str) -> str:
        api, _, kind = uid.removeprefix("api::").partition(".")
        t = read_text(self.g.root / repo / f"src/api/{api}/content-types/{kind}/schema.json") or ""
        i = t.find('"pluralName"')
        return t[i + 12:].split('"')[1] if i >= 0 and t[i + 12:].count('"') > 1 else kind + "s"

    # ------------------------------------------------------------------ Moleculer
    def moleculer(self, T: Tree) -> None:
        for o in T.objs:
            c = T.cells(o)
            if c.get("actions") is None or c.get("name") is None:
                continue
            svc, sets = self.say(T, c["name"]), T.cells(c["settings"]) if c.get("settings") is not None else {}
            top = self.say(T, sets.get("rest")) or ""
            ver = T.t(c["version"]).strip("\"'") if c.get("version") is not None else ""
            base = top if top.startswith("/") else "/" + "/".join(x for x in (f"v{ver}" if ver.isdigit() else ver, svc) if x)
            for name, v in T.cells(c["actions"]).items():
                a = T.cells(v)
                if a.get("rest") is None:                    # 다른 서비스가 부르는 동작이다
                    continue
                f, wraps = self.target(T, a.get("handler"), "handler")
                rest = a["rest"].named_children if a["rest"].type == "array" else [a["rest"]]
                must = self.say(T, a.get("auth")) == "required"
                for r in rest:
                    if r.type == "object":
                        rc = T.cells(r)
                        verb, path = self.say(T, rc.get("method")).upper() or "ANY", self.say(T, rc.get("fullPath")) or base + "/" + self.say(T, rc.get("path")).lstrip("/")
                    else:
                        two = self.say(T, r).split(None, 1)
                        verb, path = (two[0].upper(), two[1]) if len(two) == 2 else ("ANY", two[0]) if two and two[0].startswith("/") else (two[0].upper() if two else "ANY", "/")
                        path = base + "/" + path.lstrip("/")
                    self.put(T, f, verb, "/api" + _segs(path).rstrip("/"), "moleculer", v, wraps, (REQ, "auth: 'required' 라 로그인해야 한다") if must else None)

    # ------------------------------------------------------------------ Bun
    def bun(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if name != "serve" or T.t(f) != "Bun.serve" or not args or args[0].type != "object":
                continue
            top = T.cells(args[0])
            for path, v in T.cells(top.get("routes") or top.get("static")).items():
                if not path.startswith("/"):
                    continue
                ways = T.cells(v) if v.type == "object" else {"ANY": v}
                for verb, h in ways.items():
                    if verb in (*_VERBS, "ANY"):
                        x, wraps = self.target(T, h, verb if v.type == "object" else path)
                        self.put(T, x, verb, _segs(path), "bun", h, wraps)

    # ------------------------------------------------------------------ better-auth
    def better_auth(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if name not in ("createAuthEndpoint", "createEndpoint") or len(args) < 2:
                continue
            path = self.say(T, args[0])
            if not path.startswith("/"):                     # 주소를 적지 않은 것은 서버 안에서만 부른다
                continue
            opts = T.cells(args[1])
            if "SERVER_ONLY" in T.t(opts.get("metadata")) and "SERVER_ONLY:true" in "".join(T.t(opts["metadata"]).split()):
                continue
            h, wraps = self.target(T, args[-1])
            use = [w[0] for w in self.U.guards((T.x.of(opts["use"]), {}, T.at))] if opts.get("use") is not None else []
            door = next(((REQ, f"use: [{w}] 가 로그인한 세션을 요구한다") for w in use if "session" in w.lower() or "admin" in w.lower()), None)
            self.put(T, h, self.hows(T, opts.get("method")), ("/api/auth" if name == "createAuthEndpoint" else "") + _segs(path), "better-auth", n, [*use, *wraps], door)

    # ------------------------------------------------------------------ Encore
    def encore(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if T.t(f) not in ("api", "api.raw", "api.streamIn", "api.streamOut", "api.streamInOut") or not args or args[0].type != "object":
                continue
            c = T.cells(args[0])
            if T.t(c.get("expose")) != "true":               # 다른 서비스만 부른다
                continue
            h, wraps = self.target(T, args[-1])
            path = self.say(T, c.get("path")) or "/" + "/".join(x for x in (T.file.rsplit("/", 2)[-2] if "/" in T.file else "", T.name_of(n)) if x)
            door = (REQ, "auth: true 라 로그인해야 한다") if T.t(c.get("auth")) == "true" else (PUB, "auth 를 켜지 않아 누구나 부른다")
            self.put(T, h, self.hows(T, c.get("method")) if c.get("method") is not None else "WS" if "stream" in name else "POST", _segs(path), "encore", n, wraps, door)

    # ------------------------------------------------------------------ oRPC
    def orpc(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if name != "handler" or f.type != "member_expression" or not args:
                continue
            x, route, uses = f.child_by_field_name("object"), None, []
            while x is not None and x.type == "call_expression":                              # os.use(auth).route({…}).input(…)
                g, nm, a = T.callee(x)
                if nm == "route" and a:
                    route = route or T.cells(a[0])
                elif nm == "use" and a:
                    uses.append(T.t(a[0])[:40])
                x = g.child_by_field_name("object") if g is not None and g.type == "member_expression" else None
            base = T.t(x).split(".")[-1] if x is not None else ""
            if route is None and "rocedure" not in base and base not in ("os", "base", "pub", "authed", "o", "orpc", "oc", "router") and not uses:
                continue
            h, wraps = self.target(T, args[0])
            path = self.say(T, route.get("path")) if route else ""
            verbs = self.hows(T, route.get("method")) if route and route.get("method") is not None else "POST"
            names = [base] if base not in ("os", "base", "o", "orpc", "router") else []
            self.put(T, h, verbs, _segs(path) if path else f"/rpc/{T.name_of(n) or n.start_point[0] + 1}", "orpc", n, [*names, *uses, *wraps])

    # ------------------------------------------------------------------ ts-rest
    def _contract(self, x: list, env: dict, at: tuple, deep: int = 0) -> tuple | None:
        """c.router({…}) · contract.users → (객체, 변수들, 적힌 곳)"""
        if deep > 5:
            return None
        if x[0] == "g":
            b = self._contract(x[1], env, at, deep + 1)
            y = self.U.pick(b[0], x[2], b[2]) if b else None
            return self._contract(y, b[1], b[2], deep + 1) if y is not None else None
        v = self.U.norm(x, env, at)
        if v[0][0] == "c" and v[0][2] and v[0][1][0] == "g" and v[0][1][2] == "router":
            return self._contract(v[0][2][0], v[1], v[2], deep + 1)
        return v if v[0][0] == "o" else self._contract(v[0], v[1], v[2], deep + 1) if v[0][0] == "g" and v[0] != x else None

    def ts_rest(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if name != "router" or len(args) != 2 or args[1].type != "object":
                continue
            c = self._contract(T.x.of(args[0]), {}, T.at)
            for key, v in T.cells(args[1]).items() if c else ():
                y = self.U.pick(c[0], key, c[2])
                y = self.U.norm(y, c[1], c[2]) if y is not None else None
                if y is None or y[0][0] != "o":
                    continue
                cell = lambda k: self.U.norm(z, y[1], y[2]) if (z := self.U.pick(y[0], k, y[2])) is not None else (["?"], {}, T.at)
                path = cell("path")[0]
                if path[0] != "s":
                    continue
                own = T.cells(v)
                h, wraps = self.target(T, own.get("handler") if v.type == "object" else v, "handler" if v.type == "object" else key)
                if own.get("middleware") is not None:
                    wraps = [w[0] for w in self.U.guards((T.x.of(own["middleware"]), {}, T.at))] + wraps
                self.put(T, h, self.U.how(cell("method")), _segs(path[1]), "ts-rest", v, wraps)

    # ------------------------------------------------------------------ Convex
    def convex(self, T: Tree) -> None:
        unit = T.file.rsplit(".", 1)[0].partition("convex/")[2] or T.file.rsplit(".", 1)[0]
        for n in T.calls:
            f, name, args = T.callee(n)
            kind = next((k for k in ("query", "mutation", "action") if name.lower().endswith(k)), "")
            if not kind or name.lower().startswith("internal") or f.type != "identifier" or not args or n.parent is None or n.parent.type != "variable_declarator":
                continue
            c = T.cells(args[0])
            h, wraps = self.target(T, c.get("handler") if args[0].type == "object" else args[0], "handler")
            self.put(T, h, "POST", f"/api/{kind}#{unit.replace('/', '.')}.{T.name_of(n)}", "convex", n, [*([name] if name != kind else []), *wraps])

    # ------------------------------------------------------------------ Meteor
    def meteor(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            said = T.t(f)
            if said == "Meteor.methods" and args and args[0].type == "object":
                for key, v in T.cells(args[0]).items():
                    h, wraps = self.target(T, v, key)
                    self.put(T, h, "DDP", f"/method/{key}", "meteor", v, wraps)
            elif said in ("Meteor.publish", "publishComposite", "Meteor.publishComposite") and len(args) > 1 and (key := self.say(T, args[0])):
                h, wraps = self.target(T, args[1])
                self.put(T, h, "DDP", f"/subscribe/{key}", "meteor", n, wraps)
            elif name in ("ValidatedMethod", "createMethod") and args and args[0].type == "object":
                c = T.cells(args[0])
                h, wraps = self.target(T, c.get("run"), "run")
                self.put(T, h, "DDP", f"/method/{self.say(T, c.get('name')) or T.name_of(n)}", "meteor", n, wraps)

    # ------------------------------------------------------------------ Feathers
    def feathers(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if name != "use" or len(args) < 2:
                continue
            path = self.say(T, args[0])
            if not path or " " in path:
                continue
            made = [(T, args[1])]
            if args[1].type == "call_expression":            # app.use('/pay', createPay(app)): 만들어 주는 함수가 돌려주는 것
                v = self.U.norm(T.x.of(args[1]), {}, T.at)
                cls, own = self._built(v), {}
            else:
                v = self.U.norm(T.x.of(args[1]), {}, T.at)
                cls, own = self._built(v), {k: self.target(T, x, k)[0] for k, x in T.cells(made[0][1]).items()}
            fs = {m["name"]: m for m in self.F.methods_of(cls)} if cls else own
            if not any(k in fs and fs[k] for k in _SERVES):
                continue
            locks = self._hooks(T, args[0], path)
            for act, (verb, tail) in _SERVES.items():
                if fs.get(act):
                    why = locks.get(act) or locks.get("all")
                    self.put(T, fs[act], verb, "/" + path.strip("/") + tail, "feathers", n, (), (REQ, f"before 훅의 {why} 가 로그인을 요구한다") if why else None)

    def _built(self, v: tuple):
        """new PayService(…) → 클래스"""
        x, _env, at = v
        name = x[1][-1] if x[0] == "c" and x[1][0] in ("v", "g") else ""
        if not isinstance(name, str) or not name[:1].isupper():
            return None
        for repo, file, _var in [(at[0], at[1], ""), *self.g._target_files(at[0], at[1], name)[:3]]:
            got = next((c for c in self.g.classes.get((repo, name)) or () if c["file"] == file), None)
            if got:
                return got
        return self.g._class(at[0], name)

    def _hooks(self, T: Tree, at, path: str) -> dict:
        """app.service('pay').hooks({ before: { all: [authenticate('jwt')] } }) → {동작: 막는 것}"""
        out, want = {}, {path.strip("/"), T.t(at)}
        for (repo, file), t in ((k, self.F.text(*k)) for k in self.F.by_file if k[0] == T.repo and k[1].endswith(EXT)):
            if ".hooks(" not in t:
                continue
            H = T if file == T.file else self.tree(repo, file, self.F.by_file[(repo, file)])
            for n in H.calls if H else ():
                f, name, args = H.callee(n)
                if name != "hooks" or not args or f.type != "member_expression":
                    continue
                on = H.t(f.child_by_field_name("object"))
                if not on.rstrip(")").rpartition("service(")[1]:                              # const service = app.service('pay'); service.hooks(hooks)
                    v = self.U._in(H.at, on)
                    on = f"service({v[0][2][0][1]})" if v and v[0][0] == "c" and v[0][2] and v[0][2][0][0] in ("s", "v") else on
                said = on.rpartition("service(")[2].rstrip(")").strip("\"'` /")
                if said.strip("/") not in want:
                    continue
                v = self.U.norm(H.x.of(args[0]), {}, H.at)
                for when in ("around", "before"):
                    y = self.U.pick(v[0], when, v[2]) if v[0][0] == "o" else None
                    y = self.U.norm(y, v[1], v[2]) if y is not None else None
                    for act in ("all", *_SERVES) if y is not None and y[0][0] == "o" else ():
                        z = self.U.pick(y[0], act, y[2])
                        lock = next((m[0] for m in self.U.guards((z, y[1], y[2])) if m[0].split(".")[-1].startswith("authenticate")), "") if z is not None else ""
                        if lock:
                            out.setdefault(act, lock)
        return out

    # ------------------------------------------------------------------ Sails
    def sails(self, T: Tree) -> None:
        top = next((T.cells(o) for o in T.objs if any(k.split(" ")[-1].startswith("/") for k in T.cells(o))), {})
        rules = self._policies(T)
        for key, v in top.items():
            verb, _, path = key.rpartition(" ")
            if not path.startswith("/"):
                continue
            for one in v.named_children if v.type == "array" else [v]:
                c = T.cells(one)
                said = self.say(T, c.get("action")) if c else self.say(T, one)
                if c.get("controller") is not None:
                    said = f"{self.say(T, c['controller'])}/{said}"
                if not said and not c:
                    f, wraps = self.target(T, one, key)
                else:
                    f, wraps = self._sails_fn(T, said), []
                act = said.replace("Controller.", "/").replace(".", "/").lower()
                door, names = self._policy(rules, act) if said else (None, [])
                self.put(T, f, verb.upper() or "ANY", _segs(path), "sails", v, [*names, *wraps], door)

    def _sails_fn(self, T: Tree, said: str) -> dict | None:
        """UserController.me · user/me · pay → 함수"""
        home = T.file.removesuffix("config/routes.js") + "api/controllers/"
        path = said.replace("Controller.", "/").replace(".", "/")
        folder, _, act = path.rpartition("/")
        for (repo, file), fns in self.F.by_file.items():
            if repo != T.repo or not file.startswith(home):
                continue
            stem = file[len(home):].rsplit(".", 1)[0]
            if stem.lower() == path.lower():                 # 파일 하나에 동작 하나: fn: async function (inputs) {…}
                return next((f for f in fns if f["name"] == "fn"), None) or next((f for f in fns if f["kind"] == "function"), None)
            if folder and stem.lower() == folder.lower() + "controller":
                if (f := next((f for f in fns if f["name"].lower() == act.lower()), None)) is not None:
                    return f
        return None

    def _policies(self, T: Tree) -> dict:
        file = T.file.removesuffix("routes.js") + "policies.js"
        P = self.tree(T.repo, file, self.F.by_file.get((T.repo, file), [])) if (T.repo, file) in self.F.by_file else None
        out = {}
        for o in P.objs[:1] if P else ():
            for k, v in P.cells(o).items():
                sub = P.cells(v)
                for k2, v2 in sub.items() if sub else ((("", v)),):
                    key = (k.removesuffix("Controller").lower() + "/" + k2.lower()).rstrip("/") if sub else k.lower()
                    out[key] = (P.t(v2), [w[0] for w in self.U.guards((P.x.of(v2), {}, P.at))] or ([self.say(P, v2)] if self.say(P, v2) else [x[1] for x in P.x.of(v2)[1] if x[0] == "s"] if v2.type == "array" else []))
        return out

    @staticmethod
    def _policy(rules: dict, act: str) -> tuple:
        parts = act.split("/")
        for key in (act, *("/".join(parts[:i]) + "/*" for i in range(len(parts) - 1, 0, -1)), "*"):
            if key in rules:
                raw, names = rules[key]
                return ((PUB, f"config/policies.js 가 {key} 를 열어 두었다"), []) if raw == "true" else (None, names)
        return None, []

    # ------------------------------------------------------------------ Astro · Medusa
    def astro(self, repo: str, file: str, fns: list, t: str) -> None:
        if not (self.dep(repo, "astro") or any(self.g.root.joinpath(repo, x).exists() for x in ("astro.config.mjs", "astro.config.ts", "astro.config.js"))):
            return
        flat = "".join(t.split())
        if "exportconstprerender=true" in flat or not self._astro_live(repo) and "exportconstprerender=false" not in flat:                # 만들 때 한 번 돌고 마는 주소다
            return
        path = ("/" + file).partition("/src/pages")[2].rsplit(".", 1)[0].removesuffix("/index")
        for f in fns:
            if f["name"] in (*_VERBS, "ALL") and not f["cls"] and f["kind"] != "file":
                self.P.put(f, "ANY" if f["name"] == "ALL" else f["name"], _segs(path) or "/", "astro")

    def _astro_live(self, repo: str) -> bool:
        """요청마다 도는 서비스인가: output: 'server' | 'hybrid'"""
        for (r, f) in self.F.by_file:
            if r == repo and f.rsplit("/", 1)[-1].startswith("astro.config."):
                flat = "".join(self.F.text(r, f).split())
                if any(f"output:{q}{w}{q}" in flat for q in "'\"`" for w in ("server", "hybrid")):
                    return True
        return False

    def astro_actions(self, T: Tree) -> None:
        for n in T.calls:
            f, name, args = T.callee(n)
            if name != "defineAction" or not args or args[0].type != "object":
                continue
            segs, up = [], n
            while up is not None and up.type not in ("program", "statement_block"):
                if up.type == "pair":
                    segs.insert(0, T.t(up.child_by_field_name("key")).strip("\"'`"))
                elif up.type == "variable_declarator" and T.t(up.child_by_field_name("name")) != "server":
                    segs.insert(0, T.t(up.child_by_field_name("name")))
                up = up.parent
            h, wraps = self.target(T, T.cells(args[0]).get("handler"), "handler")
            self.put(T, h, "POST", "/_actions/" + ".".join(segs), "astro", n, wraps)

    def medusa(self, repo: str, file: str, fns: list, t: str) -> None:
        path = _segs(("/" + file).partition("/src/api")[2].rsplit("/route.", 1)[0]) or "/"
        free = "exportconstAUTHENTICATE=false" in "".join(t.split())
        door = None
        if not free and (path + "/").startswith("/admin/"):
            door = REQ, "Medusa 는 /admin 주소에 관리자 로그인을 요구한다"
        elif not free and (path + "/").startswith("/store/customers/me/"):
            door = REQ, "Medusa 는 /store/customers/me 주소에 고객 로그인을 요구한다"
        for f in fns:
            if f["name"] in _VERBS and not f["cls"] and f["kind"] != "file":
                self.P.put(f, f["name"], path, "medusa", door=door or self._medusa_lock(repo, path, f["name"]))

    def _medusa_lock(self, repo: str, path: str, verb: str):
        """src/api/middlewares.ts: { matcher: '/custom*', method: ['POST'], middlewares: [authenticate('customer', ['session'])] }"""
        got = self.__dict__.setdefault("_locks", {}).get(repo)
        if got is None:
            got = self._locks[repo] = []
            for (r, f), fns in self.F.by_file.items():
                if r == repo and ("/" + f).partition("/src/api/")[2].split(".")[0] == "middlewares" and (M := self.tree(r, f, fns)) is not None:
                    for o in M.objs:
                        c = M.cells(o)
                        said = "".join(M.t(c["middlewares"]).split()) if c.get("middlewares") is not None else ""
                        if "authenticate(" in said and "allowUnauthenticated:true" not in said and c.get("matcher") is not None:
                            got.append((self.say(M, c["matcher"]), self.hows(M, c.get("method") or c.get("methods")), o.start_point[0] + 1, f))
        for m, verbs, line, f in got:
            head = _segs(m).rstrip("*").rstrip("/")
            if (verbs == ["ANY"] or verb in verbs) and (path == head or m.endswith("*") and path.startswith(head)):
                return REQ, f"middlewares.ts 의 {m} 가 authenticate 로 막는다", f, line
        return None

    # ------------------------------------------------------------------ routing-controllers
    def decorated(self, repo: str, fns: list) -> None:
        for f in fns:
            a = next((a for a in f["annotations"] if a["name"] in _DECOS or a["name"] == "Method"), None)
            c = self.g._class(repo, f["cls"]) if a is not None and f["cls"] else None
            top = next((x for x in (c or {}).get("annotations", []) if x["name"] in ("JsonController", "Controller")), None)
            if top is None or f["id"] in self.g.entries:
                continue
            bare = lambda x: [str(v).strip().strip("\"'`") for v in x.get("args") or []]
            pre, said = (bare(top) or [""])[0], bare(a)
            verb = _DECOS.get(a["name"]) or (said.pop(0).upper() if said else "ANY")
            marks = {x["name"] for x in (*f["annotations"], *c["annotations"])}
            door = (REQ, "@Authorized 가 붙어 있다") if "Authorized" in marks else None
            uses = [w for x in (*c["annotations"], *f["annotations"]) if x["name"] == "UseBefore" for w in bare(x)]
            path = "/" + "/".join(x.strip("/") for x in (pre if pre.startswith("/") else "", said[0] if said else "") if x.strip("/"))
            self.P.put(f, verb, _segs(path), "routing-controllers", a.get("line") or f["line"], door=door, note=self.F.mw(uses))


# ====================================================================== 요청 값이 들어오는 인자
def _names(p: str) -> list:
    """{ a, b: c, d = 1 } → [a, c, d]"""
    out = []
    for x in p.strip().strip("{} ").split(","):
        x = (x.partition(":")[2] or x).split("=")[0].strip().strip("{} ")
        if x.replace("$", "_").isidentifier():
            out.append(x)
    return out


def leaves(p: str) -> list:
    """{ orderId, memo: m, ship: { addressId }, ...rest } → [(orderId, False), (m, False), (addressId, False), (rest, True)]   (이름, 나머지를 다 담은 것인가)"""
    out = []
    for x in split(p[1:close(p, 0)]):
        k, _colon, v = x.strip().partition(":")
        v = v.strip()
        out += leaves(v) if v.startswith("{") else [((v or k).split("=")[0].strip().lstrip(". "), k.startswith("..."))]
    return [x for x in out if x[0].replace("$", "_").isidentifier()]


def sent(p: str, bags: tuple) -> list:
    """풀어 받은 인자 가운데 요청을 담은 칸: { input, ctx } → [(input, True, "")] · { input: { orderId }, ctx } → [(orderId, False, "")]"""
    out, p = [], p.strip()
    for x in split(p[1:close(p, 0)]) if p.startswith("{") else ():
        k, _colon, v = x.strip().partition(":")
        k, v = k.split("=")[0].strip(), v.strip()
        if k in bags:
            out += [(n, rest, "") for n, rest in leaves(v)] if v.startswith("{") else [((v or k).split("=")[0].strip(), True, "")]
    return [x for x in out if x[0].replace("$", "_").isidentifier()]


def takes(fn: dict, e: dict) -> list:
    """이 틀이 요청을 담아 주는 인자 → [(이름, 묶음 전체인가, 형)]"""
    fw, types = e["framework"], fn.get("param_types") or {}
    ps = [str(p).strip() for p in fn.get("params") or []]
    typ = lambda p: str(types.get(p) or types.get(p.split(":")[0].split("=")[0].strip()) or "")
    name = lambda p: p.split(":")[0].split("=")[0].strip()
    boxed = lambda p: typ(p)[:1] == "{" or typ(p)[:1].isupper() and typ(p).split("<")[0] not in ("String", "Number", "Boolean", "Array", "Date")

    def spread(p: str, whole: bool) -> list:
        return [(x, False, "") for x in _names(p)] if p.startswith("{") else [(name(p), whole, typ(p))] if name(p).isidentifier() else []
    if fw == "meteor":                                       # Meteor.call('pay', id, amount): 인자가 모두 보낸 값이다
        return [y for p in ps for y in spread(p, boxed(p) or fn["name"] == "run")]
    if fw == "convex":
        return spread(ps[1], True) if len(ps) > 1 else []
    if fw == "encore":
        return spread(ps[0], True) if ps and len(ps) < 2 else []
    if fw == "sails":
        return spread(ps[0], True) if fn["name"] == "fn" and ps else []
    if fw == "feathers":
        out = []
        for p in ps:
            if name(p) in ("data", "_data") or p.startswith("{") and fn["name"] in ("create", "update", "patch"):
                out += spread(p, True)
            elif name(p) == "id":
                out.append(("id", False, typ(p)))
            elif name(p) in ("params", "_params"):
                out.append((f"{name(p)}.query", True, ""))
        return out
    if fw == "moleculer":
        return [(f"{name(ps[0])}.params", True, "")] if ps and not ps[0].startswith("{") else []
    if fw in ("orpc", "ts-rest") and ps[:1] and ps[0].startswith("{"):
        return sent(ps[0], ("input", "body", "params", "query", "headers", "rawInput"))
    if fw == "astro" and e["path"].startswith("/_actions/"):
        return spread(ps[0], True) if ps else []
    if fw == "routing-controllers":
        annos = fn.get("param_annos") or []
        return [(name(p), any(a.split("(")[0] in ("Body", "QueryParams", "Params") for a in annos[i]), typ(p)) for i, p in enumerate(ps)
                if i < len(annos) and any(a.split("(")[0] in ("Params", "QueryParam", "QueryParams", "Body", "BodyParam", "HeaderParam", "CookieParam", "UploadedFile") for a in annos[i])]
    return []
