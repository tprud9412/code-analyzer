"""라우터를 어디에 달았는지 거슬러 올라간다 (익스프레스 · Koa · Fastify · FastAPI · 플라스크).

  app.use('/api', lock, boats)                         단 자리의 앞 주소와 미들웨어가 붙는다
  app.use('/api', require('./boats')(db))              라우터를 만들어 돌려주는 함수
  this.app.use('/boats', new BoatRoutes().router)      클래스에 담은 라우터
  module.exports = (app) => { app.get('/ping', …) }    라우터를 받아 등록하는 함수. 부른 곳의 라우터에 등록된다

app.use(lock) 은 그 뒤에 적은 것에만 걸린다. 그래서 라우트에 이르는 길마다 지나온 자리들도 돌려준다.
자리 = [파일, 라우터, 그 줄이 든 함수, 줄, 라우터의 앞 주소, 라우트를 등록한 바로 그 라우터인가, 나중에 도는 콜백 안인가]"""
from __future__ import annotations

from collections import defaultdict

from .imported import JS
from .pathrules import close, split

_END = 1 << 30
_SELF = ("routes", "middleware", "callback", "router")       # Koa: app.use(boats.routes())
_MOST = 8                                                    # 한 라우터에 이르는 길의 상한
_VERBS = ("get", "post", "put", "delete", "patch", "all", "options", "head", "use", "addHook", "param")


def _tokens(text: str) -> list:
    """boats.make(db).router → [boats, make, "(db", router]. 이름과 부르기로만 된 식이 아니면 빈 것"""
    out, i, n = [], 0, len(text)
    while i < n:
        c, j = text[i], i + 1
        if c == "(":
            j = close(text, i)
            out.append(text[i:j])
            j += 1
        elif c.isalnum() or c in "_$":
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            out.append(text[i:j])
        elif c not in ".?! \n\t":
            return []
        i = j
    return out


def join(a: str, b: str) -> str:
    return "/" + "/".join(x for x in (a or "").split("/") + (b or "").split("/") if x)


def covers(prefix: str, path: str) -> bool:
    """app.use('/api', lock) 은 /api 와 그 아래에 걸린다. /apis 에는 걸리지 않는다"""
    want, have = [x for x in prefix.split("/") if x not in ("", "*", "**")], [x for x in path.split("/") if x]
    return len(want) <= len(have) and all(a.lower() == b.lower() or a[0] in ":{" or b[0] in ":{" for a, b in zip(want, have))


def before(use: list, route: list, always: bool = False) -> tuple:
    """미들웨어를 건 자리가 라우트를 단 자리보다 앞이면 True, 뒤면 False, 견줄 자리가 없으면 None. 그 라우터의 앞 주소도 준다.
    always: 적은 순서와 상관없이 그 라우터에 걸리는 것 (Fastify 의 addHook)"""
    got = None, ""
    for u in use:
        for r in route if u[5] and not u[6] else ():
            if u[:3] == r[:3] and (always or u[3] != r[3]):
                if always or u[3] < r[3]:
                    return True, r[4]
                got = got if r[6] else (False, r[4])
    return got


class Mounts:
    def __init__(self, g):
        self.g, self.res, self.memo, self.near, self._lists = g, g.resolver, {}, {}, {}
        self.decls: dict[tuple, list] = defaultdict(list)    # (레포, 파일, 이름) → 라우터를 만든 줄들
        self.lines: dict[tuple, dict] = {}                   # (레포, 파일, 줄, 이름의 끝) → 라우터를 만든 줄
        self.where: dict[tuple, list] = defaultdict(list)    # (레포, 파일, 이름, 태어난 함수) → 그 라우터를 단 자리들
        self.loose: dict[tuple, list] = defaultdict(list)    # 어느 라우터인지 모르고 파일만 아는 것
        self.made: dict[tuple, list] | None = None           # (레포, 클래스) → new 로 만든 곳들
        self.hung: set[tuple] = set()                        # (레포, 파일, 줄): 처리 함수가 아니라 라우터를 단 줄
        self.flat: set[str] = set()                          # fastify-plugin 으로 감싼 등록 함수: 거기서 건 것이 부른 쪽의 라우터에 걸린다
        for m in g.mounts:
            if m["kind"] == "decl":
                self.decls[(m["repo"], m["file"], m["var"])].append(m)
                self.lines[(m["repo"], m["file"], m["line"], m["var"].split(".")[-1])] = m
        for m in g.mounts:
            if m["kind"] == "mount" and m.get("target"):
                self._hang(m)

    def _hang(self, m: dict) -> None:
        """app.use('/api', lock, boats, docks): 라우터마다 앞에 적은 미들웨어가 걸린다"""
        repo, file, line, mws = m["repo"], m["file"], m.get("line") or 0, []
        for text in m.get("middlewares") or []:
            got = [x for x in self.who(repo, file, line, text) if x[2] and self.decls.get(x[:3])]
            for x in got:
                self.where[x].append({**m, "target": text, "middlewares": list(mws)})
            if not got:
                mws.append(text)
        m = {**m, "middlewares": mws}
        for x in self.who(repo, file, m.get("at") or line, m["target"], not m.get("bare")):
            if x[3] and x[2] in self.g.funcs[x[3]]["params"]:            # app.use('/api', routes(router)): 받은 라우터를 그대로 돌려주는 함수
                x = next((y for f, n, t in self.given(x[3], x[2]) if (f, n) == (file, line) for y in self.who(repo, f, n, t) if y[2]), x)
            if self.decls.get(x[:3]):
                self.hung.add((repo, file, line))
            if x[0] == repo and x[2]:
                self.where[x].append(m)
            elif x[0] == repo and not m.get("bare"):
                self.loose[x[:2]].append(m)

    # ------------------------------------------------------------ 이름
    def top(self, repo: str, file: str) -> dict | None:
        return self.g.funcs.get(self.g.file_scope.get((repo, file)) or "")

    def key(self, repo: str, file: str, line: int, text: str) -> str:
        """this.router → BoatRoutes.router"""
        head, _dot, rest = text.partition(".")
        if head != "this" or not rest:
            return text
        got = [c for c in self.res.classes_in_file.get((repo, file), []) if c["line"] <= (line or _END)]
        return max(got, key=lambda c: c["line"])["name"] + "." + rest if got else rest

    def inside(self, repo: str, file: str, line: int) -> list:
        """이 줄을 감싼 함수들 (안쪽부터)"""
        k = (repo, file, line)
        if k not in self.near:
            self.near[k] = sorted((f for f in self.g.funcs_in_file(repo, file) if f["kind"] != "file" and f["line"] <= line <= f.get("end_line", 0)),
                                  key=lambda f: (f["end_line"] - f["line"], -f["line"]))
        return self.near[k]

    def born(self, repo: str, file: str, line: int, name: str) -> str:
        """이 이름이 태어난 함수. 파일 맨 위의 이름이나 클래스에 담은 것이면 빈 것"""
        return "" if "." in name else next((f["id"] for f in self.inside(repo, file, line) if name in f["params"] or any(not a.get("into") for a in f["assigns"].get(name) or ())), "")

    # ------------------------------------------------------------ 식 → 라우터
    def who(self, repo: str, file: str, line: int, text: str, guess: bool = False) -> list:
        """라우터로 적은 식 → [(레포, 파일, 이름, 태어난 함수)]. 이름이 빈 것은 그 파일의 어느 라우터인지 모른다는 뜻"""
        top, text = self.top(repo, file), text.strip().removeprefix("await ").strip()
        if top is None:
            return []
        got = self.thing(top, line, text) if top["lang"] in JS or "(" in text else None
        if got and got[0] == "fn":                           # fastify.register(plugin): 등록 함수의 첫 인자가 이 라우터다
            fn = self.g.funcs[got[1]]
            return [(fn["repo"], fn["file"], fn["params"][0], fn["id"])] if fn["params"] else []
        if got and got[0] == "router":
            t, name, at = got[1:]
            return [(t["repo"], t["file"], name, self.born(t["repo"], t["file"], at, name))]
        if got and got[0] == "mod":
            return [(got[1]["repo"], got[1]["file"], "", "")]
        return [(r, f, v or "", self.born(r, f, line, v or "") if (r, f) == (repo, file) else "") for r, f, v in self.g._target_files(repo, file, text)] if guess else []

    def thing(self, top: dict, line: int, text: str, depth: int = 0) -> tuple | None:
        """식이 가리키는 것: ("router", 파일, 이름, 줄) · ("mod", 파일) · ("cls", 클래스) · ("fn", 함수)"""
        if text.startswith(("async", "function", "(")) and ("=>" in text or "function" in text[:16]):                 # register(async (app) => { … })
            f = next((f for f in self.g.funcs_in_file(top["repo"], top["file"]) if f["line"] == line and f["name"].startswith(("<callback:", "exports"))), None)
            return ("fn", f["id"]) if f else None
        toks = _tokens(text) if depth < 9 else []
        if not toks:
            return None
        head, rest = toks[0], toks[1:]
        if head == "new" and rest:
            got, rest = self.named(top, line, rest[0], depth), rest[2:]
        elif head == "require" and rest and rest[0][0] == "(":
            got, rest = self.module(top, {"mod": rest[0][1:].strip(" '\"`"), "name": "*"}, depth), rest[1:]
        elif head == "this":
            name = self.key(top["repo"], top["file"], line, "this.x")[:-2]
            got = next((("cls", c) for c in self.res.classes_in_file.get((top["repo"], top["file"]), []) if c["name"] == name), None)
        elif ((top.get("imports") or {}).get(head) or {}).get("mod") == "fastify-plugin" and rest and rest[0][0] == "(":
            got, rest = self.thing(top, line, next(iter(split(rest[0][1:])), ""), depth + 1), rest[1:]
            if got and got[0] == "mod":
                got = self.module(top, {"mod": "./" + got[1]["file"].rsplit("/", 1)[-1], "name": "default"}, depth)
            if got and got[0] == "fn":
                self.flat.add(got[1])
        else:
            got = self.named(top, line, head, depth)
        for t in rest:
            got = self.called(got, depth) if t[0] == "(" else self.step(got, t, depth)
        return got

    def named(self, top: dict, line: int, name: str, depth: int) -> tuple | None:
        repo, file = top["repo"], top["file"]
        for f in self.inside(repo, file, line):
            if name in f["params"]:
                return "router", top, name, f["line"]
            a = [x for x in f["assigns"].get(name) or [] if x["line"] <= line]
            if a:
                return self.bound(top, name, a[-1], depth)
        if self.decls.get((repo, file, name)):
            return "router", top, name, 0
        imp = (top.get("imports") or {}).get(name) or (top.get("reexports") or {}).get(name)
        if imp and imp.get("mod"):
            return self.module(top, imp, depth)
        for k in (name, "exports." + name, "module.exports." + name):
            a = [x for x in top["assigns"].get(k) or [] if not x.get("dead")]
            if a and a[-1]["text"].strip() != name:
                return self.bound(top, k, a[-1], depth)
        cls = next((c for c in self.res.classes_in_file.get((repo, file), []) if c["name"] == name), None)
        fns = self.g.file_funcs.get((repo, file, name))
        if cls or fns:
            return ("cls", cls) if cls else ("fn", fns[0])
        for text in [(top.get("exports") or {}).get(name), *(((top.get("objs") or {}).get(o) or {}).get(name) for o in ("module.exports", "default"))]:
            if text and text != name:
                return self.thing(top, _END, text, depth + 1)
        return next((got for mod in top.get("export_all") or [] if (got := self.module(top, {"mod": mod, "name": name}, depth + 1))), None)

    def bound(self, top: dict, name: str, a: dict, depth: int) -> tuple | None:
        """대입한 이름: const boats = makeBoats(db)"""
        d = self.lines.get((top["repo"], top["file"], a["line"], name.split(".")[-1]))
        return ("router", top, d["var"], a["line"]) if d else self.thing(top, a["line"], a["text"].strip().rstrip("; \n").removeprefix("await "), depth + 1)

    def module(self, top: dict, imp: dict, depth: int) -> tuple | None:
        """가져온 것"""
        want = imp.get("name") or "*"
        if depth > 9:
            return None
        if top["lang"] == "python" and want != "*":          # from app import boats → app/boats.py
            for x in self.res.resolve_module(top, imp["mod"] + ("" if imp["mod"].endswith(".") else ".") + want):
                return ("mod", self.top(*x)) if self.top(*x) else None
        for t in filter(None, (self.top(*x) for x in self.res.resolve_module(top, imp["mod"]))):
            if want not in ("*", "default"):
                got = self.named(t, _END, want, depth + 1)
                if got is None:
                    d = next(iter((t["assigns"].get("module.exports") or [])[-1:]), None)          # module.exports = { boats } 말고 module.exports = new Routes()
                    got = self.step(self.thing(t, d["line"], d["text"].strip().rstrip(";"), depth + 1), want, depth) if d else None
                return got
            d = t.get("default") if want == "default" and t.get("default") else next(iter((t["assigns"].get("module.exports") or [])[-1:]), None)
            text = d["text"].strip().rstrip(";") if d else ""
            made = self.lines.get((t["repo"], t["file"], d["line"], "exports")) if d else None
            got = ("router", t, made["var"], 0) if made else self.thing(t, d["line"], text, depth + 1) if d and not text.startswith("{") else None
            if got is None and t["lang"] in JS and (ids := self.res.imported.func(top, imp)):
                got = "fn", ids[0]
            return got or ("mod", t)
        return None

    def step(self, got: tuple | None, name: str, depth: int) -> tuple | None:
        """점 뒤의 이름"""
        if got is None or got[0] == "fn" or got[0] == "router":
            return got if got and got[0] == "router" and name in _SELF else None
        if got[0] == "mod":
            return self.named(got[1], _END, name, depth + 1)
        c, top = got[1], self.top(got[1]["repo"], got[1]["file"])
        key = c["name"] + "." + name
        if self.decls.get((c["repo"], c["file"], key)):
            return "router", top, key, 0
        ms = [self.g.funcs[m] for m in c["methods"] if m in self.g.funcs]
        for m in ms:                                         # constructor() { this.router = boats }
            a = (m["assigns"].get("this." + name) or m["assigns"].get("self." + name) or [])[-1:]
            if a:
                return self.thing(top, a[0]["line"], a[0]["text"].strip(), depth + 1)
        for m in ms:                                         # constructor(private readonly app: Application)
            if m["name"] == "constructor" and name in m["params"]:
                return "router", top, name, m["line"]
        ids = self.res.methods_of([c], name)
        if ids:                                              # get router() { return this.r } 는 부르지 않아도 돌려준 것이 나온다
            return "fn", ids[0]
        up = self.res.field_type([c], name)
        return ("cls", up[0]) if up else None

    def called(self, got: tuple | None, depth: int) -> tuple | None:
        """부른 결과"""
        if got is None or got[0] != "fn":
            return got if got and got[0] in ("cls", "router") else None
        fn = self.g.funcs[got[1]]
        top = self.top(fn["repo"], fn["file"])
        for a in reversed(fn["assigns"].get("<return>") or []):
            out = self.thing(top, a["line"], a["text"].strip().rstrip(";"), depth + 1)
            if out:
                return out
        return None

    # ------------------------------------------------------------ 라우터 → 이르는 길
    def given(self, fid: str, name: str) -> list:
        """이 인자로 라우터(또는 미들웨어)를 넘긴 자리들: (파일, 줄, 글)"""
        fn = self.g.funcs[fid]
        i, out = fn["params"].index(name), []
        if fn["name"] in ("constructor", "__init__") and fn["cls"]:
            if self.made is None:
                self.made = defaultdict(list)
                for c in self.g.calls:
                    if c["kind"] == "new" and c["caller"] in self.g.funcs:
                        self.made[(self.g.funcs[c["caller"]]["repo"], c["name"].split(".")[-1])].append(c)
            calls = [c for c in self.made.get((fn["repo"], fn["cls"]), ()) if fn["file"] in [k["file"] for k in self.res.resolve_type(fn["cls"], self.g.funcs[c["caller"]])]]
        else:
            calls = [self.g.calls[e["call_idx"]] for e in self.g.rev.get(fid, ()) if e.get("call_idx") is not None]
        for c in calls:
            if c["kind"] in ("call", "new") and i < len(c["args"]) and self.g.funcs[c["caller"]]["repo"] == fn["repo"]:
                out.append((self.g.funcs[c["caller"]]["file"], c["line"], c["args"][i]["text"].strip()))
        return out

    def real(self, repo: str, file: str, line: int, mws: list) -> list:
        """인자로 받은 미들웨어를 넘긴 쪽의 이름으로 바꾸고, 배열로 묶어 둔 것은 하나씩 푼다: mountDocks(app, lock) 안의 guard → lock. [(미들웨어, 적은 파일)]"""
        out = []
        for x in mws:
            at = next((f for f in self.inside(repo, file, line) if x in f["params"]), None) if x.isidentifier() else None
            got = {(t, f) for f, _n, t in self.given(at["id"], x)} if at else ()
            out += self.listed(repo, *(got.pop() if len(got) == 1 else (x, file)))
        return out

    def listed(self, repo: str, x: str, file: str, depth: int = 0) -> list:
        """export const guarded = [requireLogin, lock] → [(requireLogin, 적은 파일), (lock, 적은 파일)]. 배열이 아니면 그대로"""
        n, k = x.removeprefix("...").strip(), (repo, x, file)
        if k not in self._lists:
            self._lists[k] = [(x, file)]
            top = self.top(repo, file)
            named = top and top.get("lang") in JS and n.replace(".", "").replace("_", "").replace("$", "").isalnum()
            at, said, no = named and self.g.resolver.imported.expr(top, n.split(".")) or (None, "", 0)
            if said.startswith("[") and at["repo"] == repo and depth < 4:
                t = "\n".join((self.g._file_lines(repo, at["file"]) or [])[no - 1:no + 60])
                i = t.find(said.split("\n")[0][:40])
                out, seek = [], i + 1
                for s in split(t[i + 1:close(t, i)]) if i >= 0 else ():
                    s = "\n".join(y for y in s.split("\n") if not y.strip().startswith("//")).strip()
                    seek = max(seek, t.find(s, seek))
                    if s.startswith(("(", "async ", "async(", "function")):          # 그 자리에 적은 함수
                        out.append((f"func@{no + t[:seek].count(chr(10))}", at["file"]))
                    elif s:
                        out += self.listed(repo, s, at["file"], depth + 1)
                self._lists[k] = out or self._lists[k]
        return self._lists[k]

    def ways(self, repo: str, file: str, var: str, line: int = 0, depth: int = 0) -> list:
        """이 라우터에 이르는 길마다 (앞 주소, [(걸린 미들웨어, 그것을 적은 파일)], [지나온 자리])"""
        var = var.strip()
        if var and not var.replace("this.", "", 1).replace("$", "_").isidentifier():           # register(makeRouter()) · register(ctx.app)
            top = self.top(repo, file)
            got = self.thing(top, line or _END, var) if top else None
            if not got or got[0] != "router":
                return [("", [], [])]
            repo, file, var, line = got[1]["repo"], got[1]["file"], got[2], got[3] or line
        name = self.key(repo, file, line, var)
        born = self.born(repo, file, line or _END, name)
        return [(p, mws, self.spots(repo, file, name, born, line, p) + on) for p, mws, on in self._up((repo, file, name, born), depth)]

    def _up(self, me: tuple, depth: int) -> list:
        """라우터 → [(앞 주소, 걸린 미들웨어, 위쪽 자리들)]"""
        if me in self.memo or depth > 7:
            return self.memo.get(me) or [("", [], [])]
        self.memo[me] = [("", [], [])]                       # 서로를 다는 라우터
        repo, file, name, born = me
        ds = self.decls.get(me[:3], ())
        ds = [d for d in ds if self.born(repo, file, d["line"], name) == born] or ds[:1]
        mws = [("dependencies=" + ds[0]["deps"], file)] if ds and ds[0].get("deps") else []
        app = self.decls.get((repo, file, "app"), ()) if name != "app" else ()
        if app and app[0].get("deps") and app[0].get("ctor") in ("FastAPI", "Flask"):
            mws.append(("dependencies=" + app[0]["deps"], file))
        got, out = self._same(me, depth) if not ds else [], {}
        mine = self.where.get(me) or (self.loose.get(me[:2], ()) if not got else ())
        if not name:                                         # 라우터의 이름을 모르는 라우트: 그 파일의 라우터를 단 것이면 된다
            mine = list(mine) + [m for k, ms in self.where.items() if k[:2] == me[:2] for m in ms]
        for m in mine:
            here = self.real(repo, m["file"], m.get("line") or 0, m.get("middlewares") or []) + ([("dependencies=" + m["deps"], m["file"])] if m.get("deps") else [])
            for p, up, on in self.ways(repo, m["file"], m.get("var") or "", m.get("line") or 0, depth + 1):
                if m.get("sub"):                             # app.mount("/pay", pay_app): 따로 도는 앱이라 바깥 앱의 dependencies 가 걸리지 않는다
                    lost = [x for x, _f in up if x.startswith("dependencies=")]
                    up = [x for x in up if not x[0].startswith("dependencies=")]
                    if lost:
                        self.g._mount_lost[(repo, file)] = {"deps": lost[0][13:], "file": m["file"], "line": m.get("line") or 0, "prefix": m.get("prefix") or ""}
                got.append((join(p, m.get("prefix") or ""), here + up, [[*s[:5], s[5] and born in self.flat, s[6]] for s in on]))
        for p, ms, on in got or [("", [], [])]:              # 주소가 같으면 먼저 단 것이 받는다
            p = join(p, ds[0].get("prefix") or "" if ds else "")
            out.setdefault(p, (p if p != "/" else "", ms + mws, on))
        self.memo[me] = list(out.values())[:_MOST]
        return self.memo[me]

    def _same(self, me: tuple, depth: int) -> list:
        """여기서 만들지 않은 라우터: 인자로 받았거나(부른 곳의 것), 클래스가 받아 두었거나, 이름만 바꾼 것"""
        repo, file, name, born = me
        top, out = self.top(repo, file), []
        if born and name in self.g.funcs[born]["params"]:
            for at, n, text in self.given(born, name)[:_MOST]:
                out += self.ways(repo, at, text, n, depth + 1)
            return out
        if not top or not name:
            return out
        if "." in name:
            c = next((c for c in self.res.classes_in_file.get((repo, file), []) if c["name"] == name.split(".")[0]), None)
            got = self.step(("cls", c), name.split(".", 1)[1], 0) if c else None
        else:
            got = self.named(top, self.g.funcs[born]["end_line"] if born else _END, name, 0)
        if got and got[0] == "router" and (got[1]["repo"], got[1]["file"], got[2]) != me[:3]:
            return self.ways(got[1]["repo"], got[1]["file"], got[2], got[3], depth + 1)
        return out

    def _around(self, repo: str, file: str, line: int) -> list:
        """이 줄을 실행하는 함수들. 이 줄에서 시작하는 처리 함수(app.get('/x', (req, res) => …))는 이 줄을 실행하지 않는다"""
        return [f for f in self.inside(repo, file, line) if f["line"] != line or not f["name"].startswith("<callback:") or f["name"][:-1].rsplit(".", 1)[-1] not in _VERBS]

    def spots(self, repo: str, file: str, name: str, born: str, line: int, base: str) -> list:
        """이 라우터를 쓰는 자리. 함수 안에서 쓴 것은 그 함수를 부르는 줄(constructor 의 this.routes())에서 쓰인다"""
        out, lag, seen = [], False, set()
        while True:
            fn = next((f for f in self._around(repo, file, line) if f["id"] not in seen), None) if line else None
            out.append([file, name, fn["id"] if fn else "", line, base, True, lag])
            if fn is None or fn["id"] == born:
                return out
            seen.add(fn["id"])
            es = [e for e in self.g.rev.get(fn["id"], ()) if e["repo"] == repo and e["file"] == file and e["line"] and (e["how"] == "inline" or not fn["line"] <= e["line"] <= fn["end_line"])]
            if not es:
                return out
            e = min(es, key=lambda e: e["line"])             # 콜백은 그것을 적은 줄에서, 또는 그 뒤에 돈다
            lag, line = lag or e["how"] == "inline", fn["line"] if e["how"] == "inline" else e["line"]

    def trail(self, repo: str, file: str, var: str, line: int) -> list:
        """router.use(lock) 을 적은 자리들 (그 라우터가 거쳐 온 곳까지)"""
        return [s for _p, _m, on in self.ways(repo, file, var, line) for s in on if s[5]]
