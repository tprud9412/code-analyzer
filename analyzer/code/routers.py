"""라우터 값을 따라간다: 라우트를 어느 묶음에 등록하는지, 그 앞에 붙는 주소와 걸린 미들웨어가 무엇인지.

Go(gin · echo · chi · gorilla/mux · fiber · iris · net/http)와 ASP.NET Minimal API 는 라우터가 변수에 담긴 값이다. 묶음을 만들어(Group · Route · MapGroup)
미들웨어를 달고, 그 값을 다른 함수에 넘겨 등록을 맡긴다. 한 파일 안에서 정해지는 것은 여기서 정하고, 다른 함수와 주고받는 것은 어느 호출인지만
적어 둔다(mounts 의 hand · gives · held). 그것을 잇는 일은 Graph._held_ways 가 한다."""
from __future__ import annotations

import re
from collections import defaultdict

from .extract import _t

_TYPES = frozenset(("Engine", "RouterGroup", "IRouter", "IRoutes", "Router", "Mux", "Echo", "Group", "ServeMux", "App", "Party", "Application",
                    "RouteGroupBuilder", "IEndpointRouteBuilder", "WebApplication"))
_NAMED = re.compile(r"(?i)^(r|e|g|app|api|v\d+|router|mux|m|srv|server|group|grp|admin|auth\w*|private|public|protected|routes?|endpoints?|engine|http|\w*(router|group|api|routes|mux|grp))$")


class Used(str):
    """주소를 다 고르기 전에 도는 미들웨어의 이름: chi · fiber 의 Use, auth(mux) 처럼 라우터째 감싼 것. on: 건 라우터, at: 그때까지 정해진 주소"""
    on = at = None

    def __new__(cls, name: str, on=None, at: str | None = None):
        got = super().__new__(cls, name)
        got.on, got.at = on, at
        return got


def early(names) -> dict:
    """{미들웨어: 그것이 돌 때까지 정해진 주소}. 주소를 다 고른 뒤에 한 번 더 거는 것은 뺀다"""
    whole = {str(n) for n in names if getattr(n, "at", None) is None}
    return {str(n): n.at for n in names if getattr(n, "at", None) is not None and str(n) not in whole}


class Router:
    """라우터 하나. root 는 맨 위 라우터가 온 곳이다: ["param", 함수, 몇 번째] · ["field", 함수, 클래스, 필드] · ["call", 호출] · ["own", 함수, 번호]"""
    __slots__ = ("over", "prefix", "base", "mws", "root", "inner", "mounts", "sure", "verb", "inline")

    def __init__(self, over=None, prefix="", mws=(), root=None, sure=True, inner=None, live=False):
        self.over, self.prefix, self.mws, self.sure, self.inner = over, (over.prefix if over else "") + prefix, list(mws), sure, inner
        self.base = [] if live or over is None else over.now()                 # 묶음을 만들 때까지 위에 걸려 있던 것
        self.root = root or (over.root if over else None)
        self.mounts, self.verb, self.inline = [], over.verb if over else "", False         # inline: 주소를 고른 뒤에 도는 묶음 (chi 의 With · Group)

    def now(self) -> list:
        return self.base + self.mws

    def chain(self) -> list:
        out = [self]
        while out[-1].over is not None:
            out.append(out[-1].over)
        return out


def _once(names) -> list:
    return list(dict.fromkeys(str(n) for n in names if n))


def named(n) -> list:
    return list(n.named_children) if n is not None else []


def lit(self, n) -> str | None:
    """문자열 리터럴이면 내용, 아니면 None"""
    if n is None:
        return None
    if n.type in ("interpreted_string_literal", "raw_string_literal", "string_literal", "verbatim_string_literal",
                  "raw_string_literal", "string", "simple_symbol", "symbol", "delimited_symbol"):
        if n.type == "string" and any(c.type == "interpolation" for c in n.children):
            return None
        if n.type == "string_literal" and any(c.type == "interpolation" for c in n.children):
            return None
        t = _t(n, self.src).strip()
        if n.type in ("simple_symbol",):
            return t.lstrip(":")
        t = re.sub(r'^@?"|"$|^`|`$|^\'|\'$', "", t)
        return t
    if n.type == "interpolated_string_expression":
        return None
    return None


class Quiet:
    """라우터를 따라가지 않는다: 무엇을 물어도 모른다고 답한다"""

    def __getattr__(self, name):
        return lambda *a, **k: None


class Routers:
    """한 파일의 라우터들. 언어마다 다른 것은 value(식 → 라우터)와 call(부르는 자리)이다"""

    def __init__(self, ex):
        self.ex = ex
        self.scope: dict[str, dict] = defaultdict(dict)      # 함수 → {이름: 라우터}
        self.handed: dict[str, Router] = {}                  # 라우터를 받는 클로저(의 위치) → 라우터
        self.seen: dict[str, Router | None] = {}             # 한 번 만든 묶음은 하나다
        self.made: list = []                                 # (라우트, 라우터, 등록할 때 걸려 있던 것, 이 라우트에만 건 것)
        self.hands: list = []                                # (어디에 넘겼는지, 라우터, 그때 걸려 있던 것)
        self.gives: list = []                                # (함수, 라우터, 라우터째 감싼 것)
        self.count = 0

    # ------------------------------------------------------------ 이름 → 라우터
    @property
    def fn(self) -> dict:
        return self.ex._fn_stack[-1]

    def own(self) -> list:
        self.count += 1
        return ["own", self.fn["id"], self.count]

    def enter(self, node, fn: dict) -> None:
        """라우터를 받는 클로저에 들어간다: r.Route("/x", func(r chi.Router) {…})"""
        got = self.handed.get(self.ex.cid(node))
        if got is not None and fn["params"]:
            self.scope[fn["id"]][fn["params"][0]] = got

    def find(self, name: str, asked: int = 0) -> Router | None:
        """이 이름이 가리키는 라우터. asked: 라우터로 쓰는 자리라서 이름이 그럴듯하면 인정한다 (2 면 이름을 보지 않는다)"""
        head, _dot, field = name.partition(".")
        if field:
            return self._field(head, field, asked)
        for fn in reversed(self.ex._fn_stack):
            got = self.scope[fn["id"]].get(name)
            if got is not None:
                return got
            t = fn["param_types"].get(name, "").split("<")[0]
            if name in fn["params"]:
                if t in _TYPES or asked == 2 or asked and _NAMED.match(name):
                    return self.scope[fn["id"]].setdefault(name, Router(root=["param", fn["id"], fn["params"].index(name)], sure=t in _TYPES))
                return None
        return self.scope[self.fn["id"]].setdefault(name, Router(root=self.own(), sure=False)) if asked and _NAMED.match(name) else None

    def _holder(self, head: str) -> str:
        """s.router 의 s 가 어느 구조체인가"""
        for fn in reversed(self.ex._fn_stack):
            if head in (fn.get("recv_var"), "this"):
                return fn["cls"] or ""
            t = fn["local_types"].get(head) or fn["param_types"].get(head)
            if t:
                return t
        return ""

    def _field(self, head: str, field: str, asked: int) -> Router | None:
        field, cls = field.split(".")[-1], self._holder(head)
        key = f".{cls}.{field}"
        for fn in reversed(self.ex._fn_stack):
            if (got := self.scope[fn["id"]].get(key)) is not None:
                return got
        t = next((c["fields"].get(field, "") for c in self.ex.classes if c["name"] == cls), "")
        if not (t in _TYPES or asked == 2 or asked and _NAMED.match(field)):
            return None
        fn = next((f for f in self.ex._fn_stack if f["kind"] not in ("file", "anon")), self.fn)
        return self.scope[fn["id"]].setdefault(key, Router(root=["field", fn["id"], cls, field], sure=t in _TYPES))

    def assign(self, name: str, v) -> None:
        got = self.value(v) if v is not None else None
        if got is not None:
            head, _dot, field = name.partition(".")
            self.scope[self.fn["id"]][f".{self._holder(head)}.{field.split('.')[-1]}" if field else name] = got

    # ------------------------------------------------------------ 주고받기
    def bare(self, r: Router) -> tuple:
        """auth(http.StripPrefix("/api", mux)) → (mux, [auth], /api)"""
        names, prefix = [], ""
        while r.inner is not None:
            names, prefix, r = names + r.inner[1], prefix + r.inner[2], r.inner[0]
        return r, names, prefix

    def mount(self, r: Router, prefix: str = "", over: Router | None = None, names: list = ()) -> None:
        """다른 라우터의 어느 주소 아래에 달거나(over), 서버에 바로 건다"""
        r, wraps, stripped = self.bare(r)
        if over is None or r.chain()[-1] is not over.chain()[-1]:
            r.chain()[-1].mounts.append((prefix + stripped, [*names, *wraps], over, self.now(over) if over else []))

    def give(self, r: Router) -> None:
        r, wraps, _p = self.bare(r)
        self.gives.append((self.fn["id"], r, wraps))

    def hand(self, slot, r: Router, **to) -> None:
        r = self.bare(r)[0]
        self.hands.append(({"slot": slot, "line": to.pop("line", 0), **to}, r, self.now(r), self.fn["id"]))

    def placed(self, names: list, p: str, r: Router, end: str | None = None) -> list:
        """주소를 다 고르기 전에 도는 것에 그때까지 정해진 주소를 적는다. p: r 의 맨 위가 놓인 주소, end: r 에 다른 라우터를 달았으면 그 주소"""
        line, out = r.chain(), []
        for n in names:
            if isinstance(n, Used) and n.at is None and n.on in line:
                low = n.on if not n.on.inline else next((x for x in reversed(line[:line.index(n.on)]) if not x.inline), None)          # 이어 붙인 묶음에 건 것은 그 아래 라우터가 주소를 고르기 전에 돈다
                n = Used(n, n.on, p + low.prefix if low is not None else end)
            out.append(n)
        return out

    def outside(self, names: list, p: str) -> list:
        """라우터째 감싼 것: 안쪽 라우터가 주소를 고르기 전에 돈다"""
        return names

    def late(self, r: Router) -> list:
        """적은 순서와 상관없이 걸리는 것"""
        return []

    def now(self, r: Router) -> list:
        """지금까지 걸려 있는 것"""
        return r.now()

    # ------------------------------------------------------------ 마무리
    def ways(self, r: Router, depth: int = 0) -> list:
        """맨 위 라우터에 이르는 길마다 (앞 주소, 걸린 것, 맨 위가 온 곳)"""
        top = r.chain()[-1]
        out: dict = {}
        for prefix, names, over, now in top.mounts if depth < 5 else ():
            for p, ms, root in self.ways(over, depth + 1) if over else [("", [], None)]:
                to = p + (over.prefix if over else "") + prefix
                got = (ms + (self.placed(self.late(over) + now, p, over, to) if over else []) + self.outside(names, to), root if over else top.root)
                p = to
                if p not in out or not over and len(got[0]) < len(out[p][0]):          # 같은 서버를 두 곳에 열었으면 덜 막힌 쪽을 본다
                    out[p] = got
        return [(p, ms, root) for p, (ms, root) in out.items()] or [("", [], top.root)]

    def finish(self) -> None:
        ex = self.ex
        for rec, r, now, own in self.made:
            path = rec["path"]
            for n, (p, ms, root) in enumerate(self.ways(r)):
                one, names = rec if n == 0 else {k: x for k, x in rec.items() if k != "early"}, ms + self.placed(self.late(r) + now, p, r) + own
                if seen := early(names):
                    one["early"] = seen
                one.update(path=(p + r.prefix + path) or "/", middlewares=_once(names), root=root)          # 로그인 확인은 맨 안쪽, 곧 맨 뒤에 걸린다: 잘라 내지 않는다
                if n:
                    ex.routes.append(one)
        for to, r, now, at in self.hands:
            for p, ms, root in self.ways(r):
                names = ms + self.placed(self.late(r) + now, p, r)
                ex._mount(kind="hand", **to, prefix=p + r.prefix, middlewares=_once(names), root=root, at=at, **({"early": seen} if (seen := early(names)) else {}))
        for at, r, wraps in self.gives:
            for p, ms, root in self.ways(r):
                ex._mount(kind="gives", at=at, own=r.root, prefix=p + r.prefix, middlewares=_once(ms + self.late(r) + self.now(r)), outer=wraps, root=root)
        for r in {id(x): x for x in self.seen.values() if x is not None}.values():
            if r.root and r.root[0] == "call" and r.over is None and (r.mounts or self.late(r)):         # r.Mount("/admin", web.Admin()): 그 함수가 만든 라우터를 여기에 단다
                for p, ms, root in self.ways(r):
                    ex._mount(kind="hand", slot="ret", cid=r.root[1], line=0, prefix=p, middlewares=_once(ms + self.late(r)), root=root if root != r.root else None, at=r.root[2])
        for fid, names in self.scope.items():
            for key, r in names.items():
                if key[0] == "." and (r.root or [""])[0] != "field" or key[0] == "." and r.mws:
                    _e, cls, field = key.split(".")
                    ex._mount(kind="held", cls=cls, field=field, at=fid, prefix=r.prefix, middlewares=_once(self.late(r) + self.now(r)), root=r.root if r.root and r.root[0] != "field" else None)
