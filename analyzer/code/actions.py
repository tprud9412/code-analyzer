"""컨트롤러 안에 '어느 기능에 거는가' 를 적어 둔 검사.

  $this->middleware('auth')->except(['show'])  ·  $this->middleware('auth', ['only' => ['store']])      Laravel 생성자
  public static function middleware() { return [new Middleware('auth', except: ['show'])]; }            Laravel 11 (HasMiddleware)
  public function behaviors() { return ['access' => ['class' => AccessControl::class, 'only' => […], 'rules' => […]]]; }   Yii2
  def get_permissions(self): return [AllowAny()] if self.action == 'list' else [IsAuthenticated()]     Django REST framework
  method_decorators = {'post': [login_required]}                                                      Flask-RESTful

목록에서 빠진 기능에는 검사가 돌지 않는다. 컨트롤러에 auth 라고 적혀 있다는 것만 보고 로그인이 필요하다고 하면 바로 그 기능을 놓친다."""
from __future__ import annotations

import ast
import textwrap

from . import pathrules as PR


def _strs(text: str) -> list:
    return [x for x in text.replace('"', "'").split("'")[1::2] if x]


def _body(text: str) -> str:
    """함수 글에서 주석만 있는 줄을 뺀 것"""
    return "\n".join(ln for ln in text.split("\n") if not ln.lstrip().startswith(("//", "#", "*", "/*")))


def _after(text: str, i: int) -> list:
    """닫는 괄호 뒤로 이어 부른 것들: ->except(['show'])->only('x') → [('except', "['show']"), …]"""
    out = []
    while True:
        rest = text[i:].lstrip()
        if not rest.startswith("->"):
            return out
        i = len(text) - len(rest) + 2
        j = text.find("(", i)
        name = text[i:j].strip() if j > 0 else ""
        if not name.isidentifier():
            return out
        z = PR.close(text, j)
        out.append((name, text[j + 1:z]))
        i = z + 1


def _named(args: list, key: str) -> list:
    """except: ['show'] · ['except' => ['show']]"""
    for a in args:
        if a.startswith(key) and a[len(key):].lstrip()[:1] == ":":
            return _strs(a)
    return next((x for a in args if a[:1] == "[" and (x := PR.texts_of(a, key))), [])


class Actions:
    def __init__(self, g):
        self.g, self._mw, self._yii = g, {}, {}

    def _src(self, c: dict, name: str):
        for mid in self.g.methods.get((c["repo"], c["name"], name), []):
            f = self.g.funcs.get(mid)
            if f and f["file"] == c["file"]:
                yield f, _body(self.g._fn_src(f) or "")

    # ------------------------------------------------------------ Laravel
    def middlewares(self, c: dict) -> list:
        """이 클래스가 스스로 거는 미들웨어 [(이름 글, only, except, 함수, 줄, 글)]"""
        k = (c["repo"], c["file"], c["name"])
        if k in self._mw:
            return self._mw[k]
        out = self._mw[k] = []
        for f, src in self._src(c, "__construct"):
            i = 0
            while (i := src.find("$this->middleware(", i)) >= 0:
                j = i + len("$this->middleware")
                z = PR.close(src, j)
                args, tail = PR.split(src[j + 1:z]), _after(src, z + 1)
                more = {n: _strs(a) for n, a in tail if n in ("only", "except")}
                if args:                                     # middleware(function ($request, $next) { … }) 는 본문을 본다
                    args[0] = f"func@{self._line(f, src[i:z].split(chr(10))[0])}" if args[0].startswith(("function", "fn", "static f")) else args[0]
                    out.append((args[0], more.get("only") or _named(args[1:], "only"), more.get("except") or _named(args[1:], "except"), f, self._line(f, src[i:z].split("\n")[0]), " ".join(src[i:z + 1].split())))
                i = z
        for f, src in self._src(c, "middleware"):
            i = src.find("[", max(src.find("return"), 0))
            for one in PR.split(src[i + 1:PR.close(src, i)]) if i >= 0 else ():
                j = one.find("Middleware(")
                args = PR.split(one[j + 11:PR.close(one, j + 10)]) if j >= 0 else [one]
                tail = {n: _strs(a) for n, a in _after(one, one.rfind(")->") + 1) if n in ("only", "except")} if ")->" in one else {}
                if args:
                    out.append((args[0].removeprefix("middleware:").strip(), tail.get("only") or _named(args[1:], "only"), tail.get("except") or _named(args[1:], "except"), f, self._line(f, one.split("\n")[0]), " ".join(one.split())))
        return out

    def _line(self, f: dict, text: str) -> int:
        lines = self.g._file_lines(f["repo"], f["file"]) or []
        t = text.strip()
        return next((n for n in range(f["line"], f["end_line"] + 1) if t and t in lines[n - 1]), f["line"])

    # ------------------------------------------------------------ Yii2
    def yii(self, c: dict):
        """behaviors() 의 AccessControl → {only, except, rules: [(허락, 기능들, 역할들)], fn, line} · 없으면 None"""
        k = (c["repo"], c["file"], c["name"])
        if k not in self._yii:
            self._yii[k] = next((x for f, src in self._src(c, "behaviors") if (x := self._access(f, src))), None)
        return self._yii[k]

    def _access(self, f: dict, src: str):
        i = max(src.find("AccessControl::class"), src.find("filters\\AccessControl"))
        a = src.rfind("[", 0, i) if i >= 0 else -1
        if a < 0:
            return None
        one = src[a:PR.close(src, a) + 1]
        i = max(one.find("'rules'"), one.find('"rules"'))
        i = one.find("[", i) if i >= 0 else -1
        rules = []
        for r in PR.split(one[i + 1:PR.close(one, i)]) if i >= 0 else ():
            top = [x.partition("=>") for x in PR.split(r[1:-1])] if r[:1] == "[" else []
            allow = next(("true" in v.lower() for n, _, v in top if n.strip().strip("'\"") == "allow"), None)
            if allow is None:
                return None                                  # 규칙을 다른 곳에서 만든다: 알 수 없다
            keys = {n.strip().strip("'\"") for n, _, v in top}
            rules.append((allow, PR.texts_of(r, "actions"), PR.texts_of(r, "roles"), bool(keys - {"allow", "actions", "roles", "verbs", "denyCallback"})))
        head = one[:one.find("'rules'")] if "'rules'" in one else one
        return {"only": PR.texts_of(head, "only"), "except": PR.texts_of(head, "except"), "rules": rules, "fn": f, "line": self._line(f, src[max(src.rfind("\n", 0, src.find("AccessControl")), 0):].strip().split("\n")[0])}


    # ------------------------------------------------------------ Django REST framework
    def permissions(self, chain: list, fn: dict, e: dict):
        """get_permissions() 를 이 기능으로 돌려 나온 권한 이름들 → (이름들 · 모르면 None, 함수, 열어 두는 것이 적혀 있는가). 직접 적지 않았으면 None"""
        for c in chain:
            f = next((f for f, _s in self._src(c, "get_permissions")), None)
            if f is None:
                continue
            src, m = self.g._fn_src(f) or "", (e.get("method") or "").split(",")[0]
            act = fn["name"] if fn["name"].isidentifier() else {"GET": "retrieve", "PUT": "update", "PATCH": "partial_update", "DELETE": "destroy", "POST": "create"}.get(m, "")
            if act == "retrieve" and not fn["name"].isidentifier() and not (e.get("path") or "").rstrip("/").endswith(("}", ">")):
                act = "list"
            try:
                tree = next(n for n in ast.walk(ast.parse(textwrap.dedent(src))) if isinstance(n, ast.FunctionDef))
                got = _Perms(chain, act, m).run(tree)
            except (SyntaxError, StopIteration, RecursionError, ValueError):
                got = None
            return got, f, "AllowAny" in src or "[]" in src or any("AllowAny" in str(v) for x in chain for v in (x.get("attrs") or {}).values())
        return None

    def objects(self, chain: list, acts: tuple, method: str = "") -> set | None:
        """이 기능에서 get_permissions() 가 돌려주는 권한 클래스의 이름들. 여러 기능이면 모두에게 돌려주는 것만. 적지 않았거나 읽어 낼 수 없으면 None"""
        f = next((f for c in chain for f, _s in self._src(c, "get_permissions")), None)
        try:
            tree = next(n for n in ast.walk(ast.parse(textwrap.dedent(self.g._fn_src(f) or ""))) if isinstance(n, ast.FunctionDef)) if f else None
            got = [_Perms(chain, a, method, True).run(tree) for a in acts] if tree else []
        except (SyntaxError, StopIteration, RecursionError, ValueError, _Missing):
            return None
        return set.intersection(*map(set, got)) if got and None not in got else None

    def idle(self, chain: list, fn: dict, hooks: list) -> frozenset:
        """이 기능에서는 지나가지 않는 줄들 {(파일, 줄)}. def get_queryset(self): … if self.action in ("list", "retrieve"): boats = boats.filter(owner=self.request.user)"""
        acts = tuple(fn.get("acts") or ()) or (fn["name"],)
        verb = fn["name"].upper() if fn["name"] in self.g._VIEW_VERBS else ""
        out = set()
        for f in hooks:
            src = self.g._fn_src(f) or ""
            if "self.action" not in src and "self.request.method" not in src:
                continue
            try:
                tree = next(n for n in ast.walk(ast.parse(textwrap.dedent(src))) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
                for a in acts:
                    p = _Perms(chain, a if not verb else "", verb or _VERB_OF.get(a, ""), True)
                    p.walk(tree.body)
                    out |= {(f["file"], f["line"] - tree.lineno + n) for n in p.idle}
            except (SyntaxError, StopIteration, RecursionError, ValueError, _Missing):
                continue
        return frozenset(out)

    @staticmethod
    def per_method(text: str) -> set | None:
        """{'post': [login_required]} → {'post'}. 목록이면 None (모든 기능에 건다)"""
        try:
            d = ast.parse(text.strip(), mode="eval").body
        except (SyntaxError, ValueError):
            return None
        return {k.value for k in d.keys if isinstance(k, ast.Constant)} if isinstance(d, ast.Dict) else None


_VERB_OF = {"list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT", "partial_update": "PATCH", "destroy": "DELETE"}


class _Missing(Exception):
    """사전에 없는 이름을 찾았다 (KeyError)"""


class _Perms:
    """get_permissions() 를 읽어 돌린다. 클래스는 '@이름', 목록은 튜플, 모르는 값은 None"""

    def __init__(self, chain: list, action: str, method: str, bare: bool = False):
        self.attrs, self.env, self.action, self.method, self.bare = {}, {}, action or None, method or None, bare          # bare: 적지 않은 permission_classes 는 설정의 것이고 기록을 보지 않는다
        for c in reversed(chain):
            self.attrs.update(c.get("attrs") or {})
        self.idle = set()

    def walk(self, body: list) -> bool:
        """지나가지 않는 줄을 idle 에 적는다. 이 묶음이 반드시 떠나면 참"""
        for i, s in enumerate(body):
            gone = isinstance(s, (ast.Return, ast.Raise))
            if isinstance(s, ast.If):
                t = self.expr(s.test)
                if t is None:
                    gone = all([self.walk(s.body), self.walk(s.orelse)])
                    self.env.update({ast.unparse(x): None for n in ast.walk(s) if isinstance(n, ast.Assign) for x in n.targets})          # 어느 갈래로 왔는지 모른다
                else:
                    self._skip(s.orelse if t else s.body)
                    gone = self.walk(s.body if t else s.orelse)
            elif isinstance(s, ast.Assign) and len(s.targets) == 1:
                self.env[ast.unparse(s.targets[0])] = self.expr(s.value)
            elif isinstance(s, ast.With):
                gone = self.walk(s.body)
            if gone:
                self._skip(body[i + 1:])
                return True
        return False

    def _skip(self, body: list) -> None:
        self.idle |= {n for s in body for n in range(s.lineno, (s.end_lineno or s.lineno) + 1)}

    def run(self, tree) -> list | None:
        r = self.block(tree.body)
        return [x[1:] for x in r[1]] if r and r[0] == "ret" and isinstance(r[1], tuple) and all(isinstance(x, str) and x[:1] == "@" for x in r[1]) else None

    def block(self, body: list):
        """('ret', 값) · ('?',) 모른다 · None 끝까지 왔다"""
        for s in body:
            if isinstance(s, ast.Return):
                return "ret", self.expr(s.value)
            if isinstance(s, ast.If):
                t = self.expr(s.test)
                if t is None:
                    a, b = self.block(s.body), self.block(s.orelse)
                    if a != b:
                        return ("?",)
                    r = a
                else:
                    r = self.block(s.body if t else s.orelse)
                if r:
                    return r
            elif isinstance(s, ast.Assign) and len(s.targets) == 1:
                self.env[ast.unparse(s.targets[0])] = self.expr(s.value)
            elif isinstance(s, ast.Try):
                try:
                    r = self.block(s.body)
                except _Missing:
                    r = self.block(s.handlers[0].body) if s.handlers else ("?",)
                if r:
                    return r
            elif any(isinstance(n, ast.Return) for n in ast.walk(s)):
                return ("?",)
        return None

    def expr(self, n):
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            return tuple(self.expr(x) for x in n.elts)
        if isinstance(n, ast.Dict):
            return {self.expr(k): v for k, v in zip(n.keys, n.values) if k is not None}
        if isinstance(n, (ast.Name, ast.Attribute)):
            return self.name(ast.unparse(n))
        if isinstance(n, ast.IfExp):
            t = self.expr(n.test)
            return None if t is None else self.expr(n.body if t else n.orelse)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            t = self.expr(n.operand)
            return None if t is None else not t
        if isinstance(n, ast.BoolOp):
            vs, stop = [self.expr(v) for v in n.values], isinstance(n.op, ast.Or)
            return stop if any(v is not None and bool(v) == stop for v in vs) else None if None in vs else not stop
        if isinstance(n, ast.BinOp):
            a, b = self.expr(n.left), self.expr(n.right)
            if isinstance(n.op, ast.Add) and isinstance(a, tuple) and isinstance(b, tuple):
                return a + b
            if isinstance(n.op, (ast.BitOr, ast.BitAnd)) and isinstance(a, str) and isinstance(b, str):       # IsOwner | AllowAny
                first, other = (a, b) if a == "@AllowAny" else (b, a)
                return first if isinstance(n.op, ast.BitOr) else other
            return None
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            return self.compare(n.ops[0], self.expr(n.left), self.expr(n.comparators[0]))
        if isinstance(n, ast.Subscript):
            return self.pick(self.expr(n.value), self.expr(n.slice))
        if isinstance(n, (ast.ListComp, ast.GeneratorExp)) and len(n.generators) == 1 and not n.generators[0].ifs and isinstance(n.elt, ast.Call) and \
                ast.unparse(n.elt.func) == ast.unparse(n.generators[0].target):
            return self.expr(n.generators[0].iter)           # [p() for p in 목록]
        if isinstance(n, ast.Call):
            return self.call(n)
        return None

    def name(self, s: str):
        if s in self.env:
            return self.env[s]
        if s in ("self.action", "self.request.method"):
            return self.action if s == "self.action" else self.method
        last = s.rpartition(".")[2]
        if last == "SAFE_METHODS":
            return "GET", "HEAD", "OPTIONS"
        if s.startswith("self."):
            text = self.attrs.get(last) if s.count(".") == 1 else None
            try:
                return self.expr(ast.parse(str(text).strip(), mode="eval").body) if text else None
            except (SyntaxError, ValueError):
                return None
        return "@" + last if last[:1].isupper() else None

    def compare(self, op, a, b):
        if a is None or b is None:
            return None
        if isinstance(op, (ast.Eq, ast.Is)):
            return a == b
        if isinstance(op, (ast.NotEq, ast.IsNot)):
            return a != b
        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(b, (tuple, dict, str)) and isinstance(a, str):
            return (a in b) == isinstance(op, ast.In)
        return None

    def pick(self, d, k):
        if not isinstance(d, dict) or not isinstance(k, str):
            return None
        if k not in d:
            raise _Missing
        return self.expr(d[k])

    def call(self, n):
        f = ast.unparse(n.func)
        if f.endswith(".get") and n.args and isinstance(d := self.expr(n.func.value), dict) and isinstance(k := self.expr(n.args[0]), str):
            return self.expr(d[k]) if k in d else self.expr(n.args[1]) if len(n.args) > 1 else None
        if f in ("super().get_permissions", "super(self.__class__, self).get_permissions"):
            return () if self.bare and "permission_classes" not in self.attrs else self.name("self.permission_classes")
        if f in ("list", "tuple") and len(n.args) == 1:
            return self.expr(n.args[0])
        got = self.expr(n.func) if isinstance(n.func, (ast.Name, ast.Attribute)) else None
        return got if isinstance(got, str) and got[:1] == "@" else None


def action_id(name: str) -> str:
    """actionUpdateTitle → update-title"""
    n = name.removeprefix("action").lstrip("_")
    return "".join(("-" if i and ch.isupper() else "") + ch.lower() for i, ch in enumerate(n))


def hits(names: list, act: str) -> bool:
    """'update-*' 처럼 적기도 한다"""
    return any(n == act or n.endswith("*") and act.startswith(n[:-1]) for n in names)
