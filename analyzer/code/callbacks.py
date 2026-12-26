"""직접 만든 함수에 넘긴 콜백이 받는 값은 어디서 왔는가.

  function readBody(req, cb) { … req.on("end", () => cb(b)) }        readBody(req, (body) => exec(body))    body 는 readBody 안에서 cb( … ) 에 적은 b 다
  func with(c string, f func(string)) { f(c) }                       with(q, run)                           run 을 부르는 곳은 f(c) 이고, 그 c 는 이 줄에서 넘긴 q 다

콜백을 받는 함수 하나를 여러 곳이 쓴다. 호출 그래프에 넣으면 서로의 콜백과 값이 섞이므로, 추적기만 쓰고 어느 줄에서 넘긴 콜백인지(only)를 들고 다닌다.
람다 본문을 바깥 함수에 함께 적는 언어(자바 · 코틀린 · 파이썬 · 스위프트)는 람다가 받는 이름을 만났을 때 into 로 묻는다.
"""
from __future__ import annotations

from collections import defaultdict

from .fnvars import BY, JOINS

_NOT = frozenset(("inline", "output", "shell", "new", "include", "assign"))
_JS = frozenset(("javascript", "typescript", "tsx"))
_DEEP, _MANY = 3, 400


def named(text: str, lang: str) -> tuple | None:
    """이름으로 넘긴 함수 → (이름, 받는 쪽): run · this.run · go.bind(this) · this::run · 'run' · [$this, 'run'] · &method(:run)"""
    t = text.strip()
    if len(t) > 120:
        return None
    if lang == "php":
        if t[:1] == "[" and t[-1:] == "]" and t.count(",") == 1:
            who, name = (x.strip() for x in t[1:-1].split(","))
            return (name.strip("'\""), who.removesuffix("::class").rsplit("\\", 1)[-1]) if name.strip("'\"").isidentifier() else None
        if t[:1] in ("'", '"'):
            cls, _, name = t.strip("'\"").rpartition("::")
            return (name, cls.rsplit("\\", 1)[-1]) if name.isidentifier() else None
        if not t.endswith("(...)"):
            return None
        t = t[:-5]
    elif lang == "ruby":
        t = t.replace(" ", "").lstrip("&")
        return (t[8:-1], "") if t.startswith("method(:") and t[8:-1].isidentifier() else None
    elif lang in ("java", "kotlin"):
        if "::" not in t:
            return None
    elif lang in _JS and ".bind(" in t:
        t = t.partition(".bind(")[0]
    recv, _, name = t.replace("->", ".").replace("::", ".").replace("?.", ".").rpartition(".")
    return (name, recv.replace("self", "this", 1) if recv == "self" else recv) if name.isidentifier() and all(c.isalnum() or c in "_$." for c in recv) else None


class Handed:
    def __init__(self, g, up):
        self.g, self.up, self.to, self.lams = g, up, None, None

    # ------------------------------------------------------------------ 묻는 것
    def callers(self, fid: str) -> list:
        """이 함수(콜백)를 실제로 부르는 줄들. 호출 그래프의 간선과 같은 꼴이고, only 는 거슬러 올라갈 때 지나야 하는 호출들"""
        if self.to is None:
            self._build()
        return self.to.get(fid, ())

    def into(self, fn: dict, name: str, line) -> list:
        """람다가 받는 이름에 담기는 값 [(부르는 호출의 번호, 건너뛸 인자 수, 자리, 지나야 하는 호출들)]"""
        if self.to is None:
            self._build()
        out = []
        for a, z, names, k, skip, only in self.lams.get(fn["id"], ()) if line is not None else ():
            if a <= line <= z:
                out += [(k, skip, at, only) for at, ns in enumerate(names) if name in ns]
        return out

    # ------------------------------------------------------------------ 만드는 것
    def _slot(self, c: dict) -> tuple | None:
        """받은 콜백을 부르는 호출인가 → (콜백을 받은 함수, 몇째 인자, 건너뛸 인자 수)"""
        name, recv, skip = c["name"], c["recv"], 0
        fn = self.g.funcs.get(c["caller"])
        if fn is None or c["kind"] in _NOT:
            return None
        lang = fn["lang"]
        if lang == "php" and name in ("call_user_func", "call_user_func_array") and c["args"]:
            var, skip = c["args"][0]["text"].lstrip("$"), 1
        elif not recv:
            var = name.lstrip("$")
        elif lang == "java":
            var = recv if name not in JOINS else ""
        elif name in BY.get(lang, ()):
            var = recv.rstrip("?!").lstrip("$")
        elif lang in _JS and name in ("call", "apply"):
            var, skip = recv.rstrip("?!."), 1
        else:
            return None
        if not var.isidentifier():
            return None
        for _ in range(5):
            if lang == "ruby" and var == "yield" and not recv and fn["kind"] != "anon":
                return fn, "yield", 0
            if var in fn["params"]:
                return fn, fn["params"].index(var), skip
            if fn["kind"] != "anon" or var in fn["assigns"] or (fn := self.up(fn)) is None:
                return None
        return None

    @staticmethod
    def _arg(call: dict, fn: dict, at) -> dict | None:
        args = call["args"]
        if fn["lang"] == "ruby" and (at == "yield" or at == len(fn["params"]) - 1) and (block := next((a for a in args if a.get("name") == "&block"), None)) is not None:
            return block
        if at == "yield":
            return None
        name = fn["params"][at]
        got = next((a for a in args if a.get("name") == name), None)
        return got if got is not None else args[at] if at < len(args) and not args[at].get("name") else None

    def _build(self) -> None:
        g = self.g
        self.to, self.lams = defaultdict(list), defaultdict(list)
        todo, seen = [], set()
        for i, c in enumerate(g.calls):
            if (got := self._slot(c)) is not None:
                todo.append((got[0], got[1], i, got[2], ()))
        while todo:
            fn, at, k, skip, chain = todo.pop()
            if (fn["id"], at, k, chain) in seen or len(chain) >= _DEEP:
                continue
            seen.add((fn["id"], at, k, chain))
            for e in g.rev.get(fn["id"], ())[:_MANY]:
                i = e.get("call_idx")
                if e["type"] != "call" or not isinstance(i, int) or g.calls[i]["kind"] in _NOT:
                    continue
                call, who = g.calls[i], g.funcs.get(e["src"])
                if who is None or (arg := self._arg(call, fn, at)) is None:
                    continue
                only = (*chain, i)
                if arg.get("fn"):
                    self._add(arg["fn"], k, skip, only)
                elif arg.get("lam"):
                    a, z, names = arg["lam"]
                    self.lams[who["id"]].append((a, z, names, k, skip, only))
                elif (said := arg["text"].lstrip("$&")).isidentifier() and (up := self._param_of(who, said)) is not None:          # 받은 콜백을 그대로 넘긴다
                    todo.append((up[0], up[1], k, skip, only))
                elif (to := named(arg["text"], who["lang"])) is not None and (who["repo"], to[0]) in g.by_name and not (not to[1] and to[0] in who["assigns"]):
                    for dst in self._find(who, call, *to):
                        self._add(dst, k, skip, only)

    def _param_of(self, fn: dict, name: str) -> tuple | None:
        for _ in range(4):
            if name in fn["params"]:
                return fn, fn["params"].index(name)
            if fn["kind"] != "anon" or name in fn["assigns"] or (fn := self.up(fn)) is None:
                return None
        return None

    def _find(self, who: dict, call: dict, name: str, recv: str) -> list:
        """이 자리에서 그 이름을 불렀다면 어느 함수인가"""
        g = self.g
        g.calls.append({"caller": who["id"], "name": name, "recv": recv, "args": [], "line": call["line"], "code": "", "kind": "call", "cid": ""})
        try:
            got = g.resolver._resolve(len(g.calls) - 1)
        finally:
            g.calls.pop()
        return got[0][:1] if len(got[0]) == 1 and got[1] in ("high", "medium") else []

    def _add(self, dst: str, k: int, skip: int, only: tuple) -> None:
        c = self.g.calls[k]
        src = self.g.funcs[c["caller"]]
        if dst in self.g.funcs and dst != src["id"]:
            self.to[dst].append({"type": "call", "src": src["id"], "dst": dst, "call_idx": k, "repo": src["repo"], "file": src["file"], "line": c["line"], "code": c["code"], "confidence": "high",
                                 "reason": "받은 콜백을 부르는 줄", "how": "handed", "only": only, "skip": skip})
