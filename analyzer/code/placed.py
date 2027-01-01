"""앞 함수가 로그인은 보지 않고 보낸 번호로 찾아 요청에 담아 둔 사람

  const load = async (req, res, next) => { req.user = await User.findById(req.params.id); next(); };
  app.delete('/users/:id', load, (req, res) => { if (!req.user) return res.status(404).end(); … });

뒤에서 req.user 가 있는지 보는 것은 그 번호의 회원이 있는지 보는 것이지 로그인했는지 보는 것이 아니다.
로그인 · 토큰 · 세션에 관한 말이 한마디라도 있거나, 요청을 모르는 함수에 통째로 넘기면 아무 말도 하지 않는다.
"""
from __future__ import annotations

from .anon import who

_SENT = ("req.params", "req.query", "req.body", "request.params", "request.query", "request.body", "ctx.params", "ctx.query", "ctx.request.body",
         ".param(", ".query(", ".pathvalue(", "mux.vars(", "chi.urlparam(", ".formvalue(", ".postform(")
_LOGIN = ("auth", "token", "session", "jwt", "cookie", "bearer", "login", "logged", "claim", "passport", "principal", "current", "identity", "header", "401", "apikey", "api_key", "verif", "secret", "sso", "signed")
_ROOTS = ("req", "request", "ctx", "ctx.state", "context", "res.locals", "response.locals", "event.locals")
_PUTS = ("Set", "Locals")


def last(key: str) -> str:
    """담아 둔 이름: "user" · consts.KeyUser → user · KeyUser"""
    return key.strip().strip("\"'`").rpartition(".")[2]


def _within(g, f: dict) -> list:
    """이 함수와 그 안에 적은 함수들"""
    end = f.get("end_line") or f["line"]
    return [f, *(x for x in g.funcs_in_file(f["repo"], f["file"]) if x["kind"] != "file" and x["id"] != f["id"] and f["line"] <= x["line"] and (x.get("end_line") or x["line"]) <= end)]


def _blind(ps, fs: list, depth: int = 2) -> bool:
    """로그인에 관한 말이 한마디도 없는가. 부르는 함수까지 본다"""
    g = ps.g
    for f in fs:
        if any(w in (g._fn_src(f) or "").lower() for w in _LOGIN):
            return False
        to = ps._calls(f)
        known = {"next", *(x["name"] for x in to)}
        if any(c["name"].rpartition(".")[2] not in known and a["text"].strip() in (f.get("params") or ())[:1] for c in g._calls_by_caller.get(f["id"], ()) for a in c["args"]):          # whoIs(req): 무엇을 보는지 모른다
            return False
        more = [x for x in to if all(x["id"] != y["id"] for y in fs)]
        if more and (not depth or not _blind(ps, more, depth - 1)):
            return False
    return True


def _of(ps, f: dict) -> frozenset:
    g, out = ps.g, set()
    fs = _within(g, f)
    for x in fs:
        for k in x.get("assigns") or {}:
            root, dot, name = k.rpartition(".")
            if dot and root in _ROOTS and who(name):
                out |= {k, *(f"{r}.{name}" for r in ("req", "request") if root in ("req", "request"))}
        if x["lang"] == "go":
            out |= {"§담은." + last(c["args"][0]["text"]) for c in g._calls_by_caller.get(x["id"], ()) if c["name"] in _PUTS and len(c["args"]) == 2 and who(last(c["args"][0]["text"]))}
    return frozenset(out) if out and any(w in (g._fn_src(f) or "").lower() for w in _SENT) and _blind(ps, fs) else frozenset()


def placed(ps, e: dict) -> frozenset:
    """이 주소 앞에 선 함수들이 그렇게 채워 둔 자리: req.user · §담은.user"""
    out = frozenset()
    for m, file in e.get("mws") or ():
        for f in ps.defs(e["repo"], file, str(m))[:2]:
            if f["id"] not in ps.plants:
                ps.plants[f["id"]] = _of(ps, f)
            out |= ps.plants[f["id"]]
    return out
