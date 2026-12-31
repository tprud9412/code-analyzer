"""확인하기 전에 나가는 답: 잠깐 저장해 둔 것을 번호만으로 꺼내 그대로 돌려준다.

  const hit = await redis.get(`plan:${req.params.id}`);
  if (hit) return res.json(JSON.parse(hit));                    주인이 한 번 본 것이 남에게도 나간다
  const plan = await …; if (plan.ownerId !== req.user.id) return res.sendStatus(403);

  summary = cache.get(f"plan-progress:{pk}")
  if summary is None: plan = self.get_object(); …               꺼낸 것이 없을 때만 확인한다
  return Response(summary)

  Cache::remember("plan.$id", 60, function () use ($id) { …; $this->authorize('view', $plan); return $plan; })

꺼내는 열쇠에 로그인한 사람이 들어 있거나 꺼내기 전에 확인했으면 괜찮다. 확인하는 줄이 아예 없는 기능은 여기서 말하지 않는다: 그것은 인가 후보가 말한다."""
from __future__ import annotations

from .anon import _CALL, _IF, _MEMBER, _NAME
from .keys import _words
from .whose import ME, _leafs

_SHELF = frozenset(("cache", "caches", "cached", "cacher", "redis", "memcache", "memcached", "valkey", "kv", "lru"))
_TAKES = frozenset(("get", "getitem", "getasync", "getstring", "getstringasync", "stringget", "stringgetasync", "hget", "hgetall", "getjson", "getvalue", "trygetvalue", "peek", "fetch", "read", "getifpresent"))
_FILLS = frozenset(("remember", "rememberforever", "sear", "flexible", "fetch", "get_or_set", "getorset", "getorcreate", "getorcreateasync", "getoradd", "getoraddasync", "wrap", "getorload", "computeifabsent"))
_WIRE = frozenset(("w", "rw", "res", "resp", "response", "reply", "rep"))          # 답을 받아 적는 것의 이름
_OUT = frozenset(("write", "writestring", "data", "blob", "jsonblob", "html", "purejson", "xml", "yaml"))
_GONE = ("== null", "=== null", "is none", "== nil", "=== undefined", "== undefined", ".nil?", "is null", "== none", "== redis.nil")
_THERE = ("!= null", "!== null", "is not none", "!= nil", "!== undefined", "!= undefined", "is not null", "!= none")


def early(la, fid: str, rows: list, ids: set) -> list:
    """rows: 이 기능에서 주인을 확인하는 줄들 [(파일, 줄)], ids: 요청이 보낸 번호들 → 그 확인을 지나지 않고 저장해 둔 것이 나가는 자리들"""
    g, out = la.g, []
    for f, view in list(la.keys.eyes.items()) if rows and ids else ():
        if not any(_shelf(c["recv"] or "", c["name"]) for c in g._calls_by_caller.get(f, ())) or view.body is None:
            continue
        at, b = _where(la, g.funcs[f], rows), view.body
        for c in [c for c in b.calls if c.nodes and _shelf(c.recv, c.name)] if at else ():
            told = [v for n in c.nodes[:2] if isinstance(v := view.of(n), frozenset)]
            if any(ME in v for v in told) or not any(ids & v for v in told) or not _skips(view, b, c, at):
                continue
            fn = view.fn
            out.append({"repo": fn["repo"], "file": fn["file"], "line": c.line, "code": " ".join(b.t(c.node).split())[:200], "top": 0, "end": 0, "past": True,
                        "why": f"확인하기 전에, 저장해 둔 것({c.recv.split('.')[-1][:40]}.{c.name})을 {', '.join(sorted(set().union(*told) & ids))} 만으로 꺼내 그대로 돌려준다. 주인이 한 번 본 뒤에는 남도 같은 것을 받는다"})
    return out


def _shelf(recv: str, name: str) -> bool:
    return name.rpartition(".")[2].lower() in _TAKES | _FILLS and bool(_SHELF & set(_words(recv[-80:])))


def _where(la, fn: dict, rows: list) -> list:
    """확인하는 줄들이 이 함수의 어디에서 도는가. 이 함수에서 닿지 않는 확인이 있으면 빈 목록: 돌려받은 쪽이 다시 본다"""
    at, left = set(), set(rows)
    for rf, d, path in la.reach(fn["id"]):
        f = la.g.funcs[rf]
        got = {(file, no) for file, no in left if file == f["file"] and f["line"] <= no <= (f.get("end_line") or f["line"])}
        at |= {no for _file, no in got} if not d else {path[0].get("line") or 0} if got else set()
        left -= got
    return sorted(at) if not left and 0 not in at else []


def _skips(view, b, c, at: list) -> bool:
    """꺼낸 것이 at 의 줄들을 지나지 않고 나가는가"""
    a, z = c.node.start_point[0] + 1, c.node.end_point[0] + 1
    if c.name.lower() in _FILLS and all(a <= no <= z for no in at) and z > a:          # 없을 때만 도는 콜백 안에서 확인한다
        return True
    names = _held(b, c)
    outs = [n for n in (*b.rets, *(x.node for x in b.calls if view._reply(x) or _sends(x))) if any(b.t(x).lstrip("$@") in names for x in _leafs(n) if x.type in _NAME)] if names else []
    for n in outs:
        no = n.start_point[0] + 1
        if no > z and _state(b, n, names) is not False and all(x > no or _state(b, spot, names) is False for x in at for spot in [_at(b, x)]):
            return True
    return False


def _sends(x) -> bool:
    """꺼낸 것을 답으로 내보내는 다른 적는 법: c.Data(200, "application/json", raw) · w.Write(raw) · writeJSON(w, 200, raw)"""
    return x.name.lower() in _OUT and x.recv.lower() in _WIRE | {"c", "ctx"} or bool(x.args) and x.args[0].strip() in _WIRE


def _held(b, c) -> set:
    """꺼낸 것을 담은 이름들. 풀어서 다시 담은 것까지: const plan = JSON.parse(hit)"""
    top = c.node
    while top.parent is not None and (top.parent.type in _CALL or top.parent.type in _MEMBER or top.parent.type in ("await_expression", "await", "parenthesized_expression", "as_expression", "expression_list")):
        top = top.parent
    out = {w for p in b.puts if not p.pair and p.val is not None and p.val.start_byte <= c.node.start_byte and c.node.end_byte <= p.val.end_byte <= top.end_byte for w in _plain(p.to)}
    if c.name.lower() == "trygetvalue" and len(c.args) > 1:  # C#: TryGetValue(key, out var order)
        out.add(c.args[-1].split()[-1])
    for _ in range(2):
        out |= {w for p in b.puts if not p.pair and p.val is not None and p.val.end_byte - p.val.start_byte < 400 and any(b.t(x).lstrip("$@") in out for x in _leafs(p.val) if x.type in _NAME) for w in _plain(p.to)}
    return out


def _plain(to: str) -> list:
    return [w for x in to.split(",") if (w := x.strip().lstrip("$@")).isidentifier() and w != "_"]


def _at(b, no: int):
    """그 줄에서 시작하는 가장 바깥의 마디"""
    n = b.node
    while n is not None and n.start_point[0] + 1 != no:
        n = next((k for k in n.named_children if k.start_point[0] < no <= k.end_point[0] + 1), None)
    return n


def _state(b, n, names: set) -> bool | None:
    """그 자리에 이르렀으면 꺼낸 것이 있는가(True) 없는가(False). 가리지 않으면 None"""
    for x in b.needs(n) if n is not None else ():
        low = " ".join(x.text.lower().split())
        who = {b.t(k).lstrip("$@") for k in _leafs(x.node) if k.type in _NAME} & names if x.node is not None else set()
        if not who:
            continue
        failed = all(w.lower().endswith("err") for w in who)          # Go: if err != nil 이면 꺼내지 못한 것이다
        if any(w in low for w in _GONE):
            return x.want if failed else not x.want
        if any(w in low for w in _THERE):
            return not x.want if failed else x.want
        if low.strip("()$@ !").replace("_", "a").replace(".", "a").replace("?", "").isalnum():
            return x.want
    return None
