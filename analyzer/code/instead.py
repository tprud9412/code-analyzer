"""로그인한 사람 대신 요청이 적어 보낸 것을 쓸 수도 있는 식.

  const owner = req.query.owner || req.user.id;                적어 보내면 그것이 주인이 된다
  let who = me.id; if (req.query.as) who = req.query.as;
  actingFor(req)                                               헤더에 적힌 사람을 돌려주는 도우미

이런 값으로 거르는 것은 확인이 아니다. 남의 번호를 적어 보내면 남의 것이 나온다.
관리자나 직원만 바꿔 적게 막아 두었으면(if (me.staff && …)) 그대로 로그인한 사람으로 본다."""
from __future__ import annotations

from .anon import _BINARY, _BLOCKS, _CALL, _CASE, _CATCH, _DEFINE, _IF, _LAMBDA, _LOOP, _NOT, _SWITCH
from .conds import Picks
from .keys import ROLE, _name, _words, kind
from .reqread import asked, chains

NO = frozenset()
_ELSE = frozenset(("||", "??", "or", "?:"))
_SPARE = frozenset(("get", "input", "query", "post", "header", "getordefault", "value", "orelse"))          # 없으면 쓸 값을 함께 적는 부르기: request.args.get("owner", current_user.id)
_INSTEAD = frozenset(("impersonate", "impersonated", "impersonation", "acting", "act", "behalf", "sudo", "switch", "masquerade", "delegate", "override", "as"))
_RIGHT = ROLE | {"support", "can", "allowed", "allow", "level", "scope", "scopes", "privileged", "internal", "operator"}
_ASKING = ("header", "query", "param", "cookie", "body", "input(", "form", ".get(", "args")


def stands(name: str, where: str) -> bool:
    """이 칸에 적어 보낸 것이 그대로 사람 자리에 들어가는가. 토큰과 앞단이 확인해서 넘기는 X-User-Id 는 아니다"""
    from .whose import proof
    return where not in ("cookie", "cookies", "session", "meta") and not proof(name) and (where not in ("header", "headers") or kind(name) != "who" or bool(_INSTEAD & set(_words(name))))


def _worth(g, fn: dict) -> bool:
    """요청에서 무엇을 꺼내고 갈래가 있는, 값을 돌려주는 짧은 함수인가"""
    outs = (fn.get("assigns") or {}).get("<return>") or ()
    if not outs or not fn.get("params") or not fn.get("has_body", True) or (fn.get("end_line") or 0) - fn["line"] > 40:
        return False
    low = (g._fn_src(fn) or "").lower()
    return any(w in low for w in _ASKING) and (len(outs) > 1 or any(w in low for w in ("||", "??", " or ", "?", "orelse", " if ")))


def _verdict(t: str) -> bool:
    """맞는지 틀린지나 역할을 돌려주는 식인가: req.user.role === 'ADMIN' · !!req.user · req.user.role"""
    if t.startswith(("!", "not ")) or t in ("true", "false", "True", "False") or any(w in t for w in ("==", "!=", ".equals(", ".includes(", ".contains(", " in ", ".some(", ".has(")):
        return True
    got = [m[-1][0] for r, m, _i in chains(t) if m]
    return bool(got) and kind(got[-1]) == "role"


def _paired(c) -> bool:
    """꺼내는 것과 없으면 쓸 값을 함께 적은 부르기인가: args.get("owner", me.id) · Optional.ofNullable(given).orElse(me.getId())"""
    return c.name.lower() in _SPARE and len(c.nodes) == (1 if c.name.lower() == "orelse" else 2)


def _spots(b) -> list:
    """이 함수에서 둘 가운데 하나를 고르는 식들 [(글, 마디)]"""
    got = b.__dict__.get("_eithers")
    if got is None:
        got, stack = [], [b.node]
        while stack:
            n = stack.pop()
            t = n.type
            if t in _DEFINE and n.id != b.node.id:
                continue
            stack += n.named_children
            if t in _BINARY and b.two(n)[1] in _ELSE or t == "elvis_expression" or t in _IF and ("ternary" in t or "conditional" in t):
                got.append((b.t(n), n))
            elif t in _CALL and (c := b.by.get(n.id)) is not None and _paired(c):
                got.append((b.t(n), n))
        b.__dict__["_eithers"] = got
    return got


def helper(k, f: dict, mine: set, up=None, call: dict | None = None) -> tuple:
    """도우미 하나를 읽는다 → Instead.outcome(). k: 읽는 쪽의 눈(Keys), mine: 로그인한 사람을 받은 인자들"""
    from .whose import View
    mine = mine | (k.la.stash.people(f["repo"]) - k.odd) if f["lang"] == "go" else set(mine)
    one, eye = View(k, f, {}, mine, up, call), k.eyes.get(f["id"])
    one.deep = up.deep + 1 if up is not None else 0
    was, front, pairs = (k.now, k.at, k.told), dict(k.front), dict(k.pairs)
    k.now, k.at, k.told, k.eyes[f["id"]] = {}, f, set(), one
    try:
        k._locals(f, one.fam, {}, {}, mine)
        return one.instead.outcome()
    finally:
        (k.now, k.at, k.told), k.front, k.pairs = was, front, pairs
        k.eyes.pop(f["id"], None)
        if eye is not None:
            k.eyes[f["id"]] = eye


class Instead:
    """함수 하나를 읽는 눈(whose.View)에 붙어서, 로그인한 사람 자리에 요청의 값이 들어갈 수 있는 데를 말해 준다"""

    def __init__(self, view):
        self.v, self.busy, self.said, self.vals, self._rows, self._ids = view, set(), {}, {}, None, NO
        self.loaned = {}                                     # 이름 → 그 자리에 들어갈 수 있는 요청의 이름들
        self.sure, self.won = set(), set()                   # 언제나 로그인한 사람을 돌려주는 도우미를 부르는 마디들 · 마지막에 로그인한 사람을 담는 이름들

    # ------------------------------------------------------------------ 글로 묻는다
    def rows(self) -> list:
        if self._rows is None:
            b = self.v.body
            self._rows = [*_spots(b), *self._helpers()] if b is not None else []
            self._ids = frozenset(n.id for _t, n in self._rows)
        return self._rows

    def _helpers(self) -> list:
        """요청에서 사람을 꺼내 줄 수도 있는 도우미를 부르는 자리들"""
        v, g, out = self.v, self.v.k.g, []
        for c in g._calls_by_caller.get(v.fn["id"], ()) if v.k.la is not None else ():
            if (f := self._callee(c)) is not None and (c["args"] and _worth(g, f) or self._tells(f)):
                out += [(v.body.t(n), n) for n in v.spot(c)[:1]]
        return out

    def _tells(self, f: dict) -> bool:
        """로그인한 사람을 꺼내 돌려주는 짧은 함수일 수 있는가. 맞는지 틀린지(isAdmin)나 역할을 돌려주는 것은 아니다"""
        k = self.v.k
        got = k.la.__dict__.setdefault("_tellers", {})
        if f["id"] not in got:
            outs = [(a.get("text") or "").strip() for a in (f.get("assigns") or {}).get("<return>") or ()]
            got[f["id"]] = bool(outs) and f.get("has_body", True) and (f.get("end_line") or 0) - f["line"] <= 15 and not any(map(_verdict, outs)) and bool(k.principal(k.g._fn_src(f) or ""))
        return got[f["id"]]

    def _callee(self, c: dict) -> dict | None:
        g, by = self.v.k.g, self.v.k.g.fwd_by_call(self.v.fn["id"])
        to = {e["dst"] for e in by.get(self.v.k.la.nos.of(c), ()) if e["type"] == "call" and e.get("confidence") != "low" and e["dst"] in g.funcs}
        return g.funcs[to.pop()] if len(to) == 1 else None

    def clean(self, text: str) -> str:
        """그런 식을 지운 글"""
        for t, n in self.rows():
            if t in text and self.at(n):
                text = text.replace(t, "_")
        return text

    def mine(self, text: str) -> bool:
        """언제나 로그인한 사람을 돌려주는 도우미를 부르는 글인가: supporting(req)"""
        return any(t in text and not self.at(n) and n.id in self.sure for t, n in self.rows())

    def names(self, text: str) -> frozenset:
        """이 글에서 로그인한 사람 자리에 들어갈 수 있는 요청의 이름들"""
        out = NO
        for t, n in self.rows():
            if t in text:
                out |= self.at(n)
        if self.loaned:
            out = out.union(*(self.loaned[r] for r, _m, _i in chains(text) if r in self.loaned))
        return out

    # ------------------------------------------------------------------ 마디로 묻는다
    def at(self, n) -> frozenset:
        self.rows()
        k = (n.id, len(self.v.mine))
        if n.id not in self._ids or n.id in self.busy:
            return NO
        if k not in self.said:
            self.busy.add(n.id)
            try:
                self.said[k] = self._helper(n) if n.type in _CALL and not _paired(self.v.body.by[n.id]) else self._either(n)
            finally:
                self.busy.discard(n.id)
        return self.said[k]

    def _of(self, n):
        """whose.View.of 와 같되 헤더에 적어 보낸 이름도 요청의 값으로 센다"""
        v = self.v
        was, v.loud = (v.vals, v.loud), True
        v.vals = self.vals.setdefault(len(v.mine), {})
        try:
            return v.of(n)
        finally:
            v.vals, v.loud = was

    def _either(self, n) -> frozenset:
        """둘 가운데 하나는 로그인한 사람이고 하나는 요청이 적어 보낸 것인가: given != null ? Long.valueOf(given) : me.getId()"""
        from .whose import FOUND, ME
        b, cond = self.v.body, None
        c = b.by.get(n.id) if n.type in _CALL else None
        if c is not None and c.name.lower() == "orelse":     # Optional.ofNullable(given).orElse(me.getId())
            inner = b.by.get(getattr(Picks._bare(b.run._parts(n)[1]), "id", None))
            arms = [inner.nodes[0] if inner is not None and len(inner.nodes) == 1 else None, c.nodes[0]]
            vals = [self._of(x) if x is not None else None for x in arms]
        elif c is not None:                                  # request.args.get("owner", current_user.id)
            root, mem, _i = (chains(b.t(n)) or [("", [], 0)])[0]
            path, where = asked(root, mem, b.fam) if mem else ([], "")
            arms, vals = [None, c.nodes[1]], [frozenset(path[-1:]) if path and stands(path[-1], where) else None, self._of(c.nodes[1])]
        else:
            if n.type in _IF:
                cond, yes, alts = b.split(n)
                arms = [yes, *alts[:1]]
            else:
                arms = [x for x in (b.two(n)[0], b.two(n)[2]) if x is not None]
            vals = [self._of(x) for x in arms if x is not None]
        if len(vals) != 2 or ME not in vals:
            return NO
        sent, who = next((x for x in vals if isinstance(x, frozenset)), NO), Picks._bare(arms[vals.index(ME)])
        if not sent or any(x[0] == FOUND for x in sent) or who.type in _BINARY or who.type in _NOT:
            return NO
        if (other := arms[1 - vals.index(ME)]) is not None and self._idle(other):          # req.user.id || req.body.member: 로그인했으면 쓰지 않는다
            return NO
        if cond is not None and not isinstance(self._of(cond), frozenset) or self.vouched(n):          # isAdmin ? req.query.owner : me
            return NO
        return sent

    def vouched(self, n) -> bool:
        """거기에 이르려면 역할이 맞아야 하는가: if v != "" && me.Staff { return v }"""
        return any(self._right(x.node) for x in self.v.body.needs(n))

    def _right(self, n) -> bool:
        from .whose import Row
        v, t = self.v, self.v.body.t(n)[:400]
        if isinstance(self._of(n), frozenset):
            return False
        if set(_words(t)) & _RIGHT:
            return True
        return v.me(t) and not Row(v.k.la, v.fn, v.mine, v.me)._void(n)          # 로그인했는지만 보는 것은 아니다

    def _logged(self, x, nm: str = "") -> bool | None:
        """로그인했을 때만 맞는 조건인가(참), 로그인하지 않았을 때만 맞는 조건인가(거짓). nm: 로그인한 사람을 먼저 담아 둔 이름"""
        from .whose import ME
        b, n, yes = self.v.body, Picks._bare(x.node), x.want
        while n is not None and n.type in _NOT and n.named_children and b.t(n).lstrip().startswith(("!", "not ")):
            n, yes = Picks._bare(n.named_children[-1]), not yes
        a, op, z = b.two(n) if n is not None and n.type in _BINARY else (None, "", None)
        if a is not None and op in ("==", "===", "is", "!=", "!==", "is not") and b.t(z).strip().lower() in ("null", "undefined", "none", "nil", "\"\"", "''", "0"):
            n, yes = Picks._bare(a), yes == (op in ("!=", "!==", "is not"))
        return None if n is None else yes if nm and b.t(n).lstrip("$") == nm or self._of(n) is ME else None

    def _idle(self, n, nm: str = "") -> bool:
        """로그인하지 않았을 때만 이르는 자리인가"""
        return any(self._logged(x, nm) is False for x in self.v.body.needs(n))

    def _always(self, n) -> bool:
        """로그인했으면 언제나 지나는 자리인가: if (req.user) who = req.user.id"""
        b, up = self.v.body, n
        while up is not None and up.id != b.node.id:
            if up.type in _LOOP or up.type in _SWITCH or up.type in _LAMBDA or up.type in _CATCH or up.type in _CASE:
                return False
            up = up.parent
        return all(self._logged(x) for x in b.needs(n))

    def wins(self, nm: str) -> bool:
        """요청이 적은 것을 담았어도 그 뒤에 언제나 로그인한 사람으로 바꿔 담는 이름인가"""
        self.lent(nm)
        return nm in self.won

    def lent(self, nm: str) -> frozenset:
        """로그인한 사람을 담았다가 요청이 적어 보낸 것으로 바꿔 담을 수 있는 이름인가: let owner = me.id; if (req.query.owner) owner = req.query.owner"""
        from .whose import FOUND, ME
        v, k = self.v, (nm, len(self.v.mine))
        if v.body is None or nm in self.busy:
            return NO
        if k not in self.said:
            puts = [p for p in v.body.puts if not p.pair and p.val is not None and p.to.strip().lstrip("$&*") == nm]
            self.busy.add(nm)
            try:
                vals = [(p.node, self._of(p.val)) for p in puts] if len(puts) > 1 else []
                mine = [n for n, x in vals if x is ME]
                sent = [(n, x) for n, x in vals if isinstance(x, frozenset) and x and not any(y[0] == FOUND for y in x)] if mine else []
                last = max((m.start_byte for m in mine if self._always(m)), default=-1)
                if sent and all(n.start_byte < last for n, _x in sent):
                    self.won.add(nm)
                self.said[k] = next((x for n, x in sent if n.start_byte > last and not self.vouched(n) and not self._idle(n, nm if mine[0].start_byte < n.start_byte else "")), NO)
            finally:
                self.busy.discard(nm)
        return self.said[k]

    # ------------------------------------------------------------------ 도우미
    def _helper(self, n) -> frozenset:
        """그 부르기가 돌려주는 것에서 로그인한 사람 자리에 들어갈 수 있는 요청의 이름들"""
        v = self.v
        c = next((c for c in v.k.g._calls_by_caller.get(v.fn["id"], ()) if any(x.id == n.id for x in v.spot(c))), None)
        f = self._callee(c) if c is not None else None
        if f is None or v.deep > 2:
            return NO
        mine = {_name(p) for p, a in zip(f.get("params") or (), c["args"]) if v.me(a.get("text") or "")}
        says, who = helper(v.k, f, mine, v, c)
        if says == "me":
            self.sure.add(n.id)
        return who

    def outcome(self) -> tuple:
        """이 도우미가 돌려주는 것 → ("sent", 이름들): 요청이 적어 보낸 사람일 수 있다 · ("me", …): 언제나 로그인한 사람이거나 관리자만 바꿔 적을 수 있다 · ("", …): 모른다"""
        from .whose import FOUND, ME
        mine, odd, sent = False, False, NO
        for n in self._outs():
            x = self.at(n) or self._of(n)
            if x is ME:
                mine = True
            elif not isinstance(x, frozenset) or any(y[0] == FOUND for y in x):
                odd = True
            elif x and not self.vouched(n):
                sent, mine = sent | x, mine or bool(self.at(n))
        return ("sent", sent) if mine and sent else ("me" if mine and not odd else "", NO)

    def _outs(self) -> list:
        """돌려주는 식들"""
        b = self.v.body
        if b is None:
            return []
        out, box = [n.named_children[0] for n in b.rets if n.named_children], b.node.child_by_field_name("body")
        if box is not None and box.type not in _BLOCKS:      # (req) => req.get("x-acting-for") || req.user.id
            out.append(box)
        elif box is not None and b.fam == "ruby" and box.named_children:
            out.append(box.named_children[-1])
        return [x for x in map(Picks._bare, out) if x is not None]
