"""앞에 선 함수가 기록의 주인을 확인하는가 — 다음 단계로 넘어가려면 무엇이 맞아야 하는지를 읽는다.

  const memo = await Memo.findById(req.params.id);
  if (memo.ownerId !== req.user.id) return res.sendStatus(403);
  next();                                        → next() 에 이르려면 id 로 찾은 기록의 주인이 로그인한 사람이어야 한다

넘어가는 자리마다 답은 셋 가운데 하나다.
  묶였다   요청이 보낸 번호나 그 번호로 찾은 기록이 로그인한 사람의 것이어야 지나간다
  괜찮다   그 사람의 것이 아니어도 지나가지만 까닭이 있다: 기록이 없다 · 관리자다 · 모두에게 열어 둔 기록이다
  모른다   나머지 전부
모르는 자리가 하나라도 있으면 확인하는 함수로 치지 않는다. 막지 않는 것을 막는다고 적으면 그 주소를 아무도 다시 보지 않기 때문이다."""
from __future__ import annotations

from collections import defaultdict
from typing import NamedTuple

from . import each
from . import pathrules as PR
from .anon import _BINARY, _CALL, _IF, _LAMBDA, _NOT, _TRY
from .conds import _FUNCS, _LIFT, _WRAP, Body, literal, picks_of
from .keys import Keys, _name, _pairs, _words, kind, taken
from .reqread import asked, chains, uncast

_WHERE = ("path", "query", "form", "body", "query/form")
_NONE = ("null", "undefined", "None", "nil", "NULL", "")
_NEXT = frozenset(("next", "done", "cb", "callback", "nxt", "_next", "next_", "callnext", "call_next", "proceed"))
_ERRS = frozenset(("err", "error", "e", "ex", "_err", "_error", "_"))
_BAG = {"req": "req", "request": "req", "ctx": "ctx", "context": "ctx", "c": "ctx", "res": "res", "response": "res", "reply": "res"}
_BOXES = ("req", "res", "ctx")
_SHELLS = frozenset(("String", "Number", "BigInt", "parseInt", "ObjectId", "mongoose", "Types", "new", "await", "decodeURIComponent"))          # 값을 바꾸지 않고 싸는 것
_TICKET = frozenset(("token", "jwt", "access", "ticket"))
_SHELF = frozenset(("locals", "state", "var", "raw", "data"))          # 다음 함수에 넘길 것을 담아 두는 칸: res.locals.memo, ctx.state.memo
_REPLIES = frozenset(("res", "resp", "response", "reply", "rep", "h"))
_SENDS = frozenset(("send", "redirect", "sendfile", "callnotfound", "end", "json"))
_NO = frozenset(("cannot", "denies", "denied", "isdenied", "isforbidden", "lacks", "notallowed", "isnotallowed", "isnotowner"))          # 참이면 안 된다는 뜻인 부르기
_MANY = frozenset(("findmany", "findall", "find", "filter", "map", "flatmap", "all", "tolist", "getmany", "listall", "aggregate", "query", "queryraw", "execute", "raw", "select", "rows"))          # 없어도 빈 묶음을 돌려준다: 있는지는 길이로 본다
_ONE = ("first", "one", "single", "unique", "exists", "count", "scalar")          # db.select().from(memos).where(…).first() 은 하나다
_NARROW = frozenset(("where", "andwhere", "wherein", "orderby", "limit", "offset", "join", "leftjoin", "innerjoin"))          # 여기서 끝난 질의는 여러 줄이다: await db('memos').where({ … })
_FEW = frozenset(("at", "shift", "pop", "find", "slice", "first", "last", "head", "split", "charAt", "substring"))          # 보낸 것 가운데 일부만 본다: ids.shift()
_SOLID = frozenset(("object", "array", "arrow_function", "function_expression", "new_expression", "regex"))          # 자바스크립트에서 언제나 참이다
_COUNTS = frozenset(("length", "rowcount", "size", "count", "affectedrows", "changes", "at", "first", "shift", "pop"))
_PROVES = ("verif", "decode", "authenticat", "introspect")          # jwt.verify(token, key): 확인하고 꺼낸 것은 로그인한 사람의 값이다
_TOKENS = ("jwt", "jose", "token", "paseto", "session")
_MADE = ("create", "insert", "save", "add", "push", "log", "track", "emit", "send", "publish", "upsert", "set", "record", "write", "append", "register", "notify", "enqueue", "incr", "touch", "store", "warn", "info", "debug", "error", "print")          # 적거나 알리는 부르기
_PACE = frozenset(("limit", "limiter", "throttle", "rate", "quota", "csrf", "captcha", "lock"))
_HIGH = frozenset(("admin", "administrator", "superuser", "superadmin", "staff", "moderator", "operator", "root", "sudo", "role", "roles", "permission", "permissions", "privilege", "privileges", "granted", "rbac", "manager", "manage"))
_ANYBODY = frozenset(("user", "member", "customer", "guest", "buyer", "subscriber", "client", "users", "viewer", "reader"))          # 보통 회원의 역할
_OPEN = frozenset(("public", "published", "shared", "open", "unlisted", "everyone", "anyone", "anonymous", "visible"))
_SHUT = frozenset(("private", "restricted", "secret", "hidden", "protected"))
_THROWS_BY_NAME = ("assert", "ensure", "enforce", "authorize", "throwunless", "require", "verify", "guard", "check")
_VERBS = frozenset(("get", "head", "post", "put", "patch", "delete", "options"))
_SOONER = ("onRequest", "preParsing")                        # Fastify: 본문을 읽기 전에 도는 자리
_ASKS = frozenset(("can", "is", "has", "check", "allow", "allowed", "owner", "owns", "own", "access", "accessible", "member", "belongs", "permission", "permitted", "permit", "authorize", "authorized", "verify", "ensure", "assert", "exists", "valid"))


class V(NamedTuple):
    """한 자리의 답. ids 가 비어 있으면 괜찮은 까닭만 있는 것이다"""
    ids: frozenset = frozenset()                             # 묶인 번호 {(이름, 어디에서)}
    miss: frozenset = frozenset()                            # 이 번호를 보내지 않으면 지나간다
    gone: frozenset = frozenset()                            # 이 번호로 찾은 기록이 없으면 지나간다
    wide: bool = False                                       # 모두에게 열어 둔 기록이면 지나간다
    at: object = None                                        # 확인하는 자리
    never: bool = False                                      # 이렇게 될 수 없다


NEVER = V(never=True)


def _all(vs) -> V | None:
    """모두 맞아야 한다"""
    vs = [v for v in vs if v is not None]
    if any(v.never for v in vs):
        return NEVER
    sure = [v for v in vs if v.ids and not (v.miss or v.gone or v.wide)]
    if sure:
        return V(frozenset().union(*(v.ids for v in sure)), at=sure[0].at)
    return min(vs, key=lambda v: (not v.ids, bool(v.miss), v.wide, bool(v.gone)), default=None)


def _any(vs) -> V | None:
    """하나만 맞으면 된다"""
    vs = [v for v in vs if v is None or not v.never]
    if not vs:
        return NEVER
    if None in vs:
        return None
    ties = [v for v in vs if v.ids]
    ids = frozenset.intersection(*(v.ids for v in ties)) if ties else frozenset()
    if ties and not ids:
        return None
    return V(ids, frozenset().union(*(v.miss for v in vs)), frozenset().union(*(v.gone for v in vs)), any(v.wide for v in vs), ties[0].at if ties else None)


class _Gate(Body):
    """문을 지키는 함수: ctx.throw(403) 도 떠나는 것이고, Fastify 에서는 답을 보내면 거기서 끝난다"""
    ends = False

    def _leaves(self, n) -> str:
        if n.type in _CALL and (c := self.by.get(n.id)) is not None and (c.name == "throw" and c.recv in ("ctx", "context", "c", "this") or self.ends and self.sent(n)):
            return "stop"
        return super()._leaves(n)

    def sent(self, n) -> bool:
        """답을 보내는 부르기인가: reply.code(403).send({ … })"""
        c = self.by.get(n.id)
        return c is not None and c.name.lower() in _SENDS and c.recv.split(".")[0].split("(")[0] in _REPLIES


class Eye:
    """함수 하나를 읽는 눈: 이름마다 무엇이 들었는가. seen: 부른 쪽이나 앞의 함수가 넣어 준 것 {이름: (raw · rec · both · me, 번호들)}"""

    def __init__(self, own: "Owners", fn: dict, body: Body, seen: dict | None = None, fill: dict | None = None, deep: int = 0, sure: frozenset = frozenset()):
        self.own, self.la, self.g, self.fn, self.b, self.deep, self.fam = own, own.la, own.g, fn, body, deep, body.fam
        self.k: Keys = own.la.handed._eye(fn)
        self.has, self.whole, self.fill, self.puts, self.many = dict(seen or {}), {}, fill or {}, {}, set()
        self.sure, self.cut, self.solid = sure, {}, False    # sure: 앞에서 이미 확인한 번호 · cut: const { allowed } = await access(…) 의 allowed → (부르기, 칸)
        self.has.update((nm, ("me", frozenset())) for nm in self.k.given(fn))
        self.asking, self._fixed, self.cmps = [], {}, {c.node.id: c for c in body.cmps}
        self._learn()

    # ------------------------------------------------------------------ 글 하나
    def fix(self, t: str) -> str:
        got = self._fixed.get(t)
        if got is None:
            got = uncast(t)
            while (i := got.find("[0]")) >= 0:               # rows[0].locked 의 locked 는 그 줄의 칸이다. 보낸 묶음의 첫째는 그 가운데 하나일 뿐이다: req.body.ids[0]
                j = i
                while j and (got[j - 1].isalnum() or got[j - 1] in "_$.?!"):
                    j -= 1
                rows = chains(got[j:i])
                got = got[:i] + (".shift()" if len(rows) == 1 and self.what(*rows[0][:2])[0] == "raw" else "") + got[i + 3:]
            for k, v in self.fill.items():                   # requireAccess('projectId') 의 안쪽: req.params[param] → req.params['projectId']
                if k in got:
                    got = _called(got, k, v) if "=>" in v else got.replace(f"[{k}]", f"['{v}']").replace("${" + k + "}", v)
            self._fixed[t] = got
        return got

    def read(self, t: str) -> list:
        return self.k._read(self.fix(t))

    @staticmethod
    def spots(r: str, m: list) -> list:
        """이 값이 든 자리의 이름들, 좁은 것부터: req.memo.ownerId → req.memo · res.locals.memo → res.memo · memo.ownerId → memo.ownerId, memo"""
        names = [x for x, _v in m]
        if r in _BAG:
            while names and names[0] in _SHELF:
                names = names[1:]
            return [f"{_BAG[r]}.{names[0]}"] if names else []
        return [f"{r}.{names[0]}", r] if names else [r]

    def what(self, r: str, m: list) -> tuple:
        """→ (raw · rec · both · me 또는 빈 글, 번호들)"""
        path, where = asked(r, m, self.fam)
        few = any(v == "[" and x.isdigit() or x in _FEW and v == "()" or v in _FEW for x, v in m)          # ids.shift(): 보낸 번호 가운데 하나다
        if path or r in self.whole and m:
            one = (path[-1], where) if path else (m[-1][0], self.whole[r])
            return ("", frozenset()) if one[1] not in _WHERE else ("mix", frozenset()) if few else ("me", frozenset()) if one in self.sure else ("raw", frozenset((one,)))
        got = next((self.has[s] for s in self.spots(r, m) if s in self.has), ("", frozenset()))
        return ("mix", frozenset()) if few and got[0] == "raw" else got

    def ids(self, t: str) -> frozenset:
        """이 식에 든 요청의 번호들 (그 번호로 찾은 기록이면 찾은 번호)"""
        return frozenset().union(*(self.what(r, m)[1] for r, m, _i in self.read(t)))

    def me(self, t: str) -> bool:
        """로그인한 사람의 값이 들었는가"""
        rows = self.read(t)
        self.k.told = {r for r, m, _i in rows if self.has.get(r, ("",))[0] in ("raw", "rec", "mix")}          # const currentUserId = req.body.userId 는 보낸 값이다
        return any(self.what(r, m)[0] == "me" for r, m, _i in rows) or self.k._me(self.fix(t), frozenset())

    def tied(self, t: str) -> frozenset:
        """번호와 로그인한 사람을 함께 쓴 식인가 → 그 번호들. 그렇게 찾은 것을 담은 이름이어도 된다"""
        ids, me = self.pair(t)
        return ids if me else frozenset()

    def pair(self, t: str) -> tuple:
        """→ (요청의 번호들, 로그인한 사람의 것이라야 하는가). 하나만 맞으면 되는 묶음에서는 갈래마다 다 들어 있는 것만 센다: { OR: [{ id }, { ownerId: me }] } 는 아무것도 묶지 않는다"""
        rest, ors = _ors(t)
        both = [got[1] for r, m, _i in self.read(rest) if (got := self.what(r, m))[0] == "both"]
        ids, me = frozenset().union(*both) if both else self.ids(rest), bool(both) or self.me(rest)
        for arms in ors:
            got = [self.pair(x) for x in arms]
            ids, me = ids | frozenset.intersection(*(x[0] for x in got)), me or all(x[1] for x in got)
        said = [t, *(x for r, m, _i in self.read(rest) for x in ([y for y, _v in m if " " in y] if m else [self._const(r)]))] if me else ()
        return ids, me and not any(map(_loose, said))

    def _const(self, name: str) -> str:
        """파일 맨 위에 적어 둔 질의: const OWNED = 'SELECT 1 FROM memos WHERE …'"""
        top = self.g.funcs.get(self.g.file_scope.get((self.fn["repo"], self.fn["file"])) or "") or {}
        if name in self.has or name in self.puts or name not in (top.get("assigns") or {}) and name not in (top.get("imports") or {}):
            return ""
        got = self.g.resolver.imported.expr(top, [name])
        return got[1] if got and got[1][:1] in "'\"`" else ""

    def role(self, t: str, said: str = "") -> bool:
        """로그인한 사람의 역할을 보는 식인가: req.user.isAdmin · can(req.user, 'manage'). 보통 회원의 역할이면 아니다"""
        rows = self.read(t)
        words = {w for r, m, _i in rows for x in (r, *(y for y, _v in m)) for w in _words(x)}
        words |= {w for r, m, i in rows if not m for w in _words(r)}
        if not words & _HIGH or {said.lower(), *_quoted(t)} & _ANYBODY:
            return False
        return self.me(t) or any(r in _BAG and m and self.what(r, m)[0] == "" and not asked(r, m, self.fam)[1] and set(_words(self.spots(r, m)[0].partition(".")[2] if self.spots(r, m) else "")) & _HIGH for r, m, _i in rows)

    def exact(self, t: str) -> tuple:
        """이름 하나만 적은 식이면 거기 든 것: !memo · !req.memo"""
        rows, s = self.read(t), self.fix(t).strip()
        if len(rows) != 1 or "(" in s and "get(" not in s.lower():
            return "", frozenset()
        r, m, _i = rows[0]
        own = [x for x, _v in m if not (r in _BAG and x in _SHELF)]
        path, _where = asked(r, m, self.fam)
        return self.what(r, m) if path or len(own) == (r in _BAG) or r in self.whole and len(m) == 1 else ("", frozenset())

    # ------------------------------------------------------------------ 이름에 든 것
    def _learn(self) -> None:
        b = self.b
        todo = [(p.node.end_byte, 1, p) for p in b.puts if not p.pair]
        todo += [(a.start_byte, 0, (c, a, i)) for c in b.calls for i, a in enumerate(c.nodes) if a.type in _LAMBDA]
        todo += [(c.node.end_byte, 2, c) for c in b.calls if c.name in ("set", "Set") and c.recv in _BAG and len(c.nodes) == 2]
        for _at, what, x in sorted(todo, key=lambda y: y[:2]):
            if what == 0:
                self._back(*x)
            elif what == 2:                                  # c.set('memo', memo)
                self._put(f"{x.recv}.{x.args[0].strip(chr(34) + chr(39) + '`')}", x.args[1], x.nodes[1], x.node)
            else:
                self._assign(x)

    def _back(self, c, cb, at: int) -> None:
        """콜백이 받는 것: Memo.findById(id).then((memo) => …) · Memo.findById(id, (err, memo) => …)"""
        base = " , ".join([c.recv, *(t for t, n in zip(c.args, c.nodes) if n.type not in _LAMBDA)])
        ids, me = self.pair(base)
        if not ids and not me:
            return
        seats = each.taken(cb, self.b.src, self.fam)
        for i, names in enumerate(seats):
            for nm in names:
                if not (nm.lower() in _ERRS and not i and len(seats) > 1):
                    self._mark(nm, "both" if ids and me else "rec" if ids else "me", ids)
                    if _lots(c):
                        self.many.add(nm)

    def _assign(self, p) -> None:
        to, val = p.to.strip(), self.bare(p.val)
        if to.startswith("["):                               # const [memo, member] = await Promise.all([…])
            c = self.b.by.get(val.id) if val is not None else None
            box = c.nodes[0] if c is not None and c.name in ("all", "allSettled") and c.nodes else val
            items = [x for x in box.named_children if "comment" not in x.type] if box is not None and box.type == "array" else []
            names = [y.strip() for y in to.strip("[] ").split(",")]
            few = not items and val is not None and any(self.what(r, m)[0] == "raw" for r, m, _i in self.read(self.b.t(val))[:1])
            for nm, x in zip(names, items or [None] * len(names)):          # const [memo] = await db.select()…: 첫 줄
                if nm.isidentifier() and few:                # const [id] = req.body.ids: 보낸 번호 가운데 하나뿐이다
                    self.has[nm] = ("mix", frozenset())
                elif nm.isidentifier():
                    self._put(nm, self.b.t(x if x is not None else val), x, p.node)
            return
        if to.startswith("{"):
            t, made = self.b.t(val), self.b.by.get(val.id) if val is not None else None
            whole = all(ch.isalnum() or ch in "_$.?!" for ch in self.fix(t))
            rows = self.read(t)
            where = asked(rows[0][0], rows[0][1], self.fam) if len(rows) == 1 else ([], "")
            for key, nm in taken(to):
                if whole:                                    # const { id } = req.params · const { user } = req
                    self._put(nm, f"{t}.{key}", None, p.node)
                elif where[1] in _WHERE and not where[0]:    # const { memoId } = await c.req.json()
                    self._mark(nm, "raw", frozenset(((key, where[1]),)))
                else:                                        # const { rows } = await pool.query(…) · const { id } = jwt.verify(token, key)
                    self._put(nm, t, None, p.node, made)
                    if key.lower() in _COUNTS:               # const { rowCount } = …: 수를 꺼낸 것이라 있는지를 물을 수 있다
                        self.many.discard(nm)
                    if made is not None:
                        self.cut[nm] = (made, key)
            return
        for nm in to.split(","):                             # Go: memo, err := find(id)
            if (nm := nm.strip()) and nm.lower() not in _ERRS:
                self._put(nm, self.b.t(val), val, p.node)

    def _put(self, name: str, t: str, val, place, made=None) -> None:
        rows = chains(name)
        if not rows:
            return
        key = (self.spots(rows[0][0], rows[0][1]) or [""])[0]
        if not key or len(rows[0][1]) > 1 and rows[0][0] not in _BAG:
            return
        self.puts.setdefault(key, []).append((val, place, t))
        got = self.read(t)
        if len(got) == 1 and got[0][1]:                      # const body = req.body
            path, where = asked(got[0][0], got[0][1], self.fam)
            if where in _WHERE and not path and not got[0][1][-1][1] == "[":
                self.whole[key] = where
                return
        c = self.b.by.get(val.id) if val is not None else made
        if c is not None and c.name.lower().startswith(_MADE):
            return
        ids, me = self.pair(t)
        if c is not None and any(w in c.name.lower() for w in _PROVES) and any(w in t.lower() for w in _TOKENS) and all(_TICKET & set(_words(n)) for n, _w in ids):
            ids, me = frozenset(), True
        if ids and me and not (val is not None and val.type in _BINARY):
            self._mark(key, "both", ids)
        elif me and not ids:
            self._mark(key, "me", ids)
        elif ids and not me:
            self._mark(key, "raw" if Keys._plain(self.fix(t)) and all((how := self.what(r, m)[0]) == "raw" or not how and (not m or r in _SHELLS) for r, m, _i in got) else "rec", ids)
        if c is not None and _lots(c):
            self.many.add(key)

    def _mark(self, key: str, how: str, ids: frozenset) -> None:
        had = self.has.get(key)
        if had and {had[0], how} == {"me", "raw"}:           # let userId = req.body.userId; if (…) userId = req.user.id
            how, ids = "mix", frozenset()
        self.has[key] = (how, ids | had[1] if had and had[0] == how else ids)

    def shelf(self) -> dict:
        """다음 함수에 넘기려고 요청에 달아 둔 것"""
        return {k: x for k, x in self.has.items() if "." in k and k.partition(".")[0] in _BOXES and k in self.puts and x[0] != "mix"}

    # ------------------------------------------------------------------ 조건 하나
    def bare(self, n):
        """겉껍데기를 벗긴다: await (x as Memo)! → x"""
        while n is not None and (n.type in _LIFT or n.type in ("type_assertion", "then", "condition_clause", "expression_statement")):
            kids = [c for c in n.named_children if "comment" not in c.type]
            if not kids:
                break
            n = kids[-1] if n.type in ("type_assertion", "cast_expression") else kids[0]
        return n

    def says(self, n, want: bool) -> V | None:
        """이 식이 참(want)이거나 거짓이면 무엇을 확인한 것인가"""
        n = self.bare(n)
        if n is None:
            return None
        b, t, word = self.b, n.type, self.b.t(n).strip()
        if t in _NOT and word.startswith(("!", "not ")):
            return self.says(n.named_children[-1], not want)
        if word in ("true", "True", "false", "False") or word in _NONE:
            return None if want == (word in ("true", "True")) else NEVER
        if self.fam == "js" and (t in _SOLID or t == "string" and len(word) > 2):
            self.solid = True                                # return { allowed: false } 도 참이다
            return None if want else NEVER
        if t in _BINARY and n.id not in self.cmps:
            a, op, z = b.two(n)
            if op in ("&&", "and", "||", "or", "??"):
                return (_all if (op in ("&&", "and")) == want else _any)([self.says(a, want), self.says(z, want)])
            return None
        if t in _IF:
            cond, yes, no = b.split(n)
            return _any([_all([self.says(cond, True), self.says(yes, want)]), *(_all([self.says(cond, False), self.says(x, want)]) for x in no)]) if cond is not None and yes is not None and no else None
        if (c := self.cmps.get(n.id)) is not None:
            if t in _BINARY:
                a, _op, z = b.two(n)
                return self.same(a, c.left, c.op, z, c.right, want, n)
            return self.same(None, c.left, c.op, None, c.right, want, n)
        key = self._key(word)
        if key in self.puts and key not in self.asking and len(self.asking) < 6:
            return self._held(key, word, want, n)
        if n.id in b.by:
            return self.call(b.by[n.id], want, n)
        return self.fact(word, want, n)

    def _key(self, word: str) -> str:
        """이름 하나만 적었으면 그 자리의 이름"""
        rows = self.read(word)
        if len(rows) != 1 or "(" in word:
            return ""
        r, m, _i = rows[0]
        own = [x for x, _v in m if not (r in _BAG and x in _SHELF)]
        return (self.spots(r, m) or [""])[0] if len(own) == (r in _BAG) else ""

    def _held(self, key: str, word: str, want: bool, n) -> V | None:
        """이름에 넣은 식을 따라간다: const isOwner = memo.ownerId === req.user.id · let ok = false; if (…) ok = true"""
        self.asking.append(key)
        try:
            outs = []
            for val, place, _t in self.puts[key]:
                v = self.says(val, want) if val is not None else self.inner(self.cut[key][0], "true" if want else "false", self.cut[key][1])[0] if key in self.cut else None
                outs.append(v if v is NEVER else _all([v, self.way(place)]))
            got = _any(outs)
        finally:
            self.asking.pop()
        return got if got is not None or want and all(val is not None for val, _p, _t in self.puts[key]) else self.fact(word, want, n)

    def same(self, a, ta: str, op: str, z, tz: str, want: bool, at) -> V | None:
        """견주기: memo.ownerId !== req.user.id · n === 0 · member.role === 'owner'"""
        if op in ("==", "!="):
            eq = (op == "==") == want
            for n, t, lit in ((a, ta, tz), (z, tz, ta)):
                if literal(lit):
                    return self._versus(n, t, lit, eq, at) if (verb := self._verb(t, _quoted(lit))) is None else None if verb == eq else NEVER
            for x, y in ((ta, tz), (tz, ta)) if eq else ():
                if self.me(x) and (ids := self.ids(y)) and not self.role(x):
                    return V(ids, at=at)
                if y.strip().endswith((".length", ".size")) and (ids := self.tied(x)) and ids == self.ids(y):          # 보낸 번호의 수와 그 가운데 내 것의 수가 같다: mine !== ids.length
                    return V(ids, at=at)
            return None
        if op in ("in", "not in"):
            return V(ids, at=at) if (op == "in") == want and (ids := self.tied(f"{ta} , {tz}")) else None
        for n, t, lit, way in ((a, ta, tz, op), (z, tz, ta, {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, ""))):
            lit = lit.strip()
            if n is not None and ((way, lit) in ((">", "0"), (">=", "1"), ("<", "1"), ("<=", "0")) or "ndex" in t and (way, lit) in ((">", "-1"), (">=", "0"), ("<", "0"), ("<=", "-1"))):
                return self.says(n, (way[0] == ">") == want)
        return None

    def _versus(self, n, t: str, lit: str, eq: bool, at) -> V | None:
        """적어 둔 값과 견준다"""
        low = lit.strip().strip("()").strip("\"'`").lower()
        if low in ("true", "false"):
            return self.says(n, eq == (low == "true")) if n is not None else None
        if low in ("", "null", "none", "nil", "undefined", "0") or low == "-1" and "ndex" in t:
            return self.says(n, not eq) if n is not None else None
        if eq and (ids := self.tied(t)):                     # member.role === 'owner' 이면 member 가 있다
            return V(ids, at=at)
        if self.role(t):
            return V() if eq != (low in _ANYBODY) else None
        return V(wide=True) if self.ids(t) and not self.me(t) and self._found(t) and (eq and low in _OPEN or not eq and low in _SHUT) else None

    def _verb(self, t: str, said: set) -> bool | None:
        """요청 방식을 보는 식인가 → 이 주소에서 참인가: req.method === 'PUT' · ['PUT', 'DELETE'].includes(req.method)"""
        verb = self.fill.get(".method")
        return verb in said if verb and said and t.strip().removesuffix("()").removesuffix(".toUpperCase").removesuffix(".toLowerCase").endswith(".method") else None

    def _found(self, t: str) -> bool:
        """번호로 찾은 기록의 값인가 (보낸 값이 아니다)"""
        return all(self.what(r, m)[0] in ("rec", "") for r, m, _i in self.read(t))

    def call(self, c, want: bool, n) -> V | None:
        """부르기가 참이거나 거짓이다: memoService.canEdit(req.user.id, req.params.id) · memo.editors.includes(req.user.id)"""
        low, t = c.name.lower(), self.b.t(n)
        if low in ("boolean", "bool") and len(c.nodes) == 1:
            return self.says(c.nodes[0], want)
        if low in ("includes", "has", "test") and len(c.args) == 1 and (verb := self._verb(c.args[0], self.own.listed(self.fn, c.recv))) is not None:
            return None if verb == want else NEVER
        if (want if low not in _NO else not want) is False:  # const err = await denied(memo, req.user); if (err) return next(err)
            return self.fact(t, want, n) if "get" == low else self.inner(c, "false")[0] if not want and (self.tied(t) or self._bagged(c)) else None
        words = {w for x in (c.name, c.recv.rpartition(".")[2]) for w in _words(x)}
        if _lots(c) and (low != "all" or c.recv) or low.startswith(_MADE) or words & _PACE:
            return None
        ids = self.tied(t)
        if ids or self._bagged(c):
            if self._unwaited(c, n):
                return None
            v, read, meets = self.inner(c, "true")
            if v is not None or read and not (ids and meets and words & _ASKS):
                return v if v is None or v.ids or v.never else None
            return V(ids, at=n) if ids else None
        return V() if self.role(t) else self.fact(t, want, n) if low == "get" else None

    def _bagged(self, c) -> bool:
        """요청이나 응답을 통째로 넘기는가"""
        return any(self.fix(a).strip() in _BAG for a in c.args)

    def _plenty(self, t: str) -> bool:
        """있는지를 물을 수 없는 묶음인가. 빈 것도 참이다: rows · result.rows (rows.length · rows[0] 은 물을 수 있다)"""
        rows = self.read(t)
        return "[" not in t and len(rows) == 1 and any(s in self.many for s in self.spots(*rows[0][:2])) and not _COUNTS.intersection(x.lower() for x, _v in rows[0][1])

    def _unwaited(self, c, n) -> bool:
        """async 함수를 불러 놓고 기다리지 않았는가. 돌려받은 Promise 는 언제나 참이라 아무도 막지 못한다: if (!canEdit(a, b)) return 403"""
        up = n.parent
        while up is not None and up.type in ("parenthesized_expression", "as_expression", "non_null_expression"):
            up = up.parent
        fs = self.own.to(self.fn, c) if self.fam in ("js", "python") and up is not None and up.type not in ("await_expression", "await", "return_statement", "arrow_function") else ()
        return bool(fs) and all((b := self.own.body(f)) is not None and any(x.type == "async" for x in b.node.children) for f in fs)

    def fact(self, t: str, want: bool, n) -> V | None:
        """있다 · 없다: !memo · member · rows.length · memo.isPublic"""
        rows = self.read(t)
        if len(rows) == 1 and len(rows[0][1]) == 1 and "(" not in t and (on := self.puts.get(rows[0][0])):
            key = rows[0][1][0][0]
            if key.lower() in ("empty", "isempty"):          # snapshot.empty
                return V(ids, at=n) if not want and (ids := self.tied(t)) else None
            made = [self.b.by.get(x.id) if (x := self.bare(val)) is not None else None for val, _p, _t in on]
            if all(made):                                    # const decision = await access(req.user, id); if (!decision.allowed) …
                got = [self.inner(c, "true" if want else "false", key) for c in made]
                if all(read for _v, read, _m in got) and (any(v is not None for v, _r, _m in got) or not all(m for _v, _r, m in got)):
                    return _any([v for v, _r, _m in got])
        how, own = self.exact(t)
        if not want:
            if how == "raw":
                return V(miss=own)
            return V(gone=own) if how == "rec" else V(wide=True) if self._shown(t, _SHUT) else None
        if self._plenty(t):
            return None
        if ids := self.tied(t):
            return V(ids, at=n)
        return V() if self.role(t) else V(wide=True) if self._shown(t, _OPEN) else None

    def _shown(self, t: str, words) -> bool:
        """찾은 기록이 모두에게 열려 있는가: memo.isPublic"""
        rows = self.read(t)
        return len(rows) == 1 and self.what(rows[0][0], rows[0][1])[0] == "rec" and bool(rows[0][1]) and bool(words.intersection(_words(rows[0][1][-1][0])))

    # ------------------------------------------------------------------ 자리 하나
    def way(self, n) -> V | None:
        """이 자리에 이르렀다면 확인한 것"""
        return _all([*(self.need(x) for x in self.b.needs(n)), *(self.done(s) for s in self._passed(n))])

    def need(self, x) -> V | None:
        if x.arm:                                            # switch (req.user.role) { case 'admin': … }
            on = self.b.t(x.node).strip("()")
            return self.same(None, on, "==", None, x.text[len(on) + 4:], x.want, x.node)
        return self.says(x.node, x.want)

    def _passed(self, n) -> list:
        """여기에 이르기 전에 반드시 끝난 부르기들"""
        out, x = [], n
        while x.id != self.b.node.id and (up := x.parent) is not None:
            if up.type in _WRAP:
                out += [s for s in up.named_children if s.end_byte <= x.start_byte]
            elif x.type in _LAMBDA and up.parent is not None and (c := self.b.by.get(up.parent.id)) is not None and c.name == "then" and c.nodes and c.nodes[0].id == x.id:          # assertOwner(a, b).then(() => next())
                f = up.parent.child_by_field_name("function")
                out += [f.named_children[0]] if f is not None and f.named_children else []
            x = up
        return out

    def done(self, s) -> V | None:
        """지나온 문장: 본인의 것이 아니면 거기서 멈추는 부르기인가. await assertOwner(req.user.id, req.params.id)"""
        if s.type in _IF and s.type != "ternary_expression":  # if (req.method === 'PUT') { … 확인 … }: 들어갔으면 그 안을 지나왔고, 아니면 조건이 거짓이다
            cond, yes, no = self.b.split(s)
            return _any([_all([self.says(cond, True), self.through(yes)]), _all([self.says(cond, False), *(self.through(x) for x in no)])]) if cond is not None and yes is not None and "unless" not in s.type else None
        if s.type in _TRY:
            box = s.child_by_field_name("body")
            rest = [c for c in s.named_children if "catch" in c.type or "except" in c.type or "rescue" in c.type]
            return _all([self.done(x) for x in box.named_children]) if box is not None and all(self.b.leaves(next(iter(reversed(c.named_children)), None)) for c in rest) else None
        if s.type in ("lexical_declaration", "variable_declaration", "short_var_declaration", "assignment"):
            s = next((c for c in s.named_children if c.type == "variable_declarator"), s)
            s = s.child_by_field_name("value") or s.child_by_field_name("right")
        n = self.bare(s)
        if n is not None and n.type in ("assignment_expression", "assignment"):
            n = self.bare(n.child_by_field_name("right"))
        c = self.b.by.get(n.id) if n is not None else None
        if c is None or c.name in ("then", "catch", "finally") or c.name.lower().startswith(("log", "warn", "info")):
            return None
        ids = self.tied(self.b.t(n))
        if not ids and not self._bagged(c):
            return None
        v, read, _meets = self.inner(c, "end")
        if v is not None or read:
            return v if v is None or v.ids else None
        low = c.name.lower()
        return V(ids, at=n) if ids and (low.endswith(("orthrow", "orfail", "or404", "or403")) or low.startswith(_THROWS_BY_NAME) and s.type != "variable_declarator") else None

    def through(self, box) -> V | None:
        """이 묶음을 끝까지 지나왔다면 확인한 것. 지나갈 수 없으면 NEVER"""
        if self.b.leaves(box):
            return NEVER
        kids = box.named_children if box.type in (*_WRAP, "else_clause") else [box]
        return _all([*(self.need(x) for s in kids for x in self.b.guard(s)), *(self.through(s) if s.type in _WRAP else self.done(s) for s in kids)])

    # ------------------------------------------------------------------ 부른 함수
    def inner(self, c, mode: str, key: str = "") -> tuple:
        """부른 함수를 읽는다 → (답, 읽을 수 있었는가, 번호와 로그인한 사람을 한 자리에서 쓰는가)"""
        fs = self.own.to(self.fn, c) if self.deep < 3 else []
        outs, meets = [], True
        for f in fs[:3]:
            b = self.own.body(f)
            if b is None:
                return None, False, False
            shelf = {k: x for k, x in self.has.items() if k.partition(".")[0] in _BOXES and "." in k} if self._bagged(c) else {}
            eye = Eye(self.own, f, b, {**shelf, **self._hand(f, c)}, None, self.deep + 1)
            outs.append(eye.passes(mode, key))
            meets = meets and not eye.solid and eye.meets()
        return _any(outs) if outs else None, bool(outs), bool(outs) and meets

    def _hand(self, f: dict, c) -> dict:
        """넘긴 것을 받는 함수의 이름으로"""
        out, ps = {}, [p for p in f.get("params") or [] if _name(p) not in ("self", "cls", "this")]
        for a, p in zip(c.nodes, ps):
            t = self.b.t(a).strip()
            if t.startswith("{"):
                put = dict(_pairs(t))
                items = [(nm, put.get(k) or "") for k, nm in taken(p)] if p.lstrip().startswith("{") else [(f"{_name(p)}.{k}", v) for k, v in put.items() if k]
            else:
                items = [(_name(p), t)]
            for nm, v in items:
                ids, me = self.pair(v) if v else ((), False)
                if ids or me:
                    how = "both" if ids and me else "me" if me else "raw" if Keys._plain(self.fix(v)) and self.what(*self.read(v)[0][:2])[0] == "raw" else "rec"
                    out[nm] = (how, frozenset(ids))
        return out

    def meets(self) -> bool:
        return any(self.tied(self.b.t(c.node)) for c in self.b.calls[:60]) or any(self.tied(f"{c.left} , {c.right}") for c in self.b.cmps[:60])

    # ------------------------------------------------------------------ 넘어가는 자리
    def passes(self, mode: str, key: str = "") -> V | None:
        """넘어가는 자리 모두에서 확인한 것. mode: next(다음 함수를 부른다) · end(멈추지 않고 끝난다) · true · false(참이나 거짓을 돌려준다. key 가 있으면 돌려준 묶음의 그 칸)"""
        outs = [self._go(n) for n in self._nexts()] if mode == "next" else self._ends(mode, key)
        return _any(outs) if outs else None if mode == "next" else NEVER

    def _go(self, n) -> V | None:
        """넘어가는 자리 하나. 넘길지를 다른 함수가 정하면 그 함수가 확인한 것도 함께다: (req, res, next) => docs.mine(req, res, next)"""
        c, names = self.b.by[n.id], self.own.nexts(self.fn)
        half = self._half(c)
        return _all([self.way(n), self.says(*half) if half else None, self.inner(c, "next")[0] if c.name not in names and c.recv not in names else None])

    def _half(self, c) -> tuple | None:
        """맞을 때만 넘어가는 부르기 → (조건, 참일 때 넘어가는가): next(memo ? undefined : createError(404))"""
        n = self.bare(c.nodes[0]) if len(c.nodes) == 1 else None
        cond, yes, no = self.b.split(n) if n is not None and n.type in _IF else (None, None, ())
        a, z = (self.b.t(x).strip() in _NONE for x in (yes, no[0])) if cond is not None and yes is not None and no else (0, 0)
        return (cond, a) if a != z else None

    def _nexts(self) -> list:
        b, out = self.b, []
        names = self.own.nexts(self.fn)
        for c in b.calls:
            if c.name in names and not c.recv:
                a = c.args[0].strip() if c.args else ""
                if self.fam != "js" or c.name not in _NEXT and c.args or a in _NONE or a.isidentifier() and not self._bad(a, c.node) or self._half(c):          # next(err) 는 넘어가지 않는다
                    out.append(c.node)
            elif c.recv in names and c.name in ("ServeHTTP", "call", "apply", "handle", "doFilter", "next", "run"):
                out.append(c.node)
            elif any(a in names for a in c.args) and not (c.name in ("catch", "fail", "on", "once") or c.name == "then" and c.args[0] not in names):          # 넘어갈지를 다른 함수가 정한다: check(req, res, next)
                out.append(c.node)
        return out

    def _bad(self, name: str, n) -> bool:
        """next(e) 의 e 에 반드시 오류가 들었는가"""
        x = n
        while x is not None and x.id != self.b.node.id:
            if "catch" in x.type:
                return True
            if x.type in _LAMBDA and x.parent is not None and x.parent.parent is not None and (c := self.b.by.get(x.parent.parent.id)) is not None and (c.name == "catch" or c.name == "then" and len(c.nodes) > 1 and c.nodes[1].id == x.id):
                return True
            x = x.parent
        return any(y.want and self.b.t(y.node).strip() == name for y in self.b.needs(n)) or any(p.to == name and (v := self.bare(p.val)) is not None and (v.type == "new_expression" or v.id in self.b.by) for p in self.b.puts)

    def part(self, n, key: str, want: bool) -> V | None:
        """돌려준 값이 참(want)이거나 거짓이려면. key: 돌려준 묶음의 한 칸이다 — return { allowed: memo.ownerId === userId }"""
        n, b = self.bare(n), self.b
        if n is None or not key:
            return self.says(n, want) if n is not None else NEVER if want else None
        if n.type in _IF:
            cond, yes, no = b.split(n)
            return _any([_all([self.says(cond, True), self.part(yes, key, want)]), *(_all([self.says(cond, False), self.part(x, key, want)]) for x in no)]) if cond is not None and yes is not None and no else None
        if n.type == "object":
            self.solid = True
            for x in n.named_children:
                k = x.child_by_field_name("key")
                if (b.t(k) if k is not None else b.t(x)).strip("'\"") == key:
                    return self.says(x.child_by_field_name("value") if k is not None else x, want)
            return None if any("spread" in x.type for x in n.named_children) else NEVER if want else None
        if (c := b.by.get(n.id)) is not None:
            v, read, meets = self.inner(c, "true" if want else "false", key)
            self.solid = self.solid or read and not meets
            return v
        nm = b.t(n).strip()                                  # const got = { ok: false }; if (…) got.ok = true; return got
        if nm not in self.puts or nm in self.asking:
            return None
        self.asking.append(nm)
        try:
            return _any([*(_all([self.part(val, key, want), self.way(place)]) for val, place, _t in self.puts[nm]), *(_all([self.says(val, want), self.way(place)]) for val, place, _t in self.puts.get(f"{nm}.{key}", ()))])
        finally:
            self.asking.pop()

    def _ends(self, mode: str, key: str = "") -> list:
        """멈추지 않고 끝나는 자리마다 확인한 것"""
        b, box = self.b, self.b.node.child_by_field_name("body")
        if box is None:
            return [None]
        if box.type not in ("statement_block", "block", "compound_statement", "function_body", "body_statement"):          # (a, b) => a.id === b
            return [self.done(box) if mode == "end" else self.part(box, key, mode == "true")]
        outs = []
        for r in b.rets:
            up = r.parent
            while up is not None and up.type not in _FUNCS:
                up = up.parent
            if up is None or up.id != b.node.id:
                continue
            val = next((c for c in r.named_children if "comment" not in c.type), None)
            if mode == "end" and (b.ends and (val is not None and (n := self.bare(val)) is not None and b.sent(n) or self._replied(r))):
                continue
            got = self.part(val, key, mode == "true") if mode != "end" else self.done(val) if val is not None else None
            outs.append(got if got is NEVER else _all([got, self.way(r)]))
        if mode == "end" or mode == "false" and not key:     # 끝까지 가면 돌려주는 것이 없다: 거짓이다
            outs.append(self.through(box))
        return outs

    def _replied(self, r) -> bool:
        """바로 앞에서 답을 보내고 돌아가는가"""
        return any((n := self.bare(s)) is not None and self.b.sent(n) for s in (r.parent.named_children if r.parent is not None else ()) if s.end_byte <= r.start_byte)


class Owners:
    def __init__(self, la):
        self.la, self.g = la, la.g
        self._ahead, self._bodies, self._to, self._got, self._eyes, self._names, self._spans, self._ats = None, {}, {}, {}, {}, {}, {}, {}

    def body(self, f: dict) -> _Gate | None:
        k = f["id"]
        if k not in self._bodies:
            rd = picks_of(self.la).reader
            got = rd._tree(f) if f["kind"] not in ("born", "mybatis", "procedure") else None
            node = rd._find(f, *got) if got else None
            self._bodies[k] = b = None if node is None else _Gate(f, node, got[1])
            if b is not None:
                b.ends = b.fam == "js" and len(f.get("params") or ()) < 3 and not any(c.name in (names := self.nexts(f)) or c.recv in names for c in b.calls)          # Fastify: 답을 보내지 않고 끝나면 다음으로 넘어간다
        return self._bodies[k]

    def to(self, fn: dict, c) -> list:
        """이 부르기가 부르는 저장소 안의 함수들"""
        if fn["id"] not in self._to:
            at = self._to[fn["id"]] = {}
            for x in [fn, *self.within(fn)]:
                by = self.g.fwd_by_call(x["id"])
                for y in self.g._calls_by_caller.get(x["id"], ()):
                    at.setdefault((y["name"], y["line"]), []).extend(f for e in by.get(self.la.nos.of(y), ()) if e["type"] == "call" and e.get("confidence") != "low" and (f := self.g.funcs.get(e["dst"])) and f.get("has_body", True) and not f["name"].startswith("<"))
        return self._to[fn["id"]].get((c.name, c.line), [])

    def within(self, fn: dict) -> list:
        a, z = fn["line"], fn.get("end_line") or fn["line"]
        return [x for x in self.g.funcs_in_file(fn["repo"], fn["file"]) if x["id"] != fn["id"] and x["kind"] != "file" and a <= x["line"] and (x.get("end_line") or x["line"]) <= z]

    def around(self, fn: dict) -> list:
        """이 함수를 만들어 돌려주는 바깥 함수들"""
        a, z = fn["line"], fn.get("end_line") or fn["line"]
        return [x for x in self.g.funcs_in_file(fn["repo"], fn["file"]) if x["id"] != fn["id"] and x["kind"] != "file" and x["line"] <= a and (x.get("end_line") or x["line"]) >= z]

    def nexts(self, fn: dict) -> set:
        """부르면 다음 단계로 넘어가는 이름들: next · 감싼 함수가 받은 처리 함수"""
        if fn["id"] not in self._names:
            ps = [_name(p) for p in fn.get("params") or ()]
            out = {p for p in ps if p.lower() in _NEXT}
            if not out and len(ps) == 3 and ps[0] in _BAG:
                out = {ps[2]}
            self._names[fn["id"]] = out or {_name(p) for x in self.around(fn) for p in x.get("params") or ()} - set(ps)
        return self._names[fn["id"]]

    def ahead(self, fid: str) -> list:
        """이 기능의 주소마다 앞에서 도는 함수들 → [(그 주소의 기록, [함수])]. 한 함수를 여러 주소에 걸었으면 여럿이다"""
        if self._ahead is None:
            self._ahead = defaultdict(lambda: defaultdict(list))
            for x, on in sorted(self.g.fore.items()):
                f = self.g.funcs.get(x)
                for e, places in on.items() if f and f["lang"] in ("javascript", "typescript", "tsx") else ():
                    for i in places:
                        self._ahead[e][i].append(f)
        e, on = self.g.entries.get(fid), self._ahead.get(fid)
        return [(x, on.get(i, [])) for i, x in enumerate((e, *(e.get("alts") or ())), -1)] if e and on else []

    def listed(self, fn: dict, t: str) -> set:
        """적어 둔 요청 방식들: ['PUT', 'DELETE'] · /^(PUT|DELETE)$/ · SAFE_METHODS → {put, delete}"""
        if t.isidentifier():
            got = self.g.resolver.imported.expr(self.g.funcs.get(self.g.file_scope.get((fn["repo"], fn["file"])) or ""), [t])
            t = got[1] if got else ""
        return _quoted(t) or {w for w in "".join(ch if ch.isalpha() else " " for ch in t.lower()).split() if w in _VERBS}

    def others(self, f: dict) -> bool:
        """관리자가 아니어도 지나가는가: if (memo.ownerId !== req.user.id && req.user.role !== 'admin') throw …"""
        eye = self._eye(f, ()) if f["lang"] in ("javascript", "typescript", "tsx") else None
        for c in eye.b.cmps if eye is not None else ():
            top = c.node
            while top.parent is not None and top.parent.type in (*_BINARY, *_NOT, "parenthesized_expression"):
                top = top.parent
            if top.id != c.node.id and not literal(c.left) and not literal(c.right) and eye.me(c.left) != eye.me(c.right) and not eye.role(c.left) and not eye.role(c.right) and eye.role(eye.b.t(top)):
                return True
        return False

    # ------------------------------------------------------------------ 공장: checkOwner(Memo, 'memoId') 가 돌려준 함수
    def _span(self, repo: str, file: str, line: int) -> tuple:
        """그 줄에서 시작하는 라우트 등록이 끝나는 줄까지"""
        k = (repo, file, line)
        if k not in self._spans:
            top = self.g.funcs.get(self.g.file_scope.get((repo, file)) or "")
            got = picks_of(self.la).reader._tree(top) if top else None
            n, end = got[0].root_node if got else None, line
            while n is not None:
                n = next((c for c in n.named_children if c.start_point[0] <= line - 1 <= c.end_point[0]), None)
                if n is not None and n.start_point[0] == line - 1 and n.type in (*_CALL, "expression_statement"):
                    end = n.end_point[0] + 1
                    break
            self._spans[k] = (line, end)
        return self._spans[k]

    def fills(self, f: dict, e: dict) -> list:
        """이 주소에 걸 때 공장에 적어 준 글자 → [{key: 'memoId'}]. 여러 번 걸었으면 여럿. 번호를 꺼내는 함수를 적어 주기도 한다: memberOf((req) => req.query.projectId)"""
        made = [x for x in self.around(f) if x.get("params") and not x["name"].startswith("<")][:1]
        if not made:
            return self._born(f, e) if f.get("cls") else [{}]
        sites = [c for c in self.g.calls_in_file(f["repo"], e["file"]) if c["name"] == made[0]["name"]]
        a, z = self._span(f["repo"], e["file"], e["line"])
        out = []
        for c in [c for c in sites if a <= c["line"] <= z] or sites[:1] * (len({str([x.get("text") for x in c["args"]]) for c in sites}) == 1):
            got = {_name(p): _strip(t) for p, t in (made[0].get("param_defaults") or {}).items() if _said(str(t))}
            out.append({**got, **_given(made[0]["params"], [x.get("text") or "" for x in c["args"]])})
        return out or [{}]

    def _born(self, f: dict, e: dict) -> list:
        """클래스로 만든 문: const guard = new OwnerGuard('memoId'); app.get('/memos/:memoId', guard.check, …) → [{this.param: 'memoId'}]"""
        out = []
        for m, file in e.get("mws") or ():
            head, _dot, name = m.rpartition(".")
            if name != f["name"]:
                continue
            got = (0, head) if head.startswith("new ") else self.g.resolver.imported.expr(self.g.funcs.get(self.g.file_scope.get((e["repo"], file)) or ""), head.split("."))
            made = next((x for i in self.g.methods.get((f["repo"], f["cls"], "constructor"), ()) if (x := self.g.funcs.get(i))), None)
            if got and made and got[1].startswith("new ") and (i := got[1].find("(")) > 0:
                out.append(_given(made["params"], PR.split(got[1][i + 1:PR.close(got[1], i)]), "this."))
        return out or [{}]

    def of(self, fn: dict) -> dict:
        """이 기능 앞에서 로그인한 사람의 것인지 확인한 번호 → {이름: (어디에서, 모두에게 연 기록은 지나가는가, 확인하는 함수, 확인하는 줄)}"""
        outs = [self._at(fn, i, x, fs)[0] for i, (x, fs) in enumerate(self.ahead(fn["id"]))] or [{}]          # 한 함수를 여러 주소에 걸었으면 어느 주소로 와도 확인하는 것만
        return {k: x for k, x in outs[0].items() if all(k in y and y[k][0] == x[0] for y in outs[1:])}

    def docked(self, fn: dict) -> dict:
        """앞의 함수가 누구의 것인지 확인하고 요청에 달아 둔 기록 → {req.memo: {memoId}}. 여러 주소에 걸었으면 어느 주소로 와도 그런 것만"""
        outs = []
        for i, (x, fs) in enumerate(self.ahead(fn["id"])):
            sure, shelf, _by = self._at(fn, i, x, fs)
            outs.append({k: of for k, (how, ids) in shelf.items() if how in ("rec", "both") and (of := {n for n, _w in ids}) and of <= set(sure)})
        return {k: of for k, of in outs[0].items() if all(y.get(k) == of for y in outs[1:])} if outs else {}

    def stead(self, fn: dict, idle: bool) -> list:
        """앞의 함수가 보낸 번호로 대신 한 일. 누구의 것인지 확인한 주소의 것은 뺀다 → [(번호, 어디에서, 담은 이름, 앞의 함수, 줄)]
          load: req.memo = await Memo.findById(req.params.id); next();        show: res.json(req.memo)          찾아 둔 기록을 처리하는 함수가 꺼내 쓴다
          drop: await Memo.findByIdAndDelete(req.params.id); next();          done: res.json({ ok: true })      담은 이름은 빈 글. idle: 처리하는 함수는 자료를 건드리지 않는다"""
        out = {}
        for i, (x, fs) in enumerate(self.ahead(fn["id"])):
            sure, shelf, by = self._at(fn, i, x, fs)
            for nm in self._uses(fn, {k for k, (how, ids) in shelf.items() if how == "rec" and not {n for n, _w in ids} & set(sure)}):
                out.update({k: (*k, nm, *by[nm]) for k in shelf[nm][1]})
            for f in fs if idle else ():
                for c in [d["call"] for d in self.la.data_calls(f["id"]) if d["op"] == "write"]:
                    eye, t = self._eye(f, self._seen(f, shelf)), " , ".join(a.get("text") or "" for a in c["args"])
                    out.update({k: (*k, "", f, c["line"]) for k in (eye.ids(t) if eye is not None and not eye.me(t) else ()) if k[0] not in sure and k not in out})
        return [out[k] for k in sorted(out)]

    def _uses(self, fn: dict, names: set) -> list:
        """앞에서 달아 둔 것 가운데 이 함수가 꺼내 쓰는 것: req.memo · const { memo } = req"""
        eye = self._eye(fn, ()) if names else None
        if eye is None:
            return []
        said = {s for r, m, _i in eye.read(eye.b.t(eye.b.node)) for s in eye.spots(r, m)}
        for p in eye.b.puts:
            if p.to.strip().startswith("{") and p.val is not None:
                said |= {s for key, _nm in taken(p.to.strip()) for r, m, _i in eye.read(f"{eye.b.t(p.val)}.{key}") for s in eye.spots(r, m)}
        return sorted(names & said)

    def _at(self, fn: dict, i: int, e: dict, fs: list) -> tuple:
        """한 주소에서: (확인한 번호, 요청에 달아 둔 것, 달아 둔 것마다 그 함수와 줄)"""
        if (fn["id"], i) not in self._ats:
            self._ats[(fn["id"], i)] = self._walk(fs, e)
        return self._ats[(fn["id"], i)]

    def _walk(self, fs: list, e: dict) -> tuple:
        verb = {".method": e["method"].lower()} if (e.get("method") or "").lower() in _VERBS else {}
        out, shelf, by, todo = {}, {}, {}, [(f, {**x, **(verb if ".method" in self._text(f) else {})}) for f in fs for x in self.fills(f, e)]
        for _ in range(2 if len(fs) > 1 else 1):             # 앞의 함수가 찾아 요청에 달아 둔 기록: req.memo
            for f, fill in todo:
                eye = self._eye(f, self._seen(f, shelf), tuple(sorted(fill.items())))
                for k, x in (eye.shelf() if eye is not None else {}).items():
                    shelf[k], by[k] = x, (f, eye.puts[k][-1][1].start_point[0] + 1)
        sure, soft = frozenset(), set()                      # soft: 보내지 않으면 지나가는 번호. 빈 값을 조건에서 빼는 질의(Prisma)에서는 그 아래의 것까지 확인한 것이 아니다
        while True:                                          # 내 프로젝트인지 확인했으면 그 프로젝트의 할 일인지 보는 것도 확인이다: Task.exists({ _id: taskId, project: projectId })
            for f, fill in todo:
                v = self._judge(f, shelf, fill, sure)
                if v is None or not v.ids or not v.gone <= v.ids:
                    continue
                for name, where in sorted(v.ids):
                    if v.miss <= {(name, where)} and name not in out and not (where == "body" and self._unread(f, e)):
                        out[name] = (where, v.wide or any(out[k][1] for k, _w in sure), f, v.at.start_point[0] + 1)
                        soft.update((name,) if v.miss and where != "path" else ())
            now = frozenset((k, x[0]) for k, x in out.items() if k not in soft)
            if now == sure or len(todo) < 2:
                return out, shelf, by
            sure = now

    def _text(self, f: dict) -> str:
        b = self.body(f)
        return b.t(b.node) if b is not None else ""

    def _unread(self, f: dict, e: dict) -> bool:
        """본문을 읽기 전에 도는 자리에 건 함수인가: { onRequest: ownerOnly('memoId') } · app.addHook('preParsing', check). 그때 request.body 는 아직 비어 있다"""
        made = {x["name"] for x in (f, *self.around(f)) if not x["name"].startswith("<")}
        top = self.g.funcs.get(self.g.file_scope.get((e["repo"], e["file"])) or "") or {}
        made |= {v for v, xs in (top.get("assigns") or {}).items() if any(str(x.get("text") or "").partition("(")[0].strip() in made for x in xs)}
        a, z = self._span(e["repo"], e["file"], e["line"])
        said = "\n".join(self.g._file_lines(e["repo"], e["file"])[a - 1:z])
        for k in _SOONER:
            i = said.find(k)
            at = a + said.count("\n", 0, i)
            slot = said[i + len(k):].lstrip(" '\":") if i >= 0 else ""
            slot = slot[:PR.close(slot, 0) + 1] if slot[:1] == "[" else PR.split(slot)[0] if slot else ""
            if slot and (made & set(_names_in(slot)) or f["file"] == e["file"] and f["name"].startswith("<") and at <= f["line"] <= at + slot.count("\n")):
                return True
        return any(c["name"] == "addHook" and len(c["args"]) > 1 and _strip(c["args"][0].get("text") or "") in _SOONER
                   and (made & set(_names_in(c["args"][1].get("text") or "")) or f["file"] == file and c["line"] == f["line"])
                   for file in {e["file"], f["file"]} for c in self.g.calls_in_file(e["repo"], file))

    def _seen(self, f: dict, shelf: dict) -> tuple:
        """달아 둔 것 가운데 이 함수가 읽는 것"""
        t = self._text(f)
        return tuple(sorted((k, how, tuple(sorted(ids))) for k, (how, ids) in shelf.items() if k.partition(".")[2] in t))

    def _eye(self, f: dict, seen: tuple, fill: tuple = (), sure: frozenset = frozenset()) -> Eye | None:
        """한 함수를 같은 것을 넣고 다시 읽지 않는다"""
        k = (f["id"], seen, fill, sure)
        if k not in self._eyes:
            b, put = self.body(f), {nm: (how, frozenset(ids)) for nm, how, ids in seen}
            ps, takes = [_name(p) for p in f.get("params") or ()], self.g.takes.get(f["id"])
            if takes and len(ps) > 2:                        # app.param('memoId', (req, res, next, id) => …) · Koa: (id, ctx, next)
                put[ps[0] if ps[1] in ("ctx", "context", "c") else ps[-1]] = ("raw", frozenset(((takes, "path"),)))
            self._eyes[k] = Eye(self, f, b, put, dict(fill), 0, sure) if b is not None else None
        return self._eyes[k]

    def _judge(self, f: dict, shelf: dict, fill: dict, sure: frozenset = frozenset()) -> V | None:
        t = self._text(f) + " ".join(fill.values()) if sure else ""
        k = (f["id"], self._seen(f, shelf), tuple(sorted(fill.items())), frozenset(x for x in sure if x[0] in t))
        if k not in self._got:
            eye = self._eye(*((f, *k[1:])))
            self._got[k] = eye.passes("end" if eye.b.ends else "next") if eye is not None else None
        return self._got[k]


def _lots(c) -> bool:
    """여러 줄을 돌려주는 부르기인가: db.select().from(memos).where(…) · Memo.find({ … }). 배열의 find((x) => …) 와 …first() 는 하나다"""
    steps, lvl, word = [], 0, ""
    for ch in f"{c.recv}.{c.name}.":
        lvl += (ch in "([{") - (ch in ")]}")
        if not lvl and ch == ".":
            steps.append(word.lower().lstrip("$"))
            word = ""
        elif not lvl and ch not in ")]}":
            word += ch
    one = any(s.startswith(("findone", "findfirst", "findunique", "findbyid", "findbypk", "getby")) or s.endswith(_ONE) for s in steps) or steps[-1] == "get" and "select" in steps
    return not one and (any(s in _MANY for s in steps) or steps[-1] in _NARROW or steps[-1] == "get" and "where" in steps) and not (c.name == "find" and c.nodes and c.nodes[0].type in _LAMBDA)


def _ors(t: str) -> tuple:
    """하나만 맞으면 되는 묶음을 떼어 낸다: { id, OR: [{ a }, { b }] } → ('{ id, OR:  }', [['{ a }', '{ b }']]) · or(a, b)"""
    out, rest, i = [], "", 0 if "or" in t.lower() else len(t)
    while i < len(t):
        j = min((x for ch in "([" if (x := t.find(ch, i)) >= 0), default=-1)
        if j < 0:
            break
        head = t[max(0, j - 12):j].rstrip().lower()
        word = head.rstrip(": ").rstrip("]'\"").rpartition("or")
        if (head.endswith("or") if t[j] == "(" else head.endswith(":") and not word[2]) and word[1] and not word[0][-1:].isalnum() and word[0][-1:] != "_":
            e = PR.close(t, j)
            arms = PR.split(t[j + 1:e])
            out.append(arms if len(arms) != 1 or arms[0][:1] not in "'\"`" else PR.split(arms[0].strip("'\"`")))          # .or('owner_id.eq.1,is_public.eq.true')
            rest += t[i:j]
            i = e + 1
        else:
            rest += t[i:j + 1]
            i = j + 1
    return rest + t[i:] if out else t, [x for x in out if x]


def _loose(t: str) -> bool:
    """질의의 조건이 하나만 맞으면 되는가: WHERE id = ? OR owner_id = ? · .where('id', id).orWhere('owner_id', me). 괄호 안의 OR 은 갈래마다 값을 넣은 것이면 된다"""
    low = " ".join(t.lower().split()) if "or" in t.lower() else ""
    if "orwhere" in low:
        return True
    i = low.find(" where ")
    while i >= 0 and (i := low.find(" or ", i)) >= 0:
        a, d = i, 0
        while a and not (d == 0 and low[a - 1] == "("):      # 이 OR 을 싼 괄호
            a -= 1
            d += (low[a] == ")") - (low[a] == "(")
            if low.startswith(" where ", a):
                return True
        arms = low[a:PR.close(low, a - 1)].split(" or ") if a else [""]
        if not all(any(m in x for m in ("?", "$", ":", "%s", "@")) for x in arms):
            return True
        i += 4
    return False


def _called(t: str, k: str, v: str) -> str:
    """적어 준 함수를 부른 자리를 그 함수의 식으로 바꾼다: pick(req) → req.query.projectId"""
    p, _arrow, body = v.partition("=>")
    p, body, i = p.strip().removeprefix("async").strip(" ()").split(":")[0].strip(), body.strip(), t.find(k + "(")
    if i < 0 or i and (t[i - 1].isalnum() or t[i - 1] in "_$.") or not p.isidentifier() or body[:1] == "{":
        return t
    e = PR.close(t, i + len(k))
    a = t[i + len(k) + 1:e].strip()
    got = body if a == p else a + body[len(p):] if a.isidentifier() and body.startswith(p + ".") else ""
    return f"{t[:i]}({got}){t[e + 1:]}" if got else t


def _given(ps: list, args: list, lead: str = "") -> dict:
    """공장이 받는 이름마다 적어 준 글자나 짧은 함수"""
    out = {}
    for p, t in zip(ps, args):
        t = t.strip()
        if t.startswith("{"):
            put = {k: v for k, v in _pairs(t) if _said(v)}
            out.update({lead + nm: _strip(put[k]) for k, nm in taken(p) if k in put} if p.lstrip().startswith("{") else {f"{lead}{_name(p)}.{k}": _strip(v) for k, v in put.items()})
        elif _said(t) or "=>" in t and len(t) < 160:
            out[lead + _name(p)] = _strip(t) if _said(t) else t
    return out


def _names_in(t: str) -> list:
    return "".join(ch if ch.isalnum() or ch in "_$" else " " for ch in t).split()


def _said(t: str) -> bool:
    """글자로 적은 이름인가: 'memoId'"""
    t = t.strip()
    return len(t) > 2 and t[0] in "'\"`" and t[-1] == t[0] and t[1:-1].replace("_", "").replace("-", "").isalnum()


def _strip(t: str) -> str:
    return str(t).strip().strip("'\"`")


def _quoted(t: str) -> set:
    """글자로 적은 말들: ['admin', 'user'] → {admin, user}"""
    out, i = set(), 0
    while i < len(t):
        if t[i] in "'\"`" and (j := t.find(t[i], i + 1)) > 0:
            out.add(t[i + 1:j].lower())
            i = j
        i += 1
    return out
