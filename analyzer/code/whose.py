"""견주는 값이 누구의 것인가: 주인 확인처럼 적힌 줄이 정말 로그인한 사람을 보는가

  PATCH /entries/:id?requestUserId=…
  const entry = await this.entries.findOne(id);
  if (entry.userId !== requestUserId) throw new ForbiddenException();

이름만 보면 주인 확인이고 logic.scan 도 그렇게 적는다. 그런데 왼쪽은 보낸 번호로 찾은 기록이고 오른쪽은 보낸 값이다. 주인의 번호를 적어 보내면 누구나 지나간다.
기능 하나를 따라가는 keys 가 함수를 지날 때마다, 그 줄에서 견주는 두 값이 어디서 왔는지 부르는 쪽까지 거슬러 올라간다.
모두 요청에서 왔다고 밝혀진 줄만 확인에서 뺀다. 모르는 값이 하나라도 섞였으면 그대로 두고, 같은 함수를 로그인한 사람의 값으로도 부르면 그대로 둔다.
"""
from __future__ import annotations

from .anon import _CALL, _DEFINE, _IF, _INDEX, _LAMBDA, _MEMBER, _NAME, _NEW, _NIL, _NOT, _NUMBER, _QUIET, _RETURN, _STRING, _THROWS
from .conds import _PAIR, _SAME, _UNLESS, _WHEN, Picks, literal, picks_of
from .each import taken as cb_names
from .keys import _DB_DOES, _WRAP, _name, _words, kind, near, taken
from .passes import STOPS
from .reqread import asked, family

NAMED, BESIDE, USED = "소유자 비교로 보이는 조건", "로그인 사용자와 비교/조건", "로그인 사용자 값 사용"          # logic.scan 이 이름만 보고 적는 근거
ME = "me"                                                    # 로그인한 사람의 값이 들었다
NO = frozenset()                                             # 상수뿐이다
FOUND = "·"                                                  # 그 번호로 찾아 온 것: 보낸 값 자체가 아니다
# 보낸 값이라도 누구인지를 증명하는 것일 수 있다: 보낸 토큰으로 찾은 사람은 보낸 번호로 찾은 사람과 다르다
_PROOF = frozenset(("token", "tokens", "jwt", "session", "sessions", "sess", "sid", "auth", "authorization", "bearer", "credential", "credentials", "claim", "claims", "secret", "password", "passwd", "pwd", "pw", "passcode", "pin", "otp", "totp", "hash",
                    "signature", "sig", "sign", "signed", "hmac", "digest", "checksum", "nonce", "key", "apikey", "cookie", "cookies", "header", "headers", "csrf", "captcha", "verification", "verify", "verified", "invite", "invitation", "passphrase", "pass", "code",
                    "decrypt", "decrypted", "decode", "decoded", "encrypted", "unseal", "unsign"))
_ID_CODE = frozenset(("company", "dept", "department", "org", "team", "store", "shop", "item", "product", "order", "country", "bank", "branch", "group", "project", "status", "type"))          # 뒤에 code 가 붙어도 번호일 뿐인 것
# 이 말이 든 부르기는 안에서 로그인한 사람이나 권한을 볼 수 있다
_DOOR = _PROOF - {"code", "key", "sign"} | {"login", "current", "principal", "identity", "me", "whoami", "security", "guard", "policy", "policies", "permission", "permissions", "permit", "permitted", "allowed", "allow", "allows", "can", "access", "role", "roles",
                                            "admin", "acl", "context", "ctx", "cls", "logged", "own", "owns", "authorize", "authorized", "authenticate", "authenticated", "scope", "scoped", "ability", "caller", "viewer"}
_STORE = frozenset(("db", "prisma", "repo", "repository", "repositories", "dao", "mapper", "model", "models", "tx", "trx", "transaction", "em", "entitymanager", "knex", "conn", "connection", "pool", "cursor", "cur", "queries", "qb", "builder", "collection", "coll", "mongo",
                    "mongoose", "sequelize", "orm", "objects", "database", "drizzle", "jdbc", "jdbctemplate", "gorm", "sqlx", "hibernate", "query", "querybuilder"))
_ASIDE = frozenset(("header", "headers", "cookie", "cookies", "meta", "session"))
_OBJECT = frozenset(("object", "dictionary", "hash", "array_creation_expression", "literal_value", "initializer_expression", "anonymous_object_creation_expression"))
_HERE = frozenset(("this", "self", "cls", "super", "base", "me"))
_ROOT = frozenset(("req", "request", "ctx", "context", "c", "g", "session", "res", "response", "app", "env", "info", "event"))
_PLAIN = frozenset(("this", "self", "super", "base", "parent"))
_POURS = ("first", "find", "take", "last", "scan", "get", "one", "all", "select", "decode", "unmarshal", "load", "fetch", "query", "read")          # Go: 넘긴 주소에 찾은 것을 담는 부르기
# 인자에 붙은 표시: 요청의 어디에서 온다는 말과 값의 모양을 확인한다는 말. 이 밖의 표시(@UserIdx)는 서버가 채우는 것일 수 있다
_FROM = frozenset(("request", "path", "query", "form", "body", "param", "params", "args", "arg", "argument", "input", "matrix", "rest", "from", "model", "payload", "part", "field", "fields", "bean", "uploaded", "req", "message", "map",
                   "valid", "validated", "null", "nonnull", "nullable", "blank", "empty", "min", "max", "size", "pattern", "email", "positive", "digits", "length", "range", "date", "format", "schema", "parameter", "name"))
_FILLS = frozenset(("user", "member", "login", "auth", "current", "me", "principal", "account", "jwt", "token", "session", "header", "headers", "cookie", "attribute", "customer", "admin", "claim", "claims"))


def proof(name: str) -> bool:
    """이 이름의 값을 아는 것이 누구인지를 증명하는가"""
    w = set(_words(name))
    return bool(w & _PROOF) and not (w & _PROOF == {"code"} and w & _ID_CODE)


def sent(fn: dict, inputs: list, front: dict) -> dict:
    """처리 함수가 받는 이름마다: 요청이 보낸 값이면 그 이름, 로그인한 사람이면 ME, 증명이거나 누가 채우는지 모르면 None. front: 앞에서 채우거나 확인한 칸 (handed.front)"""
    said = [(_name(p), [set(_words(str(a))) for a in annos]) for p, annos in zip(fn.get("params") or (), fn.get("param_annos") or ()) if annos]
    odd = {nm for nm, ws in said if any(w & _FILLS for w in ws) or not any(w & _FROM for w in ws)}
    out = {}
    for i in inputs:
        nm = i["name"].rstrip("()")
        x = front.get(nm) if not i["whole"] else None
        out[nm] = ME if i.get("who") or i.get("held") else None if i["where"] in _ASIDE or nm in odd or proof(nm) or x and near(x[1], i["where"]) else frozenset((nm,))
    return out


class View:
    """함수 하나를 이번 길로 지나가며 본 것: 이름마다 무엇이 들어 있나. up · call: 부른 쪽과 부른 자리 (콜백이면 자리가 없고 바깥 이름이 그대로 보인다)"""

    def __init__(self, keys, fn: dict, objs: dict, mine: set, up=None, call: dict | None = None):
        self.k, self.fn, self.objs, self.mine, self.up, self.call = keys, fn, objs, mine, up, call
        self.fam, self.told, self.vals = family(fn.get("lang") or ""), set(), {}

    @property
    def body(self):
        return picks_of(self.k.la).reader.of(self.fn)

    def me(self, text: str) -> bool:
        """keys 가 이 함수를 읽던 때의 눈으로 본 로그인한 사람의 값"""
        k = self.k
        was, (k.now, k.at, k.told) = (k.now, k.at, k.told), (self.objs, self.fn, self.told)
        try:
            return k._me(text, self.mine)
        finally:
            k.now, k.at, k.told = was

    # ------------------------------------------------------------------ 식 하나 → ME · None(모른다) · 요청에서의 이름들
    def of(self, n, own=NO, deep: int = 0):
        """own: 콜백이 하나씩 받는 이름들 (무엇인지는 받는 쪽 묶음이 말한다)"""
        b, n = self.body, Picks._bare(n)
        if n is None or deep > 40 or n.end_byte - n.start_byte > 4000:
            return None
        t = n.type
        if t in _NAME:
            return self.name(b.t(n), own, deep)
        if t in _STRING:
            return self.all([c for c in n.named_children if not c.type.startswith(("string", "escape", "heredoc", "line_str"))], own, deep)
        if t in _NIL or t in _NUMBER or not n.named_children and literal(b.t(n)):
            return NO
        if t in _MEMBER or t in _INDEX or t in _CALL:
            return self._reach(n, own, deep)
        if t in _NEW:
            return self.all(b.by[n.id].nodes, own, deep) if n.id in b.by else None
        if t in _LAMBDA:
            box = n.child_by_field_name("body")
            return self.of(box, own | {x for xs in cb_names(n, b.src, b.fam) for x in xs}, deep + 1) if box is not None else None
        if t in _DEFINE:
            return None
        if t in _PAIR:
            return self.of(n.child_by_field_name("value") or n.named_children[-1], own, deep + 1)
        kids = [c for c in n.named_children if c.type not in _QUIET and "type" not in c.type]
        return self.all(kids, own, deep) if kids or t in _OBJECT or t in ("array", "list", "tuple", "arguments") else None

    def all(self, nodes, own=NO, deep: int = 0):
        out = NO
        for x in nodes:
            v = self.of(x, own, deep + 1)
            if not isinstance(v, frozenset):
                return v
            out |= v
        return out

    def _reach(self, n, own, deep: int):
        """a.b · a["b"] · a.b(…)"""
        b = self.body
        s, c, given = b.t(n), b.by.get(n.id), NO
        if c is not None:
            args = [x for x in c.nodes if not (b.fam == "go" and self._ctx(b.t(x)) and set(_words(c.recv)) & _STORE)]
            given = self.all(args, own, deep)
            if not isinstance(given, frozenset):
                return given
        if not given and (head := Picks._head(s)):
            root, mem, _at = head
            names = [m for m, via in mem if via != "()"]
            path, where = asked(root, mem, self.fam) if root not in self.objs else ([], "")
            if path or where:                                # req.query.userId · params[:id] · request.args.get("id")
                return None if where in _ASIDE else self._asked(path[-1], where) if path else frozenset((root,))
            if names and self._sent_box(root, own, deep):    # dto.userId · dto.getUserId()
                return self._field_of(root, names[-1])
        if c is None:
            if self.me(s):
                return ME
            if n.type in _MEMBER:
                obj, last, _soft = b.run._parts_of(n)
                return self.field(obj, last, own, deep)
            kids = [x for x in n.named_children if x.type not in _QUIET]
            last = b.t(kids[-1]).strip("\"'`:[] ") if len(kids) > 1 else ""
            return self.field(kids[0], last, own, deep) if kids and last.isidentifier() and literal(b.t(kids[-1])) else self.all(kids, own, deep) if kids else None
        name, recv, _nodes, _soft = b.run._parts(n)
        said = f"{b.t(recv)}.{name}" if recv is not None else name
        if self.me(said + "()" if given else s):
            return ME
        if given:
            if name.lower() in _SAME or name in _WRAP:       # String(userId) · new ObjectId(id)
                return given
            got = self._served(recv, name, said, own, deep)
            return frozenset(FOUND + x.lstrip(FOUND) for x in given | got) if isinstance(got, frozenset) else got
        v = self.of(recv, own, deep + 1) if recv is not None and not proof(name) else None          # entry.getUser().getId()
        return v or None                                     # 아무것도 넘기지 않은 부르기가 무엇을 돌려주는지는 모른다: getUserId()

    @staticmethod
    def _ctx(text: str) -> bool:
        return text in ("ctx", "c") or text.endswith(("Context()", ".Background()", ".TODO()"))

    def _served(self, recv, name: str, said: str, own, deep: int):
        """보낸 번호를 받아 일하는 쪽이 저장소나 서비스인가. 신원이나 권한을 다루는 이름이면 안에서 무엇을 보는지 모른다"""
        w = set(_words(said))
        if w & _STORE or "session" in w and name.lower() in _DB_DOES | {"get", "scalars"}:
            return NO
        if w & _DOOR:
            return None
        head = Picks._head(self.body.t(recv)) if recv is not None else None
        return self.of(recv, own, deep + 1) if head and head[0] not in own and head[0] not in _PLAIN and self._holds(head[0], deep) is not None else NO

    def _sent_box(self, nm: str, own, deep: int) -> bool:
        """요청 묶음을 담은 이름인가. 찾아 온 기록에 보낸 값을 넣은 것(order.setMemo(req.getMemo()))은 묶음이 아니다"""
        return nm in self.objs and nm not in own and isinstance(v := self.name(nm, own, deep), frozenset) and not any(x[0] == FOUND for x in v)

    def _asked(self, key: str, where: str):
        """요청에 적어 보낸 한 칸. 앞에서 서버가 채우거나 확인했으면 보낸 값이 아니다"""
        x = self.k.front.get(key)
        return None if proof(key) else frozenset((key,)) if x is None or not near(x[1], where) else ME if x[0] else None

    def _field_of(self, box: str, key: str):
        """요청 묶음의 한 칸"""
        return ME if key in self.objs[box].mine else self._asked(key, self.objs[box].where)

    def field(self, obj, key: str, own=NO, deep: int = 0):
        """식의 한 칸: entry.userId · { id, userId: dto.userId }.userId"""
        b, obj = self.body, Picks._bare(obj)
        if obj is None or proof(key) or deep > 40:
            return None
        if obj.type in _OBJECT:
            return self._picked(obj, key, own, deep)
        if obj.type in _NAME:
            nm = b.t(obj).lstrip("$&*")
            if self._sent_box(nm, own, deep):
                return self._field_of(nm, key)
            puts = [p.val for p in b.puts if not p.pair and p.to.strip().lstrip("$&*") == nm] if nm not in own else []
            if len(puts) == 1 and (one := Picks._bare(puts[0])) is not None and one.type in _OBJECT:
                return self._picked(one, key, own, deep)
            if not puts and self.call is not None and nm not in own and any(_name(p) == nm for p in self.fn.get("params") or ()):
                return self.param(nm, key)
        elif (head := Picks._head(b.t(obj))) and head[0] not in self.objs:                  # const { userId } = req.body
            path, where = asked(head[0], head[1], self.fam)
            if where and not path:
                return None if where in _ASIDE else self._asked(key, where)
        return self.of(obj, own, deep + 1)

    def _picked(self, obj, key: str, own, deep: int):
        """적어 만든 묶음에서 그 칸의 값"""
        b, rest = self.body, None
        for x in obj.named_children:
            if x.type in _PAIR:
                k = x.child_by_field_name("key") or x.child_by_field_name("name") or x.named_children[0]
                if b.t(k).strip("\"'`:[] ") == key:
                    return self.of(x, own, deep + 1)
            elif x.type in _NAME and b.t(x) == key:
                return self.of(x, own, deep + 1)
            elif "spread" in x.type or "splat" in x.type:
                rest = x.named_children[0] if x.named_children else None
        return self.field(rest, key, own, deep + 1) if rest is not None else None

    # ------------------------------------------------------------------ 이름 하나
    def name(self, nm: str, own=NO, deep: int = 0):
        nm = nm.lstrip("$&*")
        if nm in own:
            return NO
        if nm not in self.vals:
            self.vals[nm] = NO                               # userId = Number(userId)
            self.vals[nm] = self._name_of(nm, deep)
        return self.vals[nm]

    def _name_of(self, nm: str, deep: int):
        if nm in self.mine:
            return ME
        if nm in _HERE or nm.startswith("@") and self._holds(nm, deep) is None:
            return None
        got = self._holds(nm, deep)
        if isinstance(got, frozenset) and got:               # 이름이 currentUserId 여도 요청에서 온 값이다
            return got
        if self.me(nm):
            return ME
        if got is not None:
            return got if got != "?" else None
        if nm in self.objs:                                  # var req OrderReq; c.ShouldBindJSON(&req)
            return self.k.sent.get(nm, frozenset((nm,))) if self.up is None else frozenset((nm,))
        if self.up is not None and self.call is None:        # 콜백 안에서 바깥 이름을 쓴다
            return self.up.name(nm, NO, deep)
        # 함수 밖에 적은 이름: 프로그램이 도는 동안 바뀌지 않는다. Java · C# 은 클래스의 필드일 수 있다
        fixed = nm[:1].isupper() or self.fam in ("js", "python", "go") and nm not in _ROOT and not set(_words(nm)) & _DOOR and not self._outer(nm)
        return NO if fixed else None

    def _holds(self, nm: str, deep: int):
        """이 함수가 그 이름에 담은 것. 담지 않았으면 None, 담았는데 모르면 "?" """
        b, out = self.body, []
        for p in b.puts:
            to = p.to.strip().lstrip("$&*") if not p.pair else ""
            if to == nm:
                out.append(self.of(p.val, NO, deep + 1))
            elif to[:1] == "{" and nm in to:                 # const { userId } = dto
                out += [self.field(p.val, k, NO, deep + 1) for k, x in taken(to) if x == nm]
            elif "," in to and nm in [x.strip(" []()$") for x in to.split(",")]:             # entry, err := repo.Get(id)
                out.append(self.of(p.val, NO, deep + 1) if b.fam != "go" or to.split(",")[0].strip() == nm else None)
        out += [self.of(seq, NO, deep + 1) for names, seq in b.turns if nm in names]
        if b.fam == "go" and nm not in self.objs:            # var o Order; db.First(&o, req.ID)
            out += [self.of(c.node, NO, deep + 1) for c in b.calls if "&" + nm in c.args and c.name.lower().startswith(_POURS)]
        if any(nm == _name(p) or p.lstrip().startswith("{") and nm in [x for _k, x in taken(p)] for p in self.fn.get("params") or ()):
            out.append(self.param(nm))
        if not out:
            return None
        return ME if ME in out else "?" if None in out else frozenset().union(*out)

    def _outer(self, nm: str) -> bool:
        """이 함수를 감싼 함수의 이름인가"""
        fn = self.fn
        return any(f is not fn and f["kind"] != "file" and f["line"] <= fn["line"] and (f.get("end_line") or 0) >= (fn.get("end_line") or 0) and (nm in (f.get("assigns") or {}) or any(nm in _bits(p) for p in f.get("params") or ()))
                   for f in self.k.g.funcs_in_file(fn["repo"], fn["file"]))

    def param(self, nm: str, key: str = ""):
        """인자로 받은 값. 부른 자리에서 무엇을 넘겼는지 본다"""
        for j, p in enumerate(self.fn.get("params") or ()):
            k = next((k for k, x in taken(p) if x == nm), None) if p.lstrip().startswith("{") else "" if _name(p) == nm else None
            if k is None:
                continue
            if self.up is None:
                return self.k.sent[nm] if nm in self.k.sent else frozenset((nm,)) if nm in self.objs else None
            return self.up._handed(self.call, j, nm, k or key) if self.call is not None else None
        return None

    def _handed(self, c: dict, j: int, nm: str, key: str):
        """이 함수가 부르는 자리의 j 번째 인자"""
        b, last = self.body, c["name"].rpartition(".")[2].rpartition("::")[2]
        got = [x for x in b.calls if x.line == c["line"] and x.name.rpartition(".")[2].rpartition("::")[2] == last] if b is not None else []
        got = [x for x in got if [y[:40] for y in x.args] == [(a.get("text") or "")[:40] for a in c["args"]]] or got
        if not got:
            return None
        named = {b.t(x.child_by_field_name("name")): x for x in got[0].nodes if x.type in ("keyword_argument", "named_argument") and x.child_by_field_name("name") is not None}
        a = named.get(nm) or (got[0].nodes[j] if j < len(got[0].nodes) and got[0].nodes[j] not in named.values() else None)
        if a is None:
            return None
        a = a.child_by_field_name("value") or a.named_children[-1] if a.type in ("keyword_argument", "named_argument") else a
        return self.field(a, key) if key else self.of(a)

    def renamed(self, names) -> set:
        """이름은 로그인한 사람 같지만 요청이 보낸 값인 것: update(id, currentUserId) 를 dto.userId 로 부른다"""
        return {nm for nm in names if nm not in self.mine and self.k.looks(nm) and self.body is not None and isinstance(v := self.name(nm), frozenset) and v}

    def sees(self, names) -> tuple:
        """가를 근거가 있는 함수면 인자마다 넘어온 것. 같은 함수를 다른 값으로 다시 부른 것을 알아본다"""
        s = self.k.la._scan_cache.get(self.fn["id"]) if self.call is not None else None
        return tuple(self.param(p) for p in names) if s and any(x["detail"] in (NAMED, BESIDE) for x in s["owner_cmp"]) else ()

    # ------------------------------------------------------------------ 적어 둔 근거를 가른다
    def weigh(self) -> None:
        """logic.scan 이 이름만 보고 이 함수에 적은 근거를, 이번 길에서 넘어온 값으로 다시 본다"""
        k, s = self.k, self.k.la._scan_cache.get(self.fn["id"])
        rows = [x for x in s["owner_cmp"] if x["detail"] in (NAMED, BESIDE)] if s else ()
        used = [x for x in s["principal"] if x["detail"] == USED] if s else ()
        if not rows and not (used and self.told):
            k.kept.update(("principal", x["file"], x["line"]) for x in used)
            return
        fake = {}
        for x in rows:
            got = self._line(x["line"], x["code"]) if self.body is not None else None
            self._put("owner_cmp", x, got)
            if got:
                fake[x["line"]] = got
        for x in used:                                       # 로그인한 사람의 이름이 가려지면 남는 것이 없다
            self._put("principal", x, None if not self.told or self.me(x["code"]) else (frozenset(self.told), ""))
        for x in s["role"]:
            if x["kind"] == "deny":
                self._put("role", x, self._denied(x["line"], fake) if fake else None)

    def _put(self, what: str, x: dict, got: tuple | None) -> None:
        at = (what, x["file"], x["line"])
        if got is None:
            self.k.kept.add(at)
        else:
            self.k.fake[at] = (self.fn["id"], *got, x)

    def _line(self, no: int, said: str) -> tuple | None:
        """그 줄에서 견주는 것이 모두 요청에서 왔는가 → (요청에서의 이름들, 주인 번호 자리에 보낸 이름). 아니거나 모르면 None"""
        b, out, sent = self.body, set(), ""
        cs = [c for c in b.cmps if c.line == no]
        box = next((n for n in self._at(no, _IF) if b.split(n)[0] is not None), None)
        cond = b.split(box)[0] if box is not None else None
        asks = [c.node for c in b.calls if cond is not None and cond.start_byte <= c.node.start_byte < cond.end_byte]
        if cs and not all(isinstance(self.of(n), frozenset) for n in asks):            # if (item.type === "team" && (await checkTeamAccess(item, userId))): 확인은 부르기가 한다
            return None
        for c in cs:
            sides = self._sides(c)
            x, y = (self.of(z) for z in sides)
            if not isinstance(x, frozenset) or not isinstance(y, frozenset):
                return None
            out |= x | y
            for a, z, row in ((x, y, sides[0]), (y, x, sides[1])) if not sent and self._bars(c, box) else ():          # 한쪽은 찾아 온 기록의 사람 칸, 다른 쪽은 보낸 값
                if any(v[0] == FOUND for v in a) and len(z) == 1 and (one := next(iter(z)))[0] != FOUND and "who" in (kind(one), kind(b.t(row).rstrip("()").rpartition(".")[2].rpartition(">")[2].removeprefix("get"))):
                    sent = one
        if cs:
            return ({v.lstrip(FOUND) for v in out}, sent) if out else None
        if cond is None or asks or self.me(said):
            return None
        got = self.of(cond)                                  # if (userId) where.userId = userId
        return ({v.lstrip(FOUND) for v in got}, "") if isinstance(got, frozenset) and got else None

    def _bars(self, c, box) -> bool:
        """다르면 돌려보내거나 같을 때만 일하는 비교인가. 같으면 돌려보내는 것(이미 주인이다)은 남을 막지 않는다"""
        b = self.body
        if box is None:                                      # abort_if($memo->user_id !== $request->user_id, 403)
            return any(x.line == c.line and x.name.lower() in _UNLESS | _WHEN for x in b.calls)
        cond, yes, _no = b.split(box)
        same, n = c.op == "==", c.node
        while n is not None and cond.start_byte <= n.start_byte and n.end_byte <= cond.end_byte:
            same, n = same != (n.type in _NOT and b.t(n).lstrip().startswith(("!", "not "))), n.parent
        same = same != ("unless" in box.type)
        return c.op in ("==", "!=") and (not STOPS.search(b.t(yes)[:240]) if same else bool(b.leaves(yes)))

    def _sides(self, c) -> list:
        b = self.body
        if (call := b.by.get(c.node.id)) is None:
            a, _op, z = b.two(c.node)
            return [a, z]
        recv = b.run._parts(c.node)[1]
        return [recv, call.nodes[0]] if len(call.nodes) == 1 else call.nodes[:2]

    def _at(self, no: int, types) -> list:
        """그 줄에서 시작하는 마디들, 바깥 것부터"""
        out, stack = [], [self.body.node]
        while stack:
            n = stack.pop()
            if n.start_point[0] < no <= n.end_point[0] + 1:
                if n.start_point[0] == no - 1 and n.type in types:
                    out.append(n)
                stack.extend(reversed(n.named_children))
        return out

    def _denied(self, no: int, fake: dict) -> tuple | None:
        """그 줄의 거절(403)이 요청에서 온 값끼리의 비교만으로 정해지는가"""
        at = self._at(no, _THROWS | _RETURN | _CALL | _NEW)
        needs = self.body.needs(at[0]) if at else []
        vals = [self.of(x.node) for x in needs]
        if not at or not all(isinstance(v, frozenset) for v in vals) or no not in fake and not any(x.line in fake for x in needs):
            return None
        return {v.lstrip(FOUND) for vs in vals for v in vs}.union(*(fake[x][0] for x in {no, *(n.line for n in needs)} if x in fake)), ""


def _bits(p: str) -> list:
    return [x for _k, x in taken(p)] if p.lstrip().startswith("{") else [_name(p)]
