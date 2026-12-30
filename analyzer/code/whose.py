"""견주는 값이 누구의 것인가: 주인 확인처럼 적힌 줄이 정말 로그인한 사람을 보는가

  PATCH /entries/:id?requestUserId=…
  const entry = await this.entries.findOne(id);
  if (entry.userId !== requestUserId) throw new ForbiddenException();

이름만 보면 주인 확인이고 logic.scan 도 그렇게 적는다. 그런데 왼쪽은 보낸 번호로 찾은 기록이고 오른쪽은 보낸 값이다. 주인의 번호를 적어 보내면 누구나 지나간다.
기능 하나를 따라가는 keys 가 함수를 지날 때마다, 그 줄에서 견주는 두 값이 어디서 왔는지 부르는 쪽까지 거슬러 올라간다.
모두 요청에서 왔다고 밝혀진 줄만 확인에서 뺀다. 모르는 값이 하나라도 섞였으면 그대로 두고, 같은 함수를 로그인한 사람의 값으로도 부르면 그대로 둔다.

사람이라는 말은 나오는데 누구의 것인지 견주지는 않는 줄도 있다 (Row.idle): 로그인했는지 · 값이 있는지만 본다, 로그인한 사람을 꺼내 담거나 다른 함수에 넘기기만 한다, 그런 사람이 없다고 알리기만 한다.

제대로 견주어도 지나갈 길이 남은 것이 있다 (View.ajar): 아니라고 답만 보내고 멈추지 않는다, 요청에 값 하나를 더 보내면 견주지 않는다.
"""
from __future__ import annotations

from .anon import _BINARY, _BLOCKS, _CALL, _CASE, _DEFINE, _IF, _INDEX, _LAMBDA, _MEMBER, _NAME, _NEW, _NIL, _NOT, _NUMBER, _QUIET, _RETURN, _STRING, _SWITCH, _THROWS
from .conds import _LIFT, _PAIR, _SAME, _STOPS, _UNLESS, _WHEN, Picks, literal, picks_of
from .each import taken as cb_names
from .keys import _DB_DOES, _WRAP, ROLE, _name, _words, kind, near, taken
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


# 값이 있는지 · 모양이 맞는지만 보는 부르기, 로그인했는지만 보는 부르기
_LOOKS_AT = frozenset(("hastext", "haslength", "isblank", "isempty", "isnull", "isnotblank", "isnotempty", "nonnull", "isnil", "isset", "empty", "notempty", "len", "length", "size", "trim", "strip", "trimspace", "ispresent", "present", "blank", "nil",
                       "isnan", "isinteger", "isnumber", "isstring", "isuuid", "isvalidobjectid", "isnumeric", "isnullorempty", "isnullorwhitespace", "isundefined", "isdefined", "isinstance", "is_string", "is_numeric", "is_null", "is_int", "hasattr",
                       "bool", "boolean"))
_LOGGED = frozenset(("isloggedin", "is_logged_in", "loggedin", "logged_in", "islogin", "isauthenticated", "is_authenticated", "authenticated", "isguest", "guest", "isanonymous", "is_anonymous", "isauth", "signed_in", "issignedin", "user_signed_in"))
# 사람 하나를 가리키는 말. 로그인한 사람을 꺼내는 부르기의 이름과 받는 쪽에는 이런 말만 나온다. 다른 말이 섞이면(getMembership · orderService) 다른 것을 찾는 부르기다
_PEOPLE = frozenset(("user", "member", "account", "username", "userid", "customer", "employee", "principal", "identity", "session", "auth", "authentication", "claims", "claim", "me", "uid", "operator"))
_ASKS_FOR = _PEOPLE | frozenset(("users", "get", "find", "fetch", "load", "read", "require", "resolve", "extract", "one", "first", "unique", "by", "from", "of", "id", "name", "email", "uuid", "no", "seq", "or", "throw", "fail", "optional", "server", "my",
                                 "the", "current", "logged", "in", "login", "active", "authenticated", "token", "request", "req", "context", "ctx", "info", "details", "detail", "data", "self", "security", "holder", "util", "utils", "service", "repo",
                                 "repository", "dao", "mapper", "manager", "store", "db", "prisma", "this", "string", "must", "value", "c", "g", "supabase", "jwt", "helper", "helpers", "provider", "facade", "model", "code", "key", "clerk", "shared", "common"))
_BAG = frozenset(("get", "value", "locals", "mustget", "getstring", "getint", "getint64", "getuint", "getattribute", "getheader", "header", "cookie"))          # 요청에 실어 둔 것을 이름으로 꺼낸다: c.Locals("user_id")
_REQS = frozenset(("req", "request", "ctx", "context", "c", "r", "g", "w", "res", "response", "httprequest", "httpcontext", "exchange", "headers", "cookies", "tx", "db"))
_SAYS = frozenset(("log", "info", "warn", "warning", "error", "debug", "trace", "fatal", "track", "audit", "printf", "println", "print"))
_ID_WORD = frozenset(("id", "no", "seq", "idx", "uuid", "guid", "uid", "sub", "key", "code", "name", "email", "num", "string", "to", "get", "current", "login", "logged"))
_NUMBERS = frozenset(("id", "no", "seq", "idx", "uuid", "guid", "uid", "pk"))
_SCALAR = frozenset(("", "0", "uuid.nil", "guid.empty", "primitive.nilobjectid", "string.empty"))          # 글이나 번호가 비었다
_MIGHT = ROLE | {"access", "allowed", "allow", "can", "scope", "scopes", "own", "owns", "level", "policy", "acl", "privileged", "rol"}
_FINDERS = ("get", "find", "fetch", "load", "list", "select", "query", "search", "read", "lookup", "where", "filter", "exists", "count", "first", "one")
# 응답을 보내는 부르기
_REPLIES = frozenset(("res", "resp", "response", "reply", "rep", "w", "c", "ctx", "http", "httpservletresponse", "httpresponse"))
_ANSWERS = frozenset(("send", "json", "status", "sendstatus", "end", "render", "redirect", "senderror", "setstatus", "sendredirect", "error", "abortwithstatus", "abortwithstatusjson", "abortwitherror", "writeheader", "string", "code", "type", "header",
                      "http_response_code", "head", "redirect_to", "send_error", "jsonify", "jsonresponse", "make_response", "httpresponseforbidden", "httpresponsenotfound", "set", "indentedjson", "nocontent"))
_BARE_REPLY = frozenset(("jsonify", "JsonResponse", "make_response", "http_response_code", "header", "head", "render", "redirect_to", "send_error", "HttpResponseForbidden", "HttpResponseNotFound"))
_REFUSES = ("401", "403", "404", "forbidden", "unauthor", "notfound", "not_found", "not found", "denied", "location:", "redirect")
_WRITES = ("assign", "init", "create", "add", "insert", "save", "update", "delete", "remove", "revoke", "send", "publish", "notify", "record", "register", "push", "mark", "store")
_ASKING = ("is", "has", "can", "check", "verify", "validate", "ensure", "assert", "require", "authorize", "guard", "equal", "match")


def terms(b, n, want: bool | None = None) -> list:
    """조건을 이루는 낱낱의 것: !a && (b || c) → a, b, c. want 를 주면 그렇게 되는 데 하나만 맞아도 되는 것끼리만 나눈다: !(a && b) 는 a 가 아니기만 해도 된다"""
    while (n.type in _LIFT or n.type in ("condition_clause", "then")) and n.named_child_count == 1:
        n = n.named_children[0]
    if n.type in _NOT and n.named_children and b.t(n).lstrip().startswith(("!", "not ")):
        return terms(b, n.named_children[-1], None if want is None else not want)
    if n.type in _BINARY:
        a, op, z = b.two(n)
        if a is not None and op in ("&&", "||", "and", "or") and (want is None or want == (op in ("||", "or"))):
            return terms(b, a, want) + terms(b, z, want)
    return [n]


class Row:
    """로그인한 사람이나 주인이라는 말이 나온 줄이 정말 무엇을 견주는가. mine: 로그인한 사람을 담은 이름들, me: 로그인한 사람을 가리키는 글인가"""

    def __init__(self, la, fn: dict, mine, me):
        self.la, self.fn, self.mine, self.me = la, fn, mine, me

    @property
    def b(self):
        return picks_of(self.la).reader.of(self.fn)

    def idle(self, no: int, more=()) -> bool:
        """누구의 것인지 견주는 것이 없는 줄인가. more: 여기까지 읽으며 알게 된, 로그인한 사람을 담은 이름들. 모르면 False"""
        b, self.mine = self.b, {*self.mine, *more}
        if b is None or b.fam == "go":                       # Go 는 앞에 선 미들웨어가 확인하는 앱이 많은데 아직 그 안을 읽지 못한다
            return False

        def on(n) -> bool:
            return n is not None and n.start_point[0] < no <= n.end_point[0] + 1
        way, n = [], b.node                                  # 이 줄을 지나는 마디들, 바깥 것부터
        while n is not None:
            way.append(n)
            n = next((k for k in n.named_children if on(k)), None)
        for n in reversed(way):
            if n.type not in _IF or not on(cond := b.split(n)[0]):
                continue
            _c, yes, alts = b.split(n)
            put = n.child_by_field_name("initializer")       # Go: if user, ok := ctx.Value(key).(User); ok
            said = [x for x in (yes, *alts) if on(x) and x.start_point[0] == no - 1 and x.start_byte > cond.end_byte and not b.leaves(x) and self.me(b.t(x)[:400]) and not self._only(x)]
            atoms = [a for a in terms(b, cond) if on(a)]
            return bool(atoms) and not said and all(map(self._void, atoms)) and (put is None or not on(put) or self._still(put, on))
        if any(n.type in _THROWS or n.type in _CALL and (c := b.by.get(n.id)) and c.name.lower() in _STOPS for n in way):          # throw new UserNotFound(userId): 까닭은 앞줄의 조건에 있다
            return not any(on(c.node) for c in b.cmps)
        at = max(i for i, n in enumerate(way) if not i or n.type in _BLOCKS)
        return at + 1 < len(way) and self._still(way[at + 1], on)

    def _still(self, n, on) -> bool:
        """이 줄이 하는 일이 로그인한 사람을 꺼내 담거나 넘기는 것뿐인가"""
        b = self.b
        calls = [c for c in b.calls if on(c.node) and n.start_byte <= c.node.start_byte and c.node.end_byte <= n.end_byte]
        bags = [c.node for c in calls if self._bag(c)]
        calls = [c for c in calls if not any(x.start_byte <= c.node.start_byte and c.node.end_byte < x.end_byte for x in bags)]          # r.URL.Query().Get("user_id")
        return bool(calls) and not any(on(c.node) for c in b.cmps) and all(self._asks(c) or self._hands(c) for c in calls)

    def _void(self, n) -> bool:
        """있는지 없는지, 정해 둔 값인지만 보는가"""
        b, t = self.b, self.b.t(n)
        if set(_words(t[:300])) & _MIGHT:
            return False
        if any(c.node.id == n.id for c in b.cmps):
            x, y = self._two(n)
            if x is None or y is None:
                return False
            for one, other in ((x, y), (y, x)):
                s = b.t(other).strip()
                if s.strip("\"'`").lower() in _SCALAR - {"0"} and ((x := Picks._bare(one)).type in _MEMBER or x.type in _NAME and self._given(b.t(x))):          # agent.OrganizationID == uuid.Nil
                    return True
                if literal(s) or s.lower() in _SCALAR or other.type in _STRING or self._fixed(s):          # userId == "" · ownerId == DEFAULT_USER_ID · clientId.length === 0
                    return self._thing(self._size(one))
            return False
        if n.type in _CALL:
            c = b.by.get(n.id)
            if c is not None and c.name.lower() in ("contains", "includes", "has") and len(c.args) == 1 and self._fixed(c.args[0]):          # userIds.contains(DEFAULT_USER_ID)
                return True
            return c is not None and (c.name.lower().rstrip("?") in _LOGGED or self._thing(n))
        if " instanceof " in t:
            return self._person(t.partition(" instanceof ")[0])
        return self._thing(n)

    @staticmethod
    def _fixed(s: str) -> bool:
        """이름 붙여 둔 상수인가: DEFAULT_USER_ID · Status.CLOSED"""
        last = s.strip().rpartition(".")[2].rpartition("::")[2]
        return last.isidentifier() and last.upper() == last and len(last) > 2

    def _size(self, n):
        """len(x) · x.length · typeof x → x"""
        b, n = self.b, Picks._bare(n)
        if n.type in _CALL and (c := b.by.get(n.id)) is not None and c.name.lower() in ("len", "length", "size", "count", "strlen", "trim", "typeof"):
            return c.nodes[0] if c.nodes else b.run._parts(n)[1] or n
        if n.type in _MEMBER and b.t(n).endswith((".length", ".size")):
            return n.named_children[0]
        return n.named_children[-1] if n.type in _NOT and n.named_children else n

    def _thing(self, n) -> bool:
        """있는지를 보는 것이 곧 확인이 되지는 않는 값인가: 사람의 번호 · 번호 하나 · 로그인한 사람에게 달린 값. 나와 번호로 찾은 기록(member)이면 있는지 보는 것이 곧 확인이다"""
        b, n = self.b, Picks._bare(n)
        if n is None:
            return False
        t = b.t(n).strip()
        if n.type in _CALL:
            c = b.by.get(n.id)
            if c is None:
                return False
            if c.name.lower().rstrip("?") in _LOOKS_AT:
                on = c.nodes or [b.run._parts(n)[1]]
                return on[0] is not None and self._thing(on[0])
            return self._asks(c) or not c.args and c.name.startswith("get") and (self._person(t) or bool(set(_words(c.name)) & _NUMBERS))
        if n.type not in _NAME | _MEMBER | _INDEX or (got := Picks._head(t)) is None:
            return literal(t)
        if self.me(t) or t.lstrip("$") in ("ok", "found"):
            return True
        return (self._person(t) or bool(set(_words(got[1][-1][0] if got[1] else got[0])) & _NUMBERS)) and (bool(got[1]) or self._given(got[0]))

    def _given(self, name: str) -> bool:
        """이 이름에 담긴 것이 다른 번호로 찾아온 것은 아닌가"""
        b, name = self.b, name.lstrip("$@")
        for p in b.puts:
            if p.pair or p.val is None or name not in (x.strip().lstrip("$@") for x in p.to.strip("[]{}() ").split(",")):
                continue
            for c in b.calls:
                if p.val.start_byte <= c.node.start_byte and c.node.end_byte <= p.val.end_byte and not self._bag(c) and not self._asks(c) and c.name.lower().startswith(_FINDERS) and not all(map(self._only, c.nodes)):
                    return False
        return True

    def _two(self, n) -> tuple:
        b = self.b
        if (c := b.by.get(n.id)) is None:
            a, _op, z = b.two(n)
            return a, z
        return (b.run._parts(n)[1], c.nodes[0]) if len(c.nodes) == 1 else c.nodes[:2] if len(c.nodes) > 1 else (None, None)

    def _person(self, t: str) -> bool:
        """사람이나 사람의 번호 그 자체인가: user · req.user.id · entry.ownerId. 역할 · 소속 · 찾은 수는 아니다"""
        if (got := Picks._head(t)) is None:
            return False
        names = [got[0], *(m for m, _via in got[1])]
        while len(names) > 1 and set(_words(names[-1])) <= _ID_WORD:          # user.id → user
            names.pop()
        w = set(_words(names[-1].rstrip("0123456789"))) - _ID_WORD
        return w <= _PEOPLE | {"owner", "author", "creator"} if w else names[-1] in self.mine or len(names) == 1

    def _bag(self, c) -> bool:
        """요청에 실어 둔 것을 이름으로 꺼내는가: c.Locals("user_id") · r.URL.Query().Get("user_id") · ctx.Value(userKey)"""
        low = c.name.lower()
        return low in _BAG and bool(c.args) and literal(c.args[0]) or low == "value" and bool(set(_words(c.recv)) & {"ctx", "context"})

    def _asks(self, c) -> bool:
        """로그인한 사람을 꺼내는 부르기인가: getUserId(req) · this.users.findOne(req.user.id). 다른 번호도 넘기면 그 번호로 거르는 것일 수 있다"""
        if self._bag(c):
            return True
        w = set(_words(c.recv.replace("()", "")[-60:] + "." + c.name))
        return bool(w & (_PEOPLE | {"users"})) and w <= _ASKS_FOR and all(map(self._only, c.nodes))

    def _only(self, n) -> bool:
        """로그인한 사람의 값과 요청과 상수뿐인가"""
        b, n = self.b, Picks._bare(n)
        if n is None:
            return False
        t = b.t(n)
        if n.type in _PAIR:
            return self._only(n.child_by_field_name("value") or n.named_children[-1])
        if n.type in _OBJECT or n.type in ("array", "list"):
            return all(self._only(k) for k in n.named_children)
        if n.type in _CALL and (c := b.by.get(n.id)) is not None:
            return self._asks(c)
        return literal(t) or n.type in _STRING or n.type in _NAME | _MEMBER and (t.lower() in _REQS or t.partition(".")[0].lstrip("$") in self.mine or bool(self.me(t)))

    def _hands(self, c) -> bool:
        """넘기기만 하는 부르기인가: 칸을 채우거나 기록을 남긴다. 무엇을 하는지 읽은 함수에 넘기는 것이면 확인은 그 함수에서 찾는다"""
        low = c.name.lower()
        if low in _SAYS or low.startswith("set") and len(c.args) == 1:
            return True
        if low.startswith(_FINDERS + _ASKING) or set(_words(c.name)) & _DOOR and not low.startswith(_WRITES):
            return False
        g, nos = self.la.g, self.la.nos
        for x in g._calls_by_caller.get(self.fn["id"], ()):
            if x["line"] == c.line and x["name"].rpartition(".")[2] == c.name:
                return any(e["type"] == "call" and e.get("confidence") != "low" and g.funcs.get(e["dst"], {}).get("has_body", True) for e in g.fwd_by_call(self.fn["id"]).get(nos.of(x), ()))
        return False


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
            loose = self.ajar(x["line"])
            if loose:
                k.open(x, *loose)
            got = (frozenset(), "") if loose else self._line(x["line"], x["code"]) if self.body is not None else None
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

    # ------------------------------------------------------------------ 견주어도 지나갈 길
    def ajar(self, no: int) -> tuple:
        """그 줄에서 시작하는 조건이 주인을 견주어도 지나갈 길이 남는가 → (까닭, 조건이 끝나는 줄). 없거나 모르면 ()"""
        b = self.body
        box = next((n for n in self._at(no, _IF) if b.split(n)[0] is not None), None) if b is not None else None
        cond, yes, alts = b.split(box) if box is not None else (None, None, None)
        if yes is None or alts or not self._mine_in(cond):
            return ()
        stop, end = bool(b.leaves(yes)), cond.end_point[0] + 1
        if not stop and self._only_says(yes) and self._goes_on(box):
            return "아니라고 답만 보내고 멈추지 않아서 그 아래 코드가 그대로 돈다", end
        ways = terms(b, cond, (not stop) != ("unless" in box.type))          # 하나만 맞아도 지나가는 것들
        asks = [w for w in ways if self._mine_in(w)]
        used = {x.lstrip(FOUND) for w in asks for x in self._sent_in(w)}
        for w in ways if asks and len(ways) > len(asks) else ():
            if w not in asks and isinstance(v := self.of(w), frozenset) and v and not any(x[0] == FOUND for x in v) and not v & used:
                return f"요청에 {', '.join(sorted(v))} 값을 어떻게 적어 보내느냐에 따라 이 확인을 건너뛸 수 있다", end
        return ()

    def fork(self, at: int, to: int):
        """앞줄을 지나가면 뒷줄은 지나가지 않게 가르는 조건. 없으면 None: if (x) { 앞줄 } else { 뒷줄 } · if (x) { 앞줄; return } 뒷줄"""
        def on(n, no):
            return n is not None and n.start_point[0] < no <= n.end_point[0] + 1
        b, n = self.body, self.body.node
        while n is not None:
            cond, arms = None, ()
            if n.type in _IF:
                cond, yes, alts = b.split(n)
                arms = (yes, *alts)
            elif n.type in _SWITCH:
                box = n.child_by_field_name("body") or n
                arms = [k for k in box.named_children if k.type in _CASE]
                cond = n.child_by_field_name("value") or n.child_by_field_name("condition") or n.child_by_field_name("subject") or next((k for k in n.named_children if k.type not in _CASE and k.id != box.id), None)
            arm = next((k for k in arms if on(k, at)), None)
            if cond is not None and arm is not None and not on(arm, to) and (on(n, to) or b.leaves(arm)):
                return cond
            n = next((k for k in n.named_children if on(k, at)), None)
        return None

    def _mine_in(self, n) -> bool:
        """로그인한 사람과 견주는 것이 들었는가"""
        b = self.body
        return any(n.start_byte <= c.node.start_byte and c.node.end_byte <= n.end_byte and any(x is not None and (self.of(x) is ME or self.me(b.t(x))) for x in self._sides(c)) for c in b.cmps)

    def _sent_in(self, n) -> set:
        """이 식에 든 요청의 이름들"""
        out, stack = set(), [n]
        while stack:
            x = stack.pop()
            stack += x.named_children
            if x.type in _NAME or x.type in _MEMBER or x.type in _INDEX:
                out |= v if isinstance(v := self.of(x), frozenset) else NO
        return out

    def _only_says(self, yes) -> bool:
        """아니라고 답하는 부르기뿐인가: { res.status(403).json({ … }) } · http.Error(w, "…", 403) · header('Location: …')"""
        b, low = self.body, self.body.t(yes)[:600].lower()
        calls = [c for c in b.calls if yes.start_byte <= c.node.start_byte and c.node.end_byte <= yes.end_byte]
        tops = [c for c in calls if not any(x is not c and x.node.start_byte <= c.node.start_byte and c.node.end_byte <= x.node.end_byte for x in calls)]
        stack, plain = [yes], True
        while stack and plain:
            x = stack.pop()
            stack += x.named_children
            plain = x.type not in _IF and x.type not in _LAMBDA and x.type not in _THROWS and x.type not in _RETURN
        return plain and bool(tops) and any(w in low for w in _REFUSES) and any(map(self._reply, tops)) and all(self._reply(c) or c.name.lower() in _SAYS for c in tops)

    def _reply(self, c) -> bool:
        """응답을 보내는 부르기인가. 보내기만 할 뿐 함수가 끝나지는 않는다"""
        root = c.recv.replace("$this->", "").replace("this.", "").replace("self.", "").partition(".")[0].partition("->")[0].partition("(")[0].lstrip("$").lower()
        return (root in _REPLIES if c.recv and root != "self" else c.name in _BARE_REPLY) and c.name.lower() in _ANSWERS

    def _goes_on(self, box) -> bool:
        """이 조건문 아래에 하는 일이 더 있는가"""
        b, n = self.body, box.next_named_sibling
        while n is not None:
            if n.type not in _QUIET and any(n.start_byte <= c.node.start_byte and c.node.end_byte <= n.end_byte and not self._reply(c) and c.name.lower() not in _SAYS for c in b.calls):
                return True
            n = n.next_named_sibling
        return False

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
