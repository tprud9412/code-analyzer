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

from .anon import _BINARY, _BLOCKS, _CALL, _CASE, _CATCH, _DEFINE, _IF, _INDEX, _LAMBDA, _LOOP, _MEMBER, _NAME, _NEW, _NIL, _NOT, _NUMBER, _QUIET, _RETURN, _STRING, _SWITCH, _THROWS, _TRY
from .conds import _EITHER, _ELIF, _LIFT, _PAIR, _SAME, _STOPS, _UNLESS, _WHEN, Picks, literal, picks_of
from .conds import _WRAP as _HOLDS
from .each import taken as cb_names
from .instead import Instead, stands
from .keys import _DB_DOES, _WRAP, ROLE, _name, _words, kind, near, taken
from .passes import STOPS
from .reqread import asked, chains, family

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
_ROW = frozenset(("list", "tuple", "set", "array", "array_initializer", "expression_list", "jsx_attribute", "jsx_expression", "infix_expression", "right_assignment_list"))          # 값을 늘어놓는 자리
_ARGS = frozenset(("arguments", "argument_list", "value_arguments"))
_GATHERS = frozenset(("of", "from", "dict", "ok", "aslist", "listof", "mapof", "setof", "hashmapof", "mutablemapof", "ofentries", "entry", "pair", "tuple", "assign", "format", "sprintf", "body"))          # 받은 것들을 담아 주기만 하는 부르기
_CHECKS = frozenset(("is", "has", "can", "check", "checks", "verify", "validate", "ensure", "assert", "require", "authorize", "authorise", "guard", "equal", "equals", "match", "matches", "allow", "allows", "allowed", "deny", "forbid", "enforce", "permission",
                     "permissions", "permitted", "policy", "access", "owner", "owns", "own", "belongs", "same", "compare", "gate", "acl", "restrict", "protect"))          # 이름으로 보아 확인하는 부르기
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
_SAYS = frozenset(("log", "info", "warn", "warning", "error", "debug", "trace", "fatal", "track", "audit", "printf", "println", "print", "writeline", "logwarning", "loginformation", "logerror", "logdebug", "logcritical", "logtrace"))
_ID_WORD = frozenset(("id", "no", "seq", "idx", "uuid", "guid", "uid", "sub", "key", "code", "name", "email", "num", "string", "to", "get", "current", "login", "logged"))
_NUMBERS = frozenset(("id", "no", "seq", "idx", "uuid", "guid", "uid", "pk"))
_WATCHES = frozenset(("session", "auth", "authentication", "principal", "current", "user", "users", "me", "owner", "member", "members", "account", "tenant", "claims", "token", "identity", "scope"))          # 함수가 사람을 보고 거를 만한 말
_SCALAR = frozenset(("", "0", "uuid.nil", "guid.empty", "primitive.nilobjectid", "string.empty"))          # 글이나 번호가 비었다
_MIGHT = ROLE | {"access", "allowed", "allow", "can", "scope", "scopes", "own", "owns", "level", "policy", "acl", "privileged", "rol"}
_FINDERS = ("get", "find", "fetch", "load", "list", "select", "query", "search", "read", "lookup", "where", "filter", "exists", "count", "first", "one")
# 응답을 보내는 부르기
_REPLIES = frozenset(("res", "resp", "response", "reply", "rep", "w", "c", "ctx", "http", "httpservletresponse", "httpresponse"))
_ANSWERS = frozenset(("send", "json", "status", "sendstatus", "end", "render", "redirect", "senderror", "setstatus", "sendredirect", "error", "abortwithstatus", "abortwithstatusjson", "abortwitherror", "writeheader", "string", "code", "type", "header",
                      "http_response_code", "head", "redirect_to", "send_error", "jsonify", "jsonresponse", "make_response", "httpresponseforbidden", "httpresponsenotfound", "set", "indentedjson", "nocontent",
                      "forbid", "unauthorized", "statuscode", "notfound", "badrequest", "challenge", "problem"))          # C#: return 없이 부르면 답을 만들기만 한다
_BARE_REPLY = frozenset(("jsonify", "JsonResponse", "make_response", "http_response_code", "header", "head", "render", "redirect_to", "send_error", "HttpResponseForbidden", "HttpResponseNotFound",
                          "Forbid", "Unauthorized", "StatusCode", "NotFound", "BadRequest", "Challenge", "Problem"))
_PURE = {"ruby": ("where", "joins", "merge", "rewhere", "having"), "csharp": ("Where",), "python": ("filter", "filter_by", "where", "exclude"), "js": ("filter",)}          # 받은 것은 그대로 두고 새것을 돌려준다
_EACH = frozenset(("foreach", "ifpresent", "foreachordered", "each"))          # 콜백이 돌려준 것을 버리는 것들
_THEN = _EACH | {"ifpresentorelse", "then", "map", "flatmap", "subscribe", "peek", "tap", "catch", "finally", "orelseget", "orelsethrow", "doonnext"}
SOME = " 으로 찾은 것 가운데 하나라도 자기 것이면 모두 지나간다"
_AWAY = frozenset(("throw", "return", "stop"))               # 함수를 떠난다. 다음 바퀴로 넘어가는 것(skip)은 아니다
_WOVEN = frozenset(("template_substitution", "interpolation", "encapsed_string", "interpolated_expression", "interpolated_identifier"))          # 글 속에 끼워 넣은 자리
_MANY = frozenset(("ids", "uuids", "nos", "seqs", "idxs", "keys", "codes", "numbers", "list", "items", "selected", "ides"))
_ALTERS = frozenset(("update", "updatequietly", "updateorfail", "save", "savequietly", "saveorfail", "delete", "deleteone", "deletequietly", "destroy", "forcedelete", "softdelete", "remove", "update_attributes", "update_columns", "update_column", "update_attribute"))
_TO_SEE = frozenset(("view", "show", "read", "see", "index", "list", "get"))
_ASKED_RIGHT = "객체 단위 권한 검사(voter/policy)"
_FILLED = "보낸 값을 통째로 채워 넣은 뒤에 견주어서, 주인 칸까지 자기 것으로 적어 보내면 지나간다"
_HOLDS_ONE = frozenset(("includes", "include?", "contains", "in_array", "member?"))
_ROW_OF = frozenset(("array", "list", "tuple", "set", "array_creation_expression", "parenthesized_expression", "implicit_array_creation_expression", "collection_expression"))
_REFUSES = ("401", "403", "404", "forbid", "unauthor", "notfound", "not_found", "not found", "denied", "location:", "redirect")
_SAID = "아니라고 답만 보내고 멈추지 않아서 그 아래 코드가 그대로 돈다"
_DENIES = ("401", "403", "404", "forbid", "unauthor", "notfound", "not_found", "not found", "denied", "permission")
_DUDS = ("Exception", "Error", "Denied", "Forbidden", "Unauthorized")          # 만들기만 하고 던지지 않으면 아무 일도 없다
_ANY_FAULT = frozenset(("exception", "baseexception", "throwable", "runtimeexception", "standarderror", "error"))          # 무엇이든 잡는 이름
_RANKS = frozenset(("role", "roles", "owner", "admin", "administrator", "manager", "privileged"))
_TEAMS = frozenset(("org", "orgs", "organization", "organisation", "team", "workspace", "tenant", "company"))
_LISTS = ("get", "find", "fetch", "load", "list", "select", "query", "search", "read", "lookup", "where", "filter", "exist", "count", "first", "one", "deletemany", "updatemany", "delete", "destroy", "update", "exec", "run", "any", "tolist", "single", "maybesingle", "value", "pluck",
          "lean", "scalar", "all", "last", "take", "limit", "is_", "ispresent", "contains", "eq", "match")          # 이어 부른 것이 이런 이름으로 끝나야 무엇을 돌려주는지 안다
_LATER = frozenset(("findone", "findoneby", "findunique", "findfirst", "findbypk", "findbyid", "findmany", "findandcount", "countdocuments", "countby", "existsby"))          # 자바스크립트의 ORM 에서 늘 약속을 돌려주는 찾기
_STERN = {"python": ("get", "one", "scalar_one", "earliest", "latest"), "csharp": ("single", "singleasync", "first", "firstasync"), "java": ("getsingleresult", "queryforobject", "get", "getbyid", "getreferencebyid", "orelsethrow"), "php": ("sole",),
          "kotlin": ("getsingleresult", "queryforobject", "get", "getbyid", "single", "first"), "ruby": ("find", "sole", "find_sole_by")}          # 없으면 던지는 이름들
_DISPLAYS = frozenset(("json", "render", "view", "jsonify", "jsonresponse", "render_template", "templateresponse", "addattribute", "addobject", "addallattributes", "additional", "with", "ok", "response", "send", "render_to_string", "inertia", "created", "success", "html", "xml", "purejson", "securejson", "executetemplate"))
_DECIDES = frozenset(("status", "sendstatus", "setstatus", "code", "statuscode", "abortwithstatus", "senderror", "send_error", "writeheader", "http_response_code", "head", "redirect", "sendredirect", "redirect_to"))          # 넘긴 값이 답의 상태나 갈 곳을 정한다
_PAGES = frozenset(("render", "view", "render_template", "render_to_string", "templateresponse", "inertia", "html"))          # 어느 화면을 보여 줄지 이름으로 받는다
_BLANK = frozenset(("", "null", "none", "nil", "undefined", "false", "''", '""', "[]", "{}", "()", "array()"))
_TRANSLATES = frozenset(("_", "__", "t", "trans", "translate", "gettext", "ugettext", "gettext_lazy", "lang", "i18n"))
_HALTS = frozenset(("next", "abort", "exit", "die", "panic", "halt", "fail", "abort_if", "abort_unless", "throw_if", "throw_unless", "assert", "require", "check", "error"))          # 부르면 거기서 멈추거나 다른 데로 넘긴다
_TO_FIND = frozenset(("find", "get", "fetch", "load", "select", "exists", "exist", "count", "first", "one", "is", "has", "have", "can", "check", "lookup", "read", "search", "query", "any", "all", "list", "scalar", "scalars", "single"))
_CHANGES = frozenset(("update", "updates", "updated", "delete", "deletes", "deleted", "remove", "destroy", "save", "insert", "upsert", "create", "make", "add", "set", "push", "pull", "put", "patch", "replace", "increment", "decrement", "store",
                      "write", "persist", "merge", "touch", "restore", "archive", "mark", "move", "rename", "assign", "attach", "detach", "revoke", "grant", "send", "publish", "emit", "apply", "flush", "commit", "batch", "bulk", "soft", "purge",
                      "clear", "cancel", "approve", "submit", "redeem", "refund", "charge", "pay", "transfer", "accept", "reject", "finish", "complete", "execute", "dispatch", "enqueue", "schedule"))
_BUILDS = frozenset(("query", "statement", "parameter", "param", "criteria", "builder", "connection", "context", "int", "long", "string", "scalar", "reader"))          # createQuery · prepareStatement · setParameter · setLong · executeQuery 는 묻기만 한다
_ANSWERED = ("performed?", "headerssent", "headers_sent", "iscommitted", "writableended", "response.committed")          # 앞에서 이미 답했는지 본다
_WRITES = ("assign", "init", "create", "add", "insert", "save", "update", "delete", "remove", "revoke", "send", "publish", "notify", "record", "register", "push", "mark", "store")
_ASKING = ("is", "has", "can", "check", "verify", "validate", "ensure", "assert", "require", "authorize", "guard", "equal", "match")


def changes(name: str) -> bool:
    """무엇을 바꾸는 이름인가: update_all · findOneAndUpdate · executeUpdate. findSetById 의 set 이나 createQuery 는 아니다"""
    ws = _words(name)
    if ws and ws[0] in _TO_FIND:
        return any(a == "and" and z in _CHANGES for a, z in zip(ws, ws[1:]))
    return bool(set(ws) & _CHANGES) and not (set(ws) & _BUILDS and not {"update", "delete", "insert"} & set(ws))


def terms(b, n, want: bool | None = None) -> list:
    """조건을 이루는 낱낱의 것: !a && (b || c) → a, b, c. want 를 주면 그렇게 되는 데 하나만 맞아도 되는 것끼리만 나눈다: !(a && b) 는 a 가 아니기만 해도 된다"""
    return [x for x, _w in ways(b, n, want)]


def ways(b, n, want: bool | None = None) -> list:
    """terms 와 같되 낱낱의 것이 참이어야 하는지 거짓이어야 하는지도 → [(마디, 어느 쪽)]"""
    while (n.type in _LIFT or n.type in ("condition_clause", "then")) and n.named_child_count == 1:
        n = n.named_children[0]
    if n.type in _NOT and n.named_children and b.t(n).lstrip().startswith(("!", "not ")):
        return ways(b, n.named_children[-1], None if want is None else not want)
    if n.type in _BINARY:
        a, op, z = b.two(n)
        if a is not None and op in ("&&", "||", "and", "or") and (want is None or want == (op in ("||", "or"))):
            return ways(b, a, want) + ways(b, z, want)
    return [(n, want)]


def _leafs(n):
    stack = [n]
    while stack:
        x = stack.pop()
        stack += x.children
        if not x.children:
            yield x


class Row:
    """로그인한 사람이나 주인이라는 말이 나온 줄이 정말 무엇을 견주는가. mine: 로그인한 사람을 담은 이름들, me: 로그인한 사람을 가리키는 글인가"""

    def __init__(self, la, fn: dict, mine, me):
        self.la, self.fn, self.mine, self.me = la, fn, mine, me

    @property
    def b(self):
        return picks_of(self.la).reader.of(self.fn)

    def idle(self, no: int, more=(), text: str = "") -> bool:
        """누구의 것인지 견주는 것이 없는 줄인가. more: 여기까지 읽으며 알게 된, 로그인한 사람을 담은 이름들 · text: 그 줄의 글. 모르면 False"""
        b, self.mine = self.b, {*self.mine, *more}
        if b is None:
            return False
        a = b.src.find(text.encode("utf-8"), b.node.start_byte, b.node.end_byte) if text and b.node.start_point[0] == b.node.end_point[0] else -1          # 한 줄에 다 적은 함수는 줄로는 문장을 가리지 못한다
        z = a + len(text.encode("utf-8"))

        def on(n) -> bool:
            return n is not None and (n.start_byte < z and a < n.end_byte if a >= 0 else n.start_point[0] < no <= n.end_point[0] + 1)
        way, n = [], b.node                                  # 이 줄을 지나는 마디들, 바깥 것부터
        while n is not None:
            way.append(n)
            key = n.child_by_field_name("key")               # "currentUserId": user.id if user.is_authenticated else None 은 값 쪽을 따라간다
            n = next((k for k in n.named_children if on(k) and (key is None or k.id != key.id)), None)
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
        if self.me(t) or t.lstrip("$") in ("ok", "found") or n.type in _NAME and self._anyones(t):
            return True
        return (self._person(t) or bool(set(_words(got[1][-1][0] if got[1] else got[0])) & _NUMBERS)) and (bool(got[1]) or self._given(got[0]))

    def _anyones(self, name: str) -> bool:
        """보낸 번호만으로 찾아온 것인가: const note = await Note.findById(req.params.id). 있는지 보아도 누구의 것인지는 모른다.
        찾는 말이나 거기 넘긴 이름에 로그인한 사람이 들어 있거나, 요청을 통째로 넘기거나, 부르는 함수가 사람을 볼 만하면 아니다"""
        b, text, todo = self.b, "", [name.lstrip("$@")]
        for i, nm in enumerate(todo):
            puts = [p for p in b.puts if not p.pair and p.val is not None and p.to.strip().lstrip("$@").partition(".")[0].partition("[")[0] == nm]
            if not i and (len(puts) != 1 or not any(c.name.lower().startswith(_FINDERS) for c in b.calls if puts[0].val.start_byte <= c.node.start_byte and c.node.end_byte <= puts[0].val.end_byte)):
                return False
            for p in puts:
                t = b.t(p.val)
                text += " " + t
                for c in b.calls:
                    if p.val.start_byte <= c.node.start_byte and c.node.end_byte <= p.val.end_byte:
                        if any(b.t(x).strip().lstrip("$") in _REQS for x in c.nodes) or any(_WATCHES.intersection(_words(self.la.g._fn_src(f) or "")) for f in self.la.names.passes().callee(self.fn, c.node)):
                            return False
                todo += [x for r, _m, _i in chains(t) if (x := _name(r)) not in todo and len(todo) < 12]
        return not self.me(text) and self.mine.isdisjoint(todo)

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


def _php_list(text: str, name: str) -> list | None:
    """protected $fillable = ['title', 'body']; → 적힌 이름들. 적지 않았으면 None"""
    i = text.find(name)
    a = text.find("[", i) if i >= 0 else -1
    z = text.find("]", a) if a >= 0 else -1
    return [w.strip(" \"'") for w in text[a + 1:z].split(",") if w.strip(" \"'")] if z >= 0 and "=" in text[i:a] and ";" not in text[i:a] else None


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


def _said_at(n) -> int:
    """부르는 이름이 적힌 줄. 이름 바로 뒤에서 괄호가 열린다"""
    box = n.child_by_field_name("arguments") or next((k for k in n.children if "argument" in k.type or k.type == "call_suffix"), None)
    return (box or n).start_point[0] + 1


class View:
    """함수 하나를 이번 길로 지나가며 본 것: 이름마다 무엇이 들어 있나. up · call: 부른 쪽과 부른 자리 (콜백이면 자리가 없고 바깥 이름이 그대로 보인다)"""

    def __init__(self, keys, fn: dict, objs: dict, mine: set, up=None, call: dict | None = None):
        self.k, self.fn, self.objs, self.mine, self.up, self.call = keys, fn, objs, mine, up, call
        self.fam, self.told, self.vals, self.over, self.lost = family(fn.get("lang") or ""), set(), {}, {}, NO
        self.ids, self.rec = {}, {}                          # 보낸 번호인 이름들 · 그 번호로 찾은 것을 담은 이름들
        self.loud, self.deep, self.instead = False, 0, Instead(self)                   # loud: 헤더에 적어 보낸 이름도 요청의 값으로 센다 (instead)
        self.hook = False                                    # 틀이 먼저 불러 지나가도 되는지 묻는 함수인가: 돌려주는 참거짓이 보여 줄 값이 아니다 (test_func)
        self._named = None                                   # 이 함수가 무엇이든 담는 이름들 (_local)

    @property
    def body(self):
        return picks_of(self.k.la).reader.of(self.fn)

    def alone(self, c: dict) -> str:
        """본문을 한 줄에 다 적은 함수에서 이 호출이 든 문장의 글. 그런 함수가 아니거나 모르면 빈 글"""
        b = self.body
        if b is None or b.node.start_point[0] != b.node.end_point[0] or (n := self.chain(c)) is None:
            return ""
        while n.parent is not None and n.parent.id != b.node.id and n.parent.type not in _BLOCKS:
            n = n.parent
        return b.t(n)

    def sole(self, c: dict) -> str:
        """찾은 것을 다른 값들과 나란히 담는 자리면 그 값만의 글: render(…, order=Order.get(id), user=me) → Order.get(id). 옆에 담은 나는 조건이 아니다. 견주거나 확인하는 함수에 함께 넘기는 것이면 빈 글"""
        b, n, got, arg = self.body, self.chain(c), "", None
        while b is not None and n is not None and n.id != b.node.id and (up := n.parent) is not None and up.type not in _BLOCKS and up.type not in _LAMBDA:
            t = up.type
            if got and (t in _BINARY or t in _NOT or t in _IF and (when := b.split(up)[0]) is not None and when.start_byte <= n.start_byte < when.end_byte):
                return ""
            if t in _ARGS:
                arg = n
            elif t in _CALL or t in _NEW:
                x = next((x for x in b.calls if x.node.id == up.id), None)
                said = x.name if x is not None else b.t(up.child_by_field_name("type") or up.child_by_field_name("constructor") or up)[:60]
                if _CHECKS.intersection(_words(said)):
                    return ""
                if not got and arg is not None and (t in _NEW or said[:1].isupper() and self.fam in ("python", "kotlin") or said.lower() in _GATHERS or said.lower() in _DISPLAYS or said.lower() in _SAYS or x is not None and self._reply(x)):
                    got = b.t(arg)
            elif not got and (t in _PAIR or t in _OBJECT or t in _ROW or t in _WOVEN):
                got = b.t(n)
            n = up
        return got

    def displayed(self, no: int) -> bool:
        """이 줄에 나오는 로그인한 사람이 모두 보여 줄 값으로만 담기는가: c.JSON(200, gin.H{"order": find(id), "me": uid})"""
        b, got, todo = self.body, [], [self.body.node] if self.body is not None else []
        while todo:
            n = todo.pop()
            kids = [k for k in n.named_children if k.start_point[0] < no <= k.end_point[0] + 1 and self.k._me(b.t(k), self.mine)]
            todo += kids
            if not kids and n.id != b.node.id:
                while (up := n.parent) is not None and (up.type in _CALL or up.type in _MEMBER) and up.named_children[0].id == n.id:
                    n = up
                got.append(n)
        return bool(got) and all(self._shown(n, 0) for n in got)

    def still(self, mine: set, no: int) -> set:
        """그 줄에서도 로그인한 사람을 담고 있는 이름들"""
        return {x for x in mine if x.partition(".")[0] not in self.over or not self.over[x.partition(".")[0]][0] < no <= self.over[x.partition(".")[0]][1]} if self.over else mine

    def aside(self, c: dict) -> bool:
        """찾은 것을 보여 줄 값으로만 쓰거나 아예 보지 않는가: const like = await likes.findFirst({ noteId: id, userId: me }); res.json({ ...note, liked: !!like }) · bookmarks.deleteMany({ noteId: id, userId: me }).
        없으면 스스로 던지거나(findFirstOrThrow · get_object_or_404) 어디에 쓰이는지 모르면 아니다"""
        b = self.body
        top = self.chain(c) if b is not None else None
        inside = [x for x in b.calls if top.start_byte <= x.node.start_byte and x.node.end_byte <= top.end_byte] if top is not None else []
        last = next((x.name.lower() for x in inside if x.node.id == top.id), "") if inside else ""
        if not last.startswith(_LISTS) or any(self._stern(x) for x in inside):
            return False
        return self._alone(top) or self._shown(top, 0)

    def toggles(self, c: dict) -> bool:
        """내 것이 있는지만 묻고 그 답을 보여 주기만 하는가: if people.filter(user=me).exists(): mine = True"""
        top = self.chain(c) if self.body is not None else None
        n = top
        while n is not None and n.parent is not None and n.parent.type not in _IF and n.parent.type not in _BLOCKS and n.parent.id != self.body.node.id:
            n = n.parent
        last = next((x.name.lower() for x in self.body.calls if x.node.id == top.id), "") if top is not None else ""
        cond = self.body.split(n.parent)[0] if n is not None and n.parent is not None and n.parent.type in _IF else None
        return (last.startswith(("exist", "any", "count", "some", "doesntexist")) or cond is not None and cond.start_byte <= n.start_byte < cond.end_byte) and self.aside(c)

    def _stern(self, x) -> bool:
        """찾는 것이 없으면 스스로 던져서 멈추는 부르기인가"""
        nm = x.name.lower()
        if any(w in nm for w in ("orthrow", "orfail", "or_404", "or404", "notfound")) or nm.endswith("!") or nm in _STERN.get(self.fam, ()):
            return True
        return self.fam == "js" and nm in ("update", "delete") and any("where" in str(a) for a in x.args)          # prisma.member.update({ where: … }) 는 없으면 던진다

    def _shown(self, n, deep: int, wrapped: bool = False) -> bool:
        """그 값이 보여 줄 것으로만 쓰이는가: 응답 · 화면에 넘기는 묶음에 들어간다. 조건에 쓰거나 다른 함수에 넘기면 아니다"""
        b, slot, seed = self.body, None, n.start_byte
        own = b.t(n).lstrip("$@") if n.type in _NAME else ""          # 지금 따라가는 이름
        while (up := n.parent) is not None and n.id != b.node.id:
            t = up.type
            if t in _IF:
                cond, yes, alts = b.split(up)
                at = cond is not None and cond.start_byte <= n.start_byte < cond.end_byte
                if t not in _EITHER and (t != "if_expression" or up.parent.type in _BLOCKS or not alts):          # 코틀린의 if 는 값이 되기도 한다: "by" to if (mine) "me" else "other"
                    return at and self._flag(up, deep + 1)
                if at and not self._labels(own, cond, yes, alts):
                    return False
            elif t in _BINARY and (op := up.child_by_field_name("operator")) is not None and b.t(op) in ("&&", "and") and (last := up.named_children[-1]).id != n.id and last.type not in _BINARY and last.type not in _NOT and self.k._from(b.t(last), {k: v for k, v in self.rec.items() if k != own}):
                return False                                 # { ...(mine && { memo: order.memo }) }
            elif t in _RETURN:
                return wrapped or self.up is None and not self.hook
            elif t in _CALL or t in _NEW:
                x = next((x for x in b.calls if x.node.id == up.id), None)
                kid, args = up.named_children[0] if up.named_children else None, up.child_by_field_name("arguments")
                if t in _CALL and (args is not None and n.end_byte <= args.start_byte or kid is not None and kid.start_byte <= n.start_byte < kid.end_byte):          # like.isPresent() · Jenkins.get().checkPermission(ADMINISTER)
                    if x is None or x.name.lower() not in _LOOKS_AT | {"tojson", "toobject", "exists", "count", "size"} and (_words(x.name)[:1] not in (["is"], ["has"], ["can"]) or self._stern(x)):          # member.can_edit()
                        return False
                elif x is not None and x.name.lower() in ("all", "allsettled", "gather"):          # const [note, like] = await Promise.all([ … ])
                    slot = next((i for i, a in enumerate(x.nodes[0].named_children if x.nodes and x.nodes[0].type == "array" else x.nodes) if a.start_byte <= seed < a.end_byte), None)
                elif t in _NEW or x is not None and (x.name[:1].isupper() and self.fam in ("python", "kotlin") or x.name.lower() in _GATHERS):
                    wrapped = True                           # new NoteView(note, liked) · NoteView.of(note, liked)
                elif x is not None and (x.name.lower() in _DECIDES or x.name.lower() in _PAGES and self._names_page(x, seed)):
                    return False
                elif x is None or x.name not in _WRAP and x.name.lower() not in _LOOKS_AT:
                    said = x.name.lower().removeprefix("set").removeprefix("with").removeprefix("is") if x is not None else ""
                    return x is not None and (self._reply(x) or x.name.lower() in _DISPLAYS or len(x.nodes) == 1 and bool(said) and said == b.t(n).lstrip("$").lower().removeprefix("is"))          # .liked(liked)
            elif put := next((p for p in b.puts if p.node.id == up.id or p.val is not None and p.val.id == n.id), None):
                if put.pair:
                    wrapped = True
                else:
                    return self._used_to_show(put.to.strip(), slot, deep)
            elif t in _LAMBDA or t in _BLOCKS or t in _LOOP or t in _SWITCH or t in _DEFINE or t == "expression_statement":
                return False
            elif t in _OBJECT:
                wrapped = True
            n = up
        return False

    def _flag(self, box, deep: int) -> bool:
        """갈래마다 보여 줄 이름에 정해 둔 말을 담기만 하는 조건문인가: if (order.owner === me) mine = true; render({ order, mine }). 정해 둔 말이 아닌 것을 담은 이름은 다른 표시를 고를 때만 물어야 한다.
        기록을 담았던 이름을 비우는 것은 막는 것이다: if (order.owner !== me) order = null"""
        said, more, b = set(), set(), self.body
        if deep > 4 or not self._lets(box, said, more) or any(x in self.rec for x in said) or any(not p.pair and p.val is not None and p.to.strip().lstrip("$@") in said and self.k._from(b.t(p.val), self.rec) for p in b.puts):
            return False
        return bool(said) and all(self._used_to_show(x, None, deep) for x in sorted(said)) and all(self._used_to_show(x, None, deep, True) for x in sorted(more))

    def _labels(self, own: str, cond, yes, alts) -> bool:
        """갈래마다 무엇이라고 적을지만 다른가: mine ? "me" : order.ownerName · seat ? seat.role : null. 내 것일 때만 내주거나(mine ? order.memo : null) 갈래에서 다른 일을 하면 아니다"""
        b, ways = self.body, [x for x in (yes, *alts) if x is not None]
        for c in b.calls:
            if any(x.start_byte <= c.node.start_byte and c.node.end_byte <= x.end_byte for x in ways) and c.name not in _WRAP and c.name.lower() not in _LOOKS_AT and not (c.name.lower() in _TRANSLATES and all(map(literal, c.args))) and (
                    c.args or not c.recv or self._reply(c) or not _CHANGES.isdisjoint(_words(c.name)[:1])):
                return False
        if len(ways) != 2 or (said := [self._settled(x) or own and {r for r, _m, _i in self.k._read(b.t(x))} == {own} for x in ways]) == [True, True]:
            return len(ways) == 2
        if any(b.t(x).strip().lower() in _BLANK for x in ways):
            return False
        no = b.t(cond).lstrip("( ").startswith(("!", "not ")) or "!=" in b.t(cond)
        return not said[not no] and (said[no] or not self.k._from(b.t(ways[no]), self.rec))

    def _names_page(self, c, at: int) -> bool:
        """보여 줄 화면의 이름을 받는 자리인가: res.render(mine ? "order" : "denied", …) · render(request, page, …)"""
        i = next((i for i, a in enumerate(c.nodes) if a.start_byte <= at < a.end_byte), -1)
        return i == (1 if c.name == "HTML" or self.fam == "python" and c.args and c.args[0].endswith("request") else 0) and c.nodes[i].type not in _PAIR and c.nodes[i].type not in _OBJECT

    def flaunts(self, no: int) -> bool:
        """그 줄에서 견준 결과를 보여 줄 값으로만 쓰는가: can_edit = task.owner == me · if (order.owner === me) mine = true"""
        got, was = [c.node for c in self.body.cmps if c.line == no] if self.body is not None else [], self.hook
        self.hook = True                                     # 견준 결과만 돌려주면 기록은 나가지 않는다
        try:
            return bool(got) and all(self._shown(n, 0) for n in got)
        finally:
            self.hook = was

    def _used_to_show(self, to: str, slot, deep: int, asked: bool = False) -> bool:
        """담은 이름이 나오는 자리마다 보여 줄 것으로만 쓰이는가. asked: 보여 주지도 않고, 다른 표시를 고르는 조건에만 나오는가"""
        b = self.body
        if to[:1] in "[(" or "," in to:                      # const [note, like] = …
            names = [x.strip() for x in to.strip("[]() ").split(",")]
            to = names[slot] if slot is not None and slot < len(names) else ""
        root = to.lstrip("$").partition(".")[0].partition("->")[0].partition("[")[0]
        if to.startswith("res.locals.") and self.fn["id"] == self.k.entry:          # 화면이 읽는 이름이다. 뒤에서 다시 물으면 아니다
            return b.t(b.node).count(to[4:]) == 1
        if to.lstrip("$") != root:                           # note.liked = !!like. req.member = … 는 뒤에서 볼 수 있다
            return bool(root) and root.lower() not in _REQS and root not in _HERE and not to.startswith("@")
        if not root.isidentifier() and not to.startswith("@") or deep > 3 or to.startswith("@") and self.up is not None:
            return False
        stack, seen = [b.node], []
        while stack:
            n = stack.pop()
            up = n.parent
            if n.type in _NAME and b.t(n).lstrip("$") == root and not (up.type in _MEMBER and up.named_children[0].id != n.id or up.type in _PAIR and up.named_child_count > 1 and up.named_children[0].id == n.id):          # member.role · role="admin" 은 다른 것이다
                seen.append(n)
            stack += n.named_children
        mine = [p for p in b.puts if not p.pair and p.to.strip().lstrip("$") == root or not p.pair and root in p.to]
        return all(any(p.node.start_byte <= n.start_byte and n.end_byte <= p.node.end_byte and not (p.val is not None and p.val.start_byte <= n.start_byte < p.val.end_byte) for p in mine) or (self._chosen(n, deep + 1) if asked else self._shown(n, deep + 1)) for n in seen)

    def _chosen(self, n, deep: int) -> bool:
        """이 이름이 표시를 고르는 조건에 나오는가"""
        b = self.body
        while n.id != b.node.id and n.type not in _BLOCKS:
            if n.parent is not None and n.parent.type in _IF:
                cond = b.split(n.parent)[0]
                return cond is not None and cond.start_byte <= n.start_byte < cond.end_byte and self._flag(n.parent, deep)
            n = n.parent
        return False

    def always(self, nm: str, no: int) -> bool:
        """그 줄에서 이름에 담는 것이 언제나 도는가: 조건 · 반복 · 콜백 안이 아니다"""
        b = self.body
        return self._steady(next((p.node for p in b.puts if p.line == no and not p.pair and p.to.strip().lstrip("$") == nm), None) if b is not None else None)

    def lines(self, no: int) -> list:
        """그 줄에서 값을 담거나 부르는 마디들"""
        b = self.body
        return [x.node for x in (*b.puts, *b.calls) if x.node.start_point[0] + 1 == no] if b is not None else []

    def _steady(self, n) -> bool:
        b = self.body
        while n is not None and n.id != b.node.id:
            if n.type in _IF or n.type in _LOOP or n.type in _SWITCH or n.type in _LAMBDA or n.type in _CATCH or n.type in _CASE:
                return False
            n = n.parent
        return n is not None

    def picked_out(self) -> list:
        """묶음에서 하나를 꺼내는 자리 [(묶음의 이름, 꺼내는 값, 줄, 글)]: agenda[reminder_id]"""
        b, out = self.body, []
        stack = [b.node] if b is not None else []
        while stack:
            n = stack.pop()
            stack += n.named_children
            if n.type in _INDEX and len(kids := [k for k in n.named_children if k.type not in _QUIET]) == 2 and kids[0].type in _NAME and kids[1].type not in _STRING:
                out.append((b.t(kids[0]).lstrip("$"), b.t(kids[1]), n.start_point[0] + 1, b.t(n.parent if n.parent is not None else n)[:200]))
        return sorted(out, key=lambda x: x[2])

    def spot(self, c: dict) -> list:
        """분석기가 적어 둔 부르기에 맞는 마디들. 여러 줄에 걸쳐 이어 부른 것은 이름이 적힌 줄로 찾는다"""
        b, last = self.body, c["name"].rpartition(".")[2]
        got = [x.node for x in b.calls if x.name.rpartition(".")[2] == last] if b is not None else []
        return [n for n in got if _said_at(n) == c["line"]] or [n for n in got if n.start_point[0] + 1 == c["line"]]

    def chain(self, c: dict):
        """이 부르기가 든, 이어 부른 것 전체의 마디: where(a).orWhere(b).first()"""
        tops = {}
        for n in self.spot(c):
            while (up := n.parent) is not None and (up.type in _CALL or up.type in _MEMBER or up.type == "non_null_expression") and up.named_children[0].id == n.id:
                n = up
            tops[n.id] = n
        return next(iter(tops.values())) if len(tops) == 1 else None

    def held(self, top) -> set:
        """이어 부른 것을 담은 이름들: const query = repo.createQueryBuilder(…).where(…)"""
        return {p.to.strip().lstrip("$") for p in self.body.puts if not p.pair and p.val is not None and Picks._bare(p.val).id == top.id}

    def back(self, n, nm: str) -> bool:
        """그 식을 다시 그 이름에 담는가: q = q.Where(…)"""
        return any(p.to.strip().lstrip("$") == nm and p.val is not None and p.val.start_byte <= n.start_byte and n.end_byte <= p.val.end_byte for p in self.body.puts)

    def chosen(self, n, other) -> str:
        """그 자리에 이르게 하는 조건을 요청이 고르는가 → 까닭. other 에 이를 때도 지나는 조건은 뺀다: if (req.query.mine) query.andWhere(…)"""
        had = {x.node.id for x in self.body.needs(other)}
        for x in self.body.needs(n):
            v = self.of(x.node) if x.node.id not in had else None
            if isinstance(v, frozenset) and v and not any(k[0] == FOUND for k in v):
                return f"요청에 {', '.join(sorted(v))} 값을 어떻게 적어 보내느냐에 따라 이 조건을 붙이지 않을 수 있다"
        return ""

    def seat(self, no: int) -> tuple:
        """자기 모임에서 맡은 역할이면 보낸 번호를 보지 않고 지나가게 하는 확인인가 → (까닭, 확인이 끝나는 줄). 그 번호가 속한 모임에서 맡은 역할이면 맞는 확인이다
          const member = await findMember(me.id, session.activeOrganizationId); if (member.role !== "owner") { if (!member.services.includes(id)) throw … }"""
        b = self.body
        box = self.asks(no) if b is not None else None
        n = box if box is not None else next((c.node for c in b.calls if c.line == no), None) if b is not None else None
        if n is None:
            return ()
        cond, yes, _alts = b.split(box) if box is not None else (None, None, ())
        skips, end = [w for w, _want in ways(b, cond, (not b.leaves(yes)) != ("unless" in box.type))] if cond is not None and yes is not None else [], (cond or n).end_point[0] + 1
        while n.id != b.node.id and (up := n.parent) is not None:
            if up.type in _IF and (x := b.split(up)[0]) is not None and not x.start_byte <= n.start_byte < x.end_byte:
                skips.append(x)                              # if (member.role !== "owner") { 확인 }
            for s in up.named_children if up.type in _BLOCKS else ():
                if s.start_byte >= n.start_byte:
                    break
                if s.type in _IF and b.leaves(z := b.split(s)[1]) == "return" and not self._only_says(z) and not any(w in b.t(z).lower() for w in ("false", *_REFUSES)):
                    skips.append(b.split(s)[0])              # if (member.role === "owner") return;
            n = up
        for t in (b.t(x) for x in skips if x is not None):
            if nm := next((r for r, _m, _i in self.k._read(t) if _RANKS.intersection(_words(t)) and self._seated(r)), ""):
                return f"자기 모임에서 맡은 역할({nm})이면 번호를 보지 않고 지나간다. 그 번호가 그 모임의 것인지는 견주지 않아서, 다른 모임의 관리자도 지나간다", end
        return ()

    def _seated(self, nm: str) -> bool:
        """로그인한 사람과 지금 고른 모임만으로 찾은 회원 기록인가: const member = await findMember(userId, organizationId)"""
        ps = [_name(p) for p in self.fn.get("params") or ()]
        if nm in ps and self.up is not None and self.call is not None:
            i = ps.index(nm)
            t = (self.call["args"][i].get("text") or "").strip() if i < len(self.call["args"]) else ""
            return t.isidentifier() and self.up._seated(t)
        ts = [a.get("text") or "" for a in (self.fn.get("assigns") or {}).get(nm) or ()]
        return bool(ts) and all("(" in t and _TEAMS.intersection(_words(t)) and self.me(t) and not self.k._from(t, self.rec, self.ids) and not any(x[0] and x[2] != "나" for x in self.k._parts(t, self.fam, self.objs, self.ids)[0]) for t in ts)

    def outside(self) -> tuple:
        """콜백 안에서 견준 것을 바깥의 조건문이 묻는데 그 조건이 지나갈 길을 남기는가: if (!notes.some((n) => n.ownerId === me)) throw …"""
        up, n = self.up if self.call is None else None, self.body.node if self.body is not None else None
        while up is not None and up.body is not None and n is not None and n.id != up.body.node.id and n.type not in _IF:
            n = n.parent
        cond = up.body.split(n)[0] if n is not None and n.type in _IF and up is not None and up.body is not None else None
        return up.ajar(n.start_point[0] + 1) if cond is not None and cond.start_byte <= self.body.node.start_byte < cond.end_byte else ()

    def dropped(self, no: int) -> tuple:
        """조건을 붙인 새 질의를 어디에도 담지 않고 버리는 줄인가 → (까닭, 끝나는 줄): readings.Where(r => r.Device.OwnerId == me); 라라벨이나 TypeORM 처럼 제자리에서 바뀌는 것은 아니다"""
        for v in (self, self.up if self.call is None else None):
            for c in v.body.calls if v is not None and v.body is not None else ():
                if c.name in _PURE.get(v.fam, ()) and c.recv and c.node.start_point[0] < no <= c.node.end_point[0] + 1 and v._alone(c.node):
                    return "로그인한 사람의 조건을 붙인 질의를 담지 않고 버려서, 그 조건 없이 찾는다", c.node.end_point[0] + 1
        return ()

    def after(self, c: dict) -> list:
        """이어 부른 것 가운데, 찾은 다음에 도는 콜백의 글들: findById(id).ifPresent(loan -> { … })"""
        top, out = self.chain(c), []
        for x in self.body.calls if top is not None else ():
            if top.start_byte <= x.node.start_byte and x.node.end_byte <= top.end_byte and x.name.lower() in _THEN:
                out += [self.body.t(a) for a in x.nodes if a.type in _LAMBDA]
        return out

    def unheard(self) -> str:
        """이 함수를 부른 쪽이 비동기인 것을 기다리지 않고 조건에 바로 썼는가 → 까닭: if (!this.access.isHost(id, me)) throw …"""
        got = self.up.spot(self.call) if self.up is not None and self.call is not None else []
        if len(got) == 1 and self.up._forgot(got[0], self, False):
            return f"비동기로 확인하는 {self.call['name']}() 를 기다리지(await) 않아서 그 결과와 상관없이 지나간다"
        n, b = got[0] if len(got) == 1 and self.body is not None and not self._raises() else None, self.up.body if self.up is not None else None
        while n is not None and n.id != b.node.id and n.type not in _IF and n.type not in _LAMBDA:          # if (!reaches(tile, me)) res.status(403); 참 거짓으로 답하는 함수라 부른 쪽이 멈춰야 한다
            n = n.parent
        cond, yes, alts = b.split(n) if n is not None and n.type in _IF else (None, None, ())
        if cond is None or yes is None or alts or not cond.start_byte <= got[0].start_byte < cond.end_byte:
            return ""
        return _SAID if not b.leaves(yes) and self.up._only_says(yes) and self.up._goes_on(n) else (self.up.ajar(n.start_point[0] + 1) or ("",))[0]

    def shrugged(self, rows: list) -> str:
        """이 함수에 물어보기만 하고 부른 쪽이 그 답을 보지 않는가 → 까닭: await holds(id, me); 지우기 · if _, err := db.HasGlaze(ctx, id, me); err != nil { … }.
        아니면 스스로 던지거나 돌려보내는 함수, 없으면 오류로 답하는 찾기면 부르기만 해도 멈춘다"""
        up = self.up
        got = up.spot(self.call) if up is not None and self.call is not None and up.body is not None else []
        if len(got) != 1 or not rows or any(s.get("op") == "write" for s in rows) or not up._unasked(got[0]) or not self._answers() or any(changes(x.name) for x in self.body.calls):
            return ""
        for s in rows:
            v = self.k.eyes.get(s["fid"])
            if v is None or v.body is None or v._halts(s.get("call")):
                return ""
        return f"{self.call['name'].rpartition('.')[2]}() 에 물어보기만 하고 그 답을 보지 않아서, 아니라고 해도 그대로 이어진다"

    def wasted(self, c: dict) -> tuple:
        """찾거나 물어보기만 하고 그 답을 보지 않는 줄인가 → (까닭, 끝나는 줄): plans.existsByIdAndOwnerId(id, me); plans.deleteById(id) · const mine = await Note.findOne({ _id: id, owner: me }); await Note.deleteOne({ _id: id })"""
        b = self.body
        if why := self.hasty(c):
            return why, c["line"]
        top = self.chain(c) if b is not None and self.fam != "go" else None          # Go 는 넘긴 자리에 채우고 오류로 답한다
        if top is None or self._halts(c) or not self._unasked(top):
            return ()
        inside = [x for x in b.calls if top.start_byte <= x.node.start_byte and x.node.end_byte <= top.end_byte]
        if any(changes(x.name) for x in inside) or not (self.k._sql(self.fn, c) or any(_words(x.name)[:1] and _words(x.name)[0] in _TO_FIND for x in inside)):
            return ()
        if any(a.type in _LAMBDA for x in inside for a in x.nodes) or self.fam == "js" and top.parent.type != "await_expression" and any(a.type in _NAME for x in inside for a in x.nodes[-1:]):
            return ()                                        # db.get(sql, [id, me], (err, row) => …) · findOne({ … }, done): 답을 콜백이 받는다
        return "찾거나 물어보기만 하고 그 답을 보지 않아서, 없거나 아니라고 해도 그대로 이어진다", top.end_point[0] + 1

    def _unasked(self, n) -> bool:
        """부른 결과를 버렸는가: 부르기만 한 문장 · Go 의 _, err := · 담아 두고 다시 쓰지 않는 이름"""
        b = self.body
        if self._alone(n):
            return True
        while n.parent is not None and n.parent.type in _LIFT:
            n = n.parent
        p = next((p for p in b.puts if not p.pair and p.val is not None and p.val.start_byte == n.start_byte and p.val.end_byte == n.end_byte), None)
        if p is None:
            return False
        if self.fam == "go":
            return "," in p.to and p.to.split(",")[0].strip() == "_"
        names = {x.rpartition(":")[2].strip().lstrip("$") for x in p.to.strip("[]{}() ").split(",")}
        if not all(x.isidentifier() for x in names) or any(w in b.t(b.node) for w in ("compact(", "locals()", "get_defined_vars", "binding")):
            return False
        stack = [b.node]
        while stack:
            x = stack.pop()
            stack += x.named_children
            if x.type in _NAME and b.t(x).lstrip("$") in names and not p.node.start_byte <= x.start_byte < p.val.start_byte:
                return False
        return True

    def _answers(self) -> bool:
        """스스로 멈추거나 답을 보내지 않고 돌려주기만 하는 함수인가"""
        b = self.body
        if b is None or self._raises() or any(self._reply(c) or c.name.lower() in _HALTS for c in b.calls):
            return False
        box = b.node.child_by_field_name("body")
        gives = [n for n in b.rets if n.named_children]
        if self.fam == "go":                                 # return false, ErrNotOwner: 오류가 답이다
            last = [Picks._bare(n.named_children[-1]) for n in gives]
            said = [b.t((x.named_children or [x])[-1] if x is not None and x.type == "expression_list" else x).strip() for x in last]
            return bool(gives) and all(x in ("nil", "true", "false") or x.startswith("err") or not any(w in x for w in ("Err", "errors.", "Errorf")) for x in said)
        return bool(gives) or box is not None and box.type not in _BLOCKS or self.fam == "ruby"

    def _halts(self, c: dict | None) -> bool:
        """이 부르기나 이 함수가 아니면 스스로 멈추는가. 몇 개인지 · 있는지만 묻는 질의는 없어도 멈추지 않는다"""
        if self._raises() and c is not None and self.call is not None:
            return True
        top = self.chain(c) if c is not None else None
        if c is None:
            return False
        if top is None:
            return True
        inside = [x for x in self.body.calls if top.start_byte <= x.node.start_byte and x.node.end_byte <= top.end_byte]
        sql = " ".join(self.k._sql(self.fn, c).lower().split()).lstrip("\"'`( ")
        if sql.startswith(("select exists", "select count(", "select not exists")) or any(x.name.lower().startswith(("exists", "count")) for x in inside):
            return False
        return self.fam == "go" or any(self._stern(x) for x in inside)

    def only(self, spans: list) -> bool:
        """이 함수에서 로그인한 사람의 값을 쓰는 줄이 이 자리들뿐인가"""
        b = self.body
        if b is None:
            return False
        rows = [c.node for c in b.calls if any(self.me(a) for a in c.args)] + [c.node for c in b.cmps if self.me(b.t(c.node))]
        return bool(rows) and all(any(a <= n.start_point[0] + 1 <= z for a, z in spans) for n in rows)

    def _raises(self) -> bool:
        """이 함수가 스스로 던지는 데가 있는가"""
        stack = [self.body.node]
        while stack:
            n = stack.pop()
            if n.type in _THROWS or n.type in _CALL and n.id in self.body.by and self.body.leaves(n) == "throw":
                return True
            stack += n.named_children
        return False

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
        if (t in _BINARY or t in _IF or t in _CALL) and (got := self.instead.at(n)):          # req.query.owner || req.user.id
            return got
        if t in _NAME:
            return self.name(b.t(n), own, deep)
        if t in _STRING:
            return self.all([c for c in n.named_children if not c.type.startswith(("string", "escape", "heredoc", "line_str", "interpreted_string", "raw_string", "interpolation_"))], own, deep)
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
        kids = [c for c in n.named_children if c.type not in _QUIET and "type" not in c.type and not c.type.startswith("interpolation_")]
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
                if where in _ASIDE and self.loud and path and stands(path[-1], where):
                    return frozenset((path[-1],))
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
        return self.of(recv, own, deep + 1) if head and head[0] not in own and head[0] not in _PLAIN and self._local(head[0]) else NO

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
        if nm in _HERE or nm.startswith("@") and not self._local(nm):
            return None
        if lent := self.instead.lent(nm):                    # let owner = me.id; if (req.query.owner) owner = req.query.owner
            return lent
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

    def _local(self, nm: str) -> bool:
        """이 함수가 그 이름에 무엇이든 담는가 (_holds 가 None 이 아닌가). 담은 것이 무엇인지까지 풀면 q = q.filter(…) 를 여러 번 적은 함수에서 끝나지 않는다"""
        b = self.body
        if self._named is None:
            self._named = {x for names, _seq in b.turns for x in names}
            for p in b.puts:
                to = p.to.strip().lstrip("$&*") if not p.pair else ""
                self._named |= {to, *([x for _k, x in taken(to)] if to[:1] == "{" else ()), *([x.strip(" []()$") for x in to.split(",")] if "," in to and to[:1] != "{" else ())}
        return nm in self._named or nm not in self.lost and any(nm == _name(p) or p.lstrip().startswith("{") and nm in [x for _k, x in taken(p)] for p in self.fn.get("params") or ()) or \
            b.fam == "go" and nm not in self.objs and any("&" + nm in c.args and c.name.lower().startswith(_POURS) for c in b.calls)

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
        if nm not in self.lost and any(nm == _name(p) or p.lstrip().startswith("{") and nm in [x for _k, x in taken(p)] for p in self.fn.get("params") or ()):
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
                if self.loud and nm in self.k.heads:         # x_acting_for: int | None = Header(None)
                    return frozenset((nm,))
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
        s = self.k.la.scanned(self.fn["id"], self.k.odd) if self.call is not None else None
        return tuple(self.param(p) for p in names) if s and any(x["detail"] in (NAMED, BESIDE) for x in s["owner_cmp"]) else ()

    # ------------------------------------------------------------------ 적어 둔 근거를 가른다
    def weigh(self) -> None:
        """logic.scan 이 이름만 보고 이 함수에 적은 근거를, 이번 길에서 넘어온 값으로 다시 본다"""
        k, s = self.k, self.k.la.scanned(self.fn["id"], self.k.odd)
        rows = [x for x in s["owner_cmp"] if x["detail"] in (NAMED, BESIDE)] if s else ()
        used = [x for x in s["principal"] if x["detail"] == USED] if s else ()
        for x in s["owner_cmp"] if s and self.body is not None else ():
            if x["detail"].startswith(_ASKED_RIGHT) and x["kind"] == "code" and (why := "읽을 수 있는지만 묻고 그 기록을 고친다" if self._reads_only(x["line"]) else self._deaf(x["line"]) or self._moved(x["line"])):
                k.open(x, why)
        if not rows and not (used and self.told):
            k.kept.update(("principal", x["file"], x["line"]) for x in used)
            return
        fake = {}
        for x in rows:
            loose = self.ajar(x["line"]) or self.void(x["line"]) or self.dropped(x["line"])
            if loose:
                k.open(x, *loose)
            got = (NO, "") if loose or any(x["line"] == a for a, _z in self.over.values()) else self._line(x["line"], x["code"]) if self.body is not None else None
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
        if self.over and (left := self.still(self.mine, no)) != self.mine:          # 이 줄의 user 는 보낸 번호로 찾은 다른 사람이다
            was, self.lost, self.mine, self.vals = (self.lost, self.mine, self.vals), self.mine - left, left, {}
            try:
                return self._line(no, said)
            finally:
                self.lost, self.mine, self.vals = was
        cs = [c for c in b.cmps if c.line == no]
        box = self.asks(no)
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
        box = self.asks(no) if b is not None else None
        cond, yes, alts = b.split(box) if box is not None else (None, None, None)
        ask = next((c for c in b.calls if c.line == no and c.name.lower() in _UNLESS | _WHEN and c.nodes), None) if b is not None and box is None else None          # abort_if($memo->user_id !== $me, 403)
        if ask is not None and self._filled(ask.nodes[0], no):
            return _FILLED, ask.node.end_point[0] + 1
        if yes is None or alts:
            return ()
        stop, end = bool(b.leaves(yes)), cond.end_point[0] + 1
        each = ways(b, cond, (not stop) != ("unless" in box.type))
        if two := self._either([w for w, _want in each]):
            return f"따로 보낸 번호 {two[0]} 와 {two[1]} 로 찾은 자료 가운데 하나만 자기 것이어도 지나간다", end
        if nm := self._some(each):
            return nm + SOME, end
        if nm := self._replaced(no):
            return f"로그인한 사람을 담았던 {nm} 에 찾아 온 다른 사람을 담고 나서 견주어서 언제나 같다", end
        if nm := next((x for w, want in each if (x := self._unsaid(w, want))), ""):
            return f"이 길에서는 {nm} 을(를) 넘기지 않아서 견주지 않고 지나간다", end
        if not self._mine_in(cond):
            return ()
        if self._filled(cond, no):
            return _FILLED, end
        if not stop and self._only_says(yes) and self._goes_on(box):
            return _SAID, end
        if not stop and (nm := self._dud(yes)) and self._goes_on(box):
            return f"예외({nm})를 만들기만 하고 던지지 않아서 그 아래 코드가 그대로 돈다", end
        asks = [w for w, _want in each if self._mine_in(w)]          # each: 하나만 맞아도 지나가는 것들
        used = {x.lstrip(FOUND) for w in asks for x in self._sent_in(w)}
        for w, _want in each if asks and len(each) > len(asks) else ():
            if w not in asks and isinstance(v := self.of(w), frozenset) and v and not any(x[0] == FOUND for x in v) and not v & used:
                return f"요청에 {', '.join(sorted(v))} 값을 어떻게 적어 보내느냐에 따라 이 확인을 건너뛸 수 있다", end
        return ()

    def _replaced(self, no: int) -> str:
        """견주는 사람의 이름에 앞에서 다른 사람을 담았는가 → 그 이름: user = db.get(User, reminder.user_id); if reminder.user_id != user.id"""
        b, left = self.body, self.still(self.mine, no)
        lost = self.mine - left
        for c in b.cmps if lost else ():
            said = [b.t(x) for x in self._sides(c) if x is not None] if c.line == no else ()
            hit = next((nm for t in said if (got := Picks._head(t)) and (nm := got[0].lstrip("$@")) in lost), "")
            if hit and not any(self.k._me(t, left) for t in said):
                return hit
        return ""

    def adorns(self, no: int) -> bool:
        """번호로 찾은 것에 덧붙여 보여 줄 것을 묶음에서 고르기만 하는 줄인가. 그 안에서 떠나거나 자료를 만지거나, 담은 것을 뒤에서 물어 돌려보내거나 부른 쪽에 돌려주면 확인일 수 있다"""
        b = self.body
        box = self.asks(no) if b is not None else None
        _cond, yes, alts = b.split(box) if box is not None else (None, None, ())
        up = box
        while up is not None and up.id != b.node.id and up.type not in _LOOP:
            up = up.parent
        if yes is None or alts or up is None or up.id == b.node.id:
            return False
        inside = lambda n: yes.start_byte <= n.start_byte and n.end_byte <= yes.end_byte
        put = {p.to.lstrip("$*&").partition("[")[0].partition(".")[0].strip() for p in b.puts if not p.pair and p.val is not None and inside(p.val)}
        if not put or any(map(inside, b.rets)) or b.leaves(yes) in _AWAY or any(yes.start_point[0] < d["call"]["line"] <= yes.end_point[0] + 1 for d in self.k.la.data_calls(self.fn["id"])):
            return False
        holds = lambda n: any(b.t(x).lstrip("$@") in put for x in _leafs(n) if x.type in _NAME)
        stack = [b.node]
        while stack:
            n = stack.pop()
            stack += n.named_children
            c, y, more = b.split(n) if n.type in _IF and n.id != box.id else (None, None, ())
            if c is not None and holds(c) and any(b.leaves(x) in _AWAY for x in (y, *more)):
                return False
        return all(not holds(r) or any(r.start_byte <= c.node.start_byte < r.end_byte and self._reply(c) for c in b.calls) for r in b.rets)

    def parade(self, no: int, word: str) -> bool:
        """역할이라는 말(word)이 나오지만 막지는 않는 줄인가. 화면에 넘길 묶음에 담거나("isAdmin": user.is_superuser), 보여 줄 말만 고른다(if user.is_superuser: role = "admin"). 돌려주는 값이면 부른 쪽이 물을 수 있다"""
        b, self.up = self.body, self                         # up: 묶음에 담지 않고 돌려주는 것은 보여 주는 것으로 치지 않는다
        row = b.src.split(b"\n")[no - 1:no] if b is not None else []
        at = row[0].find(word.encode("utf-8")) if row else -1
        n = b.node.descendant_for_point_range((no - 1, at), (no - 1, at + 1)) if at >= 0 else None
        if n is None or not b.node.start_byte <= n.start_byte < b.node.end_byte:
            return False
        return self._shown(n, 0)

    def _lets(self, box, said: set, more: set) -> bool:
        """이 갈래(조건문이면 그 갈래들)가 이름에 담기만 하는가. said 에는 정해 둔 말을 담은 이름을, more 에는 다른 것을 담은 이름을 넣는다"""
        b = self.body
        if box.type in _IF:
            _cond, yes, alts = b.split(box)
            return yes is not None and all(self._lets(x, said, more) for x in (yes, *alts))
        rows = [x for x in box.named_children if x.type not in _QUIET] if box.type in _HOLDS else [box]
        for s in rows:
            if s.type in _HOLDS or s.type in _IF:
                if not self._lets(s, said, more):
                    return False
                continue
            p = next((p for p in b.puts if not p.pair and s.start_byte <= p.node.start_byte and p.node.end_byte <= s.end_byte), None)
            if p is None or p.val is None or s.end_byte - p.node.end_byte > 1 or p.node.start_byte - s.start_byte > 6 or not (nm := p.to.strip().lstrip("$@")).isidentifier():
                return False
            (said if self._settled(p.val) else more).add(nm)
        return bool(rows)

    def _settled(self, v) -> bool:
        """정해 둔 말인가: true · "owner" · _("Owner") · Role.OWNER"""
        t = self.body.t(v).strip()
        if v.type in _CALL:
            x = self.body.by.get(v.id)
            return x is not None and bool(x.args) and all(map(literal, x.args))
        if v.type in _STRING:
            return not any(k.type in _WOVEN or k.type in _NAME or k.type in _MEMBER for k in v.named_children)
        return literal(t) or Row._fixed(t)

    def label(self, no: int) -> bool:
        """견준 결과로 글 속에 적을 말만 고르는 줄인가: const name = message.authorId === me ? 'You' : message.author.name. 고른 것을 돌려주거나 뒤에서 다시 물으면 확인일 수 있다"""
        b = self.body
        got = [c.node for c in b.cmps if c.line == no] if b is not None else []
        return bool(got) and all(map(self._says_who, got))

    def _says_who(self, n) -> bool:
        b, up = self.body, n.parent
        while up is not None and (up.type in _BINARY or up.type in _NOT or up.type == "parenthesized_expression"):
            up = up.parent
        cond, yes, alts = b.split(up) if up is not None and up.type in _EITHER else (None, None, ())
        if cond is None or not cond.start_byte <= n.start_byte < cond.end_byte or not any(x is not None and x.type in _STRING and len(b.t(x)) > 2 for x in (yes, *alts)):
            return False
        nm = next((p.to.strip().lstrip("$") for p in b.puts if not p.pair and p.val is not None and p.val.start_byte <= up.start_byte and up.end_byte <= p.val.end_byte and p.val.end_byte - up.end_byte < 3), "")
        uses, stack = [], [b.node]
        while stack and nm.isidentifier():
            x = stack.pop()
            stack += x.named_children
            if x.start_byte >= up.end_byte and not x.named_children and b.t(x).lstrip("$") == nm:
                uses.append(x)
        return up.parent.type in _WOVEN or bool(uses) and all(x.parent.type in _WOVEN or x.parent.parent is not None and x.parent.parent.type in _WOVEN for x in uses)

    def _dud(self, yes) -> str:
        """만들기만 하고 던지지 않는 예외의 이름: HTTPException(403, "…") · new ForbiddenException();"""
        return next((c.name for c in self.body.calls if yes.start_byte <= c.node.start_byte and c.node.end_byte <= yes.end_byte and c.name[:1].isupper() and c.name.endswith(_DUDS)
                     and c.node.parent is not None and c.node.parent.type == "expression_statement"), "")

    def void(self, no: int) -> tuple:
        """그 줄의 확인이 부른 쪽을 멈추게 하지 못하는가 → (까닭, 확인이 끝나는 줄). 아니거나 모르면 (). 던진 것을 잡아 두고 이어서 간다 · 비동기인데 기다리지 않는다 · 답만 보내고 돌아왔는데 부른 쪽이 이어서 간다"""
        b = self.body
        at = self._at(no, _IF | _RETURN) if b is not None else []
        if not at:
            return ()
        box = at[0]
        yes = b.split(box)[1] if box.type in _IF else None
        how, end = "value" if yes is None else b.leaves(yes) or "value" * self._only_says(yes), (b.split(box)[0] or box).end_point[0] + 1 if yes is not None else box.end_point[0] + 1
        if how == "throw" and (got := self._swallows(no, self._thrown(yes))):
            return got, end
        up = self
        while up is not None:
            if nm := up._stored():
                return f"답을 {nm} 로만 담아 두어서(캐시), 주인이 한 번 부르고 나면 남이 불러도 확인하지 않고 돌려준다", end
            up = up.up
        if how and how != "throw" and yes is not None and (nm := self._inner(box)):
            return f"return 이 {nm}() 에 넘긴 콜백만 벗어나고 그 아래 코드가 그대로 돈다", end
        kinds, v = self._thrown(yes) if how == "throw" else set(), self
        while how and v.up is not None:
            up, c = v.up, v.call
            if c is not None:
                n = up._node(c)
                if n is None:
                    return ()
                if up._forgot(n, v):
                    return f"비동기로 확인하는 {c['name']}() 를 기다리지(await) 않아서 그 결과와 상관없이 지나간다", end
                if how == "throw":
                    if got := up._swallows(n.start_point[0] + 1, kinds):
                        return got, end
                elif not up._alone(n) or v is self and yes is not None and self._works(box) or not up._works(n) or up._answered(n):
                    return ()
                else:
                    return f"{c['name']}() 가 아니라고 답하고 돌아와도 부른 쪽이 그것을 보지 않고 이어서 간다", end
            v = up
        return ()

    def _stored(self) -> str:
        """담아 둔 답을 돌려주느라 돌지 않을 때가 있는 함수인데 담는 열쇠에 로그인한 사람이 없는가 → 그 열쇠: @Cacheable(key = "#orderId") issue(orderId, memberId)"""
        for a in self.fn.get("annotations") or () if self.fam == "java" else ():
            key = str((a.get("kv") or {}).get("key") or "").strip("\"'") if a["name"] == "Cacheable" else ""
            who = [(i, _name(p)) for i, p in enumerate(self.fn.get("params") or ()) if _name(p) in self.mine]
            said = {w.strip("#") for w in "".join(ch if ch.isalnum() or ch in "_#" else " " for ch in key).split()}
            if key and who and not said & {"principal", "authentication", "root", "SecurityContextHolder", *(x for i, nm in who for x in (nm, f"p{i}", f"a{i}"))}:
                return key
        return ""

    def _inner(self, box) -> str:
        """return 이 콜백만 벗어나고, 콜백을 넘겨받은 함수를 부른 쪽은 보낸 번호로 이어서 일하는가 → 콜백을 받은 함수: notes.forEach(n => { if (n.ownerId !== me) return … }); remove(ids)"""
        if self.fam not in ("js", "java", "csharp", "php"):          # 루비와 코틀린의 return 은 바깥 함수까지 끝낸다
            return ""
        b, view, n = self.body, self, box
        while n is not None and n.id != b.node.id and n.type not in _LAMBDA:
            n = n.parent
        if n is not None and n.id == b.node.id:              # JS: 콜백을 따로 읽는다
            view = self.up if self.call is None else None
        n = n.parent if n is not None and n.type in _LAMBDA and view is not None and view.body is not None else None
        while n is not None and n.type in ("arguments", "argument", "argument_list", "parenthesized_expression"):
            n = n.parent
        c = next((x for x in view.body.calls if n is not None and (x.node.start_byte, x.node.end_byte) == (n.start_byte, n.end_byte)), None) if n is not None else None
        if c is None or c.name.lower() not in _EACH or not view._alone(c.node):
            return ""
        n = c.node
        while n.parent is not None and n.parent.type in ("await_expression", "await", "parenthesized_expression", "expression_statement"):
            n = n.parent
        for x in view.body.calls:                            # 콜백이 골라 담은 것만 쓰는 일은 괜찮다
            if x.node.start_byte >= n.end_byte and not view._reply(x) and x.name.lower() not in _SAYS and any(view._sent_in(a) for a in x.nodes):
                return c.name
        return ""

    def _unsaid(self, n, want) -> str:
        """부른 쪽이 넘기지 않아 늘 비어 있는 인자를 물어서 지나가게 하는 조건인가 → 그 인자: load(id) 로 부른 load(id, viewer) 의 if (viewer && …) throw"""
        b, empty = self.body, False                          # empty: 비어 있으면 참이 되는 물음인가
        if self.call is None or want is None:
            return ""
        if n.type in _BINARY:
            n, op, z = b.two(n)
            if z is None or b.t(z) not in ("null", "undefined", "None", "nil"):
                return ""
            empty = op in ("==", "===", "is")
        nm = b.t(n).lstrip("$") if n is not None and n.type in _NAME else ""
        ps, args = self.fn.get("params") or [], self.call["args"]
        j = next((i for i, p in enumerate(ps) if _name(p) == nm), None) if nm else None
        if j is None or empty != want or any("..." in (a.get("text") or "")[:3] or (a.get("text") or "")[:1] == "*" for a in args):
            return ""
        said = next((a for a in args if a.get("name") == nm), args[j] if j < len(args) and not args[j].get("name") else None)
        default = str((self.fn.get("param_defaults") or {}).get(ps[j]) or "").strip()
        empties = ("null", "undefined", "None", "nil", "")
        return nm if ((said.get("text") or "").strip() if said is not None else default) in empties and (said is not None or default in empties) else ""

    def _some(self, each: list) -> str:
        """여러 번호로 찾은 것 가운데 하나라도 자기 것이면 되는가 → 그 번호들: if (!notes.some(n => n.ownerId === me)) throw …. 모임의 회원들 가운데 내가 있는지 보는 것은 아니다"""
        b = self.body
        for n, want in each:
            c = b.by.get(n.id) if want else None
            if c is None or c.name.lower().rstrip("?") not in ("some", "any", "anymatch", "exists") or not self.me(b.t(n)):
                continue
            box = b.run._parts(n)[1]
            if self.fam == "python":                         # any(v.user_id == user.id for v in visits)
                turn = next((x for a in (n, *n.named_children, *(y for z in n.named_children for y in z.named_children)) for x in a.named_children if x.type == "for_in_clause"), None)
                box = turn.child_by_field_name("right") if turn is not None else None
            head = Picks._head(b.t(box)) if box is not None else None
            if head is None or any(v != "()" or m.lower() not in ("stream", "values", "all", "asenumerable") for m, v in head[1]) or not self._alike(n):
                continue
            for p in b.puts:
                if not p.pair and p.val is not None and p.to.strip().lstrip("$") == head[0]:
                    many = sorted({x.lstrip(FOUND) for x in self._sent_in(p.val) if (w := _words(x.lstrip(FOUND))) and w[-1] in _MANY})
                    if many:
                        return ", ".join(many)
        return ""

    def _alike(self, n) -> bool:
        """그 안에서 로그인한 사람과 같은지 견주는가. 다른지 견주는 것이면 뜻이 뒤집힌다"""
        b, stack = self.body, [n]
        while stack:
            x = stack.pop()
            stack += x.named_children
            a, op, z = b.two(x) if x.type in _BINARY else (None, "", None)
            if a is not None and z is not None and op in ("==", "===") and self.me(b.t(a)) != self.me(b.t(z)) or x.type in _CALL and x.id != n.id and b.run._parts(x)[0].lower() in ("equals", "eql?", "is") and self.me(b.t(x)):
                return True
        return False

    def _filled(self, cond, no: int) -> bool:
        """견주기 전에 보낸 것을 통째로 그 기록에 채워 넣었는가: $resume->fill($request->all()); if ($resume->user_id !== $me) abort(403)"""
        b = self.body
        for c in b.cmps:
            sides = self._sides(c) if cond.start_byte <= c.node.start_byte and c.node.end_byte <= cond.end_byte else ()
            for x, y in (sides, sides[::-1]) if len(sides) == 2 and None not in sides else ():
                head = Picks._head(b.t(x)) if self.me(b.t(y)) else None
                if head is None or len(head[1]) != 1:
                    continue
                nm, col = head[0].lstrip("$"), head[1][0][0]
                for p in b.calls:
                    low = p.name.lower()
                    src = p.nodes[0] if low in ("fill", "forcefill") and p.nodes and p.recv.strip().lstrip("$") == nm else None
                    if low in ("assign", "extend", "merge", "copyproperties", "map") and len(p.nodes) > 1:
                        to, src = (p.nodes[0], p.nodes[1]) if self.fam == "js" else (p.nodes[1], p.nodes[0])
                        src = src if b.t(to).lstrip("$") == nm else None
                    if src is not None and p.line < no and self._steady(p.node) and self._raw(src, nm, col, low == "forcefill"):
                        return True
        return False

    def _raw(self, src, nm: str, col: str, force: bool) -> bool:
        """보낸 것을 고르지 않고 통째로 넘기는 식인가. 받는 쪽이 그 칸을 받지 않게 적어 두었으면 아니다: protected $fillable = ['title']"""
        b, t = self.body, self.body.t(src).strip()
        if self.fam == "php":
            but = t.partition("->except(")[2] if "request" in t.lower() else ""          # $request->except('ingredients') 는 적은 칸만 빼고 다 넘긴다
            if not (t.endswith(("->all()", "->input()", "->post()")) and "request" in t.lower() or t in ("$_POST", "$_REQUEST") or but and f"'{col}'" not in but and f'"{col}"' not in but):
                return False
            said = next((str(x) for p, x in (self.fn.get("param_types") or {}).items() if _name(p) == nm), "") or next((b.t(p.val).partition("::")[0] for p in b.puts if not p.pair and p.val is not None and p.to.strip().lstrip("$") == nm and "::" in b.t(p.val)), "")
            cls = self.k.g._class(self.fn["repo"], said.rpartition("\\")[2].strip("? ")) if said else None
            if cls is None or force:
                return force
            text = " ".join((self.k.g._file_lines(cls["repo"], cls["file"]) or [])[cls["line"] - 1:cls.get("end_line") or 0])
            some, but = (_php_list(text, w) for w in ("$fillable", "$guarded"))
            return col in some if some is not None else but is not None and "*" not in but and col not in but
        root = Picks._head(t)
        if root is None or root[1] and root[1][-1][1] == "()":
            return False
        if root[0] in self.objs and not root[1]:             # 틀을 정해 받은 것이면 그 틀에 주인 칸이 있을 때만
            made = next((str(x) for p, x in (self.fn.get("param_types") or {}).items() if _name(p) == root[0]), "")
            got = self.k.la.dto_fields(self.fn["repo"], made) if made else None
            return any(f.lower() == col.lower().removeprefix("get") for f in got[0]) if got else not made and self.fam == "js"
        return self.fam == "js" and root[0] in ("req", "request", "ctx") and [m for m, _v in root[1]] in (["body"], ["request", "body"])

    def _reads_only(self, no: int) -> bool:
        """읽어도 되는지만 묻고 그 기록을 고치는가: $this->authorize('view', $item); $item->update(…)"""
        b = self.body
        for c in b.calls:
            if c.line != no or len(c.nodes) < 2:
                continue
            right = next((_words(b.t(a).strip("\"'`:?").rpartition(".")[2]) for a in c.nodes if a.type in _STRING or a.type == "simple_symbol"), [])
            obj = next((b.t(a).lstrip("$@") for a in c.nodes if a.type in _NAME or a.type in ("instance_variable", "variable_name")), "")
            if right and obj and set(right) <= _TO_SEE and any(x.line > no and x.name.lower().rstrip("!") in _ALTERS and (x.recv.strip().lstrip("$@") == obj or x.name.lower() in ("remove", "delete") and any(b.t(a).lstrip("$@") == obj for a in x.nodes)) for x in b.calls):
                return True
        return False

    def _deaf(self, no: int) -> str:
        """답을 돌려주기만 하는 물음인데 그 답을 보지 않는가: await _authorization.AuthorizeAsync(User, doc, "Edit");"""
        b = self.body
        for c in b.calls if self.fam == "csharp" else ():
            if c.line == no and c.name == "AuthorizeAsync":
                nm = next((p.to.strip() for p in b.puts if not p.pair and p.val is not None and p.val.start_byte <= c.node.start_byte and c.node.end_byte <= p.val.end_byte), "")
                if self._alone(c.node) or nm.isidentifier() and sum(b.t(x) == nm for x in _leafs(b.node)) == 1:
                    return "권한이 있는지 물어 놓고 그 답을 보지 않는다: AuthorizeAsync() 는 안 된다고 해도 멈추지 않는다"
        return ""

    def _moved(self, no: int) -> str:
        """확인하기 전에 그 기록이 딸린 곳을 보낸 번호로 바꿔 넣었는가: lot.assign_attributes(lot_params); authorize lot (정책은 lot.hive 의 주인을 본다)"""
        b, g = self.body, self.k.g
        if self.fam == "php":
            return self._overfilled(no)
        ask = next((c for c in b.calls if c.line == no and c.nodes and c.name in ("authorize", "authorize!")), None) if self.fam == "ruby" else None
        nm = b.t(ask.nodes[-1 if ask.name == "authorize!" else 0]).strip() if ask is not None else ""
        for p in b.calls if nm else ():
            if p.name not in ("assign_attributes", "attributes=") or p.recv.strip() != nm or p.line >= no or not p.nodes or not self._steady(p.node):
                continue
            own = next((g.funcs[m] for c in g.resolver.own_class(self.fn) or () for m in g.methods.get((self.fn["repo"], c["name"], b.t(p.nodes[0]).strip()), ()) if m in g.funcs), None)
            said = " ".join(l for _n, l in self.k.la.src.body(own)) if own else b.t(p.nodes[0])
            keys = [w.strip(" :(") for w in said.partition(".permit")[2].partition(")")[0].split(",")]
            made = next((b.t(q.val).partition(".")[0].strip() for q in b.puts if not q.pair and q.val is not None and q.to.strip() == nm), "")
            rule = g._class(self.fn["repo"], made + "Policy") or g._class(self.fn["repo"], "Ability") if made[:1].isupper() else None
            text = " ".join((g._file_lines(rule["repo"], rule["file"]) or [])[rule["line"] - 1:rule.get("end_line") or 0]) if rule else ""
            if key := next((k for k in keys if k.endswith("_id") and "." + k[:-3] in text), ""):
                return f"보낸 {key} 을(를) 먼저 바꿔 넣고 나서 확인해서, 자기 것의 번호를 적어 보내면 남의 기록도 지나간다"
        return ""

    def _overfilled(self, no: int) -> str:
        """정책에 묻기 전에 보낸 것을 통째로 채워 넣었고 정책이 보는 칸까지 바꿀 수 있는가: $recipe->fill($request->except('x')); $this->authorize('update', $recipe)"""
        b, g = self.body, self.k.g
        ask = next((c for c in b.calls if c.line == no and len(c.nodes) > 1 and c.name in ("authorize", "can", "cannot", "allows", "denies", "check", "inspect")), None)
        nm = b.t(ask.nodes[1]).strip().lstrip("$") if ask is not None else ""
        poured = [p for p in b.calls if p.name.lower() in ("fill", "forcefill") and p.nodes and p.recv.strip().lstrip("$") == nm and p.line < no and self._steady(p.node)] if nm.isidentifier() else ()
        said = next((str(x) for p, x in (self.fn.get("param_types") or {}).items() if _name(p) == nm), "").rpartition("\\")[2].strip("? ") if poured else ""
        rule = g._class(self.fn["repo"], said + "Policy") if said else None
        for f in [g.funcs[m] for m in (rule or {}).get("methods") or () if m in g.funcs and g.funcs[m]["name"] == b.t(ask.nodes[0]).strip("'\"")]:
            at = [_name(p) for p in f.get("params") or ()][1:2]
            cols = {m[0][0] for r, m, _i in chains(g._fn_src(f) or "") if r in at and m}
            if any(self._raw(p.nodes[0], nm, col, p.name.lower() == "forcefill") for p in poured for col in sorted(cols)):
                return _FILLED
        return ""

    def _thrown(self, yes) -> set:
        """그 갈래에서 던지는 예외의 이름들"""
        out, stack = set(), [yes]
        while stack:
            n = stack.pop()
            stack += n.named_children
            if n.type in _THROWS:
                out |= {w.lower() for w in "".join(ch if ch.isalnum() or ch == "_" else " " for ch in self.body.t(n)[:120]).split()[1:4]}
        return out

    def _swallows(self, no: int, kinds: set) -> str:
        """그 줄에서 던진 예외를 잡아서 적어 두기만 하고 그 아래로 이어서 가는가 → 까닭"""
        b = self.body
        n = b.node if b is not None else None
        while n is not None:
            if n.type in _TRY and (box := n.child_by_field_name("body") or next((c for c in n.named_children if c.type in _BLOCKS), None)) is not None and box.start_point[0] < no <= box.end_point[0] + 1:
                hs = [c for c in n.named_children if c.type in _CATCH]
                if hs and all(self._catches(h, kinds) and not b.leaves(h.child_by_field_name("body") or next((c for c in h.named_children if c.type in _BLOCKS), None)) for h in hs) and self._works(n) and not self._minds(n):
                    return "확인이 던진 예외를 잡아서 적어 두기만 하고 그 아래 코드가 그대로 돈다"
            n = next((k for k in n.named_children if k.start_point[0] < no <= k.end_point[0] + 1), None)
        return ""

    def _catches(self, h, kinds: set) -> bool:
        """이 catch 가 그 예외를 잡는가. 종류를 적지 않았으면 무엇이든 잡는다"""
        box = h.child_by_field_name("body") or next((c for c in h.named_children if c.type in _BLOCKS), None)
        said = self.body.src[h.start_byte:box.start_byte if box is not None else h.end_byte].decode("utf-8", "replace")
        w = {x.lower() for x in "".join(ch if ch.isalnum() or ch == "_" else " " for ch in said).split()} - {"catch", "except", "rescue", "as", "final"}
        return self.fam == "js" or not w or bool(w & (_ANY_FAULT | kinds))

    def _minds(self, n) -> bool:
        """try 안에서 담은 이름을 그 아래에서 보고 떠나는가: try { check(); ok = true } catch {} if (!ok) return …"""
        b = self.body
        names = {p.to.strip().lstrip("$") for p in b.puts if n.start_byte <= p.node.start_byte < n.end_byte}
        s = n.next_named_sibling
        while s is not None:
            if s.type in _IF and (cond := b.split(s)[0]) is not None and b.leaves(b.split(s)[1]) and names & set("".join(ch if ch.isalnum() or ch in "_." else " " for ch in b.t(cond)).split()):
                return True
            s = s.next_named_sibling
        return False

    def _node(self, c: dict):
        """부른 자리의 마디. 같은 줄에 같은 이름이 둘이면 모른다"""
        got = self.spot(c)
        return got[0] if len(got) == 1 else None

    def _alone(self, n) -> bool:
        """결과를 쓰지 않고 부르기만 한 문장인가"""
        while n.parent is not None and n.parent.type in ("await_expression", "await", "parenthesized_expression"):
            n = n.parent
        up = n.parent
        return up is not None and (up.type == "expression_statement" or self.fam in ("ruby", "kotlin") and up.type in _BLOCKS and n.next_named_sibling is not None)

    def _forgot(self, n, v, alone: bool = True) -> bool:
        """비동기 함수를 기다리지 않고 조건에 쓰거나 (alone) 부르기만 했는가. 돌려주거나 담거나 다른 데 넘기면 뒤에서 기다릴 수 있다"""
        if self.fam not in ("js", "python") or v.body is None or not any(x.type == "async" for x in v.body.node.children) and not v.body.t(v.body.node.child_by_field_name("return_type")).lstrip(": ").startswith("Promise<"):
            return False
        return self._loose(n, alone)

    def hasty(self, c: dict) -> str:
        """ORM 으로 찾은 것을 기다리지 않고 있는지 없는지만 물었는가 → 까닭: const note = this.notes.findOneBy({ id, ownerId: me }); if (!note) throw …"""
        at = self.spot(c) if self.fam == "js" and c["name"].rpartition(".")[2].lower() in _LATER and self.body is not None else ()
        return f"비동기로 찾는 {c['name'].rpartition('.')[2]}() 를 기다리지(await) 않아서 그 결과와 상관없이 지나간다" if len(at) == 1 and self._loose(at[0], False) else ""

    def _loose(self, n, alone: bool) -> bool:
        """약속을 돌려주는 그 부르기를 기다리지 않고 조건에 쓰거나 부르기만 했는가"""
        up = n.parent
        while up is not None and (up.type == "parenthesized_expression" or up.type in _NOT or up.type in _BINARY and self.body.two(up)[1] in ("&&", "||", "and", "or")):
            n, up = up, up.parent
        if up is not None and up.type in ("variable_declarator", "assignment") and (nm := up.child_by_field_name("name") or up.child_by_field_name("left")) is not None and nm.type == "identifier":
            return self._never_waited(self.body.t(nm), up)
        return up is not None and (alone and up.type == "expression_statement" or up.type in _IF and (cond := self.body.split(up)[0]) is not None and cond.start_byte <= n.start_byte and n.end_byte <= cond.end_byte)

    def _never_waited(self, nm: str, at) -> bool:
        """const seat = this.seats.find(id, me); if (!seat) throw …: 담아 둔 약속을 끝까지 기다리지 않고 있는지 없는지만 물었는가. 약속은 늘 있다"""
        b, asked, stack = self.body, False, [self.body.node]
        while stack:
            n = stack.pop()
            stack += n.named_children
            if n.type != "identifier" or n.start_byte <= at.end_byte or b.t(n) != nm:
                continue
            up = n.parent
            while up is not None and (up.type == "parenthesized_expression" or up.type in _NOT):
                n, up = up, up.parent
            if up is None or up.type not in _IF or (cond := b.split(up)[0]) is None or not cond.start_byte <= n.start_byte < cond.end_byte:
                return False                                 # 다른 데 쓰면 거기서 기다릴 수 있다
            asked = True
        return asked

    def _works(self, box) -> bool:
        """이 문장 아래에서 하는 일이 있는가: 답을 보내는 것과 적어 두는 것은 빼고, 값을 넣는 것은 넣는다"""
        b, n = self.body, box
        calls = [c for c in b.calls if not (b.fam == "ruby" and not c.args and "(" not in b.t(c.node) and c.name[-1:] != "!" and self._within(c.node))]          # 답 안에 적은 card.id 는 값을 읽는 것이다
        while n.parent is not None and n.parent.type in ("await_expression", "await", "parenthesized_expression", "expression_statement"):
            n = n.parent
        n = n.next_named_sibling
        while n is not None:
            if n.type not in _QUIET and (any(n.start_byte <= c.node.start_byte and c.node.end_byte <= n.end_byte and not self._reply(c) and c.name.lower() not in _SAYS for c in calls) or
                                         any(n.start_byte <= p.node.start_byte and p.node.end_byte <= n.end_byte and not p.pair for p in b.puts)):
                return True
            n = n.next_named_sibling
        return False

    @staticmethod
    def _within(n) -> bool:
        """다른 부르기의 인자나 그 받는 쪽으로 적혔는가"""
        up = n.parent
        while up is not None and up.type not in _BLOCKS and up.type not in _DEFINE:
            if up.type in _CALL:
                return True
            up = up.parent
        return False

    def _answered(self, n) -> bool:
        """부른 다음에 이미 답했는지 보는가: return if performed? · if (res.headersSent) return"""
        while n.parent is not None and n.parent.type in ("await_expression", "await", "parenthesized_expression", "expression_statement"):
            n = n.parent
        n = n.next_named_sibling
        while n is not None and n.type in _QUIET:
            n = n.next_named_sibling
        return n is not None and any(w in self.body.t(n)[:200].lower() for w in _ANSWERED)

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

    def _either(self, ways: list) -> tuple:
        """서로 다른 번호로 찾은 두 자료 가운데 하나만 자기 것이어도 되는가: [from.user_id, to.user_id].include?(me) · a.userId === me || b.userId === me → (번호, 번호)"""
        b, got = self.body, []
        for w in ways:
            if not self.me(b.t(w)) and not self._mine_in(w):
                continue
            for n in self._listed(w) or (w,):
                if one := frozenset(x.lstrip(FOUND) for x in self._sent_in(n) if x.startswith(FOUND)):
                    got.append(one)
        two = next(((x, y) for i, x in enumerate(got) for y in got[i + 1:] if not x & y and not any(l & x and l & y for l, _f, _n in self.k.links)), None)
        return tuple(", ".join(sorted(x)) for x in two) if two else ()

    def _listed(self, w) -> list:
        """그 자리에 적은 목록에 들었는지 보는 것이면 그 목록의 낱낱: [a, b].includes(me) · in_array($me, [$a, $b]) · me in (a, b)"""
        b = self.body
        while w.type in _LIFT and w.named_child_count == 1:
            w = w.named_children[0]
        if w.type in _CALL and w.id in b.by and b.by[w.id].name.lower() in _HOLDS_ONE:
            c = b.by[w.id]
            rows = [x for x in (b.run._parts(w)[1], *c.nodes) if x is not None]
        elif w.type in _BINARY and b.two(w)[1] == "in":
            rows = [b.two(w)[2]]
        else:
            return []
        box = next((x for x in rows if x.type in _ROW_OF or x.type in _CALL and x.id in b.by and b.by[x.id].name in ("of", "asList", "listOf", "setOf")), None)
        if box is None:
            return []
        return b.by[box.id].nodes if box.type in _CALL else [x.named_children[-1] if x.type == "array_element_initializer" and x.named_children else x for x in box.named_children if "comment" not in x.type]

    def among(self) -> list:
        """묶음에 들지 않으면 멈추는 자리 [(묶음, 든 것, 줄, 글)]: return head(:not_found) unless current_user.card_ids.include?(params[:id])"""
        b, out = self.body, []
        stack = [b.node] if b is not None else []
        while stack:
            n = stack.pop()
            stack += [x for x in n.named_children if x.type not in _LAMBDA and x.type not in _DEFINE]
            if n.type not in _IF and not (n.type in _CALL and n.id in b.by and b.by[n.id].name.lower() in _UNLESS | _WHEN):
                continue
            for need in b.guard(n):
                for w, want in ways(b, need.node, need.want):
                    if (got := self._held(w, want)) and got[0] is not None:
                        out.append((b.t(got[0]), b.t(got[1]), n.start_point[0] + 1, b.t(n).splitlines()[0][:200]))
        return sorted(out, key=lambda x: x[2])

    def told_off(self, n) -> list:
        """앞에 선 함수에서 답을 정하면 틀이 거기서 멈추는 조건문 → 지나가려면 맞아야 하는 조건들: head :forbidden unless @hive.mine?(me) · if (!mine) context.Result = new ForbidResult();"""
        b = self.body
        cond, yes, no = b.split(n) if n.type in _IF and self.fam in ("ruby", "csharp") else (None, None, ())
        if cond is None or yes is None or no:
            return []
        low = b.t(yes).lower()
        return b._need(cond, "unless" in n.type) if (self._only_says(yes) if self.fam == "ruby" else ".result =" in low and any(w in low for w in _REFUSES)) else []

    def refused(self, front: bool) -> list:
        """맞지 않으면 403 · 404 로 돌려보내는 자리에서 묻는 부르기 [(부르기, 줄, 글)]. 이미 했다(409)거나 너무 잦다(429)는 답은 주인을 보는 것이 아니다. front: 앞에 선 함수라서 거짓을 돌려줘도 멈춘다"""
        b, out = self.body, []
        for n in self._ifs() if b is not None else ():
            yes = b.split(n)[1]
            low = b.t(yes)[:400].lower() if yes is not None else ""
            if not any(w in low for w in _DENIES) and not (front and "false" in low):
                continue
            for need in b.guard(n) or (self.told_off(n) if front else []):
                for w, want in ways(b, need.node, need.want):
                    while w.type in _LIFT and w.named_child_count == 1:
                        w = w.named_children[0]
                    if want and w.type in _CALL and w.id in b.by:
                        out.append((b.by[w.id], n.start_point[0] + 1, b.t(n).splitlines()[0][:200]))
        return sorted(out, key=lambda x: x[1])

    def _ifs(self) -> list:
        """이 함수의 조건문들. 안에 따로 적은 함수의 것은 뺀다"""
        out, stack = [], [self.body.node]
        while stack:
            n = stack.pop()
            stack += [x for x in n.named_children if x.type not in _LAMBDA and x.type not in _DEFINE]
            if n.type in _IF and n.type not in _ELIF and self.body.split(n)[0] is not None:
                out.append(n)
        return out

    def uses(self, c, at: list) -> bool:
        """물어본 함수가 저장소에 있으면, 넘겨받은 로그인한 사람을 정말로 들여다보는가. 몸을 모르면 그렇다고 본다"""
        g, fid = self.k.g, self.fn["id"]
        for x in g._calls_by_caller.get(fid, ()):
            if x["name"].rpartition(".")[2] == c.name and x["line"] == c.line:
                to = [f for e in g.fwd_by_call(fid).get(self.k.la.nos.of(x), ()) if e["type"] == "call" and (f := g.funcs.get(e["dst"])) and f.get("has_body", True)]
                if len(to) == 1 and at and to[0].get("params"):
                    ps, src = to[0]["params"], g._fn_src(to[0])
                    return any(i >= len(ps) or src.count(_name(ps[i])) > 1 for i in at)
        return True

    def _held(self, w, want: bool) -> tuple | None:
        """들었다는 뜻의 식인가 → (묶음, 든 것)"""
        b = self.body
        while w.type in _LIFT and w.named_child_count == 1:
            w = w.named_children[0]
        if w.type in _BINARY and b.two(w)[1] == ("in" if want else "not in"):
            a, _op, z = b.two(w)
            return z, a
        c = b.by.get(w.id) if want and w.type in _CALL else None
        if c is None or c.name.lower() not in _HOLDS_ONE | {"has"}:
            return None
        if c.name.lower() == "in_array":
            return (c.nodes[1], c.nodes[0]) if len(c.nodes) > 1 else None
        if self.fam == "go" and len(c.nodes) == 2 and c.recv not in ("strings", "bytes"):          # slices.Contains(mine, id)
            return c.nodes[0], c.nodes[1]
        return (b.run._parts(w)[1], c.nodes[0]) if len(c.nodes) == 1 else None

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

    def asks(self, no: int):
        """그 줄에서 시작하는 조건문"""
        return next((n for n in self._at(no, _IF) if self.body.split(n)[0] is not None), None)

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
