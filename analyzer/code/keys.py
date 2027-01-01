"""요청에 실려 온 번호(주문 번호, 회원 번호 …)가 자료를 고르는 조건까지 가는가, 그 조건에 로그인한 사람의 값이 같이 들어가는가

번호가 메서드 인자로 바로 오지 않고 요청 객체 안에 들어 있는 경우를 본다.
  @RequestBody OrderReq req → service.cancel(req) → mapper.cancel(r) → WHERE order_no = #{orderNo}
  const { orderId } = await req.json(), var req OrderReq; c.ShouldBindJSON(&req), params[:order][:id]
객체와 번호가 어느 인자로 넘어가는지 함수마다 따라가고(4단계), 자료를 부르는 자리에서 무엇이 조건으로 쓰였는지 본다.
같은 조건에 로그인 값이 함께 있으면(WHERE order_no = ? AND member_no = 로그인한 사람) 남의 것을 고를 수 없다.
"""
from __future__ import annotations

from . import sqlkeys
from .samedata import does, table, thing
from .reqread import _REQS, _word, as_names, asked, chains, closing, family, mask, uncast, shed

DEPTH = 4
_LAST = {"id", "ids", "no", "nos", "seq", "idx", "uuid", "guid", "num", "sn", "srl", "pk"}
_THING = {"coupon", "voucher", "invite", "invitation", "order", "share", "reservation", "booking", "ticket", "gift", "promo", "member", "user", "customer", "account", "contract", "invoice", "payment"}
_JOIN = {"u", "p", "o", "b", "c", "m", "g", "post", "board", "item", "product", "goods", "doc", "document", "file", "cart", "addr", "address", "card", "review", "comment", "article", "notice", "group", "team", "project", "task", "emp", "employee",
         "cust", "mbr", "usr", "acct", "ord", "rsv", "question", "answer", "inquiry", "qna", "point", "event", "store", "shop"}
_NOT = {"page", "phone", "tel", "mobile", "fax", "zip", "postal", "row", "line", "start", "end", "max", "min", "size", "limit", "offset", "version", "build", "lang", "locale", "country", "currency", "request", "trace", "correlation",
        "msg", "message", "rec", "total", "rows", "per", "first", "last", "prev", "next", "cur", "current", "block", "biz", "business", "company", "corp", "device", "session", "csrf", "captcha", "client"}
_NEW = ("save", "insert", "add", "create", "persist", "merge", "push", "put", "set", "append", "bulk", "publish", "send", "emit", "log", "print", "write", "store", "register", "index", "cache")
_TURNS = ("Sscan", "Unmarshal", "Decode", "Bind", "ShouldBind", "BodyParser", "StringVar", "IntVar")          # 찾아 온 것이 아니라 글을 다른 꼴로 바꾼 것
_PICK = ("find", "get", "delete", "remove", "exists", "count", "read", "load", "fetch", "select", "destroy", "filter", "where", "eq", "first", "single", "last", "any", "update", "query", "exec", "search", "retrieve", "by", "take", "one",
         "scalar", "raw", "prepare", "run", "all", "bind", "having", "exclude", "in_", "is_", "and", "or", "match", "lookup", "modify", "patch", "cancel", "use", "approve")
# 값을 바꾸지 않는 겉껍데기: Long.valueOf(x), new ObjectId(x), int(x)
_WRAP = {"Long", "Integer", "String", "Number", "valueOf", "parseLong", "parseInt", "BigInt", "UUID", "fromString", "uuid", "parse", "Parse", "ObjectId", "mongoose", "Types", "int", "str", "long", "strconv", "Atoi", "Guid", "Convert", "ToInt32",
         "ToInt64", "new", "await", "as", "Optional", "ofNullable", "null", "None", "nil", "intval", "or", "string", "number", "Int", "Objects", "requireNonNull", "this", "self", "undefined", "Value", "ParseInt", "Of", "of"}
_FETCH = ("find", "fetch", "load", "lookup", "select", "query", "retrieve", "read", "search", "get")
_FORM = ("to", "from", "of", "map", "convert", "parse", "build", "create", "as", "with", "new", "copy", "dict", "model")


def _words(name: str) -> list:
    out, cur = [], ""
    for i, ch in enumerate(name):
        if not ch.isalnum() or ch.isupper() and cur and (cur[-1].islower() or name[i + 1:i + 2].islower() and not (name[i + 1] == "s" and not name[i + 2:i + 3].islower())):          # PinIDs → pin, ids
            out.append(cur.lower())
            cur = ""
        cur += ch if ch.isalnum() else ""
    return [w for w in out + [cur.lower()] if w]


# 로그인 세션이 아니라 DB 에 붙은 세션: db.session.query(…), sqlSession.selectOne(…), session.get(Order.class, id)
_DB_DOES = {"query", "execute", "exec", "add", "add_all", "commit", "delete", "scalar", "scalars", "flush", "merge", "refresh", "rollback", "close", "createquery", "createsqlquery", "createnativequery", "save", "update",
            "persist", "load", "run", "begin", "begin_nested", "starttransaction", "committransaction", "aborttransaction", "withtransaction", "endsession", "createcriteria", "byid", "saveorupdate", "bynaturalid", "find",
            "prepare", "selectone", "selectlist", "selectmap", "selectcursor", "insert", "getmapper", "createmutationquery", "createselectionquery", "stream", "stream_scalars", "bulk_save_objects", "bulk_insert_mappings",
            "no_autoflush", "connection", "bind", "expunge", "in_transaction", "createnamedquery", "getnamedquery", "clear", "evict", "contains", "id", "getid", "regenerate", "destroy", "invalidate", "start", "touch"}


def in_session(text: str) -> bool:
    """로그인 세션에 담아 둔 값을 읽는가: session["userNo"], session.getAttribute(LOGIN), req.session.member.no"""
    i = text.find("ession")
    while i >= 0:
        j, k = i + 6, i - 1
        i = text.find("ession", j)
        if text[j:j + 1] == "(":                             # request.getSession(false).getAttribute("user")
            j = text.find(")", j) + 1
        if text[max(0, k - 3):k] == "db." or not j:
            continue
        if text[j:j + 1] == "[":
            return True
        rest = text[j:].lstrip("?!")
        if rest[:1] not in (".", "-", ":"):
            continue
        rest = rest.lstrip(".->:?!")
        n = 0
        while n < len(rest) and (rest[n].isalnum() or rest[n] == "_"):
            n += 1
        name, arg = rest[:n], rest[n + 1:].lstrip()
        if rest[n:n + 1] == "(" and name.lower() in ("get", "read", "fetch", "pull"):
            if arg[:1] in ("'", '"', ":", "`") or arg.split(")")[0].split(",")[0].strip().rpartition(".")[2].isupper():
                return True                                  # session.get(Order.class, id) 는 DB 에서 한 건을 꺼내는 일이다
        elif name and name.lower() not in _DB_DOES:
            return True
    return False


def keylike(name: str) -> bool:
    """자료 한 건을 가리키는 이름인가: orderNo, couponCode, orderno. 페이지 번호·전화번호·나라 코드는 아니다"""
    w = _words(name)
    if not w or any(x in _NOT for x in w[:-1]):
        return False
    if len(w) == 1 and w[0] not in _LAST:                    # 낱말을 붙여 쓴 이름
        return any(w[0].endswith(s) and (w[0][:-len(s)] in _THING or w[0][:-len(s)] in _JOIN) for s in ("uuid", "guid", "seq", "idx", "srl", "id", "no"))
    return w[-1] in _LAST or w[-1] in ("code", "key", "token", "number") and any(x in _THING for x in w[:-1])


ROLE = {"role", "roles", "admin", "isadmin", "administrator", "authority", "authorities", "permission", "permissions", "privilege", "privileges", "superuser", "superadmin", "staff", "usertype", "userrole", "userlevel", "usergrade",
        "manager", "issuperuser", "isstaff", "ismanager", "grant"}
WHO = {"user", "userid", "uid", "username", "userno", "useridx", "userseq", "member", "memberid", "memberno", "memberidx", "mbrno", "mbrid", "account", "accountid", "customer", "customerid", "custno", "login", "loginid", "loginuser", "loginname",
       "employee", "emp", "empno", "empid", "mb", "mbr", "usr", "cust", "owner", "tenant", "principal", "identity", "subject", "adminid", "userinfo", "logined", "loggedin"}
# 비밀값이나 서명이 든 이름, 사람을 가리키지 않는 이름
_SECRET = {"token", "tokens", "jwt", "session", "sessionid", "sid", "jsessionid", "phpsessid", "csrf", "xsrf", "auth", "authorization", "signature", "sign", "sig", "key", "apikey", "secret", "password", "passwd", "pw", "hash", "refresh",
        "access", "bearer", "ticket", "nonce", "agent", "count", "theme", "lang", "language", "locale", "pref", "preference", "preferences", "layout", "consent", "agree", "banner", "popup", "tour", "guide", "last", "recent", "redirect",
        "url", "uri", "return", "error", "message", "host", "name2", "cart", "guest", "visitor", "tracking", "analytics", "ga", "utm", "ab", "remember", "save", "saved", "check", "chk"}
# 앞단이 확인해서 넘긴다는 뜻으로 앞에 붙이는 말
_BY = {"auth", "authenticated", "remote", "forwarded", "internal", "caller", "requester", "webauth", "extauth", "client", "goog", "amzn", "ms", "cf", "oidc", "request", "verified", "gateway", "gw", "real", "effective", "impersonate", "debug", "login", "access"}


def kind(name: str) -> str:
    """이름이 뜻하는 것: role · who · "" """
    w = [y for x in _words(name) if (y := x.rstrip("0123456789")) and y not in ("x", "cookie", "header", "param", "my", "is", "http", "current", "logged", "in")]
    while len(w) > 1 and w[0] in _BY and (w[1] in WHO or w[1] in ROLE or w[1] in _BY):       # X-Auth-Request-User, X-Forwarded-User, X-Remote-Uid
        w = w[1:]
    if len(w) > 1 and w[-1] in ("level", "lv", "lvl", "grade", "type", "group", "class") and w[0] in WHO | {"auth", "access", "admin", "role"} and w[-2] not in ("id", "no", "seq", "idx", "name"):
        return "role"                                        # user_level, auth_level
    w = [x for x in w if x not in ("level", "lv", "lvl")]
    joined = "".join(w)
    if not w or any(x in _SECRET for x in w) or joined in _SECRET:
        return ""
    if joined in ROLE or any(x in ROLE for x in w):
        return "role" if not (w[-1] in ("id", "no", "seq", "idx", "name", "email")) else "who"
    if joined in WHO or w[0] in WHO and (all(x in WHO for x in w) or w[-1] in ("id", "no", "seq", "idx", "name", "email", "num", "srl", "code", "key", "uuid")):
        return "who"
    return ""


_ON = {"js": ("req", "request", "ctx", "res", "context", "c"), "python": ("request", "g"), "java": ("request", "req", "exchange", "httpServletRequest", "httpRequest", "serverRequest"), "kotlin": ("request", "req", "exchange", "call"),
       "csharp": ("HttpContext", "context", "httpContext", "Context"), "go": ("c", "ctx"), "php": ("request", "req")}
_BOX = ("state", "locals", "var", "Items", "attributes", "raw", "HttpContext", "request", "req", "context", "res", "switchToHttp")
_ASK = ("[", "get", "Get", "getAttribute", "GetString", "MustGet", "GetInt", "GetInt64", "GetUint", "Locals")
_KEEPER = ("Context", "Holder", "Session", "Auth", "Login", "Security", "Current", "Principal")


def _held(name: str) -> bool:
    """앞의 검사가 풀어서 요청에 실어 둔 신원 묶음의 이름인가: req.decoded, req.auth, req.session, req.jwtPayload (hapi 의 request.payload 는 손님이 보낸 본문이라 아니다)"""
    w = set(_words(name))
    return bool(w & {"decoded", "auth", "jwt", "claim", "claims", "identity", "session", "principal", "passport", "credentials"} or "token" in w and len(w) > 1) and "header" not in w


def _fetched(text: str) -> bool:
    """번호를 넘겨 찾아 온 것인가: db.get(Visit, visit_id) · Letter::where('status', 'sent')->findOrFail($id). ids.get(i) 는 번호 묶음에서 번호를 꺼내는 것이다"""
    i = text.find("(")
    while i > 0:
        j = i
        while j and (text[j - 1].isalnum() or text[j - 1] in "_!?"):
            j -= 1
        own = text[:j].rstrip(".->:? \n\t")
        if text[j:i].lower().startswith((*_FETCH, "where", "first", "take")) and len(own) < len(text[:j].rstrip()) and not keylike(_last(own)):
            bag = _last(own) in _BAGS                        # request.args.get(key) 는 꺼내 읽는 것이고 session.get(Order, order_id) 는 찾아 오는 것이다
            if any((nm := m[-1][0] if m else r).lower() not in ("key", "code", "no", "num") and keylike(nm) or not bag and (keylike(nm) or r in ("request", "req", "params", "body")) for r, m, _i in chains(text[i + 1:closing(text, i)])):
                return True
        i = text.find("(", i + 1)
    return False


_GO_ASIDE = frozenset(("_", "err", "ok", "found", "exists", "r", "w", "c", "ctx", "req", "rw", "gc", "res", "resp"))          # Go: 사람을 꺼내는 줄에 함께 적혀도 사람이 아닌 것
_BAGS = frozenset(("request", "req", "params", "query", "body", "args", "form", "headers", "cookies", "json", "data", "payload", "input", "values", "session", "env", "config", "files", "querystring", "searchparams"))


def _last(t: str) -> str:
    """식의 끝 이름: source.currency → currency"""
    t = t.rstrip("()?! ")
    i = len(t)
    while i and (t[i - 1].isalnum() or t[i - 1] == "_"):
        i -= 1
    return t[i:].lower().removeprefix("get")


# 두 자료를 이어 주지 않는 성질들
_TRAITS = frozenset(("currency", "currencycode", "currency_code", "status", "state", "type", "kind", "amount", "price", "balance", "version", "locale", "language", "unit", "count", "size", "total", "quantity", "date", "country",
                     "createdat", "created_at", "updatedat", "updated_at", "timezone", "active", "enabled", "level", "length"))


def _hands_user(t: str) -> bool:
    """C#: 로그인한 사람을 통째로 넘기는가: AuthorizeAsync(User, item, "Edit") · _db.Orders.OwnedBy(User). typeof(User) 와 (User)obj 는 타입이다"""
    i = t.find("User")
    while i >= 0:
        was, j = t[:i].rstrip(), i + 4
        for w in ("ControllerContext.", "HttpContext.", "Context.", "this."):
            was = was.removesuffix(w).rstrip()
        if t[j:].lstrip()[:1] in (",", ")") and (was[-1:] == "," or was[-1:] == "(" and (was[-2:-1].isalnum() or was[-2:-1] in "_>") and not was.endswith(("typeof(", "nameof(", "default(", "sizeof("))):
            return True
        i = t.find("User", j)
    return False


def attached(text: str, fam: str, sent=()) -> bool:
    """앞의 코드가 요청이나 보관함에 실어 둔 로그인한 사람인가: req.userId, request.getAttribute("memberNo"), SecurityUtil.getCurrentMemberId().
    sent: 이름은 request 지만 손님이 보낸 값을 담는 객체 (OrderRequest request)"""
    if fam == "csharp" and "User" in text and _hands_user(text):
        return True
    if not any(w in text for w in ("req", "ctx", "g.", "c.", "res.", "Attribute(", "Items[", "text.", "exchange", *_KEEPER)):
        return False
    for root, mem, _i in chains(text):
        if not mem or root in sent:
            continue
        if root in _ON.get(fam, ()):
            k = next((k for k, (m, _v) in enumerate(mem) if m not in _BOX), len(mem))
            if k < len(mem) and kind(mem[k][0]) == "who" and (mem[k][1] in _ASK if fam in ("java", "kotlin", "csharp", "go", "php") or root in ("c", "context", "res") and not k else mem[k][1] in (".", *_ASK)):
                return True
            if k + 1 < len(mem) and mem[k][1] in (".", *_ASK) and _held(mem[k][0]) and mem[k + 1][1] in (".", *_ASK) and (mem[k + 1][0] in ("sub", "email") or mem[k + 1][0] in ("id", "_id") and mem[k][0] != "session" or kind(mem[k + 1][0]) == "who"):
                return True
        elif root[:1].isupper() and any(w in root for w in _KEEPER) and mem[-1][1] in (".", "()") and any(kind(m) == "who" for m, _v in mem[:2]):
            return True
    return False


# 이 말이 든 부르기는 넘긴 번호가 누구의 것인지 볼 수 있다
_ASKED = frozenset(("check", "assert", "ensure", "verify", "require", "enforce", "authorize", "authorized", "permission", "permissions", "permit", "permitted", "policy", "guard", "can", "allow", "allowed", "access", "owner", "own", "owns", "ability", "acl", "scope"))
_HOLDS = frozenset(("is", "has", "accessible", "granted", "member", "members", "belongs", "allows", "permits"))          # 미들웨어 안에서만: 번호와 사람을 함께 묻고 그 답을 보고 돌려보낸다
_PART = {"params": "path", "query": "query", "searchParams": "query", "body": "body"}
_CARRY = ("props", "context", "ctx", "routeContext")         # Next.js 가 { params } 를 담아 주는 두 번째 인자


_ANY = frozenset(("path", "query", "form", "body"))
_AT = {"path": {"path"}, "params": {"path"}, "query": {"query"}, "body": {"form", "body"}, "form": {"form", "body"}, "": _ANY, "request": _ANY}


def near(a: str, b: str) -> bool:
    """같은 자리에서 온 값인가. 주소의 번호를 확인했다고 본문의 번호까지 확인한 것은 아니다"""
    return bool(_AT.get(a, _ANY - {"path"}) & _AT.get(b, _ANY - {"path"}))


def slot(v: str, fam: str) -> tuple:
    """값을 넣는 자리가 요청의 한 칸인가: req.body.userId → (userId, body)"""
    got = chains(v)[:1]
    path, where = asked(got[0][0], got[0][1], fam) if got and got[0][1] else ([], "")
    return (path[-1], where) if path and where not in ("header", "cookie", "meta") else ("", "")


class _Obj:
    """요청이 채운 객체. mine: 서버가 로그인한 사람의 값으로 덮어쓴 필드, own: 서버가 다른 값으로 채운 필드"""
    __slots__ = ("where", "mine", "deep", "own")

    def __init__(self, where: str, mine=(), deep: str = "", own=()):
        self.where, self.mine, self.deep, self.own = where, set(mine), deep, frozenset(own)


class Keys:
    def __init__(self, la, principal):
        self.la, self.g, self.principal = la, la.g, principal
        self._chains: dict = {}
        self.entry = ""                                      # 지금 보는 기능의 처리 함수
        self.beside: list = []                               # 옆 자료만 나로 거른 줄들 (파일, 처음, 끝)
        self._still: dict = {}                               # 요청이 보낸 것을 읽지 않는 함수인가 (_unsent)
        self.puts: dict = {}                                 # 함수마다: 이름 → 담은 값들
        self.also, self.told, self.fam, self.now, self.at = frozenset(), set(), "", {}, None         # at: 지금 읽는 함수
        self.sure = frozenset()                              # 이 기능이 받는 번호들: 이름만으로는 알 수 없는 것(lineId · deviceId)도 여기 있으면 번호다
        self.ahead, self.dock = set(), {}                    # 앞에 선 것이 로그인한 사람과 함께 확인해 둔 번호들 · 확인하고 요청에 달아 둔 기록 (req.memo → 그 번호들)
        self.sock = frozenset()                              # 웹소켓: 연결 하나를 가리키는 이름
        self.heads = frozenset()                             # 처리 함수가 헤더에서 받는 이름 가운데 사람 자리에 들어갈 수 있는 것 (instead)
        self.bag, self.gate, self.odd = {}, False, frozenset()          # Go: 앞에 선 함수가 요청에 실어 둔 것 · 앞에 선 미들웨어를 읽는 중인가 · 실어 둔 것 가운데 로그인한 사람의 것이 아닌 것 (stash)
        self.pairs, self.carry = {}, set()                   # 번호와 로그인 값을 함께 담은 묶음 · { params } 를 담은 인자
        self.sent, self.fake, self.kept, self.passed, self.asks, self._looks = {}, {}, set(), set(), set(), {}          # 이름만 주인 확인인 줄 (whose). asks: 본문을 모르는 확인 함수에 넘긴 이름
        self.front = {}                                      # 앞에서 채우거나 확인한 요청의 칸 → (로그인한 사람의 것인가, 어디에서)
        self.onpath, self.done, self.ajar, self.eyes = frozenset(), [], {}, {}         # 주소에 든 이름 · 번호만으로 고친 자리 · 견주어도 지나갈 길이 남은 줄 · 함수마다 읽던 눈

    # ------------------------------------------------------------------ 바깥에서 부르는 것
    def of(self, fid: str, inputs: list, also: frozenset = frozenset(), front: dict | None = None, rec: dict | None = None, idle: frozenset = frozenset()) -> tuple:
        """→ ([{name, path, where, line, how}] 자료를 고르는 데 쓰인 번호, [근거] 로그인 값과 함께 쓰인 자리, [(전체 이름, 어디에서)] 요청 객체에서 꺼내 쓴 값)"""
        fn, self.also, self.entry = self.g.funcs[fid], also, fid                # also: 번호 모양이 아니어도 볼 이름 (쿠키의 loggedInUser)
        self.sure = frozenset(i["name"] for i in inputs if i["id_like"] and not i["whole"])
        self.changing = str((self.g.entries.get(fid) or {}).get("method") or "").upper() in ("PUT", "PATCH", "DELETE")
        self.fam, self.sock = family(fn.get("lang") or ""), self.socket_of(fn)
        self.front = {nm: x[:2] for nm, x in (front or {}).items()}
        self.told = {i["name"] for i in inputs if not i["whole"] and not i.get("who") and self.principal(i["name"])}      # 요청이 보낸 loginUser 는 로그인한 사람이 아니다
        self.onpath, self.done, self.ajar, self.eyes = frozenset(i["name"] for i in inputs if i["where"] == "path" and not i["whole"]), [], {}, {}
        objs, ids, mine = {}, {}, set()
        for i in inputs:
            nm = i["name"].rstrip("()")
            if i.get("who"):                                 # @RequestHeader("X-User-Id") Long userId
                mine.add(nm)
            elif i["whole"]:
                objs[nm] = _Obj(i["where"], self._fronted(i["where"]))
            elif i["id_like"] and not i.get("shadow") or self.fam in ("java", "kotlin", "csharp") and _words(nm)[-1:] in (["ids"], ["uuids"], ["nos"]):          # @RequestParam List<Long> ids
                ids[nm] = (self._named(nm, i["where"]), i["where"])
        from .conds import picks_of                          # conds → abuse → keys 로 되돌아오는 고리가 있어 여기서 부른다
        for nm, where in picks_of(self.la).of(fid).objs.items():                       # 풀거나 검사해서 담은 묶음: const dto = schema.parse(await req.json())
            if nm.isidentifier() and nm not in ids:
                objs.setdefault(nm, _Obj(where or "body", self._fronted(where or "body")))
        self.now, self.at, self.carry = objs, fn, {_name(p) for p in fn.get("params") or () if _name(p) in _CARRY[:1]} if self.fam == "js" and inputs else set()
        self.ahead = {i["name"] for i in inputs if i.get("held")}                       # 앞에 선 가드가 로그인한 사람과 함께 확인한 번호
        self.dock = self.la.handed.owners.docked(fn) if self.ahead and self.fam == "js" else {}
        for v, lst in (fn.get("assigns") or {}).items() if self.dock else ():          # const { choir } = req
            if len(lst) == 1 and (t := (lst[0].get("text") or "").strip()).replace(".", "a").isidentifier() and (of := self._docked(t.partition(".")[0], [(x, ".") for x in t.split(".")[1:]] + [(v, ".")])):
                rec = {**(rec or {}), v: of}
        mine |= self.ahead
        mine |= {r + nm for nm, (me, _at) in self.front.items() if me and nm[0] == "." for r in ("req", "request")}
        self.bag = {nm[1:]: x for nm, x in (front or {}).items() if nm[0] == "." and len(x) > 4}
        self.odd = self.la.stash.odd(fn, front) if self.fam == "go" else frozenset()
        for p in self.given(fn) - self.odd:
            mine.add(p)
            objs.pop(p, None)
        for p in fn.get("params") or () if self.fam == "js" and inputs else ():        # async (req, { params, team }) => …
            for x in _split(p) if p.lstrip().startswith("{") else ():                  # ({ input: { orderId }, ctx: { user } }) => …
                k, _colon, v = x.partition(":")
                mine |= {nm for a, nm in taken(v.strip()) if self._me(f"{k.strip()}.{a}", set())} if v.strip().startswith("{") else set()
            for k, nm in taken(p) if p.lstrip().startswith("{") else ():
                if k in _PART and nm not in ids and nm not in mine:
                    objs.setdefault(nm, _Obj(_PART[k], self._fronted(_PART[k])))
                elif k in _CARRY and nm not in ids and nm not in mine:
                    self.carry.add(nm)
        self.beside = []
        self.found, self.scoped, self.seen, self.steps, self.reads, self.uses, self.pairs, self.links, self.hits, self.blank = {}, [], set(), 0, {}, {}, {}, [], set(), []
        from .instead import stands
        from .whose import sent
        self.sent, self.fake, self.kept, self.passed, self.asks = sent(fn, inputs, self.front), {}, set(), set(), set()
        self.heads = frozenset(i["name"].rstrip("()") for i in inputs if i["where"] in ("header", "headers") and not i.get("who") and stands(i["name"], i["where"]))
        self.gone = []                                       # 답을 보지 않아서 뺀 확인들 [([여기서 처음 적은 자리], [뺀 줄])]
        self._walk(fn, objs, ids, mine, 0, rec)
        self._regret()
        self._beside()
        self._tied()
        if idle:                                             # 이 기능에서는 지나가지 않는 줄
            self.scoped = [s for s in self.scoped if (s["file"], s["line"]) not in idle]
        return [v for v in self.found.values() if v], self.scoped, list(self.reads.items())

    def _tied(self) -> None:
        """앞에 선 것이 확인한 번호나 그 번호로 찾아 둔 기록에 묶은 줄도 확인이다: DELETE … WHERE person_id = ? AND choir_id = ? · if (robe.choirId !== req.choir.id) return …"""
        for l, f, no in self.links if self.ahead else ():
            if l & self.ahead and l - self.ahead:
                fn = self.g.funcs[f]
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": f, "line": no, "ids": set(l), "said": f"앞에서 확인한 {', '.join(sorted(l & self.ahead))} 에 묶어서 찾거나 견준다",
                                    "code": "".join(self.g._file_lines(fn["repo"], fn["file"])[no - 1:no]).strip()[:200]})

    def _beside(self) -> None:
        """옆 자료만 로그인한 사람으로 거르고 그 결과로 막지는 않는 자리를 확인에서 뺀다: 글은 보낸 번호만으로 찾고, 그 글에 남긴 내 '좋아요' 만 나로 찾아 함께 보여 준다"""
        for s in list(self.scoped):
            view, c = self.eyes.get(s["fid"]), s.get("call")
            if c is None or view is None or not s.get("what"):
                continue
            ids = {n.partition("@")[0] for n in s["ids"]}
            if any(nm.partition("@")[0] in ids and what != s["what"] for what, _op, nm in self.hits) and view.aside(c):
                self.scoped.remove(s)
                top = view.chain(c)
                self.beside.append((s["file"], top.start_point[0] + 1, top.end_point[0] + 1))

    def covered(self, fid: str = "", line: int = 0) -> set:
        """방금 읽은 기능에서 로그인한 사람의 것인지 확인한 번호들. 확인한 번호와 같은 조건에 쓰거나 서로 견준 번호까지. fid · line 을 주면 그 함수의 그 줄보다 뒤에서 본 것은 빼고 센다"""
        out = {n for s in self.scoped if s["fid"] != fid or s["line"] <= line for n in s["ids"]}
        links = [l for l, f, no in self.links if f != fid or no <= line]
        while out and (more := {n for l in links if l & out for n in l} - out):
            out |= more
        return out

    def late(self) -> list:
        """누구의 것인지 보기는 하는데 보지 않고 고치는 길이 있는 자리. seen: 그때까지 확인한 번호들, way: 확인하지 않는 갈래로 가게 하는 조건 (없으면 고친 뒤에야 본다)"""
        ok, out = self.covered(), {}
        for nm, row in self.done:
            if nm in ok and nm not in out and nm not in (seen := self.covered(row["fid"], row["line"])) and (way := self._way(nm, row)) is not None:
                out[nm] = {**row, "seen": sorted(seen), "way": way}
        return list(out.values())

    def _way(self, nm: str, row: dict) -> dict | None:
        """고친 자리에서 확인하는 자리까지 가는가. 고친 뒤에 본다 → {} · 요청이 고르는 다른 갈래에서만 본다 → 그 조건 · 서버가 고르는 갈래이거나, 거래(transaction)라서 되돌아간다 → None"""
        from .whose import FOUND
        fid, view = row["fid"], self.eyes.get(row["fid"])
        rest = {s["line"] for s in self.scoped if s["fid"] == fid} | {no for _l, f, no in self.links if f == fid}
        no = next((x for x in sorted(rest) if x > row["line"] and nm in self.covered(fid, x)), None)
        cond = view.fork(row["line"], no) if no and view is not None and view.body is not None else None
        if cond is None:
            return None if any(self._undone(self.g.funcs[f]) for f in {m[0] for m in self.seen} if f in self.g.funcs) else {}
        v = view.of(cond)
        return {"line": cond.start_point[0] + 1, "code": view.body.t(cond)[:200]} if isinstance(v, frozenset) and any(x[0] != FOUND and x != nm.partition("@")[0] for x in v) else None

    def _undone(self, fn: dict) -> bool:
        """거래로 묶은 함수인가: @Transactional · prisma.$transaction(…) · with transaction.atomic() · db.session.commit()"""
        own = self.g.resolver.own_class(fn) if fn.get("cls") else []
        said = " ".join(a["name"] for x in (fn, *own) for a in x.get("annotations") or ()) + " " + (self.g._fn_src(fn) or "")
        return any(w in said.lower() for w in _TX)

    def open(self, x: dict, why: str, end: int = 0) -> None:
        """end: 그 확인이 끝나는 줄. 여기 적힌 근거는 확인으로 치지 않는다"""
        self.ajar.setdefault((x["file"], x["line"]), {k: x[k] for k in ("repo", "file", "line", "code")} | {"why": why, "top": x.get("top") or x["line"], "end": max(end, x["line"])})

    def _loosen(self, fn: dict, c: dict, why: str) -> None:
        """이어 부른 조건 전체가 막지 못한다: 앞줄에 적은 것까지 확인으로 치지 않는다"""
        view = self.eyes[fn["id"]]
        top = view.chain(c)
        to = max((n.end_point[0] + 1 for n in ([top] if top is not None else view.spot(c))), default=0)
        self.open({"repo": fn["repo"], "file": fn["file"], "line": c["line"], "code": (c.get("code") or "")[:200], "top": top.start_point[0] + 1 if top is not None else c["line"]}, why, to)

    def _named(self, nm: str, where: str) -> str:
        """주소에도 같은 이름의 번호가 있으면 어디에서 온 것인지 붙인다: DELETE /folders/:id 의 본문에 든 id → id@body"""
        return f"{nm}@{where}" if nm in self.onpath and where in ("query", "body", "form", "query/form") else nm

    def by_data(self) -> dict:
        """방금 읽은 기능이 번호로 고른 자료 → {"safe": [(자료, 읽는가 쓰는가)], "bare": [(자료, 읽는가 쓰는가, 번호의 이름)]}. safe 는 로그인한 사람의 것인지 함께 본 것"""
        ok, safe, bare = self.covered(), {(s["what"], s["op"]) for s in self.scoped if s.get("what")}, set()
        for what, op, name in self.hits:
            safe.add((what, op)) if name in ok else bare.add((what, op, name.partition("@")[0]))
        return {"safe": sorted(safe), "bare": sorted(bare)}

    def feigned(self) -> tuple:
        """방금 읽은 기능에서 이름만 주인 확인인 것 → ({(종류, 파일, 줄)} 빼야 할 근거, [근거 + name] 기록의 주인을 요청이 보낸 번호와 견주어 돌려보내는 줄)"""
        ok, gone, told = {n.partition("@")[0] for n in self.covered() | self.asks}, set(), []
        for at, (fid, names, name, x) in self.fake.items():
            if at in self.kept or fid in self.passed or ok & set(names):          # 보낸 번호가 본인의 것인지 따로 확인했으면 그 번호와 견주는 것도 확인이다
                continue
            gone.add(at)
            told += [{**x, "name": name}] if name else []
        return gone, told

    def _fronted(self, where: str) -> set:
        """요청의 그 부분에서 앞의 코드가 로그인한 사람의 것으로 채우거나 확인한 이름들"""
        return {nm for nm, (me, at) in self.front.items() if me and nm[0] != "." and near(at, where)}

    def looks(self, name: str) -> bool:
        """로그인한 사람처럼 보이는 이름인가: currentUserId"""
        if name not in self._looks:
            self._looks[name] = bool(self.principal(name))
        return self._looks[name]

    def given(self, fn: dict, bag: bool = True) -> set:
        """로그인한 사람이 들어오는 인자: @AuthenticationPrincipal LoginUser user · Principal p · me = Depends(get_current_user) · 데코레이터나 리졸버가 채워 주는 것.
        bag: 세션도 넣는다. 세션은 그 사람의 값이 든 통이지 그 사람이 아니라서, 세션을 만진 것만으로는 누구인지 본 것이 아니다"""
        out = {_name(p) for _f, p in [*((self.g.entries.get(fn["id"]) or {}).get("filled_by") or []), *self.la.handed.fills(fn)]}
        for i, p in enumerate(fn.get("params") or []):
            annos = " ".join("@" + a for a in (fn.get("param_annos") or [])[i:i + 1] for a in a)
            t, d = str((fn.get("param_types") or {}).get(p) or ""), str((fn.get("param_defaults") or {}).get(p) or "")
            if not bag and t.split(".")[-1] == "HttpSession":
                continue
            if self.principal(annos + " " + d) or self._login_type(t, annos) or fn["lang"] == "python" and any(who_dep(x) for x in _depends(d) + _depends(t)):
                out.add(_name(p))
        for k in self.g._chain_of(own[0]) if fn.get("lang") == "csharp" and fn.get("cls") and (own := self.g.resolver.own_class(fn)) else ():
            out |= {nm for nm, said in (k.get("gives") or {}).items() if self.principal(said) or attached(said, "csharp")} | self.la.handed.seats(k)
        if fn.get("lang") == "csharp" and fn.get("param_types"):
            out |= self.la.handed.sat(fn["repo"], fn["param_types"])
        out |= self._joined(fn)
        if fn["lang"] == "ruby":
            out |= self.la.handed.signed(fn["repo"])
        if fn["lang"] == "go":
            out |= self.la.stash.who(fn["repo"])
        # MCP 도구를 부른 사람의 토큰. 다른 서비스의 토큰을 받아 오는 같은 이름의 함수가 많아 mcp · fastmcp 에서 가져온 것만 본다
        if fn["lang"] == "python" and "mcp" in ((self.g.resolver.file_scope(fn).get("imports") or {}).get("get_access_token") or {}).get("mod", ""):
            out |= {"get_access_token()", *(_name(v) for v, lst in (fn.get("assigns") or {}).items() if any(c["name"] == "get_access_token" for a in lst for c in a.get("calls") or ()))}
        return out

    def _around(self, fn: dict) -> dict | None:
        """웹소켓: 이 메시지를 받는 함수를 둘러싼, 연결을 맺는 함수"""
        for f in (self.g.entries.get(fn["id"]) or {}).get("opened") or ():
            up = self.g.funcs.get(f)
            if up is not None and up is not fn and up["file"] == fn["file"] and up["line"] <= fn["line"] <= (up.get("end_line") or 0):
                return up
        return None

    def _joined(self, fn: dict) -> set:
        """웹소켓: 연결을 맺을 때 확인해 둔 사람. wss.on("connection", (ws, req, user) => ws.on("message", …)) 의 user. 주소에 적어 보낸 이름은 아니다"""
        up, out, sock = self._around(fn), set(), self.socket_of(fn)
        if up is None:
            return out
        for v, lst in (up.get("assigns") or {}).items():
            for a in lst if "." not in v and "[" not in v and _name(v).lower() not in _SECRET else ():
                t = a.get("text") or ""
                if not _by_url(t) and (self.principal(t) or self.seated(t, sock) or any(w in c["name"].lower() for c in a.get("calls") or () for w in ("verif", "auth", "token", "session", "login", "getuser", "finduser"))):
                    out.add(_name(v))
        given = [c["args"] for c in self.g.calls_in_file(fn["repo"], fn["file"]) if c["name"] == "emit" and c["args"] and "connect" in (c["args"][0].get("text") or "")]
        return out | {_name(p) for i, p in enumerate(up.get("params") or []) if i > 1 and any(
            len(a) > i + 1 and not _by_url(t := a[i + 1].get("text") or "") and any(kind(x) == "who" for r, m, _i in chains(t) for x in (r, *(y for y, _v in m))) for a in given)}

    def socket_of(self, fn: dict) -> frozenset:
        """웹소켓: 연결 하나를 가리키는 이름 (socket · ws · client)"""
        up, types = self._around(fn), fn.get("param_types") or {}
        return frozenset([_name(p) for p in (up.get("params") or [])[:1]] if up else [_name(p) for p in fn.get("params") or [] if str(types.get(p) or "").rsplit(".", 1)[-1] in ("Socket", "WebSocket")])

    @staticmethod
    def seated(text: str, sock) -> bool:
        """연결에 달아 둔 사람인가: socket.user.id · socket.data.userId · ws.uid. 연결할 때 보내는 쪽이 적은 것(socket.handshake.query.userId)은 아니다"""
        return any(r in sock and "handshake" not in (ns := [x for x, _v in m]) and any(kind(x) == "who" or x in ("decoded", "decoded_token", "claims") for x in ns) for r, m, _i in chains(text)) if sock else False

    @staticmethod
    def _login_type(t: str, annos: str) -> bool:
        low = annos.lower()
        return any(w in low for w in ("login", "authuser", "currentuser", "principal", "sessionattribute")) or t.split(".")[-1] in ("Principal", "Authentication", "OidcUser", "ClaimsPrincipal", "HttpSession") or t.endswith("UserDetails")

    def _key(self, name: str) -> bool:
        name = name.partition("@")[0]
        return keylike(name) or name in self.also or name in self.sure

    def _const(self, fn: dict, v: str) -> str:
        """상수에 적어 둔 SQL: SQL_BY_ID, Queries.BY_ID, 파일 맨 위의 const findRun = `SELECT …`"""
        own, _dot, last = v.rpartition(".")
        if not last.isidentifier() or own and not own.isidentifier():
            return ""
        g = self.g
        if fn["lang"] not in ("java", "kotlin", "csharp") and v.partition(".")[0] not in (fn.get("assigns") or {}) and all(_name(p) != v.partition(".")[0] for p in fn.get("params") or ()):
            if self.la._sql_op(s := self.la.names.said(fn, v)):
                return _untitled(s)
        if not last[:1].isupper():
            return ""
        got = (str((c.get("consts") or {}).get(last) or "") for c in (g.classes.get((fn["repo"], own)) or [] if own and own not in ("this", "self") else g.resolver.own_class(fn)))
        return next((_untitled(s) for s in got if self.la._sql_op(s)), "")

    # ------------------------------------------------------------------ 식 읽기
    def _read(self, text: str) -> list:
        text = uncast(self.la.names.fill(self.at, text) if self.at else text)
        if self.fam == "go" and self.at:
            text = self.la.stash.plain(self.at, text)
            text = self.la.stash.numbers(self.at, text, tuple(sorted(self.onpath))) if self.onpath and "(" in text else text
        elif self.gate and self.onpath:                      # 앞에 선 함수는 주소의 번호를 이름을 대고 꺼낸다: $request->route('form')
            text = as_names(text, self.onpath)
        got = self._chains.get(text)
        if got is None:
            got = self._chains[text] = [x for x in chains(text) if x[1] or not _label(text, x[2], x[2] + len(x[0]))]
        return got

    def _me(self, text: str, mine: set) -> bool:
        """로그인한 사람의 값인가"""
        if self.eyes and self.at and (view := self.eyes.get(self.at["id"])) is not None:
            if view.instead.mine(text):
                return True
            text = view.instead.clean(text)
        if self.fam == "go" and self.at:
            text = self.la.stash.plain(self.at, text)
        theirs = {*self.told, *(f"{n}.getUserId" for n, o in self.now.items() if not o.mine)} if self.now and ".getUserId(" in text else self.told          # 요청 묶음에서 꺼낸 번호는 보낸 값이다
        if self.principal(mask(text, theirs) if theirs else text) or "_SESSION[" in text or "ession" in text and in_session(text):
            return True
        if not self.also and ("eader" in text or "ookie" in text or "COOKIE" in text or "HTTP_" in text) and self._whom(text):
            return True
        if attached(text, self.fam, self.now) or self.sock and self.seated(text, self.sock):
            return True
        if mine and any(r in mine or m and f"{r}.{m[0][0]}" in mine for r, m, _i in self._read(text)):
            return True
        return bool(self.front) and any(x[2] == "나" for x in self._parts(text, self.fam, self.now or {}, {})[0])

    def _whom(self, text: str) -> bool:
        """요청한 사람의 번호를 쿠키나 헤더로 받는가: X-User-Id. 고쳐 보낼 수 있는지는 claims 가 따로 본다"""
        return any(path and where in ("cookie", "header") and kind(path[0]) == "who" for root, mem, _i in self._read(text) for path, where in [asked(root, mem, self.fam)])

    def _parts(self, text: str, fam: str, objs: dict, ids: dict) -> tuple:
        """식 안에서 요청이 보낸 것 → ([(이름, 전체 이름, 어디에서, 자리)], [통째로 쓰인 객체])"""
        labels, whole = [], []
        for root, mem, at in self._read(text):
            names = [m for m, via in mem if via != "()" or fam == "java" and not m.startswith(("to", "as", "is", "has"))]
            if mem and mem[0][0] in ("validated_data", "cleaned_data"):          # serializer.validated_data["order_id"]
                if names[1:]:
                    labels.append((names[-1], ".".join(names[1:]), "body", at))
                else:
                    whole.append((root, _Obj("body")))
                continue
            if root in self.carry and mem and mem[0][0] in _PART:                      # const params = await props.params
                if names[1:]:
                    labels.append((names[-1], ".".join(names[1:]), _PART[mem[0][0]], at))
                else:
                    whole.append((root + "." + mem[0][0], _Obj(_PART[mem[0][0]])))
            elif mem and (x := ids.get(f"{root}.{mem[0][0]}")):          # arg.ID · command.getOrderId()
                labels.append((x[0], x[0].partition("@")[0], x[1], at))
            elif root in objs:
                if names and names[-1] in objs[root].own:
                    continue
                if names:
                    labels.append((names[-1], ".".join(names), objs[root].where, at) if names[-1] not in objs[root].mine else ("", "", "나", at))
                else:
                    whole.append((root, objs[root]))
            elif root in ids and not mem:
                labels.append((ids[root][0], ids[root][0].partition("@")[0], ids[root][1], at))
            elif root in ids:
                continue
            else:
                path, where = asked(root, mem, fam)
                if path:
                    held = self.front and path[-1] in self._fronted("path" if fam == "ruby" and where == "query/form" and path[-1] in self.onpath else where)
                    labels.append((path[-1], ".".join(path), where, at) if not held else ("", "", "나", at))
                elif where and mem and mem[-1][1] != "[":
                    whole.append((root, _Obj(where, self._fronted(where))))
                elif fam == "ruby" and root.endswith("_params") and not mem:
                    whole.append((root, _Obj("query/form")))
                elif fam == "ruby" and root.endswith("_params") and names:
                    labels.append((names[-1], ".".join(names), "query/form", at))
        if fam == "ruby" and self.onpath:                    # Rails 의 params[:id] 는 주소에 있으면 주소의 것이다
            labels = [(*x[:2], "path", *x[3:]) if x[0] in self.onpath and x[2] == "query/form" else x for x in labels]
        return [(self._named(x[0], x[2]), *x[1:]) for x in labels] if self.onpath else labels, whole

    @staticmethod
    def _plain(text: str) -> bool:
        """겉껍데기만 씌운 식인가 (다른 함수가 만든 값이 아니다). findOrder(body.orderId) 는 번호가 아니라 찾아 온 것이다"""
        text = uncast(text)
        return not _fetched(text) and all(r in _WRAP and not (r in ("this", "self") and m and m[-1][1] == "()") or not m and not (r.lower().startswith(_FETCH) and text[i + len(r):i + len(r) + 1] == "(") or m and m[-1][1] != "()" and " " not in m[-1][0] for r, m, i in chains(text)) and text.count("(") <= 4          # pool.query("SELECT … ", [id]) 의 글은 칸의 이름이 아니다

    # ------------------------------------------------------------------ 함수 안에서 이름 바꾸기
    def _locals(self, fn: dict, fam: str, objs: dict, ids: dict, mine: set) -> None:
        flat = [(a.get("line") or 0, v, a.get("text") or "", a) for v, lst in self._puts(fn).items() if v != "<return>" for a in lst]
        if fam == "go":
            flat = [(no, v, self.la.stash.plain(fn, t), a) for no, v, t, a in flat]
            flat += [(no, v, self.la.stash.plain(fn, t), {}) for no, v, t in self._poured(fn) if v.isidentifier()]          # db.Where("user_id = ?", uid).First(&me)
        flat += [(c["line"], f"request.{k}", v, {}) for c in self.g._calls_by_caller.get(fn["id"], ()) if fam == "php" and c["name"] in ("merge", "replace", "add") and (c["recv"] or "").lstrip("$").startswith("request") and c["args"] for k, v in _pairs(c["args"][0].get("text") or "")]
        flat.sort(key=lambda x: (x[0], x[1]))
        if fam == "python":                                  # updated = serializer.save(edited_by=request.user): 저장할 값일 뿐이고 돌려받는 것은 그 기록이다
            flat = [(no, v, t.partition(".save(")[0] + ".save()", {**a, "text": "", "sources": []}) if ".save(" in t else (no, v, t, a) for no, v, t, a in flat]
        boxed = set()                                        # 묶음을 담은 이름
        for _ in range(2):
            for _line, v, t, a in flat:
                root, _dot, field = v.removeprefix("this.").partition(".")
                if not t or root in ids and not field:
                    if t and fn["id"] in self.eyes and self._me(t, mine) and self.eyes[fn["id"]].instead.wins(v):          # let who = req.query.member; if (req.user) who = req.user.id
                        ids.pop(v)
                        mine.add(v)
                    continue
                if v in mine and not field and fn["id"] in self.eyes and self.eyes[fn["id"]].instead.wins(v):
                    continue
                if not field and (v not in objs or v in boxed) and (two := self.la.parcels.of(fn, t)) and self._unpack(v, two, fam, (objs, ids, mine), (objs, ids, mine)):          # var cmd = new CancelOrder(orderId, me)
                    boxed.add(v)
                    mine.discard(v)                          # 번호를 모를 때 통째로 그 사람의 것으로 적어 둔 것
                    continue
                part = a.get("part") or ""                   # const { user } = req
                t = shed(t) if part and ">()" in t else t
                if self._me(f"{t}.{part}" if part.isidentifier() and (t[-1].isalnum() or t[-1] in "_$" or t.endswith(("getRequest()", "getContext()"))) else _unsaved(t) if "pdate" in t else t, mine):
                    if field and root in objs:
                        objs[root].mine.add(field.rpartition(".")[2])          # req.memberNo = user.no
                    elif field and (put := slot(v, fam))[0]:
                        self.front[put[0]] = (True, put[1])                    # req.body.userId = req.user.id
                    elif field and fam == "go" and field.isidentifier():
                        mine.add(v)                          # params.Holder = me
                    elif not field and (lent := self.eyes[fn["id"]].instead.lent(v) if fn["id"] in self.eyes else ()):
                        self.eyes[fn["id"]].instead.loaned[v] = lent
                    elif not field and not (fam == "go" and v in _GO_ASIDE):
                        mine.add(v)
                        if t.lstrip().startswith("{") and (two := [x[:3] for x in self._parts(t, fam, objs, ids)[0] if self._key(x[0])]):
                            self.pairs[(self.at["id"], v)] = two               # const where = { id, ownerId: user.id }
                    continue
                if not field and fn["id"] in self.eyes and (who := self.eyes[fn["id"]].instead.names(t)):
                    self.eyes[fn["id"]].instead.loaned[v] = who
                gave = self.la.handed.called(self.at, a) if "(" in t and not field else False
                if gave is True:                             # const user = getAuthUser(req)
                    mine.add(v)
                    continue
                mine.update(f"{v}.{x}" for x in gave or ())
                if field or v in objs:
                    if field and root not in objs and (put := slot(v, fam))[0] and put[0] not in (x[0] for x in self._parts(t, fam, objs, ids)[0]):          # req.body.userId = await resolveOwner(req)
                        self.front.setdefault(put[0], (False, put[1]))
                    continue
                labels, whole = self._parts(t, fam, objs, ids)
                if part and whole and not labels and "(" not in t and (part in whole[0][1].mine or self._key(part)):             # const { orderId } = dto
                    if part in whole[0][1].mine:
                        mine.add(v)
                    else:
                        ids[v] = (self._named(part, whole[0][1].where), whole[0][1].where)
                    continue
                made = _built(t) if labels or whole else None
                if made is not None:                         # X.builder().orderNo(req.getOrderNo()).memberNo(user.getNo()).build(), { id: body.id, userId: me }
                    objs[v] = _Obj((labels or [("", "", whole[0][1].where if whole else "")])[0][2], {k for k, x in made if self._me(x, mine)} | (whole[0][1].mine if whole else set()))
                    continue
                keyed = [x for x in labels if self._key(x[0])]
                if len(labels) == 1 and keyed and self._plain(t):
                    ids[v] = (labels[0][0], labels[0][2])
                elif whole and not labels and self._same_thing(t, whole[0][0]):
                    objs[v] = _Obj(whole[0][1].where, whole[0][1].mine)
                elif not labels and not whole and a.get("sources") and not keyed and fam in ("go", "js", "python", "php"):
                    objs.setdefault(v, _Obj("body"))         # var req T; json.NewDecoder(r.Body).Decode(&req)
        for c in self.g._calls_by_caller.get(fn["id"], []):
            r, args = c["recv"].removeprefix("this."), c["args"]
            f = c["name"][3].lower() + c["name"][4:] if c["name"][:3] == "set" and c["name"][3:4].isupper() and len(args) == 1 else \
                (args[0].get("text") or "").strip("\"' ") if c["name"] in ("put", "set", "replace", "merge", "addValue") and len(args) == 2 else ""
            if f and r.isidentifier():                       # req.setMemberNo(user.getNo()), param.put("memberNo", …)
                t = args[-1].get("text") or ""
                if self._me(t, mine):
                    objs.setdefault(r, _Obj("")).mine.add(f)
                else:
                    labels, whole = self._parts(t, fam, objs, ids)
                    if labels or whole:
                        o = objs.setdefault(r, _Obj(""))
                        o.where = o.where or (labels[0][2] if labels else whole[0][1].where)
            if c["name"] in ("copyProperties", "map") and len(args) > 1 and (args[0].get("text") or "") in objs and (args[1].get("text") or "").isidentifier():
                objs.setdefault(args[1]["text"], _Obj(objs[args[0]["text"]].where, objs[args[0]["text"]].mine))

    @staticmethod
    def _same_thing(text: str, var: str) -> bool:
        """그 객체를 옮겨 담은 것인가: req, req.toEntity(), Order.from(req), {...body}, await req.json()"""
        t = text.strip().removeprefix("await ").strip()
        if t in (var, "&" + var, "$" + var) or t.startswith("{") and "..." + var in t.replace("... ", "..."):
            return True
        head = t.partition("(")[0]
        last = head.rpartition(".")[2].rpartition(">")[2].rpartition(":")[2].rpartition(" ")[2]
        return "(" in t and last.lower().startswith(_FORM + ("get_json", "json", "validate", "all", "input", "loads", "shouldbind", "bind", "decode", "unmarshal", "body", "receive", "only", "except", "safe")) or \
            t.replace("$", "").startswith(var) and "(" not in t

    # ------------------------------------------------------------------ 따라가기
    def _walk(self, fn: dict, objs: dict, ids: dict, mine: set, depth: int, rec: dict | None = None, up=None, call: dict | None = None) -> None:
        """rec: 요청이 보낸 번호로 찾은 것이 든 이름 → 그 번호들. up · call: 부른 함수를 본 눈과 부른 자리"""
        from .whose import View
        rec = rec or {}
        fam, g = family(fn.get("lang") or ""), self.g
        objs, ids, mine = {k: _Obj(o.where, o.mine, own=o.own) for k, o in objs.items()}, dict(ids), set(mine)
        if fam == "go":
            mine |= self.la.stash.who(fn["repo"]) - set(self.bag) | {nm for nm, x in self.bag.items() if x[0]}
            ids.update({nm: (min(x[4]), "path") for nm, x in self.bag.items() if not x[0] and x[5]})
            rec = {**rec, **{nm: set(x[4]) for nm, x in self.bag.items() if not x[0] and not x[5] and x[4]}}
            for r in {r for lst in (fn.get("assigns") or {}).values() for a in lst for r, _m, _i in self._read(a.get("text") or "") if r.startswith("ctx_")} - mine - set(ids) - set(rec) if self.onpath else ():
                if of := self.la.stash.tied(r, self.onpath):
                    rec[r] = of
        view, ps = View(self, fn, objs, mine, up, call), [_name(p) for p in fn.get("params") or ()]
        view.hook = up is None and (self.gate or fn["id"] != self.entry)
        view.told = view.renamed(ps) if call is not None else set(self.told)
        for p, a in zip(ps, call["args"]) if call is not None and up is not None else ():
            if who := up.instead.names(a.get("text") or ""):
                view.instead.loaned[p] = who
        mark = (fn["id"], tuple(sorted(objs)), tuple(sorted(ids)), tuple(sorted(mine)), tuple(sorted(rec)), view.sees(ps))
        self.steps += 1
        if mark in self.seen or self.steps > 60:
            self.passed.update((fn["id"],) if mark not in self.seen else ())
            return
        self.seen.add(mark)
        self.eyes[fn["id"]] = view
        self._back(view)
        self._locals(fn, fam, objs, ids, mine)
        if fam == "go" and self.onpath:
            ids.update({v: x for v, x in self.la.stash.asks(fn, self.onpath).items() if v not in ids and v not in mine})
        view.vals.clear()
        view.told |= view.renamed((*ids, *objs))
        for t in dict.fromkeys([a.get("text") or "" for lst in (fn.get("assigns") or {}).values() for a in lst] + [a.get("text") or "" for c in g._calls_by_caller.get(fn["id"], []) for a in c["args"]]):
            for _nm, path, where, _at in self._parts(t, fam, objs, ids)[0]:
                if path and where != "나":
                    self.reads.setdefault(path, where)
        by_call, data = g.fwd_by_call(fn["id"]), {id(d["call"]): d["op"] for d in self.la.data_calls(fn["id"])}
        self._used(fn, fam, objs, ids, data)
        rec, n = self._looked_up(fn, fam, objs, ids, mine, rec), len(self.scoped)
        view.ids, view.rec = ids, rec
        view.over = self._taken_over(fn, view, ids, mine, rec)
        self._compared(fn, ids, mine, rec, view)
        self._from_mine(fn, view, fam, objs, ids, mine)
        if self.gate and fam == "go":
            self._permits(fn, fam, objs, ids, mine, rec)
        elif fam != "go":
            self._refused(fn, view, fam, objs, ids, mine, rec)
        unheard = view.unheard() if self.scoped[n:] else ""
        for s in self.scoped[n:]:
            if got := view.ajar(s["line"]) or view.void(s["line"]) or view.outside() or view.dropped(s["line"]) or view.seat(s["line"]):
                self.open(s, *got)
                self.scoped.remove(s)
        view.weigh()
        given = mine
        for c in g._calls_by_caller.get(fn["id"], []):
            idx, mine = self.la.nos.of(c), view.still(given, c["line"])
            edges = [e for e in by_call.get(idx, ()) if e["type"] == "call" and e.get("confidence") != "low" and e["dst"] in g.funcs]
            if edges and "(" in (c["recv"] or "") and self._picks(c, fam):         # tx.update(Order).set({…}).where(…): 다른 파일에 있는 이름만 같은 함수 where 가 아니다
                edges = [e for e in edges if e.get("how") != "name_unique" or g.funcs[e["dst"]]["cls"]]
            if any(e.get("how") == "inline" for e in edges):                       # 콜백 안에서는 바깥 이름이 그대로 보인다
                if depth < DEPTH:
                    for e in edges:
                        self._walk(g.funcs[e["dst"]], objs, ids, mine, depth + 1, rec, view)
                        self._back(view)
                continue
            stmt = g.statement(fn["id"], idx, True)
            if stmt:
                self._mapper(fn, c, stmt, next((g.funcs[e["dst"]] for e in edges), None), fam, objs, ids, mine)
                continue
            inner = [g.funcs[e["dst"]] for e in edges if g.funcs[e["dst"]].get("has_body", True) and g.funcs[e["dst"]].get("kind") not in ("mybatis", "procedure")]
            sql = self._sql(fn, c)
            if sql:
                self._statement(fn, c, sql, fam, objs, ids, mine)
            elif id(c) in data or self._picks(c, fam) or c["name"].replace("_", "").rstrip("!").lower() in _MAKERS:
                self._orm(fn, c, fam, objs, ids, mine, bool(inner), rec)
            go = inner[:4] if not sql and depth < DEPTH else []
            self.passed.update(t["id"] for t in inner[len(go):])
            if rec and c["name"].rpartition(".")[2].lower().rstrip("!") in _ALTERS and (of := self._from(c["recv"] or "", rec)):          # 찾아 둔 기록을 고친다: tap($application)->update([…])
                at = {"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": c["line"], "code": (c.get("code") or "")[:200], "what": "", "op": "write", "how": f"{c['name']}() 로 고친다"}
                self.done += [(nm, {"name": nm.partition("@")[0], "key": nm, "path": nm, "where": "", **at}) for nm in sorted(of)]
            if not go and not sql and id(c) not in data and _ASKED.intersection(_words(f"{c['recv'] or ''}.{c['name']}")):          # policy.authorize(user, dto.userId)
                self.asks |= {x[0] for a in c["args"] for x in self._parts(a.get("text") or "", fam, objs, ids)[0]}
            for t in go:
                self._enter(fn, c, t, fam, objs, ids, mine, depth, rec, view)
                self._back(view)
        for s in [s for s in self.scoped[n:] if s["fid"] == fn["id"] and s.get("call") and s.get("op") == "read"]:
            if got := view.wasted(s["call"]):
                self._dropped([s], *got)
        here = {"repo": up.fn["repo"], "file": up.fn["file"], "line": call["line"], "code": (call.get("code") or "")[:200]} if up is not None and call is not None else None          # if (!this.service.isOwner(id, me)) 가 적힌 줄도
        if why := unheard or (view.unheard() if self.scoped[n:] else ""):
            for s in self.scoped[n:]:
                self.open(s, why)
            del self.scoped[n:]
            self.open(here, why)
        elif self.scoped[n:] and (why := view.shrugged(self.scoped[n:])):
            self._dropped(self.scoped[n:], why, 0, here)
        elif call is not None and not self.scoped[n:] and (mine_ := [x for x in self.ajar.values() if x["file"] == fn["file"] and fn["line"] <= x["line"] <= (fn.get("end_line") or 0)]) and view.only([(x["top"], x["end"]) for x in mine_]):
            self._dropped([s for s in self.scoped if (s["fid"], s["line"]) == (up.fn["id"], call["line"])], mine_[0]["why"], 0, here, any(k in x[0] for x in self.gone for k in {(x["file"], x["line"]) for x in mine_}))          # 부른 함수가 막지 못하면 if not drop_loose(id, me) 도 확인이 아니다

    def _dropped(self, rows: list, why: str, end: int = 0, at: dict | None = None, soft: bool = True) -> None:
        """답을 보지 않은 확인을 뺀다. at: 그 함수를 부른 줄, soft: 그 번호를 다른 데서 쓰지 않으면 되돌린다"""
        both = [*rows, *([at] if at else ())]
        new = [k for x in both if (k := (x["file"], x["line"])) not in self.ajar]
        for x in both:
            self.open(x, why, end)
        self.scoped = [s for s in self.scoped if not any(s is x for x in rows)]
        if soft:
            self.gone.append((new, rows))

    def _regret(self) -> None:
        """묻고 답을 보지 않았어도, 그 번호를 로그인한 사람과 상관없이 쓰는 데가 따로 없으면 지나갈 것이 없다"""
        bare = {v["key"] for v in self.found.values() if v}
        ids = {n for _new, rows in self.gone for s in rows for n in s["ids"]}
        for new, rows in self.gone if not ids & bare else ():
            for k in new:
                self.ajar.pop(k, None)
            self.scoped += rows

    def _back(self, view) -> None:
        """이 함수를 읽던 눈으로 돌아온다"""
        self.now, self.at, self.told = view.objs, view.fn, view.told

    def _used(self, fn: dict, fam: str, objs: dict, ids: dict, data: dict) -> None:
        """번호마다 어느 부르기에 넘겼고 어디에서 견주었나 (refs 가 본다)"""
        def put(text: str, **k) -> None:
            for nm, path, where, _at in self._parts(text, fam, objs, ids)[0]:
                if path and where != "나" and self._key(nm):
                    self.uses.setdefault(path, []).append({"where": where, "repo": fn["repo"], "file": fn["file"], **k})
        for c in self.g._calls_by_caller.get(fn["id"], []):
            for a in c["args"]:
                if a.get("text"):
                    put(a["text"], call=c["name"], op=data.get(id(c), ""), line=c["line"], code=(c.get("code") or "")[:200])
        for no, l in self.la.src.body(fn):
            if any(x in l for x in ("==", "!=", ".equals(", " in ", "in_array(", ".includes(", ".contains(", ".Contains(")) and not self.la.literal_cmp(l):
                put(l, call="", op="compare", line=no, code=l.strip()[:200])

    def _from(self, text: str, rec: dict, ids: dict | None = None) -> set:
        """이 식이 어느 번호에서 나온 것인가"""
        return {n for r, m, _i in self._read(text) for n in (rec.get(r) or ((ids[r][0],) if ids and r in ids and not m else self.onpath if self.gate and r == "self" and m and m[0][0] in ("get_object", "object") else
                                                                            self._docked(r, m) if self.dock else ()))}

    def _docked(self, r: str, m: list) -> set:
        """req.choir.id · res.locals.choir.id"""
        from .owners import Eye                              # owners → keys
        return next((self.dock[s] for s in Eye.spots(r, m) if s in self.dock), set())

    def _puts(self, fn: dict) -> dict:
        """이름 → 담은 값들. 저장하라고 넘긴 값은 부르는 쪽이 담고 있는 것이 아니라서 뺀다: db.update(docs).set({ editedBy: me }) 의 db · note = notes.findById(id); note.setEditedBy(me) 의 note"""
        got = self.puts.get(fn["id"])
        if got is None:
            given, bags = {(_root(c["recv"]), c["line"]) for c in self.g._calls_by_caller.get(fn["id"], ()) if c["recv"] and _saves(c)}, self._bags(fn)
            got = self.puts[fn["id"]] = {v: lst if v in bags else [a for a in lst if not (a.get("acc") and ((v, a.get("line")) in given and not any(_literal(x) for x in lst) or a.get("key") and any(_picked(x) for x in lst)))]
                                         for v, lst in (fn.get("assigns") or {}).items()}
        return got

    def _bags(self, fn: dict) -> set:
        """찾는 부르기에 조건으로 넘긴 묶음의 이름들. 찾아 온 기록이 아니다: wanted = get_filters(request); wanted["owner"] = me; Note.objects.filter(**wanted) · Note.find(wanted) · findMany({ where: wanted })"""
        out = set()
        for c in self.g._calls_by_caller.get(fn["id"], ()):
            asks = c["name"].rpartition(".")[2].lower().startswith(_ASKS)
            for a in c["args"]:
                t = (a.get("text") or "").strip()
                out |= {v.lstrip("$") for k, v in (_pairs(t) if t[:1] == "{" and "where" in t else ()) if k == "where"} | ({t.lstrip("*.$")} if asks else set())
        return {v for v in out if v.isidentifier()}

    def _looked_up(self, fn: dict, fam: str, objs: dict, ids: dict, mine: set, rec: dict) -> dict:
        """요청이 보낸 번호로 찾은 것을 담은 이름: const app = await findApp(input.appId); const project = app.project"""
        got = dict(rec)
        free = lambda v: v.isidentifier() and v not in mine and v not in ids and (v not in objs or any(a.get("text") and _fetched(a["text"]) for a in self._puts(fn).get(v) or ())) and v not in rec          # tray = trays.findById(id); tray.setGrams(dto.grams())
        rows = [(v, self.la.stash.full(fn, a) if fam == "go" else a.get("text") or "") for x, lst in self._puts(fn).items() if free(v := x[5:] if fam == "ruby" and x.startswith("this.") else x) for a in lst]          # @hive 는 this.hive 로 적혀 있다
        rows += [(v, t) for _no, v, t in self._poured(fn) if free(v)] if fam == "go" else []
        for _ in range(3):
            more = {}
            for v, t in rows:
                of = self._from(t, got) | ({x[0] for x in self._parts(t, fam, objs, ids)[0] if self._key(x[0])} if "(" in t else set())
                if of - got.get(v, set()):
                    more[v] = got.get(v, set()) | of
            if not more:
                break
            got.update(more)
        return got

    def _poured(self, fn: dict) -> list:
        """Go: 가리켜 준 곳에 채우는 부르기 → [(줄, 채운 이름, 채운 것)]. db.First(&pin, "id = ?", c.Param("pinID"))"""
        out = []
        for c in self.g._calls_by_caller.get(fn["id"], ()):
            ts = [(a.get("text") or "").strip() for a in c["args"]] if not c["name"].startswith(_TURNS) else ()
            out += [(c["line"], t[1:], f"{c['recv'] or ''}.{c['name']}({', '.join(x for x in ts if x[:1] != '&' or '{' in x)})") for t in ts if t[:1] == "&"]
        return out

    def _taken_over(self, fn: dict, view, ids: dict, mine: set, rec: dict) -> dict:
        """로그인한 사람을 담았던 이름에 보낸 번호로 찾은 다른 사람을 담는 자리 → {이름: (그 줄, 다시 로그인한 사람을 담는 줄)}. user = db.get(User, reminder.user_id). 어떤 때만 담는 것은 뺀다"""
        out = {}
        for v, lst in self._puts(fn).items() if fn.get("lang") != "go" else ():
            if not v.isidentifier() or v not in mine:
                continue
            theirs = [a["line"] for a in lst if (t := a.get("text") or "") and not self._me(t, mine) and self._from(t, rec, ids) and view.always(v, a["line"])]
            if theirs:
                out[v] = (min(theirs), min((a["line"] for a in lst if a["line"] > min(theirs) and self._me(a.get("text") or "", mine - {v})), default=1 << 30))
        return out

    def _from_mine(self, fn: dict, view, fam: str, objs: dict, ids: dict, mine: set) -> None:
        """로그인한 사람의 것만 모아 둔 묶음에서 보낸 번호로 하나를 꺼내는가: agenda = agenda_for(db, user); agenda[reminder_id]"""
        for box, key, no, line in view.picked_out() if mine and (ids or objs) else ():
            got = {x[0] for x in self._parts(key, fam, objs, ids)[0] if x[0] and self._key(x[0])} if box in mine and self._plain(key) else ()
            if got:
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": no, "code": line, "ids": got})

    def _compared(self, fn: dict, ids: dict, mine: set, rec: dict, view) -> None:
        """번호로 찾은 것을 로그인한 사람의 값과 견주어 돌려보내는가: if (app.orgId !== ctx.session.orgId) throw …"""
        from .blanks import twins                            # blanks → stores → conds → abuse → keys
        given, fam_go = mine, fn.get("lang") == "go"
        held = {v for v, lst in (fn.get("assigns") or {}).items() for a in lst if self._kept_by_front(self._read(a.get("text") or ""))} if fam_go and self.bag else ()
        for a, b, no, line in self.la.handed.compares(fn):
            same, mine = twins(a, b), view.still(given, no)
            if not (rec or ids or same or fam_go and view.objs) or view.label(no) or view.flaunts(no):
                continue
            x, y, me, my = self._from(a, rec, ids), self._from(b, rec, ids), self._me(a, mine), self._me(b, mine)
            if same and me != my and fn.get("lang") != "go" and "quals(" not in line and (at := self.la.blanks.open(fn, same, int(bool(my)), no)):          # 소속이 없는 사람끼리는 같다고 나온다
                self.blank.append({"repo": fn["repo"], "file": fn["file"], "line": no, "code": line[:200], **at})
            if me != my and not self._from(b if me else a, {}, ids) and (view.adorns(no) or view.call is not None and view.up is not None and view.up.adorns(view.call["line"])):
                continue                                     # for _, a := range agents { if a.ID == found.AgentID { nodes = append(nodes, a.Name) } }
            if me != my and (of := y if me else x) and of <= self._found_by(fn, a if me else b, rec, ids, view.objs):
                continue                                     # value = store.Get(project.ID, valueID); if value.ID != valueID: 그 번호로 찾은 것의 번호다
            if me != my and (y if me else x or self._told_owner(b if me else a, view, ids, no)):
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": no, "code": line[:200], "ids": y if me else x or self._told_owner(b if me else a, view, ids, no)})
            elif me != my and held and (rows := self._read(a if me else b)) and (rows[0][0] in held or self._kept_by_front(rows)) and (
                    of := {z[0] for z in self._parts(b if me else a, self.fam, view.objs, ids)[0] if z[0] and self._key(z[0])}) and self._denied_at(view, no):          # if view.ID != oldView.ID: 본문의 번호가 확인을 마친 기록의 번호와 같아야 한다
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": no, "code": line[:200], "ids": of})
            elif x and y and x != y and not (_last(a) == _last(b) in _TRAITS):          # if (link.projectId !== projectId) throw …. 통화나 상태가 같은지 보는 것은 이어 주는 것이 아니다
                self.links.append((frozenset(x | y), fn["id"], no))
        for box, one, no, line in view.among():              # if (!me.projectIds.includes(projectId)) throw … · if (![doc.ownerId, doc.editorId].includes(me.id)) throw …
            mine = view.still(given, no)
            me, my = self._me(box, mine), self._me(one, mine)
            got = self._from(one if me else box, rec, ids) | ({x[0] for x in self._parts(one, self.fam, view.objs, ids)[0] if x[0] and self._key(x[0])} if me else set()) if me != my else ()
            if got:
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": no, "code": line, "ids": got})

    def _found_by(self, fn: dict, text: str, rec: dict, ids: dict, objs: dict) -> set:
        """이 글의 기록을 찾을 때 넣은 보낸 번호들"""
        head, _dot, last = (text.split() or [""])[-1].strip("!*&$()").partition(".")
        out = set()
        for a in (fn.get("assigns") or {}).get(head) or () if last.lower() in ("id", "uuid", "_id", "getid()") else ():
            t = a.get("text") or ""
            out |= self._from(t, rec, ids) | ({x[0] for x in self._parts(t, self.fam, objs, ids)[0] if self._key(x[0])} if "(" in t else set())
        return out

    def _kept_by_front(self, rows: list) -> bool:
        """앞에 선 미들웨어가 확인을 마치고 실어 둔 것인가 (로그인한 사람 말고)"""
        return any((x := self.bag.get(r)) and x[0] for r, _m, _i in rows)

    @staticmethod
    def _denied_at(view, no: int) -> bool:
        b = view.body
        box = view.asks(no) if b is not None else None
        return box is not None and any(c.line == no and view._bars(c, box) for c in b.cmps)

    def _permits(self, fn: dict, fam: str, objs: dict, ids: dict, mine: set, rec: dict) -> None:
        """권한을 묻는 부르기에 번호와 로그인한 사람을 함께 넘기는가: rbac.IsAllowedInAsset(ctx, &asset, session, obj, act) · domain.HasAccess(ctx, session)"""
        for c in self.g._calls_by_caller.get(fn["id"], ()):
            if not (_ASKED | _HOLDS).intersection(_words(c["name"])):
                continue
            ts = [c["recv"] or "", *(a.get("text") or "" for a in c["args"])]
            of = set().union(*(self._from(t, rec, ids) | {x[0] for x in self._parts(t, fam, objs, ids)[0] if x[0] and x[2] != "나" and self._key(x[0])} for t in ts if not self._me(t, mine)))
            if of and any(self._me(t, mine) for t in ts):
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": c["line"], "code": (c.get("code") or "")[:200], "ids": of})

    def _refused(self, fn: dict, view, fam: str, objs: dict, ids: dict, mine: set, rec: dict) -> None:
        """이름을 모르는 물음이라도 보낸 번호와 로그인한 사람을 함께 넘기고, 아니면 403 · 404 로 돌려보내면 확인이다: head :forbidden unless @hive.apiary.kept_by?(current_user)"""
        from .conds import _CMP_CALL
        for c, no, line in view.refused(self.gate) if mine or self.gate or fam == "ruby" else ():
            if c.name.rpartition(".")[2].lower() in _CMP_CALL:                      # 견주는 것은 _compared 가 본다
                continue
            ts, still = [c.recv, *c.args], view.still(mine, no)
            who = [i for i, t in enumerate(ts) if t and self._me(t, still)]
            if fam == "ruby" and not who and (c.recv.startswith("policy(") or c.name in ("can?", "cannot?", "allowed_to?")):
                who = [len(ts)]
            of = set().union(*(self._from(t, rec, ids) | {x[0] for x in self._parts(t, fam, objs, ids)[0] if x[0] and x[2] != "나" and self._key(x[0])} for i, t in enumerate(ts) if t and i not in who))
            if of and who and view.uses(c, [i - 1 for i in who if i]):
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": no, "code": line, "ids": of})

    def _told_owner(self, text: str, view, ids: dict, no: int) -> set:
        """요청이 적어 보낸 주인을 로그인한 사람과 견주어 다르면 돌려보내는가 → 그 이름: if (req.params.userId !== req.user.id) return 403. 본문에 적은 것은 있는 기록을 고칠 때만 본다: 새로 적는 것이면 그것으로 넉넉하다"""
        from .whose import FOUND
        got = {x[0] for x in self._parts(text, self.fam, view.objs, ids)[0] if x[0] and (x[2] == "path" or self.changing) and (kind(x[0].partition("@")[0]) == "who" or self._key(x[0]))}
        b = view.body if got else None
        box = view.asks(no) if b is not None else None
        for c in b.cmps if box is not None else ():
            if c.line == no and view._bars(c, box):          # note.ownerId 의 note 가 찾아 온 기록이면 보낸 값이 아니다
                return got if any(isinstance(v := view.of(x), frozenset) and v and not any(y[0] == FOUND for y in v) for x in view._sides(c)) else set()
        return set()

    def _enter(self, fn: dict, c: dict, t: dict, fam: str, objs: dict, ids: dict, mine: set, depth: int, rec: dict, view) -> None:
        """부르는 함수의 인자를 받는 함수의 이름으로 바꿔 들어간다"""
        ps = t.get("params") or []
        o2, i2, m2, r2 = {}, {}, set(), {}
        for j, a in enumerate(c["args"]):
            p = next((x for x in ps if _name(x) == a.get("name")), None) if a.get("name") else ps[j] if j < len(ps) else None
            txt = self.la.stash.plain(fn, a.get("text") or "") if fam == "go" else a.get("text") or ""
            txt = self.la.stash.numbers(fn, txt, tuple(sorted(self.onpath))) if fam == "go" and self.onpath and "(" in txt else txt
            if not p or not txt or a.get("literal") and not a.get("idents"):
                continue
            if (two := self.la.parcels.of(fn, txt)) and self._unpack(_name(p), two, fam, (objs, ids, mine), (o2, i2, m2)):          # new CancelOrder(orderId, member.getId())
                continue
            if self._me(txt, mine) and not txt.lstrip().startswith("{"):
                m2.add(_name(p))
                continue
            labels, whole = self._parts(txt, fam, objs, ids)
            if of := self._from(txt, rec) if rec or self.dock else {x[0] for x in labels if self._key(x[0])} if labels and "(" in txt and txt[0] != "{" and not self._plain(txt) else None:          # verify_holder(Card.find(params[:id]))
                put = dict(_pairs(txt)) if txt.lstrip().startswith("{") else {}
                r2.update({nm: x for k, nm in taken(p) if (x := self._from(put.get(k, ""), rec) if put else of)} if p.lstrip().startswith("{") else {_name(p): of})
            if txt.isidentifier() and not p.lstrip().startswith("{"):              # 일부 칸만 로그인한 사람의 것인 묶음: ctx.team
                m2 |= {f"{_name(p)}.{x.partition('.')[2]}" for x in mine if x.startswith(txt + ".")}
                i2.update({f"{_name(p)}.{k.partition('.')[2]}": x for k, x in ids.items() if k.startswith(txt + ".")})
            if txt.lstrip().startswith("{") and p.lstrip().startswith("{"):        # getLink({ id, teamId: team.id }) → ({ id, teamId }) => …
                put = dict(_pairs(txt))
                for k, nm in taken(p):
                    v = put.get(k, "")
                    if not v:
                        continue
                    lab, all_ = self._parts(v, fam, objs, ids)
                    if self._me(v, mine):
                        m2.add(nm)
                    elif len([x for x in lab if x[0]]) == 1 and self._key(lab[0][0]) and self._plain(v):
                        i2[nm] = (lab[0][0], lab[0][2])
                    elif all_ and not lab and self._same_thing(v, all_[0][0]):
                        o2[nm] = _Obj(all_[0][1].where, all_[0][1].mine)
            elif txt.lstrip().startswith("{") and (labels or whole):               # { orderId: body.orderId, userId: req.user.id }
                o2[_name(p)] = _Obj((labels or [("", "", whole[0][1].where if whole else "")])[0][2], {k for k, v in _pairs(txt) if self._me(v, mine)})
            elif txt.lstrip().startswith("{"):
                m2 |= {f"{_name(p)}.{k}" for k, v in _pairs(txt) if k and self._me(v, mine)}
            elif whole and not labels and self._same_thing(txt, whole[0][0]):
                if p.lstrip().startswith("{"):                                     # cancel({ orderId, memo })
                    i2.update({n: (n, whole[0][1].where) for n in _fields(p) if self._key(n) and n not in whole[0][1].mine})
                    m2 |= {n for n in _fields(p) if n in whole[0][1].mine}
                else:
                    o2[_name(p)] = _Obj(whole[0][1].where, whole[0][1].mine)
            elif len([x for x in labels if x[0]]) == 1 and self._key(labels[0][0]) and self._plain(txt):
                i2[_name(p)] = (labels[0][0], labels[0][2])
        r2 = {k: v for k, v in r2.items() if k not in i2 and k not in o2 and k not in m2}
        for p, (me, no, said) in self.la.handed.spoken(t).items() if fam == "java" and i2 and t.get("cls") != fn.get("cls") and (c["recv"] or "") not in ("", "this") else ():          # 다른 빈을 부르면 @PreAuthorize 가 먼저 돈다
            if me and p in i2 and self.la.fronts.secured(t["repo"]):
                self.scoped.append({"repo": t["repo"], "file": t["file"], "fid": fn["id"], "line": no, "code": said, "ids": {i2[p][0]}})
        if (i2 or o2) and fam == "java" and (c["recv"] or "").strip() in mine:          # member.removeAddress(addressId): 로그인한 사람으로 찾은 기록의 칸들은 그 사람의 것이다
            m2 |= {f for k in (self.g.resolver.own_class(t) or ())[:1] if any(a["name"] in ("Entity", "Document", "Table", "RedisHash") for a in k.get("annotations") or ()) for f in ("this", *k["fields"])} - {_name(p) for p in ps}
        if rec and m2 and fam in ("java", "kotlin", "csharp") and (of := self._from(c["recv"] or "", rec)) and (own := self.g.resolver.own_class(t)):          # 이 말들은 칸을 this 없이 적는다
            r2.update({f: of for f in ("this", *(own[0].get("fields") or {})) if f not in {_name(p) for p in ps} and f not in m2})
        m2 |= self._kept_in(fn, c, t, mine)
        if o2 or i2 or r2 and (m2 or self.la.scan(t["id"])["principal"]) or fam == "go" and m2 and self.onpath and any(self.la.stash.asked(fn, a.get("text") or "") for a in c["args"]):          # verify_holder(card): 받는 쪽이 current_user 를 스스로 읽는다. removeTag(c, repo, me): 번호를 안에서 읽는다
            self._walk(t, o2, i2, m2, depth + 1, r2, view, c)
        else:
            self.passed.add(t["id"])                         # 로그인한 사람의 값만 넘기거나 무엇을 넘기는지 모른다: 그 안의 확인은 그대로 둔다

    def _unpack(self, nm: str, two: list, fam: str, here: tuple, to: tuple) -> bool:
        """묶음의 칸마다 무엇이 들었는지 이름.칸 으로 적는다. 요청이 보낸 번호가 하나도 들어 있지 않으면 하지 않는다"""
        objs, ids, mine = here
        sent, me, own, rest = {}, set(), set(), ""
        for k, v in two:
            if v and self._me(v, mine):
                me.add(k)
                continue
            labels, whole = self._parts(v, fam, objs, ids) if v else ([], [])
            got = [x for x in labels if x[0]]
            if len(got) == 1 and self._key(got[0][0]) and self._plain(v):
                sent[k] = (got[0][0], got[0][2])
            elif not got and not whole:
                own.add(k)
            else:
                rest = rest or (got[0][2] if got else whole[0][1].where)
        if not sent:
            return False
        to[1].update({f"{nm}.{k}": x for k, x in sent.items()})
        to[2].update(f"{nm}.{k}" for k in me)
        if fam != "go":
            to[0][nm] = _Obj(rest or next(iter(sent.values()))[1], me, own=own)
        if len(two) == 1:                                    # new OrderId(id): 하나만 담은 것은 그 번호와 같다
            to[1][nm] = next(iter(sent.values()))
        return True

    def _kept_in(self, fn: dict, c: dict, t: dict, mine: set) -> set:
        """로그인한 사람으로 만든 객체의 메서드인가 → 그 메서드에서 로그인한 사람을 담고 있는 칸들: new SheetShelf(pool, req.user.id).rename(id) 의 this.holder · db.ShelfOf(me).Rewrite(ctx, id) 의 s.holder"""
        recv, me = (c["recv"] or "").strip(), t.get("recv_var") or ""
        if not t.get("cls") or not recv:
            return set()
        if recv in ("this", "self", fn.get("recv_var")) and fn.get("cls") == t["cls"]:          # 같은 객체 안에서 부른다
            got = {x[len(recv) + 1:] for x in mine if x.startswith(recv + ".")} | {x[5:] for x in mine if x.startswith(("this.", "self."))}
        else:
            put = (fn.get("assigns") or {}).get(recv.lstrip("$")) or () if "(" not in recv else ({"text": recv},)
            got = self._built_with(fn, put[0].get("text") or "", t, mine) if len(put) == 1 else set()
        bare = self.fam in ("java", "kotlin", "csharp", "ruby")
        return {f"{r}.{x}" for x in got for r in ("this", "self", me) if r} | ({x for x in got if x not in map(_name, t.get("params") or ())} if bare else set())

    def _built_with(self, fn: dict, text: str, t: dict, mine: set) -> set:
        """만드는 글에 넘긴 로그인한 사람이 담기는 칸들: Shelf(db, member.id) · h.db.ShelfOf(me.ID) → {holder}"""
        text = text.strip().removeprefix("await ").removeprefix("new ").strip()
        i = text.find("(")
        while i > 0 and closing(text, i) != len(text) - 1:   # h.shelves().Of(me)
            i = text.find("(", closing(text, i) + 1)
        if i <= 0:
            return set()
        args, head = _split(text[i:]), text[:i].replace("::", ".").replace("->", ".")
        own, _dot, name = head.rpartition(".")
        who = [j for j, a in enumerate(args) if self._me(a, mine)]
        if not who:
            return set()
        g = self.g
        if name == t["cls"] or name == "new" and own.rpartition(".")[2] == t["cls"]:
            made = [f for f in g.funcs_in_file(t["repo"], t["file"]) if f.get("cls") == t["cls"] and f["name"] in ("constructor", "__init__", "__construct", "initialize", "<init>", t["cls"])]
        else:
            by = g.fwd_by_call(fn["id"])
            made = [g.funcs[e["dst"]] for c in g._calls_by_caller.get(fn["id"], ()) if c["name"] == name for e in by.get(self.la.nos.of(c), ()) if e["type"] == "call" and e["dst"] in g.funcs]
        out = set()
        for f in made[:4]:
            ps, by = [_name(p) for p in f.get("params") or ()], f.get("assigns") or {}
            for p in [ps[j] for j in who if j < len(ps)]:
                kept = {k[5:] for k, lst in by.items() if k.startswith("this.") and any((a.get("text") or "").strip().lstrip("$") == p for a in lst)}
                for a in by.get("<return>") or ():           # return &Shelf{x: d.x, holder: memberID}
                    s = (a.get("text") or "").strip().lstrip("&")
                    j = s.find("{")
                    kept |= {k for k, v in _pairs(s[j:closing(s, j) + 1]) if v.strip() == p} if j > 0 and s[:j].strip().rpartition(".")[2] == t["cls"] else set()
                out |= kept or ({p} if f["name"] in ("constructor", "__construct") else set())          # constructor(private db: Pool, private holder: string) {}
        return out

    # ------------------------------------------------------------------ 자료를 고르는 자리
    def _hit(self, fn: dict, c: dict, picks: list, mine: bool, how: str, of=(), what: str = "", op: str = "", wide=(), new: bool = False) -> None:
        """picks: [(이름, 전체 이름, 어디에서)]. mine: 같은 조건에 로그인 값이 있다. of: 같은 조건에 든, 다른 번호로 찾은 것의 번호들. what · op: 어떤 자료를 읽는가 쓰는가"""
        if not picks and not (mine and of):
            return
        if not mine and (view := self.eyes.get(fn["id"])) is not None and (who := view.instead.names(" , ".join([c["recv"] or "", *(a.get("text") or "" for a in c["args"])]))):
            self._loosen(fn, c, f"로그인한 사람 대신 요청이 적어 보낸 {', '.join(sorted(who))} 을(를) 쓸 수 있어서, 남의 것도 찾는다")
        at = {"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": c["line"], "code": (c.get("code") or "")[:200], "what": what or thing(c["recv"] or "", c["name"], c["args"]), "op": op or does(c["name"])}
        all_ = {x[0] for x in picks if x[0]} | set(of)
        new = (mine or len(all_) > 1) and (new or self._minted(fn, c))          # 새로 적는 줄에 함께 넣은 번호는 확인한 것이 아니다
        if mine and not new:
            self.scoped.append({**at, "ids": all_, "call": c, **({"said": wide[0]} if wide else {})})
        elif len(all_) > 1 and not new:
            self.links.append((frozenset(all_), fn["id"], c["line"]))
        if at["what"] and not mine and not new:
            self.hits.update((at["what"], at["op"], nm) for nm, _p, _w in picks if nm)
        for nm, path, where in picks:
            k, row = nm if "@" in nm else path, {"name": nm.partition("@")[0], "key": nm, "path": path, "where": where, "how": how, **at}
            if nm and at["op"] == "write" and not mine:
                self.done.append((nm, row))
            if nm and new:
                self.found.setdefault(k, {**row, "new": True})
            elif nm and (not mine or self.found.get(k)):
                if not self.found.get(k) or self.found[k].get("new"):
                    self.found[k] = row

    def strange(self, fid: str, line: int, beside: bool = False) -> bool:
        """그 줄에서 로그인한 사람으로 거르는 조회가 보낸 번호와 상관없는 것인가. beside: 거르는지 확실하지 않은 줄이라, 나를 답에 함께 실어 보여 주기만 하는지도 본다. 내 회원 정보를 찾는 것은 보낸 번호가 가리키는 기록의 주인을 본 것이 아니다. 어디서 왔는지 모르는 이름이 섞였으면 아니라고 한다"""
        from .whose import View
        fn = self.g.funcs[fid]
        view, was = self.eyes.get(fid) or View(self, fn, {}, set()), (self.now, self.at, self.told)
        self.now, self.at, self.told = view.objs, fn, view.told
        try:
            if beside and view.displayed(line):
                return True
            seen = False
            for t, c in {view.body.t(n): c for n, c in self._tops(fid, view, line)}.items():
                i = t.find("(") % (len(t) + 1)
                if beside and not self._me(t[i:], view.mine):
                    continue
                if self._me(t[i:], view.mine) and not view.toggles(c) and (self._murky(fn, t[i:], view) or self._from(t[:i], view.rec) or {x.partition(".")[0] for x in (*view.ids, *view.rec)} & _said(t[:i])):          # course.members.filter(user=me)
                    return False
                seen = True
            return seen                                      # 조회에 내가 들어 있지 않으면 그 줄의 다른 자리에 적은 나를 본 것이다
        finally:
            self.now, self.at, self.told = was

    def _tops(self, fid: str, view, line: int) -> list:
        """그 줄에 걸친 조회들의 (마디, 부르기). 새로 적는 부르기는 뺀다: Comment(post=…, author=me).save()"""
        data, fam = {id(d["call"]) for d in self.la.data_calls(fid)}, family(self.g.funcs[fid].get("lang") or "")
        return [(n, c) for c in self.g._calls_by_caller.get(fid, ()) if view.body is not None and (id(c) in data or self._picks(c, fam)) and not c["name"].rpartition(".")[2].lower().startswith(_NEW) and c["line"] <= line and (n := view.chain(c)) is not None and n.start_point[0] < line <= n.end_point[0] + 1]

    def elsewhere(self, fid: str, line: int) -> bool:
        """그 줄에서 나로 거르는 조회가, 보낸 번호로 고른 바로 그 조회가 아닌 다른 조회인가"""
        view, at = self.eyes.get(fid), [k["line"] for k in self.found.values() if k["fid"] == fid]
        return view is None or not any(n.start_point[0] < no <= n.end_point[0] + 1 for n, _c in self._tops(fid, view, line) for no in at)

    def _murky(self, fn: dict, text: str, view, seen: tuple = ()) -> bool:
        """이 글에 요청이 보낸 것이나 어디서 왔는지 모르는 이름이 있는가"""
        fam = family(fn.get("lang") or "")
        if {x.partition(".")[0].partition("@")[0] for x in (*view.ids, *view.rec, *self.onpath)} & _said(text) or self._from(text, view.rec):
            return True
        ps = {_name(p) for p in fn.get("params") or ()}
        for r, m, _i in self._read(text):
            if r in _OWN and len(m) > 1 and m[0][0].lower() in _REQS:
                r, m = m[0][0], m[1:]                        # self.request.session
            at = f"{r}.{m[0][0]}" if m else r
            if r in seen or r in view.mine or at in view.mine or self._me(at, view.mine):
                continue
            own = r in _OWN and bool(m)
            if asked(r, m, fam)[0] or r in ps and (not m or r.lower() not in _REQS) and not own or (own or not m) and not self._apart(fn, m[0][0] if own else r, own):
                return True
            if len(seen) > 5 or any(self._murky(fn, a.get("text") or "", view, (*seen, r)) for a in (fn.get("assigns") or {}).get(r) or ()):
                return True
        return False

    def _apart(self, fn: dict, name: str, own: bool) -> bool:
        """이 이름으로 부르는 함수들이 요청이 보낸 것을 읽지 않는가. own: 제 클래스의 것이라 본문을 찾지 못하면 모른다고 본다"""
        g, by = self.g, self.g.fwd_by_call(fn["id"])
        to = [[g.funcs[e["dst"]] for e in by.get(self.la.nos.of(c), ()) if e["type"] == "call" and e["dst"] in g.funcs]
              for c in g._calls_by_caller.get(fn["id"], ()) if c["name"].rpartition(".")[2] == name and ((c["recv"] or "") in _OWN) == own]
        return (not own or bool(to) and all(to)) and all(self._unsent(f) for fs in to for f in fs)

    def _unsent(self, f: dict, depth: int = 3) -> bool:
        """요청이 보낸 것을 읽지 않는 함수인가. 부르는 함수까지 본다"""
        k = (f["id"], depth)
        if k not in self._still:
            self._still[k] = False                           # 서로 부르는 함수
            fam, by = family(f.get("lang") or ""), self.g.fwd_by_call(f["id"])
            to = [(c, [self.g.funcs[e["dst"]] for e in by.get(self.la.nos.of(c), ()) if e["type"] == "call" and e["dst"] in self.g.funcs]) for c in self.g._calls_by_caller.get(f["id"], ())]
            self._still[k] = depth > 0 and f.get("has_body", True) and not any(fs == [] and (c["recv"] or "") in (*_OWN, "super()") for c, fs in to) and \
                not any(asked(r, m, fam)[1] for _no, l in self.la.src.inside(f) for r, m, _i in chains(l)) and all(self._unsent(x, depth - 1) for _c, fs in to for x in fs)
        return self._still[k]

    def _minted(self, fn: dict, c: dict) -> bool:
        """없으면 새로 적는 찾기이거나, 이어서 그렇게 부르는가: Where(Pass{PilotID: me, HangarID: id}).FirstOrCreate(&p)"""
        view = self.eyes.get(fn["id"])
        top = view.chain(c) if view is not None and view.body is not None else None
        names = [c["name"], *(x.name for x in view.body.calls if x.node.start_byte == top.start_byte and x.node.end_byte <= top.end_byte)] if top is not None else [c["name"]]
        return mints(" ".join(names), " , ".join(f"{a['name']}={a.get('text') or ''}" if a.get("name") else a.get("text") or "" for a in c["args"]) or " ")

    def _mapper(self, fn: dict, c: dict, stmt: dict, face: dict | None, fam: str, objs: dict, ids: dict, mine: set) -> None:
        """매퍼 호출: WHERE 에 적힌 이름마다 어느 인자(또는 그 안의 필드)인지 찾는다"""
        args = c["args"][1:] if (c["args"] or [{}])[0].get("literal") and not face else c["args"]
        ps = [_name(p) for p in (face or {}).get("params") or []]
        named = {}
        for i, an in enumerate((face or {}).get("param_annos") or []):
            if i < len(ps):
                named[ps[i]] = named[f"param{i + 1}"] = named[f"arg{i}"] = i
        named |= {k: named[p] for k, p in ((face or {}).get("call_as") or {}).items() if p in named}
        picks, me, field = [], bool(stmt.get("me")), 0
        for col, nm, key in [(*k, True) for k in stmt["keys"]] + [(*k, False) for k in stmt.get("also") or ()]:          # key 가 아닌 것은 로그인한 사람이 들었는지만 본다
            root, _dot, rest = nm.partition(".")
            i = named.get(root) if len(args) > 1 or rest else 0
            if i is None or i >= len(args):
                continue
            t = args[i].get("text") or ""
            if self._me(t, mine) and not any(r in objs for r, _m, _i in self._read(t)):
                me = True
                continue
            labels, whole = self._parts(t, fam, objs, ids)
            if whole:
                last = (rest or nm).rpartition(".")[2]
                if last in whole[0][1].mine:
                    me = True
                elif key and (self._key(last) or keylike(col)):
                    picks.append((self._named(last, whole[0][1].where), last, whole[0][1].where))
            elif key and len(labels) == 1 and (self._key(labels[0][0]) or keylike(col)):
                picks.append(labels[0][:3])
            field += 1
        self._hit(fn, c, picks, me, f"{stmt['id']} 구문의 WHERE ({stmt['file'].rpartition('/')[2]}:{stmt['line']})", what=thing(stmt["ns"], "", []), op="read" if stmt.get("tag") == "select" else "write")

    def _sql(self, fn: dict, c: dict) -> str:
        """이 호출이 실행하는 SQL 의 글 (변수에 담긴 것은 그 값)"""
        runs = c["name"].rpartition(".")[2].replace("_", "").strip("$!").lower().startswith(_RUNS)
        for a in c["args"][:3]:
            t = (a.get("text") or "").strip()
            if t[-1:] == ")" and t.partition("(")[0].rpartition(".")[2].lower() in ("text", "raw", "rawsql", "unsafe") and self.la._sql_op(w := t.partition("(")[2]):          # execute(text("update … where id = :id"), {…})
                return w[:-1]
            if self.la._sql_op(t):
                return t
            v = t.lstrip("$")
            for x in (fn.get("assigns") or {}).get(v) or [] if v.isidentifier() else ():
                if self.la._sql_op(x.get("text") or ""):
                    return x["text"]
            if (runs or v[:1].isupper()) and (s := self._const(fn, v)):
                return s
        return ""

    def _statement(self, fn: dict, c: dict, sql: str, fam: str, objs: dict, ids: dict, mine: set) -> None:
        """코드에 적힌 SQL: 이름을 적은 값과 물음표의 차례로 WHERE 에 들어가는 인자를 고른다"""
        at = sqlkeys.where_at(sql)
        if "conflict" in sql.lower() and (up := sqlkeys.upsert(sql)):
            return self._upserts(fn, c, sql, up, fam, objs, ids, mine)
        if at < 0:
            return
        picks, me, tied = [], False, False
        whole_, sql = sql, sqlkeys.severed(sql, at)           # 이 줄과 이어지지 않은 EXISTS 는 누구의 것인지 말해 주지 않는다
        slots, stray = [x for x in sqlkeys.spots(whole_) if sql[x[0]] != " "], [n for i, n in sqlkeys.spots(whole_) if sql[i] == " "]
        total = max((n for _i, n in sqlkeys.spots(whole_)), default=-1) + 1
        rest = [_named(a, t[t.index("{"):] if t.startswith("new ") and "{" in t else self._listed(fn, _inside(t), c["line"], total)) for a in c["args"] if (t := (a.get("text") or "").strip().lstrip("$")) and not self.la._sql_op(t) and
                not any(w in t for w in ("->", "=>", "function", "func(")) and self._const(fn, t) != whole_ and whole_ not in t]
        apart = {nm.rpartition(".")[2] for _c, _op, nm in sqlkeys.names(whole_)} - {nm.rpartition(".")[2] for _c, _op, nm in sqlkeys.names(sql)} if sql != whole_ else set()
        lost = any(self._me(_asked_by(t, apart, ""), mine) for t in rest) if apart else False
        names, inner = [nm.rpartition(".")[2] for _c, nm in sqlkeys.keys(sql)], sqlkeys.joins(sql, at)
        here = {nm.rpartition(".")[2] for _c, nm in sqlkeys.binds(sql)}
        if names:                                            # WHERE id = @OrderId, req
            for t in rest:
                labels, whole = self._parts(t, fam, objs, ids)
                for nm in names if whole else ():
                    if nm in whole[0][1].mine or nm[:1].lower() + nm[1:] in whole[0][1].mine:
                        me = True
                    elif keylike(nm):
                        picks.append((self._named(nm, whole[0][1].where), nm, whole[0][1].where))
                picks += [x[:3] for x in labels if self._key(x[0]) and (x[0] in names or any(k in names for k, v in _pairs(t) if x[0] in v))]
                me = me or self._me(_asked_by(t, here), mine)                    # {"t": text, "me": user.id, "id": id}: 조건에 적힌 이름의 것만
                tied = tied or self._me(_asked_by(t, {nm for a, b in inner for _c, _op, nm in sqlkeys.names(sql[a:b])}, ""), mine)
            put = {k: v for t in rest if t[:1] == "{" for k, v in _pairs(t)}                  # {"id": memo_id, "me": current_user.id}
            sides = [self._side(" , ".join(put.get(n, n) for _c, _op, n in sqlkeys.names(x)), fam, objs, ids, mine) for x in _split_or(sql[at:])] if me and put else []
        else:
            flat = [x for t in rest for x in (_split(t) if t.lstrip()[:1] in "[({" else [t])]
            if total and len(flat) >= total:                 # SET edited_by = $1 WHERE id = $2: 조건에 적힌 자리의 것만
                flat = flat[len(flat) - total:]
                lost = lost or any(self._me(flat[n], mine) for n in stray)
                tied = any(self._me(flat[n], mine) for i, n in slots if any(a <= i < b for a, b in inner))
                flat = [flat[n] for i, n in slots if i >= at]
            arms, sides = [i for i, x in enumerate(_split_or(sql[at:])) for _ in sqlkeys.spots(x)], {}
            me = tied
            for i, t in enumerate(flat):
                own, got = self._me(t, mine), [x[:3] for x in self._parts(t, fam, objs, ids)[0] if self._key(x[0])]
                me, picks = me or own, picks + got
                s = sides.setdefault(arms[i] if i < len(arms) else -1, [False, False])
                s[0], s[1] = s[0] or own, s[1] or bool(got)
            sides = [*sides.values()]
        for t, i in ((sql, at),):                            # "… where id = " + req.getId()
            labels, _w = self._parts(t, fam, objs, ids)
            picks += [x[:3] for x in labels if x[3] > i and self._key(x[0])]
            if self._me(t[i:], mine) and self._read(t[i:]):
                me, sides = True, sides or [self._side(x, fam, objs, ids, mine) for x in _split_or(t[i:])]
        if me and not tied and _either(sides):               # WHERE id = ? OR owner_id = ?
            me = False
            self._loosen(fn, c, _OR)
        elif lost and not me and picks:
            self._loosen(fn, c, _STRAY)
        self._hit(fn, c, picks, me, "SQL 의 WHERE", what=table(sql), op=self.la._sql_op(sql) or "read")

    def _upserts(self, fn: dict, c: dict, sql: str, up: tuple, fam: str, objs: dict, ids: dict, mine: set) -> None:
        """같은 번호가 이미 있으면 그 줄을 고친다. 부딪치는 칸이나 같아야 고치는 칸에 로그인한 사람이 들어가야 남의 것을 고치지 못한다"""
        keys, same, put = up
        ts = [t for a in c["args"] if (t := (a.get("text") or "").strip().lstrip("$")) and not self.la._sql_op(t) and self._const(fn, t) != sql]
        flat = [x for t in ts for x in (_split(t) if t[:1] in "[({" else [t])]
        named = {k: v for t in ts if t[:1] == "{" for k, v in _pairs(t)}

        def value(col: str) -> str:
            t, n = put.get(col, ("", -1))
            return flat[n] if 0 <= n < len(flat) else named.get(t.lstrip(":@$"), t)
        picks = [x[:3] for k in keys for x in self._parts(value(k), fam, objs, ids)[0] if self._key(x[0])]
        self._hit(fn, c, picks, any(self._me(value(k), mine) for k in [*keys, *same] if k in put), "SQL 의 ON CONFLICT", what=table(sql), op="write", new=not set(keys) & set(_SELF))

    @staticmethod
    def _listed(fn: dict, t: str, line: int, total: int = -1) -> str:
        """값들을 담아 둔 이름이면 그 묶음의 글: const values = [text]; values.push(id, me.id); pool.query(sql, values) · values.me = me.id; query(sql, { replacements: values }). 몇 개인지(total) 맞지 않으면 알 수 없는 것.
        total 이 없으면 조건을 모은 묶음이다: wanted = get_filters(request); wanted["owner"] = me; filter(**wanted). 처음에 무엇이 들었는지 몰라도 뒤에 넣은 것은 안다"""
        base, put = _put_in(fn, t, line)
        s = (base[0].get("text") or "").strip() if len(base) == 1 and _literal(base[0]) else ""
        s = {"dict()": "{}", "list()": "[]", "array()": "[]"}.get(s, s) or ("{}" if total < 0 and len(base) == 1 else "")
        if not s or s[:1] not in "[({" or closing(s, 0) != len(s) - 1:
            return t
        if not put:
            return s if total >= 0 or _literal(base[0]) else t
        if s[0] == "{":
            return "{" + ", ".join([x for x in (s[1:-1].strip().rstrip(","),) if x] + list(dict.fromkeys(f"{k}: {x}" if k else x[1:-1].strip() for _no, x, k in sorted(put) if k.isidentifier() or not k and x[:1] == "{"))) + "}"
        more = _split(s) + [x for _no, x, k in sorted(put, key=lambda p: p[0]) if not k]
        return "[" + ", ".join(more) + "]" if len(more) == total else t

    @staticmethod
    def _picks(c: dict, fam: str) -> bool:
        """자료를 부르는 줄에 이어 적은 조건: db.query(Order).filter(Order.id == body.order_id)"""
        if fam == "go" and c["name"] == "Model":             # GORM: db.Model(&UsersTag{UserID: me, TagID: id}).Update(…)
            return any("{" in (a.get("text") or "") and ":" in a["text"] for a in c["args"])
        return c["name"].rstrip("!") in ("filter", "filter_by", "where", "Where", "eq", "First", "Take", "Find", "find_by", "get_or_404", "get_object_or_404", "andWhere", "orWhere", "findOrFail", "firstWhere") and bool(c["args"])

    def _orm(self, fn: dict, c: dict, fam: str, objs: dict, ids: dict, mine: set, inner: bool, rec: dict) -> None:
        nm = c["name"].rpartition(".")[2].lower()
        if inner or nm.startswith(_NEW) and not nm.startswith(("getset", "setwhere")) or not nm.startswith(_PICK) and not (fam == "go" and nm == "model"):
            return
        picks, me, of, loose, why = [], self._me(_unsaved(c["recv"] or ""), mine), set(), False, _OR        # current_user.orders.find(…)
        coin = any(w in c["name"] for w in _MINTS)
        for a in self._sought(c) if coin else c["args"][:1] if nm.replace("_", "") in _FIRST else c["args"]:
            t = a.get("text") or ""
            if not coin and (a.get("name") or t[:2] == "**") and fam in ("ruby", "python") and nm.startswith(("update", "patch", "modify")):
                continue                                     # card.update!(title: …, edited_by: current_user) · .update(**changes): 저장할 값이지 조건이 아니다
            bag = (t.lstrip("*.$") if nm.startswith(_ASKS) else "") if "(" not in t else ""
            t = self._listed(fn, bag, c["line"]) if bag else _unsaved(t) if t[:1] not in ("{", "[") else t                    # execute(update(Note).where(Note.id == id).values(edited_by=me))
            if fam == "python" and " and " in t and (one := _kept(t) or _kept_in(t)) and self._me(t, mine) and not self._me(one, mine):          # .where(Visit.id == visit_id and Visit.user_id == user.id)
                t, loose, why = one, True, _AND
            if t.lstrip().startswith("{") and "where" in t:
                t, *more = _wheres(t) or [t]                 # { where: { id: dto.id }, data: {…} } 는 where 안만
                bag = t if t == "where" else t.partition(":")[2].strip() if t.startswith("where:") else ""                          # { where } · { where: wanted }
                t = self._listed(fn, bag, c["line"]) if bag.isidentifier() else t
                me = me or any(self._me(x, mine) for x in more)                        # include: { members: { where: { userId: user.id } } }
            elif not coin and t.lstrip().startswith(("{", "[")) and nm.startswith(("update", "patch", "modify")) and not (
                    len(c["args"]) > 1 and a is c["args"][0 if fam != "php" else -1] and not any("where:" in (x.get("text") or "") for x in c["args"])):
                continue                                     # 몽고의 updateOne({ _id: id }, { … }) 는 앞이 조건이고, PHP 의 update("orders", […], ["id" => $id]) 는 뒤가 조건이다
            labels, _whole = self._parts(t, fam, objs, ids)
            own = self._me(t, mine) or any(x[2] == "나" for x in labels)                 # userId: args.userId — 부르는 쪽이 로그인한 사람의 번호를 담아 넘겼다
            if bag.isidentifier() and not own and not self._known(fn, c, bag):
                own = self._filled(fn, c, bag, mine)
                labels = labels if own else self._parts(bag, fam, objs, ids)[0]
            if own and self._open(t, fam, objs, ids, mine):
                own, loose = False, True
            elif own and bag.isidentifier() and (got := self._spared(fn, c, bag, mine)):          # if (req.query.mine) filter.owner = me
                own, loose, why = False, True, got
            me = me or own
            picks += [x[:3] for x in labels if self._key(x[0])]
            picks += [x for r, m, _i in self._read(t) if not m for x in self.pairs.get((fn["id"], r)) or ()] if self.pairs else []
            if fam == "js" and own and "data" in (a.get("text") or "") and not picks:          # user.update({ where: { id: me }, data: { entries: { update: { where: { id } } } } }): 내 기록에 딸린 것만 고친다
                picks += [x[:3] for s in _nested(a["text"]) for x in self._parts(s, fam, objs, ids)[0] if self._key(x[0])]
            of |= self._from(t, rec) if rec or self.dock else set()       # members.find({ where: { teamId: doc.teamId, userId: user.id } })
        if me and rec and not of and any(r in rec and m and m[0][1] == "." for r, m, _i in self._read(c["recv"] or "")):
            of |= self._from(c["recv"], rec)                 # course.org.member_set.filter(user=me). 조건을 모으는 qb 에 덧붙이는 것은 아니다
        if picks and not loose and self._me(line := _unsaved(self._chain_text(fn, c, True)), mine):          # 같은 줄에 이어 적은 다른 조건: .eq("id", id).eq("member_id", user.id)
            if self._resets(fn, fam, line) and not self._me(_last_where(line), mine):
                loose, why = True, _TWICE
            else:
                loose = _either([self._side(x, fam, objs, ids, mine) for x in _split_or(line, chain=True)])
            me = not loose
        if picks and not me and not loose and (got := self._added(fn, c, fam, mine)) is not None:
            me = not got[1]
            if got[1]:
                self._loosen(fn, *got)
        if me and (lost := self.eyes[fn["id"]].dropped(c["line"])):
            me, loose, why = False, True, lost[0]
        if loose and not me:
            self._loosen(fn, c, why)
        wide = self.la.fronts.limited(fn, c["recv"] or "", self._chain_text(fn, c)) if picks and not me else ()
        self._hit(fn, c, picks, me or bool(wide), f"{c['name']}() 의 조건", of, op=self._deed(fn, c) if fam == "python" else "", wide=wide)

    @staticmethod
    def _deed(fn: dict, c: dict) -> str:
        """SQLAlchemy 의 execute 는 넘긴 문장에 따라 읽거나 고친다: session.execute(select(Order).where(…))"""
        t = (c["args"][0].get("text") or "").strip() if c["args"] and c["name"].rpartition(".")[2] in ("execute", "exec") else ""
        if t.isidentifier():
            t = next((a.get("text") or "" for a in reversed((fn.get("assigns") or {}).get(t) or ()) if (a.get("line") or 0) <= c["line"]), "")
        w = t.lstrip("( \r\n\t").partition("(")[0].rpartition(".")[2]
        return "read" if w == "select" else "write" if w in ("update", "delete", "insert") else ""

    @staticmethod
    def _sought(c: dict) -> list:
        """없으면 새로 적는 찾기에서 조건이 되는 인자들. 나머지는 새로 적을 때만 쓰는 값이다: get_or_create(id=pk, defaults={"owner": me}) · firstOrCreate(['id' => $id], ['owner_id' => $me])"""
        return [a for a in c["args"][:_NEWLY.get(c["name"].rstrip("!"), len(c["args"]))] if (a.get("name") or "").replace("_", "") not in (*_LATER, "&block")]

    def _known(self, fn: dict, c: dict, bag: str) -> bool:
        """묶음에 무엇이 들었는지 다 읽었는가. 다른 함수가 조건을 더 넣었을 수 있으면 아니다: const where = {}; this.addScope(where, scopes); where.statusId = dto.statusId"""
        base, _put = _put_in(fn, bag, c["line"])
        return len(base) == 1 and _literal(base[0]) and not any((a.get("text") or "").strip().lstrip("*.$&") == bag and not x["name"].rpartition(".")[2].lower().startswith(_ASKS) for x in self.g._calls_by_caller.get(fn["id"], ()) for a in x["args"])

    def _filled(self, fn: dict, c: dict, bag: str, mine: set) -> bool:
        """로그인한 사람의 값과 함께 넘겨받은 함수가 그 묶음에 조건을 넣어 주는가: addScope(where, teamsOf(me)); findMany({ where })"""
        g, view = self.g, self.eyes[fn["id"]]
        for x in g._calls_by_caller.get(fn["id"], ()):
            ts = [(a.get("text") or "").strip().lstrip("*.$&") for a in x["args"]]
            if x is c or x["line"] > c["line"] or bag not in ts or not any(self._me(t, view.still(mine, x["line"])) for t in ts if t != bag):
                continue
            for e in g.fwd_by_call(fn["id"]).get(self.la.nos.of(x), ()):
                to = g.funcs.get(e["dst"]) if e["type"] == "call" else None
                ps = [_name(p) for p in to.get("params") or ()] if to else []
                if bag in ts[:len(ps)] and any(_put_in(f, ps[ts.index(bag)], 1 << 30)[1] for f in g.funcs_in_file(to["repo"], to["file"]) if to["line"] <= f["line"] <= (to.get("end_line") or to["line"])):
                    return True
        return False

    def _spared(self, fn: dict, c: dict, bag: str, mine: set) -> str:
        """묶음에 로그인한 사람의 조건을 넣는 줄이 요청에 따라 돌지 않을 수 있는가 → 까닭: const filter = { _id: id }; if (req.query.mine) filter.owner = me; Page.findOne(filter)"""
        base, put = _put_in(fn, bag, c["line"])
        view, lines = self.eyes[fn["id"]], [no for no, x, _k in put if self._me(x, mine)]
        top = view.chain(c)
        if top is None or not lines or any(self._me(a.get("text") or "", mine) for a in base):
            return ""
        said = [next((w for n in view.lines(no) if (w := view.chosen(n, top))), "") for no in lines]
        for no in lines if all(said) else ():
            self.open({"repo": fn["repo"], "file": fn["file"], "line": no, "code": ""}, said[0])
        return said[0] if all(said) else ""

    def _resets(self, fn: dict, fam: str, line: str) -> bool:
        """where 를 다시 부르면 앞의 조건을 지우는 질의인가: TypeORM · Doctrine 의 createQueryBuilder"""
        return "createQueryBuilder(" in line and (fam == "php" or fam == "js" and any("typeorm" in l for l in self.la.src.lines(fn["repo"], fn["file"])[:80]))

    def _added(self, fn: dict, c: dict, fam: str, mine: set) -> tuple | None:
        """질의를 담은 이름에 따로 덧붙인 로그인한 사람의 조건 → (그 부르기, 요청이 그것을 빼게 할 수 있으면 까닭): if (!staff) query.andWhere("… = :me", { me: user.id }). 새 질의를 돌려주는 언어면 다시 담아야 붙는다"""
        from .samedata import _links, _STEPS                 # samedata → keys
        view = self.eyes[fn["id"]]
        top, b = view.chain(c), view.body
        if top is None:
            return None

        def grows(links) -> bool:
            return all((w := x.partition("(")[0].replace("_", "").lower()) in _STEPS or w in _MORE for x in links)
        root, *steps = _links(b.t(top))
        names, root = view.held(top), root.strip().lstrip("$")
        if root in (fn.get("assigns") or {}) and grows(steps):
            names.add(root)
        for x in self.g._calls_by_caller.get(fn["id"], ()) if names else ():
            first, *more = _links(x["recv"] or "") or [""]
            nm = first.strip().lstrip("$")
            if x is c or nm not in names or x["name"].rpartition(".")[2].replace("_", "").lower() not in _MORE or not grows(more) or not any(self._me(a.get("text") or "", mine) for a in x["args"]):
                continue
            n = view.chain(x)
            if n is not None and (fam in ("js", "php", "java") or view.back(n, nm)):
                return x, view.chosen(n, top)
        return None

    def _side(self, t: str, fam: str, objs: dict, ids: dict, mine: set) -> tuple:
        """조건의 한 갈래 → (로그인한 사람의 값이 들었는가, 보낸 번호가 들었는가)"""
        return self._me(t, mine), any(self._key(x[0]) for x in self._parts(t, fam, objs, ids)[0])

    def _open(self, t: str, fam: str, objs: dict, ids: dict, mine: set) -> bool:
        """보낸 번호만 맞아도 찾는 갈래가 있는가: { OR: [{ id }, { ownerId: me }] } · or(eq(memos.id, id), eq(memos.ownerId, me)) · Q(id=pk) | Q(owner=me) · m => m.Id == id || m.OwnerId == me"""
        from .owners import _ors                            # owners → keys
        rest, ors = _ors(t)
        one = t[1:-1] if t[:1] == "(" and closing(t, 0) == len(t) - 1 else t
        ors += [x for x in ([_split_or(one, "|")] if fam == "python" else [_split_or(t.partition("=>")[2] or t.partition("->")[2] or t, "||"), _split_or(t, chain=True)]) if len(x) > 1]
        return bool(ors) and not (self._me(rest, mine) if rest != t else False) and any(_either([self._side(x, fam, objs, ids, mine) for x in arms]) for arms in ors)

    def _chain_text(self, fn: dict, c: dict, bare: bool = False) -> str:
        """이 호출이 든 문장 전체. 담는 이름은 뗀다: const user = await prisma.user.findFirst({ where: { id } }). bare: 찾은 다음에 돌 콜백(ifPresent · then)의 몸은 조건이 아니라서 뺀다"""
        said = next((t for lst in (fn.get("assigns") or {}).values() for a in lst if c["name"] + "(" in (t := a.get("text") or "") and any((x.get("text") or "\0") in t for x in c["args"][:1])
                     and 0 <= c["line"] - (a.get("line") or 0) <= t.count("\n") + 1), c.get("code") or "")          # 다른 줄의 같은 글은 이 문장이 아니다
        view = self.eyes.get(fn["id"])
        top = view.chain(c) if view is not None else None
        said = view is not None and (view.sole(c) or view.alone(c)) or said
        got = max(_right(said), view.body.t(top) if top is not None else "", key=len)          # 여러 줄에 이어 적은 것은 줄마다 끊어 적혀 있다
        for t in view.after(c) if bare and view is not None else ():
            got = got.replace(t, "")
        return got


def _untitled(sql: str) -> str:
    """앞에 적은 설명 줄을 뗀 SQL: `-- name: GetPlot :one ⏎ SELECT …`. 설명 속의 :one 은 인자 자리가 아니다"""
    q = sql[:1] if sql[:1] in "\"'`" else ""
    s = sql[len(q):].lstrip()
    while s[:2] == "--" and "\n" in s:
        s = s.partition("\n")[2].lstrip()
    return q + s


_RUNS = ("exec", "must", "query", "raw", "fetch", "get", "select", "all", "any", "one", "none", "many", "run", "prepare", "named", "each", "text", "unsafe", "findbysql", "manyornone", "oneornone")          # SQL 을 받아 돌리는 부르기
_ALTERS = frozenset(("update", "updatequietly", "save", "savequietly", "saveorfail", "delete", "deletequietly", "destroy", "forcedelete", "deleteone", "softdelete", "remove", "update_attributes", "update_columns"))
_KEEPS = frozenset(("set", "setproperty", "values", "update", "updates", "updatemany", "updateone", "updateall", "updatecolumns", "updateattributes", "updatebyid", "findoneandupdate", "findoneandreplace", "findbyidandupdate",
                    "replaceone", "bulkupdate", "executeupdate", "executeupdateasync", "fill", "forcefill", "insert", "save", "create", "assignattributes"))
_STORED = frozenset(("data", "create", "update", "set", "values"))
_LATER = frozenset(("defaults", "createdefaults"))          # 없어서 새로 만들 때 넣는 값
_TX = ("transaction", "atomic", "rollback", "session.commit", "unitofwork")
_OR = "조건이 '또는' 으로 이어져 있어서 보낸 번호만 맞아도 찾는다"
_STRAY = "로그인한 사람을 견주는 EXISTS 가 고르려는 줄과 이어지지 않아서, 다른 곳에서 그 조건에 맞는 사람도 지나간다"
_TWICE = "where 를 두 번 불러서 앞에 적은 로그인한 사람의 조건이 지워지고 보낸 번호만 남는다"
_MORE = frozenset(("where", "andwhere", "filter", "filterby", "eq", "and", "wherein", "wherekey", "whereraw", "match", "merge", "addwhere", "must"))          # 질의에 조건을 더하는 부르기
_AND = "파이썬의 and 는 질의 조건을 잇지 못하고 앞의 것 하나만 남겨서 보낸 번호만 맞아도 찾는다"


def _kept(t: str) -> str:
    """질의 조건을 파이썬의 and 로 이으면 남는 앞의 조건. 그런 꼴이 아니면 빈 글: Visit.id == a and Visit.user_id == b → Visit.id == a. lambda 나 for 로 적는 조건은 글자 그대로 읽는 도구(pony)라 둘 다 본다"""
    got = _split_or(t[1:-1] if t[:1] == "(" and closing(t, 0) == len(t) - 1 else t, " and ")
    ok = len(got) > 1 and " for " not in t and "lambda" not in t and all("==" in x and (s := x.strip("( \r\n\t"))[:1].isupper() and "." in s.partition("==")[0] for x in got)
    return got[0] if ok else ""


def _kept_in(t: str) -> str:
    """질의를 통째로 넘긴 글에서 where(…) 안의 and 를 남는 조건으로 바꾼 글: scalars(select(Visit).where(a and b)). 바꿀 것이 없으면 빈 글"""
    out = t
    for w in (".where(", ".filter("):
        i = out.find(w)
        while i >= 0:
            a = i + len(w)
            z = closing(out, a - 1)
            if one := _kept(out[a:z]):
                out = out[:a] + one + out[z:]
            i = out.find(w, a)
    return out if out != t else ""


_MINTS = ("OrCreate", "_or_create", "OrInsert", "_or_insert", "OrBuild", "OrNew", "_or_new", "OrInit", "_or_init", "CreateFind")
_MAKERS = frozenset(("findorcreate", "findorbuild", "findcreatefind", "findorcreateby", "findorinitializeby", "firstorcreate", "firstorinitialize"))
_NEWLY = {"firstOrCreate": 1, "updateOrCreate": 1, "firstOrNew": 1, "updateOrInsert": 1, "createOrFirst": 1, "first_or_create": 0, "first_or_initialize": 0, "create_with": 0, "Attrs": 0, "Assign": 0}          # 앞의 몇 개만 조건이고 나머지는 새로 적을 값
_SELF = ("id", "_id", "pk", "ID", "Id", "uuid")
_ASKS = ("find", "filter", "where", "count", "exist", "select", "aggregate", "search", "match", "exclude")          # 넘긴 것이 저장할 값일 수 없는 부르기
_FIRST = frozenset(("updateone", "updatemany", "replaceone", "findoneandupdate", "findoneandreplace", "findbyidandupdate", "updatebyid"))          # 첫 인자가 조건이고 다음이 저장할 값


def mints(name: str, args: str) -> bool:
    """없으면 새로 적는 찾기인가: FirstOrCreate(&b, &Berth{DroneID: d, HangarID: h}) · find_or_create_by(user: me, room_id: id). 번호를 함께 적었다고 이미 이어져 있던 것은 아니다.
    그 줄 자신의 번호로 찾는 것은 찾는 것이다: get_or_create(id=pk, writer=me)"""
    return any(w in name for w in _MINTS) and not _itself(args)


def coins(line: str) -> bool:
    """없으면 새로 적는 찾기만 하는 줄인가. 이름이 비슷한 칸(order.paid_or_new)이나, 찾은 것의 주인을 그 자리에서 견주는 줄은 아니다: Memo::firstOrCreate([…])->user_id !== Auth::id()"""
    i, got = 0, False
    while i < len(line) and not got:
        j = _word(line, i)
        got = j > i and any(w in line[i:j] for w in _MINTS) and (line[j:j + 1] in ("(", "!") or line[j:j + 1] == " " and line[i - 1:i] == "." and "create" in line[i:j].lower())
        i = max(j, i + 1)
    for op in ("==", "!=", "<>") if got else ():
        got = got and all(t.lstrip("= ").lower().startswith(("nil", "null", "none", "undefined", "true", "false", "0")) for t in line.split(op)[1:])
    return got and not _itself(line)


_OWN = ("self", "this", "cls")


def _said(t: str) -> set:
    """글에 나오는 낱말들. 다른 것의 칸 이름은 아니다: user.id · Auth::id() 의 id"""
    out, i = set(), 0
    while i < len(t):
        j = _word(t, i)
        if j > i and t[i - 1:i] not in (".", ">", ":"):
            out.add(t[i:j])
        i = max(j, i + 1)
    return out


def _itself(t: str) -> bool:
    """조건에 그 줄 자신의 번호를 적었는가: id=pk · 'id' => $id · { id, ownerId }"""
    i = 0
    while i < len(t):
        j = _word(t, i)
        if j > i and t[i:j] in _SELF:
            was, then = t[:i].rstrip("'\"` ")[-1:], t[j:].lstrip("'\"` ")
            if then[:1] == ":" or then[:1] == "=" and then[1:2] != "=" or was in ("{", ",") and then[:1] in (",", "}"):
                return True
        i = max(j, i + 1)
    return False


def _coined(t: str, i: int, j: int) -> tuple:
    """없으면 새로 적는 찾기에서 조건만 남긴 글과 그다음 자리. 뒤에 적은 인자와 루비의 묶음은 새로 만들 때만 쓴다: find_or_create_by!(id: id) { |r| r.owner = me }"""
    k = j + (t[j:j + 1] == "!")
    z = closing(t, k) if t[k:k + 1] == "(" else -1
    some = _split(t[k:z] + ")") if z > 0 else []
    said, at = t[i:k] + ("(" + ", ".join(_unsaved(x) for x in some[:_NEWLY.get(t[i:j], len(some))]) + ")" if z > 0 else ""), z + 1 if z > 0 else k
    rest = t[at:].lstrip() if "_" in t[i:j] else ""
    end = closing(t, len(t) - len(rest)) + 1 if rest[:1] == "{" else (t.rfind("end") + 3 if "end" in rest else len(t)) if rest[:3] == "do " else 0
    return said, max(at, end)


def _unsaved(t: str) -> str:
    """질의의 글에서 저장할 값을 뺀 것. 누가 고쳤는지 적어 두는 것은 조건이 아니다: update({ where: { id }, data: { editedBy: me } }) · set({ editedBy: me }).where(eq(docs.id, id)) · where('id', $id)->update(['signed_by' => $me])"""
    out, i = [], 0
    while i < len(t):
        j = _word(t, i)
        if j == i:
            out.append(t[i])
            i += 1
            continue
        if any(x in t[i:j] for x in _MINTS) or t[i:j] in _NEWLY and i and t[i - 1] in ".>:":
            said, i = _coined(t, i, j)
            out.append(said)
            continue
        w, k = t[i:j].lower().replace("_", ""), j + (t[j:j + 1] == "!")
        z = closing(t, k) if t[k:k + 1] == "(" and i and t[i - 1] in ".>:" and w in _KEEPS else -1
        if z > 0:
            some = _split(t[k:z] + ")")
            if some and some[0][:1] in ("'", '"', "`") and " where " in some[0].lower():          # DB::update('update … where id = ? and owner_id = ?', […]): 구문을 그대로 넘긴 것
                pass
            elif any("where" in x for x in some):              # Note.update({ editedBy: me }, { where: { id } }) · note.update({ where: { id }, data: { editedBy: me } })
                some = [_unsaved(x) for x in some if "where" in x or x[:1] not in ("{", "[")]
            else:                                            # 이어 부른 update(…) 는 모두 저장할 값이고, repo.update(id, { editedBy: me }) 는 처음 것이 조건이다
                some = some[:1] + some[2:] if w in _FIRST or w == "update" and len(some) > 1 and t[i - 2:i - 1] != ")" else []
            out.append(t[i:k + 1] + ", ".join(some))
            i = z
            continue
        new = w in _LATER
        while (new or w in _STORED) and k < len(t) and (t[k] in " \r\n\t'\":" or new and t[k] == "="):
            k += 1
        k += 4 if new and t[k:k + 5] == "dict(" else 0
        z = closing(t, k) if (w in _STORED and ":" in t[j:k] or new and (":" in t[j:k] or "=" in t[j:k])) and t[k:k + 1] in ("{", "[", "(") else -1
        out.append(t[i:k] if z > 0 else t[i:j])
        i = z + 1 if z > 0 else j
    return "".join(out)


def _last_where(t: str) -> str:
    """마지막으로 부른 where 부터 남는 글: a.where(x).andWhere(y).where(z) → a.where(z)"""
    at, d = [], 0
    for i, ch in enumerate(t):
        d += (ch in "([{") - (ch in ")]}")
        if not d and t.startswith("where(", i) and t[i - 1:i] in (".", ">"):
            at.append(i)
    return t[:at[0]] + t[at[-1]:] if len(at) > 1 else t


def _right(t: str) -> str:
    """문장에서 담는 이름을 뗀다: user = find(id) → find(id)"""
    d = 0
    for i, ch in enumerate(t):
        d += (ch in "([{") - (ch in ")]}")
        if ch == "=" and not d and t[i + 1:i + 2] not in ("=", ">", "~") and t[i - 1:i] not in ("=", "!", "<", ">", "+", "-", "*", "/", "%", "|", "&", "^", "?"):
            return t[i + 1:]
    return t


def _either(sides) -> bool:
    """갈래마다 (로그인한 사람의 값, 보낸 번호) → 보낸 번호만 맞아도 되는 갈래가 있는가"""
    sides = list(sides)
    return len(sides) > 1 and any(me for me, _p in sides) and any(p and not me for me, p in sides)


def _split_or(t: str, by: str = " or ", chain: bool = False) -> list:
    """괄호 밖의 '또는' 에서 나눈다: id = ? OR owner_id = ? · Q(a) | Q(b). chain: where(a).orWhere(b) · where(a).or(where(b)). .or('…') 와 .or([…]) 는 앞의 조건에 더하는 묶음이라 나누지 않는다"""
    low, out, d, last, i = t.lower(), [], 0, 0, 0
    while i < len(t):
        ch = t[i]
        d += (ch in "([{") - (ch in ")]}")
        if not d and (chain and t[i - 1:i] in (".", ">") and (low.startswith(("orwhere", "or_where"), i) or low.startswith("or(", i) and t[i + 3:i + 4] not in ("'", '"', "`", "["))
                      or not chain and low.startswith(by, i) and (by == "||" or t[i:i + 2] != "||" and t[i - 1:i] != "|")):
            out.append(t[last:i])
            last = i = i + len(by if not chain else "or")
            continue
        i += 1
    return [*out, t[last:]]


def _label(t: str, a: int, z: int) -> bool:
    """값이 아니라 칸의 이름인가: { id: folderId } 의 id, filter(id=order_id) 의 id"""
    while z < len(t) and t[z] in " \t\r\n":
        z += 1
    if t[z:z + 1] not in (":", "=") or t[z:z + 2] in ("::", ":=", "==", "=>", "=~"):
        return False
    a -= 1
    while a >= 0 and t[a] in " \t\r\n":
        a -= 1
    return a >= 0 and t[a] in "{,("


def _nested(t: str) -> list:
    """딸린 자료를 고치거나 지우는 조건들. connect 는 아무 자료나 끌어올 수 있어 넣지 않는다: { data: { entries: { update: { where: { id } } } } }"""
    out = []
    for w in ("update", "updateMany", "delete", "deleteMany", "disconnect", "upsert"):
        i = t.find(w)
        while i >= 0:
            j = i + len(w)
            k = j + 1
            while k < len(t) and t[k] in " \r\n\t[":
                k += 1
            if t[j:j + 1] == ":" and not (t[i - 1:i].isalnum() or t[i - 1:i] in "_$.") and t[k:k + 1] == "{" and closing(t, k) > 0:
                s = t[k:closing(t, k) + 1]
                out += [x for x in (_wheres(s) if "where" in s else [s] if w not in ("update", "upsert") else [])][:1]
            i = t.find(w, j)
    return out


def _wheres(t: str) -> list:
    """{ where: { id, team: { id: t } }, include: { members: { where: { userId } } } } → 적힌 조건들"""
    out, i = [], t.find("where")
    while i >= 0:
        j = _word(t, i)
        if (not i or not (t[i - 1].isalnum() or t[i - 1] in "_$.")) and t[j:j + 1] in (":", ",", " ", "}", "\n"):
            k = j + 1
            while k < len(t) and t[k] in " \r\n\t":
                k += 1
            if t[j:j + 1] != ":":                             # { where } · { where, data }
                out.append("where")
                end = j
            elif t[k:k + 1] == "{":
                end = closing(t, k) + 1
                out.append(t[i:end])
            else:                                            # where: and(eq(posts.id, id), eq(posts.userId, user.id)), …
                end, d = k, 0
                while end < len(t) and (d or t[end] not in ",}"):
                    d += (t[end] in "([{") - (t[end] in ")]}")
                    end += 1
                out.append(t[i:end])
            j = end
        i = t.find("where", j)
    return out


def _built(t: str) -> list | None:
    """여러 값을 모아 만든 객체인가 → [(필드, 식)]"""
    s = t.strip().removeprefix("await ")
    if s[:1] == "{" or s[:1] == "[" and "=>" in s:
        return _pairs(s)
    if s.startswith(("dict(", "array(", "mapOf(", "hashMapOf(", "mutableMapOf(", "Map.of(", "Map.ofEntries(")):
        got = _split(s[s.index("("):])
        return [(a.strip("\"' "), b) for a, b in zip(got[::2], got[1::2])] if s.startswith("Map.of(") else [(k.strip("\"' "), v) for x in got for k, v in [(x.split(" to ", 1) + [""])[:2]] if " to " in x] or _pairs(s[s.index("("):])
    i = s.find("uilder()")
    if i < 0 and not s.startswith("new "):
        return None
    out, i = [], i + 8 if i >= 0 else s.find("(")
    if s.startswith("new ") and "uilder()" not in s:
        return [(x.rpartition(".")[2].strip("()"), x) for x in _split(s[i:])] if s.rstrip("; ").endswith(")") and len(_split(s[i:])) > 1 else None
    while 0 <= i < len(s) and s[i:i + 1] in (".", "\n", " ", "\r", "\t"):
        e = s.find("(", i)
        if e < 0:
            break
        z = closing(s, e)
        out.append((s[i:e].strip(". \r\n\t"), s[e + 1:z]))
        i = z + 1
    return out


def _by_url(t: str) -> bool:
    """연결할 때 주소나 헤더에 적어 보낸 것을 그대로 꺼냈는가"""
    return any(w in t for w in ("searchParams.get(", ".query", "handshake.auth.", "handshake.headers", ".url")) and not any(w in t.lower() for w in ("verif", "authenticate", "decode"))


def _depends(text: str) -> list:
    """Depends(get_me) · Security(get_me, scopes=[…]) · Annotated[User, Depends(get_me)] → [get_me]"""
    out = []
    for w in ("Depends(", "Security("):
        i = text.find(w)
        while i >= 0:
            j = _word(text, k := i + len(w))
            while text[j:j + 1] == ".":
                j = _word(text, j + 1)
            out.append(text[k:j])
            i = text.find(w, j)
    return out


def who_dep(name: str) -> bool:
    """요청한 사람을 돌려주는 의존성의 이름인가: get_current_active_user, require_admin, verify_token. 번호로 찾아 주는 것(get_user_or_404)과 저장소(get_user_repo)는 아니다"""
    w = set(_words(name.rpartition(".")[2]))
    if w & {"or", "404", "by", "id", "repo", "repository", "dao", "service", "manager", "store", "crud", "db", "session", "query", "path", "target"}:
        return False
    return bool(w & {"user", "member", "account", "principal", "identity", "claims", "customer", "admin", "staff", "subject", "viewer", "me", "employee", "superuser"} or
                w & {"token", "jwt", "login", "auth", "bearer"} and w & {"verify", "verified", "check", "require", "required", "validate", "decode", "current", "get", "authenticate", "need"})


def _name(p: str) -> str:
    return p.lstrip("$*&. ").split("=")[0].split(":")[0].strip() if not p.lstrip().startswith("{") else p


def _fields(p: str) -> list:
    """{ orderId, memo = "" } → [orderId, memo]"""
    return [x.split("=")[0].split(":")[-1].strip() for x in p.strip().strip("{}").split("}")[0].split(",") if x.strip()]


def taken(p: str) -> list:
    """{ params, team: t = {}, user: { id } } → [(params, params), (team, t), (user, id)]"""
    out = []
    for x in _split(p):
        k, sep, v = x.partition(":")
        k, v = k.split("=")[0].strip().lstrip("."), v.strip()
        if sep and v.startswith("{"):
            out += [(k, y) for y in _fields(v)]
        elif k:
            out.append((k, v.split("=")[0].strip() if sep else k))
    return out


def _split(t: str) -> list:
    """묶음을 가장 바깥 쉼표로 나눈다: [memo, body.id] → [memo, body.id]"""
    t = t.strip()
    t, out, d, at, q = t[1:-1] if t[:1] in "([{" and t[-1:] in ")]}" else t, [], 0, 0, ""
    for i, ch in enumerate(t):
        if q:
            q = "" if ch == q else q
        elif ch in "\"'`":
            q = ch
        elif ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
        elif ch == "," and not d:
            out.append(t[at:i].strip())
            at = i + 1
    return [x for x in out + [t[at:].strip()] if x]


def _pairs(t: str) -> list:
    """{ id: a.b, 'no' => $x } → [(id, a.b), (no, $x)]"""
    out = []
    for x in _split(t):
        k, sep, v = x.partition("=>") if "=>" in x and not x.startswith("(") else x.partition(":") if ":" in x else x.partition("=")
        out.append((k.strip().strip("\"'"), v.strip() if sep else k.strip()))
    return out


def _struct(t: str) -> list:
    """Go 에서 이름을 적어 만든 묶음의 칸들: db.GetPlotParams{ID: id, Holder: me} · &Input{…} → [(ID, id), (Holder, me)]. 맵이나 목록이면 빈 목록"""
    t = t.strip()
    i = t.find("{")
    if i <= 0 or t[-1] != "}" or closing(t, i) != len(t) - 1 or not t[:i].strip().lstrip("&").replace(".", "").replace("_", "").isalnum():
        return []
    return [(k, v) for k, v in _pairs(t[i:]) if k.isidentifier() and v]


def _named(a: dict, t: str) -> str:
    """이름을 붙여 넘긴 값은 이름과 함께: execute(sql, me=user.id) → {me: user.id}. 묶음을 통째로 넘긴 것(params={…})은 그대로"""
    return f"{{{a['name']}: {t}}}" if a.get("name") and t[:1] not in ("{", "[", "(") else t


def _asked_by(t: str, names, other: str | None = None) -> str:
    """이름을 적어 넘긴 값 가운데 이 이름들의 것만. 어느 값이 어느 이름인지 알 수 없으면 그대로(other 가 있으면 그것): {"t": text, "me": user.id} · Map.of("id", id, "me", me) · new MapSqlParameterSource("id", id)"""
    if t[:1] == "{":
        two = [] if "..." in t else _pairs(t)
    else:
        two, i = [], 0
        while (i := t.find('"', i)) >= 0 and (e := t.find('"', i + 1)) > 0:
            if t[e + 1:].lstrip()[:1] == ",":
                a = z = t.index(",", e) + 1
                while z < len(t) and t[z] not in ",)":
                    z = closing(t, z) + 1 if t[z] in "([{" else z + 1
                two.append((t[i + 1:e], t[a:z].strip()))
            i = e + 1
    two = [(k.lstrip(":@"), v) for k, v in two]
    return " , ".join(v for k, v in two if k in names) if any(k.isidentifier() for k, _v in two) else t if other is None else other


def _root(recv: str) -> str:
    """부르는 쪽의 맨 앞 이름: this.prisma.note → this.prisma, db.update(notes) → db"""
    t = recv.lstrip("$")
    t = "this." + t[5:] if t.startswith("self.") else t
    j = _word(t, 5) if t.startswith("this.") else _word(t, 0)
    return t[:j]


def _saves(c: dict) -> bool:
    """넘긴 값을 저장하는 부르기인가: jdbc.update(sql, me) · db.update(notes).set({ editedBy: me }). m.set("user", me) 는 담는 것이다"""
    nm = c["name"].rpartition(".")[2].lower()
    return nm in ("update", "insert", "write") or nm == "set" and ("(" in c["recv"] or any((x.get("text") or "").lstrip()[:1] in ("{", "[") for x in c["args"]))


def _put_in(fn: dict, t: str, line: int) -> tuple:
    """그 이름에 처음 담은 것과, 그 줄까지 더 넣은 것 [(줄, 값, 칸)]: filter = { _id: id }; filter.owner = me · values.push(x) · wanted.update({"owner": me})"""
    every = (fn.get("assigns") or {}) if t.isidentifier() else {}
    lst = [a for a in every.get(t) or () if not a.get("dead") and not a.get("late") and (a.get("line") or 0) <= line]
    put = [(a["line"], (a.get("text") or "").strip(), str(a.get("key") or "").strip("\"'")) for a in lst if a.get("acc")]
    put += [(a["line"], (a.get("text") or "").strip(), k[len(t):].strip(".[]\"'")) for k, rows in every.items() if k.startswith((t + ".", t + "[")) for a in rows if (a.get("line") or 0) <= line]
    return [a for a in lst if not a.get("acc")], put


def _literal(a: dict) -> bool:
    """그 자리에 적은 묶음을 담는 대입인가: wanted = {"pk": pk} · values = []"""
    t = (a.get("text") or "").lstrip()
    return not a.get("acc") and (t[:1] in ("{", "[") or t.startswith(("dict(", "list(", "array(")))


def _inside(t: str) -> str:
    """값을 담은 칸이 따로 있으면 그것만: { replacements: { id, me: user.id }, type: QueryTypes.UPDATE } → { id, me: user.id }"""
    return next((v for k, v in _pairs(t) if k in ("replacements", "bind", "params", "parameters")), t) if t[:1] == "{" else t


def _picked(a: dict) -> bool:
    """찾아 온 것을 담는 대입인가: note = notes.findById(id).orElseThrow(). data = request.get_json() 은 보낸 값이다"""
    t = (a.get("text") or "").removeprefix("await ")
    return not a.get("acc") and _root(t).removeprefix("this.") not in ("request", "req", "ctx", "context") and "(" in t and not t.startswith("new ") and t.partition("(")[0].rpartition(".")[2].rpartition(">")[2].lower().startswith(_PICK)
