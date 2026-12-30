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
from .reqread import _word, asked, chains, closing, family, mask, uncast

DEPTH = 4
_LAST = {"id", "ids", "no", "nos", "seq", "idx", "uuid", "guid", "num", "sn", "srl", "pk"}
_THING = {"coupon", "voucher", "invite", "invitation", "order", "share", "reservation", "booking", "ticket", "gift", "promo", "member", "user", "customer", "account", "contract", "invoice", "payment"}
_JOIN = {"u", "p", "o", "b", "c", "m", "g", "post", "board", "item", "product", "goods", "doc", "document", "file", "cart", "addr", "address", "card", "review", "comment", "article", "notice", "group", "team", "project", "task", "emp", "employee",
         "cust", "mbr", "usr", "acct", "ord", "rsv", "question", "answer", "inquiry", "qna", "point", "event", "store", "shop"}
_NOT = {"page", "phone", "tel", "mobile", "fax", "zip", "postal", "row", "line", "start", "end", "max", "min", "size", "limit", "offset", "version", "build", "lang", "locale", "country", "currency", "request", "trace", "correlation",
        "msg", "message", "rec", "total", "rows", "per", "first", "last", "prev", "next", "cur", "current", "block", "biz", "business", "company", "corp", "device", "session", "csrf", "captcha", "client"}
_NEW = ("save", "insert", "add", "create", "persist", "merge", "push", "put", "set", "append", "bulk", "publish", "send", "emit", "log", "print", "write", "store", "register", "index", "cache")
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
        if not ch.isalnum() or ch.isupper() and cur and (cur[-1].islower() or name[i + 1:i + 2].islower()):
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


def attached(text: str, fam: str, sent=()) -> bool:
    """앞의 코드가 요청이나 보관함에 실어 둔 로그인한 사람인가: req.userId, request.getAttribute("memberNo"), SecurityUtil.getCurrentMemberId().
    sent: 이름은 request 지만 손님이 보낸 값을 담는 객체 (OrderRequest request)"""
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
    """요청이 채운 객체. mine: 서버가 로그인한 사람의 값으로 덮어쓴 필드"""
    __slots__ = ("where", "mine", "deep")

    def __init__(self, where: str, mine=(), deep: str = ""):
        self.where, self.mine, self.deep = where, set(mine), deep


class Keys:
    def __init__(self, la, principal):
        self.la, self.g, self.principal = la, la.g, principal
        self._chains: dict = {}
        self.also, self.told, self.fam, self.now, self.at = frozenset(), set(), "", {}, None         # at: 지금 읽는 함수
        self.sock = frozenset()                              # 웹소켓: 연결 하나를 가리키는 이름
        self.pairs, self.carry = {}, set()                   # 번호와 로그인 값을 함께 담은 묶음 · { params } 를 담은 인자
        self.sent, self.fake, self.kept, self.passed, self.asks, self._looks = {}, {}, set(), set(), set(), {}          # 이름만 주인 확인인 줄 (whose). asks: 본문을 모르는 확인 함수에 넘긴 이름
        self.front = {}                                      # 앞에서 채우거나 확인한 요청의 칸 → (로그인한 사람의 것인가, 어디에서)
        self.onpath, self.done, self.ajar, self.eyes = frozenset(), [], {}, {}         # 주소에 든 이름 · 번호만으로 고친 자리 · 견주어도 지나갈 길이 남은 줄 · 함수마다 읽던 눈

    # ------------------------------------------------------------------ 바깥에서 부르는 것
    def of(self, fid: str, inputs: list, also: frozenset = frozenset(), front: dict | None = None) -> tuple:
        """→ ([{name, path, where, line, how}] 자료를 고르는 데 쓰인 번호, [근거] 로그인 값과 함께 쓰인 자리, [(전체 이름, 어디에서)] 요청 객체에서 꺼내 쓴 값)"""
        fn, self.also = self.g.funcs[fid], also                # also: 번호 모양이 아니어도 볼 이름 (쿠키의 loggedInUser)
        self.fam, self.sock = family(fn.get("lang") or ""), self.socket_of(fn)
        self.front = {nm: x[:2] for nm, x in (front or {}).items()}
        self.told = {i["name"] for i in inputs if not i["whole"] and not i.get("who") and self.principal(i["name"])}      # 요청이 보낸 loginUser 는 로그인한 사람이 아니다
        self.onpath, self.done, self.ajar, self.eyes = frozenset(i["name"] for i in inputs if i["where"] == "path"), [], {}, {}
        objs, ids, mine = {}, {}, set()
        for i in inputs:
            nm = i["name"].rstrip("()")
            if i.get("who"):                                 # @RequestHeader("X-User-Id") Long userId
                mine.add(nm)
            elif i["whole"]:
                objs[nm] = _Obj(i["where"], self._fronted(i["where"]))
            elif i["id_like"]:
                ids[nm] = (self._named(nm, i["where"]), i["where"])
        from .conds import picks_of                          # conds → abuse → keys 로 되돌아오는 고리가 있어 여기서 부른다
        for nm, where in picks_of(self.la).of(fid).objs.items():                       # 풀거나 검사해서 담은 묶음: const dto = schema.parse(await req.json())
            if nm.isidentifier() and nm not in ids:
                objs.setdefault(nm, _Obj(where or "body", self._fronted(where or "body")))
        self.now, self.at, self.carry = objs, fn, {_name(p) for p in fn.get("params") or () if _name(p) in _CARRY[:1]} if self.fam == "js" and inputs else set()
        mine |= {i["name"] for i in inputs if i.get("held")}                           # 앞에 선 가드가 로그인한 사람과 함께 확인한 번호
        mine |= {r + nm for nm, (me, _at) in self.front.items() if me and nm[0] == "." for r in ("req", "request")}
        for p in self.given(fn):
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
        self.found, self.scoped, self.seen, self.steps, self.reads, self.uses, self.pairs, self.links, self.hits, self.blank = {}, [], set(), 0, {}, {}, {}, [], set(), []
        from .whose import sent
        self.sent, self.fake, self.kept, self.passed, self.asks = sent(fn, inputs, self.front), {}, set(), set(), set()
        self._walk(fn, objs, ids, mine, 0)
        return [v for v in self.found.values() if v], self.scoped, list(self.reads.items())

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
        self.ajar.setdefault((x["file"], x["line"]), {k: x[k] for k in ("repo", "file", "line", "code")} | {"why": why, "end": max(end, x["line"])})

    def _till(self, fn: dict, c: dict) -> int:
        """이 부르기가 끝나는 줄"""
        from .conds import picks_of                          # conds → abuse → keys
        b, last = picks_of(self.la).reader.of(fn), c["name"].rpartition(".")[2]
        return max((x.node.end_point[0] + 1 for x in b.calls if x.line == c["line"] and x.name.rpartition(".")[2] == last), default=0) if b is not None else 0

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
        out |= self._joined(fn)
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
        return keylike(name) or name in self.also

    def _const(self, fn: dict, v: str) -> str:
        """상수에 적어 둔 SQL: SQL_BY_ID, Queries.BY_ID"""
        own, _dot, last = v.rpartition(".")
        if not last.isidentifier() or not last[:1].isupper() or own and not own.isidentifier():
            return ""
        g = self.g
        got = (str((c.get("consts") or {}).get(last) or "") for c in (g.classes.get((fn["repo"], own)) or [] if own and own not in ("this", "self") else g.resolver.own_class(fn)))
        return next((s for s in got if self.la._sql_op(s)), "")

    # ------------------------------------------------------------------ 식 읽기
    def _read(self, text: str) -> list:
        text = uncast(self.la.names.fill(self.at, text) if self.at else text)
        got = self._chains.get(text)
        if got is None:
            got = self._chains[text] = [x for x in chains(text) if x[1] or not _label(text, x[2], x[2] + len(x[0]))]
        return got

    def _me(self, text: str, mine: set) -> bool:
        """로그인한 사람의 값인가"""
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
            elif root in objs:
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
                    labels.append((path[-1], ".".join(path), where, at) if not self.front or path[-1] not in self._fronted(where) else ("", "", "나", at))
                elif where and mem and mem[-1][1] != "[":
                    whole.append((root, _Obj(where, self._fronted(where))))
                elif fam == "ruby" and root.endswith("_params") and not mem:
                    whole.append((root, _Obj("query/form")))
                elif fam == "ruby" and root.endswith("_params") and names:
                    labels.append((names[-1], ".".join(names), "query/form", at))
        return [(self._named(x[0], x[2]), *x[1:]) for x in labels] if self.onpath else labels, whole

    @staticmethod
    def _plain(text: str) -> bool:
        """겉껍데기만 씌운 식인가 (다른 함수가 만든 값이 아니다). findOrder(body.orderId) 는 번호가 아니라 찾아 온 것이다"""
        text = uncast(text)
        return all(r in _WRAP and not (r in ("this", "self") and m and m[-1][1] == "()") or not m and not (r.lower().startswith(_FETCH) and text[i + len(r):i + len(r) + 1] == "(") or m and m[-1][1] != "()" and " " not in m[-1][0] for r, m, i in chains(text)) and text.count("(") <= 4          # pool.query("SELECT … ", [id]) 의 글은 칸의 이름이 아니다

    # ------------------------------------------------------------------ 함수 안에서 이름 바꾸기
    def _locals(self, fn: dict, fam: str, objs: dict, ids: dict, mine: set) -> None:
        flat = [(a.get("line") or 0, v, a.get("text") or "", a) for v, lst in (fn.get("assigns") or {}).items() if v != "<return>" for a in lst]
        flat += [(c["line"], f"request.{k}", v, {}) for c in self.g._calls_by_caller.get(fn["id"], ()) if fam == "php" and c["name"] in ("merge", "replace", "add") and (c["recv"] or "").lstrip("$").startswith("request") and c["args"] for k, v in _pairs(c["args"][0].get("text") or "")]
        flat.sort(key=lambda x: (x[0], x[1]))
        for _ in range(2):
            for _line, v, t, a in flat:
                root, _dot, field = v.removeprefix("this.").partition(".")
                if not t or root in ids and not field:
                    continue
                part = a.get("part") or ""                   # const { user } = req
                if self._me(f"{t}.{part}" if part.isidentifier() and (t[-1].isalnum() or t[-1] in "_$" or t.endswith(("getRequest()", "getContext()"))) else t, mine):
                    if field and root in objs:
                        objs[root].mine.add(field.rpartition(".")[2])          # req.memberNo = user.no
                    elif field and (put := slot(v, fam))[0]:
                        self.front[put[0]] = (True, put[1])                    # req.body.userId = req.user.id
                    elif not field:
                        mine.add(v)
                        if t.lstrip().startswith("{") and (two := [x[:3] for x in self._parts(t, fam, objs, ids)[0] if self._key(x[0])]):
                            self.pairs[(self.at["id"], v)] = two               # const where = { id, ownerId: user.id }
                    continue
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
        objs, ids, mine = {k: _Obj(o.where, o.mine) for k, o in objs.items()}, dict(ids), set(mine)
        view, ps = View(self, fn, objs, mine, up, call), [_name(p) for p in fn.get("params") or ()]
        view.told = view.renamed(ps) if call is not None else set(self.told)
        mark = (fn["id"], tuple(sorted(objs)), tuple(sorted(ids)), tuple(sorted(mine)), tuple(sorted(rec)), view.sees(ps))
        self.steps += 1
        if mark in self.seen or self.steps > 60:
            self.passed.update((fn["id"],) if mark not in self.seen else ())
            return
        self.seen.add(mark)
        self.eyes[fn["id"]] = view
        self._back(view)
        self._locals(fn, fam, objs, ids, mine)
        view.vals.clear()
        view.told |= view.renamed((*ids, *objs))
        for t in dict.fromkeys([a.get("text") or "" for lst in (fn.get("assigns") or {}).values() for a in lst] + [a.get("text") or "" for c in g._calls_by_caller.get(fn["id"], []) for a in c["args"]]):
            for _nm, path, where, _at in self._parts(t, fam, objs, ids)[0]:
                if path and where != "나":
                    self.reads.setdefault(path, where)
        by_call, data = g.fwd_by_call(fn["id"]), {id(d["call"]): d["op"] for d in self.la.data_calls(fn["id"])}
        self._used(fn, fam, objs, ids, data)
        rec, n = self._looked_up(fn, fam, objs, ids, mine, rec), len(self.scoped)
        self._compared(fn, ids, mine, rec)
        for s in self.scoped[n:]:
            if got := view.ajar(s["line"]):
                self.open(s, *got)
                self.scoped.remove(s)
        view.weigh()
        for c in g._calls_by_caller.get(fn["id"], []):
            idx = self.la.nos.of(c)
            edges = [e for e in by_call.get(idx, ()) if e["type"] == "call" and e.get("confidence") != "low" and e["dst"] in g.funcs]
            if any(e.get("how") == "inline" for e in edges):                       # 콜백 안에서는 바깥 이름이 그대로 보인다
                if depth < DEPTH:
                    for e in edges:
                        self._walk(g.funcs[e["dst"]], objs, ids, mine, depth + 1, rec, view)
                        self._back(view)
                continue
            stmt = g.statement(fn["id"], idx)
            if stmt:
                self._mapper(fn, c, stmt, next((g.funcs[e["dst"]] for e in edges), None), fam, objs, ids, mine)
                continue
            inner = [g.funcs[e["dst"]] for e in edges if g.funcs[e["dst"]].get("has_body", True) and g.funcs[e["dst"]].get("kind") not in ("mybatis", "procedure")]
            sql = self._sql(fn, c)
            if sql:
                self._statement(fn, c, sql, fam, objs, ids, mine)
            elif id(c) in data or self._picks(c, fam):
                self._orm(fn, c, fam, objs, ids, mine, bool(inner), rec)
            go = inner[:4] if not sql and depth < DEPTH else []
            self.passed.update(t["id"] for t in inner[len(go):])
            if not go and not sql and id(c) not in data and _ASKED.intersection(_words(f"{c['recv'] or ''}.{c['name']}")):          # policy.authorize(user, dto.userId)
                self.asks |= {x[0] for a in c["args"] for x in self._parts(a.get("text") or "", fam, objs, ids)[0]}
            for t in go:
                self._enter(fn, c, t, fam, objs, ids, mine, depth, rec, view)
                self._back(view)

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
        return {n for r, m, _i in self._read(text) for n in (rec.get(r) or ((ids[r][0],) if ids and r in ids and not m else ()))}

    def _looked_up(self, fn: dict, fam: str, objs: dict, ids: dict, mine: set, rec: dict) -> dict:
        """요청이 보낸 번호로 찾은 것을 담은 이름: const app = await findApp(input.appId); const project = app.project"""
        got = dict(rec)
        rows = [(v, a.get("text") or "") for v, lst in (fn.get("assigns") or {}).items() if v.isidentifier() and v not in mine and v not in ids and v not in objs and v not in rec for a in lst]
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

    def _compared(self, fn: dict, ids: dict, mine: set, rec: dict) -> None:
        """번호로 찾은 것을 로그인한 사람의 값과 견주어 돌려보내는가: if (app.orgId !== ctx.session.orgId) throw …"""
        from .blanks import twins                            # blanks → stores → conds → abuse → keys
        for a, b, no, line in self.la.handed.compares(fn):
            same = twins(a, b)
            if not (rec or ids or same):
                continue
            x, y, me, my = self._from(a, rec, ids), self._from(b, rec, ids), self._me(a, mine), self._me(b, mine)
            if same and me != my and fn.get("lang") != "go" and "quals(" not in line and (at := self.la.blanks.open(fn, same, int(bool(my)), no)):          # 소속이 없는 사람끼리는 같다고 나온다
                self.blank.append({"repo": fn["repo"], "file": fn["file"], "line": no, "code": line[:200], **at})
            if me != my and (y if me else x):
                self.scoped.append({"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": no, "code": line[:200], "ids": y if me else x})
            elif x and y and x != y:                         # if (link.projectId !== projectId) throw …
                self.links.append((frozenset(x | y), fn["id"], no))

    def _enter(self, fn: dict, c: dict, t: dict, fam: str, objs: dict, ids: dict, mine: set, depth: int, rec: dict, view) -> None:
        """부르는 함수의 인자를 받는 함수의 이름으로 바꿔 들어간다"""
        ps = t.get("params") or []
        o2, i2, m2, r2 = {}, {}, set(), {}
        for j, a in enumerate(c["args"]):
            p = next((x for x in ps if _name(x) == a.get("name")), None) if a.get("name") else ps[j] if j < len(ps) else None
            txt = a.get("text") or ""
            if not p or not txt or a.get("literal") and not a.get("idents"):
                continue
            if self._me(txt, mine) and not txt.lstrip().startswith("{"):
                m2.add(_name(p))
                continue
            labels, whole = self._parts(txt, fam, objs, ids)
            if rec and (of := self._from(txt, rec)):
                put = dict(_pairs(txt)) if txt.lstrip().startswith("{") else {}
                r2.update({nm: x for k, nm in taken(p) if (x := self._from(put.get(k, ""), rec) if put else of)} if p.lstrip().startswith("{") else {_name(p): of})
            if txt.isidentifier() and not p.lstrip().startswith("{"):              # 일부 칸만 로그인한 사람의 것인 묶음: ctx.team
                m2 |= {f"{_name(p)}.{x.partition('.')[2]}" for x in mine if x.startswith(txt + ".")}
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
        if o2 or i2 or r2 and m2:
            self._walk(t, o2, i2, m2, depth + 1, r2, view, c)
        else:
            self.passed.add(t["id"])                         # 로그인한 사람의 값만 넘기거나 무엇을 넘기는지 모른다: 그 안의 확인은 그대로 둔다

    # ------------------------------------------------------------------ 자료를 고르는 자리
    def _hit(self, fn: dict, c: dict, picks: list, mine: bool, how: str, of=(), what: str = "", op: str = "") -> None:
        """picks: [(이름, 전체 이름, 어디에서)]. mine: 같은 조건에 로그인 값이 있다. of: 같은 조건에 든, 다른 번호로 찾은 것의 번호들. what · op: 어떤 자료를 읽는가 쓰는가"""
        if not picks and not (mine and of):
            return
        at = {"repo": fn["repo"], "file": fn["file"], "fid": fn["id"], "line": c["line"], "code": (c.get("code") or "")[:200], "what": what or thing(c["recv"] or "", c["name"], c["args"]), "op": op or does(c["name"])}
        all_ = {x[0] for x in picks if x[0]} | set(of)
        if mine:
            self.scoped.append({**at, "ids": all_})
        elif len(all_) > 1:
            self.links.append((frozenset(all_), fn["id"], c["line"]))
        if at["what"] and not mine:
            self.hits.update((at["what"], at["op"], nm) for nm, _p, _w in picks if nm)
        for nm, path, where in picks:
            k, row = nm if "@" in nm else path, {"name": nm.partition("@")[0], "key": nm, "path": path, "where": where, "how": how, **at}
            if nm and at["op"] == "write" and not mine:
                self.done.append((nm, row))
            if nm and (not mine or self.found.get(k)):
                self.found.setdefault(k, row)

    def _mapper(self, fn: dict, c: dict, stmt: dict, face: dict | None, fam: str, objs: dict, ids: dict, mine: set) -> None:
        """매퍼 호출: WHERE 에 적힌 이름마다 어느 인자(또는 그 안의 필드)인지 찾는다"""
        args = c["args"][1:] if (c["args"] or [{}])[0].get("literal") and not face else c["args"]
        ps = [_name(p) for p in (face or {}).get("params") or []]
        named = {}
        for i, an in enumerate((face or {}).get("param_annos") or []):
            if i < len(ps):
                named[ps[i]] = i
        picks, me, field = [], False, 0
        for col, nm in stmt["keys"]:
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
                elif self._key(last) or keylike(col):
                    picks.append((self._named(last, whole[0][1].where), last, whole[0][1].where))
            elif len(labels) == 1 and (self._key(labels[0][0]) or keylike(col)):
                picks.append(labels[0][:3])
            field += 1
        self._hit(fn, c, picks, me, f"{stmt['id']} 구문의 WHERE ({stmt['file'].rpartition('/')[2]}:{stmt['line']})", what=thing(stmt["ns"], "", []), op="read" if stmt.get("tag") == "select" else "write")

    def _sql(self, fn: dict, c: dict) -> str:
        """이 호출이 실행하는 SQL 의 글 (변수에 담긴 것은 그 값)"""
        for a in c["args"][:3]:
            t = (a.get("text") or "").strip()
            if self.la._sql_op(t):
                return t
            v = t.lstrip("$")
            for x in (fn.get("assigns") or {}).get(v) or [] if v.isidentifier() else ():
                if self.la._sql_op(x.get("text") or ""):
                    return x["text"]
            if s := self._const(fn, v):
                return s
        return ""

    def _statement(self, fn: dict, c: dict, sql: str, fam: str, objs: dict, ids: dict, mine: set) -> None:
        """코드에 적힌 SQL: 이름을 적은 값과 물음표의 차례로 WHERE 에 들어가는 인자를 고른다"""
        at = sqlkeys.where_at(sql)
        if at < 0:
            return
        picks, me = [], False
        rest = [t[t.index("{"):] if t.startswith("new ") and "{" in t else t for a in c["args"] if (t := (a.get("text") or "").strip().lstrip("$")) and not self.la._sql_op(t) and
                not any(w in t for w in ("->", "=>", "function", "func(")) and self._const(fn, t) != sql]
        names = [nm.rpartition(".")[2] for _c, nm in sqlkeys.keys(sql)]
        if names:                                            # WHERE id = @OrderId, req
            for t in rest:
                labels, whole = self._parts(t, fam, objs, ids)
                for nm in names if whole else ():
                    if nm in whole[0][1].mine or nm[:1].lower() + nm[1:] in whole[0][1].mine:
                        me = True
                    elif keylike(nm):
                        picks.append((self._named(nm, whole[0][1].where), nm, whole[0][1].where))
                picks += [x[:3] for x in labels if self._key(x[0]) and (x[0] in names or any(k in names for k, v in _pairs(t) if x[0] in v))]
                me = me or self._me(t, mine)
            put = {k: v for t in rest if t[:1] == "{" for k, v in _pairs(t)}                  # {"id": memo_id, "me": current_user.id}
            sides = [self._side(" , ".join(put.get(n, n) for _c, _op, n in sqlkeys.names(x)), fam, objs, ids, mine) for x in _split_or(sql[at:])] if me and put else []
        else:
            flat = [x for t in rest for x in (_split(t) if t.lstrip()[:1] in "[({" else [t])]
            before, total = _marks(sql[:at]), _marks(sql)
            if total and len(flat) >= total:
                flat = flat[len(flat) - total:][before:] if "$1" not in sql else flat
            arms, sides = [i for i, x in enumerate(_split_or(sql[at:])) for _ in range(_marks(x))], {}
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
        if me and _either(sides):                            # WHERE id = ? OR owner_id = ?
            me = False
            self.open({"repo": fn["repo"], "file": fn["file"], "line": c["line"], "code": (c.get("code") or "")[:200]}, _OR, self._till(fn, c))
        self._hit(fn, c, picks, me, "SQL 의 WHERE", what=table(sql), op=self.la._sql_op(sql) or "read")

    @staticmethod
    def _picks(c: dict, fam: str) -> bool:
        """자료를 부르는 줄에 이어 적은 조건: db.query(Order).filter(Order.id == body.order_id)"""
        return c["name"] in ("filter", "filter_by", "where", "Where", "eq", "First", "Take", "Find", "find_by", "get_or_404", "get_object_or_404", "andWhere", "findOrFail", "firstWhere") and bool(c["args"])

    def _orm(self, fn: dict, c: dict, fam: str, objs: dict, ids: dict, mine: set, inner: bool, rec: dict) -> None:
        nm = c["name"].rpartition(".")[2].lower()
        if inner or nm.startswith(_NEW) and not nm.startswith(("getset", "setwhere")) or not nm.startswith(_PICK):
            return
        picks, me, of, loose = [], self._me(c["recv"] or "", mine), set(), False        # current_user.orders.find(…)
        for a in c["args"][:1] if nm in ("updateone", "updatemany", "replaceone", "findoneandupdate", "findoneandreplace", "findbyidandupdate") else c["args"]:
            t = a.get("text") or ""
            if t.lstrip().startswith("{") and "where" in t:
                t, *more = _wheres(t) or [t]                 # { where: { id: dto.id }, data: {…} } 는 where 안만
                me = me or any(self._me(x, mine) for x in more)                        # include: { members: { where: { userId: user.id } } }
            elif t.lstrip().startswith(("{", "[")) and nm.startswith(("update", "patch", "modify")) and not (
                    len(c["args"]) > 1 and a is c["args"][0 if fam != "php" else -1] and not any("where:" in (x.get("text") or "") for x in c["args"])):
                continue                                     # 몽고의 updateOne({ _id: id }, { … }) 는 앞이 조건이고, PHP 의 update("orders", […], ["id" => $id]) 는 뒤가 조건이다
            labels, _whole = self._parts(t, fam, objs, ids)
            own = self._me(t, mine) or any(x[2] == "나" for x in labels)                 # userId: args.userId — 부르는 쪽이 로그인한 사람의 번호를 담아 넘겼다
            if own and self._open(t, fam, objs, ids, mine):
                own, loose = False, True
            me = me or own
            picks += [x[:3] for x in labels if self._key(x[0])]
            picks += [x for r, m, _i in self._read(t) if not m for x in self.pairs.get((fn["id"], r)) or ()] if self.pairs else []
            of |= self._from(t, rec) if rec else set()       # members.find({ where: { teamId: doc.teamId, userId: user.id } })
        if picks and not me and not loose and self._me(line := self._chain_text(fn, c), mine):          # 같은 줄에 이어 적은 다른 조건: .eq("id", id).eq("member_id", user.id)
            loose = _either([self._side(x, fam, objs, ids, mine) for x in _split_or(line, chain=True)])
            me = not loose
        if loose and not me:
            self.open({"repo": fn["repo"], "file": fn["file"], "line": c["line"], "code": (c.get("code") or "")[:200]}, _OR, self._till(fn, c))
        self._hit(fn, c, picks, me, f"{c['name']}() 의 조건", of)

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

    def _chain_text(self, fn: dict, c: dict) -> str:
        """이 호출이 든 문장 전체. 담는 이름은 뗀다: const user = await prisma.user.findFirst({ where: { id } })"""
        for lst in (fn.get("assigns") or {}).values():
            for a in lst:
                t = a.get("text") or ""
                if c["name"] + "(" in t and any((x.get("text") or "\0") in t for x in c["args"][:1]):
                    return _right(t)
        return _right(c.get("code") or "")


_TX = ("transaction", "atomic", "rollback", "session.commit", "unitofwork")
_OR = "조건이 '또는' 으로 이어져 있어서 보낸 번호만 맞아도 찾는다"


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


def _marks(sql: str) -> int:
    """자리만 적은 값(?, %s, $1)의 수"""
    return sql.count("?") + sql.count("%s") or sum(sql.count(f"${i}") for i in range(1, 10))
