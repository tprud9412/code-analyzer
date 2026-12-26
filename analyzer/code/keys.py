"""요청에 실려 온 번호(주문 번호, 회원 번호 …)가 자료를 고르는 조건까지 가는가, 그 조건에 로그인한 사람의 값이 같이 들어가는가

번호가 메서드 인자로 바로 오지 않고 요청 객체 안에 들어 있는 경우를 본다.
  @RequestBody OrderReq req → service.cancel(req) → mapper.cancel(r) → WHERE order_no = #{orderNo}
  const { orderId } = await req.json(), var req OrderReq; c.ShouldBindJSON(&req), params[:order][:id]
객체와 번호가 어느 인자로 넘어가는지 함수마다 따라가고(4단계), 자료를 부르는 자리에서 무엇이 조건으로 쓰였는지 본다.
같은 조건에 로그인 값이 함께 있으면(WHERE order_no = ? AND member_no = 로그인한 사람) 남의 것을 고를 수 없다.
"""
from __future__ import annotations

from . import sqlkeys
from .reqread import _word, asked, chains, closing, family, mask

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
_BOX = ("state", "locals", "Items", "attributes", "raw", "HttpContext", "request", "req", "context", "res")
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

    # ------------------------------------------------------------------ 바깥에서 부르는 것
    def of(self, fid: str, inputs: list, also: frozenset = frozenset()) -> tuple:
        """→ ([{name, path, where, line, how}] 자료를 고르는 데 쓰인 번호, [근거] 로그인 값과 함께 쓰인 자리, [(전체 이름, 어디에서)] 요청 객체에서 꺼내 쓴 값)"""
        fn, self.also = self.g.funcs[fid], also                # also: 번호 모양이 아니어도 볼 이름 (쿠키의 loggedInUser)
        self.fam, self.sock = family(fn.get("lang") or ""), self.socket_of(fn)
        self.told = {i["name"] for i in inputs if not i["whole"] and not i.get("who") and self.principal(i["name"])}      # 요청이 보낸 loginUser 는 로그인한 사람이 아니다
        objs, ids, mine = {}, {}, set()
        for i in inputs:
            nm = i["name"].rstrip("()")
            if i.get("who"):                                 # @RequestHeader("X-User-Id") Long userId
                mine.add(nm)
            elif i["whole"]:
                objs[nm] = _Obj(i["where"])
            elif i["id_like"]:
                ids[nm] = (nm, i["where"])
        from .conds import picks_of                          # conds → abuse → keys 로 되돌아오는 고리가 있어 여기서 부른다
        for nm, where in picks_of(self.la).of(fid).objs.items():                       # 풀거나 검사해서 담은 묶음: const dto = schema.parse(await req.json())
            if nm.isidentifier() and nm not in ids:
                objs.setdefault(nm, _Obj(where or "body"))
        self.now, self.at = objs, fn
        for p in self.given(fn):
            mine.add(p)
            objs.pop(p, None)
        self.found, self.scoped, self.seen, self.steps, self.reads, self.uses = {}, [], set(), 0, {}, {}
        self._walk(fn, objs, ids, mine, 0)
        return [v for v in self.found.values() if v], self.scoped, list(self.reads.items())

    def given(self, fn: dict, bag: bool = True) -> set:
        """로그인한 사람이 들어오는 인자: @AuthenticationPrincipal LoginUser user · Principal p · me = Depends(get_current_user) · 데코레이터나 리졸버가 채워 주는 것.
        bag: 세션도 넣는다. 세션은 그 사람의 값이 든 통이지 그 사람이 아니라서, 세션을 만진 것만으로는 누구인지 본 것이 아니다"""
        out = {_name(p) for _f, p in (self.g.entries.get(fn["id"]) or {}).get("filled_by") or []}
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
        text = self.la.names.fill(self.at, text) if self.at else text
        got = self._chains.get(text)
        if got is None:
            got = self._chains[text] = chains(text)
        return got

    def _me(self, text: str, mine: set) -> bool:
        """로그인한 사람의 값인가"""
        if self.principal(mask(text, self.told) if self.told else text) or "_SESSION[" in text or "ession" in text and in_session(text):
            return True
        if not self.also and ("eader" in text or "ookie" in text or "COOKIE" in text or "HTTP_" in text) and self._whom(text):
            return True
        if attached(text, self.fam, self.now) or self.sock and self.seated(text, self.sock):
            return True
        return bool(mine) and any(r in mine for r, _m, _i in self._read(text))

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
            if root in objs:
                if names:
                    labels.append((names[-1], ".".join(names), objs[root].where, at) if names[-1] not in objs[root].mine else ("", "", "나", at))
                else:
                    whole.append((root, objs[root]))
            elif root in ids and not mem:
                labels.append((*ids[root][:1], ids[root][0], ids[root][1], at))
            elif root in ids:
                continue
            else:
                path, where = asked(root, mem, fam)
                if path:
                    labels.append((path[-1], ".".join(path), where, at))
                elif where and mem and mem[-1][1] != "[":
                    whole.append((root, _Obj(where)))
                elif fam == "ruby" and root.endswith("_params") and not mem:
                    whole.append((root, _Obj("query/form")))
                elif fam == "ruby" and root.endswith("_params") and names:
                    labels.append((names[-1], ".".join(names), "query/form", at))
        return labels, whole

    @staticmethod
    def _plain(text: str) -> bool:
        """겉껍데기만 씌운 식인가 (다른 함수가 만든 값이 아니다)"""
        return all(r in _WRAP or not m or m[-1][1] != "()" for r, m, _i in chains(text)) and text.count("(") <= 4

    # ------------------------------------------------------------------ 함수 안에서 이름 바꾸기
    def _locals(self, fn: dict, fam: str, objs: dict, ids: dict, mine: set) -> None:
        flat = sorted(((a.get("line") or 0, v, a.get("text") or "", a) for v, lst in (fn.get("assigns") or {}).items() if v != "<return>" for a in lst), key=lambda x: (x[0], x[1]))
        for _ in range(2):
            for _line, v, t, a in flat:
                root, _dot, field = v.removeprefix("this.").partition(".")
                if not t or root in ids and not field:
                    continue
                if self._me(t, mine):
                    if field and root in objs:
                        objs[root].mine.add(field.rpartition(".")[2])          # req.memberNo = user.no
                    elif not field:
                        mine.add(v)
                    continue
                if field or v in objs:
                    continue
                labels, whole = self._parts(t, fam, objs, ids)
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
    def _walk(self, fn: dict, objs: dict, ids: dict, mine: set, depth: int) -> None:
        mark = (fn["id"], tuple(sorted(objs)), tuple(sorted(ids)), tuple(sorted(mine)))
        self.steps += 1
        if mark in self.seen or self.steps > 60:
            return
        self.seen.add(mark)
        fam, g = family(fn.get("lang") or ""), self.g
        objs, ids, mine = {k: _Obj(o.where, o.mine) for k, o in objs.items()}, dict(ids), set(mine)
        self.now, self.at = objs, fn
        self._locals(fn, fam, objs, ids, mine)
        for t in dict.fromkeys([a.get("text") or "" for lst in (fn.get("assigns") or {}).values() for a in lst] + [a.get("text") or "" for c in g._calls_by_caller.get(fn["id"], []) for a in c["args"]]):
            for _nm, path, where, _at in self._parts(t, fam, objs, ids)[0]:
                if path and where != "나":
                    self.reads.setdefault(path, where)
        by_call, data = g.fwd_by_call(fn["id"]), {id(d["call"]): d["op"] for d in self.la.data_calls(fn["id"])}
        self._used(fn, fam, objs, ids, data)
        for c in g._calls_by_caller.get(fn["id"], []):
            idx = self.la.call_idx.get(id(c))
            edges = [e for e in by_call.get(idx, ()) if e["type"] == "call" and e.get("confidence") != "low" and e["dst"] in g.funcs]
            if any(e.get("how") == "inline" for e in edges):                       # 콜백 안에서는 바깥 이름이 그대로 보인다
                if depth < DEPTH:
                    for e in edges:
                        self._walk(g.funcs[e["dst"]], objs, ids, mine, depth + 1)
                        self.now, self.at = objs, fn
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
                self._orm(fn, c, fam, objs, ids, mine, bool(inner))
            if sql or depth >= DEPTH:
                continue
            for t in inner[:4]:
                self._enter(fn, c, t, fam, objs, ids, mine, depth)
                self.now, self.at = objs, fn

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

    def _enter(self, fn: dict, c: dict, t: dict, fam: str, objs: dict, ids: dict, mine: set, depth: int) -> None:
        """부르는 함수의 인자를 받는 함수의 이름으로 바꿔 들어간다"""
        ps = t.get("params") or []
        o2, i2, m2 = {}, {}, set()
        for j, a in enumerate(c["args"]):
            p = next((x for x in ps if _name(x) == a.get("name")), None) if a.get("name") else ps[j] if j < len(ps) else None
            txt = a.get("text") or ""
            if not p or not txt or a.get("literal") and not a.get("idents"):
                continue
            if self._me(txt, mine) and not txt.lstrip().startswith("{"):
                m2.add(_name(p))
                continue
            labels, whole = self._parts(txt, fam, objs, ids)
            if txt.lstrip().startswith("{") and (labels or whole):                 # { orderId: body.orderId, userId: req.user.id }
                o2[_name(p)] = _Obj((labels or [("", "", whole[0][1].where if whole else "")])[0][2], {k for k, v in _pairs(txt) if self._me(v, mine)})
            elif whole and not labels and self._same_thing(txt, whole[0][0]):
                if p.lstrip().startswith("{"):                                     # cancel({ orderId, memo })
                    i2.update({n: (n, whole[0][1].where) for n in _fields(p) if self._key(n) and n not in whole[0][1].mine})
                    m2 |= {n for n in _fields(p) if n in whole[0][1].mine}
                else:
                    o2[_name(p)] = _Obj(whole[0][1].where, whole[0][1].mine)
            elif len([x for x in labels if x[0]]) == 1 and self._key(labels[0][0]) and self._plain(txt):
                i2[_name(p)] = (labels[0][0], labels[0][2])
        if o2 or i2:
            self._walk(t, o2, i2, m2, depth + 1)

    # ------------------------------------------------------------------ 자료를 고르는 자리
    def _hit(self, fn: dict, c: dict, picks: list, mine: bool, how: str) -> None:
        """picks: [(이름, 전체 이름, 어디에서)]. mine: 같은 조건에 로그인 값이 있다"""
        if not picks:
            return
        at = {"repo": fn["repo"], "file": fn["file"], "line": c["line"], "code": (c.get("code") or "")[:200]}
        if mine:
            self.scoped.append(at)
        for nm, path, where in picks:
            if nm and (not mine or self.found.get(path)):
                self.found.setdefault(path, {"name": nm, "path": path, "where": where, "how": how, **at})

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
                    picks.append((last, last, whole[0][1].where))
            elif len(labels) == 1 and (self._key(labels[0][0]) or keylike(col)):
                picks.append(labels[0][:3])
            field += 1
        self._hit(fn, c, picks, me, f"{stmt['id']} 구문의 WHERE ({stmt['file'].rpartition('/')[2]}:{stmt['line']})")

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
                        picks.append((nm, nm, whole[0][1].where))
                picks += [x[:3] for x in labels if self._key(x[0]) and (x[0] in names or any(k in names for k, v in _pairs(t) if x[0] in v))]
                me = me or self._me(t, mine)
        else:
            flat = [x for t in rest for x in (_split(t) if t.lstrip()[:1] in "[({" else [t])]
            before, total = _marks(sql[:at]), _marks(sql)
            if total and len(flat) >= total:
                flat = flat[len(flat) - total:][before:] if "$1" not in sql else flat
            for t in flat:
                me = me or self._me(t, mine)
                picks += [x[:3] for x in self._parts(t, fam, objs, ids)[0] if self._key(x[0])]
        for t, i in ((sql, at),):                            # "… where id = " + req.getId()
            labels, _w = self._parts(t, fam, objs, ids)
            picks += [x[:3] for x in labels if x[3] > i and self._key(x[0])]
            me = me or self._me(t[i:], mine) and bool(self._read(t[i:]))
        self._hit(fn, c, picks, me, "SQL 의 WHERE")

    @staticmethod
    def _picks(c: dict, fam: str) -> bool:
        """자료를 부르는 줄에 이어 적은 조건: db.query(Order).filter(Order.id == body.order_id)"""
        return c["name"] in ("filter", "filter_by", "where", "Where", "eq", "First", "Take", "Find", "find_by", "get_or_404", "get_object_or_404", "andWhere", "findOrFail", "firstWhere") and bool(c["args"])

    def _orm(self, fn: dict, c: dict, fam: str, objs: dict, ids: dict, mine: set, inner: bool) -> None:
        nm = c["name"].rpartition(".")[2].lower()
        if inner or nm.startswith(_NEW) and not nm.startswith(("getset", "setwhere")) or not nm.startswith(_PICK):
            return
        picks, me = [], self._me(c["recv"] or "", mine)      # current_user.orders.find(…)
        for a in c["args"][:1] if nm in ("updateone", "updatemany", "replaceone", "findoneandupdate", "findoneandreplace", "findbyidandupdate") else c["args"]:
            t = a.get("text") or ""
            if t.lstrip().startswith("{") and (k := t.find("where")) >= 0:
                t = t[k:t.find("}", k) + 1]                  # { where: { id: dto.id }, data: {…} } 는 where 안만
            elif t.lstrip().startswith(("{", "[")) and nm.startswith(("update", "patch", "modify")) and not (
                    len(c["args"]) > 1 and a is c["args"][0 if fam != "php" else -1] and not any("where:" in (x.get("text") or "") for x in c["args"])):
                continue                                     # 몽고의 updateOne({ _id: id }, { … }) 는 앞이 조건이고, PHP 의 update("orders", […], ["id" => $id]) 는 뒤가 조건이다
            labels, _whole = self._parts(t, fam, objs, ids)
            me = me or self._me(t, mine) or any(x[2] == "나" for x in labels)            # userId: args.userId — 부르는 쪽이 로그인한 사람의 번호를 담아 넘겼다
            picks += [x[:3] for x in labels if self._key(x[0])]
        # 같은 줄에 이어 적은 다른 조건: .eq("id", id).eq("member_id", user.id)
        self._hit(fn, c, picks, me or bool(picks) and self._me(self._chain_text(fn, c), mine), f"{c['name']}() 의 조건")

    def _chain_text(self, fn: dict, c: dict) -> str:
        """이 호출이 든 문장 전체"""
        for lst in (fn.get("assigns") or {}).values():
            for a in lst:
                t = a.get("text") or ""
                if c["name"] + "(" in t and any((x.get("text") or "\0") in t for x in c["args"][:1]):
                    return t
        return c.get("code") or ""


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
