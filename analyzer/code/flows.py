"""여러 요청으로 이어지는 처리와, 세션이 아닌 값에 기대는 처리를 찾는다 (features.py 의 step · trust 종류).

판정하지 않는다. "앞 단계를 했는지 · 같은 사람의 거래인지 · 누가 넣은 헤더인지" 를 AI 나 사람이 확인할 자리만 모은다.

  step   로그인을 끝내는(세션·토큰을 내주는) 함수, 결제·주문을 끝내는 함수, 요청으로 받은 거래번호·코드로 앞 단계를 이어받는 함수
  trust  요청 헤더(또는 클라이언트가 보낸 상태값)로 사용자·권한·거래·접속 위치를 정하는 함수

앞뒤 단계 잇기(partners): 같은 이름의 세션·캐시 키를 넣는 함수 ↔ 꺼내는 함수, saveX/createX ↔ getX/consumeX 를 부르는 함수.
정규식을 쓰지 않는다 (낱말 집합과 문자열 검사만).
"""
from __future__ import annotations

from .abuse import words_of

LOGIN_DONE = "로그인을 끝낸다 (세션·토큰을 내준다)"
PAY_DONE = "결제·주문을 끝낸다"
RESUME = "요청으로 받은 거래번호·코드로 앞 단계를 이어받는다"
STATE_USE = "앞 단계가 남긴 상태를 읽어 이어간다"
HDR_ID = "요청 헤더로 사용자·권한을 정한다"
HDR_TX = "요청 헤더로 거래·요청을 잇는다"
HDR_NET = "요청 헤더로 접속 위치·원래 주소를 정한다"
LOCAL_IP = "접속 주소가 이 서버면 믿는다 (프록시 뒤에서는 모두 이 서버로 보일 수 있다)"
MFA_STEP = "2단계 인증을 확인하거나 설정을 바꾼다"
CLIENT_FLAG = "클라이언트가 보낸 상태값으로 갈라진다"

MFA = ("2fa", "mfa", "totp", "otp", "twofactor", "two_factor", "two-factor", "webauthn", "passkey", "secondfactor", "multifactor")

ISSUE_VERB = frozenset(("create", "issue", "generate", "new", "make", "sign", "set", "start", "add", "mint", "grant", "store", "write", "save", "build",
                        "establish", "open", "encode", "register", "assign", "put", "init", "regenerate", "gen"))
SESSION_NOUN = frozenset(("session", "sessions", "accesstoken", "jwt", "sessiontoken", "authtoken", "refreshtoken", "sessioncookie", "authcookie", "logintoken",
                          "usertoken", "logincookie", "sessionid", "bearertoken", "jwttoken", "usersession", "apitoken", "tokenpair", "authsession"))
DB_RECV = frozenset(("db", "engine", "orm", "sql", "database", "xorm", "mongo", "sessionmaker", "requests", "aiohttp", "boto3", "x", "driver", "neo4j", "client"))
LOGIN_CALL = frozenset(("login", "loginuser", "userlogin", "dologin", "loginusingid", "signin", "signinuser", "logininuser", "setcurrentuser", "loginwithuser",
                        "handlesignin", "completelogin", "finishlogin", "loginas", "authenticateuser", "setloggedin", "loginbyid", "autologin"))
LOGIN_NOT = frozenset(("url", "page", "form", "redirect", "is", "has", "show", "render", "log", "history", "last", "count", "attempt", "failed", "fail", "failure",
                       "logout", "event", "path", "route", "link", "button", "config", "settings", "required", "require", "error", "audit", "delete", "remove",
                       "get", "find", "close", "clear", "destroy", "revoke", "test", "mock", "table", "timeout", "expiry", "name", "option", "options", "check", "context", "cron", "cleanup", "validate", "verify"))
USER_KEYS = frozenset(("user", "userid", "uid", "username", "member", "memberid", "loginid", "account", "accountid", "admin", "adminid", "authuser", "loginuser",
                       "loggedin", "isloggedin", "loginmember", "currentuser", "authenticated"))

PAY = frozenset(("payment", "payments", "paypal", "stripe", "mollie", "order", "orders", "checkout", "refund", "invoice", "ipn", "wallet", "purchase", "basket",
                 "cart", "billing", "transaction", "tosspayments", "kakaopay", "naverpay", "iamport", "portone", "inicis", "topup", "deposit"))
PAY_ACT = frozenset(("complete", "completed", "confirm", "capture", "webhook", "notify", "notification", "callback", "ipn", "return", "success", "approve",
                     "finish", "finalize", "process", "place", "paid", "pay", "settle", "handle", "verify", "thankyou", "charge", "fulfill", "store", "submit"))
PAY_CALL = frozenset(("complete", "capture", "confirm", "approve", "apply", "pay", "paid", "charge", "transition", "setstatus", "updatestatus", "setpaid", "save",
                      "update", "markaspaid", "addbalance", "flush", "finalize", "setstate", "settle", "place", "credit", "store", "generate", "fund", "refund"))

HANDLE = frozenset(("transactionid", "trxid", "txid", "txnid", "trid", "tranid", "orderid", "orderno", "ordernumber", "ordertoken", "paymentid", "paymentkey",
                    "paymentintent", "paymentintentid", "merchantuid", "impuid", "state", "nonce", "challenge", "challengeid", "challengetoken", "flowid", "flowtoken",
                    "step", "stepid", "ticket", "mfatoken", "verificationid", "verificationtoken", "requesttoken", "logintoken", "temptoken", "tmptoken", "sessionid",
                    "authrequestid", "authrequest", "interactionid", "devicecode", "usercode", "resetcode", "resettoken", "confirmationtoken", "confirmtoken",
                    "invitetoken", "invitationtoken", "magiclink", "preauthtoken", "otptoken", "requestid", "receiptid", "certno", "authno", "txseq", "bizno",
                    "correlationid", "idempotencykey", "securesessionid", "verifytoken", "twofactortoken", "captchaid", "checkouttoken", "carttoken"))
LOOSE_HANDLE = frozenset(("token", "code", "id", "key", "uid", "tid", "reference", "ref"))
STEP_NAME = frozenset(("callback", "confirm", "complete", "finish", "verify", "reset", "activate", "capture", "notify", "webhook", "ipn", "approve", "accept",
                       "exchange", "checkout", "pay", "finalize", "validate", "2fa", "mfa", "twofactor", "totp", "otp", "webauthn", "passkey", "recovery", "step",
                       "next", "resume", "continue", "enroll", "verify2fa", "confirmation"))
PENDING = frozenset(("pending", "mfa", "2fa", "otp", "totp", "challenge", "state", "nonce", "step", "preauth", "reset", "twofactor", "temp", "tmp", "partial",
                     "captcha", "webauthn", "passkey", "verifier", "transaction", "trx", "txid", "flow", "authrequest", "verified", "verification", "payment",
                     "order", "checkout", "basket", "cart", "registration", "confirm", "invite", "invitation", "remember", "stage", "oauthstate"))
STORE_RECV = frozenset(("session", "sess", "sessions", "cache", "redis", "store", "storage", "sessionstore", "rdb", "kv", "memcache", "cookies", "cookie",
                        "tempdata", "flash", "sessionmanager", "secondarystorage", "caches"))
PUT = frozenset(("set", "put", "save", "store", "create", "insert", "add", "setex", "remember", "issue", "generate", "start", "begin", "init", "register", "push",
                 "setattribute", "write", "request", "new", "setwithttl", "prepare", "initiate"))
GET = frozenset(("get", "find", "load", "fetch", "read", "verify", "validate", "consume", "check", "pop", "pull", "getdel", "getattribute", "retrieve", "take",
                 "complete", "finish", "confirm", "redeem", "has", "lookup", "use", "resolve", "parse", "decode"))
WRITEISH = frozenset(("save", "update", "create", "insert", "delete", "remove", "complete", "confirm", "approve", "apply", "capture", "set", "login", "issue",
                      "consume", "transition", "activate", "exchange", "enable", "disable", "reset", "commit", "exec", "execute", "flush", "persist", "verify",
                      "add", "put", "sign", "charge", "link", "grant", "accept"))
SENS_NAME = frozenset(("reset", "password", "login", "signin", "callback", "authorize", "authenticate", "2fa", "mfa", "twofactor", "totp", "otp", "passkey",
                       "webauthn", "register", "signup", "oauth", "oidc", "saml", "payment", "order", "checkout", "stepup", "recovery", "elevate"))

REQ_HINT = ("req", "request", "ctx", "context", "headers", "header", "input", "event", "c", "r", "$request", "http", "exchange")
OUT_HINT = ("res.", "resp", "response", "reply", "w.header", "setheader", "set_header", "addheader", "add_header", "header.set", "headers.set", "header().set",
            "header.add", "headers.append", "headers.add", ".del(", "defaultheaders", "withheader", "extraheaders", "curlopt", "new headers", "header(\"location",
            "header('location", "headers.delete", "allowheaders", "allowedheaders", "allow_headers", "exposeheaders", "exposedheaders")
STD_HEADER = frozenset(("authorization", "content", "contenttype", "contentlength", "accept", "useragent", "referer", "referrer", "origin", "cookie", "etag",
                        "ifnonematch", "ifmodifiedsince", "ifmatch", "range", "cachecontrol", "connection", "upgrade", "csrf", "xsrf", "requestedwith", "sec",
                        "trace", "traceparent", "signature", "hmac", "apikey", "encoding", "language", "disposition", "webhook", "hub", "gitlab", "event",
                        "location", "retry", "purpose", "dnt", "version", "timezone", "prefer", "depth", "destination", "overwrite", "locale", "format", "sha256"))
H_ID = frozenset(("user", "userid", "uid", "username", "member", "memberid", "memberno", "account", "accountid", "admin", "role", "roles", "tenant", "tenantid", "org",
                  "orgid", "organization", "company", "companyid", "customer", "customerid", "employee", "employeeid", "empno", "group", "groups", "scope", "scopes",
                  "remoteuser", "authuser", "webauthuser", "impersonate", "internal", "bypass", "trusted", "verified", "authenticated", "agentid", "clientid",
                  "deviceid", "device", "email", "principal", "subject", "permission", "permissions", "actor", "owner", "workspace", "project", "loginid", "custno"))
H_TX = frozenset(("transaction", "transactionid", "trx", "trxid", "txid", "txnid", "tranid", "trid", "guid", "globalid", "order", "orderid", "payment", "paymentid",
                  "sessionid", "session", "step", "flow", "flowid", "ticket", "nonce", "state", "otp", "mfa", "2fa", "challenge", "verification", "idempotency",
                  "idempotencykey", "securesession", "securesessionid", "sid", "tid", "stepup", "requesttoken", "authtoken", "token", "accesstoken"))
H_NET = frozenset(("forwarded", "forwardedfor", "realip", "clientip", "remoteaddr", "originalurl", "originaluri", "originalurl", "originalmethod", "rewriteurl",
                   "forwardedhost", "forwardeduri", "forwardedproto", "forwardedprefix", "forwardedmethod", "remoteip", "connectingip", "host"))
NET_USE = frozenset(("auth", "authenticate", "authorize", "allow", "allowed", "local", "localhost", "loopback", "trusted", "trust", "access", "permission", "guard",
                     "internal", "whitelist", "allowlist", "login", "autologin", "bypass", "private", "lan", "protect", "limit", "ratelimit", "lockout", "check",
                     "middleware", "policy", "forwardauth", "verify", "remoteaddress", "remoteaddr", "remoteip", "clientip", "realip", "clientaddress"))


def _quoted(s: str) -> list[str]:
    out, q, cur = [], "", ""
    for ch in s:
        if q:
            if ch == q:
                out.append(cur)
                q, cur = "", ""
            else:
                cur += ch
        elif ch in "\"'`":
            q = ch
    return out


def _plain(name: str) -> bool:
    return 1 < len(name) <= 60 and all(ch.isalnum() or ch in "-_.:" for ch in name)


def _words(s: str) -> set:
    for ch in "[]'\"$@&*()->!?,;=`\\":
        s = s.replace(ch, "/")
    return words_of(s)


def _comment(l: str) -> bool:
    return l.strip().startswith(("//", "#", "*", "/*", "--", "<!--")) and not l.strip().startswith("#[")


# ------------------------------------------------------------------ 헤더·클라이언트 값에 기대는 처리
def _header_reads(fn: dict, calls: list, body: list):
    """(줄, 코드, 헤더 이름 또는 이름을 담은 변수) — 읽는 것만. 응답·나가는 요청에 넣는 것은 뺀다"""
    grpc = any("fromincomingcontext" in l.lower() or "invocation_metadata" in l.lower() for _n, l in body)      # gRPC 의 헤더
    for no, l in body:
        low = l.lower()
        http_ = "http_" in low and any(x in low for x in ("_server[", "meta", "environ", "server(", "server["))
        xget = "get(\"x-" in low or "get('x-" in low                 # req.get("X-…")
        if len(l) > 500 or "header" not in low and not http_ and not xget and not (grpc and ("md" in low or "metadata" in low)) or _comment(l) or \
                any(x in low.replace(" ", "") for x in OUT_HINT):
            continue
        at = min((i for i in (low.find("header"), low.find("http_") if http_ else -1, low.find("metadata") if grpc else -1) if i >= 0 and not xget), default=0)
        left, _, right = low.partition("=")
        if fn["file"].endswith(".go") and ("c.header(" in low or "ctx.header(" in low) and "," in low.split(".header(", 1)[1]:
            continue                                           # gin 의 c.Header(이름, 값) 은 응답에 넣는 것
        if right[:1] not in ("=", ">", "") and left[-1:] not in "!<>:" and "header" in left and left.rstrip().endswith("]"):
            continue                                           # headers["X"] = … 는 넣는 것
        for nm in _quoted(l):
            pos = low.rfind(nm.lower())
            if _plain(nm) and nm[:1].isalpha() and (pos >= at or http_ and nm.lower().startswith("http_")) and not low[pos + len(nm) + 1:].lstrip().startswith((":", "=>")):
                yield no, l.strip(), nm, True
        for mark in ("req.headers.", "request.headers.", "ctx.headers."):
            if mark in low:
                nm = l[low.index(mark) + len(mark):]
                nm = nm[:next((i for i, ch in enumerate(nm) if not (ch.isalnum() or ch == "_")), len(nm))]
                if _plain(nm) and nm.lower() not in ("get", "has", "entries", "foreach", "keys"):
                    yield no, l.strip(), nm, True
    for c in calls:                                            # 헤더 이름을 설정에서 읽는다: Header.Get(conf.Auth.ProxyHeader)
        n, r = (c.get("name") or "").split(".")[-1].lower(), (c.get("recv") or "").lower()
        a = c.get("args") or []
        if n in ("get", "getheader", "header", "get_header", "getheaders", "values") and len(a) in (1, 2) and str(a[0].get("text") or "'")[:1] not in "'\"`" and \
                ("header" in r or "header" in n) and not any(x in r for x in ("res", "writer", "w.header")):
            t = str(a[0].get("text") or "")
            if _plain(t.lstrip("$").replace("->", ".")) and _words(t) & {"user", "auth", "proxy", "username", "email", "group", "groups"}:
                yield c.get("line"), c.get("code"), t, False
    for i, an in enumerate(fn.get("param_annos") or []):
        if {"RequestHeader", "FromHeader"} & set(an) and i < len(fn.get("params") or []):
            yield fn["line"], f"@RequestHeader {fn['params'][i]}", fn["params"][i], True


def _header_kind(name: str, literal: bool):
    w = _words(name)
    if "useragent" in w or w & {"content", "accept"}:
        return None
    if w & STD_HEADER and not w & {"user", "userid", "role", "tenant", "transaction", "trxid"} and literal:
        return None
    if w & H_NET:
        return HDR_NET
    if w & H_ID or not literal:
        return HDR_ID
    if w & H_TX:
        return HDR_TX
    return None


def trust(L, fid: str, fn: dict, calls: list, body: list):
    best = None
    nw = _words(fn.get("name") or "") | _words((fn.get("cls") or "")) | _words(fn["file"].rsplit("/", 1)[-1].rsplit(".", 1)[0])
    for no, code, name, lit in _header_reads(fn, calls, body):
        k = _header_kind(name, lit)
        if not k:
            continue
        if k == HDR_NET and not nw & NET_USE:
            continue
        s = {HDR_ID: 3, HDR_TX: 2, HDR_NET: 2}[k] + (1 if nw & NET_USE | nw & {"user", "session", "identity", "current"} else 0)
        if best is None or s > best[2]:
            best = (no, code, s, f"{k}: {name}")
    if best:
        return best
    x = _local_check(fn, body)
    if x:
        return x
    for no, l in body:                                         # if (req.body.skipVerification) · if !req.IgnoreCaptcha
        x = _client_flag(l, fn.get("lang") or "")
        if x:
            return no, l.strip(), 3, f"{CLIENT_FLAG}: {x}"
    if fid not in L.g.entries:
        return None
    for i in L.inputs(fid):
        if i.get("state_like") and i.get("where") in ("body", "query", "query/form", "form", "cookie", "cookies", "json", "post", "get", "request", "input", "header"):
            nm = i["name"]
            for no, l in body:
                s = l.strip().lower()
                if nm.lower() in s and s.startswith(("if", "elif", "} else if", "switch", "unless", "case")) and nm in _idents(l):
                    if nm.lower() in ("status", "state", "level", "role", "owner", "auth", "phase", "stage"):
                        continue                               # 목록 거르기에 흔히 쓰는 이름
                    return no, l.strip(), 2, f"{CLIENT_FLAG}: {nm}"
    return None


REQ_PART = frozenset(("body", "data", "query", "params", "input", "request", "req", "payload", "dto", "json", "form", "args", "param", "command", "cookies"))
SKIP_WORD = frozenset(("skip", "bypass", "ignore", "disable", "without", "no", "force", "is", "has"))
SKIP_WHAT = frozenset(("verification", "verify", "verified", "captcha", "auth", "authentication", "authenticated", "authorized", "mfa", "2fa", "otp", "twofactor",
                       "password", "payment", "paid", "approval", "approved", "check", "validation", "admin", "trusted", "limit", "signature", "confirmed", "passed"))


def _client_flag(l: str, lang: str = "") -> str:
    """조건문이 요청에 담긴 표시(검증했음 · 건너뛰기 · 결제됨)를 그대로 믿는가"""
    low = l.strip().lower()
    if not (low.startswith(("if", "} else if", "else if", "elif", "elseif", "unless", "switch")) or " ? " in low) or len(l) > 300:
        return ""
    t = l.replace("->", ".").replace("?.", ".")
    chain = "".join(ch if ch.isalnum() or ch in "_." else " " for ch in t).split()
    for x in chain:
        ps = [y for y in x.split(".") if y]
        if len(ps) < 2 or ps[-2].lower() not in REQ_PART:
            continue
        if ps[-2].lower() in ("req", "request") and lang not in ("go", "java", "kotlin", "csharp"):
            continue                                           # req.isAuthenticated 는 서버가 붙인 값
        w = words_of(ps[-1])
        if w & SKIP_WHAT and (w & SKIP_WORD or w <= {"verified", "paid", "approved", "authenticated", "trusted", "confirmed", "passed"}):
            return ps[-1]
    return ""


def _req_handle(l: str) -> str:
    """request.State · dto.transactionId 처럼 요청 객체에서 꺼낸 거래번호"""
    low = l.lower()
    if len(l) > 300 or not any(x in low for x in ("request", "req", "dto", "payload", "input", "command")):
        return ""
    t = l.replace("->", ".").replace("?.", ".")
    for x in "".join(ch if ch.isalnum() or ch in "_." else " " for ch in t).split():
        ps = x.split(".")
        if len(ps) == 2 and ps[0].lower() in ("request", "req", "dto", "payload", "input", "command") and "".join(ch for ch in ps[1].lower() if ch.isalnum()) in HANDLE:
            return ps[1]
    return ""


def _local_check(fn: dict, body: list):
    """인증 함수가 접속 주소를 127.0.0.1 과 견준다"""
    if not _words(fn.get("name") or "") & {"auth", "authenticate", "authorize", "login", "user", "admin", "access", "permission", "guard", "middleware"}:
        return None
    for no, l in body:
        low = l.lower()
        if any(q + ip + q in low for q in "\"'" for ip in ("127.0.0.1", "::1")) and any(x in low for x in ("ip", "addr", "host", "remote")) and \
                any(x in low for x in ("==", " in ", "equals(", ".includes(", "in_array")) and not _comment(l):
            return no, l.strip(), 3, LOCAL_IP
    return None


def _idents(text: str) -> set:
    for ch in "()[]{},;:&*$!=\"'.->|<?":
        text = text.replace(ch, " ")
    return set(text.split())


# ------------------------------------------------------------------ 이어지는 단계
LOGIN_REST = frozenset(("user", "users", "login", "auth", "secure", "web", "admin", "for", "member", "customer", "api", "id", "cookie", "http", "new", "client",
                        "access", "refresh", "personal", "account", "authenticated", "authentication", "signed", "bearer", "string", "pair", "current", "app", "my", "and",
                        "response", "mobile", "staff", "from", "by", "in", "to", "tokens", "token", "session", "sessions", "jwt", "data", "info", "persistent", "remember"))


def _single(n: str) -> list[str]:
    """이름을 낱말 하나씩으로 (붙인 꼴 없이)"""
    out, cur = [], ""
    for ch in n.replace("-", "_"):
        if ch == "_" or ch.isupper() and cur and not cur[-1].isupper():
            out.append(cur)
            cur = ""
        if ch != "_":
            cur += ch
    return [x.lower() for x in [*out, cur] if x]


def _login_done(fn: dict, calls: list, body: list):
    nw = words_of(fn.get("name") or "")
    if nw & {"logout", "signout", "revoke", "delete", "destroy", "clear"}:
        return None
    for c in calls:
        full = c.get("name") or ""
        n = full.replace("::", ".").split(".")[-1]
        cw, rw, args = words_of(n), _words(c.get("recv") or ""), c.get("args") or []
        joined = "".join(ch for ch in n.lower() if ch.isalnum())
        if joined in ("gettokens", "gettokenpair") and args and _words(str(args[0].get("text") or "")) & {"user", "member", "account"}:
            return c.get("line"), c.get("code"), 3             # 사용자로 토큰 한 벌을 만든다
        if cw & LOGIN_NOT or n == fn.get("name") or n.endswith(("Exception", "Error")):
            continue
        if "with" in cw and joined not in LOGIN_CALL and joined.endswith(("session", "token")) or rw & {"cluster", "clusterconfig", "cassandra"}:
            continue                                           # DB 세션을 넘기는 이름
        if joined in LOGIN_CALL and args and not rw & {"client", "auth()"} or joined == "setuser" and args and rw & {"auth", "authentication", "guard", "session"}:
            return c.get("line"), c.get("code"), 3
        one = _single(n)
        if one and one[0] in ("add", "save", "register", "store", "open", "build", "put", "write", "init") and not cw & {"cookie", "sessioncookie", "authcookie"} or \
                cw & SESSION_NOUN and any(x not in LOGIN_REST and x not in ISSUE_VERB for x in one):
            continue                                           # 저장 계층(addSharedSession) · 다른 뜻의 세션(generateSessionTitle)
        if joined in ("setsessions", "newsessionid", "createsessionid", "generatesessionid", "gensessionid", "makesessionid"):
            continue                                           # 번호만 만든다 · 화면의 목록
        if cw & ISSUE_VERB and cw & SESSION_NOUN and not (rw & DB_RECV and not cw & {"token", "jwt", "cookie"}) and (args or c.get("kind") != "new") \
                and not joined in ("newsession", "opensession"):
            return c.get("line"), c.get("code"), 3
        if joined in ("createtoken", "createplaintexttoken") and rw & {"user", "member", "admin", "account"} and not rw & {"broker", "password"}:
            return c.get("line"), c.get("code"), 3             # Laravel Sanctum·Passport
        if joined in ("sign", "encode", "create") and args and rw & {"jwt", "jose", "jsonwebtoken"}:
            return c.get("line"), c.get("code"), 2
        if joined in ("set", "put", "setattribute", "save") and rw & {"session", "sess"} and args and args[0].get("literal"):
            if _words(str(args[0].get("text") or "")) & USER_KEYS:
                return c.get("line"), c.get("code"), 3
    for no, l in body:
        k = _session_assign(l)
        if k and words_of(k) & USER_KEYS and not l.rstrip().rstrip(";").endswith(("null", "None", "undefined", "false", "''", '""')):
            return no, l.strip(), 3
    return None


def _session_uses(l: str) -> list[tuple[str, bool]]:
    """세션에 넣거나 꺼내는 이름: session['x'] · $_SESSION['x'] · req.session.x → [(x, 넣는가)]"""
    out, low, i = [], l.lower(), 0
    if "session" not in low or _comment(l):
        return out
    while (i := low.find("session", i)) >= 0:
        i += 7
        rest = l[i:]
        if rest[:1] == "[" and len(rest) > 1 and rest[1] in "'\"":
            name, _, tail = rest[2:].partition(rest[1])
            tail = tail[1:]
        elif rest[:1] == "." and i >= 8 and low[i - 8] in ". \t(!":
            n = next((k for k, ch in enumerate(rest[1:]) if not (ch.isalnum() or ch == "_")), len(rest) - 1)
            name, tail = rest[1:n + 1], rest[n + 1:]
            if tail[:1] == "(":
                continue                                       # session.get(…) 은 호출로 본다
        else:
            continue
        t = tail.lstrip()
        if _plain(name):
            out.append((name, t[:1] == "=" and t[1:2] not in ("=", ">")))
    return out


def _session_assign(l: str) -> str:
    return next((n for n, w in _session_uses(l) if w), "")


PAY_END = frozenset(("complete", "completed", "capture", "webhook", "callback", "ipn", "notify", "notification", "confirm", "finish", "finalize", "process", "success",
                     "approve", "thankyou", "settle", "paid", "fulfill", "return"))


def _pay_done(fn: dict, calls: list):
    nw = words_of(fn.get("name") or "")
    if (fn.get("name") or "").startswith("<file"):             # 파일이 곧 처리 함수 (PHP)
        nw = _words(fn["file"].rsplit("/", 1)[-1].split(".", 1)[0])
    path = fn["file"].replace("\\", "/").rsplit("/", 2)
    fw = _words(fn.get("cls") or "") | _words(path[-1].rsplit(".", 1)[0])
    if not (nw | fw | (_words(path[-2]) if len(path) > 2 else set())) & PAY or \
            not (nw & PAY_ACT or nw & {"invoke", "execute", "index", "post", "run"} and fw & PAY_ACT) or \
            nw & {"get", "list", "find", "render", "show", "validate", "supports", "construct", "is", "has", "email", "mail", "to", "from", "format", "cancel", "client"}:
        return None
    best = None
    for c in calls:
        n = (c.get("name") or "").split(".")[-1]
        w = words_of(n)
        if not w & PAY_CALL or n == fn.get("name") and (c.get("recv") or "") in ("", "$this", "this", "self", "parent") or n.lower().startswith(("is", "has", "get", "generate")) or n.endswith(("Exception", "Error")) or \
                "response" in w:
            continue
        s = 2 + (1 if (nw | fw) & PAY_END else 0) + (1 if w & {"complete", "capture", "apply", "transition", "paid", "markaspaid", "setstatus", "settle", "credit",
                                                                "addbalance", "approve", "finalize"} else 0)
        if best is None or s > best[2]:
            best = (c.get("line"), c.get("code"), s)
    return best


def _resume(L, fid: str, fn: dict, calls: list, body: list):
    nw = (set() if (fn.get("name") or "").startswith("<") else _words(fn.get("name") or "")) | (_words(L.g.entries[fid].get("path") or "") if fid in L.g.entries else set())
    if fid in L.g.entries and L.g.entries[fid].get("method") == "EVENT":
        return None                                            # 화면 이벤트
    # 라우트가 설정 파일에 있어 진입점으로 이어지지 않은 처리 함수도 요청을 직접 읽으면 본다
    if fid in L.g.entries or any("request" in l or "req." in l or "$_" in l for _n, l in body):
        acts = [c for c in calls if words_of((c.get("name") or "").split(".")[-1]) & (WRITEISH | GET)]
        for i in L.inputs(fid):
            w = words_of(i.get("name") or "")
            if acts and (w & HANDLE or w & LOOSE_HANDLE and nw & STEP_NAME) and not i.get("whole"):
                use = next((c for c in acts if i["name"] in str(c.get("code") or "")), acts[0])
                hard = bool(w & HANDLE) and bool(nw & (STEP_NAME | SENS_NAME))
                return use.get("line"), use.get("code"), 3 if hard else 2, f"{RESUME}: {i['name']}"
    if nw & STEP_NAME:                                         # 요청 객체를 넘겨받은 서비스 함수: CompleteX(ctx, request) 가 request.State 를 쓴다
        for no, l in body:
            x = "" if _comment(l) else _req_handle(l)
            if x:
                return no, l.strip(), 3 if nw & SENS_NAME else 2, f"{RESUME}: {x}"
    for c in calls:                                            # session.get("mfa_pending") · cache.get(key)
        n = (c.get("name") or "").split(".")[-1].lower()
        a = c.get("args") or []
        if n in ("get", "getattribute", "pull", "pop", "getdel", "take") and a and _words(c.get("recv") or "") & STORE_RECV:
            if _words(str(a[0].get("text") or "")) & PENDING and _words(str(a[0].get("text") or "")) & PENDING - {"state", "temp", "tmp", "order"}:
                return c.get("line"), c.get("code"), 2, STATE_USE
    for no, l in body:                                         # $_SESSION['2fa_user'] · req.session.pendingUser
        for q, wr in _session_uses(l):
            if not wr and words_of(q) & PENDING:
                return no, l.strip(), 2, STATE_USE
    if nw & {"resetpassword", "passwordreset", "forgotpassword", "recoverpassword", "resetpasswd", "changeemail", "confirmemail", "verifyemail", "activateaccount"}:
        c = next((c for c in calls if words_of((c.get("name") or "").split(".")[-1]) & (WRITEISH | GET)), None)
        if c and not nw & {"get", "render", "show", "page", "send", "is"}:
            return c.get("line"), c.get("code"), 3, STATE_USE
    if nw & STEP_NAME and nw & SENS_NAME and fid in L.g.entries and any(words_of((c.get("name") or "").split(".")[-1]) & WRITEISH for c in calls):
        c = next(c for c in calls if words_of((c.get("name") or "").split(".")[-1]) & WRITEISH)
        return c.get("line"), c.get("code"), 2, STATE_USE
    return None


MFA_ACT = frozenset(("verify", "validate", "check", "set", "setup", "enable", "disable", "regenerate", "reset", "register", "enroll", "activate", "deactivate",
                     "confirm", "remove", "delete", "update", "store", "save", "generate", "create"))
MFA_CHANGE = WRITEISH - {"verify", "accept", "exec", "execute"} | {"write", "store", "regenerate", "generate"}


def _mfa_step(fn: dict, calls: list):
    """2단계 인증의 확인·등록·해제: 비밀번호만 통과한 사람이 부를 수 있으면 2단계가 없는 것과 같다"""
    n = fn.get("name") or ""
    parts = fn["file"].replace("\\", "/").rsplit("/", 2)
    where = " ".join((n, fn.get("cls") or "", parts[-1].rsplit(".", 1)[0], parts[-2] if len(parts) > 1 else "")).lower().replace("_", "").replace("-", "")
    if not any(m in where for m in ("2fa", "mfa", "totp", "twofactor", "twofa", "secondfactor", "multifactor")):
        return None
    one = [x.strip("0123456789") for x in _single(n)] or [""]
    if not set(one) & MFA_ACT or one[0] in ("is", "has", "get", "find", "list", "render", "show", "can", "should", "send", "test", "on", "to"):
        return None
    for c in calls:                                            # 무언가를 바꾸는 것만 (읽기만 하는 도우미는 뺀다)
        if words_of((c.get("name") or "").split(".")[-1]) & MFA_CHANGE and not (c.get("name") or "").endswith(("Exception", "Error")):
            return c.get("line"), c.get("code"), 2
    return None


def step(L, fid: str, fn: dict, calls: list, body: list):
    x = _login_done(fn, calls, body)
    if x:
        return (*x, LOGIN_DONE)
    x = _pay_done(fn, calls)
    if x:
        return (*x, PAY_DONE)
    x = _mfa_step(fn, calls)
    if x:
        return (*x, MFA_STEP)
    return _resume(L, fid, fn, calls, body)


# ------------------------------------------------------------------ 앞뒤 단계 잇기
def store_keys(calls: list, body: list) -> tuple[set, set]:
    """이 함수가 (남기는, 꺼내는) 상태의 이름"""
    put, get = set(), set()
    for c in calls:
        n = (c.get("name") or "").replace("::", ".").split(".")[-1]
        a, nw = c.get("args") or [], words_of(n)
        if a and _words(c.get("recv") or "") & STORE_RECV or a and n.lower() == "session":
            q = _quoted(str(a[0].get("text") or ""))
            t = q[0] if q else str(a[0].get("text") or "") if str(a[0].get("text") or "").replace("_", "").replace(".", "").isalnum() else ""
            t = "".join(ch for ch in t.lower() if ch.isalnum())
            if len(t) > 3 and words_of(q[0] if q else str(a[0].get("text"))) & (PENDING | HANDLE):
                (put if nw & PUT and not nw & {"get"} else get).add("k:" + t)
            continue
        low = n.lower().replace("_", "")
        for verbs, dst in ((PUT, put), (GET, get)):
            v = max((v for v in verbs if low.startswith(v) and len(low) > len(v) + 3), key=len, default="")
            if v and words_of(n) & (PENDING | HANDLE) - {"state", "order", "cart", "payment"}:
                dst.add("n:" + low[len(v):].rstrip("s"))
    for _no, l in body:
        for k, wr in _session_uses(l):
            if words_of(k) & (PENDING | HANDLE):
                (put if wr else get).add("k:" + "".join(ch for ch in k.lower() if ch.isalnum()))
    return put, get


def link(rows: list, keys: dict, label, funcs: dict) -> None:
    """step 자리에 앞 단계(상태를 남기는 함수)와 뒷 단계(꺼내는 함수)를 붙인다. 여럿이 함께 쓰는 이름은 단계를 뜻하지 않으므로 뺀다"""
    puts, gets = {}, {}
    for fid, (p, g) in keys.items():
        for k in p:
            puts.setdefault((funcs[fid]["repo"], k), []).append(fid)
        for k in g:
            gets.setdefault((funcs[fid]["repo"], k), []).append(fid)
    for r in rows:
        if r["kind"] not in ("step", "once"):
            continue
        fid, here = r["_fid"], r["file"]
        p, g = keys.get(fid, ((), ()))
        for field, mine, other in (("before", g, puts), ("after", p, gets)):
            out = {}
            for k in sorted(mine - {"n:session", "n:sessionid", "n:token", "n:state", "n:order", "n:payment", "n:request"} if mine else ()):
                xs = other.get((r["repo"], k), [])
                if len(xs) <= 5:
                    for x in xs:
                        if x != fid:
                            out.setdefault(x, k[2:])
            r[field] = [{"fn": label(x), "file": funcs[x]["file"], "line": funcs[x]["line"], "end_line": funcs[x].get("end_line") or funcs[x]["line"], "by": k}
                        for x, k in sorted(out.items(), key=lambda kv: funcs[kv[0]]["file"] != here)[:3]]
