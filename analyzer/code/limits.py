"""요청 횟수 제한은 있는데 헛도는 자리: 셀지 말지 · 누구로 셀지 · 무엇을 셀지를 정하는 콜백을 읽는다.

  skip: (req) => !req.body.cartNumber                                      그 값을 빼고 보내면 세지 않는다. 같은 주소가 받는 쿠폰 번호는 끝없이 맞혀 본다
  $request->input('number') ? Limit::perMinute(5)->by(…) : Limit::none()   위와 같다
  skip: (req) => req.get('x-internal') === '1'                             그 머리글을 붙여 보내면 세지 않는다
  keyGenerator: (req) => req.headers['x-forwarded-for']                    머리글을 바꿔 보낼 때마다 0 부터 센다
  keyGenerator: (req) => req.body.code                                     맞혀 볼 번호마다 따로 센다: 어느 번호도 두 번 보내지 않으니 걸리지 않는다
  skipFailedRequests: true (로그인)                                         틀린 시도를 세지 않는다
  max: (req) => req.query.trial ? 1000 : 5                                 보내는 값이 몇 번까지인지를 정한다

guards.py 가 함수마다 불러 쓴다. 거르는 조건은 '값을 뺀 요청' 과 '값을 적은 요청' 두 가지로 셈하고, 서버가 가진 값과 견주는 것(=== process.env.KEY)과 로그인한 사람은 모른다고 둔다.
정규식을 쓰지 않는다."""
from __future__ import annotations

from .abuse import words_of
from .anon import _BINARY, _CALL, _CLASS, _DEFINE, _INDEX, _LAMBDA, _MEMBER, _NAME, _NEW, _NOT, _STRING
from .conds import Body, literal
from .proofs import _BLANKS, _GONE, _HERE
from .reqread import asked, named
from .rulebase import _short

_ABOUT = ("ratelimit", "rate_limit", "rate-limit", "limiter", "throttl", "slowdown", "slow_down", "httprate", "keyresolver", "rack::attack")
# 콜백의 이름 → 하는 일
_OFF = frozenset(("skip", "skipif", "skipwhen", "exemptwhen", "next", "skipper", "skipfunc", "shouldskip", "requestfilter", "skiprequest", "exempt", "unless"))          # 참이면 세지 않는다
_WHO = frozenset(("keygenerator", "gettracker", "generatekey", "keyfunc", "keygetter", "identifierextractor", "getident", "getkey", "partitionkey", "withkeyfuncs", "by", "keyprefix", "identifier"))          # 돌려준 글마다 따로 센다
_PLAN = frozenset(("user", "getcachekey"))                   # 셀 것을 돌려준다. 비었으면 세지 않는다 (Yii 의 RateLimiter, DRF 의 throttle)
_FAIL = frozenset(("skipfailedrequests",))                   # 참이면 거절한 요청을 세지 않는다
_MAX = frozenset(("max", "limit", "points", "delayafter"))   # 몇 번까지
_HEADS = ("ratelimit", "limiter", "throttl", "slowdown", "httprate")
_THROTTLES = frozenset(("throttle", "throttler", "throttling", "throttles", "limiter", "ratelimit", "ratelimiter", "ratethrottle", "throttlerguard", "keyresolver"))
_FNS = _LAMBDA | {"method_definition", "func_literal", "block", "do_block", "lambda", "anonymous_function_creation_expression", "anonymous_function", "arrow_function", "function_expression"}
_OWN_NAMES = {"shouldskip": "off", "skiprequest": "off", "getcachekey": "plan", "gettracker": "who", "generatekey": "who", "getident": "who", "resolve": "who"}          # 제한하는 클래스가 고쳐 쓰는 메서드
_WRAPS = frozenset(("parenthesized_expression", "arrow_expression_clause", "expression_statement", "await_expression", "expression_list"))
_NOTHING = ("null", "none", "nil", "undefined", "false", "''", '""')
_OPS = frozenset(("type", "action", "method", "op", "operation", "operationname", "event", "kind", "grant_type", "mode", "path", "url", "query", "jsonrpc", "id", "controller", "route", "resource", "uri", "request_uri", "path_info", "request_method",
                  "originalurl", "baseurl", "host", "status", "step"))          # 무슨 일을 할지 고르는 값: 고른 일이 다르면 제한도 다를 수 있다
_LOOKS = frozenset(("includes", "contains", "startswith", "endswith", "test", "match", "matches", "is_match", "ismatch", "str_contains", "str_starts_with", "in_array", "hasprefix", "hassuffix", "include?", "start_with?", "match?", "equals",
                    "equalsignorecase", "equalfold"))
_TICKET = ("authorization", "api-key", "apikey", "access-token", "accesstoken", "auth-token")
_HEAD_IPS = frozenset(("x-forwarded-for", "http-x-forwarded-for", "http-client-ip", "client-ip", "x-client-ip", "http-x-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "forwarded", "http-forwarded", "x-forwarded", "forwarded-for"))
_LAST = (".pop()", ".at(-1)", "[-1]", ".slice(-1)", ".last", "end(", "length-1]", ".rsplit(", "lastindexof", "rfind(", "array_pop(")          # 앞단이 붙여 준 맨 끝 주소
# 맞혀 볼 값 · 보내는 쪽이 마음대로 지어 적는 표
_GUESSED = frozenset(("coupon", "coupons", "couponcode", "voucher", "vouchers", "giftcard", "gift", "promo", "promocode", "otp", "pin", "passcode", "password", "passwd", "pwd", "authcode", "certnum", "authnum", "cvc", "cvv", "redeem", "captcha", "serial", "2fa", "mfa",
                      "totp", "passphrase"))
_OF_CODE = frozenset(("coupon", "gift", "voucher", "promo", "promotion", "discount", "auth", "verify", "verification", "confirm", "confirmation", "invite", "invitation", "sms", "otp", "pass", "access", "referral", "pickup", "reservation", "booking", "security", "reset", "login",
                      "backup", "recovery", "activation", "cart", "order", "ticket", "card"))
_OWN = frozenset(("device", "deviceid", "session", "sessionid", "fingerprint", "client", "clientid", "visitor", "visitorid", "uuid", "guid", "nonce", "trace", "correlation", "agent", "useragent", "anonymous", "guest", "install", "installation", "browser"))
_SESSIONS = (".sessionid", "session.id", "session().getid()", "getsession().getid()", "session()->getid()", "session_id()", "session->getid()", "session.session_key")
_GATED = frozenset(("login", "signin", "logon", "auth", "authenticate", "otp", "verify", "verification", "coupon", "coupons", "voucher", "giftcard", "gift", "promo", "password", "passwd", "pin", "reset", "sms", "2fa", "mfa", "redeem", "token", "captcha", "register", "signup"))


def codey(name: str) -> bool:
    """맞혀 볼 만한 번호의 이름인가: couponCode · otp · giftCardNumber · code. countryCode · pageNumber 는 아니다"""
    w = words_of(name)
    return bool(w & _GUESSED) or bool(w & {"code", "number", "no", "num"} and (w & _OF_CODE or w <= {"code"}))


def _flat(s: str) -> str:
    return "".join(s.lower().split())


class Limits:
    def __init__(self, guards):
        self.G, self.by_name = guards, {}

    def about(self, fn: dict, low: str) -> bool:
        s = low.replace("_", "").replace("-", "")
        if fn["name"].lower().replace("_", "") in _OWN_NAMES and self._limiter_class(fn) or any("request_filter" in str(a.get("name") or "") for a in fn.get("annotations") or ()):
            return True
        return any(w in low for w in _ABOUT) and any(w in s for w in ("skip", "exempt", "next:", "requestfilter", "keygenerator", "gettracker", "keyfunc", "identifierextractor", "getident", "getcachekey", "partition", "keyresolver", "::none()", "nolimiter", "'user'", '"user"',
                                                                     "safelist", "throttle(", "->by(", "by:", "max:", "max=", "limit:", "deductwhen", "withkeyfuncs", "getkey", "limiterfor"))

    def look(self, fid: str, fn: dict, b: Body) -> None:
        for at, inner, role in self._spots(fn, b):
            hit = None
            if role in ("off", "plan"):
                hit = self._off(fn, inner, role)
            elif role == "max":
                hit = self._more(inner)
            elif role == "fail":
                hit = ("fail", "", "")
            if hit is None and role in ("who", "plan"):
                hit = self._who(fn, inner, role)
            if hit:
                self._tell(fid, fn, b, at, *hit)

    # ------------------------------------------------------------------ 제한을 정하는 콜백
    def _spots(self, fn: dict, b: Body) -> list:
        """[(적힌 자리, 콜백의 본문, 하는 일)]"""
        out, own = [], fn["name"].lower().replace("_", "")
        if (role := _OWN_NAMES.get(own)) and self._limiter_class(fn):          # class IpThrottle(SimpleRateThrottle): def get_cache_key(…)
            return [(b.node, b, role)]
        if any("request_filter" in str(a.get("name") or "") for a in fn.get("annotations") or ()):
            return [(b.node, b, "off")]
        if b.fam in ("java", "kotlin") and "KeyResolver" in b.t(b.node)[:300].split("{")[0]:
            return [(r, Body({**b.fn, "kind": "anon"}, r.named_children[0], b.src), "who") for r in b.rets if r.named_children and r.named_children[0].type in _LAMBDA]
        stack, known = [(b.node, b)], {(p, q) for p, q, _ in self.G.spans(fn["repo"], fn["file"])}
        while stack:
            n, box = stack.pop()
            if n.id != b.node.id:
                if (n.type in _DEFINE or n.type in _LAMBDA and n.start_point[0] != n.end_point[0]) and (n.start_point[0] + 1, n.end_point[0] + 1) in known:
                    continue                                 # 안에 적은 함수는 그 함수를 볼 때 본다
                if n.type in _CLASS and n.named_child_count:          # 클래스 몸통에 적은 부르기 (Rack::Attack · 레일스 컨트롤러)
                    box = Body({**fn, "kind": "anon"}, n, b.src)
            stack.extend((c, box) for c in reversed(n.named_children))
            role, body = self._role(box, n)
            if role and (body is not None or role == "fail"):
                out.append((n, body, role))
        return out

    def _limiter_class(self, fn: dict) -> bool:
        """횟수 제한을 하는 클래스의 메서드인가 (이름이나 물려받은 클래스로 본다)"""
        c = self.G.g._class(fn["repo"], fn["cls"]) if fn.get("cls") else None
        return bool((words_of(fn.get("cls") or "") | {w for x in (c or {}).get("bases") or () for w in words_of(str(x))}) & _THROTTLES)

    def _role(self, b: Body, n) -> tuple:
        t = n.type
        if t in ("pair", "array_element_initializer", "keyword_argument", "keyed_element", "method_definition", "argument"):
            f = n.child_by_field_name
            k, v = f("key") or f("name"), f("value") or f("body")
            if t in ("array_element_initializer", "keyed_element") and n.named_child_count == 2:
                k, v = n.named_children
            if k is None or v is None:
                return "", None
            name = b.t(k).strip("\"'`: ").lower().replace("_", "")
            if name in _FAIL:
                return ("fail", None) if b.t(v).strip().lower() == "true" and self._boxed(b, n) else ("", None)
            if name == "deductwhen":                         # Flask-Limiter: 이 답만 센다
                said = _flat(b.t(v))
                return ("fail", None) if any(w in said for w in ("==200", "<400", "<300", ".ok")) and "or" not in said.split("==200")[-1][:3] and self._boxed(b, n) else ("", None)
            role = "off" if name in _OFF else "who" if name in _WHO else "max" if name in _MAX else "plan" if name == "user" and b.fam == "php" else ""
            if not role or not self._boxed(b, n):
                return "", None
            return role, self._open(b, n if t == "method_definition" else v)
        if t in _CALL and (c := b.by.get(n.id)) is not None and c.nodes:
            low, recv = c.name.split("<")[0].rpartition(".")[2].rpartition("::")[2].lower(), words_of(c.recv)
            if b.fam == "php" and low == "for" and recv & {"ratelimiter", "limiter"} and len(c.nodes) > 1:
                return "plan", self._open(b, c.nodes[-1])
            if b.fam == "csharp" and low in ("addpolicy", "create") and "RateLimitPartition" in b.t(n)[:3000]:
                return "plan", self._open(b, next((x for x in c.nodes if x.type in _LAMBDA), None))
            if b.fam == "go" and low == "withkeyfuncs":
                return "who", self._open(b, c.nodes[0])
            if b.fam == "ruby" and low in ("safelist", "throttle") and (recv & {"attack"} or "rack::attack" in b.t(b.node)[:3000].lower()):
                return ("off" if low == "safelist" else "plan"), self._open(b, n.child_by_field_name("block"))
        return "", None

    @staticmethod
    def _boxed(b: Body, n) -> bool:
        """횟수 제한을 만드는 부르기 · 묶음 안에 적은 것인가"""
        at, hops = n.parent, 0
        while at is not None and hops < 7:
            t = at.type
            if t in _DEFINE:
                return False
            if t in _CALL or t in _NEW or t in ("composite_literal", "decorator"):
                head = _flat(b.t(at)[:300]).split("(")[0].split("{")[0].replace("_", "").replace("-", "")
                if any(w in head for w in _HEADS):
                    return True
            elif t in ("variable_declarator", "assignment_expression", "assignment") and any(w in _flat(b.t(at)[:200]).split("=")[0].split(":")[0].replace("_", "") for w in _HEADS):
                return True
            elif t in ("object", "array_creation_expression", "dictionary"):
                low = b.t(at)[:3000].lower()
                if "windowms" in low or "ratelimiter::class" in low or "filters\\ratelimiter" in low:
                    return True
            elif t in ("pair", "array_element_initializer") and any(w in _flat(b.t(at)[:80]).split(":")[0].split("=>")[0].replace("_", "") for w in _HEADS):
                return True
            at, hops = at.parent, hops + 1
        return False

    def _open(self, b: Body, v) -> Body | None:
        """콜백을 연다. 이름만 적었으면 저장소에서 그 함수를 찾는다"""
        while v is not None and v.type in ("argument", "parenthesized_expression", "literal_element", "value_argument") and v.named_child_count == 1:
            v = v.named_children[0]
        if v is None:
            return None
        if v.type in _FNS:
            return Body({**b.fn, "kind": "anon"}, v, b.src)
        if v.type in _CALL and (inner := next((x for x in v.named_children if x.type in ("block", "do_block")), None)) is not None:          # Ruby 의 by: -> { … } · lambda { … }
            return Body({**b.fn, "kind": "anon"}, inner, b.src)
        f = self._named(b.fn, b.t(v).strip().rpartition(".")[2])
        return self.G.reader.of(f) if f else None

    def _named(self, fn: dict, name: str) -> dict | None:
        """이 파일의(없으면 저장소에 하나뿐인) 그 이름의 함수"""
        if not name.isidentifier():
            return None
        k = (fn["repo"], name)
        if k not in self.by_name:
            self.by_name[k] = [f for f in self.G.g.funcs.values() if f["name"] == name and f["repo"] == fn["repo"] and f.get("kind") not in ("file", "mybatis", "procedure", "born")][:5]
        got = self.by_name[k]
        return next((f for f in got if f["file"] == fn["file"]), got[0] if len(got) == 1 else None)

    # ------------------------------------------------------------------ 세지 않는 길이 있는가
    @staticmethod
    def _given(b: Body) -> list:
        """돌려주는 식들 [(식, 돌려주는 자리)]"""
        out = [(r.named_children[0], r) for r in b.rets if r.named_children]
        body = b.node.child_by_field_name("body")
        if b.fam in ("ruby", "kotlin"):                      # 마지막 식이 답이다
            last = body if body is not None else b.node
            while last is not None and last.type in ("block", "do_block", "body_statement", "block_body", "statements", "method", "lambda_literal") and last.named_children:
                last = last.named_children[-1]
            return out + ([(last, last)] if last is not None and last.type not in ("block_parameters", "return") else [])
        if not out and body is not None and "block" not in body.type:
            out = [(body, body)]
        return [(x.named_children[0] if x.type == "expression_list" and x.named_children else x, at) for x, at in out]

    def _read(self, b: Body, x) -> tuple:
        """요청에서 이름으로 꺼낸 값인가 → (이름, 어디에서)"""
        if x is None or not (x.type in _MEMBER or x.type in _INDEX or x.type in _CALL) or x.end_byte - x.start_byte > 200:
            return "", ""
        s = b.t(x)
        if b.fam == "ruby" and s.startswith("req."):         # Rack::Attack 이 블록에 넘기는 요청
            s = "request." + s[4:].replace("env[", "headers[", 1)
        ch = self.G.picks._head(s)
        path, where = asked(ch[0], ch[1], b.fam, b.fam == "go") if ch else ([], "")
        return (path[0], where) if path and where else ("", "")

    def _asks(self, b: Body, x) -> tuple:
        got = self._read(b, x)
        return got if got[0] and got[0].lower().replace("-", "_") not in _OPS else ("", "")

    def _world(self, b: Body, sent: bool, seen: list):
        """요청에 그 값이 있다(없다)고 보고 조건의 참거짓을 답하는 함수. seen 에 물어본 값을 적는다"""
        cmps, names = {c.node.id: c for c in b.cmps}, {}

        def cmp_of(x, c):
            call = b.by.get(x.id)
            a, z = (b.run._parts(x)[1], call.nodes[0]) if call is not None and len(call.nodes) == 1 else tuple(call.nodes[:2]) if call is not None else b.two(x)[::2]
            for p, other in ((a, c.right), (z, c.left)):
                nm = b.t(p).strip().lstrip("$") if p is not None else ""
                got = self._asks(b, p)
                if got[0] or nm in names:
                    if got[0]:
                        seen.append(got)
                    else:
                        seen.append(names[nm][1])
                    if other.strip().lower() in _BLANKS:
                        return (c.op == "!=") == (sent if got[0] else names[nm][0])
                    return (c.op == "==") == sent if literal(other) and got[0] else None
            return None

        def leaf(x):
            if x.type in _BINARY and b.two(x)[1] in ("&&", "and", "||", "or", "??") or x.type in _NOT and b.t(x).lstrip().startswith(("!", "not ")):
                return None
            c = cmps.get(x.id)
            if c is not None and c.op in ("==", "!="):
                return cmp_of(x, c)
            call = b.by.get(x.id)
            if call is not None:
                low = call.name.rpartition(".")[2].rpartition("::")[2].lower()
                recv = b.run._parts(x)[1] if x.type in _CALL else None
                key = b.t(call.nodes[0]).strip("\"'`:") if call.nodes and (call.nodes[0].type in _STRING or call.nodes[0].type == "simple_symbol") else ""
                got = next((g for g in (self._asks(b, n) for n in (*call.nodes[:2], recv)) if g[0]), None)
                box = words_of(call.recv.rpartition(".")[2].rpartition("->")[2]) & {"request", "req", "headers", "header", "params", "args", "query", "body", "form", "cookies", "data"}
                if low in _GONE and got:
                    seen.append(got)
                    return not sent
                if low in _HERE and (key and box or got and low not in _LOOKS) and key.lower().replace("-", "_") not in _OPS:
                    seen.append(got or (key, "header" if any("header" in w for w in box) else "body"))
                    return sent
                if low in _LOOKS and got:
                    fixed = recv if any(self._asks(b, n)[0] for n in call.nodes[:1]) else call.nodes[0] if call.nodes else None          # 견주는 쪽이 코드에 적힌 글인가
                    if fixed is not None and (literal(b.t(fixed)) or fixed.type in ("regex", "array", "array_creation_expression", "list")):
                        seen.append(got)
                        return sent
                    return None
            if x.type in _NAME and (nm := b.t(x).strip().lstrip("$")) in names:
                seen.append(names[nm][1])
                return names[nm][0]
            if (got := self._asks(b, x))[0]:
                seen.append(got)
                return sent
            return None
        for p in b.puts:
            nm, n = p.to.strip().lstrip("$").split(" ")[-1], len(seen)
            if not p.pair and p.val is not None and nm.isidentifier() and (v := b.holds(p.val, leaf)) is not None and len(seen) > n:
                names[nm] = v, seen[n]
        del seen[:]
        return leaf

    def _off(self, fn: dict, b: Body, role: str) -> tuple | None:
        """→ (omit · sent, 그 값의 이름, 어디에서)"""
        for sent in (False, True):
            seen: list = []
            leaf = self._world(b, sent, seen)
            for x, at in self._given(b):
                n = len(seen)
                free = b.holds(x, leaf) is True or b.t(x).strip().lower() == "true" if role == "off" else self._nothing(b, x, leaf)
                if not free:
                    continue
                needs = b.needs(at) if at.type != b.node.type else []
                if any(b.holds(c.node, leaf) is not c.want for c in needs):          # 이 돌려주기까지 가는가
                    continue
                if used := seen[n:]:
                    return "sent" if sent else "omit", *used[0]
        return None

    def _nothing(self, b: Body, x, leaf) -> bool:
        """셀 것이 없다고 답하는가: cond ? new Limit(…) : null · Limit::none() · req.ip if req.params['number']"""
        while x is not None and x.type in _WRAPS and x.named_child_count == 1:
            x = x.named_children[0]
        if x is None:
            return False
        if x.type in ("if_modifier", "unless_modifier") and x.named_child_count == 2:
            v = b.holds(x.child_by_field_name("condition") or x.named_children[1], leaf)
            return v is not None and v == (x.type == "unless_modifier")
        if x.type in ("conditional_expression", "ternary_expression", "conditional"):
            kids = [c for c in x.named_children if "comment" not in c.type]
            if len(kids) != 3:
                return False
            cond, yes, no = (kids[1], kids[0], kids[2]) if b.fam == "python" else kids
            v = b.holds(cond, leaf)
            return v is not None and self._nothing(b, yes if v else no, leaf)
        low = _flat(b.t(x))
        return low in _NOTHING or low.endswith("::none()") or "getnolimiter" in low[:60] or low.endswith(".none()") and "limit" in low

    def _more(self, b: Body) -> tuple | None:
        """몇 번까지인지를 요청의 값으로 고르는가. 더 많은 쪽(0 은 끝없음)을 고르게 하는 것이 문제다"""
        got = {}
        for sent in (False, True):
            seen: list = []
            leaf = self._world(b, sent, seen)
            for x, at in self._given(b):
                if at.type != b.node.type and any(b.holds(c.node, leaf) is not c.want for c in b.needs(at)):
                    continue
                while x is not None and x.type in _WRAPS and x.named_child_count == 1:
                    x = x.named_children[0]
                if x is not None and x.type in ("conditional_expression", "ternary_expression", "conditional") and len(kids := [c for c in x.named_children if "comment" not in c.type]) == 3:
                    cond, yes, no = (kids[1], kids[0], kids[2]) if b.fam == "python" else kids
                    v = b.holds(cond, leaf)
                    x = None if v is None else yes if v else no
                s = b.t(x).strip().replace("_", "") if x is not None else ""
                if s.isdigit() and seen:
                    got[sent] = (int(s) or 10 ** 12, seen[0])
                    break
        if len(got) == 2 and got[False][0] != got[True][0]:
            return ("more", *got[True][1]) if got[True][0] > got[False][0] else ("less", *got[False][1])
        return None

    # ------------------------------------------------------------------ 누구로 세는가
    def _who(self, fn: dict, b: Body, role: str) -> tuple | None:
        low = self.G.text(b.fn["id"]) if b.fn.get("kind") != "anon" else b.t(b.node).lower()
        if "trusted" in low and "prox" in low:               # 믿는 프록시를 따로 본다
            return None
        found = []
        for x, _at in self._given(b):
            keys = [x] if role == "who" else self._keys(b, x)
            if role == "plan" and not keys:
                continue
            got = next((g for k in keys if (g := self._loose(fn, b, k))), None)
            if got is None and self._other(b, x, role):
                continue
            if got is None:
                return None                                  # 다른 길에서는 제대로 센다
            found.append(got)
        return found[0] if found else None

    def _other(self, b: Body, x, role: str) -> bool:
        """이 돌려주기는 세지 않거나 접속 주소로 넘기는 갈래인가 (if (!xff) return req.ip)"""
        low = _flat(b.t(x))
        return low in _NOTHING or any(low.endswith(w) for w in ("req.ip", "request.ip", "$request->ip()", "remote_addr", "remoteaddr", "c.ip()", "get_remote_address()", "remoteaddress")) or role == "plan" and low.endswith("none()")

    def _keys(self, b: Body, x) -> list:
        """제한 하나에서 누구로 세는지를 적은 식: Limit::perMinute(5)->by($request->ip()) · GetFixedWindowLimiter(partitionKey, …)"""
        out, stack, plain = [], [x], 0
        while stack:
            n = stack.pop()
            c = b.by.get(n.id)
            if c is not None and c.nodes:
                low = c.name.split("<")[0].rpartition(".")[2].lower()
                if low == "by" or low.startswith("get") and low.endswith("limiter"):
                    out.append(c.nodes[0])
                elif low in ("get_cache_key",):
                    plain += 1
            stack.extend(reversed(n.named_children))
        if not out and b.fam in ("python", "ruby"):          # DRF · Rack::Attack 은 돌려준 글이 곧 누구인지다
            return [x]
        return out

    def _loose(self, fn: dict, b: Body, x, deep: int = 0, seen=()) -> tuple | None:
        """이 식에 보내는 쪽이 마음대로 바꿔도 되는 값이 들어 있는가 → (갈래, 이름, 어디에서)"""
        stack = [x]
        while stack:
            n = stack.pop()
            if n.type in _DEFINE or n.type in _STRING and not n.named_child_count:
                continue
            if n.type in _MEMBER or n.type in _INDEX or n.type in _CALL:
                low = _flat(b.t(n))
                if any(w in low for w in _LAST):             # 맨 끝 주소는 앞단이 적은 것이다
                    continue
                name, where = self._read(b, n)
                if name:
                    if any(w in low for w in ("cf-connecting-ip", "x-real-ip")):          # 앞단이 새로 적는 머리글이 먼저다
                        return None
                    if kind := self._kind(name, where):
                        return kind, name, where
                    continue
                if any(w in low for w in _SESSIONS):
                    return "session", "세션 번호", "cookie"
                c = b.by.get(n.id)
                if c is not None and deep < 2 and (f := self._named(fn, c.name.rpartition(".")[2])) is not None and f["id"] not in seen and (inner := self.G.reader.of(f)) is not None:
                    text = self.G.text(f["id"])
                    if not ("trusted" in text and "prox" in text):
                        for r, _at in self._given(inner):
                            if got := self._loose(f, inner, r, deep + 1, (*seen, f["id"])):
                                return got
            elif n.type in _NAME and deep < 4:
                nm = b.t(n).strip().lstrip("$")
                for p in reversed(b.puts):
                    if not p.pair and p.val is not None and p.to.strip().lstrip("$").split(" ")[-1].split(":")[0] == nm and p.node.start_byte < n.start_byte and (got := self._loose(fn, b, p.val, deep + 1, seen)):
                        return got
            stack.extend(reversed(n.named_children))
        return None

    @staticmethod
    def _kind(name: str, where: str) -> str:
        low = name.lower().replace("_", "-")
        if any(t in low for t in _TICKET):                   # 받은 열쇠마다 센다
            return ""
        if low in _HEAD_IPS:
            return "head"
        return "guess" if codey(name) and where not in ("header", "headers") else "own" if words_of(name) & _OWN else ""

    # ------------------------------------------------------------------ 이 제한을 거는 주소와 그 주소가 받는 값
    def _used_by(self, fn: dict, b: Body, at) -> tuple:
        """(이 제한의 이름, 이 제한을 거는 진입점들)"""
        g, n, names = self.G.g, at, []
        lines = (at.start_point[0] + 1, at.end_point[0] + 1)
        while n is not None:
            if n.type in ("variable_declarator", "assignment_expression", "assignment", "short_var_declaration"):
                left = n.child_by_field_name("name") or n.child_by_field_name("left")
                names.append(b.t(left).strip("$ ").rpartition(".")[2] if left is not None else "")
                break
            if n.type in _CALL and n.end_point[0] + 1 >= lines[1]:
                lines = (n.start_point[0] + 1, n.end_point[0] + 1)
            if n.type in ("decorated_definition",):
                lines = (n.start_point[0] + 1, n.end_point[0] + 1)
                break
            if n.type in _DEFINE and n.id != b.node.id:
                break
            n = n.parent
        if at.type in _CALL and b.fam in ("php", "csharp") and (c := b.by.get(at.id)) is not None and c.nodes:
            names.append(b.t(c.nodes[0]).strip("\"'"))      # RateLimiter::for('cart', …) ↔ middleware('throttle:cart')
        if fn.get("cls") and at.id == b.node.id:
            names.append(fn["cls"].rpartition(".")[2])
        elif fn["kind"] != "file" and not names:             # 제한을 만들어 돌려주는 함수
            names.append(fn["name"])
        names = [x for x in names if x and x.replace("-", "_").isidentifier()]
        got = []
        for f, first in g.entries.items():
            w = g.funcs[f]
            if w["repo"] != fn["repo"]:
                continue
            tags = " ".join(f"{a.get('name')} {' '.join(map(str, a.get('args') or []))}" for a in w.get("annotations") or ())
            for e in (first, *(first.get("alts") or ())):
                if any(self._cased(f"{e.get('code') or ''} {e.get('note') or ''} {tags}", x) for x in names) or e.get("file") == fn["file"] and lines[0] <= (e.get("line") or 0) <= lines[1] or \
                        b.fam == "php" and w["file"] == fn["file"] and fn.get("cls") and fn["name"] == "behaviors" and self._only(b, w["name"]):
                    got.append((f, e))
        return next(iter(names), ""), got[:12]

    @staticmethod
    def _cased(s: str, name: str) -> bool:
        i = s.find(name)
        while i >= 0:
            a, z = s[i - 1:i], s[i + len(name):i + len(name) + 1]
            if not (a.isalnum() or a in ("_", "$", "-")) and not (z.isalnum() or z in ("_", "-")):
                return True
            i = s.find(name, i + 1)
        return False

    @staticmethod
    def _only(b: Body, name: str) -> bool:
        """behaviors() 의 'only' 목록에 든 액션인가 (목록이 없으면 모두)"""
        p = next((p for p in b.puts if p.pair and p.to == "only"), None)
        return p is None or name.lower().removeprefix("action") in p.value.lower().replace("-", "").replace('"', "'").split("'")

    def _keys_of(self, fids: list, fn: dict) -> dict:
        """그 주소들이 받는 값 {이름: 어디에서}"""
        out = {}
        for f in fids:
            for i in self.G.L.inputs(f):
                if not i.get("whole"):
                    out.setdefault(str(i["name"]), i.get("where") or "")
            for rf, d, _ in self.G.L.reach(f):
                w = self.G.g.funcs.get(rf)
                if d <= 2 and w and w.get("kind") not in ("mybatis", "procedure"):
                    for _no, l in self.G.L.src.body(w)[:400]:
                        for nm, where in named(l, w["lang"]):
                            out.setdefault(str(nm), where)
        return out

    # ------------------------------------------------------------------ 후보
    def _tell(self, fid: str, fn: dict, b: Body, at, how: str, key: str, where: str) -> None:
        name, doors = self._used_by(fn, b, at)
        users = list(dict.fromkeys(f for f, _ in doors))
        got = self._keys_of(users, fn)
        guess = [k for k in got if codey(k) and k.lower() != key.lower()]
        ways = [f"{e.get('method')} {e.get('path')}" for _, e in doors]
        words = words_of(name) | set().union(*(words_of(w) for w in ways)) if ways else words_of(name)
        sharp = bool(words & _GATED or guess)
        what = "머리글" if where in ("header", "headers") else "쿠키" if where == "cookie" else "값"
        if how == "omit":
            if users and not guess:                          # 그 값이 곧 맞혀 볼 번호다: 빼고 보내면 맞혀 볼 것이 없다
                return
            title, prio, score = "값을 빼고 보내면 횟수를 세지 않는다", "P1" if guess else "P2", 10 if guess else 7
            flags = [f"요청에 `{key}` 이(가) 있을 때만 횟수를 센다: 빼고 보내면 제한이 없다"] + ([f"같은 주소가 `{'` · `'.join(guess[:3])}` 도 받는다: `{key}` 없이 보내면 이 값을 끝없이 맞혀 볼 수 있다"] if guess else [])
            test = f"`{key}` 을(를) 빼고 `{guess[0] if guess else '맞혀 볼 값'}` 을(를) 바꿔 가며 제한 횟수보다 많이 전송"
        elif how in ("sent", "more", "less"):
            title, prio, score = "보내는 쪽이 횟수 제한을 끌 수 있다" if how == "sent" else "보내는 값이 몇 번까지인지를 정한다", "P1" if sharp else "P2", 10 if sharp else 8
            flags = [f"요청에 `{key}` {what}을 적으면 횟수를 세지 않는다" if how == "sent" else f"요청에 `{key}` {what}{'이 있으면' if how == 'more' else '이 없으면'} 훨씬 많이 보낼 수 있다"]
            test = f"`{key}` 을(를) {'빼고' if how == 'less' else '붙여'} 제한 횟수보다 많이 전송"
        elif how == "fail":
            if not sharp:
                return
            title, prio, score = "틀린 시도는 횟수에 넣지 않는다", "P1", 10
            flags = ["거절한 요청(4xx)은 세지 않는다: 암호 · 번호를 틀리게 보낸 시도가 하나도 세어지지 않아 끝없이 맞혀 볼 수 있다"]
            test = "틀린 값으로 제한 횟수보다 많이 전송해 막히는지 확인"
        elif how == "guess":
            title, prio, score = "맞혀 볼 번호마다 따로 센다", "P1", 10
            flags = [f"횟수를 `{key}` 값마다 따로 센다: 번호를 바꿔 가며 보내면 번호마다 첫 번째 요청이라 한 번도 걸리지 않는다"]
            test = f"`{key}` 을(를) 매번 바꿔 제한 횟수보다 많이 전송"
        elif how == "session":
            if not sharp or not any((self.G.profiles.get(u) or {}).get("auth", {}).get("status") in ("PUBLIC", "UNKNOWN") for u in users):
                return
            title, prio, score = "세션마다 따로 센다", "P2", 8
            flags = ["횟수를 세션 번호마다 따로 센다: 쿠키를 지우고 보내면 새 세션이라 늘 첫 번째 요청이다"]
            test = "쿠키 없이 같은 요청을 제한 횟수보다 많이 전송"
        else:
            title, prio, score = "횟수를 세는 기준을 보내는 쪽이 정한다", "P2", 8 if sharp else 6
            flags = [f"횟수를 `{key}` {what}마다 따로 센다: 보낼 때마다 다른 글을 적으면 늘 첫 번째 요청이다"]
            test = f"`{key}` 을(를) 매번 바꿔 제한 횟수보다 많이 전송"
        if ways:
            flags.append(f"이 제한을 거는 주소: {', '.join(ways[:4])}" + (f" 외 {len(ways) - 4}곳" if len(ways) > 4 else ""))
        line, had = b.line(at), self.G.up.get(fid, self)
        if users:
            self.G.up[fid] = next((u for u in users if any(k in got for k in guess) and codey(" ".join(i["name"] for i in self.G.L.inputs(u)))), users[0])
        row = self.G.add("quota", fid, line, prio, score, title, flags, [("condition", "횟수를 셀지 · 누구로 셀지 정하는 자리", fn["file"], line, _short(b.t(at), 200))],
                   ["이 제한이 걸린 주소가 무엇을 확인하는가? (쿠폰 · 상품권 · 인증번호 · 암호)", "앞단(프록시)이 손님이 보낸 머리글을 지우고 새로 적는가?" if how == "head" else "앞단(게이트웨이 · CDN)이나 다른 곳에 따로 건 제한이 있는가?"], test)
        if row:
            row["facts"]["how"] = how
        if had is self:
            self.G.up.pop(fid, None)
        else:
            self.G.up[fid] = had
