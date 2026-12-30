"""고객에게 영향을 주는 동작의 남용 후보 (진입점 단위).

위험한 함수 호출이 없어 주입 규칙에는 걸리지 않지만 서비스에서는 고위험인 결함:
  1. 발송·인증 요청 남용  — 문자·메일·푸시·음성·FIDO/MFA 인증 요청을 횟수 제한 없이 반복 (SMS 폭탄, 메일 폭탄, 인증 요청 폭주)
  2. 인증값 대입          — 인증번호·PIN·비밀번호 확인에 시도 횟수 제한이 없다
  3. 혜택 중복 처리       — 쿠폰·이벤트·포인트: 참여/사용 여부를 확인한 뒤 처리하는데 잠금·유일 조건이 없어 동시 요청으로 여러 번
  4. 혜택 무제한 사용     — 쿠폰·상품권을 적용하면서 사용 처리(1회 제한)를 하지 않는다
(CWE-799 상호작용 빈도 제어 누락 · CWE-770 · CWE-837 · CWE-362, OWASP API6 민감한 업무 흐름의 무제한 접근)

보는 것: 진입점 경로·처리 함수 이름, 진입점에서 닿는 함수(깊이 3)의 본문과 호출, 미들웨어·어노테이션·데코레이터.
모르는 것: 게이트웨이·WAF·통신사 쪽 제한, 다른 저장소(메시지 큐 뒤)의 발송, DB 스키마의 유일 조건 → 후보에 "코드에서 확인되지 않음"으로 적는다.
정규식을 쓰지 않는다 (낱말 집합과 문자열 검사만).
"""
from __future__ import annotations

import functools

from ..common import CHANGING, main_verb, trial
from .keys import _words as _name_words

# 경로·이름에 나오는 낱말 (소문자, 경로는 / - _ . 과 대소문자 경계로 나눈다)
SEND_WORDS = frozenset(("sms", "mms", "lms", "otp", "email", "mail", "mails", "emails", "push", "notify", "notification", "notifications",
                        "invite", "invitation", "invitations", "alimtalk", "kakaotalk", "ars", "voice", "fax", "newsletter",
                        "authcode", "sendcode", "verifycode", "verification", "resend", "certification", "authnum", "certnum"))
AUTHREQ_WORDS = frozenset(("fido", "fido2", "webauthn", "passkey", "mfa", "2fa", "twofactor", "totp", "biometric", "pin", "simpleauth"))
VERIFY_WORDS = frozenset(("verify", "verification", "confirm", "check", "validate", "auth", "authenticate", "login", "signin", "certify"))
VERIFY_STRONG = frozenset(("verify", "verification", "confirm", "authenticate", "login", "signin", "certify"))     # 이름만으로 확인 기능
SECRET_WORDS = frozenset(("otp", "code", "pin", "sms", "token", "fido", "mfa", "2fa", "totp", "passcode", "password", "passwd", "authcode",
                          "authnum", "certnum", "login", "signin", "twofactor"))
BENEFIT_WORDS = frozenset(("coupon", "coupons", "voucher", "vouchers", "promo", "promotion", "promotions", "giftcard", "gift", "gifts",
                           "event", "events", "participate", "participation", "participant", "redeem", "claim", "reward", "rewards",
                           "point", "points", "mileage", "attendance", "checkin", "lottery", "draw", "roulette", "raffle", "giveaway",
                           "vote", "votes", "referral", "referrals", "bonus", "cashback", "stamp", "stamps", "benefit", "benefits",
                           "apply", "enter", "entry", "join"))
# 한 번만이어야 하는 코드 (사용 처리가 있어야 한다)
ONCE_WORDS = frozenset(("coupon", "coupons", "voucher", "vouchers", "promo", "giftcard"))
CRUD_WORDS = frozenset(("edit", "update", "delete", "save", "create", "list", "search", "setting", "settings", "history", "manage", "management", "admin"))     # 쿠폰을 쓰는 것이 아니라 관리하는 화면
TAKE_WORDS = frozenset(("apply", "use", "redeem", "claim", "cart", "order", "orders", "checkout", "basket", "pay", "payment", "register", "download", "issue", "my"))
WEAK_BENEFIT = frozenset(("apply", "enter", "entry", "join", "event", "events", "check", "gift", "gifts", "point", "points"))   # 혼자서는 근거가 약한 낱말

RECIP_WORDS = frozenset(("phone", "mobile", "tel", "hp", "cell", "msisdn", "email", "mail", "to", "recipient", "receiver", "address",
                         "phonenumber", "cellphone", "handphone"))
# sendMessage · sendText · sendCode 는 내부 메시지 큐·채팅에도 쓰는 이름이라 넣지 않는다 (수신 채널이 드러나는 낱말만)
SEND_KINDS = ("sms", "mms", "lms", "mail", "email", "otp", "push", "notification", "alimtalk", "kakao", "verificationcode", "authcode",
              "verification", "invite", "invitation", "fax", "voice", "authnum", "certnum")
SEND_RECV = ("twilio", "messages", "sns", "ses", "mailer", "mail", "smtp", "sms", "fcm", "apns", "messaging", "aligo", "coolsms", "nurigo",
             "sens", "kakao", "mailgun", "sendgrid", "mailsender", "notifier", "notification", "pusher", "vonage", "nexmo", "postmark")
SEND_VERBS = frozenset(("create", "send", "publish", "sendmessage", "send_message", "sendmail", "send_mail", "send_email", "sendemail",
                        "deliver", "deliver_now", "deliver_later", "sendasync", "send_async", "sendtext", "notify", "push", "dispatch"))

LIMIT_TOKENS = ("ratelimit", "rate_limit", "rate-limit", "throttl", "limiter", "captcha", "turnstile", "cooldown", "cool_down", "bucket4j",
                "slowdown", "toomanyrequests", "too many", "too_many", "retry-after", "retry_after", "resend_interval", "resendinterval",
                "last_sent", "lastsent", "sent_at", "sentat", "daily_limit", "dailylimit", "send_count", "sendcount", "sent_count",
                "request_count", "requestcount", "per_minute", "perminute", "per_day", "perday", "setnx", "quota")
# 여러 번 틀려 보지 못하게 하는 것. 횟수를 세는 이름은 여기 넣지 않는다: 세기만 하고 막지 않는 코드가 있어 tries.py 가 견주는 줄을 찾는다.
# 보낸 때(sent_at)는 유효 시간을 보는 데 쓰는 값이라 시도 제한이 아니다
GUESS_TOKENS = ("ratelimit", "rate_limit", "rate-limit", "throttl", "limiter", "captcha", "turnstile", "cooldown", "cool_down", "bucket4j", "slowdown", "toomany", "too many", "too_many", "retry-after", "retry_after",
                "per_minute", "perminute", "quota", "lockout", "locked", "lock_until", "lockuntil", "isblocked", "is_blocked", "lock_yn", "lockyn", "lock_at", "lockat", "accountlock", "account_lock", "acctlock",
                "loginlock", "login_lock", "횟수를 초과", "횟수 초과", "횟수를 넘")
QUERY_TOKENS = ("existsby", ".exists(", "exists(", ".count(", "countby", "ispresent(", "findone(", "find_one(", ".first(", "findfirst(",
                "findby", "get_or_none(", "filter_by(", ".filter(", ".where(", "selectone(", "select_one(", "fetchone(", "queryforobject(",
                "findunique(", ".get(", "find(")
WRITE_TOKENS = (".add(", ".save(", "insert", ".create(", ".update(", " += ", " -= ", ".persist(", ".merge(", ".put(", "execute(", ".set",
                ".give(", ".grant(", ".issue(", ".increment(", ".decrement(", "push(", ".commit(", ".flush(")
ONCE_GUARD = ("integrityerror", "duplicatekey", "duplicate key", "duplicateentry", "uniqueviolation", "constraintviolation", "on conflict",
              "insert ignore", "on duplicate", "upsert", "setnx", "nx=true", "redlock", "synchronized", "idempot", "serializable",
              "for update", "select_for_update", "with_for_update", "lockforupdate", "@lock", "pessimistic", "@version", "advisory",
              ".lock(", "trylock(", "acquire(", "getlock(", "mutex", "unique")
USED_TOKENS = ("used", "is_use", "isuse", "use_count", "usecount", "usage", "consumed", "redeemed", "redeem_at", "redeemedat", "couponuse",
               "coupon_use", "couponhistory", "coupon_history", "issued", "expire", "disabled", "invalidate", ".delete(", ".remove(",
               "status", "state", "spent", "applied", "claimed", "remaining", "quantity", "stock", "max_use", "maxuse", "limit")


# 경로 이름만으로 볼 때: 메일·알림을 '보내는' 것이 아니라 다루는 기능 (읽음 표시·환경설정·템플릿·차단 목록·주소 변경·기록)
MANAGE_WORDS = frozenset(("read", "mark", "find", "list", "search", "template", "templates", "preference", "preferences", "setting", "settings",
                          "blocklist", "blacklist", "whitelist", "allowlist", "log", "logs", "history", "change", "update", "edit", "save",
                          "delete", "duplicate", "quiz", "secret", "finish", "complete", "completed", "transfer", "simulate", "contacts", "disable",
                          "unsubscribe", "count", "archive"))
ASK_WORDS = frozenset(("send", "resend", "request", "issue", "sendcode", "authcode"))


# 로그 문구("login attempt")·화면 글자에도 흔한 낱말은 문자열 밖(이름·코드)에 있을 때만 제한으로 본다
LOOSE_TOKENS = frozenset(("attempt", "locked", "lockout", "quota", "captcha"))
IMPORT_HEADS = ("import ", "from ", "use ", "using ", "require ", "require_once", "include ", "include_once")


def code_only(lines, strings: bool = True, lower: bool = True) -> str:
    """주석·import 를 뺀 본문 (lower: 소문자로). strings=False 면 문자열 안의 글자도 뺀다"""
    out, block = [], ""
    for ln in lines:
        s = ln.strip()
        if block:
            if block not in s:
                continue
            s, block = s.split(block, 1)[1], ""
        if s.startswith(("#", "//", "*", "--", "<!--")) and not s.startswith("#["):
            continue
        for q in ('"""', "'''"):
            if s.startswith(q):
                if q not in s[3:]:
                    block = q
                s = ""
        if s.startswith("/*"):
            if "*/" not in s:
                block = "*/"
                continue
            s = s.split("*/", 1)[1]
        if s.startswith(IMPORT_HEADS) and "(" not in s:
            continue
        if '"' not in s and "'" not in s and "`" not in s and "//" not in s and "#" not in s:          # 글자마다 볼 것이 없는 줄이 거의 모두다
            out.append(s)
            continue
        buf, q, i = [], "", 0
        while i < len(s):
            ch = s[i]
            if q:
                if ch == "\\":
                    if strings:
                        buf.append(s[i:i + 2])
                    i += 2
                    continue
                if ch == q:
                    q = ""
                    buf.append(ch)
                elif strings:
                    buf.append(ch)
            elif ch in "\"'`":
                q = ch
                buf.append(ch)
            elif s.startswith("//", i) and (i == 0 or s[i - 1] in " ;{})") or ch == "#" and i and s[i - 1] == " " and s[i + 1:i + 2] == " ":
                break
            else:
                buf.append(ch)
            i += 1
        out.append("".join(buf))
    return "\n".join(out).lower() if lower else "\n".join(out)


def words_of(s: str) -> set:
    """경로·이름을 낱말로 (send-code / sendCode / send_code → send, code + 붙인 꼴 sendcode)"""
    return set(_words_of(s or ""))


@functools.lru_cache(maxsize=100_000)
def _words_of(s: str) -> frozenset:
    s = (s or "").rstrip("!?").replace("e-mail", "email").replace("E-mail", "email").replace("2FA", "2fa")
    out, cur, parts, fine = set(), "", [], []
    for seg in s.replace("-", "/").replace("_", "/").replace(".", "/").replace(":", "/").replace("{", "/").replace("}", "/") \
            .replace("<", "/").replace(">", "/").replace(" ", "/").replace("#", "/").split("/"):
        if not seg:
            continue
        sub, cur = [], ""
        for ch in seg:
            if ch.isupper() and cur and not cur[-1].isupper():
                sub.append(cur)
                cur = ch
            else:
                cur += ch
        if cur:
            sub.append(cur)
        small = []                                           # 줄임말 뒤에 붙은 낱말도 떼어 본다: MCPAllowed → mcp, allowed · sendSMSCode → send, sms, code (IPs · URLs · OAuth 는 그대로)
        for x in sub:
            k = next((i for i, ch in enumerate(x) if not ch.isupper()), len(x))
            small += [x[:k - 1], x[k - 1:]] if k >= 3 and len(x) - k >= 2 and x[k:k + 2].isalpha() else [x]
        sub, small = [x.lower() for x in sub], [x.lower() for x in small]
        out.update(sub)
        out.update(small)
        out.add("".join(sub))
        parts.append(sub)
        fine.append(small)
    for them in (parts, fine) if parts != fine else (parts,):
        flat = [w for sub in them for w in sub]
        for a, b in zip(flat, flat[1:]):
            out.add(a + b)
    return frozenset(out)


# 인증값이 아닌 '코드' (통화·국가·언어·상태 코드 …)
OTHER_CODE = frozenset(("currency", "country", "locale", "language", "lang", "status", "error", "err", "exit", "response", "http", "zip", "postal", "area",
                        "attribute", "promotion", "product", "channel", "region", "province", "state", "return", "key", "char", "type", "source", "qr"))
_PLAIN = OTHER_CODE | {"result", "hash", "post", "bar", "uni", "e", "ex", "exc", "exception", "res", "resp", "reason", "event", "signal", "keyboard"}
_ANSWERS = ("code", "otp", "token", "password", "passwd", "passcode", "secret")


def answer_line(line: str, lang: str = "") -> bool:
    """틀리면 다시 넣어 볼 수 있는 값(인증번호·비밀번호)을 견주는 줄인가. 주소를 적은 줄(@PostMapping 의 pin)과 전자서명을 확인하는 줄은 아니다"""
    s = line.strip()
    low = s.lower()
    if not any(x in low for x in ("==", "!=", "equals(", "compare", "verify", "check", "matches(")):
        return False
    if s.startswith("@") and lang != "ruby":
        k = next((i for i, ch in enumerate(s[1:], 1) if not (ch.isalnum() or ch in "_.")), len(s))
        if s[k:k + 1] in ("", "("):
            return False
    before = ""                                              # 바로 앞의 이름: err.code, response.code
    for name in "".join(ch if ch.isalnum() or ch in "_." else " " for ch in s.replace("->", ".").replace("?.", ".")).split():
        for part in name.split("."):
            w = [before, *_name_words(part)]
            for i, x in enumerate(w[1:], 1):
                if x == "pin" or x.startswith("otp"):
                    return True
                a = next((a for a in _ANSWERS if x.endswith(a)), "")
                if a and not (a == "code" and (x.endswith(("decode", "encode")) or (x[:-4] if x != a else w[i - 1]) in _PLAIN)):
                    return True
            before = w[-1]
        before = ""
    return False


def _has(text: str, tokens) -> str:
    for t in tokens:
        if t in text:
            return t
    return ""


def send_call(c: dict) -> str:
    """발송 호출이면 무엇을 보내는지 적은 문자열"""
    n = (c.get("name") or "").split(".")[-1].lower()
    r = (c.get("recv") or "").lower()
    if n.startswith("send") or n.startswith("deliver") or n.startswith("notify") or n.startswith("dispatch") or n.startswith("publish"):
        k = _has(n, SEND_KINDS)
        if k:
            return k
    if n in SEND_VERBS:
        k = sorted(words_of(c.get("recv") or "") & set(SEND_RECV))       # 낱말 단위 (releaseService 의 'ses' 는 아님)
        # notificationRepository.create(…) · prisma.messages.create(…) 는 레코드 저장이다. messages.create 가 발송인 것은 client.messages (Twilio)
        if n == "create" and k and set(k) <= {"messages", "notification", "messaging", "mail"} and \
                not words_of(c.get("recv") or "") & {"client", "twilio", "plivo", "vonage"}:
            k = []
        if k:
            return k[0]
        code = (c.get("code") or "").lower()
        if n in ("post", "create", "send", "publish") and ("http" in code or "url" in code):
            return _has(code, ("sms", "alimtalk", "sendmail", "/mail", "/push", "/message"))
    if n in ("post", "request", "fetch") or r in ("requests", "axios", "http", "resttemplate", "webclient"):
        code = (c.get("code") or "").lower()
        if "http" in code:
            return _has(code, ("sms", "alimtalk", "sendmail", "/mail/send", "/push/send"))
    return ""


_VALUE = frozenset(("coupon", "coupons", "couponcode", "voucher", "vouchers", "giftcard", "giftcards", "gift", "gifts", "promo", "promos", "promocode", "promotion", "promotions", "redeem", "redemption"))
_CASHY = frozenset(("giftcard", "giftcards", "gift", "voucher", "vouchers"))          # 번호가 곧 돈인 것
_ASKED = frozenset(("find", "get", "load", "fetch", "lookup", "search", "query", "select", "where", "by", "check", "validate", "verify", "redeem", "apply", "use", "claim", "exists", "first", "one", "single", "filter", "resolve", "retrieve", "read"))
_MADE = frozenset(("create", "insert", "save", "update", "delete", "remove", "log", "info", "debug", "warn", "error", "json", "send", "render", "format", "set", "push", "add", "generate", "new", "store", "import", "export"))
_MINE = frozenset(("user", "userid", "customer", "customerid", "member", "memberid", "owner", "ownerid", "account", "accountid"))


def code_lookup(L, reach: list, near: set) -> tuple | None:
    """요청이 보낸 쿠폰 · 상품권 번호 하나로 기록을 찾는 자리 → (함수, 줄, 줄의 글, 값의 이름, 돈이 든 번호인가)"""
    from .conds import picks_of
    from .limits import codey
    g, picks = L.g, picks_of(L)
    for rf in reach:
        fn = g.funcs[rf]
        body = L.src.body(fn)
        low = "\n".join(l for _n, l in body).lower()
        if not (near & _VALUE or any(w in low for w in ("coupon", "voucher", "gift", "promo"))) or not any(w in low for w in ("code", "number", "pin", "serial", "voucher", "coupon")):
            continue
        b, got = L._reader.of(fn), picks.of(rf)
        if b is None or not (got.vals or got.objs):
            continue
        for c in b.calls:
            name = words_of(c.name.rpartition(".")[2].rpartition("::")[2])
            if not name & _ASKED or name & _MADE or c.recv == "new" or not c.nodes:
                continue
            inside = [p for p in b.puts if p.pair and c.node.start_byte <= p.node.start_byte and p.node.end_byte <= c.node.end_byte]
            if any(words_of(p.to) & _MINE for p in inside) or any(words_of(a) & _MINE for a in c.args):          # 내 쿠폰만 찾는다
                continue
            around = near | words_of(c.recv) | words_of(c.name) | (words_of(fn.get("cls") or "") if rf == reach[0] else set())
            for n, to in [*((p.val, p.to) for p in inside), *((x, "") for x in c.nodes)]:
                key = picks.picks(b, n, got) if n is not None else ""
                if key and (codey(key) or words_of(key) <= {"number", "num", "no", "serial", "pin"}) and (around | words_of(key) | words_of(to)) & _VALUE:          # /giftcard/balance 의 number 는 상품권 번호다
                    seen = around | words_of(key) | words_of(to)
                    return rf, c.line, next((l.strip() for no, l in body if no == c.line), ""), key, bool(seen & _CASHY)
    return None


_MAKERS = ("ratelimit(", "ratelimiter(", "slowdown(", "ratelimit.", "ratelimiter.", "limiter(", "throttle(", "ratelimitermemory(", "ratelimiterredis(", "expressbrute(", "bruteforce.")


def limiter_names(L, repo: str) -> set:
    """횟수 제한을 담은 이름들: const loginLimit = rateLimit({…}) · exports.strict = limiter({…}). 라우트에는 이름만 적힌다"""
    got = L.__dict__.setdefault("_limiters", {})
    if repo not in got:
        out = got[repo] = set()
        for f in L.g.repo_files.get(repo) or []:
            if not f.endswith((".js", ".ts", ".mjs", ".cjs", ".tsx", ".go", ".py")) or trial("/" + f):
                continue
            for l in L.src.lines(repo, f) or []:
                if "=" not in l and ":" not in l or len(l) > 400:
                    continue
                low = l.lower().replace("_", "").replace(" ", "")
                if (i := min((low.find(m) for m in _MAKERS if m in low), default=-1)) < 0:
                    continue
                head = l.split(":=")[0] if ":=" in l else l.split("=")[0] if "=" in l else l.split(":")[0]
                name = head.split(":")[0].strip().split(" ")[-1].rpartition(".")[2]
                if name.isidentifier() and low.find(name.lower().replace("_", "")) < i:
                    out.add(name)
    return got[repo]


def _screen_file(f: str) -> bool:
    from .features import _is_ui
    f = f.replace(chr(92), "/").lower()
    return not f.endswith((".php", ".phtml", ".html")) and "/server/" not in f and "/api/" not in f and _is_ui(f)


def _asks_first(body: list) -> bool:
    """이미 했는지를 조회로 확인하고 적는가: found = db.find(…) → if (found) … → save(…)"""
    names, asked = set(), False
    for _no, l in body:
        low = l.lower().strip()
        if low.startswith(("#", "//", "*")):
            continue
        if asked and _has(low, WRITE_TOKENS):
            return True
        test = low.startswith(("if", "elif", "} else if", "unless"))
        isq = bool(_has(low, QUERY_TOKENS))
        if isq and "=" in low and not test and not low.startswith(("return", "while")):
            v = low.split("=", 1)[0].strip().split(" ")[-1].strip("$@:")
            if v.isidentifier():
                names.add(v)
        asked = asked or test and (isq or bool(names & set("".join(ch if ch.isalnum() or ch == "_" else " " for ch in low).split())))
    return False


def abuse_candidates(L, fid: str, p: dict) -> list[dict]:
    from .logic import _ev, _key
    from .tries import told
    g, fn, e = L.g, L.g.funcs[fid], p["entry"]
    path, method = str(e.get("path") or ""), str(e.get("method") or "").upper()
    if method in ("OPTIONS", "HEAD", "EVENT", "MCP", "TOOL"):
        return []
    label = L.label(fid)
    pw = words_of(path)
    nw = pw | words_of(label.split(".")[-1])
    if _screen_file(fn["file"]):
        return []                                    # 브라우저에서 도는 화면 코드 · 시험용 가짜 서버
    reach = [rf for rf, d, _ in L.reach(fid) if d <= 3 and rf in g.funcs and g.funcs[rf].get("kind") != "mybatis"]
    verifyish = bool(nw & VERIFY_STRONG) or bool(nw & VERIFY_WORDS and nw & SECRET_WORDS)
    coded = any(words_of(str(i.get("name") or "")) & _VALUE for i in p.get("inputs") or [])
    interesting = verifyish or coded or nw & (SEND_WORDS | AUTHREQ_WORDS | BENEFIT_WORDS)
    sends = []
    for rf in reach:
        for c in g._calls_by_caller.get(rf, []):
            k = send_call(c)
            if k:
                sends.append((rf, c, k))
    if not interesting and not sends:
        return []
    bodies = {rf: L.src.body(g.funcs[rf]) for rf in reach}
    head = " ".join(str(a.get("name")) + " " + " ".join(map(str, a.get("args", []))) for a in fn.get("annotations", []) or [])
    fl, above, i = L.src.lines(fn["repo"], fn["file"]), [], fn["line"] - 1
    if 0 < i <= len(fl):
        above.append(fl[i - 1])                      # 선언 줄 (라우트 등록과 같은 줄에 미들웨어가 온다)
    while i - 1 > 0 and fl[i - 2].strip().startswith(("@", "#[", "[")) and len(above) < 12:      # 바로 위에 붙은 데코레이터·어노테이션만
        i -= 1
        above.append(fl[i - 1])
    # 여러 줄로 쓴 데코레이터: 선언 위로 빈 줄·다른 코드가 나올 때까지 모아 두고, 가장 위의 @ 부터 넣는다
    block, j = [], fn["line"] - 2
    while j >= 0 and len(block) < 25 and fl[j:j + 1] and fl[j].strip() and not fl[j].strip().startswith(("def ", "return", "}", "class ")):
        block.append(fl[j])
        j -= 1
    tops = [k for k, l in enumerate(block) if l.strip().startswith(("@", "#["))]
    if tops:
        above.append(code_only(reversed(block[:tops[-1] + 1])))
    ctx = (str(e.get("note") or "") + " " + head + " " + " ".join(above) + " " + str(e.get("code") or "")).lower()
    if (mws := [str(m[0])[:60] for m in e.get("mws") or () if m]) and any(m.rpartition(".")[2].strip("()") in limiter_names(L, fn["repo"]) for m in mws):          # app.post('/login', strict, login) 의 strict 가 횟수 제한이다
        ctx += " ratelimit"
    text = ctx + "\n" + "\n".join(code_only([l for _n, l in b]) for b in bodies.values())
    names = ctx + "\n" + "\n".join(code_only([l for _n, l in b], strings=False) for b in bodies.values())
    # 진입점 파일의 전역 미들웨어 (app.use(limiter))
    for ln in [l for f in dict.fromkeys((e.get("file") or fn["file"], fn["file"])) for l in L.src.lines(fn["repo"], f)]:
        low = ln.lower()
        if ".use(" in low and _has(low, LIMIT_TOKENS) or "throttleslogins" in low and ln[:1].isspace():
            text += "\n" + low
            names += "\n" + low
    auth = (p.get("auth") or {}).get("status")
    open_ = auth in ("PUBLIC", "UNKNOWN")
    inputs = {str(i.get("name") or "").lower().replace("_", "") for i in p.get("inputs") or []}
    recip = sorted(i for i in inputs if i in RECIP_WORDS or any(i.endswith(w) for w in ("phone", "email", "mobile", "phonenumber")))
    changing = main_verb(method) in (*CHANGING, "ANY", "")
    out = []

    seen = L.__dict__.setdefault("_abuse_seen", set())

    def cand(sub, prio, score, title, file, line, flags, evidence, questions, how):
        if (fn["repo"], file, line, sub) in seen:        # 같은 자리를 여러 진입점이 지나면 처음 한 건만
            return
        seen.add((fn["repo"], file, line, sub))
        out.append({"key": _key("ABUSE", fn["repo"], fn["file"], label, method, path, sub), "type": "ABUSE", "cat": "ABUSE", "priority": prio,
                    "score": score, "title": f"{method} {path} — {title}", "repo": fn["repo"], "file": file, "line": line, "fid": fid,
                    "fn": label, "entry": L._entry_info(fid, p), "flags": flags, "evidence": evidence[:8],
                    "facts": {"abuse": sub, "auth": auth, "recipient_inputs": recip},
                    "questions": questions, "request_template": L._request(fid, p, mode="plain") + "\n\n# DAST: " + how})

    def limited(tokens) -> str:
        return next((t for t in tokens if t in (names if t in LOOSE_TOKENS else text)), "")

    limit = limited(LIMIT_TOKENS)
    unseen = "게이트웨이·WAF·전역 설정의 제한은 코드에서 확인되지 않음 — 운영 설정을 확인"

    # 1. 발송·인증 요청 남용
    send_path = pw & SEND_WORDS
    authreq = pw & AUTHREQ_WORDS
    # 경로 이름만으로 볼 때: 확인 기능(verify-otp, check-otp)은 2번이 맡고, 삭제 요청은 발송이 아니다
    # push·pin 은 git push, 글 고정에도 쓰는 말이다. 그쪽 낱말이 같이 있으면 근거로 세지 않는다
    if pw & {"mirror", "mirrors", "git", "commit", "commits", "branch", "pull", "repo", "registry", "stream", "publish"}:
        send_path = send_path - {"push"}
    if pw & {"issue", "issues", "move", "post", "posts", "comment", "comments", "board", "unpin", "message", "messages", "project", "projects"}:
        authreq = authreq - {"pin"}
    # PHP 파일 하나가 곧 경로인 앱: 요청을 읽지 않는 클래스·화면 조각 파일은 기능이 아니다
    if fn["name"] == "<file>" and not sends and not any(w in text for w in ("$_post", "$_get", "$_request", "php://input", "request")):
        send_path = authreq = frozenset()
    # 밖의 서비스가 알려 오는 주소(결제 통지 · 웹훅)의 notify 는 우리가 보내는 것이 아니다
    told_us = bool(p.get("signed") or p.get("paid") or pw & {"webhook", "webhooks", "callback", "ipn", "hook"} or pw & {"notify", "notification"} and pw & {"payment", "payments", "pay", "order", "orders", "alipay", "wechat", "wechatpay", "wxpay", "stripe", "paypal", "toss", "refund"})
    by_name = (send_path or authreq) and changing and method != "DELETE" and not verifyish and not told_us and \
        (bool(nw & ASK_WORDS) or not nw & MANAGE_WORDS)
    if (sends or by_name) and not limit:
        if sends:
            rf, c, kind = sends[0]
            rfn = g.funcs[rf]
            file, line = rfn["file"], c.get("line") or rfn["line"]
            ev = [_ev("send", f"발송 호출 ({kind})", rfn["repo"], rfn["file"], x.get("line") or 0, x.get("code") or "") for _r, x, _k in sends[:4]]
            what = f"발송 호출({kind})까지 도달"
        else:
            file, line, ev = fn["file"], fn["line"], []
            what = "경로 이름이 발송·인증 요청 기능 (" + ", ".join(sorted(send_path | authreq)) + ")"
        flags = [what, "횟수 제한(요청 제한 미들웨어·캡차·재발송 대기 시간·발송 횟수 카운터)이 보이지 않음"]
        if open_:
            flags.append("인증 " + ("없이" if auth == "PUBLIC" else "여부 미확인 상태로") + " 호출 가능")
        if recip:
            flags.append("수신자를 요청이 정함: " + ", ".join(recip[:4]) + " → 임의의 번호·주소로 반복 발송 가능")
        flags.append(unseen)
        strong = bool(sends) and (open_ or bool(recip))
        cand("send", "P1" if strong else "P2", 8 + (2 if open_ else 0) + (1 if recip else 0) if sends else 5,
             "횟수 제한 없는 발송·인증 요청 (문자·메일 폭탄, 인증 요청 폭주)", file, line, flags, ev,
             ["같은 수신자에게 연속으로 요청하면 매번 발송되는가? (수신자별·계정별·IP별 제한, 재발송 대기 시간, 일일 상한)",
              "수신자를 요청 값으로 바꿀 수 있는가? 가입하지 않은 번호·주소로도 발송되는가?",
              "발송 한 건당 과금되는 채널인가? (문자·음성·알림톡)"],
             "같은 수신자로 30회 연속 전송해 모두 발송되는지, 수신자만 바꿔 반복되는지 확인")

    # 2. 인증값 대입: 확인 기능인데 시도 횟수 제한이 없다
    tried, how = told([l for b in bodies.values() for l in code_only([l for _n, l in b], lower=False).split("\n")]) if verifyish and changing and not sends and not limited(GUESS_TOKENS) else ("막는다", "")
    if tried != "막는다":
        cmp_line = None
        for rf, b in bodies.items():
            for no, l in b:
                if answer_line(l, g.funcs[rf].get("lang") or ""):
                    cmp_line = (rf, no, l.strip())
                    break
            if cmp_line:
                break
        if cmp_line:
            rf, no, l = cmp_line
            rfn = g.funcs[rf]
            cand("guess", "P1" if open_ else "P2", 7 + (2 if open_ else 0),
                 "시도 횟수 제한 없는 인증값 확인 (인증번호·비밀번호 대입)", rfn["file"], no,
                 [f"틀린 횟수를 세기만 하고 그 횟수를 보고 막는 곳이 보이지 않음: {how[:120]}" if tried else "인증값을 비교하는데 실패 횟수 확인·잠금·요청 제한이 보이지 않음", unseen],
                 [_ev("compare", "인증값 비교", rfn["repo"], rfn["file"], no, l)],
                 ["틀린 값을 계속 보내도 차단되지 않는가? (6자리 인증번호는 최대 100만 번이면 맞는다)",
                  "실패 후 인증값이 폐기·재발급되는가? 유효 시간은?",
                  "반대로, 실패 횟수로 계정을 잠근다면 남의 계정을 일부러 잠글 수 있는가?"],
                 "틀린 인증값으로 100회 이상 시도해 차단·지연이 생기는지 확인")

    # 3·4. 혜택 중복 처리 / 무제한 사용
    ben = nw & BENEFIT_WORDS
    if ben and changing and (ben - WEAK_BENEFIT or len(ben) >= 2 or any(w in text for w in ("coupon", "reward", "point", "event"))):
        rf, pair = L.races.near_pair(reach)                  # 확인하는 줄과 바꾸는 줄의 짝 (races.py)
        if pair is not None:
            L.__dict__.setdefault("_dup_told", set()).add(rf)
            rfn = g.funcs[rf]
            cand("dup", "P2" if pair.half else "P1", 8 if pair.half else 9 + (1 if open_ else 0),
                 "참여·사용 여부를 확인한 뒤 처리 — 동시 요청으로 여러 번 참여·사용 (" + ", ".join(sorted(ben)[:3]) + ")", rfn["file"], L.races.spot(rfn, pair),
                 L.races.flags(rf, pair), [_ev(k, d, rfn["repo"], f or rfn["file"], no, c) for k, d, f, no, c in L.races.shown(rfn, pair)],
                 ["같은 요청을 동시에 20~50개 보내면 확인을 모두 통과해 여러 번 참여·지급되는가?",
                  "유일 조건 위반이 나면 이미 지급한 포인트·쿠폰이 되돌려지는가?"],
                 "같은 요청을 동시에 20~50개 전송 (HTTP/2 단일 패킷 또는 병렬 클라이언트)")
        elif ben & ONCE_WORDS and not _has(text, USED_TOKENS) and not _has(text, ONCE_GUARD) and not any(x in L.races.calm or x in L.races.sealed for x in reach) and not any(_asks_first(b) for b in bodies.values()) and not (nw & CRUD_WORDS and not nw & TAKE_WORDS):
            wr = next(((rf, no, l.strip()) for rf, b in bodies.items() for no, l in b if _has(l.lower(), WRITE_TOKENS)), None)
            if wr:
                rf, no, l = wr
                rfn = g.funcs[rf]
                cand("unlimited", "P1", 9,
                     "사용 처리 없는 혜택 적용 — 같은 쿠폰·코드를 계속 사용 (" + ", ".join(sorted(ben & ONCE_WORDS)) + ")", rfn["file"], no,
                     ["쿠폰·코드를 조회해 적용하는데 사용 여부 확인도, 사용 기록(사용 표시·수량 차감·삭제)도 보이지 않음",
                      "같은 주문·같은 사용자에 반복 적용하거나 여러 주문에 재사용할 수 있는지 확인"],
                     [_ev("write", "혜택 적용", rfn["repo"], rfn["file"], no, l)],
                     ["같은 쿠폰 코드로 요청을 두 번 보내면 두 번 다 할인·지급되는가?",
                      "쿠폰의 소유자·유효 기간·최소 금액·대상 상품을 서버가 확인하는가?", "금액이 0 미만으로 내려갈 수 있는가?"],
                     "같은 요청을 순서대로 여러 번 전송해 할인·지급이 누적되는지 확인")
    # 2-2. 쿠폰 · 상품권 번호 대입: 번호 하나로 기록을 찾아 주는데 횟수 제한이 없다
    if (coded or nw & _VALUE) and method != "DELETE" and not nw & {"admin", "manage", "management"} and not any(r["kind"] != "deny" for r in p.get("role") or []) and not any(c["facts"]["abuse"] == "guess" for c in out) and \
            not limited(GUESS_TOKENS) and not limited(LIMIT_TOKENS) and (hit := code_lookup(L, reach, nw)):
        rf, no, l, key, cash = hit
        rfn = g.funcs[rf]
        if same := next((c for c in out if c["facts"]["abuse"] in ("dup", "unlimited")), None):          # 같은 기능에 줄을 하나 더 적지 않는다
            same["flags"].append(f"횟수 제한도 보이지 않는다: 요청의 `{key}` 를 바꿔 가며 보내면 쓸 수 있는 번호를 맞혀 볼 수 있다")
            return out
        cand("guess", "P1" if open_ and cash else "P2" if open_ or cash else "P3", 9 if open_ and cash else 7 if open_ or cash else 4,
             f"횟수 제한 없이 {'상품권' if cash else '쿠폰'} 번호를 확인해 준다 (번호 대입)", rfn["file"], no,
             [f"요청의 `{key}` 하나로 {'상품권' if cash else '쿠폰'}을 찾아 있는지 없는지를 알려 준다. 틀린 번호를 몇 번이든 보낼 수 있다", unseen],
             [_ev("compare", "보낸 번호로 찾는 자리", rfn["repo"], rfn["file"], no, l)],
             ["번호가 얼마나 긴가, 순서대로 매기거나 짧은 낱말로 만드는가? (짧으면 몇 시간 안에 모두 맞혀 본다)", "찾은 번호로 바로 할인 · 잔액 사용이 되는가? 소유자나 비밀번호(PIN)를 함께 확인하는가?",
              "틀린 번호와 맞는 번호의 답이 다른가?"],
             "없는 번호로 100회 이상 연속 전송해 차단 · 지연이 생기는지 확인")
    return out


# ----------------------------------------------------------------------------- 저장소 전체: 진입점과 이어지지 않아도 보는 것
# 겹쳐 실행되면 돈·수량이 틀어지는 값. 흔한 낱말(count · limit · amount · total)은 넣지 않는다
MONEY_WORDS = frozenset(("balance", "wallet", "credit", "credits", "stock", "inventory", "mileage", "coupon", "voucher", "giftcard", "quota"))
USE_COUNT = frozenset(("used", "usage", "usages", "usagecount", "usecount", "timesused", "redemptions", "redemption"))
SAVE_TOKENS = (".save(", "->save(", ".update(", "->update(", ".persist(", ".flush(", ".commit(", "updatebyid(", "saveandflush(", "update ")
NOT_MONEY = frozenset(("balancer", "loadbalancer", "loadbalance", "stylesheet"))


def _assign(low: str) -> tuple[str, str]:
    """`v = 식` → (v, 식) (비교·화살표·+= 는 아님)"""
    i = low.find("=")
    if i <= 0 or low[i + 1:i + 2] in ("=", ">") or low[i - 1] in "!<>+-*/%=|&.?":
        return "", ""
    left = low[:i].rstrip(" :").split(" ")[-1].strip("$@")
    return (left, low[i + 1:].strip()) if left.replace(".", "").replace("->", "").replace("_", "").isalnum() else ("", "")


def _minus_plus(expr: str, v: str) -> bool:
    """식에서 v 가 덧셈·뺄셈의 피연산자인가"""
    s = "".join(ch for ch in expr if ch not in " ()$")
    i = s.find(v)
    while i != -1:
        before, after = s[i - 1:i], s[i + len(v):i + len(v) + 1]
        nxt = s[i + len(v) + 1:i + len(v) + 2]
        if not (before.isalnum() or before == "_") and (after in ("+", "-") and nxt not in ("+", "-", ">", "=") or before in ("+", "-") and i > 1 and not (after in (".", ":", "[") or after.isalnum() or after == "_" or after + nxt == "->")) or \
                s.startswith((".subtract", ".minus", ".plus", ".add"), i + len(v)):
            return True
        i = s.find(v, i + 1)
    return False


def lost_update(body: list) -> tuple | None:
    """한 함수 안에서: 잔액·재고를 변수로 읽음 → 그 변수로 더하기/빼기 → 저장. → (읽은 줄, 계산한 줄, 저장한 줄)"""
    reads, calc = {}, None
    for no, l in body:
        raw = l.strip()
        if raw.startswith(("#", "//", "*", "/*")):
            continue
        low = raw.lower()
        if calc and no > calc[0] and _has(low, SAVE_TOKENS):
            return calc[2], calc[:2], (no, raw)
        v, rhs = _assign(raw)
        if not v:
            continue
        for rv, rd in reads.items():
            if not calc and _minus_plus(rhs, rv):
                calc = (no, raw, rd)
                break
        w = words_of(v) | words_of(rhs.split("(")[0])
        # 읽기: 다른 곳(객체·조회)에서 가져온 값. 숫자·인자 가공은 아님
        if w & MONEY_WORDS and not w & NOT_MONEY and ("." in rhs or "->" in rhs or "::" in rhs or "[" in rhs) and not rhs[:1].isdigit() \
                and not _minus_plus(rhs, v):
            reads.setdefault(v, (no, raw))
    return None


def use_counter(fn: dict, calls: list) -> dict | None:
    """쿠폰·프로모션의 사용 횟수를 객체에서 하나 올리는 호출 (coupon.incrementUsed()) — 한도 확인과 저장이 떨어져 있다"""
    for c in calls:
        ws = words_of(c.get("name") or "")
        if ws & USE_COUNT and ws & {"increment", "increase", "incr", "inc", "add", "bump"} and (c.get("recv") or "") and \
                (words_of(c.get("recv") or "") | words_of(fn.get("cls") or "")) & {"coupon", "coupons", "voucher", "promotion", "promo", "giftcard"}:
            return c
    return None


def repo_candidates(L, known=()) -> list[dict]:
    """진입점에서 이어지지 않는 함수까지 포함해 한 함수 안에서 끝나는 근거만으로 찾는 중복 처리 후보.
    known: 이미 나온 후보 — 남용(dup) 후보의 근거가 이 함수 안에 있으면 다시 내지 않는다."""
    from .logic import ATOMIC_SQL, LOCK_RE, _ev, _key
    g, out = L.g, []
    told: dict = {}
    for c in known:
        if (c.get("facts") or {}).get("abuse") == "dup":          # RACE 는 근거가 약해 뒤로 미룬 목록에 가므로 여기서 막지 않는다
            for v in [c] + (c.get("evidence") or []):
                told.setdefault((c.get("repo"), v.get("file")), set()).add(v.get("line") or 0)
    spots = set()
    for fid, fn in sorted(g.funcs.items(), key=lambda x: x[1].get("kind") == "file"):          # 파일 전체는 맨 나중에: 안쪽 함수에서 이미 적은 줄을 되풀이하지 않는다
        if fn.get("kind") == "mybatis" or trial((fn["file"] or "").replace("\\", "/")) or fid in L.races.pairs or fid in L.races.calm:          # 확인과 바꾸기를 짝지어 이미 판정했다
            continue
        body = L.src.body(fn)
        joined = "\n".join(l for _n, l in body)
        low = joined.lower()
        uc = use_counter(fn, g._calls_by_caller.get(fid, [])) if "used" in low or "usage" in low or "redemption" in low else None
        if not uc:
            continue
        # 잠금은 이 함수나 바로 부르는 함수에 있으면 된다
        if body and any(body[0][0] <= n <= body[-1][0] for n in told.get((fn["repo"], fn["file"]), ())):
            continue
        callers = sorted({e["src"] for e in g.rev.get(fid, []) if e["type"] == "call"})
        around = [joined] + ["\n".join(l for _n, l in L.src.body(g.funcs[c])) for c in callers[:6] if c in g.funcs]
        if any(LOCK_RE.search(x) or ATOMIC_SQL.search(x) or _has(x.lower(), ONCE_GUARD) for x in around):
            continue
        lab = L.label(fid)
        line, what = uc.get("line") or fn["line"], "쿠폰·프로모션 사용 횟수를 메모리에서 올림"
        ev = [_ev("write", "사용 횟수 증가", fn["repo"], fn["file"], line, uc.get("code") or "")]
        if (fn["repo"], fn["file"], line) in spots:
            continue
        spots.add((fn["repo"], fn["file"], line))
        out.append({"key": _key("ABUSE", fn["repo"], fn["file"], lab, "dup-fn"), "type": "ABUSE", "cat": "ABUSE", "priority": "P2", "score": 7,
                    "title": f"{lab} — {what} (동시 요청으로 이중 사용)", "repo": fn["repo"], "file": fn["file"], "line": line, "fid": fid, "fn": lab,
                    "entry": {"method": None, "path": None, "framework": None, "file": fn["file"], "line": fn["line"], "exposure": "",
                              "auth": "", "auth_detail": "", "external_paths": []}, "flags": [what + ": 동시에 들어온 요청이 같은 옛 값을 보고 각자 저장한다",
                                             "이 함수와 바로 부르는 함수에 잠금·버전 확인·원자적 갱신이 보이지 않음", "부르는 화면·API 는 정적으로 이어지지 않았을 수 있음"],
                    "evidence": ev, "facts": {"abuse": "dup", "auth": None, "recipient_inputs": []},
                    "questions": ["같은 요청을 동시에 20~50개 보내면 잔액·한도 확인을 모두 통과하는가?",
                                  "DB 에 조건부 갱신(WHERE balance >= ?)·버전 컬럼·유일 조건이 있는가?", "이 함수를 부르는 요청은 무엇인가?"],
                    "request_template": ""})
    return out
