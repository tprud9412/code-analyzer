"""결제 · 이체 · 환불에서 돈이 틀어지는 자리.

위험한 함수 호출이 없어 주입 규칙에는 걸리지 않는다. 구문 나무에서 '어떤 조건에서 그 자리에 이르는가' 를 읽어(conds.py) 빠진 확인을 찾는다.

  결제 완료 처리 (order.status = PAID · markAsPaid())
    told      요청이 알려 준 결과만 보고 완료로 적는다                         ?status=success
    unbound   요청이 준 결제 번호로 결제 건을 조회하지만 이 주문의 것인지 보지 않는다     남의 · 예전 결제 번호를 다시 쓴다
    amount    요청이 준 금액을 그대로 승인하거나, 결제된 금액을 주문 금액과 견주지 않는다
    unfailed  '실패가 아니면' 완료로 적는다                                   대기 · 확인 중도 완료가 된다
    again     이미 처리한 건인지 보지 않고 잔액을 더한다
    gift      더할 금액을 요청이 정하는데 돈을 받았는지 보지 않는다
  금액
    price     살 물건의 값을 요청에서 받아 그대로 쓴다
    sign      금액 · 수량의 아래쪽 끝을 보지 않는다 (음수 · 0)
    overflow  고른 수량을 정수로 곱하는데 위쪽 끝을 보지 않는다 (넘쳐서 음수)
    refund    환불 금액을 낸 금액과 견주지 않는다
    self      보내는 쪽과 받는 쪽이 같은지 보지 않고 둘의 잔액을 따로 읽어 따로 쓴다
  통지의 서명
    skip      비밀값이나 서명이 비어 있으면 확인을 건너뛴다 · 요청이 고르는 값(Host)으로 건너뛴다
    unused    확인한 결과를 쓰지 않는다

모르는 것: 결제 대행사의 설정, 다른 저장소의 확인, DB 의 제약 조건 → '코드에서 보이지 않음' 으로 적는다.
정규식을 쓰지 않는다.
"""
from __future__ import annotations

from ..common import is_test_file
from .abuse import ONCE_GUARD, _screen_file, words_of
from .conds import _BINARY, _CALL, _LAMBDA, _PAIR, _STRING, Body, _in, literal, terms
from .reqread import chains
from .rulebase import Base, _names, _short, _VERIFY, _ws, sweep
from .tries import _split

PAY = frozenset(("pay", "payment", "payments", "checkout", "invoice", "invoices", "charge", "billing", "paypal", "stripe", "toss", "tosspay", "tosspayments", "iamport", "portone", "kakaopay", "naverpay", "payco", "inicis", "nicepay", "nice", "kcp", "danal", "settle",
                 "settlement", "mollie", "alipay", "wechat", "wechatpay", "wxpay", "braintree", "adyen", "klarna", "coinbase", "bitpay", "btcpay", "razorpay", "paystack", "flutterwave", "midtrans", "vnpay", "momo", "omnipay", "gateway", "ipn", "topup", "recharge",
                 "deposit", "deposits", "purchase", "purchases", "subscription", "subscriptions", "order", "orders", "refund", "refunds", "payout", "payouts", "donation", "donate", "credit", "credits", "withdraw", "withdrawal", "transfer", "remit", "remittance", "wallet",
                 "point", "points", "cart", "basket", "booking", "reservation", "transaction", "transactions", "easypay", "eximbay", "cardgate", "paymentwall", "buy"))
RESULT = frozenset(("callback", "webhook", "webhooks", "ipn", "notify", "notification", "notifications", "return", "success", "confirm", "confirmation", "complete", "completed", "approve", "approval", "verify", "verification", "result", "finish", "postback", "hook", "paid",
                    "capture", "process", "execute", "handle", "handler", "listener", "thankyou", "done", "fulfill", "respond", "response", "authorize", "authorized", "receive", "event", "events", "finalize", "check", "validate"))
_DONE = frozenset(("paid", "payed", "complete", "completed", "success", "succeeded", "successful", "confirmed", "captured", "settled", "processed", "approved", "fulfilled", "finished", "funded", "credited", "결제완료", "입금완료", "완료", "publish", "active"))
_MARKS = frozenset(("paid", "payed", "completed", "captured", "settled", "processed", "fulfilled", "succeeded"))
_STATE = frozenset(("status", "state", "paid", "paidat", "ispaid", "paymentstatus", "orderstatus", "paystatus", "paymentstate", "orderstate", "poststatus", "payed", "datepaid"))
_THING = frozenset(("order", "orders", "payment", "payments", "invoice", "invoices", "transaction", "deposit", "charge", "subscription", "purchase", "booking", "reservation", "topup", "recharge", "donation", "bill", "txn", "membership", "enrollment", "ticket", "sale", "settlement"))
_FINISH = frozenset(("complete", "finish", "finalize", "fulfill", "settle", "confirm", "approve", "mark", "activate"))
# 결제 대행사에 묻거나 시키는 쪽. 우리 기록을 바꾸는 것이 아니다
_AGENT = frozenset(("gateway", "client", "stripe", "paypal", "toss", "api", "provider", "sdk", "mollie", "adyen", "braintree", "iamport", "portone", "omnipay", "omnigateway", "razorpay", "http", "axios", "requests", "resttemplate", "webclient", "curl", "guzzle", "fetch", "intents",
                     "paymentintents", "checkoutsessions", "sessions", "charges", "connector", "processor", "alipay", "wechat", "kakaopay", "naverpay", "inicis", "nicepay", "payco", "klarna", "httpclient", "okhttp", "feign", "remote", "bank", "pg", "acquirer"))
_LOOKUP = frozenset(("get", "retrieve", "fetch", "find", "lookup", "inquiry", "query", "read", "load", "search", "status", "detail", "details", "check", "verify", "confirm", "capture", "execute", "approve", "acknowledge", "complete", "show", "request", "post", "send", "call", "exchange", "inquire"))
_PAYID = frozenset(("payment", "paymentid", "paymentkey", "pay", "payid", "transaction", "transactionid", "trans", "txn", "txnid", "tx", "txid", "tid", "imp", "impuid", "session", "sessionid", "token", "receipt", "charge", "chargeid", "intent", "reference", "ref", "capture", "authorization", "pg", "id"))
_ORDERID = frozenset(("order", "orders", "orderid", "merchant", "merchantuid", "invoice", "booking", "reference", "metadata", "custom", "uuid", "subscription", "client"))
AMOUNT = frozenset(("amount", "amounts", "amt", "total", "totals", "price", "prices", "sum", "subtotal", "grandtotal", "cost", "gross", "paidamount", "mcgross", "money", "fee", "won", "krw", "value", "sats", "cents", "금액"))
QTY = frozenset(("quantity", "qty", "count", "cnt", "units", "shares", "수량"))
BALANCE = frozenset(("balance", "balances", "credit", "credits", "point", "points", "mileage", "cash", "wallet", "money", "fund", "funds", "stock", "inventory", "asset", "assets", "coin", "coins", "quota", "deposit", "잔액"))
# overflow: 곱하면 돈이 되는 것 · 고르는 수량 · 정수 형의 크기 (소수 · 큰 수 형은 넘치지 않는다)
_PRICED = frozenset(("price", "prices", "unitprice", "amount", "cost", "fee", "charge", "quota", "credit", "credits", "point", "points", "won", "krw", "cents", "rate", "money", "payment", "금액"))
_MANY = QTY | {"n", "num", "number", "seconds", "duration", "minutes", "hours", "days", "nights", "months", "years", "people", "persons", "guests", "tickets", "tokens", "maxtokens", "seats", "copies", "amount"}
_BITS = {"java": {"int": 32, "integer": 32, "short": 32, "long": 64}, "kotlin": {"int": 32, "short": 32, "long": 64}, "csharp": {"int": 32, "int32": 32, "uint": 32, "short": 32, "long": 64, "int64": 64, "ulong": 64},
         "go": {"int": 64, "int64": 64, "uint": 64, "uint64": 64, "int32": 32, "uint32": 32}}
_READS_INT = {"parseint": 32, "parselong": 64, "atoi": 64, "intvalue": 32, "longvalue": 64, "toint": 32, "tolong": 64, "toint32": 32, "toint64": 64, "parseuint": 64}
_ROOM = frozenset(("stock", "stocks", "inventory", "available", "remaining", "remain", "limit", "max", "maximum", "quantity", "qty", "capacity", "seats", "balance"))          # 넘으면 안 되는 위쪽 끝
_SIGNED = frozenset(("signature", "signatures", "sign", "sig", "hmac", "webhook", "webhooks", "hash", "checksum", "digest", "mac", "event", "ipn", "sha256", "sha1", "md5", "signed", "signing"))
_BOOL = frozenset(("hash_equals", "compare_digest", "timingsafeequal", "fixedtimeequals", "constanttimecompare", "secure_compare", "openssl_verify", "password_verify", "sodium_crypto_sign_verify_detached", "sodium_crypto_auth_verify"))
_MAC = frozenset(("hmac", "createhmac", "hash_hmac", "hashhmac", "hexdigest", "hmacsha256", "hmacsha512", "hmacsha1", "computehash", "dofinal"))
_SECRET = frozenset(("secret", "secrets", "key", "keys", "webhooksecret", "signingkey", "secretkey", "hmackey", "webhookid", "publickey", "salt", "passphrase"))
_FAIL = frozenset(("error", "fail", "failed", "failure", "cancel", "cancelled", "canceled", "declined", "rejected", "denied", "aborted", "expired", "iserror", "isfailed", "iscancelled"))
_WIN = frozenset(("success", "successful", "succeeded", "paid", "approved", "completed", "complete", "captured", "done", "ok", "settled", "authorized", "confirmed", "accepted", "valid", "verified", "finished"))
_ADMIN = frozenset(("admin", "administrator", "backoffice", "manage", "manager", "staff", "seed", "seeds", "seeder", "migration", "migrations", "fixture", "fixtures", "demo", "sandbox", "factory", "factories"))


_SIGN_WORDS = ("verify", "hash_equals", "compare_digest", "timingsafeequal", "fixedtimeequals", "constructevent", "hmac", "secure_compare", "signature", "openssl", "checksign", "notifysign", "validatesign")


class Pay(Base):
    CWE = {"told": 345, "unbound": 639, "amount": 472, "unfailed": 754, "again": 294, "gift": 472, "price": 472, "sign": 1284, "refund": 1284, "self": 840, "skip": 347, "unused": 252}

    def __init__(self, L, profiles: dict):
        super().__init__(L, profiles)
        self.limits, self.files = {}, {}

    # ------------------------------------------------------------------ 결제 완료라고 적는 자리
    def marks(self, b: Body, inside: set) -> list:
        """→ [(마디, 줄, 글)]. inside: 이 함수가 놓인 자리의 낱말"""
        out = []
        for p in b.puts:
            last = _names(p.to)
            if not last & _STATE or p.to.lstrip()[:1] == "$" and not any(x in p.to for x in ("->", "[", "::")):          # PHP 의 $status = 'paid' 는 아직 주문에 적은 것이 아니다
                continue
            v = terms(p.value) & _DONE if not p.value.strip().startswith(("{", "[", "function", "(")) or p.pair else set()
            own = terms(p.to)
            if last & {"paid", "ispaid", "paidat", "payed", "datepaid"} and p.value.strip().lower() in ("true", "1", "yes", "'y'", '"y"') or last & {"paidat", "datepaid"} and "(" in p.value or \
                    v and (v & _MARKS or (own | terms(p.value) | inside) & _THING) and not v <= {"active", "publish"}:
                out.append((p.node, p.line, _short(f"{p.to} = {p.value}")))
        for c in b.calls:
            w, r = words_of(c.name), terms(c.recv[-80:])
            args = set().union(*(terms(a) for a in c.args[:3])) if c.args else set()
            if c.recv == "new" or r & _AGENT and not r & _THING or w & {"is", "has", "get", "find", "can", "should", "test", "log", "on", "send", "render", "create", "validate", "verify", "where", "filter", "count", "list"}:
                continue
            if w & {"mark", "marked", "set"} and w & _MARKS or w & _FINISH and w & _THING and w - _FINISH - _THING <= {"with", "as", "the", *(x for x in w if len(x) > 7)} and (r & (_THING | {"this", "self", "service"}) or not c.recv) or \
                    w & {"set", "update", "change", "transition", "move", "with"} and w & {"status", "state", "statusto", "order"} and args & _MARKS or w & {"payment", "order"} and w & {"complete", "completed"} and r & _THING or \
                    c.name.lower() in ("complete", "finalize", "fulfill", "markcompleted", "markcaptured", "pay") and r and _names(c.recv) & _THING and not args & {"card", "token"}:
                out.append((c.node, c.line, _short(b.t(c.node))))
            elif c.args and (low := c.args[0].lower()).lstrip("\"'`f@$r ").startswith("update ") and " set " in " ".join(low.split()) and terms(low) & _MARKS and terms(low) & (_THING | inside) or \
                    w & {"update", "set", "updatecolumn", "updatecolumns", "attribute", "save"} and any(literal(x) and terms(x) & _STATE and literal(y) and terms(y) & _MARKS for x, y in zip(c.args, c.args[1:])):          # .Update("status", "paid")
                out.append((c.node, c.line, _short(b.t(c.node))))
        return out

    @staticmethod
    def _outer(b: Body, n) -> tuple:
        """이 묶음을 값으로 가진 이름이나, 이 묶음을 받는 부르기 → (이름, 부르기). {$inc: {balance: x}} 의 balance 에서 $inc, decrement({balance: x}) 에서 decrement"""
        x = n.parent
        for _ in range(8):
            if x is None:
                break
            if x.type in _PAIR:
                k = x.child_by_field_name("key") or x.child_by_field_name("name") or (x.named_children[0] if x.named_children else None)
                return b.t(k).strip("\"'`:[] ") if k is not None else "", None
            if x.type in _CALL:
                return "", b.by.get(x.id)
            x = x.parent
        return "", None

    def shifts(self, b: Body) -> list:
        """잔액을 그만큼 더하거나 빼라고 DB 에 시키는 자리 → [(마디, 줄, 더하기인가, 금액이 든 마디들, 무엇의 이름, 글)].
        {$inc: {balance: x}} · {balance: {decrement: x}} · increment('balance', x) · Expr("balance - ?", x) · balance=F('balance') - x"""
        out, more, less = [], {"inc", "increment", "incr", "incrby", "increase"}, {"dec", "decrement", "decr", "decrby", "decrease"}
        for p in b.puts:
            if not p.pair:
                continue
            nm, down = _names(p.to), p.value.strip().startswith("-")
            up, call = self._outer(b, p.node)
            u, own = terms(up), words_of(p.to)
            by = words_of(call.name) if call is not None else set()
            if nm & BALANCE and (u and u <= more | less or by & (more | less)):
                out.append((p.node, p.line, not (u | by) & less and not down, [p.val], nm, _short(b.t(p.node))))
            elif u & BALANCE and own and own <= more | less:
                out.append((p.node, p.line, not own & less and not down, [p.val], _names(up), _short(f"{up}: {p.to} {p.value}")))
            elif nm & BALANCE and terms(p.value) & nm and (" - " in p.value or " + " in p.value):          # balance=F("balance") - amount · 'balance' => $user->balance - $amount
                out.append((p.node, p.line, " - " not in p.value, [p.val], nm, _short(b.t(p.node))))
        for c in b.calls:
            w = words_of(c.name)
            if c.recv == "new" or not c.args:
                continue
            if w & (more | less) and w <= more | less | {"by", "h", "fields", "field", "column", "each", "quietly", "counter", "counters"}:
                k = next((i for i, x in enumerate(c.nodes[:2]) if (x.type in _STRING or x.type in ("simple_symbol", "template_string", "encapsed_string")) and terms(c.args[i]) & BALANCE), None)
                if k is not None and len(c.nodes) > k + 1:
                    out.append((c.node, c.line, not w & less and not c.args[k + 1].strip().startswith("-"), c.nodes[k + 1:k + 4], terms(c.args[k]), _short(b.t(c.node))))
                continue
            if w & {"update", "set", "save", "change", "modify", "property"}:          # updateBalance(id, wallet.getBalance().subtract(x)) · SetProperty(w => w.Balance, w => w.Balance - x)
                x, s = next(((x, s) for x, s in zip(c.nodes[:6], c.args) if x.type in _BINARY | _CALL | _LAMBDA | {"argument", "binary_operator"} and terms(s) & BALANCE and any(o in s for o in (" - ", ".subtract(", ".minus(", " + ", ".add(", ".plus("))), (None, ""))
                if x is not None:
                    out.append((c.node, c.line, not any(o in s for o in (" - ", ".subtract(", ".minus(")), [x], terms(s) & BALANCE, _short(b.t(c.node))))
                    continue
            for i, x in enumerate(c.nodes[:2]):
                if x.type not in _STRING and x.type not in ("template_string", "encapsed_string", "string_value"):
                    continue
                s = " ".join(c.args[i].lower().split())
                got = next(((v, o) for v in sorted(BALANCE, key=lambda v: (-len(v), v)) for o in ("-", "+") if f"{v} {o} " in s or f"{v}{o}" in s or f"{v}` {o} " in s or f'{v}" {o} ' in s), None)
                if got and ("update " in s or w & {"raw", "literal", "expr", "text", "expression", "sql", "unprepared"}):
                    nodes, up = list(c.nodes[i:i + 6]), c.node.parent             # execute(text("… - :amount"), {"amount": x}) · createQuery("… - :a").setParameter("a", x)
                    for _ in range(8):
                        if up is None or up.type in _PAIR:
                            break
                        if up.id in b.by:
                            nodes += b.by[up.id].nodes[:6]
                        up = up.parent
                    out.append((c.node, c.line, got[1] == "+", nodes, {got[0]}, _short(b.t(c.node))))
                break
        return out

    def credits(self, b: Body) -> list:
        """잔액 · 포인트를 더하는 자리"""
        out = [(n, line, said) for n, line, plus, _a, _w, said in self.shifts(b) if plus]
        for p in b.puts:
            last = _names(p.to)
            if last & BALANCE and not p.pair and ("+=" in b.t(p.node)[:200] or any(w in p.value for w in ("+", ".add(", ".plus(")) and terms(p.value) & last):
                out.append((p.node, p.line, _short(b.t(p.node))))
        for c in b.calls:
            w, args = words_of(c.name), " ".join(c.args[:2]).lower()
            if any(c.node is x[0] for x in out):
                continue
            if w & {"add", "increase", "increment", "incr", "credit", "deposit", "charge", "topup", "grant", "give"} and (w | (terms(c.args[0]) if c.args and c.args[0][:1] in "\"'" else set())) & BALANCE and c.recv != "new" and not terms(c.recv) & _AGENT or \
                    args.lstrip("\"'`f@$r ").startswith("update ") and any(f"{x} + " in " ".join(args.split()) for x in BALANCE):
                out.append((c.node, c.line, _short(b.t(c.node))))
        return out

    # ------------------------------------------------------------------ 확인한 흔적
    def proof(self, fid: str, bodies: list) -> str:
        """서명 확인이나 결제 대행사 조회로 보이는 것 (있으면 그 글)"""
        for b in bodies:
            for c in b.calls:
                w, r = words_of(c.name), terms(c.recv[-80:])
                if c.name.lower() in _BOOL or w & _VERIFY and (w | r) & (_SIGNED | {"payment", "receipt", "transaction", "token", "request", "ipn"}) or w & {"hmac", "createhmac", "sha256", "sha512", "md5", "sha1", "decrypt", "openssl", "signature", "constructevent"} or \
                        (r | w) & _AGENT and w & (_LOOKUP | _AGENT) or w & {"curl", "guzzle", "httpget", "httppost", "urlopen", "file_get_contents"}:
                    return _short(b.t(c.node), 70)
            for x in b.cmps:
                if terms(x.left + " " + x.right) & (_SIGNED - {"event", "webhook", "webhooks"}) and not literal(x.right):
                    return _short(f"{x.left} {x.op} {x.right}", 70)
        e = self.g.entries.get(fid) or {}
        for said in (str(e.get("note") or ""), *(str(a.get("name")) for a in self.g.funcs[fid].get("annotations") or [])):          # 로그인 확인(authenticate_user!)이나 형식 확인(@Valid)은 돈을 받았다는 확인이 아니다
            w = words_of(said)
            if w & (_SIGNED - {"event"}) or w & _VERIFY and w & {"payment", "receipt", "transaction", "callback", "ipn", "notify", "request", "purchase"}:
                return "앞단의 확인"
        return ""

    @staticmethod
    def binds(bodies: list, words: frozenset, more: tuple = ()) -> str:
        """이 낱말이 든 값을 다른 값과 견주는 자리. 0 이나 글자 하나와 견주는 것은 세지 않는다"""
        for b in bodies:
            for x in b.cmps:
                if not literal(x.left) and not literal(x.right) and (terms(x.left) & words or terms(x.right) & words):
                    return _short(f"{x.left} {x.op} {x.right}")
            for c in b.calls:
                w = words_of(c.name)
                if w & words and w & (_VERIFY | {"assert", "same", "equal", "equals"}) or c.name.lower() in more:
                    return _short(b.t(c.node))
                if (c.args or not w & {"get"}) and w & {"where", "find", "filter", "first", "get", "select", "exists", "findone", "query"} and (w & words or any(terms(a.split("=")[0].split(":")[0]) & words for a in c.args[:4] if a.strip()[:1] in "\"'{" or "=" in a)):
                    return _short(b.t(c.node))
        return ""

    # ------------------------------------------------------------------ 규칙: 완료 처리
    def finish(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        got = self.picks.of(fid)
        ms = self.marks(b, inside)
        if not ms or inside & _ADMIN:
            return
        bodies = self.around(fid)
        own = fid in self.g.entries or any(self.picks.whole(b, p.val, got) for p in b.puts if not p.pair)
        asks = [(c, k) for c in b.calls if (k := self._asked(b, c, got))]
        for node, line, said in ms[:3]:
            needs = b.needs(node)
            how = [(n, self.picks.key(b, n.node, got)) for n in needs]
            told = [(n, k) for n, k in how if k and words_of(k) & {"status", "state", "result", "resultcode", "code", "success", "paid", "event", "type", "resp", "response", "resultmsg", "st", "ok"} and (n.want or "!=" in n.text)]
            if (told or got.vals and not needs) and own and (inside & RESULT) and not self.proof(fid, bodies):
                n, k = told[0] if told else (None, "")
                c = self.add("told", fid, line, "P1", 12, "결제 결과를 확인하지 않고 완료로 처리한다",
                         ([f"요청 값 `{k}` 만 보고 완료로 적는다: 누구나 성공이라고 적어 보낼 수 있다"] if n else ["조건 없이 완료로 적는다: 주소만 알면 결제하지 않고 완료시킬 수 있다"]) + ["결제 대행사 조회도, 서명 확인도 보이지 않는다"],
                         [("write", "완료로 적는 자리", "", line, said)] + ([("condition", "이 조건만 맞으면 된다", "", n.line, _short(n.text))] if n else []),
                         ["결제하지 않은 주문 번호로 이 요청을 보내면 완료로 바뀌는가?", "결제 대행사에 다시 물어 확인하는 코드가 다른 곳에 있는가?"], "결제하지 않은 주문 번호와 성공을 뜻하는 값으로 한 번 전송하고 주문 상태를 확인")
                if c:
                    c["facts"]["keys"] = sorted({x for _n, x in told})
                return
            bad = [n for n in needs if not n.want and self._fails(n)]
            if bad and not any(n.want and terms(n.text) & _WIN and not terms(n.text) & _FAIL for n in needs) and not any(not n.want and "!=" in n.text and terms(n.text) & _WIN for n in needs) and self._waits(b, bodies):
                n = bad[0]
                self.add("unfailed", fid, line, "P2", 8, "실패가 아니면 모두 결제 완료로 처리한다",
                         [f"`{_short(n.text, 60)}` 가 아니기만 하면 완료로 적는다: 대기 · 확인 중 · 넘겨 보냄 같은 상태도 완료가 된다"],
                         [("write", "완료로 적는 자리", "", line, said), ("condition", "실패만 걸러 낸다", "", n.line, _short(n.text))],
                         ["대기나 확인 중인 결제에서 이 자리에 이를 수 있는가?", "성공했다는 답을 따로 확인하는가?"], "결제를 끝내지 않은 채(창을 닫거나 대기 상태에서) 돌아오는 주소를 호출하고 주문 상태를 확인")
                return
            if asks:
                self._unbound(fid, b, got, bodies, asks[0], line, said, inside)

    def _asked(self, b: Body, c, got) -> str:
        """요청이 준 번호로 결제 대행사에 묻는 부르기면 그 번호의 이름"""
        w, r = words_of(c.name), terms(c.recv[-80:])
        if not (w & _LOOKUP) or not ((r | w) & _AGENT or r & {"payment", "payments", "transaction", "receipt"} and not r & {"repository", "repo", "dao", "mapper", "model", "table", "db", "objects"}):
            return ""
        for a in c.nodes[:3]:
            for k in self._keys(b, a, got) if len(b.t(a)) < 600 else ():
                if words_of(k) & _PAYID and not words_of(k) & {"order", "orderid"}:
                    return k
        return ""

    def _unbound(self, fid, b, got, bodies, ask, line, said, inside) -> None:
        c, k = ask
        order, money = self._order_bound(b, bodies, c), self.binds(bodies, AMOUNT)
        if money and order or money and not got.vals.get("amount"):
            return
        sent = next((v for v in got.vals.values() if words_of(v) & AMOUNT), "")
        if order and not (sent and self._sends(bodies, got, b, AMOUNT)):
            return
        ev = [("lookup", f"요청이 준 `{k}` 로 결제 건을 조회·승인", "", c.line, _short(b.t(c.node))), ("write", "완료로 적는 자리", "", line, said)]
        if not order and not money:
            self.add("unbound", fid, line, "P1", 12, "결제 건이 이 주문의 것인지 보지 않고 완료로 처리한다",
                     [f"요청이 준 `{k}` 로 결제 건을 조회하지만, 그 결제의 주문 번호도 금액도 견주지 않는다", "싼 물건을 한 번 결제하고, 그 결제 번호로 비싼 주문을 완료시킬 수 있다"], ev,
                     ["다른 주문을 결제한 번호를 보내면 이 주문이 완료되는가?", "한 번 쓴 결제 번호를 다시 쓰지 못하게 막는가?"], "작은 금액으로 한 번 결제한 뒤, 그 결제 번호를 금액이 큰 주문의 요청에 넣어 전송하고 주문 상태를 확인")
        elif not money:
            self.add("amount", fid, line, "P1", 11, "요청이 보낸 결제 금액을 주문 금액과 견주지 않는다",
                     [f"금액 `{sent}` 을 요청에서 받아 승인하는데 저장된 주문 금액과 견주는 곳이 보이지 않는다", "결제 창의 금액은 브라우저에서 바꿀 수 있다"], ev,
                     ["금액을 100 으로 바꿔 결제하면 주문이 완료되는가?", "승인하기 전에 저장된 주문 금액과 견주는가?"], "결제 창을 열 때의 금액을 작게 바꿔 결제한 뒤 주문 상태를 확인")

    def _sends(self, bodies, got, b, words) -> bool:
        return any(k and words_of(k) & words for c in b.calls for a in c.nodes[:4] if (terms(c.recv[-80:]) | words_of(c.name)) & (_AGENT | {"confirm", "approve", "payment"}) for k in [self.picks.key(b, a, got)])

    def _order_bound(self, b: Body, bodies: list, ask) -> bool:
        """결제 건에 적힌 주문 번호로 주문을 찾거나, 둘을 견주는가"""
        var = next((p.to.strip().lstrip("$") for p in b.puts if not p.pair and _in(ask.node, p.val)), "")
        roots = {var} if var.replace("_", "a").isalnum() else set()
        for p in b.puts:                                     # meta = payment.metadata
            if not p.pair and roots and any(p.value.strip().lstrip("$").replace("->", ".").startswith(r + ".") for r in roots if r):
                roots.add(p.to.strip().lstrip("$"))
        for x in b.cmps:
            if literal(x.left) or literal(x.right):
                continue
            both = [s.strip().lstrip("$(").replace("->", ".") for s in (x.left, x.right)]
            if any(s.split(".")[0].split("[")[0] in roots for s in both if s) and terms(x.left + " " + x.right) & _ORDERID or terms(x.left) & _ORDERID and terms(x.right) & _ORDERID:
                return True
            if roots and any(r and r.lower().replace("_", "") in terms(x.left + " " + x.right) for r in roots) and terms(x.left + " " + x.right) & (_ORDERID | {"metadata"}):
                return True
        for c in b.calls:                                    # Order::find($payment->metadata->order_id)
            if words_of(c.name) & {"find", "get", "where", "load", "first", "select", "query", "fetch", "findone", "one", "findunique", "filter"} and any(root in roots for a in c.args for root, _m, _i in chains(a[:600])):
                return True
        return bool(self.binds(bodies[1:], frozenset(("merchantuid", "orderid", "ordernumber", "orderno"))))

    @staticmethod
    def _fails(n) -> bool:
        s = n.text.strip()
        if s.lstrip("$!").lower() in ("error", "err", "e", "ex", "failed", "errors") or "null" in s.lower() or "nil" in s or "None" in s:
            return False                                     # 오류가 났는가이지 결제의 상태가 아니다
        w = terms(s)
        return bool(w & _FAIL) and not w & _WIN and ("(" in s or "==" in s or "." in s or "->" in s) and not w & {"errors", "validator", "validation", "form", "json", "curl", "errno", "last"}

    @staticmethod
    def _waits(b: Body, bodies: list) -> bool:
        """결제가 끝나지 않은 상태가 따로 있다는 흔적"""
        want = {"pending", "awaiting", "waiting", "processing", "redirect", "isredirect", "ispending", "review", "authorized", "hold", "notification", "isawaitingnotification", "isawaitingredirect", "ready", "created", "initiated"}
        return any(terms(c.name + " " + c.recv[-60:]) & want for x in bodies for c in x.calls) or any(terms(c.left + " " + c.right) & want for x in bodies for c in x.cmps)

    def again(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """이미 처리한 건인지 보지 않고 잔액을 더한다"""
        cs = self.credits(b)
        if not cs or not inside & RESULT or not inside & PAY or inside & _ADMIN or fid not in self.g.entries and not self.entry(fid):
            return
        got = self.picks.of(fid)
        if not (got.vals or got.objs):
            return
        bodies = self.around(fid)
        low = "\n".join(self.text(x.fn["id"]) for x in bodies)
        if any(t in low for t in ONCE_GUARD):
            return
        for x in bodies:                                     # 처리 상태를 보는 자리가 있는가
            for c in x.cmps:
                w = terms(c.left + " " + c.right)
                if w & {"status", "state", "processed", "paid", "completed", "used", "handled", "credited", "done"} and not (w & {"code", "statuscode", "http"}):
                    return
            for c in x.calls:
                w = words_of(c.name) | set().union(set(), *(terms(a) for a in c.args[:3]))
                if w & {"exists", "isprocessed", "processed", "existsby", "already", "firstorcreate", "getorcreate", "pending"} or words_of(c.name) & {"is", "has"} and w & {"paid", "processed", "completed", "used"}:
                    return
            if any(terms(n.text) & {"processed", "paid", "completed", "pending", "exists", "existing", "already", "duplicate"} for node, _l, _s in cs if x is b for n in b.needs(node)):
                return
        node, line, said = cs[0]
        self.add("again", fid, line, "P2", 9, "이미 처리한 결제인지 보지 않고 잔액을 더한다", ["같은 요청이나 통지를 다시 보내면 또 더한다: 처리한 결제 번호를 적어 두고 견주는 곳이 보이지 않는다", "결제 대행사도 답을 못 받으면 같은 통지를 여러 번 보낸다"],
                 [("write", "잔액을 더하는 자리", "", line, said)], ["같은 결제 번호로 두 번 보내면 두 번 충전되는가?", "결제 번호에 유일 조건이나 처리 상태가 있는가?"], "정상 충전 요청을 한 번 더 그대로 전송하고 잔액을 확인")

    def gift(self, fid: str, fn: dict, b: Body, inside: set) -> int:
        """요청이 적어 보낸 금액만큼 잔액을 더하는데, 어디서 빠져나간 돈인지도 결제를 확인한 흔적도 없다 → 그 줄"""
        cash = BALANCE - {"stock", "inventory", "asset", "assets", "quota"}
        if inside & (_ADMIN | {"product", "products", "report", "cart"}):
            return 0
        got = self.picks.of(fid)
        for node, line, said in self.credits(b):
            w = terms(said)
            ks = [k for k in self._keys(b, node, got) if words_of(k) & (AMOUNT | cash | {"reward", "bonus"}) or words_of(k) & QTY and "*" in said]
            if not ks or not w & cash:
                continue
            bodies = self.around(fid, 3)
            eid = self.entry(fid)
            if eid and eid != fid:
                bodies += self.around(eid, 1)
            if self.proof(fid, bodies) or any(self._takes(x) for x in bodies) or self.binds(bodies, AMOUNT):
                return 0
            self.add("gift", fid, line, "P1", 12, "더할 금액을 요청이 정하는데 돈을 받았는지 보지 않는다",
                     [f"요청이 보낸 `{ks[0]}` " + ("로 더할 금액을 셈한다" if words_of(ks[0]) & QTY else "만큼 잔액을 더한다"), "다른 계좌에서 빠지는 돈도, 결제를 확인하는 곳도, 서버가 가진 금액과 견주는 곳도 보이지 않는다: 원하는 만큼 충전할 수 있다"],
                     [("write", "잔액을 더하는 자리", "", line, said)], [f"`{ks[0]}` 에 큰 수를 적어 보내면 그만큼 잔액이 늘어나는가?", "결제나 쿠폰의 금액을 서버에서 다시 찾아 쓰는가?"], f"`{ks[0]}` 를 크게 바꿔 전송하고 잔액을 확인")
            return line
        return 0

    def _takes(self, b: Body) -> bool:
        """어디선가 잔액을 빼는가 (옮기는 것이지 새로 주는 것이 아니다)"""
        return any(not x[2] for x in self.shifts(b)) or any(_names(p.to) & BALANCE and not p.pair and ("-=" in b.t(p.node)[:200] or any(w in p.value for w in (" - ", "subtract(", ".minus("))) for p in b.puts) or \
            any(words_of(c.name) & {"withdraw", "debit", "deduct", "decrease", "decrement", "subtract", "transfer", "spend"} for c in b.calls)

    # ------------------------------------------------------------------ 규칙: 금액
    def price(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """살 물건의 값을 요청에서 받아 그대로 쓴다"""
        if not inside & {"order", "orders", "checkout", "cart", "basket", "purchase", "purchases", "buy", "pay", "payment", "payments", "booking", "reservation", "subscribe", "subscription", "charge", "intent"} or inside & (_ADMIN | {"product", "products", "seller", "vendor", "auction", "bid", "invoice",
                                                                                                                                                                                                                                      "refund", "webhook", "callback", "notify", "donation", "donate", "tip", "quote"}):
            return
        got = self.picks.of(fid)
        ks = set(got.vals.values()) | {k for c in b.calls for a in c.nodes[:4] for k in self._keys(b, a, got)} | {k for p in b.puts for k in self._keys(b, p.val, got)}
        money = sorted(k for k in ks if words_of(k) & (AMOUNT - {"value", "count"}) and not words_of(k) & {"min", "max", "filter", "sort", "currency", "code", "id", "type", "from", "to", "range"})
        if not money:
            return
        item = sorted(k for k in ks if words_of(k) & {"product", "productid", "item", "itemid", "items", "sku", "plan", "planid", "goods", "variant", "course", "courseid", "room", "ticket", "service", "package", "offer", "book", "menu", "cart", "products"} and not words_of(k) & (AMOUNT | QTY))
        bodies = self.around(fid)
        if self.binds(bodies, AMOUNT - {"value"}):
            return
        for c in b.calls:
            w, r = words_of(c.name), terms(c.recv[-80:])
            for a in c.nodes[:5]:
                ks2 = [x for x in self._keys(b, a, got) if x in money]
                if not ks2:
                    continue
                pays = (r | w) & (_AGENT | {"charge", "charges", "paymentintent", "createpayment", "paymentrequest"}) and w & {"create", "charge", "post", "request", "send", "pay", "purchase", "authorize", "prepare", "ready", "init", "initialize", "checkout", "exchange"}
                saves = w & {"create", "save", "insert", "add", "new", "store", "persist", "place", "make"} and (w | r | terms(b.t(c.node)[:200])) & {"order", "orders", "payment", "payments", "purchase", "booking", "cart", "charge", "reservation", "subscription", "orderitem"} or c.recv == "new" and w & {"order", "payment", "purchase", "booking"}
                if not pays and not (saves and item):
                    continue
                self.add("price", fid, c.line, "P1" if item or pays and fid in self.g.entries else "P2", 11 if item else 9, "결제할 금액을 요청에서 받아 그대로 쓴다",
                         [f"금액 `{ks2[0]}` 을 요청에서 받는다" + (f" (살 것 `{item[0]}` 도 함께 받는다)" if item else ""), "서버가 가진 값으로 다시 계산하거나 견주는 곳이 보이지 않는다: 값을 1 로 바꿔 보내면 그 값에 산다"],
                         [("use", "요청이 보낸 금액을 쓰는 자리", "", c.line, _short(b.t(c.node), 140))], ["금액을 1 로 바꿔 보내면 그 금액으로 주문·결제가 만들어지는가?", "나중에 서버의 상품 가격과 견주는 단계가 있는가?"], f"`{ks2[0]}` 을 1 로 바꿔 전송하고, 만들어진 주문이나 결제 금액을 확인")
                return

    def _keys(self, b: Body, n, got) -> list:
        """식 안에 있는 고른 값들의 이름"""
        out, stack = [], [n]
        while stack:
            x = stack.pop()
            if x is None:
                continue
            if x.is_named and (k := self.picks.picks(b, x, got)):
                out.append(k)
                continue
            stack.extend(x.named_children)
        return out

    def low_end(self, fid: str, b: Body, key: str, bodies: list) -> bool:
        """이 값의 아래쪽 끝을 어디선가 보는가: amount > 0 · @Positive · Field(gt=0) · 'min:1'"""
        kw = words_of(key)
        core, seen = max(kw, key=len), {x.fn["name"] for x in bodies}          # 본문을 함께 보는 함수는 이름만 보고 믿지 않는다: quantityCheck 가 재고만 볼 수도 있다
        for x in bodies:
            for c in x.cmps:
                if c.op in ("==", "!="):                      # 0 만 막는 것은 음수를 막지 않는다
                    continue
                for a, o in ((c.left, c.right), (c.right, c.left)):
                    if core in terms(a) and (literal(o) and o.strip().strip("\"'")[:2].rstrip(".") in ("0", "1", "0L", "0m", "0n", "0f", "0d", "1L", "1m") or o.strip().lower().rsplit(".", 1)[-1] in ("zero", "one") or terms(o) & {"min", "minimum", "zero", "lowest", "minamount", "floor"} or c.op == "" and o.strip() == "0"):
                        return True
            for c in x.calls:
                w = words_of(c.name)
                if w & {"abs", "positive", "ispositive", "requirepositive", "absint", "unsigned"} and (core in terms(c.recv) or any(core in terms(a) for a in c.args)) or w & _VERIFY and w & (AMOUNT | QTY | {"positive", "range", "limit"}) and c.name not in seen:
                    return True
                if c.name.lower() == "max" and any(a.strip() in ("0", "1") for a in c.args) and any(core in terms(a) for a in c.args):
                    return True
        return self._declared(fid, key, bodies)

    def _declared(self, fid: str, key: str, bodies: list) -> bool:
        """값의 틀(DTO · 검증 규칙)에 아래쪽 끝이나 부호 없는 형이 적혀 있는가"""
        g, fn = self.g, self.g.funcs[fid]
        eid, flat, boxes = self.entry(fid), key.lower().replace("_", ""), []
        for f in sorted({fid, eid} - {None}):                        # 받는 틀을 알면 그 틀만 본다: 다른 요청의 amount 에 적힌 조건은 이 요청을 막지 않는다
            x = g.funcs[f]
            for t in {str(v) for v in [*(x.get("param_types") or {}).values(), *(x.get("local_types") or {}).values()]}:
                c = g._class(fn["repo"], t.split("<")[0].split("[")[-1 if t.startswith("Annotated") else 0].split(".")[-1].split(",")[0].strip("*&?$[] "))
                if c and any(t2.lower().replace("_", "").strip("$") == flat for l in self.L.src.lines(c["repo"], c["file"])[c["line"] - 1:c.get("end_line") or c["line"] + 60] for t2 in _split(l[:600])):
                    boxes.append(c)
        if boxes:
            return any(self._limited(c["repo"], key, c["file"], (), (c["line"], c.get("end_line") or c["line"] + 60)) for c in boxes)
        k = (fn["repo"], flat)
        if k not in self.limits:
            self.limits[k] = self._limited(fn["repo"], key, "")
        return self.limits[k] or any(self._limited(fn["repo"], key, f, bodies) for f in {b.fn["file"] for b in bodies})

    _BOUND = ("@positive", "@min(", "@decimalmin", "@range(", "[range(", "gt=", "ge=", "gt:", "gte:", "gte=", "min:", "min=", "min(", "minimum", ".positive(", ".nonnegative(", "ispositive", "@ispositive", "@min", "positiveint", "conint", "unsigned", "uint", "minvalue", "greater_than", "min_value",
              "positiveinteger", "positivesmall", "integer:strict", "numeric|min", "nonneg", "ulong", "u64", "u128", "gt_", "natural", "between:", "digits_between", "lessthanorequal")
    _BELOW = ("> 0", "<= 0", "< 1", ">= 1", "< 0", "<=0", "<0", ">0", "<1")

    _FORMS = ("dto", "request", "form", "schema", "valid", "rule", "serializer", "model", "param", "input", "command", "type", "entity", "domain")

    def _limited(self, repo: str, key: str, only: str, bodies=(), span: tuple = ()) -> bool:
        """저장소에서 이 이름을 틀에 적은 줄(과 바로 위 어노테이션) 가운데 아래쪽 끝이 있는가. only: 이 파일만 보되 다른 기능의 본문은 뺀다"""
        g, flat = self.g, key.lower().replace("_", "")
        mine = [(b.fn["line"], b.fn.get("end_line") or b.fn["line"]) for b in bodies if b.fn["file"] == only]
        for f in [only] if only else g.repo_files.get(repo, ()):
            fl = f.lower()
            if not only and (_screen_file(f) or is_test_file(f)):          # 화면의 min="1" 은 서버가 막는 것이 아니다
                continue
            if not only and not any(w in fl for w in ("dto", "request", "req", "form", "schema", "valid", "rule", "serializer", "model", "param", "input", "command", "type", "entity", "domain", "controller", "handler", "route", "api", "bean", "vo", "proto")) or fl.endswith((".css", ".html", ".md", ".json", ".xml")):
                continue
            ls = self.L.src.lines(repo, f)
            away = [] if span or only and not mine or not only and any(w in fl.rsplit("/", 1)[-1] for w in self._FORMS) else \
                [(x["line"], x.get("end_line") or x["line"]) for x in self._in_file(repo, f) if x["kind"] != "file" and x["name"] not in ("rules", "validator") and
                 not any(x["line"] <= z and y <= (x.get("end_line") or x["line"]) for y, z in mine)]
            below = bool(span) or not only and any(w in fl for w in ("valid", "rule", "schema", "model", "entity", "domain", "dto", "request", "form", "serializer", "vo"))          # 화면 · 기능 파일의 견주기는 다른 기능의 것일 수 있다
            for i, l in enumerate(ls[:4000]):
                s = l.lower()
                if away and any(x <= i + 1 <= y for x, y in away) or span and not span[0] <= i + 1 <= span[1]:
                    continue
                if flat not in s.replace("_", "") or not any(t.lower().replace("_", "").strip("$") == flat for t in _split(l[:1000])):          # sendAmount 는 amount 가 아니다
                    continue
                around = " ".join(x.strip().lower() for x in ls[max(0, i - 3):i] if x.strip().startswith(("@", "["))) + " " + s + (" " + ls[i + 1].lower() if i + 1 < len(ls) and s.rstrip().endswith(("(", ",", ":", "{", ".")) or i + 1 < len(ls) and ls[i + 1].strip().startswith(".") else "")
                if any(w in around and not around.split(w, 1)[1].lstrip(" :=(\"'").startswith("-") for w in self._BOUND) or below and any(w in around for w in self._BELOW):
                    return True
        return False

    def _in_file(self, repo: str, file: str) -> list:
        if not self.files:
            for f in self.g.funcs.values():
                self.files.setdefault((f["repo"], f["file"]), []).append(f)
        return self.files.get((repo, file), [])

    def sign(self, fid: str, fn: dict, b: Body, inside: set, given: int, priced: bool = False) -> None:
        """금액 · 수량의 아래쪽 끝을 보지 않고 잔액 · 이체 · 합계에 쓴다. given: 이미 적은 줄. priced: 값까지 요청이 정한다고 이미 적었다 (합계의 음수 수량은 같은 이야기다)"""
        got = self.picks.of(fid)
        if not got.vals and not got.objs or inside & (_ADMIN | {"product", "products", "report", "search", "list"}):
            return
        words = (AMOUNT | QTY) - {"count", "cnt", "value", "total", "totals", "sum", "price", "prices", "cost", "fee"}
        for n, line, key, what, weight in self._spends(b, got, words, inside):
            if line == given or priced and what.endswith("합계를 깎는다"):
                continue
            bodies = self.around(fid, 3)
            if self.low_end(fid, b, key, bodies):
                continue
            eid = self.entry(fid)
            above = [*self.around(eid, 1), *self.callers(fid)] if eid and eid != fid else []
            if above and self.low_end(eid, above[0], key, [*above, *bodies]):          # 본문을 본 함수는 이름만 보고 믿지 않으므로 함께 넘긴다
                continue
            if inside & {"webhook", "webhooks", "callback", "notify", "ipn", "hook", "notification"} and self.proof(fid, bodies):
                continue                                     # 결제 대행사가 서명해 보낸 금액이다
            t = str((fn.get("param_types") or {}).get(key) or "").lower()
            if t.startswith(("uint", "ulong", "positive")) or t in ("u64", "u128", "u32"):
                continue
            unit = "수량" if words_of(key) & QTY else "금액"
            self.add("sign", fid, line, "P1" if weight > 1 else "P2", 11 if weight > 1 else 8, f"{unit}에 음수를 보낼 수 있다",
                     [f"요청이 보낸 `{key}` 가 0 보다 큰지 보는 곳이 보이지 않는다", what], [("use", f"{unit}을 쓰는 자리", "", line, _short(b.t(n), 140))],
                     [f"`{key}` 에 -1 을 보내면 받아들이는가?", "DB 의 제약 조건이나 다른 층에서 막는가?"], f"`{key}` 를 -1, 0, 0.0001 로 바꿔 전송하고 잔액·합계를 확인")
            return

    # ------------------------------------------------------------------ 넘치는 곱셈
    _TOP = ("@max(", "@range(", "[range(", "@digits(", "lte=", "lt=", "le=", "max=", "max:", "max(", "maximum", "between:", "@between")

    def high_end(self, fid: str, key: str, bodies: list) -> bool:
        """이 값의 위쪽 끝을 어디선가 보는가: qty > 100 이면 거절 · stock < qty · Math.min(qty, 10) · @Max(100)"""
        core = max(words_of(key), key=len)
        for x in bodies:
            for c in x.cmps:
                if c.op in ("<", "<=", ">", ">=") and any(core in terms(a) and not (literal(o) and o.strip(" ()").rstrip("LlmMfFdDn")[:2] in ("0", "1", "-1")) for a, o in ((c.left, c.right), (c.right, c.left))):
                    return True
                if c.op == "in" and ".." in c.right and core in terms(c.left):          # Kotlin: qty in 1..99
                    return True
            for c in x.calls:
                w = words_of(c.name)
                if (c.name.lower() in ("min", "clamp", "coerceatmost", "coercein", "multiplyexact", "tointexact", "between", "inrange", "mulmod") or w & {"exceeds", "exceed", "over", "limit", "overflow", "stock"} and w & (_VERIFY | {"exceeds", "exceed", "over", "is", "has", "reduce", "remove", "decrease", "deduct"})) and \
                        any(core in terms(a) for a in [*c.args, c.recv]):
                    return True
        flat, repo = key.lower().replace("_", ""), self.g.funcs[fid]["repo"]
        for f in self.g.repo_files.get(repo, ()):            # 받는 틀에 적은 끝: @Max(100) private int quantity · binding:"min=1,max=10"
            if _screen_file(f) or is_test_file(f) or not any(w in f.lower() for w in (*self._FORMS, "controller", "handler", "api", "vo", "route", "main")):
                continue
            ls = self.L.src.lines(repo, f)
            for i, l in enumerate(ls[:4000]):
                if flat in l.lower().replace("_", "") and any(t.lower().replace("_", "").strip("$") == flat for t in _split(l[:1000])):
                    if any(t in (" ".join(x.strip() for x in ls[max(0, i - 3):i] if x.strip().startswith(("@", "["))) + " " + l).lower().replace(" ", "") for t in self._TOP):
                        return True
        return False

    def _bits(self, b: Body, n, deep: int = 0):
        """정수 식의 크기 32 · 64. 정수가 아니면 0, 모르면 None, 수 글자는 1"""
        own = _BITS[b.fam]
        while n is not None and n.type in ("parenthesized_expression", "argument", "value_argument") and n.named_child_count == 1:
            n = n.named_children[0]
        if n is None or deep > 6:
            return None
        s = b.t(n).strip()
        if s[:1].isdigit():
            return 0 if "." in s or s[-1:] in "fFdDmM" and b.fam != "go" else 1
        if n.type == "cast_expression":
            return own.get(b.t(n.child_by_field_name("type") or n.named_children[0]).strip("()? ").lower(), 0)
        if n.type in _BINARY:
            x, _op, y = b.two(n)
            l, r = self._bits(b, x, deep + 1), self._bits(b, y, deep + 1)
            return 0 if 0 in (l, r) else None if None in (l, r) else max(l, r)
        c = b.by.get(n.id)
        if c is not None:
            low = c.name.lower()
            if low in own and not c.recv:                    # Go: int(x)
                return own[low]
            if low in _READS_INT:
                return 32 if low == "parseint" and b.fam == "csharp" else 64 if b.fam == "go" else _READS_INT[low]
            if low == "parse" and c.recv.lower() in own:     # C#: int.Parse(x)
                return own[c.recv.lower()]
            if low[:3] == "get" and not c.args and c.recv:
                return self._field_bits(b, c.recv, c.name[3:])
            return 0 if low in ("float64", "float32", "valueof", "bigdecimal", "multiply", "todecimal", "newfromint", "todouble") else None
        if s.isidentifier():
            t = str({**(b.fn.get("local_types") or {}), **(b.fn.get("param_types") or {})}.get(s) or "").strip("?* ").lower()
            if t and t != "var":
                return own.get(t, 0)
            p = next((p for p in b.puts if not p.pair and p.val is not None and p.to.strip().split(",")[0].split(" ")[-1] == s and p.val.id != n.id), None)
            return self._bits(b, p.val, deep + 1) if p is not None else None
        head, _, last = s.replace("?.", ".").rpartition(".")
        return self._field_bits(b, head, last) if last.isidentifier() else None

    def _field_bits(self, b: Body, owner: str, name: str):
        """필드의 형. 주인의 형을 알면 그 클래스, 모르면 같은 이름의 필드가 모두 같은 형일 때만"""
        g, repo, low = self.g, b.fn["repo"], name.lower()
        types = {**(b.fn.get("local_types") or {}), **(b.fn.get("param_types") or {})}
        c = g._class(repo, str(types.get(owner.strip("*&() ")) or "").split("<")[0].split(".")[-1].strip("*&?[] ")) if types.get(owner.strip("*&() ")) else None
        got = {self._declared_as(x, low) for x in ([c] if c else [x for (r, _n), v in g.classes.items() if r == repo for x in (v if isinstance(v, list) else [v])])} - {None}
        return got.pop() if len(got) == 1 else None

    def _declared_as(self, c: dict, low: str):
        """이 클래스에 적힌 필드의 형 → 32 · 64 · 정수가 아니면 0 · 없으면 None"""
        name = next((f for f in c.get("fields") or {} if f.lower() == low), None)
        if name is None:
            return None
        own, t = next((v for k, v in _BITS.items() if c["file"].endswith({"java": ".java", "kotlin": ".kt", "csharp": ".cs", "go": ".go"}[k])), None), str(c["fields"][name] or "")
        if own is None:
            return None
        if not t:                                            # C# · Kotlin 은 기본 형을 적어 두지 않는다: 줄에서 읽는다
            for l in self.L.src.lines(c["repo"], c["file"])[c["line"] - 1:c.get("end_line") or c["line"] + 60]:
                ws = _split(l[:400])
                i = next((i for i, w in enumerate(ws) if w == name), -1)
                if i < 0:
                    continue
                near = ws[i + 2:i + 3] if c["file"].endswith(".kt") and ws[i + 1:i + 2] == [":"] else [] if c["file"].endswith(".kt") else [w for w in ws[:i] if w != "?"][-1:]
                t = near[0] if near else ""
                break
        return own.get(t.strip("*?[] ").lower(), 0) if t else None

    def overflow(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """요청이 고른 수량에 값을 곱해 정수에 담는데 위쪽 끝이 없다: 아주 큰 수량이면 넘쳐서 음수나 작은 금액이 된다"""
        got = self.picks.of(fid)
        if b.fam not in _BITS or not got.vals and not got.objs or inside & (_ADMIN | {"report", "search", "list"}):
            return
        spots = [(p.val, p.line, _names(p.to), p.to.strip()) for p in b.puts if not p.pair and p.val is not None and "*" in p.value]
        spots += [(a, c.line, words_of(c.name) | terms(c.recv[-40:]), c.name) for c in b.calls for a in c.nodes[:6] if "*" in b.t(a)[:400] and not (c.name.lower() in _BITS[b.fam])]
        spots += [(r.named_children[0], b.line(r), words_of(fn["name"]), fn["name"]) for r in b.rets if r.named_children and "*" in b.t(r)[:400]]
        for n, line, to, name in spots:
            keys = [k for k in self._keys(b, n, got) if words_of(k) & _MANY and not words_of(k) & {"price", "cost", "fee"}]
            if not keys or not (to | terms(b.t(n)[:400])) & (_PRICED - {"amount"} if "amount" in words_of(keys[0]) else _PRICED):
                continue
            k, wide = keys[0], None
            for m in self._products(b, n):
                if (ks := [x for x in self._keys(b, m, got) if x == k]):
                    w = self._bits(b, m)
                    x = next((y for y in self._leaves_of(b, m) if self.picks.picks(b, y, got) == k), None)
                    mine = self._bits(b, x) if x is not None else None
                    if w is None and b.fam in ("java", "csharp") and (fn.get("local_types") or {}).get(name.split(" ")[-1], "").lower() == "int":
                        w = 32                               # int 에 담았으면 곱한 것도 int 다 (아니면 번역되지 않는다)
                    if w == 32 or w == 64 and mine == 64 or w == 0 and b.fam == "go" and self._cut(b, m):
                        wide = w or 64
                        break
            if not wide:
                continue
            bodies = [*self.around(fid, 3), *self.callers(fid)]
            if (eid := self.entry(fid)) and eid != fid:
                bodies += self.around(eid, 1)
            if self.high_end(fid, k, bodies):
                continue
            big = "2147483647" if wide == 32 else "9223372036854775807"
            self.add("overflow", fid, line, "P2", 8, "수량을 아주 크게 보내면 금액이 넘쳐 음수가 된다",
                     [f"요청이 보낸 `{k}` 의 위쪽 끝을 보는 곳이 보이지 않는다", f"{'int 의 한계(약 21억)' if wide == 32 else '64비트 정수의 한계'}를 넘으면 오류 없이 음수나 아주 작은 값이 된다"],
                     [("use", "정수로 곱하는 자리", "", line, _short(b.t(n), 140))],
                     [f"`{k}` 에 {big} 을 보내면 받아들이는가?", "재고나 한도를 보는 곳이 다른 층에 있는가?"], f"`{k}` 를 {big} 과, 값을 곱하면 한계를 조금 넘는 수로 바꿔 전송하고 합계 · 잔액을 확인")
            return

    @staticmethod
    def _products(b: Body, n) -> list:
        """식 안의 곱셈들 (바깥 것부터)"""
        out, st = [], [n]
        while st:
            x = st.pop()
            if x.type in _BINARY and b.two(x)[1] == "*":
                out.append(x)
            elif x.type not in _LAMBDA:
                st.extend(x.named_children)
        return out

    @staticmethod
    def _leaves_of(b: Body, n) -> list:
        """곱하는 것들: a * (int) b * c → [a, (int) b, c]"""
        out, st = [], [n]
        while st:
            x = st.pop()
            if x.type in _BINARY and b.two(x)[0] is not None:
                l, _o, r = b.two(x)
                st += [r, l]
            elif x.type == "parenthesized_expression" and x.named_child_count == 1:
                st.append(x.named_children[0])
            else:
                out.append(x)
        return out

    @staticmethod
    def _cut(b: Body, m) -> bool:
        """Go: 소수로 곱한 것을 정수로 자르는가 → int(float64(n) * price)"""
        at = m.parent
        while at is not None and at.type in ("parenthesized_expression", "argument_list", "binary_expression"):
            at = at.parent
        c = b.by.get(at.id) if at is not None else None
        while c is not None and c.name.lower() in ("round", "ceil", "floor", "trunc"):
            at = at.parent
            while at is not None and at.type in ("parenthesized_expression", "argument_list"):
                at = at.parent
            c = b.by.get(at.id) if at is not None else None
        return c is not None and c.name.lower() in _BITS["go"]

    def _mapped(self, fid: str) -> set:
        """부르는 매퍼 · 저장소 메서드 가운데 SQL 이 잔액을 빼는 것 → {(이름, 줄)}. SET balance = balance - #{amount} · @Query("… balance - :amount")"""
        g, out = self.g, set()
        for idx, es in g.fwd_by_call(fid).items():
            if idx is None or not 0 <= idx < len(g.calls):
                continue
            st, said = g.statement(fid, idx), ""
            if st and st["tag"] == "update":
                for l in self.L.src.lines(st["repo"], st["file"])[st["line"] - 1:st["line"] + 80]:
                    said += " " + l
                    if "</" in l and any(t in l for t in ("</update", "</statement", "</procedure")):
                        break
            said = said or " ".join(str(v) for e in es if e["dst"] in g.funcs and not g.funcs[e["dst"]].get("has_body", True)
                                                                          for a in g.funcs[e["dst"]].get("annotations") or [] for v in [*a.get("args", []), *(a.get("kv") or {}).values()])
            s = " ".join(said.lower().split())
            if "update" in s and any(f"{v} - " in s or f"{v}-" in s for v in BALANCE):
                out.add((g.calls[idx]["name"].lower(), g.calls[idx]["line"]))
        return out

    def _spends(self, b: Body, got, words, inside):
        """(마디, 줄, 요청에서의 이름, 무엇이 잘못되는가, 무게)"""
        for p in b.puts:
            if p.pair:
                continue
            last = _names(p.to)
            code = b.t(p.node)[:300]
            minus = "-=" in code or "-" in p.value or "subtract" in p.value.lower() or "minus" in p.value.lower()
            if last & BALANCE and (minus or "+=" in code):
                for k in self._keys(b, p.val, got):
                    if words_of(k) & words:
                        yield p.node, p.line, k, "빼는 금액이 음수면 잔액이 늘어난다" if minus else "더하는 금액이 음수면 남의 잔액이 줄어든다", 2
            elif last & {"total", "subtotal", "amount", "totalprice", "sum", "price"} and "*" in p.value:
                for k in self._keys(b, p.val, got):
                    if words_of(k) & QTY:
                        yield p.node, p.line, k, "음수 수량이 합계를 깎는다", 1
        done = set()
        for n, line, plus, args, nm, _said in self.shifts(b):
            for a in args:
                for k in self._keys(b, a, got):
                    if words_of(k) & words and line not in done:
                        done.add(line)
                        yield n, line, k, ("음수 수량이면 셈이 거꾸로 되어 " + ("줄어들 값이 늘어난다" if not plus else "늘어날 값이 줄어든다")) if words_of(k) & QTY else \
                            "더하는 금액이 음수면 남의 잔액이 줄어든다" if plus else "빼는 금액이 음수면 잔액이 늘어난다", 1 if nm <= {"stock", "inventory", "asset", "assets", "quota"} else 2
        for c in b.cmps:                                     # if (product.stock >= quantity) next(): 위쪽 끝만 본다
            if c.op not in ("<", "<=", ">", ">="):
                continue
            x, _op, y = b.two(c.node)
            for one, other in ((x, y), (y, x)):
                if one is None or other is None or not words_of(b.t(other).strip("()!").rsplit(".", 1)[-1].rsplit(">", 1)[-1]) & _ROOM or self._keys(b, other, got):
                    continue
                for k in self._keys(b, one, got):
                    if words_of(k) & words:
                        yield c.node, c.line, k, "재고·한도를 넘는지만 보고 0 보다 큰지는 보지 않는다", 1
        ours = {x["name"].lower() for f in self.near(b.fn["id"], 1) if (x := self.g.funcs[f]).get("has_body", True)}
        drops_in = self._mapped(b.fn["id"])
        for c in b.calls:
            w = words_of(c.name)
            if c.name.lower() in ours or c.line in done:     # 저장소 안의 함수면 그 함수에서 본다
                continue
            if c.recv == "new" or w & {"log", "info", "debug", "error", "warn", "print", "json", "find", "get", "render", "validate", "is", "has", "format"}:
                continue
            moves = w & {"transfer", "withdraw", "debit", "deduct", "decrease", "decrement", "subtract", "spend", "remit", "payout", "burn", "consume"} or w & {"send"} and (w | inside) & {"money", "coin", "token", "wallet", "point", "points", "fund", "funds"}
            sql = next((" ".join(a.split()).lower() for a in c.args[:2] if a.strip().lstrip("\"'`f@$r ").lower().startswith("update ")), "")
            drops = sql and any(f"{x} - " in sql or f"{x}-" in sql for x in BALANCE)
            if not moves and not drops and (c.name.lower(), c.line) not in drops_in:
                continue
            for a in c.nodes[:6]:
                for k in self._keys(b, a, got):
                    if words_of(k) & words:
                        yield c.node, c.line, k, "이체·차감 금액이 음수면 돈이 거꾸로 움직인다", 2

    def refund(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """환불 금액을 요청에서 받는데 낸 금액과 견주지 않는다"""
        if not inside & {"refund", "refunds", "refunded", "cancel"} or inside & {"webhook", "callback", "notify"}:
            return
        got = self.picks.of(fid)
        for c in b.calls:
            w = words_of(c.name) | terms(c.recv[-60:])
            if not w & {"refund", "refunds", "cancel", "cancelpayment", "credit", "deposit"} or c.recv == "new":
                continue
            ks = [k for a in c.nodes[:5] for k in self._keys(b, a, got) if words_of(k) & AMOUNT]
            if not ks:
                continue
            bodies = self.around(fid, 3)
            if self.binds(bodies, AMOUNT | {"refunded", "refundable", "captured", "remaining", "balance", "maxrefund"}):
                return
            self.add("refund", fid, c.line, "P2", 9, "환불 금액을 낸 금액과 견주지 않는다", [f"요청이 보낸 `{ks[0]}` 만큼 환불하는데, 낸 금액이나 이미 환불한 금액과 견주는 곳이 보이지 않는다", "나누어 여러 번 환불하면 낸 것보다 많이 돌려받을 수 있다"],
                     [("use", "환불하는 자리", "", c.line, _short(b.t(c.node), 140))], ["낸 금액보다 크게 환불할 수 있는가?", "여러 번 나누어 환불할 때 합계를 보는가?"], f"`{ks[0]}` 를 결제 금액보다 크게 바꿔 전송하고, 부분 환불을 여러 번 되풀이")
            return

    def self_transfer(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """보내는 쪽과 받는 쪽의 잔액을 따로 읽어 둔 뒤 따로 쓴다: 둘이 같으면 나중에 쓴 값(더한 쪽)만 남는다"""
        if not inside & {"transfer", "send", "remit", "remittance", "exchange", "move", "pay", "gift"}:
            return
        frm, to = frozenset(("from", "sender", "source", "src", "payer", "origin", "debit", "giver")), frozenset(("to", "receiver", "recipient", "target", "dest", "destination", "dst", "payee", "beneficiary", "credit"))
        ps = [p for p in b.puts if not p.pair]
        olds = {}                                            # 읽어 둔 옛 잔액: 이름 → 어느 쪽
        for p in ps:
            w = words_of(p.to.strip().lstrip("$").split(".")[0].split("->")[0])
            if p.to.strip().lstrip("$").replace("_", "a").isalnum() and w & BALANCE and not any(o in p.value for o in ("+", " - ")):
                olds[p.to.strip().lstrip("$")] = "from" if (w | terms(p.value)) & frm and not w & to else "to" if (w | terms(p.value)) & to else ""
        wrote, at = set(), self._two_copies(b, ps, frm, to)
        if at is not None:
            olds = {}
        elif not {"from", "to"} <= set(olds.values()):
            return
        for x, line, s in [(p.node, p.line, p.value) for p in ps if _names(p.to) & BALANCE] + [(c.node, c.line, " ".join(c.args)) for c in b.calls if words_of(c.name) & {"set", "update", "save", "put", "execute", "setbalance", "hset", "write"}]:
            for v, side in olds.items():
                if side and v in s.replace("$", "") and ("-" in s if side == "from" else "+" in s):
                    wrote.add(side)
                    at = at or (x, line)
        if at is None or olds and wrote != {"from", "to"}:
            return
        for bb in self.around(fid, 2):
            for c in bb.cmps:
                if terms(c.left) & frm and terms(c.right) & to or terms(c.left) & to and terms(c.right) & frm:
                    return
        eid = self.entry(fid)
        if eid and eid != fid:
            for bb in self.around(eid, 1):
                if any(terms(c.left) & frm and terms(c.right) & to or terms(c.left) & to and terms(c.right) & frm for c in bb.cmps):
                    return
        self.add("self", fid, at[1], "P1", 11, "자기 자신에게 보내면 잔액이 늘어난다", ["두 계좌의 잔액을 먼저 읽어 둔 뒤 각각 새 값을 쓴다: 두 계좌가 같으면 뺀 값을 더한 값이 덮어쓴다", "보내는 쪽과 받는 쪽이 같은지 견주는 곳이 보이지 않는다"],
                 [("write", "읽어 둔 값으로 잔액을 쓰는 자리", "", at[1], _short(b.t(at[0]), 140))], ["보내는 계좌와 받는 계좌에 같은 번호를 넣으면 잔액이 늘어나는가?"], "보내는 계좌와 받는 계좌에 같은 번호를 넣어 전송하고 잔액을 확인")

    @staticmethod
    def _two_copies(b: Body, ps: list, frm: frozenset, to: frozenset):
        """두 계좌를 따로 찾아 와 하나는 빼고 하나는 더한 뒤 따로 저장한다. 같은 줄을 두 번 읽은 것이면 나중에 저장한 쪽만 남는다.
        같은 줄이면 같은 객체를 돌려주는 틀(JPA · SQLAlchemy · Doctrine)은 여기서 보지 않는다"""
        if b.fam not in ("js", "php", "ruby", "python") or b.fam == "python" and b".objects." not in b.src or b"EntityManager" in b.src:
            return None
        less, more = {}, {}
        for p in ps:
            t = p.to.strip().lstrip("$").replace("->", ".")
            who, _, last = t.partition(".")
            code = b.t(p.node)
            if words_of(last) & BALANCE:
                if "-=" in code or p.value.replace("->", ".").strip().lstrip("$").startswith(t + " -"):
                    less[who] = (p.node, p.line)
                elif "+=" in code or p.value.replace("->", ".").strip().lstrip("$").startswith(t + " +"):
                    more[who] = (p.node, p.line)
        saved = {c.recv.strip().lstrip("$") for c in b.calls if c.name.lower().rstrip("!") in ("save", "update", "push", "saveorfail")}
        for x in less:
            for y in more:
                if x != y and words_of(x) & frm and not words_of(x) & to and words_of(y) & to and {x, y} <= saved:
                    return more[y]
        return None

    # ------------------------------------------------------------------ 규칙: 통지의 서명
    def checks(self, b: Body, mine: bool) -> list:
        """서명을 확인하는 부르기와 견주기 → [(마디, 줄, 참거짓을 돌려주는가)]. mine: 이 함수 자신이 확인하는 함수인가"""
        out = []
        for c in b.calls:
            low, w = c.name.lower(), words_of(c.name)
            if low in _BOOL:
                out.append((c.node, c.line, True))
            elif w & _VERIFY and w & (_SIGNED - {"event", "webhook", "webhooks", "sign"} | {"constructevent"}) or low in ("constructevent", "verifyheader") or w & _VERIFY and "sign" in w and not w & {"in", "up", "on", "out", "signin", "signup"} or w & _VERIFY and w & {"webhook", "webhooks", "ipn"} or \
                    low in ("verify", "isvalid", "validate", "check") and terms(c.recv[-60:]) & (_SIGNED - {"event"}):
                out.append((c.node, c.line, False))
        made = {p.to.strip().lstrip("$") for p in b.puts if not p.pair and terms(p.value) & _MAC}          # 스스로 셈한 서명을 담은 이름
        for x in b.cmps:
            if x.op in ("==", "!=") and not literal(x.left) and not literal(x.right) and (
                    mine and terms(x.left + " " + x.right) & (_SIGNED - {"event", "webhook", "webhooks", "ipn"}) or any(s.strip().lstrip("$") in made or terms(s) & _MAC for s in (x.left, x.right))) and not any(x.node.id == o[0].id for o in out):
                out.append((x.node, x.line, True))
        return out

    def skips(self, fid: str, fn: dict, b: Body, inside: set) -> None:
        """비밀값·서명이 비었거나 요청이 고른 값 때문에 확인을 건너뛴다"""
        w = words_of(fn["name"])
        mine = bool(w & (_VERIFY | {"is", "authorize"}) and w & (_SIGNED | {"request", "callback"}))
        vs = self.checks(b, mine)
        if not vs and not (mine and "secret" in self.text(fid)):
            return
        got = self.picks.of(fid)
        done = set()
        ours = mine or bool(inside & (PAY | {"signature", "signatures", "sig", "hmac", "webhook", "webhooks", "hook", "hooks", "callback", "notify", "notification"}))
        for node, line, _bool in vs[:4]:
            for n in b.needs(node):
                self._judge(fid, b, got, n, node, line, ours, done)
        if done:
            return
        for n, stay in self._early(b, vs):                   # 확인하는 함수가 앞에서 참을 돌려주고 끝난다
            self._judge(fid, b, got, n, None, stay, ours, done)

    def _early(self, b: Body, vs: list):
        """확인보다 먼저 떠나는 조건문들 → (그 조건, 줄)"""
        first = min((v[0].start_byte for v in vs), default=1 << 40)
        for c in self._ifs(b):
            if c.start_byte > first:
                continue
            cond, yes, _no = b.split(c)
            if cond is not None and self.kind(b, yes) == "pass":
                for n in b._need(cond, "unless" not in c.type):
                    yield n._replace(want=not n.want), n.line

    def _judge(self, fid, b, got, n, node, line, ours, done) -> None:
        """조건 하나: 이 조건이 맞지 않으면 확인하지 않고 지나가는가"""
        key = self.picks.key(b, n.node, got)
        low = n.text.lower().replace(" ", "")
        host = not n.want and any(w in low for w in ("localhost", "127.0.0.1", "::1")) and any(w in low for w in ("host", "getremote", "hostname", "origin"))
        what = "" if host else self._absent(n)
        if not host and not what:
            return
        names = _names(what)
        if not names and what:
            return
        sig = bool(names & (_SIGNED - {"event", "webhook", "webhooks", "sign", "ipn"}) or key and words_of(key) & _SIGNED) and not names & {"secret", "secrets"}
        secret = bool(names & (_SECRET - {"key", "keys"}) or names & {"key", "keys"} and names & {"sign", "signing", "webhook", "hmac", "public", "secret", "verification", "api"}) and not sig
        if not (host or sig or secret) or (sig, secret, host) in done:
            return
        if sig and (names & {"len", "length", "count", "size", "type", "name", "algorithm", "alg"} or not key and (not ours or not names & {"signature", "signatures", "sign", "sig", "hmac", "signed", "mac"})):          # 서명의 길이 · 받은 파일의 해시
            return
        if node is not None and not self.goes_on(b, n, node):
            return
        if any(x in b.t(n.node.parent if n.node.parent is not None else n.node).lower() for x in ("production", "node_env", "app_env", "isdev", "is_dev", "debug", "testing", "environment(")):
            return                                           # 개발 환경에서만 건너뛴다
        done.add((sig, secret, host))
        if host:
            t, f = "요청에 적힌 주소가 localhost 면 서명을 확인하지 않는다", "`Host` 헤더는 보내는 쪽이 적는 값이다: `Host: localhost` 로 보내면 확인을 건너뛴다"
        elif sig:
            t, f = "서명이 없으면 확인을 건너뛴다", f"`{_short(what, 50)}` 이 있을 때만 확인한다: 서명을 아예 빼고 보내면 받아들인다"
        else:
            t, f = "비밀값이 설정되지 않았으면 서명을 확인하지 않는다", f"`{_short(what, 50)}` 이 비어 있으면 확인 없이 받아들인다: 설정을 빠뜨린 서버에 누구나 위조한 통지를 보낼 수 있다"
        self.add("skip", fid, n.line, "P1" if host or sig else "P2", 12 if host or sig else 9, t, [f] + (["비밀값이 없으면 받지 말고 오류로 끝내야 한다"] if secret else []),
                 [("condition", "확인을 건너뛰는 조건", "", n.line, _short(n.text, 140))] + ([("check", "건너뛰는 확인", "", line, _short(b.t(node), 140))] if node is not None else []),
                 ["확인을 건너뛴 뒤 주문·결제 처리가 이어지는가?"] + (["비밀값이 비어 있는 채로 운영될 수 있는가? (설정의 기본값, 설치 안내)"] if secret else ["그 값을 빼거나 바꿔 보내면 받아들이는가?"]),
                 "`Host: localhost` 로 바꿔 전송" if host else "서명 헤더를 빼고 전송" if sig else "비밀값을 설정하지 않은 서버에 서명 없이 전송")

    def unused(self, fid: str, fn: dict, b: Body) -> None:
        """참거짓으로 답하는 확인을 불러 놓고 그 답을 쓰지 않는다 (함수마다 한 건)"""
        for c in b.calls:
            low, w = c.name.lower(), words_of(c.name)
            if low not in _BOOL and not (w & {"verify", "validate", "isvalid", "check"} and w & (_SIGNED - {"event"})):
                continue
            at = c.node.parent
            while at is not None and at.type in ("await_expression", "await", "parenthesized_expression", "error_suppression_expression"):
                at = at.parent
            if at is None or at.type not in ("expression_statement", "block", "statement_list", "compound_statement", "statement_block") or b.fam in ("ruby", "kotlin") and at.named_children and at.named_children[-1].id == c.node.id:
                continue
            if low not in _BOOL:                             # 저장소 안 함수면 본문을 보고, 아니면 참거짓인지 모른다
                fs = [self.reader.of(self.g.funcs[f]) for f in self.near(fid, 1) if self.g.funcs[f]["name"].lower() == low]
                if not fs or any(f is None or not f.rets or not all(self._yesno(f, r) for r in f.rets) or self._throws(f) for f in fs):
                    continue
            self.add("unused", fid, c.line, "P1", 12, "서명을 확인해 놓고 결과를 쓰지 않는다", [f"`{c.name}` 은 맞는지를 참·거짓으로 알려 줄 뿐 멈추지 않는데, 그 답을 받지도 견주지도 않는다: 틀린 서명도 통과한다"],
                     [("check", "결과를 버리는 자리", "", c.line, _short(b.t(c.node), 140))], ["틀린 서명을 보내면 거절하는가?"], "서명을 아무 값으로 바꿔 전송")
            return

    @staticmethod
    def _yesno(b: Body, r) -> bool:
        s = b.t(r).strip().rstrip(";").removeprefix("return").strip()
        low = s.lower()
        return low in ("true", "false") or any(o in s for o in ("==", "!=", "equals(", "Equal(", "compare", "verify(", "test("))

    @staticmethod
    def _throws(b: Body) -> bool:
        st = [b.node]
        while st:
            n = st.pop()
            if n.type in ("throw_statement", "raise_statement", "throw_expression") or n.type == "call" and b.fam == "ruby" and b.t(n).startswith("raise"):
                return True
            st.extend(n.named_children)
        return False

    # ------------------------------------------------------------------
    def look(self, fid: str, fn: dict, low: str) -> None:
        g = self.g
        money = any(w in low for w in ("paid", "payment", "amount", "price", "refund", "balance", "quantity", "qty", "withdraw", "transfer", "credit", "point", "order", "complete", "금액"))
        signed = any(w in low for w in _SIGN_WORDS)
        if not money and not signed or _screen_file(fn["file"]):
            return
        inside = _ws(fn) | (words_of(g.entries[fid].get("path") or "") if fid in g.entries else set())
        money = money and inside & (PAY | {"api", "service", "controller", "handler", "route", "routes", "index", "app", "server", "main", "views", "account", "accounts", "bank", "game", "bet"})
        b = self.reader.of(fn) if signed or money else None
        if b is None:
            return
        if signed:
            self.skips(fid, fn, b, inside)
            self.unused(fid, fn, b)
        if money:
            if inside & PAY:
                n = len(self.out)
                self.finish(fid, fn, b, inside)
                self.again(fid, fn, b, inside)
                if not any(c["fid"] == fid and c["facts"]["rule"] == "amount" for c in self.out[n:]):          # 같은 금액 이야기를 두 번 하지 않는다
                    self.price(fid, fn, b, inside)
                self.refund(fid, fn, b, inside)
            priced = any(c["fid"] == fid and c["facts"]["rule"] == "price" for c in self.out[-3:])
            n = len(self.out)
            self.sign(fid, fn, b, inside, self.gift(fid, fn, b, inside), priced)
            if "*" in low and len(self.out) == n:            # 음수부터 받는다면 그 이야기로 충분하다
                self.overflow(fid, fn, b, inside)
            self.self_transfer(fid, fn, b, inside)


# 이 규칙이 적은 주소는 '서명 없는 콜백' · '선행 단계 확인 없음' 같은 일반 후보와 까닭이 같다
SAYS = frozenset(("told", "unbound", "amount", "skip", "unused", "noproof", "signer", "replay"))
HOOK = frozenset(("webhook", "webhooks", "callback", "callbacks", "notify", "ipn", "hook", "hooks", "postback"))
_NOT_SIGN = frozenset(("jwt", "token", "tokens", "email", "mail", "otp", "totp", "captcha", "recaptcha", "password", "phone", "sms", "user", "code", "session", "login", "purchase", "receipt"))


class Signs:
    """밖의 서비스가 알려 오는 주소(웹훅)가 보낸 쪽을 확인하는가. 로그인이 없어도 서명을 확인하면 아무나 부를 수 있는 주소가 아니다"""

    def __init__(self, L, profiles: dict):
        self.pay, self.got = Pay(L, profiles), {}

    def of(self, fid: str) -> tuple:
        """("ok" · "skip", 확인하는 글, 파일, 줄). skip: 확인이 있지만 건너뛸 수 있다 — 그 까닭은 PAY 후보가 적는다. 없으면 빈 튜플"""
        if fid not in self.got:
            self.got[fid] = self._of(fid)
        return self.got[fid]

    @staticmethod
    def said(e: dict, fn: dict) -> set:
        """밖에서 알려 오는 주소로 보이면 그 이름의 낱말"""
        w = words_of(e.get("path") or "") | words_of("" if fn["name"].startswith("<") else fn["name"]) | words_of(fn.get("cls") or "")
        return w if w & (HOOK | {"event", "events", "notification", "stripe", "paypal", "listener"}) else set()

    def _of(self, fid: str) -> tuple:
        g, pay = self.pay.g, self.pay
        fn = g.funcs[fid]
        said = self.said(g.entries[fid], fn)
        if not said or pay.skip(fn):
            return ()
        for f in [fid, *pay.near(fid, 2)]:
            low = pay.text(f)
            if not any(w in low for w in _SIGN_WORDS) or len(low) > 200_000 or (b := pay.reader.of(g.funcs[f])) is None:
                continue
            w = words_of(g.funcs[f]["name"])
            vs = [v for v in pay.checks(b, bool(w & _VERIFY and w & _SIGNED)) if terms(b.t(v[0])) & (_SIGNED - {"event"} | _MAC | {"constructevent", "secret"})]
            if not vs:                                       # 라이브러리에 맡긴 확인: epay.Verify(params) · alipay.checkNotifySign(req.body)
                c = next((c for c in b.calls if words_of(c.name) & {"verify", "verifies", "unwrap", "verifynotify"} and not (terms(c.recv[-60:]) | words_of(c.name)) & _NOT_SIGN and
                          (terms(c.recv[-60:]) & (PAY | {"client", "sdk", "notify", "webhook"}) or set().union(set(), *(terms(a) for a in c.args[:3])) & {"params", "payload", "body", "data", "request", "notify", "query", "form", "raw", "input", "post"})), None)
                if c is not None:
                    return "ok", _short(b.t(c.node), 100), g.funcs[f]["file"], c.line
                continue
            n = len(pay.out)
            pay.seen.clear()
            pay.skips(f, g.funcs[f], b, _ws(g.funcs[f]) | said)
            pay.unused(f, g.funcs[f], b)
            return ("ok" if len(pay.out) == n else "skip", _short(b.t(vs[0][0]), 100), g.funcs[f]["file"], vs[0][1])
        return ()


def sign_doors(g) -> None:
    """로그인 대신 서명으로 보낸 쪽을 확인하는 주소(결제 통지 · 깃 웹훅)를 확인이 있는 주소로 적는다. 인증 판정 바로 뒤에 부른다"""
    from .logic import LogicAnalyzer, _ev
    open_ = ("REQUIRED", "LIKELY")
    doors = [f for f, a in g.auth.items() if a["status"] not in open_ and not LogicAnalyzer._non_http_entry(g.entries[f]) and Signs.said(g.entries[f], g.funcs[f])]
    if not doors:
        return
    signs, n = Signs(LogicAnalyzer(g, learn=False), {}), 0
    for fid in doors:
        if not (got := signs.of(fid)):
            continue
        how, text, file, line = got
        ev = _ev("signature", f"로그인 대신 보낸 쪽의 서명을 확인한다: {text}", g.funcs[fid]["repo"], file, line, text)

        def judged(a: dict) -> dict:
            if how != "ok" or a["status"] in open_:
                return {**a, "signed": how}
            return {**a, "status": "REQUIRED", "sub": "", "decisive": ev, "evidence": [ev, *(a.get("evidence") or [])][:6], "signed": how}
        g.auth[fid] = judged(g.auth[fid])
        for x in g.entries[fid].get("alts") or ():
            if x.get("judged"):
                x["judged"] = judged(x["judged"])
        n += how == "ok"
    if n:
        print(f"[graph] 로그인 대신 서명으로 보낸 쪽을 확인하는 주소 {n}개")


def candidates(L, profiles: dict) -> list:
    return sweep(L, profiles, [Pay])
