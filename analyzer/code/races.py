"""확인한 뒤에 바꾸는 사이: 같은 요청을 한꺼번에 보내면 모두 확인을 지나 여러 번 처리되는 자리.

확인(조건)과 그 조건을 지나야 이르는 '바꾸는 줄' 을 짝짓는다. 무엇을 읽고 무엇을 바꾸는지는 stores.py 가, 어떤 조건을 지나야 하는지는 conds.py 가 알려 준다.
  limit   남은 값(잔액 · 재고 · 쓴 횟수)을 확인한 뒤 따로 바꾼다          if (c.used >= c.max) return; c.increment('used')
  once    이미 있는지 찾아본 뒤 없으면 적는다                         if (await Entry.findOne(…)) return; await Entry.create(…)
  state   아직 쓰지 않은 상태인지 확인한 뒤 돈 · 포인트를 준다           if (!order.refundable) return; user.increment('credits', …)
  lost    읽은 잔액에서 빼서 그 값을 그대로 적는다                      w.points = w.points - 100; w.save()   (나란히 온 요청은 같은 옛 값에서 뺀다)
  torn    먼저 주고 나서 가진 것이 모자란지 본다 (트랜잭션 없이)          to.increment(x); if (!from.decrement(x)) throw …   (한 번만 보내도 준 것이 남는다)

막는 것
  먼저 건 잠금        확인할 값을 읽기 전에 건 것. 확인을 마친 뒤에 건 잠금은 막지 못한다 (다시 읽고 다시 확인하면 막는다)
  조건을 넣은 갱신     UPDATE … WHERE id = ? AND used < max. 그 칸은 막히지만, 바뀐 줄 수를 보지 않으면 뒤에 하는 일은 막히지 않는다 (그 뒤에 주는 일이 있으면 적는다)
  유일 조건           적는 열이 유일 조건의 열을 모두 담고 있을 때. 한 사람이 두 번 적는 것은 막지만 모두의 정원은 막지 못한다
  버전 확인           @Version · [Timestamp] · lock_version (그 객체로 저장할 때만)
막는 것이 먼저 있으면 그 뒤에 하는 일도 막힌다. 뒤에 있으면 트랜잭션이 함께 되돌릴 때만 막힌다.
세지 않는 것: 트랜잭션만 걸린 것 · DB 가 셈하는 증감 자체 (확인은 그 문장 밖에 있다) · 트랜잭션 없이 건 행 잠금 (문장이 끝나면 풀린다)
"""
from __future__ import annotations

from typing import NamedTuple

from .abuse import _screen_file, words_of
from .anon import _IF, _LOOP, _RETURN
from .conds import _BINARY, _ELIF, _FUNCS, _PUTS, _UNLESS, _WHEN, _WRAP, Body, Need, _in, terms
from .rulebase import Base
from .stores import _AMOUNT, _FLUSH, _KEEPS, _LEFT, _PURSE, _TELLS_NEW, _TOP, _TRACES, GOODS, MONEY, NOT_ROW, ONCE_GIVEN, ONCE_WORDS, SPARE, SPENT, STATE, USED, Act, Load, Schemas, Seen, dml, full_of, head_of, inside_fn, low_of, one, plain, short, way, whose
from .tries import _split

# 두 번 되면 손해가 나는 기능의 낱말
BENEFIT = frozenset(("coupon", "voucher", "promo", "promotion", "promocode", "giftcard", "gift", "redeem", "redemption", "claim", "reward", "point", "mileage", "attendance", "checkin", "lottery", "raffle", "roulette", "giveaway", "bonus",
                     "cashback", "refund", "withdraw", "withdrawal", "payout", "participation", "participate", "participant", "entry", "winner", "credit", "balance", "wallet", "stamp", "referral", "transfer", "charge", "쿠폰", "이벤트"))
_ADMIN = frozenset(("admin", "administrator", "backoffice", "seed", "seeder", "seeds", "migration", "migrations", "fixture", "fixtures", "importer"))
# 뒤에서만 도는 것 (정해진 때 도는 작업 · 명령 · main 이 띄운 반복): 주소를 찾지 못했고 부르는 곳도 모두 이런 것이면 남이 나란히 부를 수 없다
_BACK_NAME = frozenset(("main", "cron", "poll", "polling", "schedule", "scheduler", "scheduled", "daemon", "batch", "migrate", "import", "importer", "nightly", "hourly", "daily", "monthly", "worker", "command"))
_BACK_DIR = frozenset(("cron", "crons", "job", "jobs", "worker", "workers", "command", "commands", "console", "batch", "batches", "scheduler", "schedulers", "schedule", "schedules", "tasks", "scripts", "importers", "import", "cli", "cmd"))
_BACK_FILE = frozenset(("task", "job", "cron", "worker", "processor", "scheduler", "schedule", "command", "consumer"))          # trial-expiry.task.ts
_TIMED = frozenset(("cron", "interval", "timeout", "scheduled", "schedules", "schedule", "sharedtask", "periodictask", "disallowconcurrentexecution", "recurringjob", "timertrigger"))
_ADMIN_PATH = _ADMIN | {"manage", "management", "manager", "staff", "console", "cms"}
_ADMIN_DIRS = frozenset(("formwidgets", "reportwidgets", "adminhtml", "wp-admin", "administrator"))          # 폴더 이름 그대로 (October CMS · Magento · WordPress · Joomla 의 관리 화면)
# 누구의 것인가 · 어느 거래의 것인가를 말하는 낱말: 이것으로 찾을 때 '이미 했는가' 를 묻는 것이다. 쿠폰 번호로 찾는 것은 새 번호가 겹치는지 보는 것이다
# client · session · transaction 만으로는 DB 의 것과 가를 수 없어 번호가 붙은 이름만 센다
_PERSON = frozenset(("user", "member", "customer", "account", "uid", "email", "phone", "owner", "participant", "wallet", "address", "order", "payment", "transactionid", "transactionno", "transactionkey", "txid", "reference", "receipt", "sessionid", "device", "ip", "player",
                     "me", "voter", "follower", "person", "profile", "subscriber", "applicant", "mobile", "principal", "username", "buyer", "attendee", "employee", "student", "patient", "guest", "clientid", "clientno",
                     "txhash", "txnhash", "transactionhash", "nonce", "signature", "paymentkey", "paymentid", "chargeid", "invoiceid", "invoice", "receiptno"))
# 사람마다 하나씩 두는 그릇: 없어서 만들면서 첫 값을 넣는 것은 '이미 했는가' 가 아니다
_HOLDERS = _PURSE | {"profile", "setting", "cart", "session", "token", "device", "address", "contact", "subscriber", "preference", "stat", "statistic", "summary", "total", "counter"}
_SEATS = frozenset(("capacity", "seat", "seats", "slot", "slots", "spot", "spots", "vacancy", "vacancies", "정원"))          # 정해 둔 자리의 수
# 혜택의 이름이 붙었어도 혜택이 아닌 기록: CreditInvitation · CouponTemplate · RefundPolicy
_NOT_GIVEN = frozenset(("invitation", "note", "template", "policy", "rule", "setting", "config", "configuration", "type", "category", "tag", "comment", "message", "contact", "notification", "activity", "document", "attachment", "translation"))
_VAGUE = frozenset(("at", "is", "count", "cnt", "total", "last", "value", "amount", "by", "on", "time", "date", "yn"))
_DUP = ("integrityerror", "integrityviolation", "duplicatekey", "duplicate key", "duplicateentry", "dup_entry", "dupentry", "uniqueviolation", "constraintviolation", "notunique", "uniqueconstrainterror", "p2002", "23505", "11000", "dbupdateexception", "recordnotunique",
        "isduplicate", "duplicatedkey", "uniqueconstraint")
_CHANGED = ("rowcount", "affectedrows", "rowsaffected", "modifiedcount", "matchedcount", "nmodified", "numrowsupdated", "changes()", "getupdatecount", "upsertedcount", "wasrecentlycreated")
_TX = ("transactional", "atomic", "begintrans", "begintx(", ".begin(", "unitofwork", "autocommit(false", "'begin", '"begin', "startsession", "starttransaction", "transactionscope", "transstart(", "transbegin(", "begintransaction", "'transaction'", "start transaction")
_IN_TX = frozenset(("transaction", "$transaction", "runtransaction", "withtransaction", "intransaction", "executetransaction", "transactionasync", "runintransaction", "executeintransaction", "usetransaction", "transact", "begintransaction", "transacting"))
# 저장소 전체에 걸린 트랜잭션 · 자동 커밋을 끈 설정: 하나라도 있으면 '트랜잭션이 없다' 고 말하지 않는다
_TX_WIDE = ("tx:advice", "transactioninterceptor", "beannameautoproxycreator", "@stateless", "attr_autocommit", "autocommit(false", "autocommit(0", "autocommit = false", "autocommit=false", "autocommit: false", "auto-commit: false", "set autocommit", "unitofworkattribute", "abpmodule", "atomic_requests", "usecls(")
_BACK_DOOR = frozenset(("MQ", "CRON", "TASK", "JOB", "CLI"))
_NIL = ("null", "none", "nil", "undefined")
# 조건이 참이면 '없다' 는 뜻인 글
_NEG = ("== null", "=== null", "is none", "== none", "== nil", "== 0", "=== 0", "< 1", "<= 0", "isempty(", "is_null(", ".nil?", "blank?", "doesnotexist", "doesntexist", "isnull", "== undefined", "=== undefined", ".empty?", "is null", "isnone", "== false", "=== false",
        "is false", "notfound", "norows", "zero?", "none?", " not in ", "== -1", "=== -1")
_FEW = ("balance", "credit", "point", "stock", "quota", "coupon", "voucher", "used", "usage", "redeem", "claim", "reward", "bonus", "refund", "seat", "ticket", "remain", "inventory", "vote", "like", "entry", "entries", "particip", "attend", "wallet",
        "deposit", "잔액", "quantity", "capacity", "slot", "gift", "promo", "mileage", "cash", "coin", "fund", "withdraw", "payout", "join", "enroll", "upgrad", "booking", "reserv", "uses", "applicant", "winner", "stamp", "referral", "qty", "sold", "apply",
        "nonce", "airdrop", "faucet", "txhash", "gems", "diamond", "earning", "decrement", "$inc", "-= ", "tx_hash", "sendtransaction", "send_transaction", "sendrawtransaction", "send_raw_transaction", "sendandconfirm", "topup", "recharge", ".transfer(")


_DEAR = ("order", "shipment", "shipping", "deliver", "payment", "purchase", "licen", "subscription", "transfer", "invoice", "membership", "prize")


class Check(NamedTuple):
    """바꾸기 앞에서 보는 조건"""
    text: str
    line: int
    rule: str                                                # limit · once · state
    at: int                                                  # 확인할 값을 읽은 자리 (바이트)
    file: str = ""                                           # 부른 함수가 확인하면 그 파일
    on: frozenset = frozenset()                              # 확인한 칸
    who: frozenset = frozenset()


class Pair(NamedTuple):
    act: Act
    check: Check
    worth: int
    late: str                                                # 막는 것처럼 보이지만 막지 못하는 것: 늦게 건 잠금 · 다른 줄에 건 잠금 · 준 뒤에 적는 유일한 기록
    half: str                                                # 반만 막는 것
    tx: bool
    more: tuple                                              # 같은 함수에서 함께 하는 일 [(줄, 글)]


class Gate(NamedTuple):
    """나란히 온 요청 가운데 하나만(또는 남은 만큼만) 지나가게 하는 자리"""
    act: Act
    how: str
    once: bool                                               # 한 번만 지나간다. 거짓이면 그 칸의 양만 지킨다
    sure: bool = True                                        # 거짓이면 확인과 이 자리 사이에 기다리는 자리가 없을 때만이다 (메모리에 적는 표시)


class Races(Base):
    CAT = "RACE"
    CWE = {"limit": 362, "once": 362, "state": 367, "lost": 362, "torn": 696}
    PAIRED = ("limit", "once", "state")                      # 확인과 바꾸기의 짝

    def __init__(self, L, profiles: dict):
        super().__init__(L, profiles)
        L.races = self
        self.pairs, self.calm = {}, {}                       # 함수 → 막는 것이 없는 짝들 · 막아 둔 까닭
        self.sealed: set = set()                             # 남은 것을 조건으로 넣어 바꾸고 바뀐 줄 수를 보는 함수
        self.schemas = Schemas(self.g)
        self._scoped: dict = {}
        self._eff, self._cover, self._lockmap, self._inner_only, self._named, self._knows, self._kinds, self._opens, self._wide = {}, {}, {}, {}, {}, {}, {}, {}, {}

    # ------------------------------------------------------------------ 함수마다
    def look(self, fid: str, fn: dict, low: str) -> None:
        if fn["repo"] in self.g.app_surface:
            return                                           # 휴대폰 앱의 코드는 한 사람이 쓴다. 나란히 온 요청을 막는 것은 서버의 일이다
        if fn["kind"] == "file" and fn["lang"] != "php" or fn["lang"] in ("swift", "c", "cpp") or not any(w in low for w in _FEW) or _screen_file(fn["file"]) or self._nested(fid, fn):
            return
        if fn["lang"] in ("javascript", "typescript", "tsx") and not any(x in low for x in ("await ", ".then(", "function (err", "function(err", "(err,", "yield ")):
            return                                           # 기다리는 자리가 없으면 한 요청이 끝까지 간다
        if any(x in low for x in ("sdk.context", "getstate(", "stub.put")) or "/keeper/" in fn["file"].replace("\\", "/"):
            return                                           # 블록체인 노드 안의 코드는 한 번에 하나씩 돈다
        b = self.reader.of(fn)
        if b is not None and (got := self.judge(Seen(self, fid, b))):
            self.pairs[fid] = got

    def last(self) -> list:
        return []                                            # 후보는 남용 규칙이 먼저 가져간 뒤 rows 가 적는다

    def _nested(self, fid: str, fn: dict) -> bool:
        """다른 함수 안에 적은 콜백인가 (바깥 함수를 볼 때 함께 본다)"""
        if fn["kind"] != "anon" or fid in self.g.entries or fid in self.g.before:
            return False
        a, z = fn["line"], fn.get("end_line") or fn["line"]
        return any(x != fid and p <= a and z <= q and q - p > z - a for p, q, x in self.spans(fn["repo"], fn["file"]))

    def effects(self, fid: str, deep: int, wide: bool = False) -> list:
        """부르는 쪽에서 볼 때 이 함수가 하는 일. 스스로 한 확인(own)과 그것을 막는 것(held)을 함께 적는다. wide: 주문 · 배송처럼 돈의 낱말이 없는 일도 본다"""
        k = (fid, deep + 10 * wide)
        if k in self._eff:
            return self._eff[k]
        out = self._eff[k] = []
        fn = self.g.funcs[fid]
        if fn["lang"] == "sql":
            out += self._proc(fn)
            return out
        if self.skip(fn) or fn["lang"] in ("swift", "c", "cpp") or fn.get("end_line", 0) - fn["line"] > 150 or not any(w in self.text(fid) for w in (_FEW + _DEAR if wide else _FEW)) or (b := self.reader.of(fn)) is None:
            return out
        s = Seen(self, fid, b, deep)
        tx, gates = self._tx(s), None
        for a in s.acts[:12]:
            if a.much and not a.when:
                a = a._replace(when=s.lean(a.node, a.much))
            if a.own or a.kind == "set":
                out.append(a)
                continue
            if gates is None:
                gates = self._gates(s, tx)
            ck = next(iter(self.checks(s, a)), None)
            how = self.safe(s, a, ck, gates, tx)[0] if ck is not None else ""
            if ck is not None or a.tied:
                a = a._replace(firm=self._throws(s, a) and (not a.tied or self.looked(s, a)), held=how if ck is not None else "", own=(ck.text, fn["file"], ck.line, ck.rule) if ck is not None else ())
            out.append(a)
        return out

    def _proc(self, fn: dict) -> list:
        """저장 프로시저의 UPDATE · INSERT 가 하는 일: SET balance = balance + p_amount"""
        out, ps, text = [], {str(p).lstrip("@").lower(): p for p in fn.get("params") or []}, "\n".join(l for _n, l in self.L.src.body(fn))
        low = text.lower()
        for part in text.split(";")[:60]:
            got = dml(part)
            for col, v in got[2] if got is not None and got[0] == "update" else ():
                on, who = words_of(col), whose(got[1])
                if (sign := way(col, v)) and (kind := Seen.what(on, who, sign)):
                    tied = bool(terms(got[3]) & on)
                    out.append(Act(None, fn["line"], kind, frozenset(on), frozenset(who), "", short(part), tied, held="프로시저 안에서 줄을 잠근다" if "for update" in low or "updlock" in low else "", firm=tied and any(w in low for w in ("signal ", "raise", "throw ")), step=True,
                                   much=frozenset(ps[t.lstrip("@").lower()] for t in _split(v) if t.lstrip("@").lower() in ps)))
        return out

    # ------------------------------------------------------------------ 기록의 클래스
    def _classes(self, repo: str) -> dict:
        """기록일 수 있는 클래스의 온전한 이름 → {함수 이름: 함수}. 저장소 · 서비스 · 컨트롤러는 기록이 아니다"""
        if repo not in self._kinds:
            at = self._kinds[repo] = {}
            for cs in self.g.classes.values():
                for c in cs:
                    if c["repo"] == repo and not low_of(c["name"]).endswith(NOT_ROW):
                        at.setdefault(one(low_of(c["name"])), {})
            for f in self.g.funcs_in_repo(repo):
                if f.get("cls") and f["kind"] != "anon" and (k := one(low_of(f["cls"].rsplit(".", 1)[-1].rsplit("\\", 1)[-1]))) in at:
                    at[k][f["name"].lower()] = f["id"]
            at[""] = {name: "" for ms in list(at.values()) for name in ms}
        return self._kinds[repo]

    def kind_of(self, repo: str, who) -> str:
        """이 낱말들이 말하는 기록의 클래스: {coupon, usercoupon} → usercoupon (가장 긴 것)"""
        at = self._classes(repo)
        return max((w for w in who if w in at), key=len, default="")

    def own_name(self, repo: str, name: str) -> bool:
        return name.lower() in self._classes(repo)[""] and low_of(name) not in _KEEPS

    def own_method(self, repo: str, who, name: str) -> str:
        """읽어 온 기록의 클래스에 적힌 그 이름의 함수"""
        return self._classes(repo).get(self.kind_of(repo, who), {}).get(name.lower(), "") if who else ""

    # ------------------------------------------------------------------ 짝짓기
    def judge(self, s: Seen) -> list:
        """확인과 바꾸기의 짝 가운데 막는 것이 없는 것들 (무거운 것부터)"""
        acts, fn = [a for a in s.acts if a.kind != "set"], s.fn
        inside = self.where(s.fid, fn)
        if not acts or not inside:
            return []
        if any(a.tied and a.kind != "give" and (a.firm or self.looked(s, a)) for a in acts):
            self.sealed.add(s.fid)
        tx = self._tx(s)
        gates, out = self._gates(s, tx), [] if tx else self._torn(s, acts)
        for a in acts:
            if self._inner(s.fid, fn, a.line) or not a.saved:          # 저장하지 않은 것은 부르는 쪽을 볼 때 적는다
                continue
            if (x := self._unheeded(s, a, acts)) is not None:
                cks = [Check(a.own[0], a.own[2], a.own[3], a.node.start_byte, a.own[1], a.on, a.who)] if a.own else self.checks(s, a)
                why, _late, half = self.safe(s, x, cks[0], gates, tx) if cks else ("", "", "")
                if cks and not why:
                    out.append(Pair(a, cks[0], max(self._worth(a, cks[0], inside, acts), 5 if x.kind == "give" or x.who & BENEFIT else 3), f"조건을 넣은 갱신이지만 바뀐 줄 수를 보지 않는다: 늦은 요청은 한 줄도 바꾸지 못하지만 {x.line}행 `{x.said}` 은 그대로 한다", half, tx, ()))
                    continue
            if a.own and not a.obj and a.own[3] != "found":          # 부른 함수 안에서 끝난 일은 그 함수를 볼 때 적는다
                continue
            cks = self.checks(s, a)
            if a.own and a.own[3] == "found":                # get_or_create: 유일 조건이 없으면 둘 다 새로 적는다
                if self.schemas.unique(fn["repo"], a.who, a.keys, a.loose) != "-" or not self.looked(s, a):
                    continue
                cks = [Check(a.said, a.line, "once", a.node.start_byte, who=a.who)]
            elif a.own:                                      # 들고 있는 객체에게 시켰고, 그 함수가 스스로 확인한다: 읽고 저장하는 것은 이 함수다
                got = s.load(a.obj.split(".")[0], a.node.start_byte)
                cks = [Check(a.own[0], a.own[2], a.own[3], got.at if got is not None and not got.loose else a.node.start_byte, a.own[1], a.on, a.who)] + cks
            elif not cks and a.kind == "take" and a.read is not None and not a.tied and (a.obj or not a.step):          # 확인 없이 읽은 값에서 뺀다
                cks = [Check(short(a.read.said) or a.said, a.read.line, "lost", a.read.at, "", a.on, a.who)]
            if not cks or not (worth := self._worth(a, cks[0], inside, acts if a.kind != "mark" else [x for x in acts if self._under(s, a, cks[0], x)])):
                continue
            safe = [self.safe(s, a, ck, gates, tx) for ck in cks]
            if why := next((x[0] for x in safe if x[0]), ""):
                self.calm.setdefault(s.fid, why)
                continue
            out.append(Pair(a, cks[0], worth, safe[0][1], safe[0][2], tx, ()))
        out.sort(key=lambda p: (bool(p.half), -p.worth, p.check.line, p.act.line))
        lines = {p.act.line for p in out[:1]}
        more = tuple(dict.fromkeys((x.line, x.said) for x in acts if x.line not in lines))[:3]
        return [p._replace(more=more) for p in out]

    def _under(self, s: Seen, a: Act, ck: Check, x: Act) -> bool:
        """그 확인에 걸린 요청은 x 도 하지 않는가: 다른 갈래에서 주는 것은 이 확인과 상관이 없다"""
        if x.node.id == a.node.id:
            return True
        if a.own and ck.text == a.own[0]:                    # 확인은 부른 함수가 했다: 그 함수가 던질 때만 뒤의 일도 멈춘다
            return a.firm and self._on_way(s.b, a.node, x.node)
        said = [(n.line, short(n.text)) for n in s.b.needs(x.node)]
        return (ck.line, ck.text) in said or x.node.start_byte >= ck.at and (ck.line, ck.text) not in [(n.line, short(n.text)) for n in s.b.needs(a.node)]

    def _unheeded(self, s: Seen, a: Act, acts: list) -> Act | None:
        """조건을 넣어 바꾸지만 정말 바뀌었는지는 보지 않을 때, 그래도 이어서 하는 값나가는 일"""
        if not a.tied or a.firm or a.kind not in ("take", "use", "mark") or self.looked(s, a):
            return None
        def dear(x: Act) -> bool:
            return x.saved and (x.kind == "give" or x.kind == "once" and "flag" not in x.on and bool(x.who & GOODS) and not x.who & (_NOT_GIVEN | _TRACES))

        if (got := next((x for x in acts if x.node.id != a.node.id and dear(x) and self._on_way(s.b, a.node, x.node)), None)) is not None:
            return got
        for c in s.b.calls:                                  # $this->ship($order): 부른 함수가 적는다
            if c.node.start_byte >= a.node.end_byte and not any(x.node.id == c.node.id for x in acts) and self._on_way(s.b, a.node, c.node):
                for d in s.callees(c):
                    if d != s.fid and (got := next((x for x in self.effects(d, 3, True) if dear(x)), None)) is not None:
                        return got._replace(node=c.node, line=c.line, said=short(f"{s.b.t(c.node)} → {got.said}", 130), obj="")
        return None

    def _torn(self, s: Seen, acts: list) -> list:
        """먼저 주고 나서 모자란지 보는 것: 빼기가 막혀도 이미 준 것은 그대로 남는다"""
        out, b = [], s.b
        for t in acts:
            if t.kind != "take" or not t.on & MONEY:
                continue
            stop = [t.line] if t.tied and (t.firm or self.looked(s, t)) else [c.line for c in self.checks(s, t) if not c.file]
            for v in acts if stop else ():
                if v.kind == "give" and v.on & MONEY and v.saved and v.node.end_byte <= t.node.start_byte and self._on_way(b, v.node, t.node) and any(x > v.line and self._sent(b, v, x) for x in stop):
                    out.append(Pair(t, Check(v.said, v.line, "torn", v.node.start_byte, "", v.on, v.who), 7, "", "", False, ()))
                    break
        return out

    def _on_way(self, b: Body, first, then) -> bool:
        """first 를 지나온 뒤에 then 에 이르는가: 서로 다른 갈래에 있거나 first 의 갈래가 거기서 끝나면 아니다"""
        child, at = then, then.parent
        while at is not None and child.id != b.node.id:
            if at.type in _WRAP:
                for x in at.named_children:
                    if x.start_byte >= child.start_byte:
                        break
                    if _in(first, x):
                        return not (x.type in _IF and any(k is not None and _in(first, k) and b.leaves(k) for k in (b.split(x)[1], *b.split(x)[2])))
            child, at = at, at.parent
        return False

    @staticmethod
    def _passed(first, then) -> bool:
        """first 가 안에 적은 다른 함수의 것이 아닌가: const f = () => X.findOneOrFail() 은 적었을 뿐 부른 것이 아니다"""
        at = first.parent
        while at is not None and not _in(then, at):
            if at.type in _FUNCS:
                return False
            at = at.parent
        return True

    @staticmethod
    def _sent(b: Body, v: Act, line: int) -> bool:
        """그 줄에 이르기 전에 준 것이 DB 로 갔는가"""
        return not v.obj or any(v.node.end_byte <= c.node.start_byte and c.line < line and (low_of(c.name) in _FLUSH or low_of(c.name).rstrip("!") in _KEEPS and v.obj in [plain(x) for x in (c.recv, *c.args[:2])]) for c in b.calls)

    def checks(self, s: Seen, a: Act) -> list:
        """이 일 앞에서 같은 것을 보고 정하는 조건들"""
        out = []
        for n, loop in [(n, False) for n in s.b.needs(a.node)] + self._within(s.b, a.node):
            if len(n.text) <= 600 and (got := self._match(s, a, n, loop)) is not None and not (got[1] == "once" and self._upsert(s, a, n)):
                l, rule = got
                out.append(Check(short(n.text), n.line, rule, l.at if not l.loose else n.node.start_byte, "", l.on, l.who))
        for c in s.b.calls if a.kind in ("take", "use", "mark", "give") else ():          # Invite::whereNull('used_at')->firstOrFail(): 아직 쓰지 않은 것이 없으면 여기서 멈춘다
            if c.node.end_byte <= a.node.start_byte and (l := s.reads(c)) is not None and l.how == "row" and l.asked and s.must(c) and self._passed(c.node, a.node) and self._on_way(s.b, c.node, a.node) and (rule := self._rule(s, a, l, "", False, False)):
                out.append(Check(short(s.b.t(c.node)), c.line, rule, l.at, "", l.asked, l.who))
        if a.kind == "once" and not out and s.b.fam == "ruby" and (soft := self.schemas.soft(s.fn["repo"], a.who)) is not None:          # validates :user_id, uniqueness: … 는 찾아본 뒤 적는다
            out.append(Check(short(soft[2]), soft[1], "once", a.node.start_byte, soft[0], frozenset(), a.who))
        for c, cs, n in self._asserts(s, a.node):
            if (got := self._match(cs, a, n)) is not None:
                out.append(Check(short(n.text), n.line, got[1], c.node.start_byte, cs.fn["file"], got[0].on, got[0].who))
        return out

    @staticmethod
    def _within(b: Body, node) -> list:
        """앞서 지나온 갈래 · 반복의 안쪽에서 멈추는 조건: if (u.last != null) { if (sameDay(u.last, now)) return; } · for (…) { if (item.stock < n) throw … }"""
        out, child, at = [], node, node.parent
        while at is not None and child.id != b.node.id:
            for x in at.named_children if at.type in _WRAP else ():
                if x.start_byte >= child.start_byte:
                    break
                if x.type not in _IF and x.type not in _LOOP or x.end_byte - x.start_byte > 3000 or x.type in _IF and b.leaves(b.split(x)[1]):
                    continue
                stack, loop = list(x.named_children), x.type in _LOOP
                while stack and len(out) < 12:
                    i = stack.pop()
                    if i.type in _FUNCS:
                        continue
                    if i.type in _IF and (cond := b.split(i)[0]) is not None and b.leaves(b.split(i)[1]) in ("return", "throw", "stop"):
                        out += [(n, loop) for n in b._need(cond, "unless" in i.type)]
                    stack.extend(i.named_children)
            child, at = at, at.parent
        return out

    def _asserts(self, s: Seen, node) -> list:
        """앞에서 부른 확인 함수가 던지는 조건: validateCoupon(coupon); … → [(부르기, 그 함수, 조건)]"""
        out, child, at, b = [], node, node.parent, s.b
        if s.deep > 1:
            return out
        while at is not None and child.id != b.node.id:
            for x in at.named_children if at.type in _WRAP else ():
                if x.start_byte >= child.start_byte:
                    break
                if x.type in _IF or x.end_byte - x.start_byte > 400:
                    continue
                for c in b.calls:
                    if not _in(c.node, x) or inside_fn(c.node, x):
                        continue
                    for d in s.callees(c):
                        f = self.g.funcs[d]
                        if d == s.fid or not f.get("has_body", True) or f.get("end_line", 0) - f["line"] > 80 or self.skip(f) or (cb := self.reader.of(f)) is None:
                            continue
                        stops = [(i, cond) for i in self._ifs(cb) if (cond := cb.split(i)[0]) is not None and cb.leaves(cb.split(i)[1]) == "throw"]
                        if stops:
                            cs = Seen(self, d, cb, 3)
                            out += [(c, cs, n) for i, cond in stops for n in cb._need(cond, "unless" in i.type)]
            child, at = at, at.parent
        return out

    def _upsert(self, s: Seen, a: Act, n: Need) -> bool:
        """있으면 더하고 없으면 만드는 갈래인가: 이미 있는 쪽도 같은 기록의 값을 바꾼다. 한 번만 하려는 확인이 아니다"""
        b, at = s.b, n.node
        while at is not None and at.id != b.node.id and at.type not in _IF:
            at = at.parent
        if at is None or at.type not in _IF:
            return False
        _cond, yes, no = b.split(at)
        return any(x.kind in ("give", "use", "take") and x.who & a.who and _in(x.node, k) for k in (yes, *no) if k is not None and not _in(a.node, k) for x in s.acts)

    def _match(self, s: Seen, a: Act, n: Need, loop: bool = False) -> tuple | None:
        """이 조건이 그 일을 두 번 하지 못하게 하려는 것인가 → (본 값, 규칙). loop: 묶음을 하나씩 보며 묻는 조건이다 (그런 것이 있는가)"""
        low = " ".join(n.text.lower().split()).replace("?->", ".").replace("->", ".").replace("=>", " ")          # PHP 의 화살표는 크기 비교가 아니다
        gone, nil = not _present(low, n.want), any(x in low for x in _NIL) and not any(x in low for x in ("<", ">"))
        said = terms(low) if nil else ()
        for l in s.mentions(n.node, a):
            if loop and a.kind == "once" and l.how == "row":
                l = l._replace(how="has", said=l.said + " " + low)
            if rule := self._rule(s, a, l, low, gone, nil and (not l.on or bool(l.on & said))):          # problem != null 의 problem 이 '다 썼는가' 를 담은 글이면 크기를 견준 것이다
                return l, rule
        return None

    def _rule(self, s: Seen, a: Act, l: Load, low: str, gone: bool, nil: bool) -> str:
        on, near = a.on - _VAGUE, not l.who or not a.who or bool(l.who & a.who)
        if a.kind in ("take", "use") and _marks(l.who & a.who):          # redis.get(`stock:${id}`) 을 본 뒤 decr
            return "limit"
        if a.kind in ("take", "use", "mark"):
            if near and not gone and not l.on and l.asked & on:          # where('used', 0)->first() 가 있어야 지나간다
                return "state" if a.kind == "mark" else "limit"
            same = l.on & on & (USED if a.kind == "use" else l.on)          # used_quota 를 올리면서 남은 quota 를 본 것은 그 확인이 아니다
            if near and l.on and (same or a.on & {"count", "cnt"} and l.on & {"count", "cnt"} or a.kind == "take" and any(l.on & g and on & g for g in (MONEY, SPARE))) and not (nil and a.kind != "mark"):
                return "state" if a.kind == "mark" else "limit"
            if a.kind == "use" and l.how == "count" and near and l.who and not _one_or_none(low):
                return "limit"
            if a.kind == "use" and near and (l.on & SPENT or l.how == "has" and l.on & (USED | SPENT)):
                return "once"
            return ""
        if a.kind == "give":
            if l.on & SPENT and not (l.on & MONEY and not l.on & {"refunded", "credited"}) or not gone and not l.on and l.asked & SPENT:
                return "state"
            if l.how == "row" and (col := full_of(l.on)) and col in s.asked()[0] and any(x.kind == "mark" and col in x.on and (not x.who or not l.who or x.who & l.who) for x in s.acts):          # 비었는지 본 칸을 이 함수가 채운다: if (user.trialStartedAt) return; …
                return "state"
            if (l.on or (frozenset() if gone else l.asked)) & STATE and any(x.kind == "mark" and x.on & STATE and (not x.who or not l.who or x.who & l.who) for x in s.acts):          # 상태를 바꾸는 일이 함께 있을 때만: 진행 중인 행사인지 보는 것이 아니다
                return "state"
            if gone and not l.on and _personal(l, a) and any(x.kind == "once" and x.who & l.who and (l.who & ONCE_GIVEN or _marks(x.who & l.who) or a.on & MONEY and not l.who & _HOLDERS) for x in s.acts):
                return "once"
            return ""
        if a.kind == "once":
            kin = bool(l.who & a.who) or bool({one(x) for x in l.on} & a.who) or bool(l.on & a.on)
            if kin and l.how == "count" and any(x in low for x in ("<", ">")) and (not _one_or_none(low) or (terms(low) | l.on) & (_LEFT | _TOP)):          # free := capacity - members; free <= 0
                return "limit"
            if kin and gone and (not l.on or l.how in ("has", "count") or l.on & a.on) and _personal(l, a):
                return "once"
        return ""

    # ------------------------------------------------------------------ 막는 것
    @staticmethod
    def _tx(s: Seen) -> bool:
        """한꺼번에 되돌리는가"""
        notes = s._notes(s.fn) + s._notes(s.cls)
        if "transaction" in notes or any(x in notes for x in _TX) or any(low_of(c.name) in _IN_TX for c in s.b.calls) or any(p.pair and low_of(p.to).strip("\"'") in ("transaction", "transacting") for p in s.b.puts):          # prisma.transaction.create 는 거래 기록을 적는 것이고, sendTransaction 은 송금이다
            return True
        said = low_of(s.b.code())
        return any(x in said for x in _TX)

    def _gates(self, s: Seen, tx: bool) -> list:
        said = low_of(s.b.code())
        out, repo, dup = [], s.fn["repo"], any(x in said for x in _DUP)
        for a in s.acts:
            if "flag" in a.on:                               # 열쇠로 적어 두는 표시
                c = s.b.by.get(a.node.id)
                if c is not None and self.looked(s, a) and (low_of(c.name) in _TELLS_NEW or "memory" in a.on and s.b.fam in ("java", "kotlin", "csharp")):          # if (!used.add(key)) throw …
                    out.append(Gate(a, "적으면서 이미 있었는지를 본다", True))
                elif "memory" in a.on:
                    out.append(Gate(a, f"기다리는 자리 없이 바로 적어 둔다 (`{a.said}`)", True, False))
            elif a.kind == "once":
                u = self.schemas.unique(repo, a.who, a.keys, a.loose)
                if a.own and a.own[3:] == ("found",):
                    if u != "-":
                        out.append(Gate(a, u or f"있으면 찾고 없으면 적는다 `{a.said}`", True))
                elif a.tied:
                    if self.looked(s, a):
                        out.append(Gate(a, "이미 있으면 적지 않고, 적혔는지를 본다", True))
                elif u not in ("", "-") or dup:              # 어긴 오류를 다루는 코드가 있으면 스키마에서 찾지 못했어도 조건이 있다고 본다
                    out.append(Gate(a, u if u not in ("", "-") else "유일 조건을 어긴 오류를 다룬다", True))
            elif a.tied and (a.firm or self.looked(s, a)):
                out.append(Gate(a, f"조건을 넣은 갱신이 먼저다 (`{a.said}`)", a.kind == "mark"))
            elif (floor := self._floor(s, a)) and floor[1]:
                out.append(Gate(a, f"DB 의 CHECK 조건이 막는다 ({floor[0]})", False))
            elif a.held and a.own and a.firm:
                out.append(Gate(a, a.held, a.kind == "mark"))
            elif tx and (a.obj or self._own_row(s, a)) and self._versioned(s, a):
                out.append(Gate(a, "버전을 견준다", a.kind == "mark"))
        return out

    def _floor(self, s: Seen, a: Act) -> tuple | None:
        """DB 가 셈하는 증감을 스키마가 끊는 자리에서 막는가: balance = balance - ? 와 CHECK (balance >= 0)"""
        if not a.dbside or a.kind not in ("take", "use"):
            return None
        got = self.schemas.floor(s.fn["repo"], a.who, full_of(a.on), a.kind == "take")
        return got if got[0] else None

    @staticmethod
    def _own_row(s: Seen, a: Act) -> str:
        """들고 있는 줄에 바로 시킨 갱신이면 그 줄의 이름: raffle.update!(tickets_left: …) (Rails)"""
        c = s.b.by.get(a.node.id) if s.b.fam == "ruby" else None
        if c is None or low_of(c.name).rstrip("!") not in ("update", "updateattributes", "updateattribute", "save"):
            return ""
        l = s.load(plain(c.recv), a.node.start_byte) if c.recv else None
        return plain(c.recv) if l is not None and l.how == "row" and not l.on else ""

    def _versioned(self, s: Seen, a: Act) -> bool:
        """이 객체를 저장할 때 버전을 견주는가"""
        repo, obj = s.fn["repo"], a.obj or self._own_row(s, a)
        vers, said = self.schemas.versioned(repo), a.who | whose(obj)
        if not vers:
            return False
        if one(low_of(s.types.get(obj.split(".")[0], ""))) in vers:
            return True
        kind = self.kind_of(repo, said)
        return kind in vers if kind else any(w.startswith(v) for w in said for v in vers)          # accountrepository → account

    def safe(self, s: Seen, a: Act, ck: Check, gates: list, tx: bool) -> tuple:
        """(막는 것, 막는 것처럼 보이지만 막지 못하는 것, 반만 막는 것)"""
        if a.tied and a.kind != "once":
            return "확인이 같은 문장에 들어 있다", "", ""
        if a.held:
            return a.held, "", ""
        pos, late, half = a.node.start_byte, "", ""
        if ck.rule == "limit" and (floor := self._floor(s, a)):
            if floor[1]:
                return f"DB 의 CHECK 조건이 막는다 ({floor[0]})", "", ""
            half = f"칸이 UNSIGNED 다 ({floor[0]}): MySQL 이면 0 아래로 내려가는 갱신을 오류로 막는다. 다른 DB 면 막지 못한다"
        for at, no, how, end in s.locks:
            if end and not at <= pos <= end:
                continue
            if at in s.leaks:
                why, gap = s.leaks[at]
                if gap:
                    half = half or f"{why} ({no}행 `{how}`)"
                else:
                    late = late or f"{why} ({no}행 `{how}`)"
                continue
            if at in s.rowed and not tx and self._alone(s):
                half = half or f"행을 잠그지만 트랜잭션을 여는 곳이 이 함수에도 부르는 쪽에도 보이지 않는다 ({no}행 `{how}`): 자동 커밋이면 그 문장이 끝나면서 풀린다"
                continue
            if at <= ck.at:
                miss = s.elsewhere(at, ck.at) if not ck.file else ""
                if miss == "half" and ck.rule == "limit" and (a.on | ck.on) & (SPARE | USED | {"count", "cnt"}) and not a.on & MONEY:
                    half = half or f"{no}행 `{how}` 은 한 사람의 요청만 줄을 세운다: 여러 사람이 한꺼번에 오면 정한 수를 넘는다"
                    continue
                if miss != "other":
                    return f"먼저 잠근다 (`{how}`)", "", ""
                late = f"잠금이 있지만 확인하는 값이 아니라 다른 것에 건다 ({no}행 `{how}`): 번호를 바꾸어 나란히 보내면 서로 기다리지 않는다"
                continue
            late = late or f"잠금이 있지만 확인할 값을 읽은 뒤에 건다 ({no}행 `{how}`): 잠근 다음 다시 읽어 확인하지 않는다"
        if a.kind != "once" and (a.obj or self._own_row(s, a)) and self._versioned(s, a):
            return "버전을 견준다", "", ""
        for g in gates:
            if g.act is a:
                if ck.rule != "limit":
                    return g.how, "", ""
                half = "한 사람이 두 번 하는 것은 유일 조건이 막지만, 여러 사람이 한꺼번에 오면 정한 수를 넘는다"
            elif not g.sure and (g.act.node.start_byte > pos or b"await " in s.b.src[ck.at:g.act.node.start_byte]):
                continue
            elif g.act.node.start_byte < pos or tx or g.act.node.id == a.node.id or self._together(s, a, g.act):
                if g.once and ck.rule != "limit" or g.act.on & (a.on | ck.on) - _VAGUE and (not g.act.who or not (a.who | ck.who) or g.act.who & (a.who | ck.who)):
                    return g.how, "", ""
            elif g.once and g.act.kind == "once" and "flag" not in g.act.on and a.kind == "give" and g.act.who & ck.who:
                late = late or f"{g.act.line}행의 기록이 겹치지 않게 막혀 있지만 준 뒤에 적는다 (`{g.act.said}`): 두 번째 요청은 거기서 멈춰도 이미 준 것은 남는다"
        if a.kind == "once" and a.tied:
            return "이미 있으면 적지 않는다", "", ""
        if cover := self.covered(s.fid):
            return f"부르는 쪽이 잠근다 (`{cover}`)", "", ""
        return "", late, half

    @staticmethod
    def _together(s: Seen, a: Act, x: Act) -> bool:
        """두 일이 한 번의 저장으로 함께 가는가: account.Credits += n; db.Payments.Add(…); SaveChangesAsync() 는 한쪽이 막히면 모두 되돌린다"""
        c = s.b.by.get(x.node.id)
        ends = [f.node.start_byte for f in s.b.calls if low_of(f.name) in _FLUSH]
        if s.b.fam != "python" and (not a.obj or c is None or low_of(c.name) not in ("add", "addasync", "addall", "addrange", "persist", "merge")):          # 파이썬의 연결은 commit 까지가 한 트랜잭션이다
            return False
        return any(e > x.node.end_byte for e in ends) and not any(a.node.end_byte <= e <= x.node.start_byte for e in ends)

    # ------------------------------------------------------------------ 트랜잭션이 정말 없는가
    def _alone(self, s: Seen) -> bool:
        """트랜잭션을 여는 곳이 이 함수에도, 진입점까지 부르는 함수들에도 없는가. 끝까지 보지 못했으면 아니라고 한다"""
        g, fn, first = self.g, s.fn, self._outer(s.fid)
        if s.b.fam == "python" or self._txwide(fn["repo"]):          # 파이썬의 연결은 commit 까지가 한 트랜잭션이다
            return False
        todo, seen = [(s.fid, 0), (first, 0)], {s.fid, first}
        while todo:
            f, d = todo.pop()
            if self._opens_tx(f):
                return False
            by = [] if f in g.entries or g.funcs[f]["kind"] == "file" else [self._outer(x) for x in self._users(f)]
            if not by and f not in g.entries and g.funcs[f]["kind"] != "file" and (f != s.fid or f == first) or d > 5 or len(seen) > 40:          # 부르는 곳이 안 보이면 거기서 여는지 알 수 없다
                return False
            for x in by:
                if x not in seen:
                    seen.add(x)
                    todo.append((x, d + 1))
        return True

    def _opens_tx(self, fid: str) -> bool:
        """트랜잭션을 여는 함수로 보이는가 (넓게 본다)"""
        if fid not in self._opens:
            fn, cls = self.g.funcs[fid], self.L.cls_by_fid.get(fid) or {}
            b = self.reader.of(fn)
            notes = low_of(" ".join(str(a.get("name")) for a in [*(fn.get("annotations") or []), *(cls.get("annotations") or [])]))
            self._opens[fid] = b is None or "transact" in notes or "atomic" in notes or "unitofwork" in notes or any(self._tx_call(c) for c in b.calls) or any(p.pair and "transact" in low_of(p.to) for p in b.puts)
        return self._opens[fid]

    @staticmethod
    def _tx_call(c) -> bool:
        low, w = low_of(c.name), words_of(c.name) | words_of(c.recv.replace("(", ".").replace(")", "").rstrip(".").rsplit(".", 1)[-1][-40:])
        return low in _IN_TX or bool(w & {"tx", "trx", "txn", "transactional", "transact", "atomic", "unitofwork"}) and not w & {"no", "without", "non"} or low.startswith("begin") or low in ("commit", "rollback", "setautocommit", "autocommit", "savepoint", "startsession") or \
            "transaction" in low and head_of(c.name) in ("in", "with", "run", "start", "begin", "do", "execute", "use", "open", "wrap", "new", "perform", "transaction") or any(a.strip("\"'` ").lower().startswith(("begin", "start transaction", "set transaction")) for a in c.args[:1])

    def _txwide(self, repo: str) -> bool:
        """모든 요청을 트랜잭션으로 감싸거나 자동 커밋을 끈 저장소인가: 설정 · 미들웨어 · @Transactional 을 단 다른 표시"""
        if repo not in self._wide:
            self._wide[repo] = any(self.g.funcs[x]["repo"] == repo and self._opens_tx(x) for x in self.g.before if x in self.g.funcs) or any(any(x in low for x in _TX_WIDE) or "@interface" in low and "@transactional" in low or "annotation class" in low and "@transactional" in low for low in self.schemas.texts(repo))
        return self._wide[repo]

    def looked(self, s: Seen, a: Act) -> bool:
        """그 문장이 정말 바꾸었는지를 보는가: const r = await …; if (r.count === 0) throw"""
        b, names, child, at = s.b, set(), a.node, a.node.parent
        while at is not None and at.id != b.node.id and at.type not in _WRAP and at.type != "expression_statement":
            if at.type in _IF or at.type in _ELIF or at.type in _RETURN or at.type in _BINARY or at.id in b.by and low_of(b.by[at.id].name) in _UNLESS | _WHEN:
                return True
            if at.type in _PUTS:
                names |= {n for n, ps in s.defs.items() for p, _k in ps if p.node.id == at.id or _in(at, p.node)}
            child, at = at, at.parent
        end = a.node.end_byte
        rest = low_of(b.code(end)) if b.node.end_byte > end else ""
        if any(x in rest for x in _CHANGED) or "returning" in low_of(b.t(a.node)) and "fetch" in rest:
            return True
        if not names:
            return False
        said = [b.t(c) for i in self._ifs(b) if i.end_byte > end and (c := b.split(i)[0]) is not None] + [b.t(r) for r in b.rets if r.start_byte >= end and r.end_byte - r.start_byte < 300] + [" ".join(c.args) for c in b.calls if c.node.start_byte >= end and c.name.lower() in _UNLESS | _WHEN]
        return any(t.lstrip("$") in names for x in said for t in _split(x))

    def _throws(self, s: Seen, a: Act) -> bool:
        """어긋나면 이 함수가 스스로 던지는가"""
        b = s.b
        return any(b.leaves(x) == "throw" for i in self._ifs(b) for x in [b.split(i)[1], *b.split(i)[2]]) or any(c.name.lower() in _UNLESS | _WHEN or low_of(c.name) in ("orelsethrow", "firstorfail") for c in b.calls) or " throw " in b.t(a.node)

    def covered(self, fid: str, deep: int = 0) -> str:
        """부르는 쪽이 모두 먼저 잠그고 부르는가 → 그 잠금의 글"""
        if fid in self._cover:
            return self._cover[fid]
        self._cover[fid] = ""
        g = self.g
        if deep > 3 or fid in g.entries or fid in g.before:
            return ""
        at = {}
        for e in g.rev.get(fid, []):
            f = g.funcs.get(e["src"])
            if e["type"] == "call" and f and e.get("confidence") != "low" and not self.skip(f):
                at.setdefault(self._outer(e["src"]), e.get("line") or 0)
        if not at or len(at) > 12:
            return ""
        got = ""
        for src, line in at.items():
            how = next((h for l0, l1, h in self._locks_of(src) if l0 <= line <= l1), "") or self.covered(src, deep + 1)
            if not how:
                return ""
            got = got or how
        self._cover[fid] = got
        return got

    def fleeting(self, repo: str, cls: dict) -> bool:
        """요청마다 새로 만드는 객체의 클래스인가 (C#): 컨트롤러 · AddScoped · AddTransient 로 넣은 것 · DbContext 를 들고 있는 것"""
        if repo not in self._scoped:
            at = self._scoped[repo] = {}
            for low in self.schemas.texts(repo):
                for how in ("addscoped<", "addtransient<", "addsingleton<", "addhostedservice<"):
                    for part in low.split(how)[1:]:
                        for w in part.partition(">")[0].split(","):
                            at.setdefault(w.strip(), how)
        name = (cls.get("name") or "").lower()
        if (how := self._scoped[repo].get(name)) is not None:
            return how in ("addscoped<", "addtransient<")
        return name.endswith("controller") or any(str(t or "").lower().endswith("context") for t in (cls.get("fields") or {}).values())

    def knows(self, fid: str) -> bool:
        """이 함수가 스스로 DB 를 읽는가"""
        if fid not in self._knows:
            self._knows[fid] = False
            if (b := self.reader.of(self.g.funcs[fid])) is not None:
                s = Seen(self, fid, b, 3)
                self._knows[fid] = any(l is not None and l.who and not l.loose for ls in s.rows.values() for _p, l in ls) or any(s.reads(c) is not None for c in b.calls)
        return self._knows[fid]

    def _outer(self, fid: str) -> str:
        """안에 적은 콜백이면 그것을 담은 함수"""
        fn = self.g.funcs[fid]
        for _ in range(6):
            if not self._nested(fn["id"], fn):
                break
            a, z = fn["line"], fn.get("end_line") or fn["line"]
            fn = self.g.funcs[min((q - p, x) for p, q, x in self.spans(fn["repo"], fn["file"]) if x != fn["id"] and p <= a and z <= q and q - p > z - a)[1]]
        return fn["id"]

    def _locks_of(self, fid: str) -> list:
        """함수가 거는 잠금 [(줄, 끝 줄, 글)]"""
        if fid not in self._lockmap:
            self._lockmap[fid] = []
            b = self.reader.of(self.g.funcs[fid])
            out = []
            s = Seen(self, fid, b, 3) if b is not None else None
            for at, no, how, end in s.locks if s is not None else ():
                if s.leaks.get(at, ("", True))[1]:           # 저마다 다른 것을 잠그는 것은 부르는 함수도 지키지 못한다
                    out.append((no, b.src.count(b"\n", 0, end) + 1 if end else 10 ** 9, how))
            self._lockmap[fid] = out
        return self._lockmap[fid]

    # ------------------------------------------------------------------ 무게
    def entry(self, fid: str):
        """이 함수에 이르는 진입점. 관리자 화면에서도 회원 화면에서도 부르면 회원 쪽을 앞세운다"""
        if fid not in self.up:
            got, way = self._climb(fid)
            if got and (self._admin_door(got) or self._back_door(got)) and (other := self._climb(fid, lambda e: self._admin_door(e) or self._back_door(e)))[0]:
                got, way = other
            self.up[fid], self.way[fid] = got, way
        return self.up[fid]

    def _back_door(self, eid: str) -> bool:
        """사람이 부르는 주소가 아니라 큐 · 정해진 때가 부르는 진입점인가"""
        e = self.g.entries.get(eid) or {}
        return e.get("method") in _BACK_DOOR or e.get("method") == "EVENT" and e.get("framework") == "message"

    def _fed(self, eid: str, deep: int = 0) -> bool:
        """뒤에서 도는 일이지만 회원의 요청이 그 일을 맡기는가: 주문 화면에서 settle.delay(order_id)"""
        for e in self.g.rev.get(eid, [])[:20]:
            if e["type"] == "event" and e["src"] != eid and e["src"] in self.g.funcs and (x := self.entry(e["src"])) and x != eid and not self._admin_door(x) and (not self._back_door(x) or deep < 3 and self._fed(x, deep + 1)):
                return True
        return False

    def _door(self, eid) -> str:
        path = str((self.g.entries.get(eid) or {}).get("path") or "")
        return path.partition("action=")[2] if path.startswith("/wp-admin/admin-") else path          # admin-ajax.php 는 이름과 달리 회원과 손님의 요청을 받는 자리다

    def _admin_door(self, eid: str) -> bool:
        """관리자 화면의 진입점인가: 주소나 처리 함수가 놓인 폴더로 본다"""
        dirs = self.g.funcs[eid]["file"].replace("\\", "/").split("/")[:-1] if eid in self.g.funcs else []
        return bool((words_of(self._door(eid)) | words_of(" ".join(dirs))) & _ADMIN_PATH or {x.lower() for x in dirs} & _ADMIN_DIRS)

    def where(self, fid: str, fn: dict) -> set:
        """이 함수가 놓인 자리의 낱말. 관리자 기능이거나 뒤에서만 도는 작업이면 빈 묶음"""
        eid = self.entry(fid)
        parts = fn["file"].replace("\\", "/").split("/")
        own, stem = words_of(fn["name"]) | words_of(fn.get("cls") or ""), words_of(parts[-1].rsplit(".", 1)[0])
        name, dirs = own | stem, words_of(" ".join(parts[:-1]))
        if name & _ADMIN or dirs & _ADMIN_PATH or {x.lower() for x in parts[:-1]} & _ADMIN_DIRS or eid and (self._admin_door(eid) or self._back_door(eid) and not self._fed(eid)):
            return set()
        last = parts[-1].lower().split(".")
        timed = any(low_of(str(a.get("name")).rsplit(".", 1)[-1]) in _TIMED for a in fn.get("annotations") or [])          # @Cron(…) async run() · @shared_task
        if not eid and (timed or self._by_admin(fid) or not self._users(fid) and (own & _BACK_NAME or (stem | {x.lower() for x in parts[:-1]}) & _BACK_DIR or len(last) > 2 and last[-2] in _BACK_FILE)):
            return set()
        return {one(x) for x in name | words_of(self._door(eid)) | (words_of(self.g.funcs[eid]["name"]) if eid else set())} | {"."}

    def _by_admin(self, fid: str, deep: int = 0) -> bool:
        """주소를 찾지 못한 함수: 부르는 곳이 모두 관리자 기능이거나 뒤에서만 도는 작업인가"""
        if fid not in self._inner_only:
            self._inner_only[fid] = False
            by = self._users(fid)
            self._inner_only[fid] = 0 < len(by) <= 12 and deep < 4 and all(not self.where(x, self.g.funcs[x]) for x in by)
        return self._inner_only[fid]

    def _users(self, fid: str) -> list:
        """이 함수를 부르는 함수들. 어느 클래스의 것인지 몰라 잇지 못한 호출은 이름으로 찾는다: $method->processRefundForm(…)"""
        g, fn = self.g, self.g.funcs[fid]
        by = {e["src"] for e in g.rev.get(fid, []) if e["type"] == "call"}
        if not by and len(fn["name"]) > 7:
            repo = fn["repo"]
            if repo not in self._named:
                named = self._named[repo] = {}
                for c in g.calls_in_repo(repo):
                    if len(c["name"]) > 7 and c.get("recv"):
                        named.setdefault(c["name"], set()).add(c["caller"])
            by = self._named[repo].get(fn["name"], set())
        return sorted(x for x in by if x != fid and x in g.funcs and g.funcs[x]["name"] != fn["name"] and not self.skip(g.funcs[x]))

    @staticmethod
    def _worth(a: Act, ck: Check, inside: set, acts: list) -> int:
        """두 번 되면 얻는 것이 있는가 → 무게 (0 이면 적지 않는다. 4 부터는 돈 · 혜택이다)"""
        gives = [x for x in acts if x.kind == "give" or x.kind == "once" and x.who & {"reward", "point", "credit", "bonus", "payout", "refund", "coupon", "cashback"} and not x.who & _NOT_GIVEN]
        rich = bool({one(x) for x in a.on | a.who} & BENEFIT or a.on & MONEY or a.on & _AMOUNT and a.who & _PURSE)
        if a.kind in ("take", "use"):
            return 6 if rich else 4 if inside & BENEFIT else 3
        if a.kind == "give":
            return 5 if ck.rule != "state" or a.on & (MONEY | {"refund", "refunds", "payout", "payouts", "reward", "amount"}) or a.who & _PURSE else 0
        if a.kind == "mark":
            return 0 if a.on & STATE and not gives else 5 if rich or gives else 3 if inside & BENEFIT else 0
        if a.kind == "once" and a.who & ONCE_WORDS and not a.who & _NOT_GIVEN and "flag" not in a.on:          # redis 에 적는 표시는 주는 일이 함께 있을 때만: 값을 담아 두는 캐시와 가를 수 없다
            return 5 if a.who & BENEFIT or gives else 2
        return 4 if a.kind == "once" and any(g.line != a.line for g in gives) else 3 if a.kind == "once" and ck.rule == "limit" and (terms(ck.text) | ck.on) & _SEATS else 0

    # ------------------------------------------------------------------ 후보
    def near_pair(self, fids) -> tuple:
        """이 함수들 가운데 가장 무거운 짝 → (함수, 짝)"""
        got = [(f, self.pairs[f][0]) for f in fids if f in self.pairs and self.pairs[f][0].check.rule in self.PAIRED]
        return max(got, key=lambda x: (not x[1].half, x[1].worth)) if got else ("", None)

    def rows(self, told: set) -> list:
        """남은 짝을 후보로 적는다 (함수마다 하나). told: 남용 규칙이 이미 적은 함수"""
        for fid, ps in self.pairs.items():
            if fid not in told:
                self._row(fid, ps)
        return self.out

    def _row(self, fid: str, ps: list) -> None:
        p, fn = ps[0], self.g.funcs[fid]
        a, ck, eid = p.act, p.check, self.entry(fid)
        rich = p.worth >= 4
        if not rich and (not eid or ck.rule == "lost"):
            return
        prio, score = ("P1", 11) if rich and eid and not p.half and ck.rule != "lost" else ("P2", 8)
        if ck.rule == "torn":
            return self.add("torn", fid, a.line, prio, score, "먼저 주고 나중에 뺀다 — 빼기가 막혀도 준 것은 남는다", self.flags(fid, p), self.shown(fn, p),
                            ["가진 것보다 큰 금액을 보내면 받는 쪽의 값만 늘어나는가?", "두 일을 한꺼번에 되돌리는 트랜잭션이 다른 곳(부르는 쪽 · 연결 설정)에 있는가?"],
                            "가진 것보다 큰 금액으로 한 번 보낸 뒤 받는 쪽의 값을 본다")
        title = {"limit": "남은 값을 확인한 뒤 따로 바꾼다", "once": "이미 처리했는지 확인한 뒤 준다" if a.kind == "give" else "이미 있는지 확인한 뒤 새로 적는다", "state": "상태를 확인한 뒤 처리한다", "lost": "읽은 값에서 빼서 그대로 적는다"}[ck.rule] + (" — 한꺼번에 보내면 여러 번 된다" if ck.rule != "lost" else " — 한꺼번에 보내면 한 번만 빠진다")
        self.add(ck.rule, fid, a.line, prio, score, title, self.flags(fid, p), self.shown(fn, p),
                 ["같은 요청 두 개가 나란히 확인을 지나면 마지막에 무엇이 남는가? (혜택 두 번 · 잔액보다 많은 출금 · 정원 초과)", "DB 에 유일 조건이나 조건을 넣은 갱신이 따로 있는가?"],
                 "같은 요청 20~50개를 한꺼번에 보내고 (HTTP/2 단일 패킷 · Turbo Intruder) 처리된 횟수와 남은 값을 본다")

    def flags(self, fid: str, p: Pair) -> list:
        """왜 여러 번 되는가"""
        a, ck = p.act, p.check
        if ck.rule == "torn":
            return [f"`{ck.text}` 로 먼저 준 뒤 `{a.said}` 로 뺀다: 가진 것이 모자라면 빼기에서 멈추지만, 이미 준 것은 되돌리지 않는다", "두 일을 묶는 트랜잭션이 이 함수에 보이지 않는다"]
        out = [f"`{ck.text}` 로 읽은 값에서 빼서 `{a.said}` 로 적는다: 나란히 들어온 요청은 모두 같은 옛 값에서 뺀다. 가진 것이 충분한지 보는 조건도 이 함수에는 없다" if ck.rule == "lost" else f"`{ck.text}` 을 확인한 뒤 `{a.said}` 로 바꾼다: 나란히 들어온 요청은 모두 바뀌기 전의 값을 보고 지나간다"]
        if p.late:
            out.append(p.late)
        elif p.half:
            out.append(p.half)
        else:
            out.append("그 사이를 막는 행 잠금 · 조건을 넣은 갱신 · 유일 조건이 보이지 않는다" + (". 트랜잭션은 있지만 그것만으로는 막지 못한다 (기본 격리 수준에서는 둘 다 옛 값을 읽는다)" if p.tx else ""))
        if ck.rule == "once":
            u = self.schemas.unique(self.g.funcs[fid]["repo"], a.who, a.keys, a.loose) if a.kind == "once" else ""
            if a.kind == "give":
                return out
            out.append("이 저장소의 스키마에는 같은 줄을 막는 유일 조건이 없다" if u == "-" else "DB 의 유일 조건은 이 저장소에서 확인하지 못했다: 있으면 막힌다")
        return out

    def spot(self, fn: dict, p: Pair) -> int:
        """후보를 적을 줄: 확인하는 줄. 확인을 부른 함수가 하면 그 함수를 부르는 바꾸는 줄"""
        ck = p.check
        return ck.line if ck.file in ("", fn["file"]) and fn["line"] <= ck.line <= (fn.get("end_line") or 10 ** 9) else p.act.line

    @staticmethod
    def shown(fn: dict, p: Pair) -> list:
        """근거 줄 [(종류, 설명, 파일, 줄, 글)]"""
        ck = p.check
        return [("write" if ck.rule == "torn" else "check", {"torn": "먼저 주는 자리", "lost": "읽는 자리"}.get(ck.rule, "확인"), ck.file if ck.file != fn["file"] else "", ck.line, ck.text), ("write", "바꾸는 자리", "", p.act.line, p.act.said)] + [("write", "함께 하는 일", "", no, said) for no, said in p.more]


def _present(low: str, want: bool) -> bool:
    """그 자리에 이르려면 '있어야' 하는가 (없어야 이르면 거짓)"""
    neg = any(x in low for x in _NEG) or low.startswith("empty(")
    if (low.startswith("err") or ".error" in low) and "nil" in low:          # err == nil 은 찾았다는 뜻이다
        neg = not neg
    return want != neg


def _one_or_none(low: str) -> bool:
    """몇이나 되는지가 아니라 있는지를 견주는 글인가: count > 0 · 1 < orders.length"""
    ts = [t for t in _split(low) if t not in ("(", ")", "!")]
    return any(t in ("<", ">", "<=", ">=", "==", "===", "!=", "!==") and (ts[i - 1:i] in (["0"], ["1"]) or ts[i + 1:i + 2] in (["0"], ["1"])) for i, t in enumerate(ts))


def _personal(l: Load, a: Act) -> bool:
    """누구의 것(어느 거래의 것)인지를 넣어 찾았는가"""
    return not l.said or _marks(l.who) or bool((terms(l.said) | a.keys | terms(" ".join(a.keys))) & _PERSON)


def _marks(who) -> bool:
    """이미 한 것을 모아 둔 묶음의 이름인가"""
    return any(w[:1] == "§" for w in who)
