"""요청이 보낸 값이 서버가 적어 둔 비밀과 같아야 지나가는 자리 (주문 열쇠 · 공유 링크의 암호 · CSRF 토큰 · 내부 호출용 열쇠).

  if (!key || key !== order.secureKey) return 403      값을 빼도, 틀리게 적어도 거절한다        → held
  if (key && key !== order.secureKey) return 403       값을 빼고 보내면 견주지 않고 지나간다      → open

거절하는 자리마다 '값을 뺀 세상' 과 '틀리게 적은 세상' 에서 거기에 이르는지를 셈한다(conds.py 의 조건). 모르는 것은 모른다고 둔다.
  모르는 것: 다른 함수로 넘겨 확인하는 것 · 이름만 보고는 비밀인지 알 수 없는 값
정규식을 쓰지 않는다."""
from __future__ import annotations

from typing import NamedTuple

from .abuse import words_of
from .anon import _BINARY, _CALL, _INDEX, _MEMBER, _NAME, _NOT, _RETURN, _STRING
from .conds import _ELIF, _IF, _in, _UNLESS, _WHEN, Body, Chosen, literal, terms
from .reqread import asked, has
from .rulebase import _short, Base

_SURE = frozenset(("secret", "token", "csrf", "xsrf", "nonce", "password", "passwd", "pwd", "passcode", "passphrase", "pin", "otp", "captcha", "apikey", "accesskey", "securekey", "authkey", "accesstoken", "authtoken",
                   "credential", "credentials", "signature", "sharekey", "viewkey"))
_VAGUE = frozenset(("key", "code", "hash", "ticket", "answer", "access", "auth", "authorization", "sig", "sign", "checksum", "digest", "mac", "hmac", "state"))          # 혼자서는 비밀인지 알 수 없는 말
_KIND = frozenset(("secure", "access", "auth", "api", "private", "share", "shared", "order", "view", "download", "invite", "invitation", "unsubscribe", "guest", "secret", "verification", "verify", "reset", "sms", "confirm", "confirmation", "link", "hook", "webhook"))
_KEPT = frozenset(("expected", "stored", "correct", "real", "saved", "computed", "calculated", "generated", "want", "valid"))
_OTHER = frozenset(("idempotency", "cache", "sort", "partition", "primary", "foreign", "page", "cursor", "continuation", "next", "locale", "lang", "currency", "country", "etag", "version", "revision", "encryption", "publickey", "idempotent", "file", "content", "md5", "sha256", "commit", "tree"))
_GONE = frozenset(("empty", "isempty", "is_null", "isnull", "isblank", "blank?", "nil?", "empty?", "isnullorempty", "isnullorwhitespace", "missing", "isnotfilled", "isnone", "isundefined", "isnil"))
_HERE = frozenset(("isset", "has", "filled", "exists", "contains", "containskey", "haskey", "has_key", "key?", "has_key?", "include?", "includes", "issubmit", "present?", "ispresent", "nonnull", "hastext", "haslength", "isnotblank",
                   "isnotempty", "hasownproperty", "array_key_exists", "issome", "bool", "boolean", "exist", "hasheader", "hasparam", "ispost", "hasany", "member?", "notempty", "isstring", "is_string"))
_JUDGES = frozenset(("verify", "verified", "check", "compare", "matches", "match", "valid", "isvalid", "validate", "equals", "equal", "same", "checkpw", "comparesync"))
_ORDER = frozenset(("strcmp", "strcasecmp", "strncmp", "strncasecmp", "compareto", "comparetoignorecase", "localecompare"))          # 같으면 0 이다
_NOES = ("forbid", "unauthor", "denied", "deny", "invalid", "error", "abort", "reject", "not allowed", "notallowed", "bad_request", "badrequest", "not_found", "notfound", "not found", "exception", "mismatch", "incorrect", "expired", "wrong",
         "fail", "unprocessable", "no access", "sc_40", "permission")
_NO_CODES = frozenset(("400", "401", "403", "404", "409", "410", "412", "419", "422", "423", "498"))
_BLANKS = ("null", "none", "nil", "undefined", '""', "''", "string.empty", "0", "false")
_CHANGES = ("changed", "cannot change", "can't change", "immutable", "modif", "already", "conflict", "409", "duplicate", "exists", "confirm", "same as")          # 권한이 아니라 내용을 따지는 거절
_SERVER = ("env.", "getenv", "config", "settings", "environ", "process.env", "secrets.", "viper", "@value", "options.", "opts.", "props.", "properties")


class Proof(NamedTuple):
    key: str            # 요청에서의 이름
    other: str          # 견주는 쪽의 글
    how: str            # held · open
    where: str          # 견주는 쪽이 있는 곳: record · server · session
    line: int
    text: str           # 견주는 조건
    at: tuple           # 거절하는 자리: (마디, 조건, 어떤 답일 때, 거절하는 갈래)
    rest: tuple         # 값을 뺐을 때 거절할지 알 수 없는 다른 자리들의 조건 (로그인 · 주인 확인이 여기에 든다)


def _last(s: str) -> set:
    """식의 맨 끝 이름의 낱말: order.getSecureKey() → {get, secure, key, …}"""
    s = s.strip().replace("->", ".").replace("?.", ".").replace("::", ".")
    for a in ("['", '["', "[:"):
        s = s.replace(a, ".")
    s = s.rstrip("\"'])( !;")
    return words_of(s.rsplit(".", 1)[-1].rsplit("(", 1)[-1].lstrip("$@&*'\""))


def _root(s: str) -> str:
    """식의 맨 앞 이름: $order->secure_key → order"""
    s = s.strip().lstrip("$@&*(").replace("->", ".").replace("?.", ".").replace("::", ".")
    s = s.rpartition("(")[2] if s.startswith("[]byte(") else s
    s = s.split(".")[0].split("[")[0].split("(")[0].strip()
    return s if s.replace("_", "a").isalnum() and s not in ("this", "self") else ""


def secretish(key: str, other: str) -> bool:
    """둘 다 비밀을 가리키는 이름인가. 하나만으로는 모자란다: sort 열쇠 · 캐시 열쇠도 key 다"""
    k, o = words_of(key), _last(other) | terms(other) & (_SURE | _KEPT | {"secret"})
    if (k | o) & _OTHER:
        return False
    if k & _SURE:
        return bool(o & (_SURE | _KEPT | _VAGUE)) or other.strip().isupper()
    if k & _VAGUE:
        return bool(o & _SURE) or bool(k & o & _VAGUE and (k | o) & _KIND) or bool(k & _VAGUE - {"code", "state", "ticket", "answer"} and o & _KEPT)
    return False


class Proofs(Base):
    """L 하나에 하나만 둔다"""

    def __init__(self, L):
        super().__init__(L, {})
        self.memo = {}

    def of(self, fid: str) -> list:
        if fid not in self.memo:
            self.memo[fid] = []
            low = "" if self.skip(self.g.funcs[fid]) else self.text(fid)
            if len(low) < 60_000 and any(w in low for w in ("key", "token", "secret", "csrf", "xsrf", "nonce", "passw", "pwd", "passcode", "pin", "otp", "captcha", "hash", "code", "sign")) and any(
                    w in low for w in ("==", "!=", "equal", "compare", "verify", "check", "match", " is ", " eq")):
                b = self.reader.of(self.g.funcs[fid])
                if b is not None:
                    self.memo[fid] = self._read(fid, b)
        return self.memo[fid]

    # ------------------------------------------------------------------ 견주는 자리
    def sent(self, fid: str, b: Body) -> Chosen:
        """보내는 쪽이 고른 값. 값을 고르는 규칙과 달리 머리글 · 쿠키로 보낸 것도 넣는다"""
        got = self.picks.of(fid)
        vals = dict(got.vals)
        if fid in self.g.entries or fid in self.g.before:
            for i in self.L.inputs(fid):
                if i.get("where") in ("header", "headers", "cookie", "cookies") and not i.get("whole") and i.get("detail"):
                    for p in b.fn.get("params") or []:       # @RequestHeader("X-Key") String key
                        nm = str(p).split(":")[0].split("=")[0].strip().lstrip("$*&").split(" ")[-1]
                        if nm.isidentifier() and has(str(i["detail"]), nm):
                            vals.setdefault(nm, i["name"])
        for p in b.puts:
            if not p.pair and p.val is not None and len(p.value) < 200:
                to = [t.strip(" {}[]()$*&").split(" ")[-1] for t in p.to.split(",")]
                if to[0].isidentifier() and to[0] not in vals and (k := self._read_as(b, p.value)):
                    vals[to[0]] = k
        return Chosen(vals, got.objs)

    def _read_as(self, b: Body, s: str) -> str:
        """요청에서 바로 꺼낸 값이면 그 이름: request.headers.get("X-Key") · $_SERVER['HTTP_X_KEY']. 꺼낸 값으로 찾아 온 기록(find(req.params.id))은 아니다"""
        ch = self.picks._head(s)
        path, where = asked(ch[0], ch[1], b.fam) if ch else ([], "")
        return path[0] if path and where else ""

    def _sides(self, b: Body, c) -> tuple:
        n = c.node
        if n.type in _CALL:
            call = b.by.get(n.id)
            return (b.run._parts(n)[1], call.nodes[0]) if len(call.nodes) == 1 else tuple(call.nodes[:2])
        a, _op, z = b.two(n)
        return a, z

    def _read(self, fid: str, b: Body) -> list:
        got = self.sent(fid, b)
        if not got.vals and not got.objs:
            return []
        name = lambda n: self.picks.picks(b, n, got) if n is not None else ""
        found = {}
        for c in b.cmps:
            if c.op not in ("==", "!=") or literal(c.left) or literal(c.right):
                continue
            a, z = self._sides(b, c)
            ka, kz = name(a), name(z)
            if bool(ka) == bool(kz):                         # 둘 다 보낸 값(새 암호와 확인용 암호)이거나 둘 다 아니다
                continue
            key, other = (ka, c.right) if ka else (kz, c.left)
            if any(k == key and self.picks._again(b, z if ka else a, nm) for nm, k in got.vals.items()):          # len(key) != int(key[3]) + 47: 견주는 쪽도 그 값에서 나왔다
                continue
            if len(other) < 200 and other.strip().lower() not in _BLANKS and secretish(key, other):
                found.setdefault(key, []).append((c.node, other, c.line))
        for c in b.calls:                                    # password_verify($pw, $room->password) · bcrypt.compare(pw, room.hash)
            if not (words_of(c.name) & _JUDGES or c.name.rpartition(".")[2].lower() in _ORDER) or len(c.nodes) != 2 or any(c.node.id == x[0].id for v in found.values() for x in v):
                continue
            ka, kz = name(c.nodes[0]), name(c.nodes[1])
            if bool(ka) == bool(kz):
                continue
            key, other = (ka, c.args[1]) if ka else (kz, c.args[0])
            w = words_of(key)
            if w & (_SURE - {"token", "accesstoken", "authtoken"}) and not literal(other) and len(other) < 200:          # 토큰을 풀어 보는 것은 로그인이다
                found.setdefault(key, []).append((c.node, other, c.line))
        points = self._points(b, {_root(x[1]) for v in found.values() for x in v} - {""}) if found else []
        out = []
        for key, places in list(found.items())[:4] if points else ():
            gone, wrong = self._world(b, got, key, False), self._world(b, got, key, True)
            states = [(p, self._gets(b, p, gone, points), self._gets(b, p, wrong, points)) for p in points]
            for node, other, line in places[:3]:
                at = next((s for s in states if _in(node, s[0][1]) or self._told_by(b, node, s[0][1])), None)
                if at is None or at[2] is False:
                    continue
                how = "held" if any(s[1] is True for s in states) else "open" if at[1] is False and not self._else_shut(b, at[0], {_root(other)}) else ""
                if how:
                    out.append(Proof(key, " ".join(other.split()), how, self._where(b, other), b.line(at[0][0]), _short(b.t(at[0][1]), 150), at[0], tuple(s[0][1] for s in states if s[1] is None)))
                break
        return out

    @staticmethod
    def _where(b: Body, other: str) -> str:
        low = "".join(other.lower().split())
        if "session" in low or "cookie" in low or "flash" in low:
            return "session"
        head = other.strip().lstrip("$@&*").replace("->", ".").replace("::", ".").split(".")[0].split("[")[0].split("(")[0]
        if any(w in low for w in _SERVER) or head.isupper() and len(head) > 2 or head in ("self", "this") and "." in other and other.count(".") + other.count("->") == 1:
            return "server"
        put = next((p for p in b.puts if not p.pair and p.to.strip().lstrip("$") == other.strip().lstrip("$")), None)
        if put is not None and any(w in "".join(put.value.lower().split()) for w in ("session", "cookie")):
            return "session"
        return "server" if put is not None and any(w in put.value.lower() for w in _SERVER) else "record"

    # ------------------------------------------------------------------ 거절하는 자리
    def _shuts(self, b: Body, n, own: set, last: bool = False) -> bool:
        """이 갈래가 돌려보내는가. 자료를 내주고 끝내는 것(return res.json(share))은 아니다. own: 비밀을 가진 기록의 이름 · last: 뒤에 할 일이 없는 갈래"""
        how = b.leaves(n) if n is not None else ""
        if n is None or not how and not last:
            return False
        if how == "throw":
            return True
        said, words = " ".join(b.t(n).lower().split())[:1500], set()
        for x in "".join(c if c.isalnum() else " " for c in said).split():
            words.add(x)
        if any(x in said for x in _NOES) or words & _NO_CODES:
            return True
        if how in ("", "skip"):
            return False
        back = next((b.t(x).strip().rstrip(";").removeprefix("return").strip() for x in self._returns(n)), "")
        low = "".join(back.lower().split())
        if low in ("false", "null", "none", "nil", "undefined", "0", "nil,nil", "optional.empty()"):
            return True
        if words & {o.lower() for o in own} or low in ("true", "1", "ok(())") or any(x in said for x in ("next(", "dofilter(", "readfile", "fpassthru", "sendfile", "send_file", "ok(", "statusok", "200")):
            return False
        return bool(words & (_SURE | {"required", "locked", "login", "signin", "redirect", "missing", "need", "needs"})) or how == "stop" or not low and "echo" not in said          # 암호를 묻는 화면으로 보낸다

    @staticmethod
    def _returns(n) -> list:
        out, st = [], [n]
        while st:
            x = st.pop()
            if x.type in _RETURN:
                out.append(x)
                continue
            st.extend(reversed(x.named_children))
        return out

    def _points(self, b: Body, own: set) -> list:
        """[(자리, 조건, 어떤 답일 때 거절하는가)]: if (…) 거절 · abort_if(…) · abort_unless(…) · return key === order.key"""
        out = []
        for s in self._ifs(b):
            cond, yes, no = b.split(s)
            if cond is None or yes is None:
                continue
            flip = "unless" in s.type
            if self._shuts(b, yes, own, bool(no)):
                out.append((s, cond, not flip, yes))
            elif no and no[0].type not in _ELIF and not any(x.type in _IF for x in no[0].named_children[:1]) and self._shuts(b, no[0], own, True):          # if (key === order.key) { 일 } else { 거절 }
                out.append((s, cond, flip, no[0]))
            elif not no and b.leaves(yes) and (end := self._next(b, s)) is not None and self._shuts(b, end, own, True):          # if (key === order.key) { 일하고 떠난다 }  … 거절
                out.append((s, cond, flip, end))
        for c in b.calls:
            low = c.name.lower()
            if c.nodes and (low in _WHEN or low in _UNLESS and low not in ("check", "ok", "require", "requires") or low == "require" and len(c.nodes) > 1):
                out.append((c.node, c.nodes[0], low in _WHEN, c.node))
        if words_of(b.fn["name"]) & (_JUDGES | {"is", "can", "allowed", "authorize", "authorized", "has"}):
            for r in b.rets:                                 # 확인하는 함수가 돌려주는 참거짓
                x = r.named_children[0] if r.named_children else None
                while x is not None and x.type in ("parenthesized_expression", "expression_list") and x.named_child_count == 1:
                    x = x.named_children[0]
                if x is not None and (x.type in _BINARY or x.type in _NOT or x.type in _CALL):
                    out.append((r, x, False, r))
        return out

    @staticmethod
    def _next(b: Body, s):
        """조건문 바로 다음의 문장 (다른 조건문이 사이에 없을 때만)"""
        n = s.next_named_sibling
        while n is not None and n.type in ("comment", "line_comment", "block_comment"):
            n = n.next_named_sibling
        return None if n is None or n.type in _IF else n

    def _told_by(self, b: Body, node, cond) -> bool:
        """견준 답을 담은 이름을 이 조건이 묻는가: const ok = await compare(pw, room.hash); if (!ok) …"""
        for p in b.puts:
            if not p.pair and p.val is not None and _in(node, p.val) and p.node.start_byte < cond.start_byte:
                nm = p.to.strip().lstrip("$").split(" ")[-1]
                if nm.isidentifier() and has(b.t(cond), nm):
                    return True
        return False

    def _else_shut(self, b: Body, point, own: set) -> bool:
        """값을 뺐을 때 가는 다른 갈래에 확인이 있는가: if (key) { … } else if (!isOwner) { 거절 }"""
        at = point[0]
        while at is not None and at.id != b.node.id:
            if "if" in at.type or "unless" in at.type:
                cond, _yes, no = b.split(at)
                if cond is not None and no and not any(_in(point[0], x) for x in no) and any(self._refuses(b, x, own) for x in no):
                    return True
            at = at.parent
        return False

    def _refuses(self, b: Body, n, own: set) -> bool:
        st = [n]
        while st:
            x = st.pop()
            if (x.type in _RETURN or "throw" in x.type or "raise" in x.type or x.type in ("expression_statement", "call_expression", "call")) and self._shuts(b, x, own, True):
                return True
            st.extend(x.named_children)
        return False

    def _gets(self, b: Body, point, leaf, points):
        """이 세상에서 그 자리에 이르러 거절하는가 (모르면 None). 앞에서 거절하는 자리(if (!order) 404)에 걸릴지 모르는 것은 어느 쪽이든 막힌 것이다"""
        v = b.holds(point[1], leaf)
        out = None if v is None else v == point[2]
        if out is False:
            return False
        for n in b.needs(point[0]):
            v = b.holds(n.node, leaf)
            if v is None:
                if not any(p is not point and _in(n.node, p[1]) for p in points):
                    out = None
            elif v is not n.want:
                return False
        return out

    # ------------------------------------------------------------------ 값을 뺀 세상 · 틀리게 적은 세상
    def _world(self, b: Body, got: Chosen, key: str, sent: bool):
        cmps, memo, names = {c.node.id: c for c in b.cmps}, {}, {}

        def mine(n) -> bool:
            if n is None:
                return False
            if n.id not in memo:
                memo[n.id] = self.picks.picks(b, n, got) == key
            return memo[n.id]

        def says(n) -> bool:                                 # has('key') · isset($_POST['key'])
            return n is not None and n.type in _STRING and b.t(n).strip("\"'`:").lower().replace("-", "_") == key.lower().replace("-", "_") or n is not None and n.type == "simple_symbol" and b.t(n).strip(":") == key

        def leaf(x):
            if x.type in _BINARY and b.two(x)[1] in ("&&", "and", "||", "or") or x.type in _NOT and b.t(x).lstrip().startswith(("!", "not ")):
                return None
            c = cmps.get(x.id)
            if c is not None and c.op:
                a, z = self._sides(b, c)
                l, r = c.left.strip(), c.right.strip()
                if c.op in ("in", "not in"):
                    return sent == (c.op == "in") if says(a) else None
                told = next(((k, q) for k, q in ((a, r), (z, l)) if k is not None and k.type in _CALL and q in ("0", "1", "true", "false")), None)
                if told and c.op in ("==", "!=") and (cc := b.by.get(told[0].id)) is not None and any(mine(n) for n in cc.nodes):          # ConstantTimeCompare(a, b) != 1 · strcmp($a, $b) !== 0
                    last = cc.name.rpartition(".")[2].lower()
                    if last in _ORDER or last == "compare" and b.fam == "go":
                        return (told[1] == "0") == (c.op == "!=") if told[1] in ("0", "1") else None
                    if words_of(cc.name) & _JUDGES:
                        return (told[1] in ("0", "false")) == (c.op == "==")
                for p, q, n in ((l, r, a), (r, l, z)):
                    size = p.lower().endswith((".length", ".size", ".length()", ".size()")) or p.lower().startswith(("len(", "strlen(", "count(", "mb_strlen("))
                    if size and q in ("0", "1") and any(has(p, nm) for nm, k in got.vals.items() if k == key):
                        return sent if c.op in (">", "!=", ">=") else not sent
                    if n is not None and mine(n) or p.startswith("typeof ") and any(has(p, nm.split(".")[-1]) for nm in (key, *(nm for nm, k in got.vals.items() if k == key))):
                        blank = q.lower() in _BLANKS or p.startswith("typeof ") and "undefined" in q
                        if blank or p.startswith("typeof "):
                            return {"==": not sent, "!=": sent}.get(c.op) if blank else {"==": sent, "!=": not sent}.get(c.op)
                        return {"==": False, "!=": True}.get(c.op)          # 없는 값도 틀린 값도 비밀과 같지 않다
            call = b.by.get(x.id)
            if call is not None:
                low = call.name.rpartition(".")[2].rpartition("::")[2].lower()
                recv = b.run._parts(x)[1] if x.type in _CALL else None
                if low in _GONE and (any(mine(n) or says(n) for n in call.nodes[:1]) or not call.nodes and mine(recv)):
                    return not sent
                if low in _HERE and (any(mine(n) or says(n) for n in call.nodes[:2]) or not call.nodes and mine(recv)):
                    return sent
                if low in _ORDER and any(mine(n) for n in call.nodes):          # if (strcmp($a, $b)) 거절: 다르면 0 이 아니다
                    return True
                if words_of(call.name) & _JUDGES and any(mine(n) for n in call.nodes):
                    return False
            if x.type in ("identifier", "variable_name", "simple_identifier"):
                nm = b.t(x).strip().lstrip("$")
                if nm in names:
                    return names[nm]
            return sent if (x.type in _NAME or x.type in _MEMBER or x.type in _INDEX or x.type in _CALL) and mine(x) else None          # 괄호 · (a || b) 는 안에서 따로 셈한다
        for p in b.puts:
            if p.pair or p.val is None:
                continue
            to = [t.strip(" {}[]()$*&").split(" ")[-1] for t in p.to.split(",")]
            if len(to) == 2 and b.fam == "go" and got.vals.get(to[0]) == key and to[1] not in ("err", "_"):          # key, ok := c.GetQuery("key")
                names[to[1]] = sent
            elif len(to) == 1 and got.vals.get(to[0]) != key and (v := b.holds(p.val, leaf)) is not None:
                names[to[0]] = v
        return leaf


def proofs_of(L) -> Proofs:
    if "_proofs" not in L.__dict__:
        L._proofs = Proofs(L)
    return L._proofs


def refusal(b: Body, proof: Proof) -> str:
    """거절하는 갈래의 글 (소문자)"""
    return " ".join(b.t(proof.at[3]).lower().split())[:600]


def about_content(b: Body, proof: Proof) -> bool:
    """권한이 아니라 내용이 맞지 않아 돌려보내는 것인가: 이름을 바꿀 수 없다 · 이미 있다"""
    low = refusal(b, proof)
    return any(w in low for w in _CHANGES)
