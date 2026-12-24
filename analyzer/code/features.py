"""남용될 수 있는 기능 목록 — 후보(취약점 의심)가 아니라 **AI 나 사람이 제한을 확인할 자리의 목록**이다.

abuse.py 는 "제한이 안 보인다" 까지 코드로 판정하려다 처음 보는 저장소에서 대부분 놓쳤다 (docs/HANDOFF.md §39-2).
제한은 라우트 설정·미들웨어·DB 조건처럼 여러 곳에 흩어져 있어 모양으로 판정하기 어렵다. 그래서 여기서는 판정하지 않는다:
기능이 하는 일(인증값 확인 · 발송 · 한 번만/정해진 만큼만이어야 하는 처리)만 찾고, 보인 제한은 근거로 적어 넘긴다.

  guess  비밀번호·인증번호·PIN 을 확인하는 함수
  send   문자·메일·푸시를 보내는 함수
  step   여러 요청으로 이어지는 처리 · 로그인·결제를 끝내는 함수 (flows.py)
  trust  요청 헤더·클라이언트 값으로 사용자·거래를 정하는 함수 (flows.py)
  once   잔액·재고·쿠폰·용량을 바꾸거나, 있는지 확인하고 만들거나, 한 번 쓰는 토큰·코드를 찾은 뒤 지우는(사용 처리하는) 함수

정규식을 쓰지 않는다 (낱말 집합과 문자열 검사만).
"""
from __future__ import annotations

from . import flows
from .abuse import ATTEMPT_TOKENS, LIMIT_TOKENS, LOOSE_TOKENS, ONCE_GUARD, _assign, _has, code_only, lost_update, send_call, use_counter, words_of

SECRET = frozenset(("password", "passwd", "pwd", "passwort", "otp", "totp", "hotp", "pin", "pincode", "passcode", "mfa", "2fa", "twofactor", "tfa",
                    "credential", "credentials", "authcode", "verificationcode", "verifycode", "smscode", "emailcode", "recoverycode", "backupcode",
                    "webauthn", "passkey", "captchacode"))
CHECK = frozenset(("verify", "verifies", "check", "checks", "validate", "validates", "valid", "compare", "compares", "match", "matches",
                   "authenticate", "attempt", "equals", "checkpw"))
LOGIN = frozenset(("login", "logon", "signin", "authenticate", "dologin", "userlogin", "loginuser"))
NOT_LOGIN = frozenset(("logout", "signout", "url", "redirect", "page", "form", "show", "render", "is", "has", "get", "required", "require", "last",
                       "link", "button", "title", "config", "settings", "log", "count", "history", "after", "before", "listener", "event", "enabled",
                       "disable", "disabled", "enable", "provider", "providers", "test"))
RETYPE = frozenset(("confirm", "confirmation", "confirmed", "repeat", "repeated", "again", "retype", "retyped", "password2", "passwd2", "verify", "cpwd", "cpassword",
                    "repassword", "confirmpassword"))
# 인증값이 아닌 '코드' (통화·국가·언어·상태 코드 …)
OTHER_CODE = frozenset(("currency", "country", "locale", "language", "lang", "status", "error", "err", "exit", "response", "http", "zip", "postal", "area",
                        "attribute", "promotion", "product", "channel", "region", "province", "state", "return", "key", "char", "type", "source", "qr"))
# 이름에 비밀번호가 들어 있어도 맞는지 확인하는 일이 아닌 것
NOT_CHECK = frozenset(("set", "lifetime", "required", "policy", "change", "changed", "message", "strength", "complexity", "rule", "rules", "format",
                       "length", "expired", "expiry", "reuse", "history", "enabled", "empty", "supported", "config", "options", "schema", "field"))
CODE_CHECK = frozenset(("verifycode", "verifyotp", "checkcode", "checkotp", "validatecode", "validateotp", "verifytotp"))
CALL_LATER = frozenset(("to_thread", "run_in_executor", "run_in_threadpool", "submit"))      # 함수를 넘겨 다른 스레드에서 부르는 호출
STORE = frozenset(("repo", "repository", "dao", "mapper", "store", "model", "manager"))
VALUE = frozenset(("balance", "wallet", "credit", "credits", "stock", "inventory", "coupon", "coupons", "voucher", "vouchers", "promotion", "giftcard",
                   "quota", "mileage", "points", "reward", "rewards", "bonus", "redeem", "redeemed", "redemption", "usagelimit", "seats", "invites",
                   "usedcount", "usecount", "usagecount", "remaining", "storageused", "usedstorage"))
ACT = frozenset(("confirm", "complete", "pay", "payment", "refund", "upgrade", "downgrade", "checkout", "withdraw", "withdrawal", "transfer", "settle",
                 "claim", "redeem", "participate", "vote", "purchase", "capture", "topup", "charge", "deduct", "consume", "apply"))
WRITE = (".save(", "->save(", "::create(", "->create(", ".create(", ".insert(", "->insert(", ".update(", "->update(", ".persist(", "->persist(",
         ".commit(", "->flush(", ".flush(", "insert into", ".insertone(", ".updateone(", ".increment(", "->increment(", ".decrement(",
         "->decrement(", ".save!", ".update!", ".create!", "setattribute", "->store(", ".exec(")
LOOK = ("exists", "count(", "findone", "find_one", "first(", "findby", "find_by", "findfirst", "findunique", "get_or_none", "selectone", "fetchone",
        ".get(", ".has(", "->has(", "isempty", "ispresent", "find(")
MAKE = (".insert(", "->insert(", "insert into", ".create(", "->create(", "::create(", ".insertone(", ".persist(", "->persist(", ".create!", "->store(")
UI_EXT = (".tsx", ".jsx", ".vue", ".svelte", ".html")
UI_DIR = ("static", "assets", "dist", "frontend", "locales", "migrations", "migration", "seeders", "seeds", "stubs", "docs", "examples", "example",
          "vendor", "node_modules", "storybook", "mirage", "components", "composables", "stories", "cypress", "mocks", "third_party", "thirdparty", "behat", "phpspec")
# 한 번 쓰고 버리는 값
TOKEN = frozenset(("token", "tokens", "code", "codes", "otp", "totp", "nonce", "ticket", "invite", "invitation", "secret", "challenge", "assertion", "recovery",
                   "voucher", "coupon", "magiclink", "intent", "grant", "share", "sharelink", "captcha", "onetime", "verification", "pin", "redemption"))
FIND = frozenset(("get", "find", "load", "lookup", "fetch", "select", "query", "read", "retrieve", "first", "exists", "indexof", "includes", "contains",
                  "getdel", "check", "verify", "validate", "scan", "one"))
SPEND = frozenset(("delete", "del", "remove", "destroy", "consume", "invalidate", "revoke", "redeem", "forget", "unset", "splice", "pull", "used", "spend", "burn"))
SPENT_FIELD = frozenset(("used", "isused", "usedat", "consumed", "consumedat", "isconsumed", "redeemed", "redeemedat", "claimed", "claimedat", "revoked",
                         "usecount", "usedcount", "usagecount", "uses", "downloads", "downloadcount", "timesused", "remaining", "remaininguses"))
# 값을 쓰는 것이 아니라 관리하는(목록에서 지우는·정리하는) 함수
CLEANUP = frozenset(("delete", "remove", "revoke", "destroy", "cleanup", "clean", "purge", "prune", "clear", "logout", "signout", "gc", "expire", "expired",
                     "uninstall", "uninstalled", "disable", "flush", "evict", "reap", "sweep", "rollback", "unregister", "detach", "close", "stop"))
TAKE = frozenset(("read", "consume", "verify", "use", "redeem", "validate", "login", "authenticate", "accept", "exchange", "reset", "confirm", "activate",
                  "claim", "get", "pull", "pop", "take", "check", "handle", "process", "complete", "finish", "join", "download"))
EMPTY = frozenset(("", "null", "nil", "none", "undefined", "true", "false", "0", "1", "''", '""', "-1"))


def _side(s: str, last: bool) -> str:
    """비교식 한쪽에서 비교 연산자에 붙은 값"""
    s = s.strip()
    out = ""
    for ch in (reversed(s) if last else s):
        if ch.isalnum() or ch in "_.$>-[]'\"@:":
            out += ch
        else:
            break
    return (out[::-1] if last else out).strip("-:>.")


def _w(s: str) -> set:
    for ch in "[]'\"$@&*":
        s = s.replace(ch, "/")
    return words_of(s)


def _secret_compare(line: str) -> bool:
    for op in ("===", "!==", "==", "!="):
        if op in line:
            a, b = line.split(op, 1)
            a, b = _side(a, True), _side(b, False)
            if a.lower() in EMPTY or b.lower() in EMPTY or a.isdigit() or b.isdigit():
                return False
            w = _w(a) | _w(b)
            const = [x.replace("::", ".").split(".")[-1].strip("$'\"[]") for x in (a, b)]      # 상수와 비교 (self::PASSWORD_KEEP)
            if a[-1:] in "'\"" or b[:1] in "'\"" or any(len(x) > 1 and x.upper() == x and x.replace("_", "").isalnum() for x in const):
                return False
            if not (w & SECRET or "code" in w and not w & OTHER_CODE):
                return False
            return not w & RETYPE and not {"length", "len", "method"} & w and not any(x.endswith(("type", "factor", "enabled")) for x in w)
    return False


def _guess(fn: dict, calls: list, body: list):
    for c in calls:
        nw = words_of(c.get("name") or "")
        args = c.get("args") or []
        text = " ".join(str(a.get("text") or "") for a in args)
        aw = words_of(text) if len(text) < 400 else set()
        live = any(not a.get("literal") for a in args)
        if (c.get("name") or "").split(".")[-1].lower() in CALL_LATER and aw & CHECK and aw & SECRET:
            return c.get("line"), c.get("code"), 3
        if nw & NOT_CHECK and not nw & CODE_CHECK:
            continue
        if live and nw & CHECK and (nw & SECRET or aw & SECRET and not aw & RETYPE):
            return c.get("line"), c.get("code"), 3
        if nw & LOGIN and not nw & NOT_LOGIN and live and (aw & SECRET or len(args) >= 2):
            return c.get("line"), c.get("code"), 2
    for no, l in body:
        if _secret_compare(l):
            return no, l.strip(), 3
    return None


def _once(fn: dict, body: list):
    nw = words_of(fn.get("name") or "")
    if (fn.get("name") or "") in ("__construct", "__init__", "constructor") or "set" in nw and len(body) <= 8 or nw & {"rules", "schema", "casts", "definition"}:
        return None                                        # 값을 담기만 하는 함수
    value = act = look = None
    for no, l in body:
        low = l.strip().lower()
        if not low or low.startswith(("#", "//", "*", "/*", "--", "import ", "use ")):
            continue
        w = _has(low, WRITE) or low.startswith(("update ", '"update ', "'update ")) and " set " in low or low.startswith(("save(", "save!", "update(", "update!"))
        named = any(v in low for v in VALUE)
        if w and named and value is None and words_of(low.split("(")[0] + " " + low.split("(", 1)[-1][:120].replace(",", " ").replace("(", " ").replace("'", " ").replace('"', " ")) & VALUE:
            value = (no, l.strip())
        if value is None and named:
            left = _assign(low)[0] or next((low.split(op)[0].strip() for op in (" += ", " -= ") if op in low), "")
            if words_of(left) & VALUE and ("." in left or "->" in left or " += " in low or " -= " in low):
                value = (no, l.strip())
        if w and act is None:
            act = (no, l.strip())
        if look is None and _has(low, LOOK):
            look = (no, l.strip())
        elif look and _has(low, MAKE) and no > look[0] and any(look[0] <= n <= no and x.strip().lower().startswith(("if", "elif", "} else if", "unless"))
                                                               for n, x in body):
            return (*look, 2 if not value else 3, "있는지 확인하고 만든다")
    if value:
        return (*value, 3, "잔액·수량·쿠폰·용량을 바꾼다")
    if nw & ACT and act:
        return (*act, 2, "한 번만이어야 하는 처리")
    return None


def _token_word(text: str) -> bool:
    w = _w(text[:240].replace("(", " ").replace(")", " ").replace(",", " "))
    return bool(w & TOKEN - {"code", "codes"}) or bool(w & {"code", "codes"}) and not w & OTHER_CODE


def _idents(text: str) -> set:
    for ch in "()[]{},;:&*$!=\"'":
        text = text.replace(ch, " ")
    return {x for x in text.split() if len(x) > 1 and (x[0].isalpha() or x[0] == "_")}


def _consume(fn: dict, calls: list, body: list):
    """한 번 쓰는 값: 찾고(확인하고) → 지우거나 사용 처리한다. 두 요청이 함께 '찾기' 를 지나면 두 번 쓰인다."""
    name = fn.get("name") or ""
    nw = words_of(name)
    if words_of((fn.get("cls") or "") + "." + name) & CLEANUP and not nw & TAKE or name.startswith("Test") and fn["file"].endswith(".go"):
        return None
    named, look = _token_word(name), None
    rows = [(c.get("line") or 0, 0, words_of(c.get("name") or ""), c) for c in calls]
    if any("jj" in w or "lexer" in w for _n, _k, w, _c in rows):
        return None                                        # 구문 분석기의 토큰
    for no, l in body:
        left = _assign(l.strip())[0] or next((l.split(op)[0].strip() for op in ("++", "--", " += ", " -= ") if op in l), "")
        if left and ("." in left or "->" in left) and words_of(left.replace("->", ".").split(".")[-1]) & SPENT_FIELD and not l.strip().startswith(("//", "#", "*")):
            rows.append((no, 1, {"used"}, {"code": l.strip(), "line": no, "field": True}))
    for no, _k, cw, c in sorted(rows, key=lambda x: x[:2]):
        code = str(c.get("code") or "")
        about = named or _token_word(code)
        ids = _idents(" ".join(str(a.get("text") or "") for a in c.get("args") or []))
        if look and no > look[0] and cw & SPEND and not cw & {"header", "cookie", "listener", "class", "prefix", "whitespace"} and (about or ids & look[1]):
            return no, c.get("code"), 3, "한 번 쓰는 값을 찾은 뒤 지우거나 사용 처리한다"
        if look is None and cw & FIND and about and not c.get("field"):
            look = (no, ids - {"context", "ctx", "this", "self", "req", "request"})
    return None


def _look_then_make(calls: list, body: list):
    """저장소 계층을 부르는 함수: repo.findX() → if → repo.addX()"""
    look = None
    for c in sorted(calls, key=lambda c: c.get("line") or 0):
        if not words_of(c.get("recv") or "") & STORE:
            continue
        nw, no = words_of(c.get("name") or ""), c.get("line") or 0
        if look and no > look and nw & {"add", "create", "insert", "save"} and any(look <= n <= no and l.strip().lower().startswith(("if", "elif", "} else if", "unless"))
                                                                                  for n, l in body):
            return no, c.get("code"), 2, "있는지 확인하고 만든다"
        if look is None and nw & {"get", "find", "exists", "exist", "has", "query", "count", "check"}:
            look = no
    return None


def _sends(c: dict) -> bool:
    n, nw = (c.get("name") or "").split(".")[-1].lower(), words_of(c.get("name") or "")
    if n == "send" and not c.get("args") and "notification::make" in ((c.get("recv") or "") + (c.get("code") or "")).lower().replace(" ", ""):
        return False                                       # 관리 화면에 뜨는 알림
    if nw & {"request", "response"} and c.get("kind") == "new":
        return False
    first = next((str(a.get("text") or "") for a in c.get("args") or []), "")
    chan = {"mail", "email", "sms", "otp"}
    return bool(send_call(c)) or bool(nw & {"queue", "enqueue"} and nw & chan) or n in ("publish", "emit", "dispatch", "enqueue") and \
        first[:1] in "'\"" and bool(_w(first) & chan)


WHAT = {"guess": "인증값을 확인한다", "send": "발송한다"}


def _is_ui(f: str) -> bool:
    f = f.replace("\\", "/").lower()
    server = f.endswith((".php", ".java", ".kt", ".go", ".rb", ".cs", ".py"))      # 서버 코드의 Controller/Frontend 폴더는 화면이 아니다
    return f.endswith(UI_EXT) or any(
        x in UI_DIR and not (server and x == "frontend") or {"test", "tests", "testing"} & set(x.replace("-", "_").replace(".", "_").split("_")) for x in f.split("/")[:-1])      # contest · latest 는 테스트가 아니다


TEST_FILE = ("_test.go", "_test.py", "_test.rb", "_spec.rb", "test.java", "tests.java", "test.kt", "test.php", "tests.cs", "test.cs", ".test.ts", ".test.js", ".spec.ts",
             ".spec.js", ".test.mjs", ".cy.ts", ".cy.js")


def _is_test(f: str) -> bool:
    n = f.replace("\\", "/").rsplit("/", 1)[-1]
    low = n.lower()
    return low.startswith(("test_", "conftest.")) or low.endswith(TEST_FILE) and not n.endswith(("atest.php", "atest.java", "atest.cs", "atest.kt", "ntest.php"))


def feature_list(L) -> list[dict]:
    g, out, inner, keys = L.g, [], {}, {}
    for fn in g.funcs.values():
        if fn["file"].endswith(".php") and fn["name"] != "<file>":
            inner.setdefault((fn["repo"], fn["file"]), []).append((fn["line"], fn.get("end_line") or fn["line"]))
    for fid, fn in g.funcs.items():
        if fn.get("kind") == "mybatis" or fn["name"] == "<file>" and not fn["file"].endswith(".php") or _is_ui(fn["file"]) or _is_test(fn["file"]) or \
                L._TESTPATH.search(fn["file"].replace("\\", "/")):
            continue
        calls, body = g._calls_by_caller.get(fid, []), L.src.body(fn)
        if fn["name"] == "<file>":                         # 함수 밖의 코드만 (함수는 따로 본다)
            sp = inner.get((fn["repo"], fn["file"]), ())
            body = [(n, l) for n, l in body if not any(a <= n <= b for a, b in sp)] if len(sp) < 400 else []
        if not body or len(body) > 1500:
            continue
        found = []
        x = _guess(fn, calls, body)
        if x:
            found.append(("guess", *x, WHAT["guess"]))
        s = next(((c.get("line"), c.get("code"), 3) for c in calls if _sends(c)), None)
        if s:
            found.append(("send", *s, WHAT["send"]))
        x = _once(fn, body)
        if not x or x[3] != "잔액·수량·쿠폰·용량을 바꾼다":
            x = _consume(fn, calls, body) or x or _look_then_make(calls, body)
        lu = lost_update(body) if x and x[3] == "잔액·수량·쿠폰·용량을 바꾼다" else None
        if lu:
            x = (*lu[0], 4, "읽어서 계산한 값을 그대로 저장한다")
        uc = None if x else use_counter(fn, calls)
        if uc:
            x = (uc.get("line"), uc.get("code"), 3, "쿠폰·프로모션 사용 횟수를 올린다")
        if x:
            found.append(("once", *x))
        try:
            keys[fid] = flows.store_keys(calls, body)
            for kind, find in (("step", flows.step), ("trust", flows.trust)):
                x = find(L, fid, fn, calls, body)
                if x:
                    found.append((kind, *x))
        except (IndexError, KeyError, TypeError, ValueError) as e:   # 별난 줄 하나 때문에 저장소의 목록이 통째로 빠지지 않게
            print(f"[features] 이 함수는 건너뜀 {fn['file']}:{fn['line']} {type(e).__name__}: {e}")
        if not found:
            continue
        # 부르는 쪽 (깊이 3) — 어느 진입점의 기능인지, 거기에 제한이 보이는지
        seen, cur, entries = {fid}, [fid], []
        for _ in range(4):
            entries += [f for f in cur if f in g.entries]
            cur = [s for f in cur for s in dict.fromkeys(e["src"] for e in g.rev.get(f, []) if e["type"] == "call" and e.get("confidence") != "low") if s not in seen][:40]
            seen.update(cur)
        texts = {f: code_only([l for _n, l in L.src.body(g.funcs[f])], strings=False) for f in list(seen)[:30] if f in g.funcs and g.funcs[f]["name"] != "<file>"}
        texts[fid] = code_only([l for _n, l in body], strings=False)
        notes = " ".join((str(g.entries[e].get("note") or "") + " " + str(g.entries[e].get("code") or "")).lower() for e in entries[:6])
        joined = "\n".join(texts.values())
        callers = [f"{L.label(s)} ({g.funcs[s]['file']}:{g.funcs[s]['line']})" for s in dict.fromkeys(
            e["src"] for e in g.rev.get(fid, []) if e["type"] == "call" and e.get("confidence") != "low") if s in g.funcs][:3]
        for kind, line, code, strength, what in found:
            toks = {"guess": ATTEMPT_TOKENS, "send": LIMIT_TOKENS, "once": ONCE_GUARD}.get(kind, ())
            lim = _has(joined, toks) or _has(notes, [t for t in toks if t not in LOOSE_TOKENS])
            name = L.label(fid)
            out.append({"_fid": fid, "_mfa": bool(_has(joined, flows.MFA)), "kind": kind, "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "end_line": fn.get("end_line") or fn["line"], "fn": name,
                        "at": line or fn["line"], "code": str(code or "")[:200], "what": what, "limit": lim, "strength": strength,
                        "entries": [f"{g.entries[e].get('method') or ''} {g.entries[e].get('path') or ''}".strip() for e in entries[:3]],
                        "callers": callers,
                        "score": strength * 2 + (3 if entries else 0) + (2 if words_of(name) & (LOGIN | ACT | SECRET | VALUE | {"consume", "consumes"}) else 0) - (3 if lim else 0)})
    flows.link(out, keys, L.label, g.funcs)
    asks = {r["repo"] for r in out if r["_mfa"] and r["kind"] == "step"}
    for r in out:
        r.pop("_fid")
        mfa = r.pop("_mfa")
        if r["kind"] == "step":
            if r["what"] == flows.LOGIN_DONE:                  # 2단계 인증이 있는 저장소에서 그것이 안 보이는 로그인 경로를 앞에
                r["mfa"] = mfa
                r["score"] += 2 if r["repo"] in asks and not mfa else 0
            r["score"] += 1 if r["before"] or r["after"] else 0
    out.sort(key=lambda r: (-r["score"], r["file"], r["line"]))
    once, uniq = set(), []                                     # 바깥 함수와 안쪽 익명 함수가 같은 줄로 두 번 나오지 않게
    for r in out:
        k = (r["repo"], r["file"], r["kind"], r["at"])
        if r["kind"] not in ("step", "trust") or k not in once:
            uniq.append(r)
        once.add(k)
    out = uniq
    # 한 종류가 많은 저장소에서 다른 종류가 밀려나지 않게 번갈아 놓는다
    lanes, mixed = [[r for r in out if r["kind"] == k] for k in ("guess", "once", "send", "step", "trust")], []
    for i in range(max((len(x) for x in lanes), default=0)):
        mixed += [x[i] for x in lanes if i < len(x)]
    return mixed
