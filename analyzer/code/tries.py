"""틀린 횟수를 세어 막는가 (정규식 없이 글자를 나눠 읽는다).

  막는다        : if (otp.getCount() >= 5) … · failed_attempts__lt=5 · tooManyAttempts(…) · ->where('tries', '<', 5) · n = redis.incr(k); if (n > 5)
  세기만 한다   : otp.setCount(otp.getCount() + 1) — 세어 두고 아무 데서도 견주지 않으면 몇 번이든 틀려 볼 수 있다
  상관없다      : for (attempt = 0; attempt < 3; …) 는 다시 해 보는 것이고 Auth::attempt(…) 는 그냥 로그인하는 함수다
"""
from __future__ import annotations

from .abuse import words_of

_TRY = frozenset(("attempt", "attempts", "try", "tries", "fail", "fails", "failed", "failure", "failures", "retry", "retries", "strike", "strikes"))
_ERR = frozenset(("err", "errs", "error", "errors", "wrong", "incorrect", "invalid", "mistake", "mistakes", "miss", "lock", "login", "otp", "pw", "pwd", "password"))          # 횟수라는 말이 같이 있을 때만
_COUNT = frozenset(("count", "counts", "counter", "cnt", "times", "hits"))
_JOINED = ("failcnt", "failcount", "trycnt", "trycount", "errcnt", "errorcnt", "errorcount", "wrongcnt", "wrongcount", "lockcnt", "lockcount")          # 낱말을 붙여 쓴 이름
_CAP = frozenset(("max", "maximum", "limit", "limits", "allowed", "threshold", "lock", "lockout"))
_STOPS = frozenset(("too", "exceed", "exceeds", "exceeded", "max", "remaining", "left", "limit", "blocked", "block", "locked", "lock", "reached", "over", "allowed", "check", "assert", "ensure", "validate"))
_ADDS = frozenset(("incr", "incrby", "hincrby", "increment", "incrementandget", "getandincrement", "addandget"))
_CMP = frozenset(("<", ">", "<=", ">=", "==", "==="))
_ORM = frozenset(("lt", "lte", "gt", "gte", "$lt", "$lte", "$gt", "$gte"))
_ENDS = frozenset(("&&", "||", "and", "or", "if", "unless", "while", "elif", "elsif", "when", "?", ":", ";", "{", "}", "return", "not", "!", "=", ":=", "then", "AND", "OR", "WHERE", "SET"))
_TWO = ("===", "!==", "<=>", "<=", ">=", "==", "!=", "&&", "||", "->", "=>", "::", "<<", ">>", "+=", "-=", "++", "--", "?.", "??", ":=")


def _split(s: str) -> list:
    out, i, n = [], 0, len(s)
    while i < n:
        ch = s[i]
        if ch.isalnum() or ch in "_$":
            j = i + 1
            while j < n and (s[j].isalnum() or s[j] == "_"):
                j += 1
            out.append(s[i:j])
            i = j
            continue
        two = next((t for t in _TWO if s.startswith(t, i)), ch)
        if not two.isspace():
            out.append(two)
        i += len(two)
    return out


def _side(ts: list, i: int, step: int) -> list:
    """견주는 기호의 한쪽에 적힌 것. ->where('tries', '<', 5) 처럼 따옴표와 쉼표가 바로 붙어 있으면 건너뛴다"""
    out, d, i = [], 0, i + step
    while 0 <= i < len(ts) and ts[i] in ("'", '"', ",", ":"):          # tries < :max
        i += step
    opens, shuts = (("(", "["), (")", "]")) if step > 0 else ((")", "]"), ("(", "["))
    while 0 <= i < len(ts):
        t = ts[i]
        if d == 0 and (t in shuts or t in _ENDS or t in _CMP or t == ","):
            break
        d += (t in opens) - (t in shuts)
        if t not in ("'", '"', "`"):
            out.append(t)
        i += step
    return out


def _names(ts) -> set:
    out = set()
    for t in ts:
        if t[0].isalpha() or t[0] in "_$":
            out |= words_of(t.strip("$"))
    return out


def _tried(ws: set) -> bool:
    """틀린 횟수를 뜻하는 이름인가: failedAttempts, pw_err_cnt, loginfailcnt"""
    return bool(ws & _TRY or ws & _ERR and ws & _COUNT) or any(j in w for w in ws for j in _JOINED)


def _over(ws: set, other: list, known: bool) -> bool:
    """이 이름을 저 값과 견주는 것이 횟수의 끝을 보는 것인가"""
    tried = known or _tried(ws)
    if not tried and not ws & _COUNT:
        return False
    if len(other) == 1 and other[0].isdigit():
        return (2 if tried else 3) <= int(other[0]) < 100_000
    return bool((ws | _names(other)) & _CAP)


def told(lines) -> tuple:
    """본문의 줄들 → ("막는다" | "세기만" | "", 그 줄)"""
    count, vs = "", set()
    for raw in lines:
        s = raw.strip()
        ts = _split(s[:2000])
        if not ts or ts[0] in ("for", "foreach", "while", "do", "loop", "repeat"):
            continue
        for i, t in enumerate(ts):
            nxt = ts[i + 1] if i + 1 < len(ts) else ""
            if t in _CMP:
                left, right = _side(ts, i, -1), _side(ts, i, 1)
                if left and right and left[-1] != "count" and right[0] != "count" and (                     # count($parts) == 3 은 조각의 개수다
                        _over(_names(left), right, bool(vs.intersection(left))) or _over(_names(right), left, bool(vs.intersection(right)))):
                    return "막는다", s
            elif t in _ORM and nxt == ":" and i > 2 and ts[i - 1] == "{" and _over(_names(ts[i - 3:i - 1]), _side(ts, i + 1, 1), False):          # attempts: { lt: 5 }
                return "막는다", s
            elif "__" in t and nxt == "=" and t.rpartition("__")[2] in _ORM and _over(_names([t]), _side(ts, i + 1, 1), False):                   # attempts__lt=5
                return "막는다", s
            elif nxt == "(" and t[0].isalpha() and words_of(t) & _STOPS:
                j = i
                while j > 1 and ts[j - 1] in (".", "->", "::", "?."):
                    j -= 2
                if _names(ts[max(j, 0):i + 1]) & _TRY - {"try"}:                                            # RateLimiter::tooManyAttempts(…), loginAttempts.isBlocked(ip)
                    return "막는다", s
        k = next((k for k, t in enumerate(ts) if t in ("=", ":=")), 0)
        if k and ts[k - 1].strip("$").isidentifier() and ((ws := _names(ts[k + 1:])) & _ADDS or _tried(ws)):
            vs.add(ts[k - 1])                                # n = redis.incr(key), cnt = row.fail_cnt
        if not count and ((ws := _names(ts)) & _ADDS or ("+" in ts and "1" in ts or "+=" in ts or "++" in ts) and (_tried(ws) or ws & _COUNT)):
            count = s
    return ("세기만", count) if count else ("", "")
