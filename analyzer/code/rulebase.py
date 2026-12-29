"""구문 나무에서 조건을 읽는 규칙들(pay · wallet · llm · guards)이 함께 쓰는 바탕: 둘레의 함수 · 이르는 진입점 · 갈래가 거절인지 통과인지 · 후보 하나 적기."""
from __future__ import annotations

import contextlib
from collections import deque

from ..common import FAULTS, TooLong, fault, is_test_file, spared, trial, unshipped, within
from .abuse import words_of
from .anon import _BINARY, _CASE, _IF, _NOT
from .conds import _ELIF, _in, Body, picks_of

_VERIFY = frozenset(("verify", "verified", "verifies", "validate", "validates", "check", "checks", "authenticate", "assert", "ensure", "compare", "matches", "match", "valid", "isvalid", "construct", "constructevent", "unwrap", "confirm"))
_BLANK = ("empty(", "is_null(", "isempty(", "isblank(", "isnullorempty(", "isnullorwhitespace(", "blank?", "nil?", "empty?", "isnull(", "isnone(")
_FULL = ("isset(", "present?", "hastext(", "haslength(", "isnotblank(", "isnotempty(", "strings.trimspace(", "boolean(", "bool(", "nonnull(")


def _ws(fn: dict) -> set:
    f = fn["file"].replace("\\", "/").rsplit("/", 2)
    own = "" if fn["name"].startswith("<") else fn["name"]
    return words_of(own) | words_of(fn.get("cls") or "") | words_of(f[-1].rsplit(".", 1)[0]) | (words_of(f[-2]) if len(f) > 1 else set())


def _short(s: str, n: int = 90) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n] + "…"


def _names(s: str) -> set:
    """식의 맨 끝 이름의 낱말: this.config.webhookSecret → {webhook, secret, webhooksecret}"""
    s = s.strip().strip("()!").replace("->", ".").replace("?.", ".").replace("::", ".")
    for a in ("['", '["', "[:", "('", '("'):
        s = s.replace(a, ".")
    return words_of(s.rstrip("\"'])( ").rsplit(".", 1)[-1].lstrip("$@&*"))


# 시험할 때만 쓰는 폴더 (개인키 · 서명 확인을 일부러 비워 둔다)
SLOW = 60                                                # 함수 하나에 규칙들을 돌리는 데 이만큼(초) 걸리면 돌리던 규칙을 그만둔다. 보통 0.01초가 안 된다
_ASIDE = ("/__tests/", "/__test__/", "/testutil", "/testhelper", "/test-util", "/mock/", "/mocks/", "/stubs/", "/fakes/", "/.vitest/", "/integrationtest", "/eth_tester/", "/testing/", ".vectors.")


class Base:
    CAT = "PAY"
    CWE = {}                                                 # 세부 규칙 → CWE 번호 (없으면 유형의 것)

    def __init__(self, L, profiles: dict):
        self.L, self.g, self.profiles = L, L.g, profiles
        self.picks = picks_of(L)                             # 읽어 둔 나무를 규칙 묶음끼리 같이 쓴다
        self.reader = L._reader
        self.out, self.seen, self.up, self.way, self.aside = [], set(), {}, {}, {}

    def skip(self, fn: dict) -> bool:
        """보지 않는 함수: 본문이 없는 것 · 시험 코드 · 압축한 화면 코드"""
        if fn.get("kind") in ("mybatis", "procedure", "born") or not fn.get("has_body", True):
            return True
        k = (fn["repo"], fn["file"])
        if k not in self.aside:
            f = "/" + (fn["file"] or "").replace("\\", "/")
            self.aside[k] = f.endswith((".min.js", ".sql", ".xml")) or bool(trial(f)) or bool(unshipped(f[1:]) or self.g._NONPROD_DIR2.search(f[1:])) or is_test_file(f) or any(d in f.lower() for d in _ASIDE) or f.rsplit("/", 1)[-1].split(".")[0].endswith(("Mock", "Mocks", "Stub", "Fake", "_mock", "_stub", "_fake"))
            if not self.aside[k] and f.endswith((".js", ".mjs", ".cjs")):          # 한 줄로 합쳐 놓은 화면 코드
                ls = self.L.src.lines(*k) or [""]
                self.aside[k] = sum(map(len, ls)) > 20_000 and sum(map(len, ls)) / len(ls) > 300
        return self.aside[k]

    # 규칙 묶음마다 채우는 것: 시작하기 전 · 함수마다 · 다 본 뒤
    def first(self) -> None: ...

    def look(self, fid: str, fn: dict, low: str) -> None: ...

    def last(self) -> list:
        return self.out

    # ------------------------------------------------------------------ 둘레
    def near(self, fid: str, most: int = 2) -> list:
        """이 함수가 부르는 저장소 안 함수들 (가까운 것부터)"""
        g, out, seen, dq = self.g, [], {fid}, deque([(fid, 0)])
        while dq and len(out) < 40:
            cur, d = dq.popleft()
            if d >= most:
                continue
            for e in g.fwd.get(cur, []):
                f = g.funcs.get(e["dst"])
                if e["type"] == "call" and f and e["dst"] not in seen and e.get("confidence") != "low" and f["kind"] not in ("mybatis", "procedure"):
                    seen.add(e["dst"])
                    out.append(e["dst"])
                    dq.append((e["dst"], d + 1))
        return out

    def around(self, fid: str, most: int = 2) -> list:
        """이 함수와 가까운 함수들을 읽은 것"""
        return [b for f in [fid, *self.near(fid, most)] if (b := self.reader.of(self.g.funcs[f])) is not None]

    def entry(self, fid: str):
        """이 함수에 이르는 진입점 (가장 가까운 것)"""
        if fid not in self.up:
            self.up[fid], self.way[fid] = self._climb(fid)
        return self.up[fid]

    def _climb(self, fid: str, but=lambda e: False) -> tuple:
        """부르는 쪽으로 올라가 만나는 첫 진입점과 거쳐 온 함수들. but: 지나칠 진입점"""
        g, seen, dq, got, back = self.g, {fid}, deque([(fid, 0)]), None, {}
        while dq and got is None:
            cur, d = dq.popleft()
            if cur in self.profiles and not but(cur):
                got = cur
            elif cur in g.before and g.before[cur]["eid"] in self.profiles:          # 미들웨어 · 가드: 그것이 도는 주소
                got = g.before[cur]["eid"]
            elif d < 5:
                for e in g.rev.get(cur, [])[:20]:
                    if e["type"] == "call" and e["src"] not in seen and len(seen) < 200:
                        seen.add(e["src"])
                        back[e["src"]] = cur
                        dq.append((e["src"], d + 1))
        way = [cur] if got else []
        while way and way[-1] in back:
            way.append(back[way[-1]])
        return got, [x for x in way if x != fid]

    def callers(self, fid: str) -> list:
        """진입점(이나 미들웨어)에서 이 함수까지 거쳐 온 함수들을 읽은 것"""
        self.entry(fid)
        return [b for f in self.way[fid] if (b := self.reader.of(self.g.funcs[f])) is not None]

    def text(self, fid: str) -> str:
        return "\n".join(l for _n, l in self.L.src.body(self.g.funcs[fid])).lower()

    # ------------------------------------------------------------------ 갈래: 거절인가 통과인가
    @staticmethod
    def _ifs(b: Body) -> list:
        out, stack = [], [b.node]
        while stack:
            n = stack.pop()
            if n.type in _IF or n.type in _ELIF:
                out.append(n)
            stack.extend(n.named_children)
        return sorted(out, key=lambda n: n.start_byte)

    @staticmethod
    def _absent(n) -> str:
        """이 조건은 '있을 때만' 인가 → 값의 글. secret · secret != null · !empty(secret) · isset(x)"""
        s = " ".join(n.text.split())
        low = s.lower()
        want = n.want
        if any(w in low for w in _BLANK):
            want = not want
            s = s[s.find("(") + 1:].rstrip(")") if "(" in s else s
        elif any(low.startswith(w) or "." + w in low for w in _FULL):
            s = s[s.find("(") + 1:].rstrip(")") if "(" in s else s
        elif "==" in s or "!=" in s or " is " in low:
            op = "!=" if "!=" in s or " is not " in low else "=="
            a, _, r = s.replace("!==", "!=").replace("===", "==").replace(" is not ", " != ").replace(" is ", " == ").partition(op)
            r = r.strip().strip("()").lower()
            if r not in ("null", "nil", "none", "undefined", '""', "''", "false", "0") and a.strip().lower() not in ("null", "nil", "none", "''", '""'):
                return ""
            s = a if a.strip().lower() not in ("null", "nil", "none", "''", '""') else r
            want = want == (op == "!=")
        elif any(o in s for o in (" > ", " < ", ">=", "<=", " in ")):
            if not (low.endswith("> 0") and any(w in low for w in ("len(", "length", "count(", "strlen(", "size()"))):
                return ""
        return s.strip() if want else ""

    def goes_on(self, b: Body, n, node) -> bool:
        """조건이 맞지 않아 확인(node)을 하지 않은 채 이어서 일하는가"""
        at, child = node.parent, node
        while at is not None and at.id != b.node.id:
            if (at.type in _IF or at.type in _ELIF) and _in(n.node, at) and not (at.type in _CASE):
                cond, yes, no = b.split(at)
                if _in(node, cond):
                    if self.truth(b, cond, n) is True:       # if (!sig || verify(sig)) 일 → 빠뜨리면 일한다. if (!sig || !verify(sig)) 거절 → 막는다
                        return self.kind(b, yes) != "reject"
                    return self.kind(b, yes) == "reject" and not any(self.kind(b, x) == "reject" for x in no)          # if (sig && !verify(sig)) 거절
                if any(self.kind(b, x) == "reject" for x in no):
                    return False
                return self.after(b, at) != "reject"
            child, at = at, at.parent
        g = self._guard_of(b, n)                             # 앞에서 먼저 떠난 조건문
        return g is not None and self.kind(b, g) == "pass"

    def truth(self, b: Body, x, n):
        """조건 n 이 어긋났을 때 식 x 의 참거짓. 확인의 답에 달렸으면 None"""
        while x is not None and x.type in ("parenthesized_expression", "condition_clause", "then") and x.named_child_count == 1 and x.id != n.node.id:
            x = x.named_children[0]
        if x is None or x.id == n.node.id:
            return None if x is None else not n.want
        if x.type in _NOT and x.named_children and b.t(x).lstrip().startswith(("!", "not ")):
            v = self.truth(b, x.named_children[-1], n)
            return None if v is None else not v
        if x.type in _BINARY:
            l, op, r = b.two(x)
            if op in ("&&", "and", "||", "or") and l is not None:
                stop = op in ("||", "or")
                vs = [self.truth(b, y, n) for y in (l, r)]
                return stop if stop in vs else None if None in vs else not stop
        return None

    def _guard_of(self, b: Body, n):
        """이 조건을 단 조건문에서, 조건이 어긋났을 때 가는 쪽"""
        at = n.node
        while at is not None and at.type not in _IF and at.type not in _ELIF and at.id != b.node.id:
            at = at.parent
        if at is None or at.id == b.node.id:
            return None
        _cond, yes, no = b.split(at)
        return yes if b.leaves(yes) else no[0] if no else None

    def after(self, b: Body, at) -> str:
        """조건문 바로 뒤에서 어떻게 끝나는가"""
        while at is not None and at.id != b.node.id:
            s = at.next_named_sibling
            while s is not None:
                if b.leaves(s) and s.type not in _IF:
                    return self.kind(b, s)
                s = s.next_named_sibling
            at = at.parent
        return "pass"

    def kind(self, b: Body, n) -> str:
        """이 갈래로 들어가면 거절인가 통과인가 → reject · pass · 빈 글(떠나지 않는다)"""
        how = b.leaves(n)
        if not how:
            return ""
        if how in ("throw", "stop"):
            return "reject"
        s, st = None, [n]
        while st:                                            # 떠나는 return
            x = st.pop()
            if x.type in ("return_statement", "return", "return_expression", "jump_expression"):
                s = x
                break
            if x.type in _IF and x.id != n.id and (c := b.split(x)[0]) is not None and any(k in b.t(c).lower().replace("_", "") for k in ("testmode", "debug", "sandbox", "isdev", "testing")):
                continue                                     # 시험 모드를 켰을 때만 가는 길
            st.extend(reversed(x.named_children))
        if s is None:
            return "pass" if how == "skip" else "reject"
        said = b.t(s).strip().rstrip(";").removeprefix("return").strip()
        low = said.lower().replace(" ", "")
        whole = " ".join(b.t(n).lower().split())
        if low in ("true", "1", "yes", "next()", "awaitnext()", "nil", "ok"):
            return "pass" if low != "nil" or b.fam == "go" else "reject"
        if low in ("false", "0", "null", "none", "undefined", "[]", "''", '""', "nil", "{}", "array()"):
            return "reject"
        if any(x in low for x in ("error", "err", "invalid", "fail", "unauthor", "forbidden", "badrequest", "abort", "reject", "denied", "exception", "false")) or any(f"{q}" in low for q in ("(400", "(401", "(403", "(404", "(422", "(500", ",400", ",401", ",403", ",404", ",422", ",500", "=400", "=401", "=403", "=500", ":400", ":401", ":403", ":500")):
            return "reject"
        if not low:                                          # 그냥 return: 확인하는 함수면 통과다. 응답을 보내고 끝낸 것이면 거절이다
            if any(x in whole for x in ("status(4", "status(5", "sendstatus(4", "sendstatus(5", "http.error", "senderror", "abortwith", "writeheader(http.status", "writeheader(4", "setstatus(4", "response.status = 4", "json(400", "json(401", "json(403", "json(500", ".json(http.status")):
                return "reject"
            if any(x in whole.replace(" ", "") for x in ("next()", "next(c)", "next(ctx)", ".dofilter(", "servehttp(")):          # c.Next(); return
                return "pass"
            w = words_of(b.fn["name"])
            return "pass" if w & (_VERIFY | {"authorize"}) else "reject"
        if any(x in low for x in ("json_decode(", "json.parse(", "json.loads(", ".json()", "next(", "request.json", "$payload", "payload", "event", "getcontent()", "unmarshal")):
            return "pass"
        return "reject" if words_of(b.fn["name"]) & {"handle", "webhook", "callback", "index", "post"} else "pass" if low.startswith(("$", "self", "this")) else "reject"

    def spans(self, repo: str, file: str) -> list:
        """이 파일의 함수들 [(첫 줄, 끝 줄, 번호)]. 한 줄짜리 콜백은 바깥 함수의 줄이기도 하므로 뺀다"""
        got = self.L.__dict__.get("_spans")
        if got is None:
            got = self.L._spans = {}
            for x in self.g.funcs.values():
                if x["kind"] != "file" and x.get("end_line", 0) > x["line"]:
                    got.setdefault((x["repo"], x["file"]), []).append((x["line"], x["end_line"], x["id"]))
        return got.get((repo, file), [])

    def _cover(self, fn: dict, line: int) -> bool:
        """이 줄이 안에 적은 다른 함수의 것인가 (그 함수를 볼 때 본다)"""
        a, z = (0, 10 ** 9) if fn["kind"] == "file" else (fn["line"], fn.get("end_line") or 10 ** 9)
        return any(p <= line <= q and a <= p and q <= z and q - p < z - a for p, q, _x in self.spans(fn["repo"], fn["file"]))

    # ------------------------------------------------------------------ 후보 하나
    def _inner(self, fid: str, fn: dict, line: int) -> bool:
        """이 줄이 안에 적은 다른 처리 함수의 것인가: module.exports = (router) => { router.post("/a", (req, res) => { … }) }. 그 함수를 볼 때 적는다"""
        doors = self.L.__dict__.get("_doors")
        if doors is None:
            doors = self.L._doors = {}
            for x in self.g.entries:
                f = self.g.funcs.get(x)
                if f and f["kind"] != "file" and f.get("end_line"):
                    doors.setdefault((f["repo"], f["file"]), []).append((f["line"], f["end_line"], x))
        a, z = fn["line"], fn.get("end_line") or 10 ** 9
        return any(x != fid and p <= line <= q and (fn["kind"] == "file" or a <= p and q <= z and q - p < z - a) for p, q, x in doors.get((fn["repo"], fn["file"]), ()))

    def add(self, sub: str, fid: str, line: int, prio: str, score: int, title: str, flags: list, evidence: list, questions: list, how: str, via: str = "") -> dict | None:
        """후보 한 줄을 적고 그 줄을 돌려준다. 같은 자리 · 같은 규칙이 이미 있으면 None. via: 적는 자리(함수 밖의 목록)를 쓰는 함수 — 주소와 로그인은 그 함수에서 읽는다"""
        from .logic import _ev, _key
        g, fn = self.g, self.g.funcs[fid]
        k = (fn["repo"], fn["file"], line, sub)
        if k in self.seen or self._inner(fid, fn, line):
            return None
        self.seen.add(k)
        eid = self.entry(via or fid)
        p = self.profiles.get(eid)
        if p is None or self.L._non_http_entry(p["entry"]):
            eid, p = None, None
        e = p["entry"] if p else None
        head = f"{e.get('method')} {e.get('path')}" if e else self.L.label(fid)
        if p and prio == "P1" and any(r["kind"] != "deny" for r in p["role"]):          # 관리자만 쓰는 기능 (403 으로 거절하는 줄이 있다는 것만으로는 아니다)
            prio, score, flags = "P2", min(score, 9), flags + ["역할(관리자) 확인이 있는 기능이다"]
        ev = [_ev(kind, detail, fn["repo"], f or fn["file"], no, code) for kind, detail, f, no, code in evidence]
        self.out.append({
            "key": _key(self.CAT, fn["repo"], fn["file"], self.L.who(fid, eid), sub, line - fn["line"]), "type": self.CAT, "cat": self.CAT, "priority": prio, "score": score, "title": f"{head} — {title}",
            "repo": fn["repo"], "file": fn["file"], "line": line, "fid": fid, "fn": self.L.label(fid),
            "entry": self.L._entry_info(eid, p) if p else {"method": None, "path": None, "framework": None, "file": fn["file"], "line": fn["line"], "exposure": "", "auth": "", "auth_detail": "", "external_paths": []},
            "flags": flags + ([] if p else ["부르는 화면·API 는 정적으로 이어지지 않았다"]), "evidence": ev[:8], "facts": {"rule": sub, "auth": p["auth"]["status"] if p else None, **({"entry_fid": eid} if eid else {})}, "questions": questions, **({"cwe": self.CWE[sub]} if sub in self.CWE else {}),
            "request_template": self.L._request(eid, p, mode="plain") + "\n\n# DAST: " + how if p else ""})
        return self.out[-1]


def sweep(L, profiles: dict, kinds: list) -> list:
    """함수마다 본문을 한 번만 읽어 규칙 묶음들에 차례로 보인다"""
    sets = [k(L, profiles) for k in kinds]
    failed = len(FAULTS)
    for s in sets:
        with spared(type(s).__name__):
            s.first()
    todo = list(L.g.funcs.items())
    for i, (fid, fn) in enumerate(todo, 1):
        if not i % max(20_000, len(todo) // 8):
            print(f"[logic] 업무 규칙 {i:,}/{len(todo):,} 함수", flush=True)
        if sets[0].skip(fn):
            continue
        low = sets[0].text(fid)
        if len(low) <= 200_000:
            with contextlib.suppress(TooLong), within(SLOW):
                for s in sets:
                    try:
                        s.look(fid, fn, low)
                    except (Exception, TooLong) as e:  # noqa: BLE001 — 함수 하나를 읽지 못해도 나머지 규칙은 이어서 본다
                        fault(type(s).__name__, e, fn)
    out = []
    for s in sets:
        with spared(type(s).__name__):
            out += s.last()
    if bad := FAULTS[failed:]:
        print(f"[logic] 업무 규칙이 함수 {len(bad)}곳을 읽다가 실패해 그 함수만 건너뜀: {bad[0]}", flush=True)
    return out
