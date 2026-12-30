"""스마트 컨트랙트(솔리디티)의 결함.

  owner     주인만 해야 할 일을 누구나 부른다 (주인 바꾸기 · 계약 없애기 · 돈 꺼내기 · 새로 찍기 · 설정 바꾸기)
  init      초기화 함수를 누구나 (다시) 부른다 · 코드 교체를 누구나 한다
  reenter   돈을 보낸 뒤에 잔액을 줄인다 (재진입)
  origin    tx.origin 으로 사람을 가린다
  delegate  남이 고른 코드를 이 계약의 저장소에서 돌린다
  anycall   남이 고른 주소로 남이 고른 호출을 한다
  fromany   허락을 준 다른 사람의 토큰을 누구나 옮긴다
  unsent    보내기에 실패해도 그대로 넘어간다
  random    블록 값으로 난수를 만든다
  sigzero / sigreplay / sigdomain   서명 확인의 빈틈
  callback  거래소 · 대출 계약만 불러야 할 함수를 누구나 부른다
  price / stale / slip   움직일 수 있는 시세 · 오래된 시세 · 아무 값에나 바꾸기
  overflow · msgvalue · strict · stuck · front · selfsend · firstin · nolen · copy · private · packed
  pointer   초기화하지 않은 저장소 변수(0.5 앞) · leftover 맵이 남는 삭제

쓰는 정규식은 낱말을 자르는 것 하나(solread._TOK)뿐이다."""
from __future__ import annotations

from ..common import is_test_file, unshipped
from .abuse import words_of
from .graph import Graph
from .solread import Contract, Fn, Repo, load

_OWNERISH = frozenset(("owner", "owners", "admin", "admins", "creator", "governance", "governor", "gov", "authority", "authorized", "minter", "minters", "operator", "operators", "controller", "guardian", "keeper", "manager", "master", "ceo", "cfo", "coo",
                       "root", "wallet", "treasury", "implementation", "logic", "role", "roles", "signer", "signers", "validator", "validators", "deployer", "timelock", "executor", "dao", "multisig", "beneficiary", "whitelist"))
_BOSS = frozenset(("owner", "admin", "governance", "governor", "gov", "minter", "operator", "controller", "guardian", "keeper", "manager", "implementation", "signer", "treasury"))
_GUARDWORD = frozenset(("only", "auth", "authorized", "authorised", "requires", "restricted", "owner", "admin", "governance", "role", "permission", "permissioned", "minter", "keeper", "operator", "timelock", "guardian", "allowed", "whitelisted", "authenticated"))
_ONCE = frozenset(("initializer", "reinitializer", "onlyinitializing", "initonce", "notinitialized", "onlyonce"))
_LOCK = frozenset(("nonreentrant", "lock", "noreentrancy", "noreentrant", "mutex", "reentrancyguard", "synchronized", "nonreentrantview", "reentrancylock", "nonreentrancy"))
_CONFIG = frozenset(("fee", "fees", "price", "rate", "oracle", "router", "treasury", "implementation", "logic", "paused", "limit", "reward", "rewards", "token", "signer", "vault", "bridge", "endpoint", "pool", "cap", "ratio", "tax", "uri", "beneficiary",
                     "receiver", "recipient", "registry", "factory", "collateral", "threshold", "multiplier"))
_LOW = frozenset(("call", "send", "delegatecall", "callcode", "staticcall"))
_BLOCK = frozenset(("timestamp", "number", "difficulty", "prevrandao", "coinbase", "gaslimit", "blockhash"))
_LUCK = frozenset(("random", "rand", "rnd", "seed", "lucky", "luck", "winner", "winning", "roll", "dice", "entropy", "lottery", "jackpot", "guess", "flip", "coin", "spin", "draw", "raffle", "randomness", "secret", "answer", "result", "outcome", "won", "win", "wins", "salt", "chance"))
_CALLBACKS = frozenset(("uniswapv2call", "uniswapv3swapcallback", "uniswapv3flashcallback", "uniswapv3mintcallback", "pancakecall", "pancakev3swapcallback", "pancakev3flashcallback", "executeoperation", "onflashloan", "receiveflashloan", "callfunction",
                        "rawfulfillrandomness", "rawfulfillrandomwords", "lzreceive", "ccipreceive", "algebraswapcallback", "biswapcall", "joecall", "solidlycall", "sushicall", "dppflashloancall", "dvmflashloancall", "dspflashloancall", "unlockcallback",
                        "_nonblockinglzreceive", "nonblockinglzreceive", "receivewormholemessages", "tokensreceived"))
_SWAPS = frozenset(("swapexacttokensfortokens", "swapexactethfortokens", "swapexacttokensforeth", "swapexacttokensfortokenssupportingfeeontransfertokens", "swapexactethfortokenssupportingfeeontransfertokens",
                    "swapexacttokensforethsupportingfeeontransfertokens", "addliquidity", "addliquidityeth", "removeliquidity", "removeliquidityeth", "exactinputsingle", "exactinput", "exchange", "exchange_underlying", "add_liquidity", "remove_liquidity_one_coin"))
_KEY = frozenset(("if", "for", "while", "return", "require", "assert", "revert", "new", "emit", "else", "do", "try", "catch", "returns", "assembly", "unchecked", "delete", "mapping", "function", "throw", "is", "import", "using"))
_ASSIGN = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^="))
_ZERO = frozenset(("0", "0x0", "0x0000000000000000000000000000000000000000"))
_ENDS = ("return", "throw")
_ASIDE = ("/node_modules/", "/test/", "/tests/", "/mock/", "/mocks/", "/forge-std/", "/ds-test/", "/openzeppelin-contracts/", "/openzeppelin-contracts-upgradeable/", "/@openzeppelin/", "/solmate/", "/solady/", "/artifacts/", "/typechain/", "/testutil/", "/testing/", "/examples/",
          "/testdata/", "/harness/", "/certora/", "/echidna/", "/fuzz/")
CWE = {"owner": 284, "init": 665, "reenter": 841, "origin": 477, "delegate": 829, "anycall": 284, "fromany": 285, "unsent": 252, "random": 330, "sigzero": 347, "sigreplay": 294, "sigdomain": 347, "callback": 284, "price": 682, "stale": 672, "slip": 682,
       "overflow": 190, "msgvalue": 837, "strict": 697, "stuck": 400, "front": 362, "selfsend": 682, "firstin": 682, "nolen": 345, "copy": 665, "private": 767, "packed": 294, "round": 682, "eoa": 670, "pointer": 824, "leftover": 459}


class Call:
    """부르기 하나. recv: 받는 쪽 식의 범위, opts: value · gas, args: 인자 범위들"""
    __slots__ = ("name", "recv", "opts", "args", "a", "z")

    def __init__(self, name, recv, opts, args, a, z):
        self.name, self.recv, self.opts, self.args, self.a, self.z = name, recv, opts, args, a, z


class Frame:
    """한 함수를 읽는 자리. me: 부른 사람이 든 이름들, given: 부른 사람이 고른 값이 든 이름들"""
    __slots__ = ("fn", "f", "me", "given", "alias", "types", "depth", "site")

    def __init__(self, fn: Fn, me: set, given: set, depth: int, site: int = 0):
        self.fn, self.f, self.me, self.given, self.depth, self.site = fn, fn.home.file, me, given, depth, site          # site: 맨 바깥 함수에서 부른 줄
        self.alias, self.types = {}, {n: t for t, n in [*fn.params, *fn.rets] if n}


class Cond:
    __slots__ = ("fr", "a", "z", "want", "line")

    def __init__(self, fr, a, z, want, line):
        self.fr, self.a, self.z, self.want, self.line = fr, a, z, want, line


class Step:
    """실행 순서대로 늘어놓은 문장 하나. conds: 여기까지 왔으면 참인 조건들"""
    __slots__ = ("s", "fr", "conds", "loops", "free", "a", "z", "k")

    def __init__(self, s, fr, conds, loops, free, a, z, k):
        self.s, self.fr, self.conds, self.loops, self.free, self.a, self.z, self.k = s, fr, conds, loops, free, a, z, k

    @property
    def line(self) -> int:
        return self.fr.f.N[self.a] if self.a < self.z else self.s.line


class Eye:
    """계약 하나를 보는 눈"""

    def __init__(self, R: Repo, c: Contract):
        self.R, self.c = R, c
        self.vars, self.fns, self.mods = R.vars(c), R.fns(c), R.mods(c)
        self._auth = self._target = self._piles = self._players = self.hole = None

    # ------------------------------------------------------------------ 식 읽기
    @staticmethod
    def back(f, i: int) -> int:
        """i 에서 끝나는 식의 처음: a.b[c].d(e) 의 e) → a"""
        T = f.T
        while i > 0:
            if T[i] in (")", "]"):
                j = f.pair.get(i)
                if j is None or j == 0:
                    return i
                p = T[j - 1]
                if p.isidentifier() and p not in _KEY or p in (")", "]"):
                    i = j - 1
                    continue
                return j
            if i >= 2 and T[i - 1] == ".":
                i -= 2
                continue
            return i
        return i

    def calls(self, f, a: int, z: int) -> list:
        T, out = f.T, []
        for i in range(a, z):
            if T[i] != "(" or i == a or i not in f.pair:
                continue
            j, opts = i - 1, {}
            while j > a:
                if T[j] == "}" and j in f.pair:
                    o = f.pair[j]
                    opts.update({T[p]: (p + 2, q) for p, q in f.split(o + 1, j) if q > p + 1 and T[p + 1] == ":"})
                    j = o - 1
                elif T[j] == ")" and j in f.pair and T[f.pair[j] - 1] in ("value", "gas") and T[f.pair[j] - 2] == ".":
                    p = f.pair[j]
                    opts[T[p - 1]] = (p + 1, j)
                    j = p - 3
                else:
                    break
            end = f.pair[i]
            if not T[j].isidentifier() or T[j] in _KEY:
                continue
            if T[j] in ("value", "gas") and T[j - 1] == "." and end + 1 < len(T) and (T[end + 1] == "(" or T[end + 1] == "." and T[end + 2] in ("value", "gas")):
                continue                                     # x.call.value(v)(…) 의 가운데 토막
            r = (self.back(f, j - 2), j - 1) if j >= 2 and T[j - 1] == "." else (j, j)
            out.append(Call(T[j], r, opts, f.split(i + 1, end), r[0], end + 1))
        return out

    @staticmethod
    def assigned(f, a: int, z: int):
        """대입 → (왼쪽 범위, 연산, 오른쪽 범위) 또는 None"""
        T, i = f.T, a
        if a < z and T[a] == "delete":
            return (a + 1, z), "delete", (z, z)
        while i < z:
            t = T[i]
            if t in _ASSIGN:
                return (a, i), t, (i + 1, z)
            if t in ("++", "--"):
                return ((a, i) if i > a else (i + 1, z)), t, (z, z)
            i = f.pair.get(i, i) + 1 if t in ("(", "[", "{") else i + 1
        return None

    @staticmethod
    def declared(f, a: int, z: int) -> list:
        """새로 만드는 지역 변수 → [(이름, 형, storage 인가)]"""
        T = f.T
        parts = f.split(a + 1, f.pair.get(a, z)) if T[a] == "(" else [(a, z)]
        out = []
        for p, q in parts:
            ids = [i for i in range(p, q) if T[i].isidentifier()]
            if len(ids) >= 2 and T[ids[-1] - 1] != "." and (T[ids[-1] - 1].isidentifier() or T[ids[-1] - 1] in ("]", ")")) and T[p] not in ("new", "delete"):
                out.append((T[ids[-1]], f.text(p, ids[-1]), "storage" in T[p:q] or T[p] == "var"))
        return out

    def names(self, f, a: int, z: int) -> set:
        """범위 안의 이름들 (점 뒤의 칸 이름은 빼고)"""
        T = f.T
        return {T[i] for i in range(a, z) if T[i].isidentifier() and (i == 0 or T[i - 1] != ".")}

    def is_me(self, fr: Frame, a: int, z: int) -> bool:
        """이 식이 부른 사람 자신인가: msg.sender · _msgSender() · payable(msg.sender)"""
        T = fr.f.T
        while z - a > 3 and T[a] in ("payable", "address") and T[a + 1] == "(" and fr.f.pair.get(a + 1) == z - 1:
            a, z = a + 2, z - 1
        if z - a == 3 and T[a] in ("msg", "tx") and T[a + 2] in ("sender", "origin"):
            return True
        if z - a == 3 and T[a] in ("_msgSender", "msgSender") and T[a + 1] == "(":
            return True
        return z - a == 1 and T[a] in fr.me

    def has_me(self, fr: Frame, a: int, z: int) -> bool:
        T = fr.f.T
        return any(T[i] in ("msg", "tx") and i + 2 < z and T[i + 2] in ("sender", "origin") or T[i] in ("_msgSender", "msgSender") or T[i] in fr.me and (i == 0 or T[i - 1] != ".") for i in range(a, z))

    def chosen(self, fr: Frame, a: int, z: int) -> bool:
        """부른 사람이 고른 값이 들어 있는가"""
        f, T, i = fr.f, fr.f.T, a
        while i < z:
            t = T[i]
            if t == "[" and i > a and self.state(fr, self.back(f, i - 1), i):          # rewards[recipient]: 저장된 값이다
                i = f.pair.get(i, i) + 1
                continue
            if t in fr.given and T[i - 1] != "." or t == "msg" and T[i + 2:i + 3] == ["data"] and T[i + 3:i + 5] != [".", "length"]:
                return True
            i += 1
        return False

    def state(self, fr: Frame, a: int, z: int) -> str:
        """이 식이 가리키는 상태 변수의 이름 (users[id].x → users, 저장소를 가리키는 지역 변수도 푼다)"""
        T = fr.f.T
        n = T[a] if a < z else ""
        if n in fr.alias:
            return fr.alias[n]
        return n if n in self.vars and n not in fr.types else ""

    def reads(self, fr: Frame, a: int, z: int) -> set:
        out = set()
        for n in self.names(fr.f, a, z):
            if n in fr.alias:
                out.add(fr.alias[n])
            elif n in self.vars and n not in fr.types:
                out.add(n)
        return out

    # ------------------------------------------------------------------ 실행 순서로 펼치기
    def steps(self, fn: Fn) -> list:
        fr = Frame(fn, set(), {n for _t, n in fn.params if n}, 0)
        out, conds = [], []
        for name, args in fn.mods:
            m = self.mods.get(name)
            if m is not None:
                conds = self._through(fr, m, args, conds, out, 0, False, {id(m)})
        self._run(fn.tree, fr, conds, out, 0, False, {id(fn)})
        return out

    def _through(self, fr: Frame, m: Fn, args: tuple, conds: list, out: list, loops: int, free: bool, on: set) -> list:
        """수식어를 거쳐 본문에 닿을 때 참인 조건들"""
        self.hole = None
        self._run(m.tree, self._enter(fr, m, fr.f.split(*args) if args != (0, 0) else [], fr.depth + 1), conds, out, loops, free, on)
        return conds if self.hole is None else self.hole

    def _enter(self, fr: Frame, fn: Fn, args: list, depth: int, site: int = 0) -> Frame:
        me, given = set(), set()
        for (_t, n), (a, z) in zip(fn.params, args):
            if n and self.is_me(fr, a, z):
                me.add(n)
            elif n and self.chosen(fr, a, z):
                given.add(n)
        new = Frame(fn, me, given, depth, fr.site or site)
        for (t, n), (a, z) in zip(fn.params, args):
            s = self.state(fr, a, z)
            if n and s and "storage" in fn.home.file.text(*fn.head):
                new.alias[n] = s
        return new

    def _inline(self, fr: Frame, a: int, z: int, conds: list, out: list, loops: int, free: bool, on: set) -> None:
        """이 식 안에서 부르는 저장소 안 함수의 문장을 먼저 늘어놓는다"""
        if fr.depth >= 4 or len(out) > 3000:
            return
        for c in self.calls(fr.f, a, z):
            own = c.recv[0] == c.recv[1] or fr.f.T[c.recv[0]:c.recv[1]] in (["super"], ["this"])
            fs = self.fns.get(c.name, []) if own else self._lib(fr.f.T[c.recv[0]:c.recv[1]], c.name)
            g = next((x for x in fs if len(x.params) == len(c.args) and x.z > x.a and x is not fr.fn), None)
            if g is None or id(g) in on:
                continue
            nf = self._enter(fr, g, c.args, fr.depth + 1, fr.f.N[c.a])
            inner = conds
            for name, args in g.mods:
                m = self.mods.get(name)
                if m is not None and id(m) not in on:
                    inner = self._through(nf, m, args, inner, out, loops, free, on | {id(m)})
            self._run(g.tree, nf, inner, out, loops, free, on | {id(g)})

    def _lib(self, recv: list, name: str) -> list:
        if len(recv) != 1:
            return []
        return [x for c in self.R.by.get(recv[0], []) if c.kind == "library" for x in c.fns if x.name == name]

    def _atoms(self, fr: Frame, a: int, z: int, want: bool, line: int) -> list:
        """a && b 가 참이면 둘 다 참, a || b 가 거짓이면 둘 다 거짓"""
        T, f = fr.f.T, fr.f
        while a < z and T[a] == "(" and f.pair.get(a) == z - 1:
            a, z = a + 1, z - 1
        if a < z and T[a] == "!" and (a + 1 < z and T[a + 1] == "(" and f.pair.get(a + 1) == z - 1):
            return self._atoms(fr, a + 2, z - 1, not want, line)
        parts = f.split(a, z, "&&" if want else "||")
        if len(parts) > 1:
            return [x for p, q in parts for x in self._atoms(fr, p, q, want, line)]
        return [Cond(fr, a, z, want, line)] if a < z else []

    def _run(self, tree: list, fr: Frame, conds: list, out: list, loops: int, free: bool, on: set) -> bool:
        """문장들을 차례로 펼친다. 늘 끝나 버리는 묶음이면 True"""
        f, T = fr.f, fr.f.T
        for s in tree:
            if len(out) > 3000:
                return False
            if s.z - s.a == 1 and T[s.a] == "_" and fr.fn.kind == "modifier":
                self.hole = list(conds)
                continue
            if s.k in ("expr", "return", "throw", "emit", "if", "while", "try"):
                self._inline(fr, s.a, s.z, conds, out, loops + (s.k == "while"), free, on)
            if s.k == "expr":
                self._note(fr, s)
            if s.k == "expr" and T[s.a] in ("require", "assert") and s.a + 1 < s.z and T[s.a + 1] == "(":
                args = f.split(s.a + 2, f.pair.get(s.a + 1, s.z))
                if args:
                    out.append(Step(s, fr, tuple(conds), loops, free, *args[0], "cond"))
                    conds += self._atoms(fr, *args[0], True, s.line)
                continue
            if s.k in ("expr", "return", "emit", "asm"):
                out.append(Step(s, fr, tuple(conds), loops, free, s.a, s.z, s.k))
            if s.k in ("throw",) or s.k == "return":
                return True
            if s.k == "if":
                out.append(Step(s, fr, tuple(conds), loops, free, s.a, s.z, "cond"))
                yes, no = self._atoms(fr, s.a, s.z, True, s.line), self._atoms(fr, s.a, s.z, False, s.line)
                e1 = self._run(s.body, fr, [*conds, *yes], out, loops, free, on)
                e2 = self._run(s.other, fr, [*conds, *no], out, loops, free, on) if s.other else False
                back = fr.depth and any(x.k == "return" for x in s.body)          # 불려 온 함수의 return 은 부른 쪽을 끝내지 않는다
                if e1 and e2:
                    return True
                if e1 and not back:
                    conds += no
                elif e2:
                    conds += yes
            elif s.k in ("for", "while"):
                a, z = s.a, s.z
                if s.k == "for":
                    ps = f.split(s.a, s.z, ";")
                    if ps and self.assigned(f, *ps[0]):
                        self._declare(fr, *ps[0])
                    a, z = ps[1] if len(ps) > 1 else (s.a, s.a)
                    out.append(Step(s, fr, tuple(conds), loops, free, s.a, s.z, "loop"))
                else:
                    out.append(Step(s, fr, tuple(conds), loops, free, s.a, s.z, "cond"))
                self._run(s.body, fr, [*conds, *self._atoms(fr, a, z, True, s.line)], out, loops + 1, free, on)
            elif s.k in ("block", "unchecked", "try"):
                if s.k == "try":
                    out.append(Step(s, fr, tuple(conds), loops, free, s.a, s.z, "expr"))
                end = self._run(s.body, fr, conds if s.k != "try" else list(conds), out, loops, free or s.k == "unchecked", on)
                if s.other:
                    self._run(s.other, fr, list(conds), out, loops, free, on)
                if end and s.k != "try":
                    return True
        return False

    def _note(self, fr: Frame, s) -> None:
        """지역 변수에 무엇이 들었는지 적어 둔다"""
        got = self.assigned(fr.f, s.a, s.z)
        if got is None:
            for n, t, _st in self.declared(fr.f, s.a, s.z):
                fr.types[n] = t
            return
        (a, z), op, (p, q) = got
        self._declare(fr, a, q)
        if op != "=":
            return
        T = fr.f.T
        n = T[z - 1] if T[a] != "(" else ""
        if n and (n in fr.types or n in fr.me | fr.given) and n not in fr.alias:
            if self.is_me(fr, p, q):
                fr.me.add(n)
            elif self.chosen(fr, p, q) and not self.calls(fr.f, p, q):
                fr.given.add(n)
            elif z - a == 1:
                fr.me.discard(n)
                fr.given.discard(n)

    def _declare(self, fr: Frame, a: int, z: int) -> None:
        got = self.assigned(fr.f, a, z)
        lhs = got[0] if got else (a, z)
        for n, t, st in self.declared(fr.f, *lhs):
            if st and got and (v := self.state(fr, *got[2])):
                fr.alias[n] = v
            else:
                fr.types[n] = t

    # ------------------------------------------------------------------ 조건의 뜻
    def kind(self, c: Cond, deep: int = 0) -> tuple:
        """조건 하나가 부른 사람을 어떻게 가리는가 → (종류, 견준 상태 변수들)
        who 정해 둔 사람인가 · own 그 사람의 것인가 · sig 서명 · 증명 · once 한 번만 · 빈 글 그 밖"""
        fr, f, T, a, z, want = c.fr, c.fr.f, c.fr.f.T, c.a, c.z, c.want
        if a < z and T[a] == "!":
            return self.kind(Cond(fr, a + 1, z, not want, c.line), deep)
        op = next((i for i in range(a, z) if T[i] in ("==", "!=", ">=", "<=", ">", "<") and self._flat(f, a, i)), -1)
        got = self._sig(fr, a, z)
        if got:
            return "sig", set()
        if op < 0:
            parts = f.split(a, z, "||")
            if want and len(parts) > 1:                       # 둘 가운데 하나만 맞으면 된다: 하나라도 아무나면 아무나다
                ks = [self.kind(Cond(fr, p, q, True, c.line), deep) for p, q in parts]
                return (ks[0][0], set().union(*(k[1] for k in ks))) if all(k[0] for k in ks) else ("", set())
            if self.has_me(fr, a, z):
                return ("who", self.reads(fr, a, z)) if want else ("", set())
            for k in self.calls(f, a, z) if deep < 3 else ():
                if k.recv[0] != k.recv[1] and T[k.recv[0]:k.recv[1]] not in (["this"], ["super"]):
                    continue
                g = next((x for x in self.fns.get(k.name, []) if len(x.params) == len(k.args) and x.z > x.a), None)
                if g is None:
                    if want and words_of(k.name) & _GUARDWORD:
                        return "who", set()
                    continue
                r = self.answers(self._enter(fr, g, k.args, fr.depth + 1), deep + 1)
                if r[0]:
                    return r if want or r[0] == "once" else ("", set())
            if not want and z - a == 1 and self.state(fr, a, z):
                return "once", {self.state(fr, a, z)}
            return "", set()
        eq = T[op] == "==" and want or T[op] == "!=" and not want
        ne = T[op] == "!=" and want or T[op] == "==" and not want
        L, Rr = (a, op), (op + 1, z)
        for x, y in ((L, Rr), (Rr, L)):
            if self.is_me(fr, *x):
                if self._zero(f, *y) or self.is_me(fr, *y):
                    return "", set()
                if eq:
                    if self.names(f, *y) & fr.given and not self.reads(fr, *y) and not self.calls(f, *y):
                        return "", set()                     # 부른 사람이 고른 값과 견준다
                    vs = self.reads(fr, *y)
                    return ("who" if vs or self.calls(f, *y) else ""), vs
                return "", set()
        if self.has_me(fr, a, z):
            if self._zero(f, *Rr) or self._zero(f, *L):
                return ("who" if ne or T[op] in (">", "<") and want else ""), self.reads(fr, a, z)
            if T[op] == "==" and T[op + 1:z] in (["true"], ["false"]):
                return ("who", self.reads(fr, a, z)) if (T[op + 1] == "true") == want else ("", set())
            return ("own" if not ne else ""), self.reads(fr, a, z)
        for x, y in ((L, Rr), (Rr, L)):
            if eq and self._zero(f, *y) and self.state(fr, *x):
                return "once", {self.state(fr, *x)}
            if eq and T[y[0]:y[1]] == ["false"] and self.state(fr, *x):
                return "once", {self.state(fr, *x)}
        return "", set()

    def _flat(self, f, a: int, i: int) -> bool:
        """a 와 i 사이에 닫히지 않은 괄호가 없는가"""
        return all(f.pair.get(k, k) < i for k in range(a, i) if f.T[k] in ("(", "[", "{"))

    def _zero(self, f, a: int, z: int) -> bool:
        T = f.T
        return z - a == 1 and T[a] in _ZERO or z - a == 4 and T[a] in ("address", "bytes32", "payable") and T[a + 2] in _ZERO

    def _sig(self, fr: Frame, a: int, z: int) -> bool:
        """서명이나 증명을 확인하는 식인가"""
        for k in self.calls(fr.f, a, z):
            w = words_of(k.name)
            if k.name in ("ecrecover", "isValidSignatureNow", "isValidSignature", "recover", "tryRecover") or w & {"signature", "proof", "merkle", "sig", "permit"} and w & {"verify", "check", "is", "valid", "validate", "recover"} or \
                    k.name == "verify" and fr.f.T[k.recv[0]] in ("MerkleProof", "ECDSA", "SignatureChecker") or \
                    "recover" in w and k.args and any(words_of(t) & {"sig", "sigs", "signature", "signatures", "hash", "digest"} for p, q in k.args for t in fr.f.T[p:q] if t.isidentifier()):          # recoverSigner(해시, 서명)
                return True
        return any(fr.f.T[i] in self._signed(fr) for i in range(a, z))

    def _signed(self, fr: Frame) -> set:
        """서명에서 되살린 사람이 든 지역 변수: address signer = ecrecover(…)"""
        key = "\0signed"
        if key not in fr.types:
            fr.types[key] = ""
            got = set()
            for s in self._all(fr.fn.tree):
                r = self.assigned(fr.f, s.a, s.z) if s.k == "expr" else None
                if r and any(k.name in ("ecrecover", "recover", "tryRecover") for k in self.calls(fr.f, *r[2])):
                    got |= {n for n, _t, _st in self.declared(fr.f, *r[0])} or {fr.f.T[r[0][1] - 1]}
            fr.types[key] = "\0".join(sorted(got))
        return set(filter(None, fr.types[key].split("\0")))

    @staticmethod
    def _all(tree: list):
        stack = list(reversed(tree))
        while stack:
            s = stack.pop()
            yield s
            stack += reversed([*s.body, *s.other])

    def answers(self, fr: Frame, deep: int) -> tuple:
        """참거짓을 돌려주는 함수가 부른 사람을 가리는가: isOwner() { return msg.sender == owner; }"""
        best = "", set()
        for s in self._all(fr.fn.tree):
            if s.k == "return" and s.a < s.z:
                for x in self._atoms(fr, s.a, s.z, True, s.line):
                    k = self.kind(x, deep)
                    if k[0] in ("who", "own", "sig"):
                        return k
                    best = k if k[0] else best
            elif s.k == "if" and self.has_me(fr, s.a, s.z):
                return "who", self.reads(fr, s.a, s.z)
            elif s.k == "expr" and not best[0] and (r := self.assigned(fr.f, s.a, s.z)) and self.has_me(fr, *r[2]) and (vs := self.reads(fr, *r[2])):
                best = "who", vs                             # uint i = ownerIndex[msg.sender]; if (i == 0) return;
        return best

    def guards(self, conds) -> dict:
        """조건들 → {종류: 상태 변수들}"""
        out: dict = {}
        for c in conds:
            k, vs = self.kind(c)
            if k:
                out.setdefault(k, set()).update(vs)
        return out

    def held(self, fn: Fn) -> str:
        """저장소에 없는 수식어 · 함수로 막은 것: onlyOwner · initializer · _checkOwner() → who · once · 빈 글"""
        for name, _args in fn.mods:
            low = name.lower()
            if low in _ONCE:
                return "once"
            if name not in self.mods and name not in self.R.by and (low.startswith("only") or words_of(name) & _GUARDWORD):
                return "who"
        for s in self._all(fn.tree):
            for k in self.calls(fn.home.file, s.a, s.z) if s.k == "expr" else ():
                w = words_of(k.name)
                if k.name not in self.fns and w & {"check", "only", "enforce", "require", "assert", "validate", "authorize"} and w & (_GUARDWORD | {"access", "auth"}):
                    return "who"
                if k.name in self.fns and all(x.z <= x.a for x in self.fns[k.name]) and w & {"check", "only", "authorize"}:
                    return "who"
        return ""

    def locked(self, fn: Fn, steps: list) -> bool:
        """재진입을 막는 자물쇠가 있는가"""
        for name, _args in fn.mods:
            if name.lower().replace("_", "") in _LOCK or words_of(name) & {"reentrant", "reentrancy", "lock", "mutex"}:
                return True
        for name in self.names(fn.home.file, fn.a, fn.z):
            if name.lower().replace("_", "") in ("nonreentrantbefore", "reentrancyguardentered"):
                return True
        flags = {self.state(c.fr, c.a, c.z) for st in steps[:12] for c in st.conds if not c.want and c.z - c.a == 1} - {""}
        flags |= {self.state(c.fr, c.a + 1, c.z) for st in steps[:12] for c in st.conds if c.want and c.z - c.a == 2 and c.fr.f.T[c.a] == "!"} - {""}
        for st in steps[:14]:
            r = self.assigned(st.fr.f, st.a, st.z) if st.k == "expr" else None
            if r and self.state(st.fr, *r[0]) in flags and st.fr.f.T[r[2][0]:r[2][1]] == ["true"]:
                return True
        return False

    # ------------------------------------------------------------------ 계약 전체에서 정해지는 것
    @property
    def auth(self) -> set:
        """누구인지 견주는 데 쓰는 상태 변수: 수식어 안에서 견주거나, 이름이 주인 · 관리자인 것"""
        if self._auth is None:
            self._auth = set()
            for m in self.mods.values():
                fr, conds, out = Frame(m, set(), set(), 1), [], []
                self.hole = None
                self._run(m.tree, fr, conds, out, 0, False, {id(m)})
                for c in {id(c): c for c in [*conds, *(self.hole or []), *(c for s in out for c in s.conds)]}.values():
                    k, vs = self.kind(c)
                    if k == "who":
                        self._auth |= vs
            for fs in self.fns.values():
                for fn in fs:
                    T = fn.home.file.T
                    if fn.z - fn.a > 6000 or "sender" not in T[fn.a:fn.z] and "_msgSender" not in T[fn.a:fn.z]:
                        continue
                    fr = Frame(fn, set(), {n for _t, n in fn.params if n}, 3)
                    for s in self._all(fn.tree):
                        if s.k == "if" or s.k == "expr" and T[s.a] == "require":
                            a, z = (s.a, s.z) if s.k == "if" else (fn.home.file.split(s.a + 2, s.z - 1) or [(s.a, s.a)])[0]
                            for w in (True, False) if s.k == "if" else (True,):
                                for c in self._atoms(fr, a, z, w, s.line):
                                    k, vs = self.kind(c, 2)
                                    if k == "who":
                                        self._auth |= {v for v in vs if words_of(v) & _OWNERISH}
            self._auth = {v for v in self._auth if v in self.vars and not self.vars[v].fixed}
        return self._auth

    @property
    def players(self) -> set:
        """아무나 제 주소를 넣을 수 있는 상태 변수: leader = msg.sender"""
        if self._players is None:
            self._players = set()
            for fs in self.fns.values():
                for fn in fs:
                    if fn.open and fn.kind == "function" and self.held(fn) != "who":
                        fr = Frame(fn, set(), {n for _t, n in fn.params if n}, 0)
                        for s in self._all(fn.tree):
                            r = self.assigned(fr.f, s.a, s.z) if s.k == "expr" else None
                            if r and r[1] == "=" and (v := self.state(fr, *r[0])) and v not in self.auth and (self.is_me(fr, *r[2]) or self.has_me(fr, *r[2])):
                                self._players.add(v)
        return self._players

    @property
    def piles(self) -> set:
        """막지 않은 함수가 push 하는 배열"""
        if self._piles is None:
            self._piles = set()
            for fs in self.fns.values():
                for fn in fs:
                    f = fn.home.file
                    if fn.open and "push" in f.T[fn.a:fn.z] and self.held(fn) != "who" and not any(words_of(m) & _GUARDWORD for m, _a in fn.mods):
                        self._piles |= {f.T[k.recv[0]] for k in self.calls(f, fn.a, fn.z) if k.name == "push" and f.T[k.recv[0]] in self.vars}
        return self._piles

    @property
    def targets(self) -> set:
        """이 계약이 부르는 다른 계약의 주소가 든 상태 변수"""
        if self._target is None:
            self._target = set()
            for fs in self.fns.values():
                for fn in fs:
                    f = fn.home.file
                    for k in self.calls(f, fn.a, fn.z):
                        if k.recv[0] < k.recv[1]:
                            self._target |= {n for n in self.names(f, *k.recv) if n in self.vars and "mapping" not in self.vars[n].type and k.name not in ("push", "pop", "add", "sub", "mul", "div", "transfer", "send", "balance")}
        return self._target


class Contracts:
    def __init__(self, L):
        self.L, self.g, self.out, self.seen, self.E = L, L.g, [], {}, None

    # ------------------------------------------------------------------ 저장소마다
    def repo(self, repo: str) -> None:
        files = []
        for rel, _size, _time in (self.g.inventory.get(repo) or {}).get("solidity") or []:
            low = "/" + rel.lower()
            if not (any(d in low for d in _ASIDE) or low.endswith((".t.sol", ".s.sol")) or is_test_file(rel) or low.startswith("/lib/") or unshipped(rel) or Graph._NONPROD_DIR2.search(rel)):
                files.append(rel)
        if not files:
            return
        R = load(self.g.root, repo, files)
        for f in R.files:
            for c in f.contracts:
                if c.kind == "interface" or c.name.startswith(("Mock", "Test", "Attack", "Exploit", "Malicious")) or c.name.endswith(("Mock", "Test", "Harness", "Attack", "Exploit")):
                    continue
                self.contract(R, c)

    def contract(self, R: Repo, c: Contract) -> None:
        E = self.E = Eye(R, c)
        for fn in c.fns:
            if fn.z <= fn.a or fn.z - fn.a > 20_000:
                if fn.a and fn.z == fn.a and fn.name == "_authorizeUpgrade":              # function _authorizeUpgrade(address) internal override {}
                    self.upgrade(E, fn, E.steps(fn))
                continue
            if fn.kind == "constructor":
                for st in E.steps(fn):                       # 배포할 때 정한 난수도 그 블록의 값이라 누구나 다시 셈한다
                    if st.fr.fn is fn and st.k == "expr":
                        self.luck(E, fn, st, E.calls(st.fr.f, st.a, st.z))
                continue
            steps = E.steps(fn)
            for st in steps:
                self.anywhere(E, fn, st)
                self.leftover(E, fn, st)
            self.pointer(E, fn)
            if fn.open and "view" not in fn.mut and "pure" not in fn.mut:
                held = E.held(fn)
                self.mine(E, fn, steps, held)
                self.money(E, fn, steps, held)
                self.sums(E, fn, steps, held)
            elif not fn.open:
                self.upgrade(E, fn, steps)
        for m in c.mods.values():
            fr, out = Frame(m, set(), set(), 1), []
            E._run(m.tree, fr, [], out, 0, False, {id(m)})
            for st in out:
                self.anywhere(E, m, st)
        self.secrets(E, c)

    # ------------------------------------------------------------------ 후보 하나
    def add(self, sub: str, fn: Fn, f, line: int, prio: str, score: int, title: str, flags: list, ev: list, ask: list, how: str = "") -> None:
        from .logic import _ev, _key
        k = (f.repo, f.path, line, sub)
        old = self.seen.get(k)
        if old is not None:
            if old["priority"] <= prio:
                if fn and fn.open and len(old["evidence"]) < 5 and all(v["line"] != fn.line for v in old["evidence"]):
                    old["evidence"].append(_ev("fn", "이 함수로도 들어온다", f.repo, fn.home.file.path, fn.line, fn.home.file.code(fn.line)))
                return
            self.out.remove(old)
        home = fn.home if fn else None
        lab = fn.label if fn else ""
        say = f"{fn.name}({', '.join(t.split(' ')[0].replace('address payable', 'address') for t, _n in fn.params)})" if fn and fn.kind == "function" else ""
        req = f"# 웹 요청이 아니라 지갑으로 거래를 보내 부른다 (foundry 의 cast, 복제한 체인에서 시험)\ncast send {{{{CONTRACT}}}} \"{say}\"" + "".join(f" <{n or t}>" for t, n in fn.params) + " --private-key {{KEY}} --rpc-url {{RPC}}" if say and fn.open else ""
        row = {"key": _key("CONTRACT", f.repo, f.path, lab, sub, line - (fn.line if fn else 0)), "type": "CONTRACT", "cat": "CONTRACT", "priority": prio, "score": score, "title": f"{lab or f.path} — {title}",
               "repo": f.repo, "file": f.path, "line": line, "fid": "", "fn": lab, "entry": {"method": None, "path": None, "framework": None, "file": f.path, "line": fn.line if fn else line, "exposure": "", "auth": "", "auth_detail": "", "external_paths": []},
               "flags": flags, "evidence": [_ev(kind, what, f.repo, (x or f).path, no, (x or f).code(no)) for kind, what, x, no in ev][:8], "facts": {"rule": sub, "contract": home.name if home else "", "auth": None, "spots": self._spots(fn, f)}, "questions": ask, "cwe": CWE.get(sub),
               "request_template": req + (f"\n\n# DAST: {how}" if how and req else "")}
        self.seen[k] = row
        self.out.append(row)

    # ------------------------------------------------------------------ 어느 함수에서든
    def anywhere(self, E: Eye, fn: Fn, st: Step) -> None:
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        if fr.fn is not fn:
            return                                           # 불려 온 함수는 제 차례에 본다
        if st.k in ("cond", "return") and "origin" in T[st.a:st.z]:
            self.origin(E, fn, st)
        if st.k in ("expr", "return", "cond", "emit"):
            cs = E.calls(f, st.a, st.z)
            self.unsent(E, fn, st, cs)
            self.luck(E, fn, st, cs)
            self.quotes(E, fn, st, cs)
            self.small(E, fn, st, cs)

    def small(self, E: Eye, fn: Fn, st: Step, cs: list) -> None:
        """그 자체로는 약한 것들 (낮은 순위로 남긴다)"""
        f, T = st.fr.f, st.fr.f.T
        if st.k == "expr" and len(cs) and (k := cs[0]).name in ("transfer", "transferFrom") and len(k.args) == (2 if k.name == "transfer" else 3) and k.a == st.a and k.z == st.z and k.recv[0] < k.recv[1] and T[k.recv[0]] not in ("super", "this"):
            t = f.text(*k.recv)
            ty = E.vars[T[k.recv[0]]].type if T[k.recv[0]] in E.vars else st.fr.types.get(T[k.recv[0]], "") or t
            if any(w in ty for w in ("ERC20", "IERC", "Token", "token")) and "721" not in ty:
                self.add("unsent", fn, f, f.N[k.a], "P3", 5, "토큰 보내기의 결과를 보지 않는다", [f"`{t[:50]}.{k.name}` 이 거짓을 돌려주는 토큰(실패해도 멈추지 않는 것)이면 보내지 않고도 보낸 것으로 친다"], [("sink", "결과를 보지 않는 보내기", None, f.N[k.a])], ["`SafeERC20` 을 쓰거나 결과를 `require` 로 보는가?"])
        if st.k in ("expr", "return"):
            for i in range(st.a, st.z):
                if T[i] == "/" and i + 2 < st.z:
                    j = E.back(f, i - 1)
                    e = self._ahead(f, i + 1, st.z)
                    e += e < st.z and T[e] == ")" and T[j - 1:j] == ["("]
                    if e < st.z and T[e] == "*" and "%" not in T[st.a:st.z]:
                        self.add("round", fn, f, f.N[i], "P3", 4, "나눈 뒤에 곱해 끝자리를 잃는다", ["정수 나눗셈은 나머지를 버린다 — 먼저 나누면 작은 값은 0 이 된다"], [("sink", "나눈 뒤 곱하는 곳", None, f.N[i])], ["먼저 곱하고 나눌 수 있는가?"])
                        break
        if st.k == "cond" and any(k.name.lower() in ("iscontract", "extcodesize") and k.args and E.is_me(st.fr, *k.args[0]) for k in cs) or st.k == "cond" and any(T[i:i + 7] == ["msg", ".", "sender", ".", "code", ".", "length"] for i in range(st.a, st.z)):
            self.add("eoa", fn, f, st.line, "P3", 5, "계약이 부르지 못하게 막은 것을 피할 수 있다", ["계약의 생성자 안에서 부르면 코드 크기가 아직 0 이라 사람 지갑으로 보인다"], [("sink", "코드 크기로 가리는 곳", None, st.line)], ["이 확인에 기대어 막는 것이 무엇인가?"])

    def origin(self, E: Eye, fn: Fn, st: Step) -> None:
        f, T = st.fr.f, st.fr.f.T
        for i in range(st.a, st.z - 2):
            if T[i] != "tx" or T[i + 2] != "origin":
                continue
            p, n = T[i - 1] if i > st.a else "", T[i + 3] if i + 3 < st.z else ""
            if p not in ("==", "!=") and n not in ("==", "!="):
                continue
            o = (E.back(f, i - 2), i - 1) if p in ("==", "!=") else (i + 4, st.z)
            if E.is_me(st.fr, *o) or T[o[0]:o[0] + 3] == ["msg", ".", "sender"] or T[o[0]] == "_msgSender":
                continue                                     # 사람 지갑이 바로 부르는지만 본다
            self.add("origin", fn, f, f.N[i], "P1", 10, "`tx.origin` 으로 주인인지 가린다", ["`tx.origin` 은 거래를 처음 시작한 지갑이다 — 중간에 낀 계약이 불러도 주인으로 보인다", "주인이 악성 계약을 한 번 건드리기만 해도 그 계약이 주인 행세를 한다"],
                     [("sink", "tx.origin 으로 견주는 곳", None, f.N[i])], ["`msg.sender` 로 바꿀 수 있는가?"], "주인 지갑이 공격 계약의 함수를 부르게 하고, 그 안에서 이 함수를 부른다.")
            return

    def unsent(self, E: Eye, fn: Fn, st: Step, cs: list) -> None:
        f, T = st.fr.f, st.fr.f.T
        if st.k != "expr":
            return
        low = [k for k in cs if k.name in _LOW and k.recv[0] < k.recv[1]]
        for k in low:
            if k.name == "send" and len(k.args) != 1 or k.name in _LOW - {"send"} and T[k.recv[1] - 1] in ("super",):
                continue
            r = E.assigned(f, st.a, st.z)
            if r is None:
                if k.a != st.a or k.z < st.z:                 # 다른 식의 일부다
                    continue
                how = "결과를 받지 않는다"
            else:
                got = [n for n, t, _s in E.declared(f, *r[0]) if t.startswith("bool")] or ([T[r[0][0]]] if r[0][1] - r[0][0] == 1 else [])
                if k.z != st.z or not got or got[0] in E.vars or any(T[i] == got[0] for i in range(st.z, fn.z)) or st.fr.fn.type_of(got[0]):
                    continue
                how = f"결과를 받은 `{got[0]}` 을 보지 않는다"
            pays = "value" in k.opts or k.name == "send"
            who = f.text(*k.recv)
            self.add("unsent", fn, f, f.N[k.z - 1] if f.N[k.a] != f.N[k.z - 1] and pays is None else f.N[k.a], "P2", 8 if pays else 7, "보내기에 실패해도 성공한 것처럼 이어 간다" if pays else "다른 계약 부르기에 실패해도 그대로 이어 간다",
                     [f"`{who[:60]}.{k.name}` 은 실패해도 멈추지 않고 거짓만 돌려준다 — {how}", "돈이 나가지 않았는데 나간 것으로 적히거나, 앞의 일이 되지 않았는데 다음 일이 된다"], [("sink", "결과를 보지 않는 부르기", None, f.N[k.a])],
                     ["실패하면 되돌리거나(`require`) 따로 적어 두는가?", "받는 쪽이 일부러 실패시킬 수 있는가?"], "돈을 받지 않는 계약을 받는 쪽으로 두고 부른 뒤 적힌 잔액을 본다.")

    def luck(self, E: Eye, fn: Fn, st: Step, cs: list) -> None:
        f, T, a, z = st.fr.f, st.fr.f.T, st.a, st.z
        at = [i for i in range(a, z) if T[i] == "now" and (i == 0 or T[i - 1] != ".") or T[i] in _BLOCK and i > 1 and (T[i - 1] == "." and T[i - 2] == "block") or T[i] == "blockhash"]
        if not at:
            return
        hashed = [k for k in cs if k.name in ("keccak256", "sha3", "sha256", "ripemd160") and any(k.a < i < k.z for i in at)]
        by_hash = [i for i in at if T[i] == "blockhash"]
        mod = any(T[i] == "%" for i in range(a, z))
        r = E.assigned(f, a, z)
        name = f.text(*r[0]).split("[")[0].split(" ")[-1] if r else ""
        lucky = words_of(name) & _LUCK or words_of(fn.name) & _LUCK
        if st.k == "cond" and by_hash and not hashed and not mod and any(T[i] == "==" for i in range(a, z)) and E.chosen(st.fr, a, z):
            return                                           # 최근 블록에 묶인 요청인지 본다: blockhash(n) == 받은 해시
        if not (by_hash and "blockhash" not in fn.name.lower() and (fn.kind != "constructor" or hashed or mod or lucky) or (hashed or mod and st.k != "cond") and (lucky or hashed and mod) or mod and st.k == "cond" and any(T[i] == "==" for i in range(a, z))):
            return
        if any(w in T[a:z] for w in ("chainid", "DOMAIN_SEPARATOR")) or not (lucky or mod) and fn.kind == "function" and {"view", "pure"} & fn.mut:
            return
        pays = any(k.name in ("transfer", "send", "call", "safeTransfer", "_mint", "_safeMint", "mint") for k in E.calls(f, fn.a, fn.z))
        self.add("random", fn, f, f.N[at[0]], "P1" if pays else "P2", 10 if pays else 8, "블록 값으로 난수를 만든다 — 미리 알 수 있다",
                 ["블록 번호 · 시각 · 해시는 같은 블록 안에서 누구에게나 같은 값이다", "공격 계약이 같은 계산을 먼저 해 보고 이길 때만 참여한다 (블록을 만드는 쪽은 값을 고를 수도 있다)"] + (["이 함수가 결과에 따라 돈 · 토큰을 준다"] if pays else []),
                 [("sink", "난수로 쓰는 블록 값", None, f.N[at[0]])], ["결과가 상금 · 추첨 · 희귀도에 쓰이는가?", "체인 밖의 검증 가능한 난수(VRF)나 약속-공개 방식을 쓸 수 있는가?"], "같은 식을 계산하는 계약을 만들어 이기는 블록에서만 부른다.")

    def quotes(self, E: Eye, fn: Fn, st: Step, cs: list) -> None:
        """시세 · 교환"""
        f, T = st.fr.f, st.fr.f.T
        for k in cs:
            low = k.name.lower()
            if low in ("getreserves", "slot0") and k.recv[0] < k.recv[1] and fn.name.lower() not in ("getreserves", "slot0"):
                w = words_of(fn.name)
                body = {t.lower() for t in T[fn.a:fn.z]}
                if w & {"price", "value", "rate", "quote", "oracle", "worth", "tvl", "borrow", "liquidate", "collateral", "mint"} or body & {"price", "latestprice", "collateral", "borrow", "liquidate"}:
                    self.add("price", fn, f, f.N[k.a], "P2", 9, "거래소의 지금 잔고로 값을 매긴다 — 한 거래 안에서 움직일 수 있다", [f"`{k.name}` 은 바로 지금의 값이다: 빌린 돈으로 크게 사고팔면 이 거래 동안만 값이 튄다", "튄 값으로 담보를 잡거나 찍어 내고 되돌리면 차액을 가져간다"],
                             [("sink", "지금 값을 읽는 곳", None, f.N[k.a])], ["이 값이 대출 · 발행 · 정산에 쓰이는가?", "시간 평균(TWAP)이나 외부 시세(체인링크)를 쓰는가?"], "플래시론으로 큰 교환을 한 뒤 같은 거래에서 이 값을 쓰는 함수를 부른다.")
            elif low == "latestrounddata" and st.k == "expr" and (r := E.assigned(f, st.a, st.z)):
                got = [n for n, _t, _s in E.declared(f, *r[0])]
                whole = f.split(r[0][0] + 1, r[0][1] - 1) if T[r[0][0]] == "(" else []
                late = {t.lower() for t in T[st.z:fn.z]}
                if not any(w in n.lower() for n in got for w in ("updated", "time")) or not any(n.lower() in late for n in got if "updated" in n.lower() or "time" in n.lower()):
                    self.add("stale", fn, f, f.N[k.a], "P2", 7, "받아 온 시세가 오래된 것인지 보지 않는다", ["`latestRoundData` 의 갱신 시각을 버린다" if len(got) < 5 or len(whole) != len(got) else "받은 갱신 시각을 쓰지 않는다", "시세 공급이 멈추면 옛값으로 빌리고 청산한다"],
                             [("sink", "시세를 받는 곳", None, f.N[k.a])], ["갱신 시각이 너무 오래됐으면 멈추는가?", "0 이나 음수 값을 거르는가?"])
            elif low in _SWAPS and k.recv[0] < k.recv[1] and "view" not in fn.mut:
                flat = [self._value(E, fn, f, p, q) for p, q in k.args]
                body = f.text(k.a, k.z)
                zero = low.startswith("swapexact") and (flat[1:2] == ["0"] or low in ("swapexactethfortokens", "swapexactethfortokenssupportingfeeontransfertokens") and flat[:1] in (["0"], ["1"])) or "amountOutMinimum:0" in body or \
                    low in ("exchange", "add_liquidity", "remove_liquidity_one_coin") and flat[-1:] == ["0"] or low.startswith(("addliquidity", "removeliquidity")) and flat.count("0") >= 2
                if zero:
                    self.add("slip", fn, f, f.N[k.a], "P2", 8, "아무리 적게 받아도 바꾼다 (최소 받을 양이 0)", ["받을 양의 하한이 0 이다", "거래가 대기하는 동안 앞뒤로 끼어들어 값을 밀어 놓으면 거의 0 을 받고도 거래가 된다 (샌드위치)"],
                             [("sink", "하한 없이 바꾸는 곳", None, f.N[k.a])], ["받을 양의 하한을 부르는 쪽이 정하는가?"], "같은 풀에서 앞뒤로 교환을 넣고 받은 양을 견준다.")

            elif low == "get_virtual_price" and k.recv[0] < k.recv[1] and not any(x.name in ("withdraw_admin_fees", "claim_admin_fees", "remove_liquidity") for x in E.calls(f, fn.a, fn.z)):
                self.add("price", fn, f, f.N[k.a], "P2", 8, "다른 계약의 셈이 끝나기 전의 값을 읽을 수 있다 (읽기 전용 재진입)", ["`get_virtual_price` 는 그 풀이 돈을 내보내는 도중에 부르면 부풀려진 값을 준다", "유동성을 빼는 도중에 이 함수를 불러 값을 크게 받아 낸다"],
                         [("sink", "값을 읽는 곳", None, f.N[k.a])], ["그 풀의 재진입 자물쇠를 먼저 확인하는가?"], "유동성을 빼며 돈을 받는 순간 이 함수를 부른다.")

    @staticmethod
    def _value(E: Eye, fn: Fn, f, p: int, q: int) -> str:
        """인자 하나의 글. 한 번만 넣은 지역 변수면 넣은 값으로 바꾼다"""
        if q - p == 1 and f.T[p].isidentifier():
            puts = [r for s in E._all(fn.tree) if s.k == "expr" and (r := E.assigned(f, s.a, s.z)) and f.T[r[0][1] - 1] == f.T[p]]
            if len(puts) == 1:
                return f.text(*puts[0][2])
        return f.text(p, q)

    def pointer(self, E: Eye, fn: Fn) -> None:
        """0.5 앞의 판: `Seed s;` 는 새 구조체가 아니라 저장소의 첫 칸을 가리킨다. s.x = … 가 계약의 변수를 덮어쓴다"""
        f, T = fn.home.file, fn.home.file.T
        ver = f.pragma[f.pragma.find("0.") + 2:].split(".")[0] if "0." in f.pragma else ""
        if not ver.isdigit() or int(ver) > 4:
            return
        types = {s for c in E.R.family(E.c) for s in c.structs}
        kept = {}
        for st in E._all(fn.tree):
            if st.k != "expr":
                continue
            r = E.assigned(f, st.a, st.z)
            if r is None and st.z - st.a >= 2 and "memory" not in T[st.a:st.z]:
                kept |= {n: st.line for n, t, _s in E.declared(f, st.a, st.z) if t in types or t.endswith("[]")}
            elif r and T[r[0][0]] in kept and r[0][1] - r[0][0] > 1:
                n = T[r[0][0]]
                self.add("pointer", fn, f, st.line, "P1", 11, "초기화하지 않은 저장소 변수에 적는다 — 계약의 첫 변수가 바뀐다", [f"`{n}` 은 새로 만든 것이 아니라 저장소의 0번 칸을 가리킨다 (이 판의 솔리디티는 `memory` 를 적지 않으면 그렇다)", "주인 · 비밀값처럼 앞에 적은 변수가 덮어써진다"],
                         [("sink", "저장소를 덮어쓰는 곳", None, st.line), ("decl", "`memory` 없이 선언한 곳", None, kept.pop(n))], ["`memory` 를 붙여야 하는 자리인가?", "계약의 첫 변수는 무엇인가?"], "이 함수를 부르기 앞뒤로 첫 변수의 값을 읽어 견준다.")

    def leftover(self, E: Eye, fn: Fn, st: Step) -> None:
        """맵을 품은 구조체를 지워도 맵은 남는다"""
        f, T = st.fr.f, st.fr.f.T
        if st.k != "expr" or T[st.a] != "delete" or not (v := E.state(st.fr, st.a + 1, st.z)):
            return
        kind = E.vars[v].type.replace(" ", "").split("=>")[-1].split(")")[0].split("[")[0]
        inner = next((c.structs[kind] for c in E.R.family(E.c) if kind in c.structs), {})
        left = [n for n, t in inner.items() if t.startswith("mapping")]
        if left and not any(n in T[fn.a:fn.z] for n in left):
            self.add("leftover", fn, f, f.N[st.a], "P3", 5, "지운 뒤에도 안에 든 맵은 남는다", [f"`{v}` 의 `{left[0]}` 은 맵이라 `delete` 로 지워지지 않는다", "같은 번호로 다시 만들면 전에 적은 표시(허락 · 투표 · 수령)가 살아 있다"],
                     [("sink", "지우는 곳", None, f.N[st.a])], ["같은 번호를 다시 쓸 수 있는가?", "남은 표시로 무엇이 풀리는가?"])

    @staticmethod
    def _layout(R: Repo, c: Contract) -> list:
        """저장소 칸의 차례: 윗대 계약의 변수부터"""
        return [(v.type, v.name) for x in reversed(R.family(c)) for v in x.vars.values() if not v.fixed]

    def collide(self, E: Eye, fn: Fn, k: Call, f, v: str) -> bool:
        """대리 호출한 함수가 적는 칸에 이 계약은 다른 변수를 두었는가"""
        T = f.T
        words = [T[i] for a, z in k.args for i in range(a, z)]
        name = next((w.strip("\"'").split("(")[0] for w in words if w[:1] in "\"'" and "(" in w), "") or next((words[i - 2] for i, w in enumerate(words) if w == "selector" and i > 2), "")
        mine = self._layout(E.R, E.c)
        for c in [c for cs in E.R.by.values() for c in cs if c.kind == "contract" and c is not E.c and any(x.name == name and x.z > x.a for x in c.fns)][:3] if name else ():
            theirs, X = self._layout(E.R, c), Eye(E.R, c)
            for x in c.fns:
                for _n, w, _t in self._changes(X, X.steps(x)) if x.name == name else ():
                    at = next((i for i, (_ty, n) in enumerate(theirs) if n == w), None)
                    if at is None or at >= len(mine) or mine[at] == theirs[at]:
                        continue
                    hit = mine[at][1]
                    hot = hit in E.auth or hit in E.targets or hit == v
                    self.add("delegate", fn, f, f.N[k.a], "P1" if hot else "P2", 12 if hot else 9, "대리 호출한 코드가 이 계약의 다른 변수를 덮어쓴다", [f"`{c.name}.{name}` 은 {at + 1}번째 변수 `{w}` 에 적는데, 이 계약의 {at + 1}번째 변수는 `{hit}` 이다", "대리 호출은 이름이 아니라 자리로 적는다"],
                             [("sink", "대리 호출하는 곳", None, f.N[k.a]), ("write", "그 코드가 적는 변수", c.file, X.vars[w].line), ("own", "덮어써지는 변수", E.vars[hit].home.file, E.vars[hit].line)], ["두 계약의 변수 차례를 맞출 수 있는가?"], "이 함수를 부른 뒤 덮어써지는 변수의 값을 읽는다.")
                    return True
        return False

    # ------------------------------------------------------------------ 누가 부르는가
    def mine(self, E: Eye, fn: Fn, steps: list, held: str) -> None:
        low = fn.name.lower()
        init = words_of(fn.name) & {"init", "initialize", "initialise", "setup", "initializer", "reinitialize"} or low.startswith("init")
        if low in _CALLBACKS and not held:
            self.callback(E, fn, steps)
        told = False
        for st in steps:
            fr, f, T = st.fr, st.fr.f, st.fr.f.T
            if st.k not in ("expr", "return", "cond"):
                continue
            cs = E.calls(f, st.a, st.z)
            hot = [k for k in cs if k.name in ("selfdestruct", "suicide", "delegatecall", "callcode", "transferFrom", "safeTransferFrom", "_mint", "_burn", "_setupRole", "_grantRole", "_transferOwnership", "_setImplementation", "_upgradeTo", "call", "transfer", "send",
                                               "safeTransfer", "sendValue", "safeTransferETH", "approve", "safeApprove", "forceApprove")]
            put = E.assigned(f, st.a, st.z) if st.k == "expr" else None
            if not hot and not put:
                continue
            g = E.guards(st.conds)
            who = held == "who" or "who" in g or "sig" in g
            for k in hot:
                self.act(E, fn, st, k, g, who, held, steps)
            if put and not who and not told and (held != "once") and "once" not in g:
                told = self.takes(E, fn, st, put, g, bool(init))

    def takes(self, E: Eye, fn: Fn, st: Step, put, g: dict, init: bool) -> bool:
        """주인 · 설정을 누구나 바꾸는가"""
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        (a, z), op, (p, q) = put
        v = E.state(fr, a, z)
        if not v or E.vars[v].fixed:
            return False
        var = E.vars[v]
        keyed = "mapping" in var.type or "[" in T[a:z]
        line = f.N[a]
        if "." in T[a:z] and T[z - 1] == "length":           # 배열 길이를 마음대로: 저장소 어디든 쓸 수 있다 (0.6 앞)
            if (op == "--" or E.chosen(fr, p, q) or op == "-=") and "own" not in g:
                self.add("owner", fn, f, line, "P1", 11, "배열 길이를 누구나 바꾼다 — 저장소 아무 데나 쓸 수 있다", ["길이를 0 아래로 내리거나 크게 늘리면 배열이 저장소 전체를 덮는다", "그다음 색인 쓰기로 주인 칸을 덮어쓴다"], [("sink", "길이를 바꾸는 곳", None, line)] +
                         [("write", "색인으로 쓰는 곳", None, s.line) for s in E._all(fn.tree) if s.k == "expr" and s.line != line and T[s.a] == v and T[s.a + 1] == "["][:1],
                         ["길이를 바꾸는 함수를 막거나 `push` · `pop` 만 쓰는가?"], "길이를 바꾼 뒤 주인 변수의 저장소 자리를 가리키는 색인에 내 주소를 쓴다.")
                return True
            return False
        bare = v not in E.auth and not keyed and var.type.split(" ")[0] == "address" and words_of(v) & _BOSS and op == "=" and not self._bound(E, st.conds)
        if v in E.auth or bare:
            picked = E.names(f, a, z) & fr.given             # owners[_owner] 의 _owner
            if keyed and E.has_me(fr, a, z) and not E.chosen(fr, p, q) or op == "delete":
                return False
            if keyed and "[" in T[a:z] and "own" in g:
                return False
            mine = E.is_me(fr, p, q)
            if keyed and not picked and "push" not in T[a:z] and not mine:
                return False
            if not (mine or E.chosen(fr, p, q) or keyed and picked):
                return False
            busy = [c for c in st.conds if "msg" in (tt := c.fr.f.T[c.a:c.z]) and "value" in tt or v in tt]          # 돈을 더 내야 자리를 가져가는 놀이
            if busy and not init:
                return False
            old = fn.home.file.old and mine and not fn.params and not st.conds
            title = "초기화 함수를 누구나 부를 수 있다 — 먼저 부른 사람이 주인이 된다" if init else "누구나 주인이 될 수 있다" if mine or v in E.auth and not keyed else "누구나 권한을 줄 수 있다"
            flags = [f"`{v}` 는 이 계약이 누구인지 확인할 때 쓰는 값이다" if not bare else f"`{v}` 는 이름으로 보아 이 계약의 주인을 적어 두는 값이다 (이 계약 안에서 견주는 곳은 보이지 않는다)", "이 값을 바꾸는 데 아무 확인이 없다"]
            if old:
                flags.append("이름이 계약 이름과 달라 생성자가 아니라 누구나 부르는 함수가 됐다" if not init else "한 번만 불리게 막는 표시가 없다")
            elif init:
                flags.append("한 번만 불리게 막는 표시(`initializer` · `initialized`)가 없다")
            self.add("init" if init else "owner", fn, f, line, "P1", 13, title, flags, [("sink", "값을 바꾸는 곳", None, line), ("fn", "누구나 부르는 함수", None, fn.line)] + self._used(E, v),
                     ["배포할 때 같은 거래에서 불러 두는가? 그 뒤에 다시 부를 수 있는가?" if init else "주인만 부르게 막을 수 있는가?"], "아무 지갑으로 이 함수를 부른 뒤 주인만 할 수 있는 함수를 부른다.")
            return True
        if op == "=" and not keyed and E.chosen(fr, p, q) and fr.fn is fn and not st.conds or op == "=" and not keyed and E.chosen(fr, p, q) and not (g and "own" in g):
            w = words_of(v)
            plain = bool(E.names(f, p, q) & fr.given)
            if v in E.targets and plain:
                prio, score, why = "P1", 11, f"이 계약은 `{v}` 에 적힌 주소를 믿고 부른다"
            elif w & _CONFIG and plain and (init or words_of(fn.name) & {"set", "update", "change", "configure", "pause", "unpause"}):
                prio, score, why = "P2", 9, f"`{v}` 는 계약이 돌아가는 방식을 정하는 값이다"
            else:
                return False
            self.add("init" if init else "owner", fn, f, line, prio, score, "계약의 설정을 누구나 바꾼다", [why, "바꾸는 데 아무 확인이 없다"], [("sink", "값을 바꾸는 곳", None, line), ("fn", "누구나 부르는 함수", None, fn.line)],
                     ["주인만 부르게 막을 수 있는가?"], "아무 지갑으로 이 함수를 불러 값을 바꾼다.")
            return True
        return False

    @staticmethod
    def _used(E: Eye, v: str) -> list:
        """그 값으로 사람을 가리는 곳 하나"""
        for m in [*E.mods.values(), *(f for fs in E.fns.values() for f in fs)]:
            f = m.home.file
            at = next((i for i in range(m.a, m.z) if f.T[i] == v and any(t == "sender" for t in f.T[max(m.a, i - 8):i + 9])), None)
            if at is not None:
                return [("use", "이 값으로 사람을 가리는 곳", f, f.N[at])]
        return []

    def callback(self, E: Eye, fn: Fn, steps: list) -> None:
        f = fn.home.file
        if any("who" in E.guards(s.conds) or "own" in E.guards(s.conds) for s in steps) or any(E.has_me(s.fr, s.a, s.z) and s.k == "cond" for s in steps):
            return
        self_only = next((c for s in steps for c in s.conds if E.chosen(c.fr, c.a, c.z) and "this" in c.fr.f.T[c.a:c.z]), None)
        does = next((s for s in steps if s.k == "expr" and (any(k.name in ("transfer", "transferFrom", "safeTransfer", "safeTransferFrom", "approve", "call", "_mint", "mint", "delegatecall", "swap") for k in E.calls(s.fr.f, s.a, s.z)) or
                                                        (r := E.assigned(s.fr.f, s.a, s.z)) and E.state(s.fr, *r[0]))), None)
        if does is None:
            return
        self.add("callback", fn, f, fn.line, "P1", 11, "다른 계약만 불러야 할 콜백을 누구나 부른다", ["거래소 · 대출 계약이 돈을 보낸 뒤 부르는 함수인데 누가 불렀는지 보지 않는다", "인자를 꾸며 직접 부르면 이 계약이 가진 토큰이나 허락받은 토큰이 나간다"] + (["시작한 쪽(initiator)이 이 계약인지는 보지만 그 값도 부르는 쪽이 적는다"] if self_only else []),
                 [("fn", "콜백 함수", None, fn.line), ("sink", "이때 하는 일", does.fr.f, does.line)], ["`msg.sender` 가 정해 둔 풀 · 대출 계약인지 보는가?", "내가 시작한 거래인지(initiator) 보는가?"], "공격 계약에서 인자를 꾸며 이 함수를 직접 부른다.")

    @staticmethod
    def _bound(E: Eye, conds) -> bool:
        """적어 둔 것(상태 · 앞서 셈한 값)에 달린 조건이 있는가. 계약에 돈이 넉넉한지만 보는 것은 세지 않는다"""
        for c in conds:
            f, t = c.fr.f, c.fr.f.T[c.a:c.z]
            if "balance" in t or "balanceOf" in t and "this" in t:
                continue
            if E.reads(c.fr, c.a, c.z) or [k for k in E.calls(f, c.a, c.z) if k.name not in ("address", "payable", "uint256", "uint160", "type")] or E.names(f, c.a, c.z) & set(c.fr.types) - c.fr.given:
                return True
        return False

    def act(self, E: Eye, fn: Fn, st: Step, k: Call, g: dict, who: bool, held: str, steps: list) -> None:
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        line, nm = f.N[k.a], k.name
        free = not who and "own" not in g and held != "once" and "once" not in g
        at = [("fn", "누구나 부르는 함수", fn.home.file, fn.line)] if fr.fn is not fn or line != fn.line else []
        if nm in ("selfdestruct", "suicide"):
            if free:
                self.add("owner", fn, f, line, "P1", 13, "누구나 계약을 없앨 수 있다", ["부르는 사람을 확인하지 않고 계약을 없앤다", "남은 돈이 인자로 준 주소로 간다" if k.args and (E.chosen(fr, *k.args[0]) or E.is_me(fr, *k.args[0])) else "계약에 묶인 돈 · 기능이 모두 사라진다"],
                         [("sink", "계약을 없애는 곳", None, line), *at], ["주인만 부르게 막을 수 있는가?"], "아무 지갑으로 이 함수를 부른다 (반드시 복제한 체인에서).")
            return
        if nm in ("delegatecall", "callcode"):
            self.delegate(E, fn, st, k, free, at)
            return
        if nm == "call":
            if free and k.args and E.chosen(fr, *k.recv) and E.chosen(fr, *k.args[0]) and not self._literal(f, k.args[0]) and not self._bound(E, st.conds):
                self.add("anycall", fn, f, line, "P1", 11, "남이 고른 주소로 남이 고른 호출을 한다", ["부를 주소와 내용을 모두 부르는 사람이 정한다", "이 계약에 토큰을 맡기거나 쓰도록 허락한 사람의 것을 `transferFrom` 으로 가져간다"], [("sink", "그대로 부르는 곳", None, line), *at],
                         ["이 계약이 토큰을 갖거나 허락을 받는가?", "부를 수 있는 주소 · 함수를 정해 두었는가?"], "주소에 토큰 계약을, 내용에 `transferFrom(피해자, 나, 잔액)` 을 넣어 부른다.")
                return
            if "value" not in k.opts:
                return
        if nm in ("transferFrom", "safeTransferFrom"):
            self.fromany(E, fn, st, k, g, who, steps)
            return
        if not free:
            return
        if nm in ("_mint", "_burn") and len(k.args) >= 2 and k.recv[0] == k.recv[1]:
            to, much = k.args[0], k.args[1]
            if nm == "_mint" and E.chosen(fr, *much) and not self._paid(E, steps, st) and len(T[much[0]:much[1]]) <= 6 and not self._nft(E):
                self.add("owner", fn, f, line, "P1", 12, "누구나 토큰을 원하는 만큼 찍어 낸다", ["찍을 양을 부르는 사람이 정한다", "값을 받거나 권한을 보는 곳이 없다"], [("sink", "토큰을 찍는 곳", None, line), *at], ["주인이나 정해 둔 계약만 부르게 막을 수 있는가?"], "아무 지갑으로 큰 수량을 넣어 부른다.")
            elif nm == "_burn" and E.chosen(fr, *to) and not E.is_me(fr, *to) and "allowance" not in f.text(fn.a, fn.z).lower() and not self._tied(E, steps):
                self.add("owner", fn, f, line, "P1", 11, "누구나 남의 토큰을 태운다", ["태울 지갑을 부르는 사람이 정한다", "그 지갑의 허락을 보지 않는다"], [("sink", "토큰을 태우는 곳", None, line), *at], ["본인이나 허락받은 사람만 태우게 할 수 있는가?"], "남의 지갑 주소를 넣어 부른다.")
            return
        if nm in ("_setupRole", "_grantRole", "_transferOwnership", "_setImplementation", "_upgradeTo"):
            if any(E.chosen(fr, *x) or E.is_me(fr, *x) for x in k.args):
                self.add("owner", fn, f, line, "P1", 13, "누구나 권한을 가져간다" if "Impl" not in nm and "Upgrade" not in nm else "누구나 계약의 코드를 바꾼다", ["부르는 사람을 확인하지 않는다"], [("sink", "권한 · 코드를 바꾸는 곳", None, line), *at], ["주인만 부르게 막을 수 있는가?"], "아무 지갑으로 이 함수를 부른다.")
            return
        if nm in ("approve", "safeApprove", "forceApprove"):
            if k.recv[0] < k.recv[1] and k.args and E.chosen(fr, *k.args[0]) and T[k.recv[0]:k.recv[1]] != ["super"]:
                self.add("owner", fn, f, line, "P1", 11, "계약이 가진 토큰을 누구에게나 쓰게 허락한다", ["허락받을 주소를 부르는 사람이 정한다"], [("sink", "허락하는 곳", None, line), *at], ["허락할 주소를 정해 두었는가?"], "내 주소를 넣어 부른 뒤 `transferFrom` 으로 가져간다.")
            return
        if T[k.recv[0]:k.recv[1]] != ["super"]:
            self.drain(E, fn, st, k, at, steps)

    @staticmethod
    def _literal(f, r: tuple) -> bool:
        return r[1] - r[0] == 1 and f.T[r[0]][:1] in "\"'"

    @staticmethod
    def _nft(E: Eye) -> bool:
        return any(b in ("ERC721", "ERC721A", "ERC721Enumerable", "ERC721URIStorage", "ERC1155", "ERC721Upgradeable") for x in E.R.family(E.c) for b in [x.name, *x.bases])

    @staticmethod
    def _paid(E: Eye, steps: list, st: Step) -> bool:
        """앞에서 값을 받았는가: msg.value 를 쓰거나 토큰을 받아 왔거나 태웠다"""
        for s in steps:
            T = s.fr.f.T
            if any(T[i] == "msg" and i + 2 < s.z and T[i + 2] == "value" for i in range(s.a, s.z)):
                return True
            if any(k.name in ("transferFrom", "safeTransferFrom", "_burn", "burn", "burnFrom", "_transfer", "permitTransferFrom") for k in E.calls(s.fr.f, s.a, s.z)):
                return True
        return False

    def drain(self, E: Eye, fn: Fn, st: Step, k: Call, at: list, steps: list) -> None:
        """계약의 돈을 부르는 사람에게 그대로 준다"""
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        coin = k.name in ("send", "sendValue", "call", "safeTransferETH") or k.name == "transfer" and len(k.args) == 1
        if k.name == "call":
            to, much = k.recv, k.opts["value"]
        elif coin and k.name in ("sendValue", "safeTransferETH") and len(k.args) == 2:
            to, much = k.args
        elif coin and len(k.args) == 1:
            to, much = k.recv, k.args[0]
        elif len(k.args) == 2 and k.recv[0] < k.recv[1]:
            to, much = k.args
        elif len(k.args) == 3 and k.name == "safeTransfer":
            to, much = k.args[1], k.args[2]
        else:
            return
        if not (E.is_me(fr, *to) or E.chosen(fr, *to)):
            return
        whole = "balance" in T[much[0]:much[1]] or "balanceOf" in T[much[0]:much[1]] and "this" in T[much[0]:much[1]]
        if not (whole or E.chosen(fr, *much) and not E.reads(fr, *much)):
            return
        ask = [c for c in st.conds if any(t in ("keccak256", "sha3", "sha256", "now", "block") or t == "value" for t in c.fr.f.T[c.a:c.z])]
        if ask or self._bound(E, st.conds) or self._paid(E, steps, st) and not whole:
            return
        i = steps.index(st)
        if any(s.k == "expr" and (r := E.assigned(s.fr.f, s.a, s.z)) and r[1] in ("-=", "delete", "=") and "[" in s.fr.f.T[r[0][0]:r[0][1]] and E.has_me(s.fr, *r[0]) and E.state(s.fr, *r[0]) for s in steps[:i]):
            return                                           # 그 사람의 기록을 먼저 깎았다
        if any(s.k == "cond" and {"balanceOf", "balance"} & set(s.fr.f.T[s.a:s.z]) | {t for t in s.fr.f.T[s.a:s.z] if "balance" in t.lower()} and {">=", "<", "<=", ">"} & set(s.fr.f.T[s.a:s.z]) for s in steps[i + 1:]):
            return                                           # 같은 거래 안에서 돌려받았는지 본다 (플래시론)
        self.add("owner", fn, f, f.N[k.a], "P1", 13, "계약에 든 돈을 누구나 꺼내 간다", ["받는 쪽이 부른 사람(또는 그가 고른 주소)이고 양도 마음대로다" if not whole else "계약의 잔액을 통째로 부른 사람(또는 그가 고른 주소)에게 보낸다", "부르는 사람을 확인하지 않는다"],
                 [("sink", "돈을 보내는 곳", None, f.N[k.a]), *at], ["주인만 부르게 막거나 맡긴 만큼만 꺼내게 하는가?"], "아무 지갑으로 부른 뒤 잔액을 본다.")

    def delegate(self, E: Eye, fn: Fn, st: Step, k: Call, free: bool, at: list) -> None:
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        line = f.N[k.a]
        v = E.state(fr, *k.recv) or next(iter(E.reads(fr, *k.recv)), "")
        this = T[k.recv[0]:k.recv[1]] in (["address", "(", "this", ")"], ["this"])
        if this:
            return
        if E.chosen(fr, *k.recv):
            if free:
                self.add("delegate", fn, f, line, "P1", 13, "남이 고른 계약의 코드를 이 계약에서 돌린다", ["부를 주소를 부르는 사람이 정한다", "그 코드가 이 계약의 저장소와 돈을 제 것처럼 쓴다 — 주인을 바꾸고 모두 꺼낸다"], [("sink", "대리 호출하는 곳", None, line), *at],
                         ["부를 주소를 정해 두었는가?"], "주인 칸을 덮어쓰는 함수를 가진 계약의 주소를 넣어 부른다.")
            return
        whole = k.args and "data" in T[k.args[0][0]:k.args[0][1]] and "msg" in T[k.args[0][0]:k.args[0][1]]
        if v and k.args and self.collide(E, fn, k, f, v):
            return
        proxy = words_of(E.c.name) & {"proxy", "beacon", "delegator", "upgradeable", "diamond"} or not [x for x in E.c.fns if x.kind == "function" and x.open and not words_of(x.name) & {"implementation", "admin", "upgrade", "proxy"}]
        if v and free and fn.home.file.old | bool(whole) and not (proxy and whole):
            own = E.vars[v].fixed
            self.add("delegate", fn, f, line, "P2", 9, "다른 계약의 코드를 이 계약의 저장소에서 돌린다", [f"`{v}` 의 코드가 이 계약의 저장소를 바꾼다 — 변수의 순서가 다르면 엉뚱한 칸(주인 · 주소)을 덮는다"] + (["받은 호출을 그대로 넘겨 그 코드의 아무 함수나 부를 수 있다"] if whole else []) +
                     ([] if own else [f"`{v}` 가 바뀌면 모든 것이 바뀐다"]), [("sink", "대리 호출하는 곳", None, line), *at], ["두 계약의 저장소 칸 순서가 같은가?", "넘겨받는 쪽에 주인을 정하는 함수가 열려 있는가?"], "넘겨받는 쪽의 초기화 · 설정 함수를 이 계약의 주소로 부른다.")

    @staticmethod
    def _tied(E: Eye, steps: list) -> bool:
        """고른 주소가 부른 사람인지 어디선가 견준다: if (caller != owner) _spendAllowance(owner, caller, 양)"""
        return any(s.k == "cond" and E.has_me(s.fr, s.a, s.z) and E.chosen(s.fr, s.a, s.z) for s in steps)

    def fromany(self, E: Eye, fn: Fn, st: Step, k: Call, g: dict, who: bool, steps: list) -> None:
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        i = 1 if k.name == "safeTransferFrom" and len(k.args) == 4 and T[k.args[0][0]] not in fr.given else 0          # SafeERC20.safeTransferFrom(token, from, to, 양)
        if len(k.args) < 3 or k.recv[0] == k.recv[1] or T[k.recv[0]:k.recv[1]] == ["super"] or fn.name.lower() in ("transferfrom", "safetransferfrom", "safebatchtransferfrom", "batchtransferfrom"):
            return
        a, z = k.args[i]
        if not E.chosen(fr, a, z) or E.is_me(fr, a, z) or who:
            return
        root = E.names(f, a, z) & fr.given
        if self._tied(E, steps) or any(E.has_me(c.fr, c.a, c.z) for c in st.conds) or E.held(fn) == "who":
            return
        permit = any(x.name in ("permit", "tryPermit", "selfPermit") for x in E.calls(fn.home.file, fn.a, fn.z))
        self.add("fromany", fn, f, f.N[k.a], "P2" if permit else "P1", 9 if permit else 12, "허락해 둔 다른 사람의 토큰을 누구나 옮긴다", [f"누구의 토큰을 옮길지(`{', '.join(sorted(root))[:40]}`)를 부르는 사람이 정한다", "이 계약에 사용 허락(`approve`)을 준 사람은 모두 털린다"] +
                 (["앞에서 `permit` 을 부르지만, 그 함수가 없는 토큰(WETH 등)은 오류 없이 지나간다 — 전에 준 허락이 그대로 쓰인다"] if permit else ["부른 사람이 그 사람인지 보지 않는다"]),
                 [("sink", "토큰을 옮기는 곳", None, f.N[k.a]), ("fn", "누구나 부르는 함수", fn.home.file, fn.line)], ["`from` 을 `msg.sender` 로 정할 수 있는가?"], "이 계약에 허락을 준 다른 지갑의 주소를 넣어 부른다.")

    def upgrade(self, E: Eye, fn: Fn, steps: list) -> None:
        """코드 교체를 막아야 할 자리가 비어 있다"""
        if fn.name == "_authorizeUpgrade" and not E.held(fn) and not any(s.k in ("cond", "expr") for s in steps):
            f = fn.home.file
            self.add("init", fn, f, fn.line, "P1", 13, "누구나 계약의 코드를 바꾼다", ["코드 교체(UUPS)를 허락할지 정하는 함수가 비어 있다"], [("sink", "비어 있는 허락 함수", None, fn.line)], ["`onlyOwner` 를 붙였는가?"], "아무 지갑으로 `upgradeToAndCall` 을 부른다.")

    # ------------------------------------------------------------------ 돈이 오가는 순서
    def money(self, E: Eye, fn: Fn, steps: list, held: str) -> None:
        self.reenter(E, fn, steps, held)
        self.signature(E, fn, steps)
        vals = None
        for n, st in enumerate(steps):
            fr, f, T = st.fr, st.fr.f, st.fr.f.T
            if st.loops and st.k in ("expr", "cond") and any(T[i] == "msg" and i + 2 < st.z and T[i + 2] == "value" for i in range(st.a, st.z)):
                self.add("msgvalue", fn, f, st.line, "P1", 11, "한 번 보낸 돈을 되풀이해 센다", ["반복문 안에서 `msg.value` 를 쓴다 — 돌 때마다 같은 돈을 새로 받은 것으로 친다"], [("sink", "반복 안에서 돈을 세는 곳", None, st.line)], ["반복 밖에서 합을 확인하는가?"], "항목을 여럿 넣고 한 개 값만 보낸다.")
            if st.k == "cond":
                self.strict(E, fn, st)
            if st.k in ("expr", "cond"):
                vals = vals if vals is not None else self._changes(E, steps)
                self.stuck(E, fn, st, n, steps, vals)
            if st.k in ("expr", "loop"):
                self.piled(E, fn, st, held)

    @staticmethod
    def _changes(E: Eye, steps: list) -> list:
        """[(순번, 상태 변수, 왼쪽 글)] 상태를 바꾸는 문장들"""
        out = []
        for n, s in enumerate(steps):
            if s.k != "expr":
                continue
            r = E.assigned(s.fr.f, s.a, s.z)
            v = E.state(s.fr, *r[0]) if r and s.fr.f.T[r[0][0]] != "(" else ""
            if v and not E.declared(s.fr.f, *r[0]):
                out.append((n, v, s.fr.f.text(*r[0])))
            for k in E.calls(s.fr.f, s.a, s.z):
                if k.name in ("push", "pop", "remove", "add") and (v := E.state(s.fr, *k.recv)):
                    out.append((n, v, s.fr.f.text(*k.recv)))
                elif k.name == "_burn":
                    out.append((n, "\0burn", ""))
        return out

    def reenter(self, E: Eye, fn: Fn, steps: list, held: str) -> None:
        puts = self._changes(E, steps)
        lock = None
        for n, st in enumerate(steps):
            if st.k not in ("expr", "cond", "return"):
                continue
            fr, f, T = st.fr, st.fr.f, st.fr.f.T
            for k in E.calls(f, st.a, st.z):
                how = self._hands(E, fr, k)
                if not how:
                    continue
                before = set()
                for c in st.conds:
                    before |= E.reads(c.fr, c.a, c.z)
                for s in steps[:n]:
                    if s.k == "expr" and (r := E.assigned(s.fr.f, s.a, s.z)):
                        before |= E.reads(s.fr, *r[2])
                    elif s.k == "cond":
                        before |= E.reads(s.fr, s.a, s.z)
                before |= E.reads(fr, k.a, k.z)
                done = {v for m, v, _t in puts if m < n}
                to = E.state(fr, *k.recv) if k.recv[0] < k.recv[1] else ""
                late = [(m, v) for m, v, _t in puts if m > n and v in before and v not in done and v not in E.auth and (v != to or "mapping" in E.vars[v].type)]
                if to and "mapping" not in E.vars[to].type and "[" not in T[k.recv[0]:k.recv[1]]:
                    continue                                 # 앞사람 한 명에게 돌려주기: 다시 들어와도 제 돈을 더 내야 한다 (거절하면 멈추는 것은 stuck 이 본다)
                if not late and st.loops and how == "back" and any({"balanceOf", "totalSupply"} & set(c.fr.f.T[c.a:c.z]) or E.reads(c.fr, c.a, c.z) for c in st.conds):
                    late = [(n, "")]                         # 개수 확인은 앞에서 한 번, 찍기는 반복해서
                if not late:
                    continue
                lock = E.locked(fn, steps) if lock is None else lock
                if lock or how != "coin" and (held == "who" or "who" in E.guards(st.conds)):
                    continue
                m, v = late[0]
                s2, at = steps[m], fr.site if fr.fn is not fn and fr.site else f.N[k.a]
                f, inner = fn.home.file if fr.fn is not fn and fr.site else f, [("send", "그 안에서 보내는 곳", f, f.N[k.a])] if fr.fn is not fn and fr.site else []
                prio, score = ("P1", 13) if how == "coin" else ("P2", 9)
                self.add("reenter", fn, f, at, prio, score, "돈을 보낸 뒤에 기록을 고친다 (재진입)" if how == "coin" else "다른 계약을 부른 뒤에 기록을 고친다 (재진입)",
                         [f"먼저 보내고({at}행) 나중에 `{v}` 를 고친다({s2.line}행)" if v else "개수 확인은 처음에 한 번뿐인데 하나 줄 때마다 받는 쪽에 차례가 넘어간다", "받는 쪽이 계약이면 돈을 받는 순간 같은 함수를 다시 부른다 — 기록이 그대로라 또 받는다" if how == "coin" else "받는 쪽 계약이 불리는 순간 같은 함수를 다시 부른다 — 기록이 그대로다"],
                         [("sink", "바깥으로 나가는 곳", None, at), *inner, ("late", "뒤늦게 고치는 곳", s2.fr.f, s2.line)], ["기록을 먼저 고치고 보내는가?", "`nonReentrant` 를 붙였는가?"], "받는 함수에서 이 함수를 다시 부르는 계약으로 꺼내기를 한다.")
                return

    def _hands(self, E: Eye, fr: Frame, k: Call) -> str:
        """이 부르기가 남의 코드에 차례를 넘기는가 → coin 돈을 보내며 · back 받는 쪽 콜백 · given 남이 고른 계약"""
        f, T = fr.f, fr.f.T
        if k.name == "call" and k.recv[0] < k.recv[1]:
            if "gas" in k.opts and T[k.opts["gas"][0]].isdigit() and int(T[k.opts["gas"][0]]) <= 5000:
                return ""
            v = E.state(fr, *k.recv)
            if v and (E.vars[v].fixed or "mapping" not in E.vars[v].type and "[" not in E.vars[v].type and v not in E.players):
                return ""                                    # 정해 둔 계약
            return "coin" if "value" in k.opts else "back"
        if k.name in ("_safeMint", "_safeTransfer") or k.name in ("safeTransferFrom", "safeTransfer", "onERC721Received", "tokensReceived") and k.recv[0] < k.recv[1] and self._callback_token(E, fr, k):
            return "back"
        if k.name in ("sendValue", "safeTransferETH") and k.args:
            return "coin"
        return ""

    @staticmethod
    def _callback_token(E: Eye, fr: Frame, k: Call) -> bool:
        t = fr.f.text(*k.recv)
        n = fr.f.T[k.recv[0]]
        ty = E.vars[n].type if n in E.vars else fr.types.get(n, "") or t
        return any(x in ty for x in ("721", "1155", "777", "NFT", "Nft"))

    def stuck(self, E: Eye, fn: Fn, st: Step, n: int, steps: list, vals: list) -> None:
        """받는 쪽 하나가 거절하면 모두가 멈춘다"""
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        for k in E.calls(f, st.a, st.z):
            coin = k.name in ("transfer", "send") and len(k.args) == 1 or k.name == "call" and "value" in k.opts
            if not coin or k.recv[0] == k.recv[1]:
                continue
            must = k.name == "transfer" or st.k == "cond"
            if not must and (r := E.assigned(f, st.a, st.z)) and (ok := [x for x, t, _s in E.declared(f, *r[0]) if t.startswith("bool")]):
                must = any(s.k == "cond" and ok[0] in s.fr.f.T[s.a:s.z] for s in steps[n + 1:])
            v = E.state(fr, *k.recv)
            if not v or not must or E.is_me(fr, *k.recv):
                continue
            if st.loops and "[" in E.vars[v].type:
                self.add("stuck", fn, f, f.N[k.a], "P2", 8, "받는 사람 하나가 거절하면 모두가 돈을 받지 못한다", [f"`{v}` 의 모두에게 한 거래에서 보낸다", "한 명이 돈을 받지 않는 계약이면 거래 전체가 되돌려진다 — 사람이 많아져도 멈춘다"],
                         [("sink", "차례로 보내는 곳", None, f.N[k.a])], ["각자 찾아가게(pull) 바꿀 수 있는가?"], "돈을 받지 않는 계약으로 참여한 뒤 지급 함수를 부른다.")
                return
            if "mapping" not in E.vars[v].type and v in E.players and any(m > n and x == v for m, x, _t in vals):
                self.add("stuck", fn, f, f.N[k.a], "P2", 8, "앞사람이 돈을 거절하면 다음으로 넘어가지 못한다", [f"앞사람(`{v}`)에게 돌려주는 데 성공해야 자리가 바뀐다", "돈을 받지 않는 계약이 자리를 잡으면 아무도 빼앗지 못한다"],
                         [("sink", "앞사람에게 돌려주는 곳", None, f.N[k.a])], ["돌려줄 돈을 적어 두고 찾아가게 할 수 있는가?"], "돈을 받지 않는 계약으로 자리를 잡은 뒤 더 높은 값으로 참여해 본다.")
                return

    def piled(self, E: Eye, fn: Fn, st: Step, held: str) -> None:
        """누구나 늘릴 수 있는 목록을 한 번에 훑거나 지운다"""
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        if st.k == "expr":
            r = E.assigned(f, st.a, st.z)
            v = E.state(fr, *r[0]) if r and "[" not in T[r[0][0]:r[0][1]] else ""
            if not (v and "[]" in E.vars[v].type and "mapping" not in E.vars[v].type and (r[1] == "delete" or T[r[2][0]:r[2][0] + 1] == ["new"] and T[r[2][1] - 2:r[2][1]] == ["0", ")"])):
                return
            what = "한 번에 지운다"
        else:
            v = next((T[i] for i in range(st.a, st.z) if T[i + 1:i + 3] == [".", "length"] and T[i] in E.vars and "[]" in E.vars[T[i]].type), "")
            if not v or not any(s.loops > st.loops and s.fr is fr and s.k == "expr" for s in (Step(x, fr, (), st.loops + 1, False, x.a, x.z, x.k) for x in E._all(st.s.body))):
                return
            what = "한 번에 훑는다"
        if v not in E.piles:
            return
        self.add("stuck", fn, f, st.line, "P3" if held == "who" or st.k == "loop" or "who" in E.guards(st.conds) else "P2", 6, "목록이 길어지면 이 함수는 영영 실패한다", [f"`{v}` 는 누구나 늘릴 수 있는데 {what}", "블록 하나에 담을 수 있는 계산보다 커지면 거래가 늘 되돌려진다"],
                 [("sink", what.replace("한다", "하는 곳").replace("는다", "는 곳"), None, st.line)], ["나눠서 처리하거나 개수를 막는가?"], "목록을 많이 늘린 뒤 이 함수를 부른다.")

    def strict(self, E: Eye, fn: Fn, st: Step) -> None:
        f, T = st.fr.f, st.fr.f.T
        for a, z in f.split(st.a, st.z, "&&") if f.old else ():
            if T[z - 2:z] == [">=", "0"] and "-" in T[a:z] and E.chosen(st.fr, a, z):
                self.add("overflow", fn, f, f.N[a], "P1", 11, "잔액 확인이 늘 참이다", [f"`{f.text(a, z)[:70]}` 는 부호 없는 수라서 0 아래로 내려가지 않고 아주 큰 수가 된다 — 이 확인은 아무것도 막지 않는다", "가진 것보다 많이 보낼 수 있다"],
                         [("sink", "막지 못하는 확인", None, f.N[a])], ["`잔액 >= 값` 으로 바꿀 수 있는가?"], "가진 것보다 큰 값을 넣어 부른다.")
        for i in range(st.a, st.z):
            if T[i] not in ("==", "!="):
                continue
            for n in (T[i - 1], T[i + 1] if i + 1 < st.z else ""):
                if st.fr.types.get(n, "").startswith("uint") and T[i + 1:i + 2] != ["0"] and any(s.k == "expr" and (r := E.assigned(f, s.a, s.z)) and T[r[0][1] - 1] == n and f.text(*r[2]) in ("address(this).balance", "this.balance") for s in E._all(st.fr.fn.tree)):
                    self._exact(fn, f, f.N[i])
                    return
            for a, z in ((max(st.a, i - 9), i), (i + 1, min(st.z, i + 9))):
                t = T[a:z]
                if "balance" in t and "this" in t and not (t[-1:] == ["0"]) and T[i + 1:i + 2] != ["0"]:
                    self._exact(fn, f, f.N[i])
                    return

    def _exact(self, fn: Fn, f, no: int) -> None:
        self.add("strict", fn, f, no, "P2", 7, "계약의 잔액이 딱 맞아야만 이어진다", ["돈은 함수를 거치지 않고도 들어온다 (다른 계약을 없애며 보내기 · 채굴 보상)", "1 웨이만 밀어 넣어도 조건이 영영 맞지 않는다"], [("sink", "잔액을 딱 맞춰 보는 곳", None, no)],
                 ["`>=` 로 보거나 받은 돈을 따로 세는가?"], "잔액에 1 웨이를 억지로 보탠 뒤 부른다.")

    def _spots(self, fn: Fn | None, f) -> list:
        """검토하는 사람이 같이 봐야 할 줄: 붙은 modifier 의 본문 · 이 함수가 쓰는 상태 변수의 선언"""
        if fn is None or self.E is None:
            return []
        used = set(f.T[fn.head[0]:fn.z])
        mods = [m for n, _a in fn.mods if (m := self.E.mods.get(n))]
        return [[x.home.file.path, x.line] for x in [*mods, *(v for n, v in self.E.vars.items() if n in used)] if x.home][:10]

    def signature(self, E: Eye, fn: Fn, steps: list) -> None:
        """서명 확인: 0 주소 · 되풀이 · 다른 계약에서 쓴 서명"""
        hit = [(st, k) for st in steps for k in E.calls(st.fr.f, st.a, st.z) if k.name == "ecrecover" or k.name in ("recover", "isValidSignatureNow") and k.recv[0] < k.recv[1]]
        if not hit:
            return
        st, k = hit[0]
        f, T = st.fr.f, st.fr.f.T
        body = " ".join(x.lower() for s in steps for x in s.fr.f.T[s.a:s.z])
        own = " ".join(x.lower() for x in T[st.fr.fn.a:st.fr.fn.z])
        if k.name == "ecrecover":
            r = E.assigned(f, st.a, st.z)
            name = (([n for n, _t, _s in E.declared(f, *r[0])] or [T[r[0][1] - 1]])[0] if r else "").lower()
            zero = f"{name} != address ( 0" in own or f"{name} == address ( 0" in own or "address ( 0 ) !=" in own or f"{name} != address ( 0x0" in own or f"{name} == address ( 0x0" in own or f"{name} != 0" in own or f"{name} == 0" in own or "!= address ( 0 )" in body
            key = any(own.count(f"[ {name} ]") for _ in (0,)) and not any(f"{x} {name}" in own or f"{name} {x}" in own for x in ("==", "!=")) if name else False          # admins[signer]: 0 주소는 목록에 없다
            if not zero and not key:
                self.add("sigzero", fn, f, f.N[k.a], "P2", 8, "잘못된 서명이 빈 주소(0)로 통과할 수 있다", ["`ecrecover` 는 서명이 틀리면 오류가 아니라 0 주소를 돌려준다", "견주는 쪽 값이 비어 있으면(정해지지 않은 서명자 · 없는 번호) 아무 서명이나 맞는다"],
                         [("sink", "서명에서 사람을 되살리는 곳", None, f.N[k.a])], ["되살린 주소가 0 인지 보는가?", "견주는 값이 0 일 수 있는가?"], "틀린 서명(v=0)과 정해지지 않은 번호를 넣어 부른다.")
        if any("who" in E.guards(s.conds) for s in steps if s.fr.fn is fn and s.conds and not any(E._sig(c.fr, c.a, c.z) for c in s.conds)) or E.held(fn) == "who":
            return                                           # 정해 둔 사람만 부른다
        does = any(s.k == "expr" and (any(x.name in ("transfer", "send", "call", "safeTransfer", "transferFrom", "safeTransferFrom", "_mint", "mint", "_transfer", "delegatecall", "sendValue") for x in E.calls(s.fr.f, s.a, s.z)) or (r := E.assigned(s.fr.f, s.a, s.z)) and E.state(s.fr, *r[0])) for s in steps)
        if not does:
            return
        used = [v for _n, v, _t in self._changes(E, steps) if "mapping" in (E.vars[v].type if v in E.vars else "") and words_of(v) & {"used", "nonce", "nonces", "claimed", "executed", "processed", "seen", "signatures", "hashes", "completed", "filled", "cancelled", "consumed", "invalidated", "spent"}]
        asked = {v for s in steps for c in s.conds for v in E.reads(c.fr, c.a, c.z)}
        once = [v for _n, v, _t in self._changes(E, steps) if v in asked and "mapping" in (E.vars[v].type if v in E.vars else "") and not words_of(v) & {"balance", "balances", "amount", "deposits"}]
        if not used and not once and "nonce" not in body and "claimed" not in body and "used" not in body:
            self.add("sigreplay", fn, f, f.N[k.a], "P1", 12, "한 번 쓴 서명을 다시 쓸 수 있다", ["쓴 서명을 적어 두지 않고, 서명한 내용에 번호(nonce)도 없다", "남이 올린 거래에서 서명을 그대로 떠서 또 보내면 같은 일이 되풀이된다"], [("sink", "서명을 확인하는 곳", None, f.N[k.a])],
                     ["번호나 쓴 서명 목록이 있는가?", "기한(deadline)이 있는가?"], "성공한 거래의 인자를 그대로 다시 보낸다.")
        elif not any(w in body for w in ("chainid", "domain_separator", "_hashtypeddatav4", "address ( this )", "domainseparator", "_domainseparatorv4")):
            self.add("sigdomain", fn, f, f.N[k.a], "P2", 7, "다른 체인 · 다른 계약에서 쓴 서명이 통한다", ["서명한 내용에 이 계약의 주소도 체인 번호도 없다", "같은 코드를 둔 다른 체인에서 받은 서명을 여기서 다시 쓴다"], [("sink", "서명을 확인하는 곳", None, f.N[k.a])], ["EIP-712 도메인(체인 번호 · 계약 주소)을 넣었는가?"], "다른 체인에 둔 같은 계약에서 쓴 서명을 보낸다.")
        for _n, v, t in self._changes(E, steps):
            if v in E.vars and "mapping(bytes=>bool)" in E.vars[v].type.replace(" ", ""):
                self.add("sigreplay", fn, f, f.N[k.a], "P2", 8, "서명을 조금 바꾸면 다시 쓸 수 있다", [f"쓴 서명을 글자 그대로 적어 둔다(`{v}`)", "같은 뜻의 다른 서명(s 값을 뒤집은 것)을 만들면 적어 둔 것과 달라 통과한다"], [("sink", "서명을 확인하는 곳", None, f.N[k.a])], ["서명이 아니라 번호(nonce)나 내용의 해시로 적어 두는가?"], "성공한 서명의 s 를 n-s 로, v 를 뒤집어 다시 보낸다.")
                break

    # ------------------------------------------------------------------ 셈
    def sums(self, E: Eye, fn: Fn, steps: list, held: str) -> None:
        for n, st in enumerate(steps):
            if st.k == "expr":
                self.overflow(E, fn, st, held)
                self.narrow(E, fn, st, held)
        self.hashlock(E, fn, steps, held)
        self.selfsend(E, fn, steps)
        self.firstin(E, fn, steps)
        self.nolen(E, fn, steps)
        self.copied(E, fn, steps)

    def overflow(self, E: Eye, fn: Fn, st: Step, held: str) -> None:
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        if not (f.old or st.free) or held == "who":
            return
        r = E.assigned(f, st.a, st.z)
        if r is None:
            return
        (a, z), op, (p, q) = r
        v = E.state(fr, a, z)
        kind, parts = "", ()
        if T[z - 1:z] == ["length"]:
            return
        if op in ("+=", "-=", "*=") and v and E.chosen(fr, p, q) and not E.calls(f, p, q):
            kind, parts = op[0], ((a, z), (p, q))
        elif op == "=" and (v or E.declared(f, a, z)):
            for i in range(p, q):
                if T[i] in ("*", "+", "-") and E._flat(f, p, i) and i > p:
                    x, y = (E.back(f, i - 1), i), (i + 1, self._ahead(f, i + 1, q))
                    if (E.chosen(fr, *x) or E.chosen(fr, *y)) and not all(T[k][:1].isdigit() for k in (i - 1, i + 1)) and (v or T[i] in "*-"):
                        kind, parts = T[i], (x, y)
                        break
        if not kind or kind == "+" and not f.old or "msg" in T[parts[1][0]:parts[1][1]] and "value" in T[parts[1][0]:parts[1][1]]:
            return
        x, y = f.text(*parts[0]), f.text(*parts[1])
        tests = [s for s in E._all(fr.fn.tree) if s.k == "if" or s.k == "expr" and T[s.a] in ("require", "assert")]
        near = [Cond(fr, *((s.a, s.z) if s.k == "if" else (s.a + 2, s.z - 1)), True, s.line) for s in tests if s.line < st.line]          # if (_amt > fees) _amt = fees;
        if kind == "*":                                      # 넘친 곱은 작은 수라 잔액과 견줘도 통과한다: 곱하는 수의 위쪽을 막았는지 본다
            seen = [(c.fr.f, c.a, c.z, c.want) for c in st.conds] + [(f, s.a, s.z, None) if s.k == "if" else (f, s.a + 2, s.z - 1, True) for s in tests]
            if all(self._capped(T[a1:z1], seen) for a1, z1 in parts if E.chosen(fr, a1, z1)):
                return
        for c in [*st.conds, *near] if kind != "*" else ():
            t = c.fr.f.text(c.a, c.z)
            if y in t and (">" in t or "<" in t) and not (t.endswith(">=0") and "-" in t):          # 이미 견준 값이다 (잔액 - 값 >= 0 은 늘 참이라 견준 것이 아니다)
                read = E.reads(c.fr, c.a, c.z) if kind == "-" and v and "[" in x else ()          # 전체 발행량에서 빼는 것은 그 사람의 잔액을 견준 것으로 충분하다
                if read and v not in read or read and f"{v}[" in t and x not in t and ("msg.sender" in x or c.fr is fr):
                    continue                                 # 허락한 양만 견주거나, balances[from] 을 견주고 balances[msg.sender] 에서 뺀다
                return
        if E.guards(st.conds).get("who"):
            return
        tgt = T[z - 1] if z > a else ""
        if any(tgt in T[s.a:s.z] and any(o in T[s.a:s.z] for o in (("/",) if kind == "*" else (">", "<", ">=", "<=", "/"))) for s in tests if s.line > st.line):
            return
        word = {"+": "더한", "-": "뺀", "*": "곱한"}[kind]
        strong = kind in "-*"
        self.add("overflow", fn, f, st.line, "P2", 8 if strong else 7, f"{word} 값이 넘치거나 0 아래로 내려가도 그대로 쓴다", [f"`{x[:40]} {kind} {y[:40]}` 를 견주지 않고 셈한다 — 이 판의 솔리디티는 넘쳐도 멈추지 않는다" if f.old else f"`unchecked` 안에서 `{x[:40]} {kind} {y[:40]}` 를 견주지 않고 셈한다",
                 "아주 큰 수를 넣으면 작은 수가 되고, 0 에서 빼면 아주 큰 수가 된다"], [("sink", "견주지 않은 셈", None, st.line)], ["`SafeMath` 나 0.8 이상을 쓰는가?", "이 값이 잔액 · 발행량 · 값에 쓰이는가?"], "값을 넘기는 수(2^256-1 근처)를 넣고 잔액을 본다.")

    @staticmethod
    def _capped(v: list, seen: list) -> bool:
        """이 값의 위쪽이 막혀 있는가 (0 보다 큰지만 본 것은 막은 것이 아니다)"""
        n = len(v)
        for f, a, z, want in seen:
            T = f.T
            for i in range(a, z - n + 1):
                if T[i:i + n] != v:
                    continue
                nxt, prv = T[i + n:min(i + n + 2, z)], T[max(a, i - 2):i]
                if len(nxt) == 2 and nxt[0] in (">", "<", ">=", "<=") and nxt[1] not in _ZERO:
                    under = nxt[0][0] == "<"
                elif len(prv) == 2 and prv[1] in (">", "<", ">=", "<=") and prv[0] not in _ZERO:
                    under = prv[1][0] == ">"
                else:
                    continue
                if want is None or under == want:
                    return True
        return False

    def narrow(self, E: Eye, fn: Fn, st: Step, held: str) -> None:
        """큰 수를 작은 형으로 줄여 적는다: uint8(amount)"""
        fr, f, T = st.fr, st.fr.f, st.fr.f.T
        if held == "who" or fr.fn is not fn:
            return
        for k in E.calls(f, st.a, st.z):
            size = int(k.name[4:]) if k.name.startswith("uint") and k.name[4:].isdigit() else 256
            if size > 128 or len(k.args) != 1 or k.args[0][1] - k.args[0][0] != 1 or T[k.args[0][0]] not in fr.given or not fn.type_of(T[k.args[0][0]]).startswith(("uint256", "uint ")) and fn.type_of(T[k.args[0][0]]) != "uint":
                continue
            n = T[k.args[0][0]]
            if any(n in c.fr.f.T[c.a:c.z] and {"<", "<=", ">", ">="} & set(c.fr.f.T[c.a:c.z]) for c in st.conds):
                continue
            self.add("overflow", fn, f, f.N[k.a], "P2" if size <= 64 else "P3", 7 if size <= 64 else 5, "큰 수를 작은 칸에 줄여 적는다", [f"`{n}` 을 `{k.name}` 으로 줄인다 — 넘치는 윗자리는 오류 없이 버려진다", "맡긴 양과 적힌 양이 달라진다"], [("sink", "줄이는 곳", None, f.N[k.a])],
                     ["`SafeCast` 를 쓰거나 크기를 먼저 보는가?"], f"2^{size} 보다 큰 값을 넣고 적힌 값을 본다.")
            return

    @staticmethod
    def _ahead(f, i: int, z: int) -> int:
        """i 에서 시작하는 식 한 토막의 끝"""
        T = f.T
        while i < z:
            if T[i] in ("(", "["):
                i = f.pair.get(i, i) + 1
            elif T[i].isidentifier() or T[i][:1].isdigit():
                i += 1
            else:
                break
            if i < z and T[i] == ".":
                i += 1
            elif i >= z or T[i] not in ("(", "["):
                break
        return i

    def hashlock(self, E: Eye, fn: Fn, steps: list, held: str) -> None:
        """답을 맞힌 사람에게 상금: 대기 중인 거래에서 답을 베껴 먼저 낸다"""
        for st in steps:
            for k in E.calls(st.fr.f, st.a, st.z) if st.k in ("expr", "cond") else ():
                if k.name not in ("transfer", "send", "call") or k.name == "call" and "value" not in k.opts or not E.is_me(st.fr, *k.recv):
                    continue
                f = st.fr.f
                for c in st.conds:
                    T = c.fr.f.T
                    hs = [h for h in E.calls(c.fr.f, c.a, c.z) if h.name in ("keccak256", "sha3", "sha256") and h.args and E.chosen(c.fr, h.args[0][0], h.args[-1][1])]
                    if hs and "==" in T[c.a:c.z] and not E.has_me(c.fr, c.a, c.z) and held != "who":
                        self.add("front", fn, f, f.N[hs[0].a] if c.fr.f is f else f.N[k.a], "P2", 8, "답을 맞힌 사람에게 돈을 준다 — 남의 답을 베껴 먼저 낸다", ["답이 담긴 거래는 처리되기 전에 누구나 볼 수 있다", "값을 더 치르고 같은 답을 먼저 넣으면 상금을 가로챈다"],
                                 [("sink", "답을 견주는 곳", c.fr.f, c.line), ("pay", "돈을 주는 곳", None, f.N[k.a])], ["답에 보내는 사람의 주소를 섞거나 약속-공개 방식을 쓰는가?"], "대기 중인 거래의 답을 그대로 더 높은 수수료로 보낸다.")
                        return

    def selfsend(self, E: Eye, fn: Fn, steps: list) -> None:
        """보내는 사람과 받는 사람이 같으면 돈이 늘어난다"""
        got = {}
        for n, st in enumerate(steps):
            r = E.assigned(st.fr.f, st.a, st.z) if st.k == "expr" else None
            if not r or r[1] != "=":
                continue
            f = st.fr.f
            (a, z), _op, (p, q) = r
            d = E.declared(f, a, z)
            if d and "[" in f.T[p:q] and (v := E.state(st.fr, p, q)) and "mapping" in E.vars[v].type and f.T[q - 1] == "]" and f.T[p + 1] == "[":
                got[d[0][0]] = (v, f.text(p, q), n)
            elif not d and (v := E.state(st.fr, a, z)) and f.T[p] in got and got[f.T[p]][0] == v and got[f.T[p]][1] == f.text(a, z) and any(o in f.T[p:q] for o in ("+", "-")):
                got.setdefault("\0" + v, []).append((f.text(a, z), st))
        for k, xs in got.items():
            if k[0] == "\0" and len({x[0] for x in xs}) >= 2:
                f, last = xs[-1][1].fr.f, xs[-1][1]
                ks = [x[0].split("[")[-1].rstrip("]") for x in xs]
                if any(all(w in c.fr.f.T[c.a:c.z] for w in ks[:2]) and "!=" in "".join(c.fr.f.T[c.a:c.z]) for c in last.conds):
                    return
                self.add("selfsend", fn, f, last.line, "P1", 11, "나에게 보내면 잔액이 늘어난다", ["두 사람의 잔액을 먼저 읽어 두고 따로 고친다", "보내는 사람과 받는 사람이 같으면 뺀 것이 더한 것으로 덮인다"], [("sink", "덮어쓰는 곳", None, last.line), ("first", "앞서 고친 곳", None, xs[0][1].line)],
                         ["보내는 사람과 받는 사람이 같으면 막는가?"], "받는 사람에 내 주소를 넣고 잔액을 견준다.")
                return

    def firstin(self, E: Eye, fn: Fn, steps: list) -> None:
        """첫 번째로 맡긴 사람이 몫을 부풀린다"""
        f = fn.home.file
        t = f.text(fn.a, fn.z)
        if "address(this)" not in t or "balanceOf" not in t:
            return
        whole = {"totalSupply", "totalSupply()", "_totalSupply", "totalShares", "supply"}          # 전체 몫과 그것을 담은 지역 변수
        for st in steps:
            if st.k == "expr" and (r := E.assigned(st.fr.f, st.a, st.z)) and st.fr.f.text(*r[2]).replace("this.", "") in whole:
                whole.add(st.fr.f.T[r[0][1] - 1])
        if not any(x + op in t for x in whole for op in ("==0", ">0", "!=0")):
            return
        if not any(k.name in ("_mint", "mint") for st in steps for k in E.calls(st.fr.f, st.a, st.z)) and "shares" not in t.lower() or any(x in t for x in ("MINIMUM_LIQUIDITY", "address(0)", "address(0xdead)", "_decimalsOffset", "10**", "virtual")):
            return
        at = next((st for st in steps if "/" in st.fr.f.T[st.a:st.z] and st.k in ("expr", "return")), None)
        if at is None:
            return
        self.add("firstin", fn, at.fr.f, at.line, "P2", 8, "맨 처음 맡긴 사람이 뒷사람의 돈을 가로챈다", ["몫을 `맡긴 돈 × 전체 몫 ÷ 계약 잔액` 으로 셈하고, 계약 잔액은 토큰을 그냥 보내서도 늘릴 수 있다", "첫 사람이 1 만 맡기고 큰돈을 직접 보내 두면 뒷사람의 몫이 0 으로 잘린다"],
                 [("sink", "몫을 셈하는 곳", None, at.line)], ["처음에 버리는 몫(최소 유동성)이나 가상 몫을 두는가?", "몫이 0 이면 멈추는가?"], "1 을 맡기고 큰 금액을 직접 보낸 뒤 다른 지갑으로 맡긴다.")

    def nolen(self, E: Eye, fn: Fn, steps: list) -> None:
        """서명 목록이 비어 있으면 한 번도 확인하지 않는다"""
        lists = {n for t, n in fn.params if "[]" in t and (t.startswith("bytes[") or words_of(n) & {"sig", "sigs", "signature", "signatures", "proof", "proofs", "signers", "approvals", "attestations", "votes"})}
        for i, st in enumerate(steps):
            if st.k != "loop" or st.fr.fn is not fn:
                continue
            f, T = st.fr.f, st.fr.f.T
            of = next((n for n in sorted(lists) if n in T[st.a:st.z] and "length" in T[st.a:st.z]), "")
            if not of:
                continue
            inner = [s for s in steps[i + 1:] if s.loops > st.loops]
            if not any(E._sig(s.fr, s.a, s.z) for s in inner):
                continue
            t = f.text(fn.a, fn.z)
            if any(x in t for x in (f"{of}.length>", f"{of}.length==", f"{of}.length!=", f"{of}.length<=", "threshold", "quorum", "required")):
                return
            after = next((s for s in steps[i + 1:] if s.loops <= st.loops and s.k in ("expr", "cond") and any(k.name in ("transfer", "send", "call", "safeTransfer", "_mint", "mint") for k in E.calls(s.fr.f, s.a, s.z))), None)
            if after is not None:                            # '누구나 꺼내 간다' 와 까닭이 같다: 왜 그런지를 적은 이쪽만 남긴다
                gone = {id(r) for r in self.out if r["file"] == f.path and r["fn"] == fn.label and r["facts"]["rule"] in ("owner", "fromany")}
                self.out = [r for r in self.out if id(r) not in gone]
                self.seen = {k: r for k, r in self.seen.items() if id(r) not in gone}
                self.add("nolen", fn, f, st.line, "P1", 11, "서명을 하나도 넣지 않으면 확인 없이 통과한다", [f"`{of}` 를 하나씩 확인하는데, 비어 있으면 한 번도 돌지 않는다", "그 뒤의 지급은 그대로 된다"], [("sink", "비어 있을 수 있는 반복", None, st.line), ("pay", "이어지는 일", after.fr.f, after.line)],
                         ["개수가 정해 둔 수 이상인지 보는가?"], "빈 목록을 넣어 부른다.")
            return

    def copied(self, E: Eye, fn: Fn, steps: list) -> None:
        """저장소에서 꺼낸 사본만 고치고 되돌려 놓지 않는다"""
        f, T = fn.home.file, fn.home.file.T
        cp = {}
        for st in steps:
            if st.k != "expr" or st.fr.fn is not fn:
                continue
            r = E.assigned(f, st.a, st.z)
            if not r:
                continue
            (a, z), op, (p, q) = r
            if "memory" in T[a:z] and (v := E.state(st.fr, p, q)) and T[q - 1] == "]" and "[" in T[p:q]:
                cp[T[z - 1]] = [v, st.line, 0]
            elif T[a] in cp and z - a >= 3 and T[a + 1] == ".":
                cp[T[a]][2] = st.line
            elif E.state(st.fr, a, z) and q - p == 1 and T[p] in cp:
                cp.pop(T[p], None)
        for n, (v, no, put) in cp.items():
            if put and T[fn.a:fn.z].count(n) >= 2 and not any(T[i] == n and T[i - 1] in ("(", ",", "return") and T[i + 1] in (")", ",", ";") for i in range(fn.a, fn.z)):
                self.add("copy", fn, f, put, "P2", 8, "기록이 아니라 사본만 고친다", [f"`{n}` 은 `{v}` 에서 꺼낸 사본(memory)이다 — 고쳐도 계약에 남지 않는다", "이미 받은 보상 · 쓴 한도가 적히지 않아 되풀이할 수 있다"], [("sink", "사본을 고치는 곳", None, put), ("copy", "사본을 만드는 곳", None, no)], ["`storage` 로 꺼내야 하는가?"], "같은 함수를 두 번 불러 본다.")
                return

    def secrets(self, E: Eye, c: Contract) -> None:
        for v in c.vars.values():
            w = words_of(v.name)
            if v.vis == "private" and not v.fixed and w & {"password", "passwd", "secret", "passphrase", "pin", "privatekey", "mnemonic"} and "mapping(address=>bool)" not in v.type.replace(" ", ""):
                f = c.file
                self.add("private", None, f, v.line, "P2", 7, f"`private` 변수에 비밀값을 둔다 (`{v.name}`)", ["`private` 은 다른 계약이 못 읽게 할 뿐이다 — 체인의 저장소는 누구나 읽는다"], [("sink", "비밀값을 두는 곳", None, v.line)], ["해시만 두거나 체인 밖에 두는가?"])
        f = c.file
        for v in c.vars.values():
            if v.init and words_of(v.name) & _LUCK and any(f.T[i] == "now" or f.T[i] in _BLOCK and f.T[i - 1] == "." for i in range(*v.init)):
                self.add("random", None, f, v.line, "P2", 8, "블록 값으로 난수의 바탕을 만든다 — 미리 알 수 있다", [f"`{v.name}` 는 배포한 블록에서 정해진다 — 누구나 읽거나 다시 셈할 수 있다"], [("sink", "난수의 바탕", None, v.line)], ["결과가 상금 · 추첨에 쓰이는가?"])
        names = {m for fn in c.fns for m, _a in fn.mods}
        ups = {b for x in E.R.family(c) for b in [x.name, *x.bases]}
        if names & {"initializer", "reinitializer"} and not c.abstract and c.kind == "contract" and any("Initializable" in b or "Upgradeable" in b for b in ups) and not any(
                fn.kind == "constructor" and ({"_disableInitializers", "initializer"} & set(f.T[fn.head[0]:fn.z])) for x in E.R.family(c) for fn in x.fns):
            fn = next(x for x in c.fns if any(m in ("initializer", "reinitializer") for m, _a in x.mods))
            risky = any("UUPS" in b for b in ups) or any("delegatecall" in f.T[x.a:x.z] or "selfdestruct" in f.T[x.a:x.z] for x in c.fns)
            self.add("init", fn, f, fn.line, "P2" if risky else "P3", 8 if risky else 5, "로직 계약을 누구나 직접 초기화한다", ["프록시 뒤의 로직 계약에도 주소가 있어 이 함수를 바로 부를 수 있다", "주인이 된 뒤 코드 교체 · 대리 호출로 로직 계약을 없애면 모든 프록시가 멈춘다" if risky else "로직 계약의 주인 자리를 남이 갖는다"],
                     [("sink", "초기화 함수", None, fn.line)], ["생성자에서 `_disableInitializers()` 를 부르는가?"], "프록시가 아니라 로직 계약의 주소로 이 함수를 부른다.")
        for fn in c.fns:
            dyn = {n for t, n in fn.params if n and (t.startswith(("string", "bytes")) and not t[5:6].isdigit() or "[]" in t)}
            if len(dyn) < 2 or fn.z <= fn.a:
                continue
            for k in E.calls(f, fn.a, fn.z):
                if k.name == "encodePacked" and any(f.T[p] in dyn and q - p == 1 and f.T[r] in dyn and s - r == 1 for (p, q), (r, s) in zip(k.args, k.args[1:])):
                    self.add("packed", fn, f, f.N[k.a], "P3", 5, "이어 붙인 글의 해시가 겹칠 수 있다", ["길이가 정해지지 않은 두 값을 `encodePacked` 로 붙인다 — (\"a\",\"bc\") 와 (\"ab\",\"c\") 의 해시가 같다"], [("sink", "이어 붙이는 곳", None, f.N[k.a])], ["`abi.encode` 를 쓰는가?"])
                    break


def _joined(rows: list) -> list:
    """한 줄에 걸린 여러 규칙, 한 함수에서 되풀이되는 셈 넘침은 한 건으로 묶는다: 볼 코드가 같다. 묶인 규칙의 이름은 facts.rules 에 남긴다"""
    head, out = {}, []
    for r in sorted(rows, key=lambda r: (r["priority"], -r["score"], r["line"])):
        rule = r["facts"]["rule"]
        keys = [(r["repo"], r["file"], r["line"])] + ([(r["repo"], r["file"], r["fn"], rule)] if rule == "overflow" and r["fn"] else [])
        h = next((head[k] for k in keys if k in head), None)
        if h is None:
            out.append(r)
            r["facts"]["rules"] = [rule]
        else:
            if rule not in h["facts"]["rules"]:
                h["facts"]["rules"].append(rule)
            more = r["facts"]["spots"] + ([[r["file"], r["line"]]] if r["line"] != h["line"] else [])
            h["facts"]["spots"] = (h["facts"]["spots"] + [x for x in more if x not in h["facts"]["spots"]])[:12]
            say = r["title"].split(" — ", 1)[-1]
            h["flags"].append(f"같은 줄에서 함께 볼 것: {say} — {r['flags'][0]}" if r["line"] == h["line"] else f"{r['line']}행도 같다: {say}")
            h["evidence"] = (h["evidence"] + [e for e in r["evidence"][:1] if r["line"] != h["line"]])[:8]
        for k in keys:
            head.setdefault(k, h or r)
    return sorted(out, key=lambda r: (r["repo"], r["file"], r["line"]))


def candidates(L) -> list:
    C = Contracts(L)
    for repo in sorted(L.g.inventory):
        C.repo(repo)
    return _joined(C.out)
