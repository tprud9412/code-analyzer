"""arm64 함수 하나를 값과 문장으로 되짚는다. 칸(레지스터 · 스택)에 든 것이 어디서 왔는지 따라가서, 부르기 · 넣기 · 돌려주기 · 갈림길만 남긴다.

  Lift(앱, 시작, 끝).run() → 자기 자신
    .seq      주소 차례의 묶음(Block): stm 문장들 · term 끝맺음 · copies {다음 묶음: [(변수, 값)]}

값은 튜플이거나 문장 객체다.
  ("n", 수) ("f", 소수) ("str", 글) ("ns", 글) ("sel", 셀렉터) ("cls", 클래스) ("ext", 밖의 이름) ("xv", 밖의 변수의 값) ("fn", 주소) ("at", 주소)
  ("a", 번호) 받은 값 · ("me",) 자기 자신 · ("sp", 거리) 스택 · ("g", 주소) 앱의 전역 변수 · ("fld", 바탕, 이름) 객체의 변수 · ("mem", 바탕, 거리, 크기)
  ("op", 부호, 왼, 오른) ("un", 부호, 값) ("c", 부호, 왼, 오른) 견주기 · ("not", 값) ("and", 값, 값) ("or", 값, 값) ("pick", 조건, 참, 거짓)
  ("block", 함수 주소, 꼴, ((자리, 값), …)) 블록과 클로저가 붙잡아 둔 값 · ("cap", 자리) 붙잡아 둔 값 · ("list", …) ("dict", …) 배열과 사전 · ("grp", 이름, …) 소수로 된 묶음
  ("else", 값, 없을 때의 값) ?? · ("made", 배열) 배열로 만든 사전 · ("out",) 부른 쪽이 준, 돌려줄 값을 둘 자리 · ("text", 조각, …) 값을 끼워 넣은 글 · ("hi", 값) 두 칸짜리 값의 둘째 칸 · ("part", 값, 번호) 묶음의 한 칸 · ("ptr", 값) 값을 담은 곳의 주소 · ("ref", 거리) 내준 스택 자리 · ("slot", 거리) 그 자리에 든 것 · ("?",) 모름
  Call · Load · Let · Phi: 문장이 만든 값

메모리를 읽는 것과 부르는 것은 차례가 뜻을 가지므로 문장으로 둔다. 갈림길이 만나는 곳에서 값이 다르면 변수(Phi)가 된다.
보호 도구가 흐름을 뒤섞어 둔 코드는 풀지 않는다: 보이는 대로 적는다."""
from __future__ import annotations

import struct

from .arm64 import SP, ZERO, decode
from .swiftname import NUMBERS, read

U64 = 0xFFFFFFFFFFFFFFFF
Q, NONE = ("?",), ("none",)                                    # 모름 · 부른 뒤에 뜻이 없어진 칸
COND = ("==", "!=", ">=", "<", "<0", ">=0", "ov", "nov", ">", "<=", ">=", "<", ">", "<=")
FLIP = {"==": "!=", "!=": "==", ">=": "<", "<": ">=", ">": "<=", "<=": ">", "<0": ">=0", ">=0": "<0"}
BIG = 14                                                       # 이보다 큰 식은 이름을 붙여 따로 적는다
FIXED = {"self", "byref", "ref", "slot", "arg", "a", "sel", "ivar", "ext", "xv", "cls", "fn", "at", "n", "str", "ns", "new", "sp", "me", "block", "proto", "f", "ptr", "cap"}
EACH = "countByEnumeratingWithState:objects:count:"
LONG = 60_000                                                  # 명령이 이보다 많은 함수는 읽지 않는다 (.lost 에 그 수)


class Val:
    """문장이 만든 값"""
    __slots__ = ("block", "at", "uses", "user", "name", "inline", "opt")

    def __init__(self, block, at):
        self.block, self.at, self.uses, self.user, self.name, self.inline = block, at, 0, None, "", False
        self.opt = 0                                           # 1 앞의 값이 없으면 부르지 않는다(a?.b) · 2 그러면서 참 거짓을 돌려준다(없음은 2)


class Call(Val):
    """부르기. kind: list 배열 만들기 · msg 메시지 · sup 부모의 메서드 · new 객체 만들기 · fn 이름 있는 함수 · swift 이름을 아는 Swift 함수 · app 앱의 함수 · blk 블록 · vt Swift 의 표 · ptr 값으로 부르기 · box 값을 담는 상자"""
    __slots__ = ("kind", "to", "recv", "args", "addr", "void")

    def __init__(self, block, at, kind, to, recv, args, addr=0, void=False):
        super().__init__(block, at)
        self.kind, self.to, self.recv, self.args, self.addr, self.void = kind, to, recv, args, addr, void


class Load(Val):
    __slots__ = ("of",)

    def __init__(self, block, at, of):
        super().__init__(block, at)
        self.of = of


class Let(Val):
    """길어진 식에 붙이는 이름"""
    __slots__ = ("of",)

    def __init__(self, block, at, of):
        super().__init__(block, at)
        self.of = of


class Store(Val):
    __slots__ = ("to", "what")

    def __init__(self, block, at, to, what):
        super().__init__(block, at)
        self.to, self.what = to, what


class Phi(Val):
    __slots__ = ("loc", "ops", "to", "users")

    def __init__(self, block, loc):
        super().__init__(block, -1)
        self.loc, self.ops, self.to, self.users = loc, [], None, []


class Block:
    __slots__ = ("i", "lo", "hi", "preds", "succs", "defs", "todo", "stm", "term", "sealed", "filled", "mem", "copies", "pos", "fresh", "reads")

    def __init__(self, i, lo, hi):
        self.i, self.lo, self.hi = i, lo, hi
        self.preds, self.succs, self.defs, self.todo, self.stm, self.term = [], [], {}, {}, [], ("stop",)
        self.sealed = self.filled = False
        self.mem, self.copies, self.pos, self.fresh, self.reads = {}, {}, -1, set(), 0


def real(v):
    """값이 하나로 정해진 변수는 그 값으로"""
    while isinstance(v, Phi) and v.to is not None:
        v = v.to
    return v


def size(v) -> int:
    if not isinstance(v, tuple):
        return 1
    return 1 + sum(size(x) for x in v[1:] if isinstance(x, (tuple, Val))) if v and v[0] in ("op", "un", "c", "not", "and", "or", "pick", "text", "else") else 1


def negate(c):
    c = real(c)
    if isinstance(c, tuple):
        if c[0] == "c" and c[1] in FLIP:
            return "c", FLIP[c[1]], c[2], c[3]
        if c[0] == "not":
            return c[1]
        if c[0] == "and":
            return "or", negate(c[1]), negate(c[2])
        if c[0] == "or":
            return "and", negate(c[1]), negate(c[2])
    return "not", c


def op(sym, a, b):
    """식 하나. 수끼리는 셈하고, 뜻 없는 셈은 없앤다"""
    a, b = real(a), real(b)
    ta, tb = isinstance(a, tuple) and a[0], isinstance(b, tuple) and b[0]
    if ta == "n" and tb == "n":
        x, y = a[1], b[1]
        if sym == "+":
            return "n", x + y & U64
        if sym == "-":
            return "n", x - y & U64
        if sym == "*":
            return "n", x * y & U64
        if sym == "<<":
            return "n", x << (y & 63) & U64
        if sym == ">>":
            return "n", x >> (y & 63)
        if sym in "&|^":
            return "n", x & y if sym == "&" else x | y if sym == "|" else x ^ y
        if sym == "&~":
            return "n", x & ~y & U64
    if sym in "+-" and tb == "n":
        n = b[1] if b[1] < 1 << 63 else b[1] - (1 << 64)
        n = -n if sym == "-" else n
        if not n:
            return a
        if ta in ("sp", "at"):
            return ta, a[1] + n
        if ta == "op" and a[1] == "+" and isinstance(a[3], tuple) and a[3][0] == "n":
            m = a[3][1] + n & U64
            return op("+", a[2], ("n", m))
        return "op", "+", a, ("n", n & U64)
    if sym == "+" and ta in ("n", "ivar", "at") and tb not in ("n", "ivar", "at"):
        return op("+", b, a)
    if sym in ("|", "^", "+", "<<", ">>") and b == ("n", 0) or sym in ("*", "/") and b == ("n", 1):
        return a
    if sym in ("|", "+", "^") and a == ("n", 0):
        return b
    if sym in "&*" and ("n", 0) in (a, b):
        return "n", 0
    if sym == "&" and tb == "n" and b[1] in (U64, 0xFFFFFFFF):
        return a
    if sym == "&" and b == ("n", 1) and ta in ("c", "not", "and", "or"):
        return a
    if sym == "^" and b == ("n", 1) and ta in ("c", "not", "and", "or"):
        return negate(a)
    if sym == "&" and b == ("n", 1) and (isinstance(a, Call) and a.kind == "swift" and a.to[0].ret == "Bool" or ta == "op" and a[1] == "&" and a[3] == b):
        return a
    return "op", sym, a, b


class Lift:
    """앱(app)에 묻는 것: app.img · app.callee(주소) · app.value(주소) · app.field(클래스, 거리) · app.count(주소)"""

    def __init__(self, app, start: int, end: int, cls: str = "", entry: dict | None = None):
        self.app, self.img, self.start, self.end, self.cls = app, app.img, start, end, cls
        self.entry = entry or {}                               # 처음부터 뜻을 아는 칸: {칸: 값}
        self.blocks, self.seq, self.phis, self.rooms, self.caps, self.lost, self.last = [], [], [], {}, None, 0, None
        self.through, self.waiting, self.picks = set(), [], {}

    def run(self):
        raw = self.img.raw(self.start, max(0, self.end - self.start) // 4 * 4)
        self.ins = [decode(w) for (w,) in struct.iter_unpack("<I", raw)]
        if not self.ins or len(self.ins) > LONG:
            self.order, self.lost = [], len(self.ins)
            return self
        self._cut()
        first = {b: b.term for b in self.order}
        for n in range(4):                                     # 반복문 안에서 바뀌지 않는 값은 한 번 다 훑어야 안다: 알고서 다시 훑는다
            self._fill()
            self._settle()
            new = {(p.block.i, p.loc) for p in self.waiting if p.to is not None and isinstance(v := real(p), tuple) and v[0] in FIXED} - self.through
            if not new or n == 3:
                break
            self.through |= new
            self.phis, self.waiting, self.rooms, self.last = [], [], {}, None
            for b in self.order:
                b.defs, b.todo, b.stm, b.mem, b.fresh, b.term, b.sealed, b.filled = {}, {}, [], {}, set(), first[b], False, False
        self._prune()
        self._fold(False)
        while self._each():
            pass
        self._fold(True)
        return self

    # ------------------------------------------------------------------ 묶음과 갈림길
    def _cut(self) -> None:
        ins, n, heads, tables = self.ins, len(self.ins), {0}, {}
        stops = self.app.stops
        for i, x in enumerate(ins):
            k = x[0]
            if k in ("b", "bc", "cbz", "cbnz", "tbz", "tbnz"):
                t = i + x[-1] // 4
                if 0 <= t < n:
                    heads.add(t)
                heads.add(i + 1)
            elif k in ("ret", "brk"):
                heads.add(i + 1)
            elif k == "br":
                heads.add(i + 1)
                if got := self._table(i):
                    tables[i] = got
                    heads.update(t for _, t in got[1])
            elif k == "bl" and self.start + 4 * i + x[1] in stops:
                heads.add(i + 1)
        cuts = sorted(h for h in heads if h < n) + [n]
        blocks = self.blocks = [Block(i, a, b) for i, (a, b) in enumerate(zip(cuts, cuts[1:]))]
        at = {b.lo: b for b in blocks}
        loose = []
        for b in blocks:
            i = b.hi - 1
            x = ins[i]
            k, nxt = x[0], at.get(b.hi)
            if k == "b":
                t = at.get(i + x[1] // 4)
                b.term = ("jump", t) if t else ("tail", self.start + 4 * i + x[1])
                b.succs = [t] if t else []
            elif k in ("bc", "cbz", "cbnz", "tbz", "tbnz"):
                t = at.get(i + x[-1] // 4)
                b.term = ("if", None, t, nxt)
                b.succs = [s for s in (t, nxt) if s]
                if t is nxt:
                    b.succs = b.succs[:1]
            elif k == "br":
                if i in tables:
                    b.term = ("switch", None, [(c, at[t]) for c, t in tables[i][1]], tables[i][0])
                    b.succs = list(dict.fromkeys(at[t] for _, t in tables[i][1]))
                else:
                    b.term = ("br", x[1])
                    loose.append(b)
            elif k == "ret":
                b.term = ("ret", None)
            elif k == "brk" or k == "bl" and self.start + 4 * i + x[1] in stops:
                b.term = ("stop",)
            else:
                b.term = ("jump", nxt) if nxt else ("stop",)
                b.succs = [nxt] if nxt else []
        if loose:                                              # 표를 읽지 못한 갈림길: 아무도 가리키지 않는 묶음이 그 갈래다
            seen = self._reach(blocks[0])
            for b in blocks:
                if b not in seen and b.lo not in (0,) and ins[b.lo][0] not in ("brk", "nop"):
                    loose[-1].succs.append(b)
                    seen |= self._reach(b)
            loose[-1].term = ("fork", loose[-1].term[1], list(loose[-1].succs)) if loose[-1].succs else loose[-1].term
        if any(blocks[0] in b.succs for b in blocks):          # 첫 묶음으로 돌아오는 반복: 들어서는 자리를 따로 둔다
            top = Block(-1, 0, 0)
            top.term, top.succs = ("jump", blocks[0]), [blocks[0]]
            blocks.insert(0, top)
        order, seen, stack = [], {blocks[0]}, [(blocks[0], iter(blocks[0].succs))]
        while stack:                                           # 뒤에서부터 매긴 차례 (앞선 묶음을 먼저 채운다)
            b, it = stack[-1]
            for s in it:
                if s not in seen:
                    seen.add(s)
                    stack.append((s, iter(s.succs)))
                    break
            else:
                order.append(b)
                stack.pop()
        self.order = order[::-1]
        for i, b in enumerate(self.order):
            b.pos = i
            for s in b.succs:
                s.preds.append(b)
        self.seq = [b for b in blocks if b in seen]

    @staticmethod
    def _reach(b) -> set:
        seen, todo = {b}, [b]
        while todo:
            for s in todo.pop().succs:
                if s not in seen:
                    seen.add(s)
                    todo.append(s)
        return seen

    def _table(self, i: int):
        """br 앞의 표 읽기 (switch) → (고르는 칸, [(갈래의 값, 명령 자리)]) 또는 None"""
        ins, img, val, idx, bound = self.ins, self.img, {}, None, None
        lo = max(0, i - 24)
        for j in range(lo, i):
            x, pc = ins[j], self.start + 4 * j
            k = x[0]
            if k == "adrp":
                val[x[1]] = (pc & ~0xFFF) + x[2]
            elif k == "adr":
                val[x[1]] = pc + x[2]
            elif k == "op" and x[3] == "+" and x[4][0] == "i" and isinstance(val.get(x[2]), int):
                val[x[1]] = val[x[2]] + x[4][1]
            elif k == "cmp" and x[2][0] == "i":
                bound = x[2][1]
            elif k == "ops" and x[3] == "-" and x[4][0] == "i":
                bound = x[4][1]
                val.pop(x[1], None)
            elif k == "ld" and isinstance(x[5], tuple) and isinstance(val.get(x[2]), int):
                val[x[1]] = ("tab", val[x[2]], x[4], x[6])
                idx = j
            elif k == "op" and x[3] == "+" and x[4][0] in "rx":
                a, b = val.get(x[2]), val.get(x[4][1])
                if isinstance(b, int) and isinstance(a, tuple):
                    a, b, sh = b, a, 0
                else:
                    sh = x[4][3]
                val[x[1]] = ("to", a, b, sh) if isinstance(a, int) and isinstance(b, tuple) and b[0] == "tab" else None
            elif k in ("ld", "imm", "mov", "movw", "op", "ops", "ext", "bl") and len(x) > 1:
                val.pop(x[1], None)
        got = val.get(ins[i][1])
        if not isinstance(got, tuple) or got[0] != "to" or bound is None or bound > 4096:
            return None
        _, base, (_, tab, size_, signed), sh = got
        out, n = [], len(ins)
        for c in range(bound + 1):
            raw = img.raw(tab + c * size_, size_)
            if len(raw) < size_:
                return None
            t = (base + (int.from_bytes(raw, "little", signed=signed or size_ == 4) << sh) - self.start) // 4
            if not 0 <= t < n:
                return None
            out.append((c, t))
        self.picks[idx] = ins[idx][5][1]                       # 표를 읽는 명령에서 고르는 값이 든 칸
        return idx, out

    # ------------------------------------------------------------------ 칸의 값
    def _read(self, b: Block, loc):
        """묶음 b 에 들어설 때 칸에 든 값"""
        path = []
        while True:
            if loc in b.defs:
                v = b.defs[loc]
                break
            if loc in (SP, 29) and b.preds:                    # 스택의 바탕은 함수 안에서 바뀌지 않는다
                p = min(b.preds, key=lambda p: p.pos)          # 돌아오는 길이 아니라 들어온 길로
                if not p.filled or p.pos >= b.pos:
                    v = Q
                    break
                path.append(b)
                b = p
                continue
            if not b.sealed:
                if (b.i, loc) in self.through and (p := min(b.preds, key=lambda p: (not p.filled, p.pos))).filled:
                    path.append(b)                             # 반복문을 돌아도 바뀌지 않는다: 들어올 때의 값
                    b = p
                    continue
                v = Phi(b, loc)
                self.phis.append(v)
                self.waiting.append(v)
                b.todo[loc] = v
                b.defs[loc] = v
                break
            if not b.preds:
                v = self._first(loc)
                b.defs[loc] = v
                break
            if len(b.preds) == 1:
                path.append(b)
                b = b.preds[0]
                continue
            v = Phi(b, loc)
            self.phis.append(v)
            b.defs[loc] = v
            v = self._join(v)
            b.defs[loc] = v
            break
        for p in path:
            p.defs.setdefault(loc, v)
        return v

    def _join(self, phi: Phi):
        phi.ops = [self._read(p, phi.loc) for p in phi.block.preds]
        for o in phi.ops:
            if isinstance(o := real(o), Phi) and o is not phi:
                o.users.append(phi)
        return self._same(phi)

    @staticmethod
    def _same(phi: Phi):
        """들어오는 값이 모두 같으면 변수가 아니다. 하나가 풀리면 그것을 쓰는 변수도 다시 본다"""
        todo = [phi]
        while todo:
            p = todo.pop()
            if p.to is not None or not p.ops:
                continue
            got = None
            for v in p.ops:
                v = real(v)
                if v is p or got is not None and (v is got or v == got):
                    continue
                if got is not None:
                    break
                got = v
            else:
                p.to = got if got is not None else Q
                if isinstance(got, Phi):
                    got.users += p.users
                todo += p.users
        return real(phi)

    def _first(self, loc):
        """함수에 들어설 때 칸에 든 값"""
        if loc in self.entry:
            return self.entry[loc]
        if loc == SP:
            return "sp", 0
        if isinstance(loc, int):
            if loc < 8:
                return "a", loc
            if 32 <= loc < 40:
                return "fa", loc - 32
            return "old", loc                                  # 부른 쪽의 값: 저장했다가 되돌릴 뿐이다
        if isinstance(loc, tuple) and loc[1] >= 0:             # 칸이 모자라 스택으로 받은 값
            return "sa", loc[1]
        return Q

    def _fill(self) -> None:
        self.caps = self.entry.get("caps")
        for b in self.order:
            if all(p.filled for p in b.preds):
                b.sealed = True
            self._exec(b)
            b.filled = True
            for s in b.succs:
                if not s.sealed and all(p.filled for p in s.preds):
                    s.sealed = True
                    for phi in list(s.todo.values()):
                        self._join(phi)
        for b in self.order:                                   # 어긋난 흐름이 남긴 것
            if not b.sealed:
                b.sealed = True
                for phi in b.todo.values():
                    self._join(phi)

    def _settle(self) -> None:
        live = [p for p in self.phis if p.to is None]
        for _ in range(8):
            left = [p for p in live if self._same(p) is p]
            again = self._join_pairs(left)
            if len(left) == len(live) and not again and not self._rings(left):
                break
            live = [p for p in left if p.to is None]
        self.phis = [p for p in live if p.to is None]

    @staticmethod
    def _rings(live: list) -> bool:
        """서로 물린 변수들에 바깥에서 들어오는 값이 하나뿐이면 모두 그 값이다 (스택에 두었다가 다시 읽은 것 등)"""
        num, back, on, stack, done, n = {}, {}, set(), [], False, 0
        for root in live:
            if root in num:
                continue
            todo = [(root, iter(root.ops))]
            num[root] = back[root] = n = n + 1
            stack.append(root)
            on.add(root)
            while todo:
                p, it = todo[-1]
                for o in it:
                    o = real(o)
                    if not isinstance(o, Phi):
                        continue
                    if o not in num:
                        num[o] = back[o] = n = n + 1
                        stack.append(o)
                        on.add(o)
                        todo.append((o, iter(o.ops)))
                        break
                    if o in on:
                        back[p] = min(back[p], num[o])
                else:
                    todo.pop()
                    if todo:
                        back[todo[-1][0]] = min(back[todo[-1][0]], back[p])
                    if back[p] == num[p]:
                        ring = set()
                        while True:
                            o = stack.pop()
                            on.discard(o)
                            ring.add(o)
                            if o is p:
                                break
                        if len(ring) > 1:
                            got: list = []
                            for q in ring:
                                for o in q.ops:
                                    o = real(o)
                                    if not (isinstance(o, Phi) and o in ring) and not any(o is x or o == x for x in got) and len(got) < 2:
                                        got.append(o)
                            if len(got) == 1:
                                for q in ring:
                                    q.to = got[0]
                                done = True
        return done

    def _idle(self, b: Block) -> bool:
        """컴파일러가 넣은 검사가 걸렸을 때 멈추는 묶음인가 (넘침 · 빈 값을 느낌표로 연 것 · 스택 지킴이)"""
        return b.term[0] == "stop" and all(not isinstance(s, (Call, Store)) or isinstance(s, Store) and s.to[0] in ("mem", "slot") or isinstance(s, Call) and (
            s.kind == "fn" and s.to in ("___stack_chk_fail", "_swift_unexpectedError") or s.kind == "swift" and s.to[0].base in ("_assertionFailure", "_fatalErrorMessage") and
            any(isinstance(a, tuple) and a[0] == "str" and a[1].startswith(("Swift/", "Unexpectedly found nil", "Index out of range", "Not enough bits", "Negative value", "UnsafeMutable", "UnsafeBuffer", "Division by zero", "Range requires", "Can't form")) for a in s.args)) for s in b.stm)

    def _prune(self) -> None:
        """언제나 한쪽으로만 가는 갈림길과, 컴파일러가 넣은 검사를 없앤다"""
        idle, cut = {b for b in self.seq if self._idle(b)}, False
        for b in self.seq:
            t = b.term
            if t[0] != "if" or len(b.succs) < 2:
                continue
            c = real(t[1])
            go = None
            if t[2] in idle or t[3] in idle:
                go = t[3] if t[2] in idle else t[2]
            elif (q := next((q for q, o in (t[2:4], t[3:1:-1]) if q.preds == [b] and (q.succs == [o] or q.term[0] == o.term[0] == "ret" and not self._busy(o)) and any(isinstance(s, Call) for s in q.stm) and
                             all(not isinstance(s, (Call, Store)) or isinstance(s, Call) and s.kind == "fn" and s.to in ("_dispatch_once", "_swift_once") for s in q.stm)), None)) is not None:
                go = q                                         # 이미 했는지 미리 보는 것: dispatch_once 가 다시 본다
            elif isinstance(c, tuple) and c[0] == "c":
                a, z = real(c[2]), real(c[3])
                if isinstance(a, tuple) and isinstance(z, tuple) and a[0] == z[0] in ("n", "xv", "ext") and c[1] in ("==", "!=") and (a[0] == "n" or a == z):
                    go = t[2] if (a == z) == (c[1] == "==") else t[3]
            if go is not None:
                self._off(b, t[3] if go is t[2] else t[2])
                b.term, b.succs, cut = ("jump", go), [go], True
        if not cut:
            return
        live, todo = {self.order[0]}, [self.order[0]]
        while todo:
            for s in todo.pop().succs:
                if s not in live:
                    live.add(s)
                    todo.append(s)
        for b in self.order:
            if b not in live:
                for s in b.succs:
                    if s in live:
                        self._off(b, s)
        self.order, self.seq = [b for b in self.order if b in live], [b for b in self.seq if b in live]
        self.phis = [p for p in self.phis if p.block in live]
        self._settle()

    def _fold(self, whole: bool) -> None:
        """두 갈래가 값만 고르고 곧 만나면 갈림길이 아니라 식이다: if a { v = true } else { v = false } → v = a"""
        every: dict = {}
        for p in self.phis:
            every.setdefault(p.block, []).append(p)
        again, gone = True, set()
        while again:
            again, by = False, {}                              # 묶음마다: 누군가 읽는 변수
            live, self.many = self._alive()
            for p in live:
                by.setdefault(p.block, []).append(p)
            for b in self.order:                               # 곧게 이어진 묶음은 하나로
                while b not in gone and len(b.succs) == 1 and b.term[0] == "jump" and (s := b.succs[0]).preds == [b] and s is not b and s is not self.order[0]:
                    k = len(b.stm)
                    for i, v in enumerate(s.stm):
                        v.block, v.at = b, k + i
                    b.stm += s.stm
                    b.term, b.succs, again = s.term, s.succs, True
                    for t in s.succs:
                        t.preds[t.preds.index(s)] = b
                    s.stm, s.term = [], ("stop",)
                    gone.add(s)
            for b in self.order:                               # 하는 일 없이 거쳐 가는 묶음
                if b not in gone and not b.stm and b.term[0] == "jump" and len(b.preds) == 1 and b is not self.order[0]:
                    x, s = b.preds[0], b.succs[0]
                    if s is not b and x is not b and x not in s.preds:
                        s.preds[s.preds.index(b)] = x
                        self._aim(x, b, s)
                        gone.add(b)
                        again = True
            for d in self.order:
                while d not in gone and d.term[0] == "if" and len(d.succs) == 2 and (self._meet(d, by, every, gone) or whole and self._both(d, by, every, gone)):
                    again = True
        if gone:
            self.order, self.seq = [b for b in self.order if b not in gone], [b for b in self.seq if b not in gone]
            self._settle()

    @staticmethod
    def _aim(x: Block, old: Block, new: Block) -> None:
        """x 에서 old 로 가던 길을 new 로"""
        t = x.term
        x.term = ("switch", t[1], [(c, new if s is old else s) for c, s in t[2]]) if t[0] == "switch" else tuple(new if v is old else v for v in t)
        x.succs = [new if s is old else s for s in x.succs]

    def _each(self) -> bool:
        """빠른 열거: 몇 개씩 받아 와 차례로 꺼내는 두 겹 반복 → for x in 모음"""
        got = [s for b in self.seq for s in b.stm if isinstance(s, Call) and s.kind == "msg" and s.to == EACH]
        return any(self._walk(c, [s for s in got if s is not c and same(s.recv, c.recv)]) for c in got) if len(got) > 1 else False

    def _walk(self, more: Call, firsts: list) -> bool:
        """more: 다 꺼낸 뒤 다시 받아 오는 부르기"""
        r = more.block
        c = real(r.term[1]) if r.term[0] == "if" else None
        if not (isinstance(c, tuple) and c[0] == "c" and c[1] in ("==", "!=") and real(c[2]) is more and real(c[3]) == ("n", 0)) or len(r.preds) != 1:
            return False
        out, back = (r.term[2], r.term[3]) if c[1] == "==" else (r.term[3], r.term[2])
        t = r.preds[0]                                         # 하나를 마치고 더 남았는지 보는 묶음
        c = real(t.term[1]) if t.term[0] == "if" else None
        if not isinstance(c, tuple) or c[0] != "c":
            return False
        i = next((real(x[2]) for x in (real(c[2]), real(c[3])) if isinstance(x, tuple) and x[:2] == ("op", "+") and x[3] == ("n", 1) and isinstance(real(x[2]), Phi)), None)
        if i is None or i.block not in t.succs:
            return False
        h = i.block
        d = next((s.block for s in firsts if s.block.term[0] == "if" and isinstance(k := real(s.block.term[1]), tuple) and k[0] == "c" and k[1] in ("==", "!=") and real(k[2]) is s and real(k[3]) == ("n", 0)), None)
        if d is None or len(d.succs) != 2:
            return False
        k = real(d.term[1])
        one, (none, go) = real(k[2]), (d.term[2], d.term[3]) if k[1] == "==" else (d.term[3], d.term[2])
        path, p = [d], go                                      # 들어가는 길: 하는 일이 없어야 한다
        while p is not h:
            if p.term[0] != "jump" or self._busy(p) or p in path or any(q is not r and q not in path for q in p.preds):
                return False
            path.append(p)
            p = p.succs[0]
        enter = path[-1]
        if back is not h and back not in path[1:] or set(h.preds) != {enter, t} | ({r} if back is h else set()) or out is h or h.term[0] == "each":
            return False
        every: dict = {}
        for p in self.phis:
            every.setdefault(p.block, []).append(p)
        body = Block(len(self.blocks) + 1000, h.lo, h.hi)
        self.blocks.append(body)
        cur = Let(body, 0, ("item", more.recv))
        for b in self.seq:
            for s in b.stm:
                if isinstance(s, Load) and s.of[0] == "mem" and s.of[2] == 0 and isinstance(x := real(s.of[1]), tuple) and x[0] == "op" and \
                        any(isinstance(y, tuple) and y[:2] == ("op", "<<") and real(y[2]) is i and y[3] == ("n", 3) for y in ((x,) if x[1] == "<<" else (real(x[2]), real(x[3])))):
                    s.of = "same", cur
        # 본문을 새 묶음으로 옮기고, 원래 묶음은 하나씩 꺼내는 자리가 된다
        body.stm, body.term, body.succs, body.preds, body.pos = h.stm, h.term, h.succs, [h], h.pos
        for s in body.stm:
            s.block = body
        for s in body.succs:
            s.preds[s.preds.index(h)] = body
        t = body if t is h else t
        at = h.preds.index(enter), h.preds.index(t)
        k = out.preds.index(r)
        zero = out.preds.index(d) if none is out else -1
        for p in every.get(out, ()):                           # 다 돌고 나온 뒤의 값
            if p.to is not None or len(p.ops) <= k:
                continue
            last, first = real(p.ops[k]), real(p.ops[zero]) if zero >= 0 else Q
            if last is not first and last != first and not (isinstance(last, tuple) and last[0] in FIXED):
                v = next((q for q in every.get(h, ()) if q.to is None and len(q.ops) > max(at) and same(q.ops[at[1]], last) and (first == Q or same(q.ops[at[0]], first))), None)
                if v is None:
                    v = Phi(h, ("x", len(self.phis)))
                    v.ops = [last if j == at[1] else first if j == at[0] else Q for j in range(len(h.preds))]
                    self.phis.append(v)
                    every.setdefault(h, []).append(v)
                p.ops[k] = v
        out.preds[k] = h
        self._drop(back, back.preds.index(r), every)
        t.term, t.succs = ("jump", h), [h]
        if none is out:
            self._drop(out, out.preds.index(d), every)
            d.term, d.succs = ("jump", go), [go]
        room = {a[1] for a in more.args if isinstance(a, tuple) and a[0] == "ref"}
        for s in d.stm:
            if s is one:                                       # 비었는지 보는 것만 남긴다
                one.to, one.args = "count", []
            elif isinstance(s, Call) and s.kind == "fn" and s.to in ("_memset", "_bzero") and s.args and isinstance(s.args[0], tuple) and s.args[0][0] == "ref" and s.args[0][1] in room:
                s.to = ""
        d.stm = [s for s in d.stm if not (isinstance(s, Call) and (s.to == "" or s is one and none is out) or isinstance(s, Store) and s.to[0] == "slot" and any(0 <= s.to[1] - r < 64 for r in room))]
        h.stm, h.term, h.succs = [cur], ("each", cur, more.recv, body, out), [body, out]
        cur.block = h
        for lst in (self.order, self.seq):
            if r in lst:
                lst.remove(r)
            lst.insert(lst.index(h) + 1, body)
        for n, b in enumerate(self.order):
            b.pos = n
        self._settle()
        return True

    def _meet(self, d: Block, by: dict, every: dict, gone: set) -> bool:
        """두 갈래가 곧바로 한곳(j)에서 만난다: 그 사이에 고른 값을 식으로"""
        c, t, f = d.term[1:]
        one = lambda q: q.preds == [d] and len(q.succs) == 1 and q is not self.order[0]
        j = t if one(f) and f.succs[0] is t else f if one(t) and t.succs[0] is f else t.succs[0] if one(t) and one(f) and t.succs == f.succs else None
        if j is None or j is d:
            return False
        arms = [q for q in (t, f) if q is not j]
        a, z = j.preds.index(d if t is j else t), j.preds.index(d if f is j else f)
        live, full = [p for p in by.get(j, ()) if p.to is None], [q for q in arms if self._busy(q)]
        if len(full) > 1:
            return False
        if full:
            when = full[0] is t
            i, o = (a, z) if when else (z, a)
            got = self._link(d, c, when, full[0], [(p, real(p.ops[i]), real(p.ops[o])) for p in live])
            if got is None:
                return False
        else:
            got = []
            for p in live:
                v = pick(c, real(p.ops[a]), real(p.ops[z]), p, self._yes)
                if v is None:
                    return False
                got.append((p, v))
        for q in arms:
            self._move(q, d)
            gone.add(q)
        for p, v in got:
            n = self.many.get(p, 1)
            if isinstance(v, tuple) and (v[0] in ("pick", "else") or v[0] in ("and", "or") and n > 1):
                v = Let(d, len(d.stm), v)
                d.stm.append(v)
            if isinstance(v, Val):
                self.many[v] = n if isinstance(v, Let) else self.many.get(v, 1) - 1 + n
            p.ops[a] = v
        j.preds[a] = d
        self._drop(j, z, every)
        d.term, d.succs = ("jump", j), [j]
        return True

    def _both(self, d: Block, by: dict, every: dict, gone: set) -> bool:
        """이어진 조건: if a { if b { … } } 에서 아닐 때 가는 곳이 같으면 a && b · 맞을 때 가는 곳이 같으면 a || b"""
        c, t, f = d.term[1:]
        for q, when in ((t, True), (f, False)):
            j = f if when else t                               # 두 조건이 함께 가는 곳
            if q is d or q.preds != [d] or q is self.order[0] or q.term[0] != "if" or len(q.succs) != 2 or j not in q.succs or not self._quiet(q):
                continue
            c2, t2, f2 = q.term[1:]
            go = f2 if t2 is j else t2                         # 둘째 조건으로만 가는 곳
            a, z = j.preds.index(d), j.preds.index(q)
            if size(c) + size(c2) > 60 or any(not same(p.ops[a], p.ops[z]) for p in by.get(j, ()) if p.to is None):
                continue
            d.term = ("if", ("and", c, negate(c2) if t2 is j else c2), go, j) if when else ("if", ("or", c, c2 if t2 is j else negate(c2)), j, go)
            self._move(q, d)
            go.preds[go.preds.index(q)] = d
            self._drop(j, z, every)
            d.succs = [go, j] if when else [j, go]
            gone.add(q)
            return True
        return False

    @staticmethod
    def _drop(j: Block, i: int, every: dict) -> None:
        """j 로 들어오는 길 하나를 없앤다"""
        j.preds.pop(i)
        for p in every.get(j, ()):
            if len(p.ops) > i:
                p.ops.pop(i)
            if len(j.preds) == 1 and p.to is None and p.ops:
                p.to = p.ops[0] if real(p.ops[0]) is not p else Q

    def _quiet(self, q: Block) -> bool:
        """안에서 만든 값을 안에서만 쓰는 묶음인가 (조건 하나로 적을 수 있다)"""
        mine = self._refs([x for s in q.stm for x in ((s.recv, *s.args) if isinstance(s, Call) else (getattr(s, "of", None),))] + [q.term[1]])
        return sum(isinstance(s, Call) for s in q.stm) <= 8 and not any(isinstance(s, Store) or isinstance(s, Call) and s.kind in ("box", "list") or (n := self.many.get(s, 0)) > 1 or
                                                                       s not in mine and (n or isinstance(s, Call)) for s in q.stm)

    @staticmethod
    def _refs(vs: list) -> set:
        got, todo = set(), list(vs)
        while todo:
            v = real(todo.pop())
            if isinstance(v, Val):
                got.add(v)
            elif isinstance(v, tuple):
                todo += [x for x in v if isinstance(x, (tuple, Val))]
        return got

    def _link(self, d: Block, c, when: bool, q: Block, live: list):
        """부르기가 든 갈래 q 를 식으로 만들 수 있으면 갈림길 d 로 옮긴다. when: 조건이 참일 때 q 로 가는가 · live: [(변수, q 의 값, 다른 쪽의 값)]
          x 가 있으면 x.a().b() 를 쓰고 없으면 nil → x?.a().b()            a 가 참이면 참, 아니면 b() → a || b()
        → [(변수, 새 값)] 또는 None"""
        c, calls, many = real(c), [s for s in q.stm if isinstance(s, Call)], self.many
        if len(calls) > 8 or any(isinstance(s, Store) or isinstance(s, Call) and s.kind in ("box", "list") for s in q.stm):
            return None
        x = None
        if isinstance(c, tuple) and c[0] == "c" and c[1] == ("!=" if when else "==") and real(c[3]) == ("n", 0):
            x = real(c[2])
            x = real(x[1]) if isinstance(x, tuple) and x[0] == "hi" else x
        if isinstance(x, Val):
            chain, last, ok = {x}, None, True
            for s in q.stm:
                r = real(s.recv) if isinstance(s, Call) else real(s.of[1]) if isinstance(s, Load) and s.of[0] == "fld" else None
                if r is not None and not isinstance(r, tuple) and r in chain and (r is x or r is last):
                    chain.add(s)
                    last = s
                elif isinstance(s, Call) and many.get(s, 0) != 1:
                    ok = False
            if ok and last is not None and last is calls[-1] and all(many.get(s, 0) == 1 for s in chain if s is not last and s is not x):
                same_ = [(p, a, o) for p, a, o in live if a is last or isinstance(a, tuple) and a[0] == "hi" and real(a[1]) is last]
                flag = [(p, a, o) for p, a, o in live if (a, o) == (("n", 0), ("n", 1))]                    # 수의 있고 없음을 적는 칸 (Int?)
                yes = last.kind == "swift" and last.to[0].ret == "Bool"
                if len(same_) + len(flag) == len(live) and len(same_) <= 1 and len(flag) <= (1 if same_ else 0) and all(o == (("n", 2) if yes else ("n", 0)) for _, _, o in same_) and (live or not many.get(last, 0)):
                    for s in chain:
                        if s is not x:
                            s.opt = 1
                    if same_ and yes:
                        last.opt = 2
                    return [(p, a) for p, a, _ in same_] + [(p, ("c", "==", last, ("n", 0))) for p, _, _ in flag]
        if len(live) == 1 and all(many.get(s, 0) == 1 for s in calls):
            p, a, o = live[0]
            if o in (("n", 0), ("n", 1)) and self._yes(a) and not isinstance(a, Phi) and size(c) + size(a) < 40:
                mine = self._refs([x for s in calls for x in (s.recv, *s.args)] + [getattr(s, "of", None) for s in q.stm] + [a])
                if all(s in mine for s in calls):
                    return [(p, ("or" if o[1] else "and", c if when != (o == ("n", 1)) else negate(c), a))]
        return None

    @staticmethod
    def _move(q: Block, d: Block) -> None:
        for s in q.stm:
            s.block, s.at = d, len(d.stm)
            d.stm.append(s)
        q.stm, q.term = [], ("stop",)

    def _alive(self) -> tuple:
        """→ (누군가 읽는 변수들, {값: 쓰이는 횟수})"""
        seen, got, todo, many = set(), [], [], {}
        for b in self.seq:
            for s in b.stm:
                if isinstance(s, Call):
                    todo += [s.recv, *(s.to if isinstance(s.to, tuple) else ()), *s.args]
                elif isinstance(s, Store):
                    todo += [s.to, s.what]
            todo += [x for x in b.term[1:] if isinstance(x, (tuple, Val)) and not (b.term[0] == "each" and isinstance(x, Let))]
        while todo:
            v = real(todo.pop())
            if isinstance(v, Val):
                many[v] = many.get(v, 0) + 1
            if isinstance(v, tuple):
                todo += [x for x in v if isinstance(x, (tuple, Val)) and not (isinstance(x, Val) and v[0] == "hi")]
            elif isinstance(v, (Load, Let)):
                if v not in seen:
                    seen.add(v)
                    todo.append(v.of)
            elif isinstance(v, Phi) and v not in seen:
                seen.add(v)
                got.append(v)
                todo += v.ops
        return got, many

    def _yes(self, v, deep: int = 0) -> bool:
        """참 · 거짓인 값인가"""
        v = real(v)
        if isinstance(v, tuple):
            return v[0] in ("c", "not", "and", "or") or v in (("n", 0), ("n", 1)) or v[0] == "else" and self._yes(v[2], deep + 1) or v[:2] in (("op", "&"), ("op", "^")) and v[3] == ("n", 1) and self._yes(v[2], deep + 1)
        if isinstance(v, Phi):
            return deep < 5 and all(real(o) is v or self._yes(o, deep + 1) for o in v.ops)
        if isinstance(v, Let):
            return self._yes(v.of, deep + 1)
        if isinstance(v, Load):
            return v.of[0] == "fld" and self.app.field_type(self.app.kind_of(v.of[1], self), v.of[2]) in ("B", "Bool", "c")
        return isinstance(v, Call) and (v.kind == "swift" and v.to[0].ret == "Bool" or v.kind in ("msg", "sup") and self.app.truth(v.to))

    @staticmethod
    def _busy(b: Block) -> bool:
        return any(isinstance(s, (Call, Store)) for s in b.stm)

    def _off(self, b: Block, s: Block) -> None:
        i = s.preds.index(b)
        s.preds.pop(i)
        for p in self.phis:
            if p.block is s and len(p.ops) > i:
                p.ops.pop(i)

    def _join_pairs(self, live: list) -> bool:
        """두 칸짜리 값(Swift 의 글)이 두 변수로 갈라진 것을 하나로: 둘째 변수는 첫째의 딸림이 된다"""
        by, done = {}, False
        for p in live:
            by.setdefault(p.block, []).append(p)
        for ps in by.values():
            for q in ps:
                k = next((i for i, o in enumerate(q.ops) if isinstance(real(o), tuple) and real(o)[0] == "hi"), None)
                if k is None or q.to is not None:
                    continue
                for p in ps:
                    if p is q or p.to is not None or not same(p.ops[k], real(q.ops[k])[1]):
                        continue
                    new = []
                    for a, z in zip(p.ops, q.ops):
                        a, z = real(a), real(z)
                        if isinstance(z, tuple) and z[0] == "hi" and same(a, z[1]) or z is q and a is p or a == z == ("n", 0) or z in (Q, NONE):
                            new.append(a)
                        elif (t := self._pair(a, z)) is not None:
                            new.append(t)
                        else:
                            break
                    else:
                        p.ops, q.to, done = new, ("hi", p), True
                        break
        return done

    # ------------------------------------------------------------------ 명령 하나씩
    def _exec(self, b: Block) -> None:
        defs, read, img = b.defs, self._read, self.img

        def get(r):
            if r == ZERO:
                return "n", 0
            v = defs.get(r)
            return real(v) if v is not None else real(read(b, r))

        def put(r, v):
            if r == ZERO:
                return
            if isinstance(v, tuple) and size(v) > (BIG if v[0] in ("op", "pick") else 4 * BIG):          # 고른 값(csel)은 다음 비교와 고르기에 두 번 쓰인다: 이름 없이 이어지면 한 번에 두 배씩 불어난다
                v = Let(b, len(b.stm), v)
                b.stm.append(v)
            defs[r] = v
            if r < 8:
                b.fresh.add(r)

        def right(o, wide=1):
            if o[0] == "i":
                return "n", o[1]
            v = get(o[1])
            if o[0] == "x":                                    # 늘려서 쓰기
                return op("<<", v, ("n", o[3])) if o[3] else v
            return op(("<<", ">>", ">>", ">>")[o[2] & 3], v, ("n", o[3])) if o[3] else v
        flags = None
        pc = self.start + 4 * b.lo - 4
        for x in self.ins[b.lo:b.hi]:
            pc += 4
            k = x[0]
            if k == "ld":
                _, t, n, off, sz, how, signed = x
                if self.picks and (r := self.picks.get((pc - self.start) // 4)) is not None:
                    defs["pick"] = get(r)
                base = get(n)
                if how == "pre":
                    base = op("+", base, ("n", off & U64))
                    put(n, base)
                    off = 0
                elif isinstance(how, tuple):
                    base, off = op("+", base, right(how)), 0
                put(t, self._load(b, base, off if how != "post" else 0, sz, t >= 32 and t != ZERO))
                if how == "post":
                    put(n, op("+", base, ("n", off & U64)))
            elif k == "mov" or k == "movw":
                v = get(x[2])
                if x[1] >= 32 and x[1] != ZERO and isinstance(v, tuple) and v[0] == "n":     # 정수 칸을 거쳐 온 소수
                    v = ("f", struct.unpack("<d", struct.pack("<Q", v[1]))[0] if v[1] > 0xFFFFFFFF or not v[1] else struct.unpack("<f", struct.pack("<I", v[1]))[0])
                put(x[1], v)
            elif k == "bl":
                self._call(b, pc, pc + x[1], get, put)
            elif k == "st":
                _, t, n, off, sz, how, _ = x
                base = get(n)
                if how == "pre":
                    base = op("+", base, ("n", off & U64))
                    put(n, base)
                    off = 0
                elif isinstance(how, tuple):
                    base, off = op("+", base, right(how)), 0
                self._store(b, base, off if how != "post" else 0, get(t), sz)
                if how == "post":
                    put(n, op("+", base, ("n", off & U64)))
            elif k == "op":
                put(x[1], self._calc(x[3], get(x[2]), right(x[4])))
            elif k == "adrp":
                put(x[1], ("at", (pc & ~0xFFF) + x[2]))
            elif k == "imm":
                put(x[1], ("n", x[2]))
            elif k == "stp" or k == "ldp":
                _, t1, t2, n, off, sz, how = x
                base = get(n)
                if how == "pre":
                    base = op("+", base, ("n", off & U64))
                    put(n, base)
                    off = 0
                at = 0 if how == "post" else off
                if k == "stp":
                    v1, v2 = get(t1), get(t2)
                    self._store(b, base, at, v1, sz)
                    self._store(b, base, at + sz, v2, sz)
                else:
                    isf = t1 >= 32 and t1 != ZERO
                    v1, v2 = self._load(b, base, at, sz, isf), self._load(b, base, at + sz, sz, isf)
                    put(t1, v1)
                    put(t2, v2)
                if how == "post":
                    put(n, op("+", base, ("n", off & U64)))
            elif k == "sel":
                _, d, n, m, c, how = x
                cond, a, z = self._cond(flags or self._flags(b), c), get(n), get(m)
                if how:
                    z = op("+", z, ("n", 1)) if how == 1 else ("un", "~", z) if how == 2 else ("un", "-", z)
                    if a == ("n", 0) and z == ("n", 1):
                        put(d, negate(cond))
                        continue
                put(d, cond if a == ("n", 1) and z == ("n", 0) else a if a == z else ("pick", cond, a, z))
            elif k == "ops" or k in ("cmp", "cmn", "tst"):
                if k == "ops":
                    a, z = get(x[2]), right(x[4])
                    v = self._calc(x[3], a, z)
                    put(x[1], v)
                    flags = ("cmp", a, z) if x[3] == "-" else ("cmp", v, ("n", 0))
                else:
                    a, z = get(x[1]), right(x[2])
                    flags = ("cmp", a, z) if k == "cmp" else ("cmp", a, op("-", ("n", 0), z)) if k == "cmn" else ("cmp", op("&", a, z), ("n", 0))
                defs["flags"] = flags
            elif k == "ccmp":
                _, n, o, nzcv, c, plus = x
                a, z = get(n), right(o)
                flags = ("ccmp", flags or self._flags(b), c, ("cmp", a, op("-", ("n", 0), z) if plus else z), nzcv)
                defs["flags"] = flags
            elif k == "fcmp":
                flags = ("cmp", get(x[1]), ("f", 0.0) if x[2] is None else get(x[2]), "f")
                defs["flags"] = flags
            elif k in ("cbz", "cbnz"):
                b.term = ("if", self._zero(get(x[1]), k == "cbz"), *b.term[2:])
            elif k in ("tbz", "tbnz"):
                v = get(x[1])
                if x[2]:
                    v = ("c", "<" if k == "tbnz" else ">=", v, ("n", 0)) if x[2] in (31, 63) else self._zero(op("&", v, ("n", 1 << x[2])), k == "tbz")
                else:
                    v = v if isinstance(v, tuple) and v[0] in ("c", "not", "and", "or") else op("&", v, ("n", 1)) if isinstance(v, tuple) and v[0] == "op" else v
                    v = self._zero(v, k == "tbz")
                b.term = ("if", v, *b.term[2:])
            elif k == "bc":
                b.term = ("if", self._cond(flags or self._flags(b), x[1]), *b.term[2:])
            elif k == "movk":
                v = get(x[1])
                keep = ~(0xFFFF << x[3]) & U64
                put(x[1], ("n", v[1] & keep | x[2] << x[3]) if isinstance(v, tuple) and v[0] == "n" else op("|", op("&", v, ("n", keep)), ("n", x[2] << x[3])))
            elif k == "ext":
                v = get(x[2])
                if x[3]:
                    v = op(">>", v, ("n", x[3]))
                if isinstance(v, tuple) and v[0] == "n":
                    n = v[1] & (1 << x[4]) - 1
                    v = "n", (n | U64 << x[4] & U64 if x[5] and n >> x[4] - 1 else n)
                elif x[4] not in (8, 16, 32) or x[3]:
                    v = op("&", v, ("n", (1 << x[4]) - 1))
                put(x[1], v)
            elif k == "put":
                put(x[1], op("<<", get(x[2]), ("n", x[3])))
            elif k in ("ins", "low"):
                put(x[1], op("|", get(x[1]), op("<<", get(x[2]), ("n", x[3])) if k == "ins" else op(">>", get(x[2]), ("n", x[3]))))
            elif k == "adr":
                put(x[1], ("at", pc + x[2]))
            elif k == "un":
                v = get(x[3])
                put(x[1], ("n", -v[1] & U64 if x[2] == "-" else ~v[1] & U64) if isinstance(v, tuple) and v[0] == "n" else ("un", x[2], v))
            elif k == "mad":
                put(x[1], op("-" if x[5] else "+", get(x[4]), op("*", get(x[2]), get(x[3]))))
            elif k == "cvt":
                v = get(x[2])
                put(x[1], ("f", float(v[1])) if x[1] >= 32 and x[1] != ZERO and isinstance(v, tuple) and v[0] == "n" else v)
            elif k == "fimm":
                put(x[1], ("f", x[2]))
            elif k == "ldl":
                put(x[1], self._load(b, ("at", pc + x[2]), 0, x[3], x[1] >= 32))
            elif k == "blr":
                self._dyn(b, pc, get(x[1]), get, put)
            elif k == "?":
                if x[1] is not None:
                    put(x[1], Q)
            elif k == "ret":
                b.term = ("ret", get(0), get(1), get(32))
        t = b.term
        if t[0] == "tail":
            self._call(b, pc, t[1], get, put)
            b.term = ("ret", get(0), get(1), get(32)) if t[1] not in self.app.stops else ("stop",)
        elif t[0] == "br":
            self._dyn(b, pc, get(t[1]), get, put)
            b.term = ("ret", get(0), get(1), get(32))
        elif t[0] == "switch":
            v = real(self._read(b, "pick"))
            arms = t[2]
            if isinstance(v, tuple) and v[:2] == ("op", "+") and isinstance(v[3], tuple) and v[3][0] == "n":        # 0 부터 세려고 뺀 만큼 되돌린다
                v, arms = v[2], [(c - v[3][1] & U64, s) for c, s in arms]
            b.term = ("switch", v, arms)
        elif t[0] == "fork":
            b.term = ("switch", Q, [(None, s) for s in t[2]])

    def _calc(self, sym: str, a, z):
        if isinstance(a, tuple) and a[0] == "sp" and not (isinstance(z, tuple) and z[0] == "n"):
            return "sp", self.rooms.setdefault((a, sym, z), -(len(self.rooms) + 1) << 20)      # 크기를 실행할 때 정하는 자리: 따로 떨어진 칸으로 본다
        return op(sym, a, z)

    def _flags(self, b):
        v = real(self._read(b, "flags"))
        return v if isinstance(v, tuple) and v[0] in ("cmp", "ccmp") else ("cmp", Q, Q)

    @staticmethod
    def _zero(v, eq: bool):
        """v 가 0 인가 (eq) · 아닌가"""
        if isinstance(v, tuple) and v[0] in ("c", "not", "and", "or"):
            return negate(v) if eq else v
        if isinstance(v, tuple) and v[:2] == ("op", "+") and isinstance(v[3], tuple) and v[3][0] == "n":
            return "c", "==" if eq else "!=", v[2], ("n", -v[3][1] & U64)
        return "c", "==" if eq else "!=", v, ("n", 0)

    def _cond(self, f, c: int):
        if c > 13:
            return "c", "==", ("n", 0), ("n", 0)
        if f[0] == "ccmp":
            _, first, fc, second, nzcv = f
            a, z = self._cond(first, fc), self._cond(second, c)
            n, zf, cf, vf = nzcv >> 3 & 1, nzcv >> 2 & 1, nzcv >> 1 & 1, nzcv & 1
            hit = (zf, not zf, cf, not cf, n, not n, vf, not vf, cf and not zf, not cf or zf, n == vf, n != vf, not zf and n == vf, zf or n != vf)[c]
            return ("or", negate(a), z) if hit else ("and", a, z)
        a, z, s = f[1], f[2], COND[c]
        if len(f) > 3 and s in ("<0", ">=0"):                  # 소수끼리 견줄 때는 작다 · 크거나 같다는 뜻이다
            return "c", s[:-1], a, z
        if s in ("<0", ">=0"):
            return "c", "<" if s == "<0" else ">=", a if z == ("n", 0) else op("-", a, z), ("n", 0)
        if s in ("ov", "nov"):
            return "c", "==" if s == "ov" else "!=", ("ovf",), ("n", 1)
        if s in ("==", "!=") and z == ("n", 0):
            return self._zero(a, s == "==")
        if s in ("==", "!=") and z == ("n", 1) and (isinstance(a, tuple) and a[0] in ("c", "not", "and", "or") or isinstance(a, Call) and a.kind == "swift" and a.to[0].ret == "Bool"):
            return a if s == "==" else negate(a)
        return "c", s, a, z

    # ------------------------------------------------------------------ 메모리
    def _place(self, base, off: int):
        """바탕 + 거리 → 스택의 자리("sp", n) · 앱의 주소("at", n) · 객체의 변수("fld", …) · 그 밖("mem", 바탕, 거리)"""
        base = real(base)
        if isinstance(base, tuple):
            if base[0] in ("sp", "at"):
                return base[0], base[1] + off
            if base[0] == "op" and base[1] == "+":
                l, r = real(base[2]), real(base[3])
                if isinstance(r, tuple) and r[0] == "ivar" and not off:
                    return "fld", l, r[1]
                if isinstance(l, tuple) and l[0] == "ivar" and not off:
                    return "fld", r, l[1]
                if isinstance(r, tuple) and r[0] == "n":
                    n = r[1] if r[1] < 1 << 63 else r[1] - (1 << 64)
                    return self._place(l, off + n)
            if base[0] == "me" and self.cls and (name := self.app.field(self.cls, off)):
                return "fld", base, name
        elif isinstance(base, Call) and base.kind == "new" and isinstance(base.to[0], str) and (name := self.app.field(base.to[0], off)):
            return "fld", base, name
        return "mem", base, off

    def _load(self, b: Block, base, off: int, sz: int, isf: bool):
        p = self._place(base, off)
        if p[0] == "sp":
            key = "s", p[1]
            v = b.defs.get(key)
            v = real(v if v is not None else self._read(b, key))
            if sz == 16:
                w = real(self._read(b, ("s", p[1] + 8)))
                return "two", v, w
            if v == Q:
                return "slot", p[1]
            return v
        if p[0] == "at":
            v = self.app.value(p[1], sz, isf)
            if v is not None:
                return v
            p = "g", p[1]
        elif p[0] == "mem":
            v, off = p[1], p[2]
            if isinstance(v, tuple):
                if v[0] == "ext" and not off:
                    return "xv", v[1]
                if v[0] == "self" and self.caps is not None:   # 블록 · 클로저가 붙잡아 둔 값
                    c = self.caps.get(off)
                    if c is not None:
                        return c if isinstance(c, tuple) and c[0] in ("fn", "cls", "n", "ns", "str", "me", "byref") else ("cap", off)
                if v[0] == "byref":                            # __block 변수: 8 은 자기 자신을 가리키는 포인터, 24 부터 값
                    return v if off == 8 else ("pslot", v[1])
                if v[0] == "ref":
                    return self._load(b, ("sp", v[1]), off, sz, isf)
                if v[0] == "ptr" and not off:
                    return v[1]
                if v[0] == "cls" and off == -8:                # 종류마다 있는, 값을 다루는 함수들의 표
                    return "vwt", v[1]
                if v[0] == "vwt":
                    return ("size", v[1]) if off in (64, 72, 80, 84) else ("vw", v[1], off)
            elif isinstance(v, Call) and v.kind == "box":
                c = next((w for o, w in v.args[::-1] if o == off), None)
                if c is not None:
                    return c
            p = "mem", v, off, sz
        if sz == 16:
            return "two", self._get(b, p), self._get(b, self._next(p))
        return self._get(b, p)

    @staticmethod
    def _next(p):
        return ("mem", p[1], p[2] + 8, 8) if p[0] == "mem" else ("g", p[1] + 8) if p[0] == "g" else p

    def _get(self, b: Block, p):
        v = b.mem.get(p)
        if v is None:
            v = b.mem[p] = Load(b, len(b.stm), p)
            b.stm.append(v)
        return v

    def _store(self, b: Block, base, off: int, v, sz: int) -> None:
        p = self._place(base, off)
        if p[0] == "sp":
            if sz == 16:
                a, z = v[1:] if isinstance(v, tuple) and v[0] == "two" else (v, ("n", 0) if v in (("n", 0), ("f", 0.0)) else Q)
                b.defs["s", p[1]], b.defs["s", p[1] + 8] = a, z
            else:
                b.defs["s", p[1]] = v
                for k in range(1, sz):                         # 겹쳐 쓴 자리
                    b.defs.pop(("s", p[1] + k), None)
            return
        if p[0] == "at":
            p = "g", p[1]
        elif p[0] == "mem":
            to = p[1]
            if isinstance(to, tuple) and to[0] == "cells":     # 배열의 칸
                to = to[1]
            if isinstance(to, Call) and to.kind in ("box", "list"):          # 클로저가 쓸 값을 상자에 담는다
                to.args += [(p[2], v)] if not isinstance(v, tuple) or v[0] != "two" else [(p[2], v[1]), (p[2] + 8, v[2])]
                return
            if isinstance(to, tuple) and to[0] == "ref":
                self._store(b, ("sp", to[1]), p[2], v, sz)
                return
            if isinstance(to, tuple) and to[0] == "out":       # 돌려줄 값
                p = "out",
                if v in (Q, NONE):
                    return
            elif isinstance(to, tuple) and to[0] == "byref":
                p = "pslot", to[1]
            elif isinstance(to, tuple) and to[0] == "ptr" and not p[2]:
                p = "var", to[1]
            else:
                p = "mem", to, p[2], sz
        if isinstance(v, tuple) and v[0] == "two":
            for q, w in ((p, v[1]), (self._next(p), v[2])):
                b.stm.append(Store(b, len(b.stm), q, w))
                b.mem[q] = w
            return
        b.stm.append(Store(b, len(b.stm), p, v))
        b.mem = {q: w for q, w in b.mem.items() if q[0] != p[0] or q[-1] != p[-1] and p[0] != "mem"}
        if isinstance(v, (Val, tuple)):
            b.mem[p] = v

    # ------------------------------------------------------------------ 부르기
    def _done(self, b: Block, v, second=None, keep=False) -> None:
        """부른 뒤: 돌려준 값을 두고, 부르는 동안 바뀔 수 있는 칸은 잊는다"""
        defs = b.defs
        for r in GONE:
            defs[r] = NONE
        defs[0] = v
        if v != NONE:
            defs[1] = second if second is not None else ("hi", v)
            if isinstance(v, Call):
                defs[32], defs[33], defs[34], defs[35] = v, ("part", v, 1), ("part", v, 2), ("part", v, 3)
        b.fresh = set()
        if not keep:
            b.mem = {}

    def _add(self, b: Block, kind, to, recv, args, pc):
        args = self._pairs([self._arg(b, a) for a in args if a != NONE or kind != "ptr"])
        c = Call(b, len(b.stm), kind, to, self._arg(b, recv), args, pc)
        b.stm.append(c)
        self._done(b, c)
        for a in (c.recv, *args):                              # 자리를 넘겨주었다: 부른 쪽이 채운다
            if isinstance(a, tuple) and a[0] == "ref":
                b.defs["s", a[1]] = "slot", a[1]
        return c

    def _pairs(self, args: list) -> list:
        """나란한 두 칸이 한 값인 것: Swift 의 글 · 클로저(함수와 붙잡아 둔 값)"""
        out, i = [], 0
        while i < len(args):
            a, n = args[i], args[i + 1] if i + 1 < len(args) else None
            if n is not None and (t := self._pair(a, n)) is not None:
                out.append(t)
                i += 2
                continue
            if not (isinstance(a, tuple) and a[0] == "hi" and out and same(out[-1], a[1])):
                out.append(a)
            i += 1
        return out

    def _pair(self, a, n):
        if isinstance(a, tuple) and a[0] == "at":
            a = self.app.mean(a[1])
        if isinstance(a, tuple) and a[0] == "fn" and (isinstance(n, Call) and n.kind == "box" or n == ("n", 0)):
            return "block", a[1], "", tuple(n.args) if isinstance(n, Call) else ()
        s = self.app.text2(a, n)
        return None if s is None else ("str", s)

    def _slot(self, b: Block, off: int):
        v = b.defs.get(("s", off))
        return real(v if v is not None else self._read(b, ("s", off)))

    def _arg(self, b: Block, v):
        """넘기는 값. 스택의 자리면 블록인지, 값을 담을 곳인지 본다"""
        v = real(v)
        if isinstance(v, Call) and v.kind == "list":
            return self._made(b, v)
        if not isinstance(v, tuple) or v[0] != "sp":
            return self.app.mean(v[1]) if isinstance(v, tuple) and v[0] == "at" else v
        off = v[1]
        isa = self._slot(b, off)
        if isinstance(isa, tuple) and isa[0] in ("ext", "xv") and "ConcreteStackBlock" in isa[1]:
            fn, form, caps = self._arg(b, self._slot(b, off + 16)), self._slot(b, off + 24), []
            size = self.img.u64(form[1] + 8) if isinstance(form, tuple) and form[0] == "at" else 0
            for k in range(32, min(size or 64, 32 + 8 * 40), 8):
                c = b.defs.get(("s", off + k))
                if c is None:
                    c = self._read(b, ("s", off + k))
                c = real(c)
                if c in (Q, NONE) or isinstance(c, tuple) and c[0] in ("sa", "old") or c == v:
                    continue
                caps.append((k, self._byref(b, c)))
            if len(caps) > 1 and isinstance(caps[0][1], tuple) and caps[0][1][0] == "fn" and (t := self._pair(caps[0][1], caps[1][1])) is not None:
                return t                                       # Swift 의 클로저를 블록으로 감싼 것
            flags = self._slot(b, off + 8)
            return "block", fn[1] if isinstance(fn, tuple) and fn[0] == "fn" else 0, \
                self.app.block_form(form[1], flags[1] if isinstance(flags, tuple) and flags[0] == "n" else 0) if isinstance(form, tuple) and form[0] == "at" else "", tuple(caps)
        if isa not in (Q, NONE) and not (isinstance(isa, tuple) and isa[0] in ("slot", "old", "sa")):
            b.stm.append(Store(b, len(b.stm), ("slot", off), isa))
        return "ref", off

    def _made(self, b: Block, c: Call):
        """칸을 다 채운 배열. 처음 쓰는 자리에서 한 번 적는다"""
        if c.to is None:
            got, out = {o: v for o, v in c.args if isinstance(o, int)}, []
            kind = {o for o, v in got.items() if isinstance(v, tuple) and v[0] == "cls" and any(not isinstance(w := real(got.get(o - k)), tuple) and w is not None or isinstance(w, tuple) and w[0] != "cls" for k in (24, 16, 8))}
            for o in sorted(got):                              # 종류를 함께 적는 배열([Any])이면 종류는 뺀다
                if o not in kind:
                    out.append(self._arg(b, got[o]))
            v = Let(b, len(b.stm), ("list", *self._pairs(out)))
            c.to = v
            b.stm.append(v)
        return c.to

    def _closure(self, b: Block, a, z):
        """함수와 붙잡아 둔 값 → 클로저. 잠깐 쓰는 클로저는 값을 스택에 둔다"""
        got = self._pair(a, z)
        if got is None and isinstance(a, tuple) and a[0] in ("fn", "at") and self.app.mean(a[1])[0] == "fn" and isinstance(z, tuple) and z[0] == "sp":
            caps = []
            for k in range(16, 16 + 8 * 16, 8):
                v = b.defs.get(("s", z[1] + k))
                if v is None:
                    break
                caps.append((k, self._arg(b, v)))
            return "block", a[1], "", tuple(caps)
        return got

    def _byref(self, b: Block, c):
        """블록이 붙잡은 __block 변수: 스택에 (0, 자기 주소, 표시, 크기, [베끼기, 없애기], 값) 으로 놓인다"""
        if not isinstance(c, tuple) or c[0] != "sp":
            return self._arg(b, c)
        o = c[1]
        if self._slot(b, o + 8) != ("sp", o):
            return self._arg(b, c)
        flags = self._slot(b, o + 16)
        at = o + (40 if isinstance(flags, tuple) and flags[0] == "n" and flags[1] >> 25 & 1 else 24)
        now = self._slot(b, at)
        if now not in (Q, NONE, ("slot", at)):
            b.stm.append(Store(b, len(b.stm), ("slot", at), now))
        b.defs["s", at] = "slot", at
        return "byref", at

    def _call(self, b: Block, pc: int, to: int, get, put) -> None:
        img = self.img
        if to in img.msgs:
            self._msg(b, pc, img.msgs[to], get)
            return
        c = self.app.callee(to)
        k = c[0]
        if k == "app" and len(self.ins) <= 64:                 # 넘겨주기만 하는 함수인지 볼 때 쓴다
            self.last = to, {i: get(i) for i in (*range(8), 20)}
        if k == "pass":                                        # objc_retain …: 받은 것을 그대로 돌려준다
            self._done(b, get(c[1]), keep=True)
        elif k == "drop":
            self._done(b, NONE, keep=True)
        elif k == "msg":
            s = get(1)
            if isinstance(s, tuple) and s[0] == "sel":
                self._msg(b, pc, s[1], get)
            else:
                self._add(b, "ptr", ("sel?", s), get(0), [get(i) for i in range(2, 2 + self._fresh(b, 2, get))], pc)
        elif k == "super":
            s, r = get(1), get(0)
            if isinstance(r, tuple) and r[0] == "sp":
                r = self._slot(b, r[1])
            self._msg(b, pc, s[1] if isinstance(s, tuple) and s[0] == "sel" else "?", get, sup=r)
        elif k == "sent":
            self._msg(b, pc, c[1], get)
        elif k == "do":
            getattr(self, "_rt_" + c[1])(b, pc, get)
        elif k == "type":                                      # Swift 의 종류 정보
            self._done(b, ("cls", c[1] or "_"), keep=True)
        elif k == "swift":
            self._swift(b, pc, c[1], get, to)
        elif k == "stop" and c[1].startswith(("_$s", "$s")):
            self._swift(b, pc, read(c[1]), get, to)
        elif k in ("fn", "stop"):
            n, var = c[2], c[3]
            args = [get(i) for i in range(min(n, 8) if n >= 0 else self._fresh(b, 0, get))]
            if n > 8:
                sp = get(SP)
                args += [self._slot(b, sp[1] + 8 * i) for i in range(n - 8)] if isinstance(sp, tuple) and sp[0] == "sp" else []
            if var:
                args += self._more(b, get, args)
            self._add(b, "fn", c[1], None, args, pc)
        else:                                                  # 앱의 함수
            s = self.app.signed(to)
            if s is not None:
                self._swift(b, pc, s, get, to)
                return
            n, me = self.app.count(to)
            self._add(b, "app", to, get(20) if me else None, [get(i) for i in range(n)], pc)

    def _fresh(self, b: Block, at: int, get) -> int:
        """몇 개를 넘기는지 모를 때: 앞서 부른 뒤로 새로 채운 칸이 이어진 만큼"""
        n = at
        while n < 8:
            v = get(n)
            if n not in b.fresh and (v in (NONE, Q) or v == ("a", n) or isinstance(v, Phi) and any(real(o) in (NONE, Q) or isinstance(real(o), tuple) and real(o)[0] == "hi" for o in v.ops)) or \
                    isinstance(v, tuple) and v[0] == "hi" and (not n or not same(get(n - 1), v[1])):
                break
            n += 1
        return n - at

    def _more(self, b: Block, get, args) -> list:
        """개수가 정해지지 않은 값들: 스택에 차례로 놓인다. 서식 글이 있으면 % 의 수만큼, 없으면 0 이 나올 때까지"""
        fmt = next((a[1] for a in args[::-1] if isinstance(a, tuple) and a[0] in ("ns", "str")), None)
        sp, out = get(SP), []
        if not isinstance(sp, tuple) or sp[0] != "sp":
            return out
        for i in range(min(formats(fmt), 24) if fmt is not None else 24):
            v = self._slot(b, sp[1] + 8 * i)
            if v in (Q, NONE) or fmt is None and v == ("n", 0) or isinstance(v, tuple) and v[0] in ("old", "sa"):
                break
            out.append(v)
        return out

    def _msg(self, b: Block, pc: int, sel: str, get, sup=None) -> None:
        r, x, f, args = get(0), 2, 32, []
        if isinstance(r, tuple) and r[0] == "at":
            r = self.app.mean(r[1])
        sure = self.app.sure(sel)
        for t in self.app.takes(sel):
            c = "^" if t[:1] == "^" else t.lstrip("rnNoORV^Aj")[:1]
            if c in ("d", "f") or not sure and x < 8 and get(x) in (NONE, Q) and f < 40 and get(f) not in (NONE, Q):       # 종류를 모르면 채운 칸을 보고 안다
                args.append(get(f) if f < 40 else Q)
                f += 1
            elif t[:1] == "{" and (n := floats(t)):            # CGRect 처럼 소수로만 된 묶음
                args.append(("grp", t[1:].split("=")[0], *(get(f + i) if f + i < 40 else Q for i in range(n))))
                f += n
            elif t.startswith("{_NSRange="):
                args.append(("grp", "NSRange", get(x) if x < 8 else Q, get(x + 1) if x < 7 else Q))
                x += 2
            elif x < 8:
                args.append(get(x))
                x += 1
            else:
                sp = get(SP)
                args.append(self._slot(b, sp[1] + 8 * (x - 8)) if isinstance(sp, tuple) and sp[0] == "sp" else Q)
                x += 1
        if sup is None:
            made = isinstance(r, tuple) and r[0] == "new"
            if sel in PILES and (v := self._pile(b, sel, args)) is not None:
                self._done(b, v)
                return
            if sel in VARARG:
                more = self._more(b, get, args)
                if sel in ("arrayWithObjects:", "initWithObjects:") and (args and args[0] != ("n", 0)):
                    self._done(b, ("list", *(self._arg(b, a) for a in (*args, *more))))
                    return
                if sel in ("dictionaryWithObjectsAndKeys:", "initWithObjectsAndKeys:") and len(more) % 2:
                    vs = [self._arg(b, a) for a in (*args, *more)]
                    self._done(b, ("dict", *zip(vs[1::2], vs[::2])))
                    return
                args += more
            if made and sel.startswith("init"):
                self._add(b, "new", (r[1], sel), None, args, pc)
                return
            if isinstance(r, tuple) and r[0] == "cls":
                if sel in ("alloc", "allocWithZone:"):
                    self._done(b, ("new", r[1]))
                    return
                if sel == "new":
                    self._add(b, "new", (r[1], "init"), None, [], pc)
                    return
                if sel == "class":
                    self._done(b, r, keep=True)
                    return
            if sel in ("retain", "autorelease", "self"):
                self._done(b, r, keep=True)
                return
            if sel == "release":
                self._done(b, NONE, keep=True)
                return
        c = self._add(b, "msg" if sup is None else "sup", sel, r if sup is None else sup, args, pc)
        if self.app.gives(sel).startswith("{_NSRange"):
            b.defs[0], b.defs[1] = ("part", c, 0), ("part", c, 1)

    def _pile(self, b: Block, sel: str, args: list):
        """@[…] 와 @{…}: 스택에 늘어놓은 값들을 배열 · 사전으로"""
        n, at = real(args[-1]), [real(a) for a in args[:-1]]
        if not (isinstance(n, tuple) and n[0] == "n" and n[1] <= 64) or not all(isinstance(a, tuple) and a[0] == "sp" for a in at):
            return None
        rows = [[self._arg(b, self._slot(b, a[1] + 8 * i)) for i in range(n[1])] for a in at]
        return ("dict", *zip(rows[1], rows[0])) if len(rows) == 2 else ("list", *rows[0])

    def _swift(self, b: Block, pc: int, s, get, to: int) -> None:
        """이름을 아는 Swift 함수: 이름에 적힌 종류를 보고 받는 값을 모은다"""
        x, f, args, out = 0, 32, [], get(8)
        if s.kind == "other" and s.base.startswith("default"):                               # 적지 않은 값(기본값)
            if isinstance(real(out), tuple) and real(out)[0] == "sp":
                b.defs["s", real(out)[1]] = ("dflt",)
            self._done(b, ("dflt",), keep=True)
            b.defs[32] = ("dflt",)
            return
        for t, n in zip(s.params or (), s.sizes):
            if n == 0:
                k = 4 if t.startswith("CGRect") else 2 if t in ("CGPoint", "CGSize") else 1
                if k > 1:
                    args.append(("grp", t, *(get(f + i) if f + i < 40 else Q for i in range(k))))
                    f += k
                    continue
                args.append(get(f) if f < 40 else Q)
                f += 1
                continue
            a = get(x) if x < 8 else Q
            if n == 3:                                         # StaticString: 자리 · 길이 · 표시
                k, x = get(x + 1) if x < 7 else Q, x + 3
                if isinstance(a, tuple) and a[0] == "at" and isinstance(k, tuple) and k[0] == "n":
                    a = "str", self.img.raw(a[1], min(k[1], 4096)).decode("utf-8", "replace")
                args.append(a)
                continue
            if n >= 2:
                z = get(x + 1) if x < 7 else Q
                a = (self._closure(b, a, z) if "->" in t else self._pair(a, z)) or a
            args.append(self._deref(b, a) if n < 0 else a)
            x += max(n, 1)
        if s.base == "_allocateUninitializedArray":            # [a, b, c]: 자리를 얻어 차례로 채운다
            c = Call(b, len(b.stm), "list", None, None, [], pc)
            b.stm.append(c)
            self._done(b, c, ("cells", c))
            return
        if s.base == "_finalizeUninitializedArray":
            self._done(b, get(0), keep=True)
            return
        if s.ctx[-1:] == ("DefaultStringInterpolation",) and s.kind in ("func", "init"):      # "값은 \\(x) 입니다"
            if s.kind == "init":
                c = Call(b, len(b.stm), "list", ("text",), None, [], pc)
                self._done(b, c)
                return
            at = real(get(20))
            c = self._deref(b, at)
            if isinstance(c, Call) and c.to == ("text",):
                v = self._deref(b, get(0)) if s.sizes and s.sizes[0] < 0 else self._pair(get(0), get(1)) or get(0)
                if s.sizes and s.sizes[0] == 0:
                    v = get(32)
                c.args.append((len(c.args), self._arg(b, v)))
                self._done(b, NONE)
                return
        if s.labels[:1] == ("stringInterpolation",):
            c = self._deref(b, get(0))
            if isinstance(c, Call) and c.to == ("text",):
                parts = [v for _, v in c.args if v != ("str", "")]
                v = parts[0] if len(parts) == 1 and isinstance(parts[0], tuple) and parts[0][0] == "str" else ("text", *parts) if parts else ("str", "")
                if v[0] == "text":
                    v = Let(b, len(b.stm), v)
                    b.stm.append(v)
                self._done(b, v)
                return
        if s.labels[:1] == ("dictionaryLiteral",) and s.kind == "init":
            v = self._arg(b, get(0))
            if isinstance(v, Let) and v.of[0] == "list":
                self._done(b, ("made", v))
                return
        owner, recv = s.ctx[-1] if len(s.ctx) > 1 else "", None
        if s.kind == "init" and s.own == -2:                   # 약속에 덧붙인 만들기: Int("12") 의 Int 는 뒤 칸에 온다
            k = next((v for i in range(x, 8) if isinstance(v := get(i), tuple) and v[0] == "cls"), None)
            if k is not None:
                s = s.of(k[1])
        if owner and not s.static and s.kind not in ("init", "other", "addr") or s.kind == "init" and not s.ret:
            n = s.own
            by = real(get(20))
            here = 0 < n and x < 8 and get(x) not in (NONE, Q, self.entry.get(x, ("a", x)))   # 값으로 넘긴 자기 자신은 받는 값들 바로 뒤 칸에 있다
            into = isinstance(by, tuple) and by[0] == "sp" and self._slot(b, by[1]) not in (Q, NONE)
            if n == 2 and x < 7 and (here or not into):
                a, z = get(x), get(x + 1)
                recv = self._pair(a, z) or a
            elif n == 1 and owner in VALUES and x < 8 and (here or not into):
                recv = get(x)
            elif into:                                         # 자기 자신을 고치는 메서드
                recv = self._deref(b, by)
                if s.base == "append" and owner == "String" and len(args) == 1:
                    b.defs["s", by[1]] = op("+", recv, args[0])
                    self._done(b, NONE)
                    return
            else:
                recv = self._deref(b, get(20))
        ret = s.size if s.ret or s.kind == "init" else 1
        if s.base in BRIDGE:                                   # NSString ↔ String: 값은 그대로다
            v = args[0] if args else recv if recv is not None else get(0)
            self._give(b, self._arg(b, v), ret, out)
            return
        if s.labels[:1] == ("_builtinStringLiteral",):
            p, n = get(0), get(1)
            if isinstance(p, tuple) and p[0] in ("at", "str") and isinstance(n, tuple) and n[0] == "n":
                self._give(b, ("str", self.img.raw(p[1], n[1]).decode("utf-8", "replace") if p[0] == "at" else p[1]), 2, out)
                return
        err = get(21) == ("n", 0) and self._errs(pc)
        c = self._add(b, "swift", (s, to), recv, args, pc)
        if s.kind == "addr":                                   # 전역 변수의 자리
            b.defs[0] = "ptr", c
            return
        self._give(b, c, ret, out)
        if s.ret.endswith("?") and (s.ret[:-1] in NUMBERS or s.kind == "init" and s.own == -2 and s.ctx[-1] in NUMBERS):      # 둘째 칸이 1 이면 값이 없다
            out = real(out)
            b.defs[1 if ret > 0 or not isinstance(out, tuple) or out[0] != "sp" else ("s", out[1] + 8)] = "c", "==", c, ("n", 0)
        if err:
            b.defs[21] = ("err",)

    def _deref(self, b: Block, v):
        """값을 담은 곳의 주소 → 그 값"""
        v = real(v)
        if isinstance(v, tuple):
            if v[0] == "ptr":
                return v[1]
            if v[0] == "sp":
                got = self._slot(b, v[1])
                return got if got not in (Q, NONE) else v
        return v

    def _give(self, b: Block, v, size: int, out) -> None:
        """돌려준 값을 그 종류가 쓰는 칸에 둔다. 큰 값은 부른 쪽이 준 자리(x8)에"""
        if size < 0:
            out = real(out)
            self._done(b, NONE)
            if isinstance(out, tuple) and out[0] == "sp":
                b.defs["s", out[1]] = v
            elif out not in (Q, NONE) and not (isinstance(out, tuple) and out[0] == "old"):
                self._store(b, out, 0, v, 8)
        elif not (isinstance(v, Call) and b.defs.get(0) is v):
            self._done(b, v)

    def _errs(self, pc: int) -> bool:
        """바로 뒤에서 오류 칸(x21)을 보는가"""
        i = (pc - self.start) // 4
        for x in self.ins[i + 1:i + 12]:
            if x[0] in ("cbz", "cbnz") and x[1] == 21 or x[0] in ("mov", "cmp") and 21 in x[1 + (x[0] == "mov"):3] or x[0] == "st" and x[1] == 21 or x[0] == "stp" and 21 in x[1:3]:
                return True
            if x[0] in ("bl", "blr", "b", "ret") or x[0] in ("imm", "mov") and x[1] == 21:
                break
        return False

    def _dyn(self, b: Block, pc: int, f, get, put) -> None:
        """값으로 부르기: 블록 · Swift 의 표 · 함수 포인터"""
        f, r = real(f), get(0)
        if isinstance(f, tuple) and f[0] == "at":
            f = self.app.mean(f[1])
        if isinstance(f, tuple) and f[0] == "vw":
            self._witness(b, f[2], get)
            return
        if isinstance(f, tuple) and f[0] == "fn":
            self._call(b, pc, f[1], get, put)
            return
        if isinstance(f, tuple) and f[0] == "ext":
            c = self.app.known(f[1])
            if c[0] == "msg":
                s = get(1)
                self._msg(b, pc, s[1] if isinstance(s, tuple) and s[0] == "sel" else "?", get)
                return
            if c[0] == "swift":
                self._swift(b, pc, c[1], get, 0)
                return
        if isinstance(f, Load) and f.of[0] == "mem":
            _, of, off, _ = f.of
            if off == 16 and (of is r or of == r):             # 블록을 부른다
                self._add(b, "blk", None, r, [get(i) for i in range(1, 1 + self._fresh(b, 1, get))], pc)
                return
            of = real(of)
            if isinstance(of, tuple) and of[0] == "cls" and (to := self.app.method(of[1], off)):        # 클래스의 메서드
                self._call(b, pc, to, get, put)
                return
            if isinstance(of, tuple) and of[:2] == ("op", "&"):
                of = real(of[2])
            if isinstance(of, Load) and of.of[0] == "mem" and not of.of[2]:                  # 객체의 표에서 고른 메서드
                me, obj = get(20), real(of.of[1])
                if me is obj or me == obj:
                    to = self.app.method(self.app.kind_of(obj, self), off)
                    if to:
                        self._call(b, pc, to, get, put)
                    else:
                        self._add(b, "vt", off, me, [get(i) for i in range(self._fresh(b, 0, get))], pc)
                    return
        self._add(b, "ptr", ("ptr", f), None, [get(i) for i in range(self._fresh(b, 0, get))], pc)

    def _witness(self, b: Block, off: int, get) -> None:
        """값을 다루는 함수들의 표에서 부른 것: 베끼기 · 옮기기 · 비었는지 보기"""
        to, src = get(0), get(1)
        if off in (0, 16, 24, 32, 40):
            self._store(b, to, 0, self._deref(b, src), 8)
            self._done(b, to, keep=True)
        elif off == 48:                                        # 값이 있으면 0, 없으면 1
            self._done(b, ("c", "==", self._deref(b, to), ("n", 0)), keep=True)
        elif off == 56:
            if src == ("n", 1):
                self._store(b, to, 0, ("n", 0), 8)
            self._done(b, NONE, keep=True)
        elif off == 104:                                       # 열거형의 갈래 정하기
            v = self._deref(b, to)
            self._store(b, to, 0, ("case", src) if v is to or isinstance(v, tuple) and v[0] == "sp" else ("case", src, v), 8)
            self._done(b, NONE, keep=True)
        elif off == 88:
            self._done(b, ("tag", self._deref(b, to)), keep=True)
        else:                                                  # 없애기 등
            self._done(b, NONE, keep=True)

    # ------------------------------------------------------------------ 실행 환경의 함수들
    def _rt_alloc(self, b, pc, get):
        r = get(0)
        self._done(b, ("new", r[1]) if isinstance(r, tuple) and r[0] == "cls" else ("new", r))

    def _rt_make(self, b, pc, get):
        r = get(0)
        self._add(b, "new", (r[1] if isinstance(r, tuple) and r[0] == "cls" else r, "init"), None, [], pc)

    def _rt_object(self, b, pc, get):
        r = get(0)
        if isinstance(r, tuple) and r[0] == "cls":
            self._done(b, ("new", r[1]))
        else:
            self._add(b, "box", None, None, [], pc)

    def _rt_isa(self, b, pc, get):
        r = get(0)
        if isinstance(r, tuple) and r[0] == "cls":
            self._done(b, r, keep=True)
        else:
            self._add(b, "msg", "class", r, [], pc)

    def _rt_kind(self, b, pc, get):
        self._add(b, "msg", "isKindOfClass:", get(0), [get(1)], pc)

    def _rt_responds(self, b, pc, get):
        self._add(b, "msg", "respondsToSelector:", get(0), [get(1)], pc)

    def _rt_load(self, b, pc, get):
        self._done(b, self._load(b, get(0), 0, 8, False), keep=True)

    def _rt_store(self, b, pc, get):
        v = get(1)
        self._store(b, get(0), 0, v, 8)
        self._done(b, v, keep=True)

    def _rt_copy(self, b, pc, get):
        """둘째가 가리키는 값을 첫째가 가리키는 곳에"""
        self._store(b, get(0), 0, self._load(b, get(1), 0, 8, False), 8)
        self._done(b, NONE, keep=True)

    def _rt_move(self, b, pc, get):
        """첫째가 가리키는 값을 둘째가 가리키는 곳에 (Swift 가 큰 값을 옮길 때)"""
        to = get(1)
        self._store(b, to, 0, self._load(b, get(0), 0, 8, False), 8)
        self._done(b, to, keep=True)

    def _rt_setprop(self, b, pc, get):
        self._store(b, op("+", get(0), get(3)), 0, get(2), 8)
        self._done(b, NONE)

    def _rt_getprop(self, b, pc, get):
        self._done(b, self._load(b, op("+", get(0), get(2)), 0, 8, False))

    def _rt_second(self, b, pc, get):
        self._done(b, get(1))


GONE = (*range(18), *range(32, 40))                            # 부르는 동안 바뀔 수 있는 칸
VALUES = {"Int", "UInt", "Bool", "Int32", "UInt32", "Int64", "UInt64", "UInt8", "Int8", "Array", "Dictionary", "Set", "Character"}
BRIDGE = {"_convertNSErrorToError", "_convertErrorToNSError", "_bridgeToObjectiveC", "_unconditionallyBridgeFromObjectiveC", "_forceBridgeFromObjectiveC", "_bridgeAnythingToObjectiveC", "_bridgeAnyObjectToAny"}
PILES = {"dictionaryWithObjects:forKeys:count:", "initWithObjects:forKeys:count:", "arrayWithObjects:count:", "initWithObjects:count:", "setWithObjects:count:"}


def pick(c, a, b, p, yes):
    """조건에 따라 a 또는 b. 더 간단한 말로 되면 그것으로, 식으로 적을 만큼 작지 않으면 None"""
    if same(a, b):
        return a
    if (a, b) == (("n", 1), ("n", 0)):
        return c
    if (a, b) == (("n", 0), ("n", 1)):
        return negate(c)
    r = real(c)
    if isinstance(r, tuple) and r[0] == "c" and real(r[3]) == ("n", 0) and r[1] in ("==", "!="):
        t, f = (a, b) if r[1] == "==" else (b, a)
        x = real(r[2])
        x = real(x[1]) if isinstance(x, tuple) and x[0] == "hi" else x
        if t == ("n", 0) and same(f, x):                       # x 가 없으면 없음, 있으면 x
            return f
        if isinstance(x, Call) and x.opt == 1 and same(f, x) and size(t) < 6:
            return "else", x, t
    if isinstance(r, tuple) and r[0] == "c" and real(r[3]) == ("n", 2) and r[1] in ("==", "!=") and isinstance(x := real(r[2]), Call) and x.opt == 2:
        t, f = (a, b) if r[1] == "==" else (b, a)
        if same(f, x) or isinstance(f, tuple) and f[:2] == ("op", "&") and same(f[2], x) and f[3] == ("n", 1):
            return "else", x, t
    if a in (Q, NONE):
        return b
    if b in (Q, NONE):
        return a
    if size(a) + size(b) + size(r) < 24 and a is not p and b is not p:
        if a == ("n", 1) and yes(b):
            return "or", c, b
        if b == ("n", 1) and yes(a):
            return "or", negate(c), a
        if b == ("n", 0) and yes(a):
            return "and", c, a
        if a == ("n", 0) and yes(b):
            return "and", negate(c), b
    if a is p or b is p or size(a) + size(b) > 6 or any(isinstance(v, tuple) and v[0] in ("old", "hi", "sp", "ref", "slot", "block") for v in (a, b)):
        return None
    return "pick", c, a, b


def same(a, b) -> bool:
    a, b = real(a), real(b)
    return a is b or a == b


VARARG = {"stringWithFormat:", "initWithFormat:", "appendFormat:", "stringByAppendingFormat:", "localizedStringWithFormat:", "predicateWithFormat:", "raise:format:", "arrayWithObjects:",
          "initWithObjects:", "setWithObjects:", "dictionaryWithObjectsAndKeys:", "initWithObjectsAndKeys:", "orderedSetWithObjects:", "executeQueryWithFormat:", "executeUpdateWithFormat:",
          "executeQuery:", "executeUpdate:", "initWithTitle:message:delegate:cancelButtonTitle:otherButtonTitles:", "initWithTitle:delegate:cancelButtonTitle:destructiveButtonTitle:otherButtonTitles:"}


def formats(s: str) -> int:
    """서식 글에서 값을 받는 자리의 수: %@ %d %1$@ … (%% 는 아니다)"""
    n = i = top = 0
    while (i := s.find("%", i)) >= 0:
        i += 1
        if s[i:i + 1] == "%":
            i += 1
            continue
        j = i
        while j < len(s) and s[j].isdigit():
            j += 1
        if s[j:j + 1] == "$":
            top = max(top, int(s[i:j] or 0))
            continue
        while i < len(s) and s[i] in "0123456789.-+ #'*hlqLzjt":
            n += s[i] == "*"
            i += 1
        n += i < len(s)
    return max(n, top)


def floats(t: str) -> int:
    """소수로만 된 묶음(CGRect · CGPoint · UIEdgeInsets)의 칸 수. 넷이 넘으면 주소로 넘긴다"""
    n = i = 0
    body = t.partition("=")[2]
    while i < len(body):
        c = body[i]
        if c == "{":
            i = body.find("=", i)
            if i < 0:
                return 0
        elif c == '"':
            i = body.find('"', i + 1)
            if i < 0:
                return 0
        elif c in "df":
            n += 1
        elif c != "}":
            return 0
        i += 1
    return n if 0 < n <= 4 else 0
