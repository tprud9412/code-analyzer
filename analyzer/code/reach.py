"""어느 대입이 어느 줄까지 닿는가.

  let d = "x"; if (m) { d = q } else { d = "v" } run(d)        두 갈래가 모두 새로 담았으니 "x" 는 닿지 않는다. q 는 닿는다
  for (…) { if (x) { d = q; break } d = "v" } run(d)           q 는 break 로 빠져나와 닿는다
  const o = req.body; if (!o.cmd) o.cmd = "ls"; run(o.cmd)     cmd 칸에는 "ls" 도, 처음부터 들어 있던 것도 닿는다

함수 하나를 적힌 차례대로 읽으면서 지금 살아 있는 대입들을 들고 간다. 갈래는 저마다 따로 읽어 끝에서 합치고, 떠나는 갈래(return · throw)는 합치지 않는다.
반복문은 앞 바퀴에서 담은 것이 다시 위로 돌아온다. 모양을 모르는 것은 "그럴 수도 있다" 로 읽는다: 새로 담은 것은 살리고, 있던 것도 지우지 않는다.

대입 기록에 적는 것 (적지 않았으면 그 대입 뒤의 모든 줄에 닿고 앞의 줄에는 닿지 않는다):
  off   그 뒤의 줄인데 닿지 않는 줄 [첫 줄, 끝 줄, 첫 줄, 끝 줄 …]        on    앞이나 같은 줄인데 닿는 줄 (반복문)
  offs  칸마다 다를 때 {칸: 닿지 않는 줄}: o = req.body 는 살아 있어도 o.cmd 를 새로 담았다면 cmd 칸에서는 끊긴다
함수에 적는 것:
  stay  {이름: 담기 전부터 있던 값(받은 인자 · 필드 · 바깥 변수)이 첫 대입 뒤에도 닿는 줄}. 이 칸이 있으면 읽은 함수다
  into  {이름: {안쪽 콜백: 그 콜백이 담은 값이 닿지 않는 줄}}
"""
from __future__ import annotations

import re
from bisect import bisect_left

from .anon import _BLOCKS, _CASE, _CATCH, _CLASS, _DEFINE, _FINAL, _IF, _LAMBDA, _LOOP, _RETURN, _SWITCH, _THROWS, _TRY
from .conds import _TOPS

_SKIP = frozenset(("comment", "line_comment", "block_comment", "empty_statement"))
_BOXES = _BLOCKS | _TOPS | {"statement_list", "then", "colon_block", "compilation_unit", "control_structure_body", "begin_block", "else_clause", "else", "do", "lambda_literal", "finally_clause", "finally_block", "ensure"}
_THIN = frozenset(("expression_statement", "parenthesized_statements", "declaration_statement", "global_statement", "labeled_expression"))
_CHOICES = frozenset(("ternary_expression", "conditional_expression", "conditional"))
_LOOPS = _LOOP | {"repeat_while_statement", "for_of_statement"}
_LATE = frozenset(("do_statement", "do_while_statement", "repeat_while_statement"))          # 본문을 먼저 한 번 한다
_EACH = frozenset(("for_in_statement", "enhanced_for_statement", "foreach_statement", "for_each_statement", "for", "for_range_loop", "for_of_statement"))
_MODS = frozenset(("if_modifier", "unless_modifier", "while_modifier", "until_modifier", "rescue_modifier"))
_THROUGH = frozenset(("with_statement", "synchronized_statement", "using_statement", "lock_statement", "checked_statement", "fixed_statement", "unsafe_statement", "declare_statement"))
_FALLS = frozenset(("switch_case", "switch_default", "case_statement", "default_statement", "switch_block_statement_group"))          # 멈추지 않으면 다음 갈래로 이어진다
_OWN = frozenset(("list_comprehension", "generator_expression", "set_comprehension", "dictionary_comprehension"))          # 이 안에서 담은 이름은 밖에서 보이지 않는다
_JUMPS = frozenset(("break_statement", "continue_statement", "break_expression", "continue_expression", "jump_expression", "break", "next", "redo", "retry", "control_transfer_statement", "goto_statement"))
_LOGIC = frozenset(("binary_expression", "boolean_operator", "binary", "conjunction_expression", "disjunction_expression", "elvis_expression"))
_SHORT = frozenset(("&&", "||", "and", "or", "??", "?:"))
_SCOPED = frozenset(("js", "go", "kotlin", "swift", "csharp", "java"))
_DECLARES = frozenset(("lexical_declaration", "short_var_declaration", "var_declaration", "property_declaration", "local_declaration_statement", "local_variable_declaration", "const_declaration"))
_WORDS = re.compile(r"[\w$]+")
_TRUE = frozenset(("true", "True", "TRUE", "1", ":true"))
_BITS, _LINES, _DEEP = 6000, 30000, 4


class _Frame:
    __slots__ = ("kind", "label", "out", "next", "depth")

    def __init__(self, kind: str, label: str, depth: int):
        self.kind, self.label, self.out, self.next, self.depth = kind, label, None, None, depth


class _Lost(Exception):
    """이 함수는 읽지 않는다 (goto · 너무 큰 함수)"""


def _join(a: int | None, b: int | None) -> int | None:
    return b if a is None else a if b is None else a | b


def _word(text: str, name: str) -> bool:
    i = text.find(name)
    while i >= 0:
        if not (text[i - 1:i].isalnum() or text[i - 1:i] in ("_", ".")) and not (text[i + len(name):i + len(name) + 1].isalnum() or text[i + len(name):i + len(name) + 1] == "_"):
            return True
        i = text.find(name, i + 1)
    return False


class _Walk:
    """함수 하나"""

    def __init__(self, ck, fn: dict, node, body, inner: list, nl: list):
        self.ck, self.t, self.fam, self.fn, self.node, self.nl = ck, ck.t, ck.fam, fn, node, nl
        self.first, self.last = fn["line"], max(fn.get("end_line") or 0, node.end_point[0] + 1)
        self.src = ck.src
        self.frames: list = []
        self.scopes: list = []
        self.tries: list = []
        self.loops, self.label = 0, ""
        self._rows(body, inner)
        self.at: list = [None] * (self.last - self.first + 1)

    # ------------------------------------------------------------------ 이름과 칸에 자리를 매긴다
    def _rows(self, body, inner: list) -> None:
        rows = [(a["_b"], n, f"{n}.{a['key']}" if a.get("key") and a.get("into") else n, a) for n, lst in self.fn["assigns"].items() if n != "<return>" for a in lst if "_b" in a and not a.get("dead")]
        rows += [(b, n, n, {"line": ln, "_n": at, "in": gid}) for b, n, ln, at, gid in inner]
        rows.sort(key=lambda r: r[0])
        self.rows, self.keys = rows, [r[0] for r in rows]
        self.a, self.z = body.start_byte, body.end_byte
        if body.parent is not None and body.parent.id == self.node.id and self.node.type in _LAMBDA:
            self.z = max(self.z, self.node.end_byte)
        cells = list(dict.fromkeys(r[2] for r in rows))
        known = set(cells)
        up = {c: [p for i, x in enumerate(c) if x == "." and (p := c[:i]) in known] for c in cells}          # 위에 있는 이름들
        under: dict = {c: [] for c in cells}
        for c in cells:
            for p in up[c]:
                under[p].append(c)
        of: dict = {c: [] for c in cells}
        for i, r in enumerate(rows):
            of[r[2]].append(i)
        n = len(rows)
        self.first_bit = {c: n + j for j, c in enumerate(cells)}
        n += len(cells)
        self.via: dict = {}                                  # (대입, 아래 칸) → 자리
        for c in cells:
            for p in up[c]:
                for i in of[p]:
                    self.via[(i, c)] = n
                    n += 1
            if n > _BITS:
                raise _Lost
        total = {c: 1 << self.first_bit[c] for c in cells}
        for c in cells:
            for i in of[c]:
                total[c] |= 1 << i
            for p in up[c]:
                for i in of[p]:
                    total[c] |= 1 << self.via[(i, c)]
        self.whole = {c: total[c] for c in cells}
        for c in cells:
            for s in under[c]:
                self.whole[c] |= total[s]
        self.gen = []
        for i, (_b, _n, c, a) in enumerate(rows):
            g = 1 << i
            for s in under[c]:
                g |= 1 << self.via[(i, s)]
            self.gen.append(g)
        self.cells = cells
        self.bits = n

    def _full(self, i: int) -> bool:
        """있던 것을 지우는 대입인가"""
        _b, name, cell, a = self.rows[i]
        if "in" in a or a.get("soft"):
            return False
        if a.get("acc"):
            return cell != name
        return not (not a["text"] and self.fam == "js" and self.src[a["_b"]:a["_b"] + 4] == b"var ")          # var d; 는 있던 값을 지우지 않는다

    def _some(self, a: int, z: int) -> range:
        return range(bisect_left(self.keys, a), bisect_left(self.keys, z))

    # ------------------------------------------------------------------ 줄에 적는다
    def mark(self, a: int, z: int, st: int | None, out=()) -> None:
        if st is None:
            return
        for box in self.tries:
            box[0] |= st
        at, first = self.at, self.first
        for ln in range(max(a, first), min(z, self.last) + 1):
            if out and any(x <= ln <= y for x, y in out):
                continue
            i = ln - first
            at[i] = st if at[i] is None else at[i] | st

    # ------------------------------------------------------------------ 문장
    def seq(self, nodes, st: int | None) -> int | None:
        for c in nodes:
            st = self.stmt(c, st)
        return st

    def stmt(self, n, st: int | None) -> int | None:
        if st is None or n is None or n.type in _SKIP:
            return st
        t = n.type
        if t in ("goto_statement", "ERROR") and t[0] == "g":
            raise _Lost
        if t == "labeled_statement":
            kids = [c for c in n.named_children if c.type not in _SKIP]
            name, inner = self.t(kids[0]) if len(kids) > 1 else "", kids[-1] if kids else None
            if inner is not None and inner.type in _LOOPS:
                self.label = name
                return self.stmt(inner, st)
            box = self._push("label", name)
            return _join(self.stmt(inner, st), self._pop(box))
        if t in ("statement_label", "label"):                # Swift · Kotlin 은 반복문 앞에 따로 적는다
            self.label = self.t(n).strip("@: ")
            return st
        if t in _THIN and n.named_child_count == 1 and n.named_children[0].type in _IF | _SWITCH | _TRY | _LOOPS and n.named_children[0].type not in _CHOICES:
            return self.stmt(n.named_children[0], st)
        if t in _IF and t not in _CHOICES or t == "guard_statement":
            return self.branch(n, st)
        if t in _LOOPS:
            return self.loop(n, st)
        if t in _SWITCH:
            return self.switch(n, st)
        if t in _TRY or t == "body_statement" and any(c.type in ("rescue", "ensure") for c in n.named_children):
            return self.attempt(n, st)
        if t in _BOXES:
            return self.block(n, st)
        if t in _DEFINE or t in _CLASS:
            self.mark(n.start_point[0] + 1, n.end_point[0] + 1, st)
            return self._maybe(n, st)
        if t in _JUMPS or t in _RETURN or t in _THROWS or t in ("exit_statement", "yield_statement") or t == "labeled_expression" or t == "identifier":
            word = self.t(n)[:400].split("(")[0].split()
            word = word[0].rstrip(";").split("@")[0] if word else ""
            if word in ("break", "continue", "next", "redo", "retry", "return", "throw", "raise", "exit", "die") or t in _RETURN or t in _THROWS or t == "exit_statement":
                got = self.simple(n, st)
                return self.jump(n, word, got)
        if t in _THROUGH:
            return self.through(n, st)
        got = self.simple(n, st)
        return None if t not in _LAMBDA and self.ck.s.leaves(n) in ("throw", "stop", "return") else got

    def block(self, n, st: int) -> int | None:
        kids = [c for c in n.named_children if c.type not in ("lambda_parameters",)]
        gone = self._fresh(kids) if self.fam in _SCOPED and n.type not in _TOPS else 0
        if not gone:
            return self.seq(kids, st)
        self.scopes.append((st & gone, gone))
        out = self.seq(kids, st)
        self.scopes.pop()
        return None if out is None else out & ~gone | st & gone

    def _fresh(self, kids: list) -> int:
        """이 블록에서 새로 만든 이름들: 블록을 나가면 바깥의 같은 이름이 다시 보인다"""
        mask = 0
        for c in kids:
            if (c.type in _DECLARES or c.type == "variable_declaration" and self.fam == "csharp") and (some := self._some(c.start_byte, c.end_byte)):
                new = self._names(c)
                for i in some:
                    _b, name, cell, a = self.rows[i]
                    if name in new and cell == name and "in" not in a and not a.get("acc") and self._made_here(a, c):
                        mask |= self.whole[cell]
        return mask

    def _names(self, decl) -> set:
        """선언이 새로 만드는 이름들. err := c.Bind(&r) 는 err 만 만든다: 오른쪽의 r 은 바깥에 있던 것에 담는다"""
        out, todo = set(), [(decl, 0)]
        while todo:
            n, deep = todo.pop()
            put = False
            for c in n.children:
                if c.type in ("=", ":=", ","):
                    put = c.type != ","
                elif not put and deep < 4 and c.type.endswith(("declarator", "declaration", "_spec")):
                    todo.append((c, deep + 1))
                elif not put and c.end_byte - c.start_byte < 2000:
                    out.update(_WORDS.findall(self.t(c)))
        return out

    def _head(self, n, z: int) -> int:
        """머리에서 새로 만든 이름: for (const x of xs) · for i := 0; … · if d := f(); …"""
        if self.fam not in _SCOPED or not (some := self._some(n.start_byte, z)):
            return 0
        mask = self._fresh([x for c in n.children if c.start_byte < z for x in (c, *(c.children if c.type == "for_clause" else ()))])
        said = self.src[n.start_byte:min(z, n.start_byte + 300)].decode("utf-8", "replace")
        if self.fam == "js" and "const " not in said and "let " not in said or self.fam == "go" and ":=" not in said:
            return mask
        for i in some:
            _b, name, cell, a = self.rows[i]
            if a.get("here") and cell == name and "in" not in a and "." not in name and not a.get("acc"):
                mask |= self.whole[cell]
        return mask

    def _made_here(self, a: dict, decl) -> bool:
        n = a.get("_n")
        for _ in range(3):
            if n is None or n.id == decl.id:
                return True
            n = n.parent
        return n is not None and n.id == decl.id

    def _maybe(self, n, st: int) -> int:
        """모양을 모르는 것 안에서 담은 것: 그럴 수도 있다"""
        for i in self._some(n.start_byte, n.end_byte):
            st |= self.gen[i]
        return st

    # ------------------------------------------------------------------ 갈래 없는 문장 · 조건식
    def simple(self, n, st: int) -> int:
        return self.part(n, n.start_byte, n.end_byte, st)

    def part(self, top, a: int, z: int, st: int | None) -> int | None:
        """바이트 a..z 를 적힌 차례대로 읽는다. top 은 그것을 감싸는 마디"""
        if st is None or a >= z:
            return st
        lo, hi = self._row(a), self._row(max(a, z - 1))
        some = self._some(a, z)
        if not some:
            self.mark(lo, hi, st)
            return st
        base, lams = st, {}
        for i in some:
            at = self.rows[i][3].get("_n")
            if self.rows[i][3].get("here"):                  # for (const x of xs) run(x) · xs.map((x) => run(x)): 그 줄의 x 는 이미 새 x 다
                own = self.rows[i][1].split(".")[0]
                base = base & ~self.whole[self.rows[i][2]] | self.gen[i] if self._full(i) and own not in self.rows[i][3].get("idents", ()) else base | self.gen[i]
            lam = None
            while at is not None and at.id != top.id:
                at = at.parent
                if at is not None and at.type in _LAMBDA and at.id != top.id and a <= at.start_byte and at.end_byte <= z:
                    lam = at
            if lam is not None:
                lams.setdefault(lam.id, lam)
        out = []
        for lam in lams.values():
            b = self._inside(lam)
            if b is not None and b.start_point[0] < b.end_point[0]:
                out.append((b.start_point[0] + 2 if b.type in _BLOCKS or b.type == "lambda_literal" else b.start_point[0] + 1, b.end_point[0]))
        self.mark(lo, hi, base, out)
        cur, done = st, set()
        for i in some:
            b, name, cell, rec = self.rows[i]
            lam = next((x for x in lams.values() if x.start_byte <= b < x.end_byte), None)
            if lam is not None:
                if lam.id not in done:
                    done.add(lam.id)
                    cur = self.inline(lam, cur)
                continue
            how = self._may(rec, top)
            if how == "own":
                continue
            cur = cur & ~self.whole[cell] | self.gen[i] if how == "" and self._full(i) else cur | self.gen[i]
            ln = rec["line"]
            if ln < hi:
                self.mark(ln + 1, hi, cur, out)
            end = rec["_n"].end_byte if rec.get("_n") is not None else b
            if end < z and _word(self.src[end:min(z, end + 2000)].decode("utf-8", "replace"), name.split(".")[0]):          # (d = q) && run(d)
                self.mark(ln, ln, cur, out)
        return cur

    def _row(self, b: int) -> int:
        return bisect_left(self.nl, b) + 1

    def _may(self, rec: dict, top) -> str:
        """이 문장을 지나면 반드시 담기는가: 빈 글이면 반드시 · may 는 그럴 수도 · own 은 이 식 안에서만 쓰는 이름"""
        at = rec.get("_n")
        if at is None:
            return ""
        got = "may" if "in" in rec else ""
        while at is not None and at.id != top.id:
            up = at.parent
            if up is None:
                break
            t = up.type
            if t in _OWN:
                return "own"
            if t in _LOGIC and up.child_count > 2 and any(c.type in _SHORT or self.t(c) in ("and", "or") for c in up.children[1:-1] if not c.is_named or c.type in _SHORT) and up.named_children and up.named_children[0].id != at.id:
                got = got or "may"
            elif t in _CHOICES or t in _IF and up.id != top.id:
                cond = up.child_by_field_name("condition") or (up.named_children[1] if t == "conditional_expression" and self.fam == "python" and up.named_child_count == 3 else None)
                if cond is None or cond.id != at.id:
                    got = got or "may"
            elif (t in _LAMBDA or t in _CASE or t in _LOOPS or t in _CATCH) and up.id != top.id:
                got = got or "may"
            at = up
        return got

    def _inside(self, lam):
        if lam.type == "lambda_literal":
            return lam
        return lam.child_by_field_name("body") or next((c for c in reversed(lam.named_children) if c.type not in _SKIP), None)

    def inline(self, lam, st: int) -> int:
        """이 함수의 이름에 담는 안쪽 식(자바의 람다 · Kotlin 의 뒤에 붙인 묶음): 하지 않을 수도, 여러 번 할 수도 있다"""
        body = self._inside(lam)
        if body is None or body.type in _SKIP:
            return self._maybe(lam, st)
        head = st
        for _ in range(2):
            box = self._push("lambda", "")
            got = _join(self.stmt(body, head), self._pop(box))
            new = head if got is None else head | got
            if new == head:
                break
            head = new
        return head

    # ------------------------------------------------------------------ if
    def branch(self, n, st: int) -> int | None:
        if n.type in _MODS:                                  # d = q if m
            cond, yes, _no = self.ck.s.split(n)
            yes = yes or n.child_by_field_name("body")
            cur = self.part(n, cond.start_byte, cond.end_byte, st) if cond is not None else st
            return _join(cur, self.stmt(yes, cur))
        arms = self.ck._chain(n)
        if not arms:
            return self._maybe(n, self.simple(n, st))
        if self.fam == "go" and (init := n.child_by_field_name("initializer")) is not None and (gone := self._head(n, init.end_byte)):
            self.scopes.append((st & gone, gone))
            got = self._arms(n, arms, st)
            self.scopes.pop()
            return None if got is None else got & ~gone | st & gone
        return self._arms(n, arms, st)

    def _arms(self, n, arms: list, st: int) -> int | None:
        outs, cur, at = None, st, n.start_byte
        for conds, _want, body in arms:
            if conds is None:                                # 나머지
                return _join(outs, cur if body is None else None if self._dead(body) else self.stmt(body, cur))
            stop = max((c.end_byte for c in conds), default=at) if body is None else body.start_byte
            cur = self.part(n, at, max(at, stop), cur)
            if cur is None:
                return outs
            if body is None:
                outs = _join(outs, cur)
            elif not self._dead(body):
                outs = _join(outs, self.stmt(body, cur))
            at = max(at, stop if body is None else body.end_byte)
        return outs

    def _dead(self, n) -> bool:
        return any(a <= n.start_byte and n.end_byte <= z for a, z in self.fn.get("_dead") or ())

    # ------------------------------------------------------------------ 반복
    def _push(self, kind: str, label: str) -> _Frame:
        f = _Frame(kind, label, len(self.scopes))
        self.frames.append(f)
        return f

    def _pop(self, f: _Frame) -> int | None:
        self.frames.pop()
        return f.out

    def loop(self, n, st: int) -> int | None:
        body = n.child_by_field_name("body") or next((c for c in reversed(n.named_children) if c.type in _BOXES), None)
        gone = self._head(n, body.start_byte) if body is not None and n.type not in _MODS and n.type not in _LATE else 0
        if not gone:
            return self._loop(n, st)
        self.scopes.append((st & gone, gone))
        got = self._loop(n, st)
        self.scopes.pop()
        return None if got is None else got & ~gone | st & gone

    def _loop(self, n, st: int) -> int | None:
        label, self.label = self.label or next((self.t(c).strip("@: ") for c in n.named_children if c.type == "label"), ""), ""          # Kotlin 은 반복문 안에 적는다
        f, t = n.child_by_field_name, n.type
        if t in ("while_modifier", "until_modifier"):
            body, cond = f("body"), f("condition")
            late = body is not None and body.type == "begin"
        else:
            body, cond, late = f("body"), f("condition"), t in _LATE
        if body is None:
            body = next((c for c in reversed(n.named_children) if c.type in _BOXES and (cond is None or c.id != cond.id)), None)
        if body is None:
            return self.simple(n, st)
        clause = next((c for c in n.named_children if c.type == "for_clause"), None)
        g = clause.child_by_field_name if clause is not None else f
        init = g("initializer") or g("init") or g("initialize")
        step = g("update") or g("increment")
        cond = g("condition") or cond
        rest = f("alternative")
        each = t in _EACH or t == "for_statement" and init is None and step is None and cond is None and (f("left") or f("collection") or any(c.type in ("range_clause", "variable_declaration", "multi_variable_declaration") for c in n.named_children)) is not None
        if each and t == "for_statement" and not (f("left") or f("collection")) and not any(c.type in ("range_clause", "variable_declaration", "multi_variable_declaration") for c in n.named_children):
            each = False
        said = self.t(cond).strip("() ;") if cond is not None else ""
        ever = not each and (cond is None or cond.type == "empty_statement" or said in (("false", "nil") if "until" in t else _TRUE))
        if init is not None:
            st = self.part(n, n.start_byte, init.end_byte, st)
            if st is None:
                return None
        head, more = st, bool(self._some(body.start_byte, body.end_byte)) or step is not None and bool(self._some(step.start_byte, step.end_byte)) or each
        self.loops += 1
        if self.loops > _DEEP and more:                      # 겹겹이 든 반복: 여기서 담은 것은 모두 위로 돌아온다고 본다
            head, more = self._maybe(n, st), False
        out = leave = None
        for _ in range(3):
            box = self._push("loop", label)
            leave, cur = head, head
            if each:
                a = init.end_byte if init is not None else n.start_byte
                cur = self.part(n, a, body.start_byte, head)
            elif not late and cond is not None:
                cur = leave = self.part(n, cond.start_byte, cond.end_byte, head)
            elif not late:
                self.mark(n.start_point[0] + 1, body.start_point[0] + 1, head)
            cur = _join(self.stmt(body, cur), box.next)
            if late and cur is not None:
                cur = leave = self.part(n, cond.start_byte, cond.end_byte, cur) if cond is not None else cur
            elif late:
                leave = None
            if step is not None and cur is not None:
                cur = self.part(n, step.start_byte, step.end_byte, cur)
            out = self._pop(box)
            new = head if cur is None else head | cur
            if new == head or not more:
                break
            head = new
        self.loops -= 1
        if ever:
            leave = None
        if rest is not None and leave is not None:           # 파이썬: 끝까지 돌면 else
            leave = self.stmt(rest, leave)
        return _join(leave, out)

    def jump(self, n, word: str, st: int | None) -> None:
        if st is None:
            return None
        said = self.t(n)[:200]
        if word in ("return", "throw", "raise", "exit", "die") or n.type in _RETURN or n.type in _THROWS or n.type == "exit_statement":
            if word == "return" or n.type in _RETURN:
                f = next((x for x in reversed(self.frames) if x.kind == "lambda"), None)
                if f is not None:
                    f.out = _join(f.out, self._leave(st, f))
            return None
        rest = said[len(word):].strip(" ;()@\n") if said.startswith(word) else ""
        name = rest.split()[0].strip(";") if rest else ""
        if n.type == "labeled_expression":                   # Kotlin: break@outer
            name = said.partition("@")[2].strip()
        ways = [x for x in self.frames if x.kind != "lambda" and x.kind != "label"]
        if name.isdigit():                                   # PHP: break 2
            f = ways[-int(name)] if 0 < int(name) <= len(ways) else None
        elif name and self.fam != "ruby" and (hit := next((x for x in reversed(self.frames) if x.label == name), None)) is not None:
            f = hit
        elif word == "break":
            f = ways[-1] if ways else None
        else:
            f = next((x for x in reversed(ways) if x.kind == "loop" or self.fam == "php"), None)
        if f is None:
            return None
        got = self._leave(st, f)
        if word == "break" or f.kind != "loop":
            f.out = _join(f.out, got)
        else:
            f.next = _join(f.next, got)
        return None

    def _leave(self, st: int, f: _Frame) -> int:
        for saved, gone in reversed(self.scopes[f.depth:]):
            st = st & ~gone | saved
        return st

    # ------------------------------------------------------------------ switch
    def switch(self, n, st: int) -> int | None:
        label, self.label = self.label, ""
        arms = self.ck._arms(n)
        if not arms:
            return self._maybe(n, self.simple(n, st))
        st = self.part(n, n.start_byte, arms[0].start_byte, st)
        if st is None:
            return None
        box = self._push("switch", label) if self.fam in ("js", "java", "php", "go", "csharp", "swift") else None
        fall = outs = None
        rest = n.type == "select_statement"
        for arm in arms:
            tags, body = self.ck._labels(arm)
            rest |= tags is None
            if self._dead(arm):
                fall = None
                continue
            cur = self.part(n, arm.start_byte, body[0].start_byte, st) if body else st
            if not body:
                self.mark(arm.start_point[0] + 1, arm.end_point[0] + 1, st)
            gone = self._fresh(body) if self.fam in _SCOPED else 0
            cur = _join(cur, fall)
            self.scopes.append((cur & gone, gone))
            was = cur
            cur = self.seq(body, cur)
            self.scopes.pop()
            cur = None if cur is None else cur & ~gone | was & gone
            fall = None
            if arm.type in _FALLS or self._goes_on(arm, body):
                fall = cur
            else:
                outs = _join(outs, cur)
        outs = _join(outs, fall)
        if not rest:
            outs = _join(outs, st)
        return _join(outs, self._pop(box)) if box is not None else outs

    def _goes_on(self, arm, body: list) -> bool:
        """Go · Swift 는 fallthrough 라고 적어야 이어진다"""
        if self.fam not in ("go", "swift"):
            return False
        return self.t(arm).rstrip("} \n\t;").endswith("fallthrough")

    # ------------------------------------------------------------------ try
    def attempt(self, n, st: int) -> int | None:
        kids = [c for c in n.named_children if c.type not in _SKIP]
        catches = [c for c in kids if c.type in _CATCH]
        last = next((c for c in kids if c.type in _FINAL), None)
        rest = next((c for c in kids if c.type in ("else_clause", "else")), None)
        ends = {c.id for c in (*catches, last, rest) if c is not None}
        body = [c for c in kids if c.id not in ends]
        head = [c for c in body if c.type == "resource_specification"]
        for c in head:                                       # try (var in = open(q)) { … }
            st = self.part(n, c.start_byte, c.end_byte, st)
        if st is None:
            return None
        box = [st]
        self.tries.append(box)
        out = self.seq([c for c in body if c not in head], st)
        self.tries.pop()
        if rest is not None:
            out = self.stmt(rest, out)
        for c in catches:
            h = self.ck._handler(c)
            if h is None:
                out = _join(out, box[0])
                continue
            cur = self.part(c, c.start_byte, h.start_byte, box[0]) if h.start_byte > c.start_byte else box[0]
            out = _join(out, self.stmt(h, cur))
        if last is not None:
            self.stmt(last, _join(box[0], out))              # 예외로 떠나는 길에도 거친다
            out = self.stmt(last, out)
        return out

    def through(self, n, st: int) -> int | None:
        """with · synchronized · using: 머리를 읽고 본문을 한 번 한다"""
        body = n.child_by_field_name("body") or next((c for c in reversed(n.named_children) if c.type in _BOXES), None)
        if body is None:
            return self.simple(n, st)
        return self.stmt(body, self.part(n, n.start_byte, body.start_byte, st))

    # ------------------------------------------------------------------ 적는다
    def write(self, st: int | None, end: int) -> None:
        at, first = self.at, self.first
        if st is not None:                                   # 마지막 문장 뒤의 닫는 줄
            self.mark(end + 1, self.last, st)
        near = None
        for i, m in enumerate(at):                           # 읽지 않은 줄(빈 줄 · 닫는 괄호 · 닿을 수 없는 줄)은 앞뒤 줄을 합친 것으로 둔다
            if m is None:
                at[i] = (near,)
            else:
                near = m
        near = None
        for i in range(len(at) - 1, -1, -1):
            if isinstance(at[i], tuple):
                at[i] = _join(at[i][0], near) or 0
            else:
                near = at[i]
        since: dict = {}
        spans: dict = {}
        prev = 0
        for i, m in enumerate([*at, 0]):
            diff = m ^ prev
            while diff:
                low = diff & -diff
                b = low.bit_length() - 1
                if m & low:
                    since[b] = i + first
                else:
                    spans.setdefault(b, []).append((since.pop(b), i + first - 1))
                diff ^= low
            prev = m
        fn, starts = self.fn, {}
        into: dict = {}
        for i, (_b, name, cell, a) in enumerate(self.rows):
            ln = a["line"]
            starts[cell] = min(starts.get(cell, 1 << 30), ln)
            off = self._holes(spans.get(i, ()), ln)
            if "in" in a:
                if off:
                    into.setdefault(name, {})[a["in"]] = off
                continue
            if off:
                a["off"] = off
            if on := [x for s, e in spans.get(i, ()) if s <= ln for x in (s, min(e, ln))]:
                a["on"] = on
        for (i, c), b in self.via.items():
            a, cell = self.rows[i][3], self.rows[i][2]
            if "in" in a:
                continue
            off = self._holes(spans.get(b, ()), a["line"])
            if off != a.get("off", []):
                a.setdefault("offs", {})[c[len(cell) + 1:]] = off
        stay = fn["stay"] = {}
        for c in self.cells:
            ln = min([starts[c], *(starts[c[:i]] for i, x in enumerate(c) if x == "." and c[:i] in starts)])
            if on := [x for s, e in spans.get(self.first_bit[c], ()) if e > ln for x in (max(s, ln + 1), e)]:
                stay[c] = on
        if into:
            fn["into"] = into

    def _holes(self, spans, ln: int) -> list:
        """ln 뒤의 줄 가운데 닿지 않는 줄들"""
        out, at = [], max(ln + 1, self.first)
        for s, e in spans:
            if e < at:
                continue
            if s > at:
                out += [at, s - 1]
            at = max(at, e + 1)
        if at <= self.last:
            out += [at, self.last]
        return out


def _in(spans: list, line: int) -> bool:
    return any(spans[i] <= line <= spans[i + 1] for i in range(0, len(spans), 2))


def alive(a: dict, line, slot: str = "") -> bool:
    """이 대입이 line 줄에 이르렀을 때 살아 있는가. line 이 줄 번호 + 0.5 면 그 줄의 문장까지 지난 뒤다"""
    at = int(line)
    if at == a["line"] and line > at:
        return True
    if at > a["line"]:
        off = (a.get("offs") or {}).get(slot) if slot else None
        return not _in(a.get("off") or () if off is None else off, at)
    return _in(a.get("on") or (), at)


def given(fn: dict, name: str, line) -> bool:
    """담기 전부터 있던 값이 line 줄까지 남아 있는가"""
    lines, own, key = [], fn["assigns"], ""
    at = name
    while at:
        lines += [a["line"] for a in own.get(at) or () if not a.get("dead") and not a.get("late") and a.get("key", key) == key]
        at, _dot, key = at.rpartition(".")
    return not lines or int(line) <= min(lines) or _in(fn["stay"].get(name) or (), int(line))


def lost(fn: dict, name: str, cb: str, line) -> bool:
    """안쪽 콜백 cb 가 이 이름에 담은 값이 line 줄에는 닿지 않는가"""
    return _in(((fn.get("into") or {}).get(name) or {}).get(cb) or (), int(line))


def _body_of(fn: dict, n):
    if fn["kind"] == "file":
        return n
    if n.type in _CLASS or n.type == "lambda_literal":
        return n if n.type == "lambda_literal" else None
    b = n.child_by_field_name("body")
    if b is None:
        b = next((c for c in reversed(n.named_children) if c.type in _BLOCKS or c.type in ("lambda_literal", "do")), None)
    if b is None and n.type in _BLOCKS | {"do_block"}:
        b = n
    return b


def _names(fn: dict) -> set:
    return {str(p).lstrip("$&*. ").split("=")[0].split(":")[0].strip() for p in fn.get("params") or ()} | set(fn.get("own") or ())


def read(ex) -> None:
    """파일 하나의 함수들. 추출이 다 끝난 뒤에 부른다"""
    ck = ex._checks
    inner: dict = {}
    if ck is not None:
        nl = [i for i, b in enumerate(ex.src) if b == 10]
        anon = [(f["_node"], f, _names(f)) for f in ex.functions if f.get("_node") is not None and f["kind"] == "anon" and f["assigns"]]
        todo = [f for f in ex.functions if f.get("_node") is not None and f["assigns"].keys() - {"<return>"} and f["kind"] != "file" or f["kind"] == "file" and len(f["assigns"]) < 4000]
        for f in todo:
            n = f["_node"]
            box = inner[f["id"]] = []
            own = f["assigns"]
            for at, g, mine in anon:
                if g is not f and n.start_byte <= at.start_byte and at.end_byte <= n.end_byte and (f["kind"] == "file" or at.id != n.id):
                    box += [(at.start_byte, k, g["line"], at, g["id"]) for k, lst in g["assigns"].items() if k in own and k not in mine and k.isidentifier()]
        for f in todo:
            n = f["_node"]
            if n is None or (f.get("end_line") or 0) <= f["line"] and n.end_point[0] <= n.start_point[0]:
                continue                                     # 한 줄에 다 적은 함수
            body = _body_of(f, n)
            if body is None or n.end_point[0] - n.start_point[0] > _LINES:
                continue
            try:
                w = _Walk(ck, f, n, body, inner[f["id"]], nl)
                st = 0
                for b in w.first_bit.values():
                    st |= 1 << b
                for i in (*w._some(0, w.a), *w._some(w.z, 1 << 60)):          # 받는 자리에서 담은 것: this.cmd = 인자
                    st = st & ~w.whole[w.rows[i][2]] | w.gen[i] if w._full(i) else st | w.gen[i]
                w.mark(w.first, body.start_point[0] + 1, st)
                whole = body.type in _BOXES and not (body.type == "body_statement" and any(c.type in ("rescue", "ensure") for c in body.named_children))
                got = w.seq([c for c in body.named_children if c.type != "lambda_parameters"], st) if whole else w.stmt(body, st)
                w.write(got, next((c.end_point[0] + 1 for c in reversed(body.named_children) if c.type not in _SKIP), body.end_point[0] + 1))
            except _Lost:
                pass
            except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError) as e:
                f.pop("stay", None)
                ex.__dict__.setdefault("_check_faults", []).append(f"갈래 읽기: {type(e).__name__}")
    for f in ex.functions:
        f.pop("_node", None)
        for lst in f["assigns"].values():
            for a in lst:
                a.pop("_n", None)
                a.pop("_b", None)
