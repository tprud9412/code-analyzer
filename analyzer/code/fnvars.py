"""변수에 담아 둔 함수를 부르는 자리를 그 함수와 잇는다.

  run := func(c string) { … }; run(q)          Go · C# · PHP · 루비: 안쪽 함수를 따로 적어 두므로, 부르는 줄에 그 함수의 번호를 적는다 (call["to"])
  Consumer<String> go = c -> …; go.accept(q)   자바 · 코틀린 · 파이썬 · 스위프트: 람다 본문이 바깥 함수에 함께 적혀 있다. 받는 이름 c 에 q 를 담은 것으로 적되,
                                               그 값은 람다가 적힌 줄에만 닿고 출처는 부르는 줄에서 본다

자바스크립트는 담는 변수의 이름이 곧 함수 이름이라 이름으로 이어진다.
부르는 자리의 인자로 바로 적은 함수에는 표시를 남긴다 (arg["fn"] = 함수 번호 · arg["lam"] = [첫 줄, 끝 줄, 받는 이름들]): callbacks.py 가 쓴다.
"""
from __future__ import annotations

from . import each

_APART = frozenset(("go", "csharp", "php", "ruby"))
BY = {"csharp": frozenset(("Invoke", "BeginInvoke", "DynamicInvoke")), "ruby": frozenset(("call", "yield", "===", "()", "[]")), "php": frozenset(("__invoke",)), "kotlin": frozenset(("invoke",))}
JOINS = frozenset(("andThen", "compose", "negate", "and", "or", "reversed", "thenComparing", "equals", "hashCode", "toString", "getClass"))          # 자바: 부르지 않고 엮는 것
_FUNS = each.CALLBACK | {"func_literal"}
_WRAPS = frozenset(("argument", "parenthesized_expression", "parenthesized_statements", "cast_expression", "as_expression"))
_MAKES = frozenset(("lambda", "proc"))
_FEW = 4


def literal(v, src: bytes, fam: str):
    """이 값이 그 자리에 적은 함수면 그 마디: (c) => … · (Consumer<String>) c -> … · new Action<string>(c => …) · ->(c) { … } · lambda { |c| … }"""
    for _ in range(4):
        if v is None:
            return None
        if v.type in _WRAPS and v.named_child_count:
            v = v.named_children[-1]
        elif fam == "csharp" and v.type == "object_creation_expression" and (al := v.child_by_field_name("arguments")) is not None and al.named_child_count == 1:
            v = al.named_children[0].named_children[-1] if al.named_children[0].named_child_count else None
        elif fam == "ruby":
            if v.type in ("block", "do_block"):
                return v
            if v.type == "lambda":
                return v.child_by_field_name("body")
            if v.type != "call" or (block := v.child_by_field_name("block")) is None:
                return None
            meth, of = v.child_by_field_name("method"), v.child_by_field_name("receiver")
            said = src[meth.start_byte:meth.end_byte].decode("utf-8", errors="replace") if meth is not None else ""
            return block if of is None and said in _MAKES or of is not None and said == "new" and src[of.start_byte:of.end_byte] == b"Proc" else None
        else:
            return v if v.type in _FUNS else None
    return None


class FnVars:
    def __init__(self, ex):
        self.ex, self.fam = ex, ex.family
        self.held: dict = {}                                 # 함수 번호 → {변수: [담은 함수의 마디]}
        self.made: dict = {}                                 # 마디 → 따로 적어 둔 함수의 번호
        self.asks, self.rows, self.given = [], [], []

    def put(self, fid: str, var: str, value) -> None:
        if self.fam != "js" and (lit := literal(value, self.ex.src, self.fam)) is not None:
            got = self.held.setdefault(fid, {}).setdefault(var.lstrip("$"), [])
            if len(got) < _FEW:
                got.append(lit)

    def args(self, args: list, nodes: list) -> None:
        """인자로 바로 적은 함수를 적어 둔다"""
        for a, n in zip(args, nodes):
            if n is not None and (lit := literal(n, self.ex.src, self.fam)) is not None:
                if self.fam in _APART or self.fam == "js":
                    a["fn"] = self.ex.cid(lit)
                    self.given.append(a)
                else:
                    a["lam"] = [lit.start_point[0] + 1, lit.end_point[0] + 1, each.taken(lit, self.ex.src, self.fam)]

    def _find(self, var: str):
        """이 이름에 담긴 함수들과, 그것을 담은 함수. 안쪽 콜백에서는 바깥 이름이 그대로 보인다"""
        for f in reversed(self.ex._fn_stack):
            if var in self.held.get(f["id"], ()):
                return f, self.held[f["id"]][var]
            if var in f["params"] or var in f["assigns"]:
                return None, ()
            if self.fam == "php" and f["kind"] not in ("anon", "file"):          # PHP 의 함수 안에서는 바깥 변수가 보이지 않는다
                break
        return None, ()

    def called(self, call: dict, name: str, recv: str, args: list) -> None:
        if self.fam == "js":
            return
        var = name if not recv else recv.rstrip("?!") if name in BY.get(self.fam, ()) or self.fam == "java" and name not in JOINS else ""
        var = var.lstrip("$")
        if not var.isidentifier():
            return
        home, lits = self._find(var)
        if not lits:
            if self.fam == "go" and not recv:                # var run = func(…) 을 아래에 적었을 수 있다
                self.asks.append((call, var))
            return
        if self.fam in _APART:
            call["to"] = [self.ex.cid(n) for n in lits]
        elif home is self.ex._fn_stack[-1] and call.get("kind") == "call":
            for n in lits:
                for names, a in zip(each.taken(n, self.ex.src, self.fam), args):
                    for nm in names:
                        self._hand(home, nm, a, call["line"], n)

    def _hand(self, fn: dict, name: str, value, line: int, lit) -> None:
        ex = self.ex
        ex.add_assign("<held>", value, line)
        rec = fn["assigns"].pop("<held>")[-1]
        for k in ("<held>", "<held>#x"):
            fn["lconst"].pop(k, None)
        self.rows.append((fn, name, rec, lit.start_point[0] + 1, lit.end_point[0] + 1))

    def _only_called(self, fn: dict, var: str) -> bool:
        """이 변수를 부르기만 하고 다른 데로 넘기지 않는가. 넘기면 누가 무엇으로 부르는지 모른다"""
        text = "\n".join(self.ex.src.decode("utf-8", errors="replace").split("\n")[fn["line"] - 1:fn["end_line"]])
        at = text.find(var)
        while at >= 0:
            before, after = text[at - 1:at], text[at + len(var):at + len(var) + 24]
            if not (before.isalnum() or before in ("_", ".")) and not (after[:1].isalnum() or after[:1] == "_"):
                rest = after.lstrip(" ?!")
                called = rest[:1] == "(" or any(rest.startswith(x) for m in BY.get(self.fam, ()) for x in (f".{m}(", f"->{m}(")) or self.fam == "ruby" and rest[:2] in (".(", "[") or self.fam == "ruby" and rest[:1] == "["
                given = rest[:1] == "=" and rest[:2] != "==" or rest[:2] == ":=" or text[:at].rstrip().endswith("var")
                if not called and not given:
                    return False
            at = text.find(var, at + len(var))
        return True

    def settle(self) -> None:
        """추출이 다 끝난 뒤: 마디를 함수 번호로 바꾸고, 람다가 받은 값을 적는다"""
        top = self.held.get(self.ex.functions[0]["id"], {}) if self.ex.functions else {}
        for call, var in self.asks if top else ():
            if var in top and "to" not in call:
                call["to"] = [self.ex.cid(n) for n in top[var]]
        for call in self.ex.calls if self.made else ():
            if "to" in call:
                call["to"] = [self.made[c] for c in call["to"] if c in self.made]
        inner = {c["target"]: c for c in self.ex.calls if c["kind"] == "inline"} if self.held and self.fam in _APART else {}
        fns = {f["id"]: f for f in self.ex.functions} if inner else {}
        for fid, held in self.held.items() if inner else ():
            for var, lits in held.items():
                if self._only_called(fns[fid], var):
                    for n in lits:
                        if (c := inner.get(self.made.get(self.ex.cid(n)))) is not None:
                            c["idle"] = 1                    # 적은 줄에서 부르는 것이 아니다. 부르는 줄은 to 가 안다
        for a in self.given:
            if (fid := self.made.get(a["fn"])) is not None:
                a["fn"] = fid
            else:
                del a["fn"]                                  # 이름이 있는 함수식처럼 따로 적히지 않은 것
        for fn, name, rec, a, z in self.rows:
            rec.pop("_n", None)
            rec.pop("_b", None)
            rec["on"] = [a, z]
            if fn["end_line"] > rec["line"]:
                rec["off"] = [rec["line"] + 1, fn["end_line"]]
            fn["assigns"].setdefault(name, []).append(rec)
